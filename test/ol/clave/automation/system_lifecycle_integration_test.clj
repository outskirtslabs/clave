(ns ol.clave.automation.system-lifecycle-integration-test
  "Integration tests for automation system startup, shutdown, and storage initialization"
  (:require
   [clojure.test :refer [deftest is testing use-fixtures]]
   [ol.clave.acme.challenge :as challenge]
   [ol.clave.automation :as automation]
   [ol.clave.automation.impl.config :as config]
   [ol.clave.automation.impl.system :as system]
   [ol.clave.certificate :as certificate]
   [ol.clave.certificate.impl.keygen :as keygen]
   [ol.clave.impl.pebble-harness :as pebble]
   [ol.clave.impl.test-util :as test-util]
   [ol.clave.specs :as specs]
   [ol.clave.storage :as storage]
   [ol.clave.storage.file :as file-storage])
  (:import
   [java.security.cert X509Certificate]
   [java.util.concurrent TimeUnit]))

;; Use :each to give each test a fresh Pebble instance with clean state.
;; This prevents authorization state accumulation across tests.
(use-fixtures :each pebble/pebble-challenge-fixture)

(deftest system-startup-test
  (testing "starts and stops cleanly with minimal config"
    (let [storage (file-storage/file-storage {:root (test-util/temp-storage-dir)})
          system (automation/create-started {:storage storage
                                             :issuers [{:directory-url (pebble/uri)}]
                                             :http-client pebble/http-client-opts})]
      (try
        (is (automation/started? system))
        (finally
          (automation/stop system))))))

(deftest system-broken-storage-test
  (testing "fails to start with non-writable storage"
    (let [broken-storage (reify storage/Storage
                           (store [_ _ _ _] (throw (ex-info "broken" {})))
                           (load [_ _ _] (throw (ex-info "broken" {})))
                           (delete [_ _ _] (throw (ex-info "broken" {})))
                           (exists? [_ _ _] false)
                           (list [_ _ _ _] [])
                           (stat [_ _ _] (throw (ex-info "broken" {})))
                           (lock [_ _ _] nil)
                           (unlock [_ _ _] nil))]
      (is (thrown-with-msg? Exception #"[Ss]torage"
                            (automation/create-started {:storage broken-storage
                                                        :issuers [{:directory-url (pebble/uri)}]
                                                        :http-client pebble/http-client-opts}))))))

(deftest system-loads-certificates-test
  (testing "certificates stored from previous session are loaded on startup"
    (let [storage (file-storage/file-storage {:root (test-util/temp-storage-dir)})
          domain "localhost"
          issuer-key (config/issuer-key-from-url (pebble/uri))
          [_ ^X509Certificate cert kp] (test-util/issue-certificate (test-util/fresh-session))]
      ;; Pre-populate storage with certificate
      (storage/store-string storage nil (config/cert-storage-key issuer-key domain)
                            (keygen/pem-encode "CERTIFICATE" (.getEncoded cert)))
      (storage/store-string storage nil (config/key-storage-key issuer-key domain)
                            (certificate/private-key->pem (.getPrivate kp)))
      (storage/store-string storage nil (config/meta-storage-key issuer-key domain)
                            (pr-str {:names [domain] :issuer issuer-key}))
      (let [system (automation/create-started {:storage storage
                                               :issuers [{:directory-url (pebble/uri)}]
                                               :http-client pebble/http-client-opts})]
        (try
          (is (= {:names [domain] :issuer-key issuer-key}
                 (select-keys (automation/lookup-cert system domain) [:names :issuer-key])))
          (finally
            (automation/stop system)))))))

(deftest system-graceful-shutdown-test
  (testing "stop waits for in-flight operations and sends shutdown signal"
    (let [storage (file-storage/file-storage {:root (test-util/temp-storage-dir)})
          domain "localhost"
          solver-started (promise)
          release-solver (promise)
          solver {:present (fn [_lease chall account-key]
                             (deliver solver-started true)
                             @release-solver
                             (let [token (::specs/token chall)
                                   key-auth (challenge/key-authorization chall account-key)]
                               (pebble/challtestsrv-add-http01 token key-auth)
                               {:token token}))
                  :cleanup (fn [_lease _chall state]
                             (pebble/challtestsrv-del-http01 (:token state))
                             nil)}
          system (automation/create-started {:storage storage
                                             :issuers [{:directory-url (pebble/uri)}]
                                             :solvers {:http-01 solver}
                                             :http-client pebble/http-client-opts})
          queue (automation/subscribe-events system)]
      (try
        ;; Start async certificate obtain
        (automation/manage-domains system [domain])
        (is (deref solver-started 5000 false) "solver starts")
        ;; Stop while operation is in-flight
        (let [stopped (future (automation/stop system))]
          (is (= ::running (deref stopped 200 ::running))
              "stop waits for the in-flight obtain")
          (deliver release-solver true)
          (is (not= ::timeout (deref stopped (+ system/*shutdown-timeout-ms* 5000) ::timeout))
              "stop returns after the obtain completes")
          (is (false? (automation/started? system)))
          (is (storage/exists? storage nil
                               (config/cert-storage-key (config/issuer-key-from-url (pebble/uri)) domain))))
        ;; Verify shutdown signal on queue
        (is (some #(= :system-stopped (:type %))
                  (loop [evts []]
                    (if-let [e (.poll queue 100 TimeUnit/MILLISECONDS)]
                      (recur (conj evts e))
                      evts))))
        (finally
          (deliver release-solver true)
          (when (automation/started? system)
            (automation/stop system)))))))
