(ns ol.clave.automation.ari-integration-test
  "Integration tests for ARI (ACME Renewal Information) in automation layer."
  (:require
   [clojure.test :refer [deftest is testing use-fixtures]]
   [ol.clave.acme.commands :as cmd]
   [ol.clave.automation :as automation]
   [ol.clave.automation.impl.cache :as cache]
   [ol.clave.automation.impl.decisions :as decisions]
   [ol.clave.crypto.impl.core :as crypto]
   [ol.clave.impl.pebble-harness :as pebble]
   [ol.clave.impl.test-util :as test-util])
  (:import
   [java.time Instant]))

(use-fixtures :each test-util/storage-fixture)
(use-fixtures :once pebble/pebble-challenge-fixture)

(deftest ari-data-and-renewal-behavior
  (testing "ARI data is stored and renewal can be forced"
    (let [domain "ari-data.localhost"
          config {:storage     test-util/*storage-impl*
                  :issuers     [{:directory-url (pebble/uri)}]
                  :solvers     {:http-01 pebble/http01-solver}
                  :http-client pebble/http-client-opts
                  :ocsp        {:enabled false}}
          system (automation/create-started config)]
      (try
        (let [queue (automation/subscribe-events system)]
          (automation/manage-domains system [domain])
          (let [events (test-util/wait-for-events queue {:expected   #{:certificate-obtained
                                                                       :ari-fetched}
                                                         :timeout-ms 10000})]
            (is (some #(= :certificate-obtained (:type %)) events)
                "Should receive :certificate-obtained event")
            (is (some #(= :ari-fetched (:type %)) events)
                "Should receive :ari-fetched event"))
          ;; Verify ARI data content
          (let [bundle           (automation/lookup-cert system domain)
                ari-data         (:ari-data bundle)
                suggested-window (:suggested-window ari-data)
                selected-time    (:selected-time ari-data)
                retry-after      (:retry-after ari-data)
                now              (Instant/now)]
            (is (some? bundle) "Should have certificate bundle")
            (is (some? ari-data) "Bundle should have ARI data")
            (is (some? suggested-window) "ARI data should have suggested-window")
            (is (some? selected-time) "ARI data should have selected-time")
            (when (and suggested-window selected-time)
              (let [start (if (map? suggested-window)
                            (:start suggested-window)
                            (first suggested-window))
                    end   (if (map? suggested-window)
                            (:end suggested-window)
                            (second suggested-window))]
                (is (not (.isBefore ^Instant selected-time ^Instant start))
                    "Selected time should be >= window start")
                (is (not (.isAfter ^Instant selected-time ^Instant end))
                    "Selected time should be <= window end")))
            (when selected-time
              (is (.isAfter ^Instant selected-time now)
                  "ARI selected-time should be in the future"))
            (is (some? retry-after) "ARI data should have retry-after")
            (when retry-after
              (is (instance? Instant retry-after)
                  "retry-after should be an Instant")
              (is (.isAfter ^Instant retry-after now)
                  "retry-after should be in the future")))
          ;; Force renewal and verify it happens
          (let [initial-hash (:hash (automation/lookup-cert system domain))]
            (is (some? initial-hash) "Should have initial cert hash")
            (binding [decisions/*renewal-threshold* 1.01]
              (automation/trigger-maintenance system)
              (let [expected-event-types #{:certificate-renewed :ari-fetched}
                    events               (test-util/wait-for-events queue {:expected   expected-event-types
                                                                           :timeout-ms 60000})
                    actual-event-types   (->> events
                                              (map :type)
                                              (filter expected-event-types)
                                              set)
                    new-bundle           (automation/lookup-cert system domain)]
                (is (= expected-event-types actual-event-types))
                (is (= {:renewed?     true
                        :ari-fetched? true}
                       {:renewed?     (not= initial-hash (:hash new-bundle))
                        :ari-fetched? (some? (:ari-data new-bundle))}))))))
        (finally
          (automation/stop system))))))

(defn expire-ari-retry-after!
  "Move the cached bundle's next ARI fetch time into the past."
  [system bundle]
  (cache/update-ari-data (:cache system)
                         (:hash bundle)
                         (assoc (:ari-data bundle) :retry-after (.minusSeconds (Instant/now) 1))))

(defn await-idle!
  "Wait until no commands are in flight.
  Throws `ex-info` with the remaining `:in-flight` keys after 5 seconds."
  [system]
  ;; Events fire before a command leaves the in-flight set, so a maintenance
  ;; pass started right after an event would be deduplicated.
  (let [^java.util.Map in-flight (:in-flight system)]
    (loop [n 0]
      (cond
        (.isEmpty in-flight) nil
        (< n 100) (do (Thread/sleep 50) (recur (inc n)))
        :else (throw (ex-info "Commands still in flight after 5 seconds"
                              {:in-flight (vec (.keySet in-flight))}))))))

(defn managed-system
  "Start automation for `domain` and wait for issuance and the first ARI fetch."
  [domain]
  (let [system (automation/create-started {:storage test-util/*storage-impl*
                                           :issuers [{:directory-url (pebble/uri)}]
                                           :solvers {:http-01 pebble/http01-solver}
                                           :http-client pebble/http-client-opts
                                           :ocsp {:enabled false}})
        queue (automation/subscribe-events system)]
    (automation/manage-domains system [domain])
    (test-util/wait-for-events queue {:expected #{:certificate-obtained :ari-fetched}
                                      :timeout-ms 10000})
    (await-idle! system)
    [system queue]))

(deftest ari-fetch-failure-falls-back-to-standard-renewal-timing
  (testing "a failed refresh schedules the next fetch after the long-term delay"
    (let [domain "ari-fallback.localhost"
          [system queue] (managed-system domain)]
      (try
        (let [bundle (automation/lookup-cert system domain)]
          (expire-ari-retry-after! system bundle)
          (with-redefs [cmd/get-renewal-info
                        (fn [_lease _session _cert]
                          (throw (ex-info "ARI endpoint unreachable" {:status 404})))]
            (automation/trigger-maintenance system)
            (let [events (test-util/wait-for-events queue {:expected #{:ari-failed}
                                                           :timeout-ms 10000})
                  ari-data (:ari-data (automation/lookup-cert system domain))]
              (is (some #(= :ari-failed (:type %)) events))
              (is (.isAfter ^Instant (:retry-after ari-data)
                            (.plusMillis (Instant/now) (- decisions/*ari-long-term-retry-ms* 60000))))
              (is (= (:selected-time (:ari-data bundle)) (:selected-time ari-data))
                  "A failed refresh keeps the previous selected time"))
            (await-idle! system))
          (testing "lifetime fallback still renews after the failure"
            (binding [decisions/*renewal-threshold* 1.01]
              (automation/trigger-maintenance system)
              (let [events (test-util/wait-for-events queue {:expected #{:certificate-renewed}
                                                             :timeout-ms 15000})]
                (is (some #(= :certificate-renewed (:type %)) events))))))
        (finally
          (automation/stop system))))))

(deftest refreshed-ari-window-triggers-early-renewal
  (testing "maintenance refetches ARI and renews when the window moves earlier"
    (let [domain "ari-refresh.localhost"
          [system queue] (managed-system domain)]
      (try
        (let [bundle (automation/lookup-cert system domain)
              now (Instant/now)
              cert-pem (crypto/pem-encode "CERTIFICATE"
                                          (.getEncoded ^java.security.cert.X509Certificate
                                           (first (:certificate bundle))))]
          (is (false? (decisions/needs-renewal? bundle now 3600000))
              "A fresh certificate is not due by lifetime or ARI")
          (pebble/set-renewal-info cert-pem {:suggestedWindow {:start (str (.minusSeconds now 7200))
                                                               :end (str (.minusSeconds now 3600))}})
          (expire-ari-retry-after! system bundle)
          (automation/trigger-maintenance system)
          (let [events (test-util/wait-for-events queue {:expected #{:ari-fetched :certificate-renewed}
                                                         :timeout-ms 15000})]
            (is (some #(= :ari-fetched (:type %)) events))
            (is (some #(= :certificate-renewed (:type %)) events)
                "One maintenance check fetches the earlier window and renews")
            (is (not= (:hash bundle) (:hash (automation/lookup-cert system domain))))))
        (finally
          (automation/stop system))))))
