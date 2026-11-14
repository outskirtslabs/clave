(ns ol.clave.automation.impl.system-test
  "Unit tests for automation system lifecycle behavior."
  (:require
   [clojure.test :refer [deftest is testing]]
   [ol.clave.automation :as automation]
   [ol.clave.automation.impl.decisions :as decisions]
   [ol.clave.automation.impl.events :as events]
   [ol.clave.automation.impl.system :as system]
   [ol.clave.certificate.impl.ocsp :as ocsp]
   [ol.clave.impl.test-util :as test-util]
   [ol.clave.storage.file :as file-storage])
  (:import
   [java.nio.file Files]
   [java.time Instant]
   [java.time.temporal ChronoUnit]
   [java.util.concurrent ConcurrentHashMap Executors Semaphore TimeUnit]))

;; =============================================================================
;; System Lifecycle Tests
;; =============================================================================

(defn- create-minimal-system
  ([]
   (create-minimal-system {}))
  ([{:keys [shutdown? executor event-bus fast-semaphore slow-semaphore cache]
     :or {shutdown? (atom false)
          executor (Executors/newVirtualThreadPerTaskExecutor)
          event-bus (events/create-bus)
          fast-semaphore (Semaphore. 10)
          slow-semaphore (Semaphore. 10)
          cache (atom {:certs {} :index {}})}}]
   {:shutdown? shutdown?
    :started? (atom true)
    :maintenance-thread (atom nil)
    :executor executor
    :events event-bus
    :fast-semaphore fast-semaphore
    :slow-semaphore slow-semaphore
    :in-flight (ConcurrentHashMap.)
    :cache cache
    :storage nil
    :config {:issuers []}}))

(deftest stop-on-already-stopped-system-is-noop
  (testing "Calling stop on an already stopped system does not throw"
    ;; Step 1: Create minimal system state
    (let [sys (create-minimal-system)]
      ;; Step 2: Call stop first time
      (system/stop sys)
      ;; Step 3: Verify system is stopped
      (is (false? @(:started? sys))
          "System should be stopped after first stop")
      (is (true? @(:shutdown? sys))
          "Shutdown flag should be set after first stop")
      ;; Step 4: Call stop again - should not throw
      (is (nil? (system/stop sys))
          "Second stop should return nil without throwing")
      ;; Step 5: Verify system remains stopped
      (is (false? @(:started? sys))
          "System should remain stopped after second stop")
      (is (true? @(:shutdown? sys))
          "Shutdown flag should remain set after second stop"))))

(deftest stop-on-nil-system-is-noop
  (testing "Calling stop on nil does not throw"
    ;; Step 1: Call stop with nil
    (is (nil? (system/stop nil))
        "Stop on nil should return nil without throwing")))

(deftest stop-returns-nil
  (testing "Stop always returns nil"
    (let [sys (create-minimal-system)]
      (is (nil? (system/stop sys))
          "Stop should return nil"))))

;; =============================================================================
;; Event Queue Shutdown Tests
;; =============================================================================

(deftest event-queue-closed-on-shutdown-returns-shutdown-marker
  (testing "Event queue returns shutdown marker when system stops"
    ;; Step 1: Create minimal system with event queue
    (let [event-bus (events/create-bus)
          queue (events/subscribe! event-bus {:capacity 10})
          sys (create-minimal-system {:event-bus event-bus})
          ;; Step 2: Start consumer thread waiting for events
          consumer-result (promise)
          consumer-thread (Thread.
                           (fn []
                             ;; Block waiting for event (will receive shutdown marker)
                             (let [evt (.poll queue 5 TimeUnit/SECONDS)]
                               (deliver consumer-result evt))))]
      (.start consumer-thread)
      ;; Give consumer time to start blocking
      (Thread/sleep 50)
      ;; Step 3: Stop the system
      (system/stop sys)
      ;; Step 4: Wait for consumer to receive the shutdown marker
      (let [result (deref consumer-result 2000 :timeout)]
        ;; Step 5: Verify consumer received shutdown marker
        (is (= :system-stopped (:type result))
            "Consumer should receive :system-stopped")
        (is (not= :timeout result)
            "Consumer should not timeout waiting for shutdown"))
      ;; Cleanup
      (.join consumer-thread 1000))))

(deftest event-queue-allows-clean-consumer-exit
  (testing "Consumer can detect shutdown and exit cleanly"
    ;; Step 1: Create system and simulate consumer loop
    (let [event-bus (events/create-bus)
          queue (events/subscribe! event-bus {:capacity 10})
          sys (create-minimal-system {:event-bus event-bus})
          events-processed (atom [])
          consumer-exited (promise)
          ;; Step 2: Start consumer with shutdown detection
          consumer-thread (Thread.
                           (fn []
                             (loop []
                               (let [evt (.poll queue 1 TimeUnit/SECONDS)]
                                 (cond
                                   ;; Shutdown marker - exit cleanly
                                   (= :system-stopped (:type evt))
                                   (deliver consumer-exited :clean-exit)
                                   ;; Timeout - continue waiting
                                   (nil? evt)
                                   (recur)
                                   ;; Real event - process and continue
                                   :else
                                   (do
                                     (swap! events-processed conj evt)
                                     (recur)))))))]
      (.start consumer-thread)
      ;; Emit some test events
      (.offer queue {:type :test-event :data 1})
      (.offer queue {:type :test-event :data 2})
      ;; Give consumer time to process events
      (Thread/sleep 100)
      ;; Step 3: Stop the system
      (system/stop sys)
      ;; Step 4: Verify consumer exits cleanly
      (let [result (deref consumer-exited 2000 :timeout)]
        (is (= :clean-exit result)
            "Consumer should exit cleanly on shutdown")
        (is (= 2 (count @events-processed))
            "Consumer should have processed test events before shutdown"))
      ;; Cleanup
      (.join consumer-thread 1000))))

;; =============================================================================
;; Thread Interrupt Handling Tests
;; =============================================================================

;; Access private function for testing
(def start-maintenance-loop! #'system/start-maintenance-loop!)

(deftest interrupt-during-sleep-is-handled-gracefully
  (testing "InterruptedException during Thread/sleep is caught and loop continues"
    ;; Step 1: Create minimal system for maintenance loop
    (let [shutdown? (atom false)
          ;; Create system with minimal required fields
          sys (create-minimal-system {:shutdown? shutdown?})]
      ;; Override maintenance interval for fast testing
      (binding [system/*renew-check-interval-ms* 100]
        ;; Step 2: Start maintenance loop
        (let [thread (start-maintenance-loop! sys)]
          ;; Give loop time to start
          (Thread/sleep 50)
          ;; Step 3: Interrupt the thread during sleep
          (.interrupt thread)
          ;; Step 4: Give time for loop to handle interrupt and continue
          (Thread/sleep 150)
          ;; Verify loop is still running (thread is alive)
          (is (.isAlive thread)
              "Thread should still be alive after interrupt (loop continues)")
          ;; Step 5: Clean shutdown
          (reset! shutdown? true)
          (.interrupt thread)
          ;; Wait for thread to exit
          (.join thread 1000)
          ;; Verify graceful exit
          (is (not (.isAlive thread))
              "Thread should exit after shutdown"))))))

(deftest interrupt-during-sleep-allows-quick-shutdown
  (testing "Interrupt allows immediate shutdown check"
    ;; This verifies that interrupt during a long sleep allows quick response to shutdown
    (let [shutdown? (atom false)
          sys (create-minimal-system {:shutdown? shutdown?})]
      ;; Use long sleep interval
      (binding [system/*renew-check-interval-ms* 10000]
        (let [thread (start-maintenance-loop! sys)]
          ;; Give loop time to start sleeping
          (Thread/sleep 100)
          ;; Set shutdown and interrupt
          (reset! shutdown? true)
          (let [interrupt-time (System/currentTimeMillis)]
            (.interrupt thread)
            ;; Wait for exit
            (.join thread 2000)
            (let [elapsed (- (System/currentTimeMillis) interrupt-time)]
              ;; Should exit quickly, not wait for full 10s sleep
              (is (< elapsed 1000)
                  (str "Thread should exit quickly after interrupt, took " elapsed "ms"))
              (is (not (.isAlive thread))
                  "Thread should be dead after shutdown"))))))))

;; =============================================================================
;; Double Start Prevention Tests
;; =============================================================================

(defn- create-temp-dir
  "Create a temporary directory for test storage."
  []
  (test-util/temp-storage-dir))

(deftest multiple-instances-can-share-storage
  (testing "Multiple system instances can start on the same storage"
    ;; Multiple instances sharing storage is the expected behavior for distributed
    ;; deployments (like certmagic). Coordination happens via domain-level locks
    ;; during certificate operations, not at system startup.
    (let [temp-dir (create-temp-dir)
          storage (file-storage/file-storage {:root temp-dir})
          config {:storage storage
                  :issuers [{:directory-url "https://localhost:14000/dir"}]}]
      (try
        ;; Start first system
        (let [system1 (automation/create-started config)]
          (try
            ;; Verify first system is started
            (is (automation/started? system1)
                "First system should be in started state")
            ;; Start second system on same storage - this should succeed
            (let [system2 (automation/create-started config)]
              (try
                ;; Both systems should be running
                (is (automation/started? system1)
                    "First system should still be running")
                (is (automation/started? system2)
                    "Second system should be running")
                (finally
                  (automation/stop system2))))
            (finally
              (automation/stop system1))))
        (finally
          ;; Clean up temp dir
          (try
            (run! #(Files/deleteIfExists (.toPath (java.io.File. %)))
                  [(str temp-dir "/.locks")
                   temp-dir])
            (catch Exception _)))))))

(deftest start-succeeds-after-proper-stop
  (testing "System can be restarted after proper shutdown"
    ;; Step 1: Create temp storage directory
    (let [temp-dir (create-temp-dir)
          storage (file-storage/file-storage {:root temp-dir})
          config {:storage storage
                  :issuers [{:directory-url "https://localhost:14000/dir"}]}]
      (try
        ;; Step 2: Start and stop first system
        (let [system1 (automation/create-started config)]
          (is (automation/started? system1) "First system should start")
          (automation/stop system1)
          (is (not (automation/started? system1)) "First system should be stopped"))
        ;; Step 3: Start second system after first is stopped
        (let [system2 (automation/create-started config)]
          (try
            ;; Step 4: Verify second system starts successfully
            (is (automation/started? system2)
                "Second system should start successfully after first is stopped")
            (finally
              (automation/stop system2))))
        (finally
          ;; Clean up temp dir
          (try
            (run! #(Files/deleteIfExists (.toPath (java.io.File. %)))
                  [(str temp-dir "/.locks/clave-system.lock")
                   (str temp-dir "/.locks")
                   temp-dir])
            (catch Exception _)))))))

(deftest automated-ocsp-uses-supplied-http-client
  (let [http-client (java.net.http.HttpClient/newHttpClient)
        responder-overrides {:original :override}]
    (with-redefs [ocsp/fetch-ocsp-for-bundle vector]
      (is (= [:bundle http-client responder-overrides]
             (#'system/fetch-ocsp!
              {:http-client http-client
               :config {:ocsp {:responder-overrides responder-overrides}}}
              {:bundle :bundle}))))))

;; =============================================================================
;; Executor Rejection Handling Tests
;; =============================================================================

;; Access private function for testing
(def submit-command! #'system/submit-command!)

(deftest executor-rejection-during-shutdown-is-handled
  (testing "RejectedExecutionException during shutdown is caught gracefully"
    ;; Step 1: Create minimal system with executor
    (let [executor (Executors/newVirtualThreadPerTaskExecutor)
          sys (create-minimal-system {:executor executor})
          test-cmd {:command :obtain-certificate :domain "test.example.com"}]
      ;; Step 2: Shutdown the executor (simulating system shutdown)
      (.shutdown executor)
      ;; Wait for shutdown to complete
      (.awaitTermination executor 1 TimeUnit/SECONDS)
      ;; Step 3: Submit command during shutdown
      ;; This should not throw - RejectedExecutionException should be caught
      (let [result (try
                     (submit-command! sys test-cmd)
                     :success
                     (catch java.util.concurrent.RejectedExecutionException _
                       :rejected))]
        ;; Step 4: Verify no RejectedExecutionException was thrown
        (is (not= :rejected result)
            "RejectedExecutionException should be caught internally")
        ;; Step 5: Verify no crash occurred (we got here)
        (is true "No exception was thrown during shutdown submission")
        ;; Step 6: Verify in-flight was cleaned up (not left in bad state)
        (is (not (.containsKey (:in-flight sys) "obtain-certificate:test.example.com"))
            "in-flight should not contain the rejected command")))))

;; =============================================================================
;; Dual Semaphore Tests
;; =============================================================================

(deftest fast-and-slow-commands-use-separate-semaphores
  (testing "Fast commands execute immediately when slow semaphore is exhausted"
    ;; Step 1: Create system with small slow semaphore (2 permits)
    (let [slow-semaphore (java.util.concurrent.Semaphore. 2)
          fast-semaphore (java.util.concurrent.Semaphore. 10)
          executor (Executors/newVirtualThreadPerTaskExecutor)
          event-bus (events/create-bus)
          event-queue (events/subscribe! event-bus {:capacity 100})
          sys (create-minimal-system {:executor executor
                                      :event-bus event-bus
                                      :fast-semaphore fast-semaphore
                                      :slow-semaphore slow-semaphore})]
      ;; Step 2: Exhaust slow semaphore by acquiring all permits
      ;; This simulates "filling" it with slow commands
      (.acquire slow-semaphore 2)
      ;; Verify slow semaphore is exhausted
      (is (= 0 (.availablePermits slow-semaphore))
          "Slow semaphore should have 0 permits available")
      ;; Verify fast semaphore still has permits
      (is (= 10 (.availablePermits fast-semaphore))
          "Fast semaphore should still have all permits available")
      ;; Step 3: Submit a fast command (:fetch-ocsp)
      ;; Fast commands should use the fast semaphore, not slow
      (let [fast-cmd {:command :fetch-ocsp :domain "test.example.com"}]
        (submit-command! sys fast-cmd))
      ;; Step 4: Wait briefly and check for fast command completion event
      ;; Fast commands return immediately (even with "Not implemented" error)
      ;; because they use the fast semaphore which has available permits
      (let [event (.poll event-queue 2 TimeUnit/SECONDS)]
        (is (some? event)
            "Fast command should complete and emit event (not blocked)")
        (is (= :ocsp-failed (:type event))
            "Event should indicate OCSP operation (failed because not implemented)")
        (is (= "test.example.com" (get-in event [:data :domain]))
            "Event should have correct domain"))
      ;; Step 5: Verify fast semaphore was used (permits were acquired and released)
      ;; Since the command completed, the permit was released
      (is (= 10 (.availablePermits fast-semaphore))
          "Fast semaphore permits should be released after command completes")
      ;; Step 6: Verify slow semaphore is still exhausted (wasn't used)
      (is (= 0 (.availablePermits slow-semaphore))
          "Slow semaphore should still be exhausted (fast command didn't use it)")
      ;; Clean up: release slow semaphore permits and shutdown executor
      (.release slow-semaphore 2)
      (.shutdown executor)
      (.awaitTermination executor 1 TimeUnit/SECONDS))))

(deftest slow-commands-block-when-slow-semaphore-exhausted
  (testing "Slow commands block when slow semaphore is exhausted"
    ;; Step 1: Create system with small slow semaphore (1 permit)
    (let [slow-semaphore (java.util.concurrent.Semaphore. 1)
          fast-semaphore (java.util.concurrent.Semaphore. 10)
          executor (Executors/newVirtualThreadPerTaskExecutor)
          event-bus (events/create-bus)
          event-queue (events/subscribe! event-bus {:capacity 100})
          sys (create-minimal-system {:executor executor
                                      :event-bus event-bus
                                      :fast-semaphore fast-semaphore
                                      :slow-semaphore slow-semaphore})]
      ;; Step 2: Exhaust slow semaphore
      (.acquire slow-semaphore 1)
      (is (= 0 (.availablePermits slow-semaphore))
          "Slow semaphore should be exhausted")
      ;; Step 3: Submit a slow command (:obtain-certificate)
      (let [slow-cmd {:command :obtain-certificate :domain "blocked.example.com"}]
        (submit-command! sys slow-cmd))
      ;; Step 4: Verify slow command does NOT complete (blocked on semaphore)
      ;; Poll with short timeout - should return nil because command is blocked
      (let [event (.poll event-queue 500 TimeUnit/MILLISECONDS)]
        (is (nil? event)
            "Slow command should be blocked - no event should be emitted yet"))
      ;; Step 5: Release slow semaphore permit
      (.release slow-semaphore 1)
      ;; Step 6: Now slow command should complete and emit event
      ;; Note: The command will fail (no issuers configured) but that's expected
      (let [event (.poll event-queue 2 TimeUnit/SECONDS)]
        (is (some? event)
            "Slow command should complete after semaphore released")
        (is (= :certificate-failed (:type event))
            "Command should fail (no issuers) but event should be emitted"))
      ;; Clean up
      (.shutdown executor)
      (.awaitTermination executor 1 TimeUnit/SECONDS))))

(deftest emergency-event-emitted-for-expiring-certificate
  (testing "Emergency event is emitted when certificate is in critical window"
    ;; Create a certificate that expires in 30 minutes (well within 2% threshold)
    ;; For a 90-day cert, 2% = ~43 hours, so 30 minutes is definitely critical
    (let [now (Instant/now)
          not-before (.minus now 89 ChronoUnit/DAYS)
          not-after (.plus now 30 ChronoUnit/MINUTES)
          bundle {:hash 1
                  :managed true
                  :names ["critical.example.com"]
                  :issuer-key "test-issuer"
                  :not-before not-before
                  :not-after not-after}
          event-bus (events/create-bus)
          event-queue (events/subscribe! event-bus {:capacity 100})
          executor (Executors/newVirtualThreadPerTaskExecutor)
          sys (create-minimal-system {:executor executor
                                      :event-bus event-bus
                                      :cache (atom {:certs {1 bundle} :index {}})})]
      (try
        ;; Mock storage check and config resolution to enable maintenance path
        (with-redefs [system/certificate-exists-in-storage? (constantly true)
                      system/resolve-config-with-timeout (fn [_ _ _] {})]
          ;; Trigger maintenance cycle
          (system/trigger-maintenance sys)
          ;; Give time for async operations
          (Thread/sleep 100)
          ;; Drain any renewal command events first (they may arrive first)
          (loop []
            (when-let [event (.poll event-queue 200 TimeUnit/MILLISECONDS)]
              (if (#{:certificate-emergency-critical :certificate-emergency-override-ari} (:type event))
                ;; Found emergency event - verify it
                (do
                  (is (= :certificate-emergency-critical (:type event))
                      "Certificate in 2% window should emit critical emergency event")
                  (is (= "critical.example.com" (get-in event [:data :domain]))
                      "Event should contain correct domain")
                  (is (= :critical (get-in event [:data :level]))
                      "Event should indicate critical level"))
                ;; Not emergency event, keep looking
                (recur)))))
        (finally
          (.shutdown executor)
          (.awaitTermination executor 1 TimeUnit/SECONDS))))))

(def fetch-ari! #'system/fetch-ari!)

(def persist-command-result! #'system/persist-command-result!)

(def load-ari-data #'system/load-ari-data)

(def ari-renewal-info
  {:suggested-window {:start (Instant/parse "2030-02-01T00:00:00Z")
                      :end (Instant/parse "2030-02-03T00:00:00Z")}
   :retry-after-ms 21600000})

(defn ari-fetch-with
  "Run `fetch-ari!` with `request-renewal-info` answered by `responses` in order.
  An exception in `responses` is thrown. Returns `[result call-count]`."
  [responses]
  (let [calls (atom 0)
        responses (vec responses)]
    (binding [decisions/*ari-temporary-retry-delays-ms* [1 1]]
      (with-redefs [system/request-renewal-info
                    (fn [_ _ _]
                      (let [response (nth responses (dec (swap! calls inc)))]
                        (if (instance? Throwable response)
                          (throw response)
                          response)))]
        [(fetch-ari! (create-minimal-system) {:domain "ari.example.com" :bundle {}})
         @calls]))))

(deftest fetch-ari-retries-temporary-errors
  (testing "temporary errors retry until a fetch succeeds"
    (let [timeout (java.net.http.HttpTimeoutException. "timed out")
          [result calls] (ari-fetch-with [timeout (ex-info "x" {:status 503}) ari-renewal-info])]
      (is (= 3 calls))
      (is (= :success (:status result)))
      (is (= [(Instant/parse "2030-02-01T00:00:00Z") (Instant/parse "2030-02-03T00:00:00Z")]
             (get-in result [:ari-data :suggested-window])))))

  (testing "temporary errors become long-term when the delays run out"
    (let [timeout (java.net.http.HttpTimeoutException. "timed out")
          before (Instant/now)
          [result calls] (ari-fetch-with (repeat 3 timeout))
          ^Instant retry-after (get-in result [:ari-data :retry-after])]
      (is (= 3 calls))
      (is (= :error (:status result)))
      (is (not (.isBefore retry-after (.plusMillis before decisions/*ari-long-term-retry-ms*)))))))

(deftest fetch-ari-does-not-retry-long-term-errors
  (let [before (Instant/now)
        [result calls] (ari-fetch-with [(java.net.ConnectException. "refused")])
        ^Instant retry-after (get-in result [:ari-data :retry-after])]
    (is (= 1 calls))
    (is (= :error (:status result)))
    (is (not (.isBefore retry-after (.plusMillis before decisions/*ari-long-term-retry-ms*))))
    (is (not (.isAfter retry-after (.plusMillis (Instant/now) decisions/*ari-long-term-retry-ms*))))))

(defn ari-persist-system
  "System with fresh file storage, `cached` bundles in the cache, and a first
  issuer different from the bundles' `issuer-b`."
  [& cached]
  (assoc (create-minimal-system {:cache (atom {:certs (zipmap (map :hash cached) cached) :index {}})})
         :storage (file-storage/file-storage {:root (test-util/temp-storage-dir)})
         :config {:issuers [{:directory-url "https://issuer-a.test/dir"}]}))

(deftest ari-failure-persists-under-certificate-issuer
  (let [current {:hash "current" :issuer-key "issuer-b"}
        sys (ari-persist-system current)
        retry-after (Instant/parse "2030-01-10T06:00:00Z")]
    (persist-command-result! sys
                             {:command :fetch-ari :domain "ari.example.com" :bundle current}
                             {:status :error :ari-data {:retry-after retry-after}})
    (is (= {:selected-time nil :retry-after retry-after}
           (load-ari-data (:storage sys) "issuer-b" "ari.example.com")))))

(deftest ari-result-for-replaced-certificate-is-not-persisted
  (let [sys (ari-persist-system {:hash "current" :issuer-key "issuer-b"})]
    (persist-command-result! sys
                             {:command :fetch-ari :domain "ari.example.com" :bundle {:hash "replaced" :issuer-key "issuer-b"}}
                             {:status :success :ari-data {:retry-after (Instant/parse "2030-01-01T00:00:00Z")}})
    (is (nil? (load-ari-data (:storage sys) "issuer-b" "ari.example.com")))))

(def load-ocsp-staple #'system/load-ocsp-staple)

(deftest ocsp-staple-persists-under-certificate-issuer
  (let [current {:hash "current" :issuer-key "issuer-b"}
        sys (ari-persist-system current)
        this-update (Instant/parse "2030-01-10T00:00:00Z")
        next-update (Instant/parse "2030-01-17T00:00:00Z")]
    (persist-command-result! sys
                             {:command :fetch-ocsp :domain "ocsp.example.com" :bundle current}
                             {:status :success
                              :ocsp-response {:raw-bytes (byte-array [1 2 3])
                                              :status :good
                                              :this-update this-update
                                              :next-update next-update}})
    (let [staple (load-ocsp-staple (:storage sys) "issuer-b" "ocsp.example.com")]
      (is (= [1 2 3] (vec (:raw-bytes staple))))
      (is (= {:status :good :this-update this-update :next-update next-update}
             (dissoc staple :raw-bytes))))))

(def run-renewal-tick! #'system/run-renewal-tick!)

(defn renewal-tick-with
  "Run one renewal tick over `bundle` with RenewalInfo answered by
  `renewal-info`. Returns `{:ari-calls n :submitted [cmd ...] :cached bundle}`."
  [bundle renewal-info]
  (let [calls (atom 0)
        submitted (atom [])
        sys (ari-persist-system bundle)]
    (with-redefs [system/request-renewal-info (fn [_ _ _] (swap! calls inc) renewal-info)
                  system/submit-command! (fn [_ cmd] (swap! submitted conj cmd))]
      (run-renewal-tick! sys))
    {:ari-calls @calls
     :submitted @submitted
     :cached (get-in @(:cache sys) [:certs (:hash bundle)])}))

(defn tick-bundle
  "Managed bundle valid from `not-before` to `not-after`, with `ari-data`."
  [not-before not-after ari-data]
  {:hash "tick" :issuer-key "issuer-b" :managed true :names ["tick.example.com"]
   :not-before not-before :not-after not-after :ari-data ari-data})

(deftest renewal-tick-test
  (let [now (Instant/now)
        later-window {:suggested-window {:start (.plus now 30 ChronoUnit/DAYS)
                                         :end (.plus now 31 ChronoUnit/DAYS)}
                      :retry-after-ms 21600000}]
    (testing "a refreshed window that is already open renews in the same tick"
      (let [{:keys [ari-calls submitted cached]}
            (renewal-tick-with (tick-bundle (.minus now 10 ChronoUnit/DAYS) (.plus now 80 ChronoUnit/DAYS) nil)
                               {:suggested-window {:start (.minus now 2 ChronoUnit/DAYS)
                                                   :end (.minus now 1 ChronoUnit/DAYS)}
                                :retry-after-ms 21600000})]
        (is (= 1 ari-calls))
        (is (= [:renew-certificate] (mapv :command submitted)))
        (is (= (:ari-data cached) (:ari-data (:bundle (first submitted)))))))

    (testing "ARI is refreshed while renewal is due"
      (let [{:keys [ari-calls submitted]}
            (renewal-tick-with (tick-bundle (.minus now 80 ChronoUnit/DAYS) (.plus now 10 ChronoUnit/DAYS) nil)
                               later-window)]
        (is (= 1 ari-calls))
        (is (= [:renew-certificate] (mapv :command submitted)))))

    (testing "ARI is not fetched before its retry-after"
      (let [{:keys [ari-calls submitted]}
            (renewal-tick-with (tick-bundle (.minus now 10 ChronoUnit/DAYS) (.plus now 80 ChronoUnit/DAYS)
                                            {:retry-after (.plus now 1 ChronoUnit/HOURS)})
                               later-window)]
        (is (= 0 ari-calls))
        (is (empty? submitted))))))

(def renewal-tick-certificate! #'system/renewal-tick-certificate!)

(deftest renewal-tick-skips-a-replaced-bundle
  (let [now (Instant/now)
        replaced (tick-bundle (.minus now 80 ChronoUnit/DAYS) (.plus now 10 ChronoUnit/DAYS) nil)
        successor (assoc replaced :hash "successor")
        calls (atom 0)
        submitted (atom [])
        sys (ari-persist-system successor)]
    (with-redefs [system/request-renewal-info (fn [_ _ _] (swap! calls inc) nil)
                  system/submit-command! (fn [_ cmd] (swap! submitted conj cmd))]
      (renewal-tick-certificate! sys replaced "tick.example.com" now))
    (is (= 0 @calls))
    (is (empty? @submitted))))

(deftest maintenance-loop-runs-ocsp-tick-hourly
  (let [renewal-ticks (atom 0)
        ocsp-ticks (atom 0)
        shutdown? (atom false)
        sys (create-minimal-system {:shutdown? shutdown?})]
    (binding [system/*renew-check-interval-ms* 10
              system/*ocsp-check-interval-ms* 60000]
      (with-redefs [system/run-renewal-tick! (fn [_] (swap! renewal-ticks inc))
                    system/run-ocsp-tick! (fn [_] (swap! ocsp-ticks inc))]
        (let [thread (start-maintenance-loop! sys)]
          (Thread/sleep 200)
          (reset! shutdown? true)
          (.interrupt ^Thread thread)
          (.join ^Thread thread 1000))))
    (is (< 3 @renewal-ticks))
    (is (= 1 @ocsp-ticks))))
