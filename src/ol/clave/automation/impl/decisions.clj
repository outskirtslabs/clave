(ns ol.clave.automation.impl.decisions
  "Pure decision functions for the automation layer.

  These functions contain all the logic for determining what maintenance
  actions are needed for certificates."
  (:require
   [ol.clave.acme.impl.ari :as ari])
  (:import
   [java.time Instant]))

;; Internal timing constants (US 5.11, 9.4)
(def ^:dynamic *renewal-threshold*
  "Fraction of lifetime remaining that triggers renewal.
  Default 0.33 means renew when 1/3 of lifetime remains."
  0.33)

(def ^:dynamic *emergency-override-ari-threshold*
  "Fraction of lifetime remaining that overrides ARI guidance.
  Default 0.05 (1/20) = 5% of lifetime."
  0.05)

(def ^:dynamic *emergency-critical-threshold*
  "Fraction of lifetime remaining that triggers critical emergency.
  Default 0.02 (1/50) = 2% of lifetime."
  0.02)

(def ^:dynamic *emergency-min-intervals*
  "Minimum renewal check intervals before expiration for critical status.
  Default 5 intervals."
  5)

(def ^:dynamic *ocsp-refresh-threshold*
  "Fraction of OCSP validity window that triggers refresh.
  Default 0.5 = refresh at 50% of validity window."
  0.5)

(def ^:dynamic *short-lived-threshold-ms*
  "Threshold for short-lived certificates (7 days in ms).
  Certificates shorter than this use different renewal logic."
  (* 7 24 60 60 1000))

(def ^:dynamic *max-retry-duration-ms*
  "Maximum duration to retry a failing operation (30 days).
  After this duration, the operation fails permanently."
  (* 30 24 60 60 1000))

(def ^:dynamic *ari-long-term-retry-ms*
  "Delay before the next ARI fetch after a long-term error.

  Defaults to [[ol.clave.acme.impl.ari/long-term-retry-ms]] (6 hours). RFC 9773
  Section 4.3.3 permits a locally configured default. Rebind to change it."
  ari/long-term-retry-ms)

(def ^:dynamic *ari-temporary-retry-delays-ms*
  "Backoff delays between ARI fetch attempts after temporary errors.

  RFC 9773 Section 4.3.3 asks for backoff with a capped number of tries. When
  the delays run out, the error counts as long-term."
  [2000 5000])

(defn short-lived-cert?
  "Check if a certificate is short-lived (< 7 days lifetime).

  Short-lived certificates (like those from ACME staging or specialized CAs)
  require different renewal timing logic."
  [bundle]
  (let [not-after ^Instant (:not-after bundle)
        not-before ^Instant (:not-before bundle)
        lifetime-ms (- (.toEpochMilli not-after) (.toEpochMilli not-before))]
    (< lifetime-ms *short-lived-threshold-ms*)))

(defn ari-suggests-renewal?
  "Check if ARI data suggests renewal is due.

  Per RFC 9710, returns true if current time is past the cutoff, where
  cutoff = selected-time minus the renewal check interval. This ensures we
  don't miss the renewal window if a check runs just after the selected time.

  Returns false if no ARI data or no selected-time is present.

  | key                 | description                                  |
  |---------------------|----------------------------------------------|
  | `bundle`            | Certificate bundle with optional `:ari-data` |
  | `now`               | Current instant                              |
  | `check-interval-ms` | Renewal check interval in milliseconds       |"
  [bundle now check-interval-ms]
  (boolean
   (when-let [ari-data (:ari-data bundle)]
     (when-let [selected-time (:selected-time ari-data)]
       (let [cutoff-ms (- (.toEpochMilli ^Instant selected-time)
                          check-interval-ms)]
         (> (.toEpochMilli ^Instant now) cutoff-ms))))))

(defn calculate-ari-renewal-time
  "Calculate a random time within the ARI suggested renewal window.

  | key        | description                                                   |
  |------------|---------------------------------------------------------------|
  | `ari-data` | ARI data with `:suggested-window` [start-instant end-instant] |
  | `rng`      | `java.util.Random` instance for random selection (optional)   |"
  ([ari-data]
   (calculate-ari-renewal-time ari-data (java.util.Random.)))
  ([ari-data ^java.util.Random rng]
   (let [[start-instant end-instant] (:suggested-window ari-data)
         start-ms (.toEpochMilli ^Instant start-instant)
         end-ms (.toEpochMilli ^Instant end-instant)
         window-ms (- end-ms start-ms)
         offset-ms (long (* (.nextDouble rng) window-ms))]
     (Instant/ofEpochMilli (+ start-ms offset-ms)))))

(defn needs-ari-refresh?
  "Check if a certificate's ARI data is due for a fetch.

  Per RFC 9773 Section 4.3.2, returns true when the bundle has no next fetch time
  in `[:ari-data :retry-after]` or that time has passed. Always returns false
  once the certificate has expired.

  The renewal tick evaluates this, so a Retry-After shorter than the tick
  interval is honored at the next tick.

  | key      | description                                  |
  |----------|----------------------------------------------|
  | `bundle` | Certificate bundle with optional `:ari-data` |
  | `now`    | Current instant                              |"
  [bundle ^Instant now]
  (let [^Instant retry-after (get-in bundle [:ari-data :retry-after])]
    (and (.isBefore now ^Instant (:not-after bundle))
         (or (nil? retry-after)
             (not (.isBefore now retry-after))))))

(def ^:private ari-timeout-exception-types
  "Exception types that indicate a timed-out ARI request."
  [java.net.SocketTimeoutException
   java.net.http.HttpTimeoutException])

(defn- temporary-ari-error?
  [ex]
  (let [status (:status (ex-data ex))]
    (or (some #(instance? % ex) ari-timeout-exception-types)
        (and (number? status) (<= 500 status 599)))))

(defn ari-error-kind
  "Classify an ARI fetch failure per RFC 9773 Section 4.3.3.

  Returns `:temporary` when any exception in the cause chain is a timeout or
  carries a 5xx `:status`. Returns `:long-term` for everything else, including
  refused connections, DNS failures, non-5xx HTTP errors, and invalid responses."
  [ex]
  (if (some temporary-ari-error? (take-while some? (iterate ex-cause ex)))
    :temporary
    :long-term))

(defn ari-data-after-fetch
  "Build ARI data from a successful RenewalInfo fetch.

  Keeps the previous selected time when the window is unchanged, so repeated
  polls do not re-randomize the renewal time. Otherwise selects a new time
  inside the window. Sets `:retry-after` to the next fetch time from the
  Retry-After interval.

  | key            | description                                                  |
  |----------------|--------------------------------------------------------------|
  | `previous`     | Previous ARI data, or nil                                    |
  | `renewal-info` | `get-renewal-info` result with window and `:retry-after-ms`  |
  | `now`          | Current instant                                              |"
  [previous renewal-info ^Instant now]
  (let [{:keys [^Instant start ^Instant end]} (:suggested-window renewal-info)
        window [start end]
        previous-time (:selected-time previous)]
    {:suggested-window window
     :selected-time (if (and previous-time (= window (:suggested-window previous)))
                      previous-time
                      (calculate-ari-renewal-time {:suggested-window window}))
     :retry-after (.plusMillis now (long (:retry-after-ms renewal-info)))}))

(defn ari-data-after-failure
  "Build ARI data after a fetch failed with a long-term error.

  Keeps the previous window and selected time, and sets `:retry-after` to
  [[*ari-long-term-retry-ms*]] after `now`."
  [previous ^Instant now]
  (assoc previous :retry-after (.plusMillis now *ari-long-term-retry-ms*)))

(defn needs-renewal?
  "Check if certificate needs renewal based on expiration, ARI, and emergency.

  Returns true if:
  - Less than 5% (`*emergency-override-ari-threshold*`) of lifetime remains
    (supersedes ARI guidance for safety), OR
  - ARI selected-time cutoff has passed (per RFC 9710), OR
  - Less than `*renewal-threshold*` (default 1/3) of lifetime remains

  The emergency override ensures we never rely solely on ARI when the
  certificate is dangerously close to expiration."
  [bundle now check-interval-ms]
  (let [not-after ^Instant (:not-after bundle)
        not-before ^Instant (:not-before bundle)
        lifetime (- (.toEpochMilli not-after) (.toEpochMilli not-before))
        remaining (- (.toEpochMilli not-after) (.toEpochMilli ^Instant now))
        renewal-time (- (.toEpochMilli not-after)
                        (long (* lifetime *renewal-threshold*)))]
    (or
     ;; Emergency: override ARI if < 5% lifetime remains
     (<= remaining (long (* lifetime *emergency-override-ari-threshold*)))
     ;; ARI suggests renewal (with cutoff adjustment per RFC 9710)
     (ari-suggests-renewal? bundle now check-interval-ms)
     ;; Standard renewal window check
     (>= (.toEpochMilli ^Instant now) renewal-time))))

(defn emergency-renewal?
  "Check if certificate is dangerously close to expiration.

  Tiered thresholds:
  - `:critical` - 1/50 (2%) lifetime remaining OR fewer than 5 renewal check intervals
  - `:override-ari` - 1/20 (5%) lifetime remaining, overrides ARI guidance
  - `nil` - no emergency"
  [bundle now check-interval-ms]
  (let [not-after ^Instant (:not-after bundle)
        not-before ^Instant (:not-before bundle)
        lifetime (- (.toEpochMilli not-after) (.toEpochMilli not-before))
        remaining (- (.toEpochMilli not-after) (.toEpochMilli ^Instant now))
        intervals-remaining (/ (double remaining) check-interval-ms)]
    (cond
      ;; Critical: 1/50 lifetime OR fewer than 5 renewal check intervals
      (or (<= remaining (long (* lifetime *emergency-critical-threshold*)))
          (< intervals-remaining *emergency-min-intervals*))
      :critical

      ;; Warning: 1/20 lifetime remaining, override ARI
      (<= remaining (long (* lifetime *emergency-override-ari-threshold*)))
      :override-ari

      :else nil)))

(defn- ocsp-expiring-soon?
  "Check if OCSP staple is past its refresh threshold.

  Returns true if current time is past 50% of the validity window
  (from this-update to next-update).

  If the OCSP responder certificate expires before next-update,
  the effective validity period is shortened to the responder cert expiry."
  [staple now]
  (when-let [this-update (:this-update staple)]
    (when-let [next-update (:next-update staple)]
      (let [effective-end (if-let [resp-cert-end (:responder-cert-not-after staple)]
                            (if (.isBefore ^Instant resp-cert-end ^Instant next-update)
                              resp-cert-end
                              next-update)
                            next-update)
            validity-ms (- (.toEpochMilli ^Instant effective-end)
                           (.toEpochMilli ^Instant this-update))
            elapsed-ms (- (.toEpochMilli ^Instant now)
                          (.toEpochMilli ^Instant this-update))
            elapsed-fraction (/ (double elapsed-ms) validity-ms)]
        (>= elapsed-fraction *ocsp-refresh-threshold*)))))

(defn needs-ocsp-refresh?
  "Check if OCSP staple needs refresh.

  Returns true if:
  - OCSP is enabled in config AND
  - Certificate is not short-lived (>= 7 days) AND
  - Staple is nil OR past 50% of validity window

  Returns false if:
  - OCSP is disabled, OR
  - Certificate is short-lived (< 7 days lifetime)

  Short-lived certificates don't benefit from OCSP stapling because
  the certificate will expire before the OCSP response provides value.

  | key      | description                                              |
  |----------|----------------------------------------------------------|
  | `bundle` | Certificate bundle with optional `:ocsp-staple`          |
  | `config` | Configuration with `:ocsp` map containing `:enabled` key |
  | `now`    | Current instant                                          |"
  [bundle config now]
  (let [ocsp-enabled (get-in config [:ocsp :enabled] true)]
    (if (and ocsp-enabled
             (not (short-lived-cert? bundle)))
      (let [staple (:ocsp-staple bundle)]
        (or (nil? staple)
            (boolean (ocsp-expiring-soon? staple now))))
      false)))

(defn command-key
  "Generate a key for command deduplication.

  Returns a vector of [command-type domain] that uniquely identifies
  a command. Commands with the same key are considered duplicates
  and can be deduplicated by the job queue.

  | key   | description                                           |
  |-------|-------------------------------------------------------|
  | `cmd` | Command descriptor with `:command` and `:domain` keys |"
  [cmd]
  [(:command cmd) (:domain cmd)])

(def ^:private fast-commands
  "Commands that complete quickly."
  #{:fetch-ocsp :fetch-ari})

(defn fast-command?
  "Check if a command is fast.

  | key   | description                            |
  |-------|----------------------------------------|
  | `cmd` | Command descriptor with `:command` key |"
  [cmd]
  (boolean (fast-commands (:command cmd))))

;;; Error Classification

(def ^:private network-exception-types
  "Exception types that indicate network-level failures."
  #{java.net.ConnectException
    java.net.UnknownHostException
    java.net.SocketTimeoutException
    java.net.SocketException
    java.net.NoRouteToHostException
    java.net.http.HttpTimeoutException
    java.net.http.HttpConnectTimeoutException})

(defn classify-error
  "Classify an exception into an error category.

  Categories:
  - `:network-error` - connection failures, DNS issues, timeouts
  - `:rate-limited` - HTTP 429 responses
  - `:acme-error` - ACME protocol errors (4xx responses)
  - `:server-error` - server-side failures (5xx responses)
  - `:config-error` - configuration problems
  - `:storage-error` - I/O and storage failures
  - `:unknown` - unrecognized exceptions

  | key  | description           |
  |------|-----------------------|
  | `ex` | Exception to classify |"
  [ex]
  (let [ex-class (class ex)
        ex-data (when (instance? clojure.lang.IExceptionInfo ex)
                  (ex-data ex))
        status (:status ex-data)]
    (cond
      (network-exception-types ex-class)
      :network-error

      (= status 429)
      :rate-limited

      (and status (>= status 500) (< status 600))
      :server-error

      (and status (>= status 400) (< status 500))
      :acme-error

      (= :config-error (:type ex-data))
      :config-error

      (instance? java.io.IOException ex)
      :storage-error

      ;; Unknown
      :else
      :unknown)))

(def ^:private retryable-error-types
  "Error types that are worth retrying."
  #{:network-error :rate-limited :server-error :storage-error})

(defn retryable-error?
  "Check if an error type should be retried.

  Retryable errors:
  - `:network-error` - transient network issues
  - `:rate-limited` - should back off and retry
  - `:server-error` - server may recover
  - `:storage-error` - storage may become available

  Non-retryable errors:
  - `:acme-error` - client errors unlikely to succeed
  - `:config-error` - configuration must be fixed
  - `:unknown` - cannot determine if safe to retry"
  [error-type]
  (boolean (retryable-error-types error-type)))

;;; Event Creation

(defn event-for-result
  "Create an event from a command result.

  Event types by command and status:
  - `:obtain-certificate` success -> `:certificate-obtained`
  - `:renew-certificate` success -> `:certificate-renewed`
  - `:obtain-certificate` error -> `:certificate-failed`
  - `:renew-certificate` error -> `:certificate-failed`
  - `:fetch-ocsp` success -> `:ocsp-stapled`
  - `:fetch-ocsp` error -> `:ocsp-failed`

  | key      | description                                        |
  |----------|----------------------------------------------------|
  | `cmd`    | Command descriptor with `:command` and `:domain`   |
  | `result` | Result map with `:status` (`:success` or `:error`) |"
  [cmd result]
  (let [domain (:domain cmd)
        command (:command cmd)
        success? (= :success (:status result))
        now (Instant/now)]
    (cond
      ;; Certificate obtained successfully
      (and success? (= :obtain-certificate command))
      (let [bundle (:bundle result)]
        {:type :certificate-obtained
         :timestamp now
         :data {:domain domain
                :names (:names bundle)
                :not-after (:not-after bundle)
                :issuer-key (:issuer-key bundle)}})

      ;; Certificate renewed successfully
      (and success? (= :renew-certificate command))
      (let [bundle (:bundle result)]
        {:type :certificate-renewed
         :timestamp now
         :data {:domain domain
                :names (:names bundle)
                :not-after (:not-after bundle)
                :issuer-key (:issuer-key bundle)}})

      ;; Certificate obtain/renew failed
      (and (not success?) (#{:obtain-certificate :renew-certificate} command))
      (let [exception (:exception result)
            exception-class (some-> exception class .getName)
            error-data (some-> exception ex-data)]
        {:type :certificate-failed
         :timestamp now
         :data (cond-> {:domain domain
                        :error (:message result)
                        :operation command
                        :reason (:reason result)
                        :terminal? true}
                 (contains? result :attempts)
                 (assoc :attempts (:attempts result))

                 exception-class
                 (assoc :exception-class exception-class)

                 error-data
                 (assoc :error-data error-data))})

      ;; OCSP fetched successfully
      (and success? (= :fetch-ocsp command))
      {:type :ocsp-stapled
       :timestamp now
       :data {:domain domain
              :next-update (get-in result [:ocsp-response :next-update])}}

      ;; OCSP fetch failed
      (and (not success?) (= :fetch-ocsp command))
      {:type :ocsp-failed
       :timestamp now
       :data {:domain domain
              :error (:message result)}}

      ;; ARI fetched successfully
      (and success? (= :fetch-ari command))
      {:type :ari-fetched
       :timestamp now
       :data {:domain domain
              :selected-time (get-in result [:ari-data :selected-time])}}

      ;; ARI fetch failed
      (and (not success?) (= :fetch-ari command))
      {:type :ari-failed
       :timestamp now
       :data {:domain domain
              :error (:message result)}}

      ;; Default case
      :else
      {:type :unknown-event
       :timestamp now
       :data {:domain domain
              :command command
              :result result}})))

;;; Retry and Jitter

(def retry-intervals
  "Exponential backoff intervals for failed operations (in milliseconds).

  The pattern is front-loaded: aggressive early retries (1-2 min) catch
  transient failures quickly, then backs off through medium intervals
  (5-20 min) for rate-limiting or brief outages, then longer intervals
  (30 min - 1 hr) for issues requiring propagation or human intervention.
  Caps at 6 hours to avoid wasting resources during persistent outages.

  Repeated consecutive values control dwell time at each tier before
  escalating (e.g., three 10-minute intervals means 3 attempts at that
  tier before moving to 20 minutes)."
  [60000       ; 1 minute
   120000      ; 2 minutes
   120000      ; 2 minutes
   300000      ; 5 minutes  (elapsed: ~10 min)
   600000      ; 10 minutes
   600000      ; 10 minutes
   600000      ; 10 minutes
   1200000     ; 20 minutes (elapsed: ~1 hr)
   1200000     ; 20 minutes
   1200000     ; 20 minutes
   1200000     ; 20 minutes (elapsed: ~2 hr)
   1800000     ; 30 minutes
   1800000     ; 30 minutes (elapsed: ~3 hr)
   1800000     ; 30 minutes
   1800000     ; 30 minutes (elapsed: ~4 hr)
   1800000     ; 30 minutes
   1800000     ; 30 minutes (elapsed: ~5 hr)
   3600000     ; 1 hour     (elapsed: ~6 hr)
   3600000     ; 1 hour
   3600000     ; 1 hour     (elapsed: ~8 hr)
   7200000     ; 2 hours
   7200000     ; 2 hours    (elapsed: ~12 hr)
   10800000    ; 3 hours
   10800000    ; 3 hours    (elapsed: ~18 hr)
   21600000])  ; 6 hours
