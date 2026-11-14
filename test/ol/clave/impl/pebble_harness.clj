(ns ol.clave.impl.pebble-harness
  (:require
   [babashka.process :as p]
   [clojure.java.io :as io]
   [ol.clave.acme.challenge :as challenge]
   [ol.clave.acme.impl.http.impl :as http]
   [ol.clave.crypto.impl.json :as json]
   [ol.clave.specs :as specs])
  (:import
   [java.net ServerSocket]
   [java.net.http HttpClient HttpClient$Redirect]
   [java.security KeyStore]
   [java.time Duration]
   [javax.net.ssl SSLContext TrustManagerFactory]))

(def http-client-opts
  "Reusable Java [[java.net.http.HttpClient]] for Pebble tests.

  The historical var name deliberately avoids churn in pass-through test
  call sites."
  (let [password  (char-array "changeit")
        key-store (KeyStore/getInstance "PKCS12")]
    (with-open [input (io/input-stream "test/fixtures/pebble-truststore.p12")]
      (.load key-store input password))
    (let [trust-managers (doto (TrustManagerFactory/getInstance
                                (TrustManagerFactory/getDefaultAlgorithm))
                           (.init key-store))
          ssl-context    (doto (SSLContext/getInstance "TLS")
                           (.init nil (.getTrustManagers trust-managers) nil))]
      (-> (HttpClient/newBuilder)
          (.connectTimeout (Duration/ofSeconds 10))
          (.followRedirects HttpClient$Redirect/NORMAL)
          (.sslContext ssl-context)
          (.build)))))

(def default-pebble-config
  "Pebble's test configuration, read from test/fixtures/pebble-config.json.

  The fixture defines a single profile on purpose: Pebble picks a random
  profile for orders that do not request one, so a second profile would make
  certificate lifetimes nondeterministic."
  (json/read-str (slurp "test/fixtures/pebble-config.json")))

(defn- deep-merge
  "Recursively merges maps."
  [& maps]
  (letfn [(merge-entry [m [k v]]
            (if (and (map? (get m k)) (map? v))
              (assoc m k (deep-merge (get m k) v))
              (assoc m k v)))]
    (reduce (fn [m1 m2] (reduce merge-entry m1 m2))
            {}
            (remove nil? maps))))

(def ^:dynamic *pebble-ports*
  "Dynamic var holding current Pebble port configuration.

  Keys:
  - `:listen-port`      Pebble ACME API port (we connect here)
  - `:management-port`  Pebble management API port
  - `:http-port`        HTTP-01 challenge port (Pebble connects here to validate)
  - `:tls-port`         TLS-ALPN-01 challenge port (Pebble connects here to validate)
  - `:challenge-port`   Challenge test server management API port
  - `:dns-port`         Challenge test server DNS port"
  nil)

(defn allocate-pebble-ports
  "Allocates random available ports for Pebble.
  Opens all sockets simultaneously to guarantee unique ports."
  []
  (let [sockets (repeatedly 6 #(ServerSocket. 0))
        ports (mapv #(.getLocalPort ^ServerSocket %) sockets)]
    (run! #(.close ^ServerSocket %) sockets)
    (zipmap [:listen-port :management-port :http-port :tls-port :challenge-port :dns-port]
            ports)))

(defn uri
  "Returns the Pebble ACME URL using current `*pebble-ports*`.
  With no arguments, returns the directory URL.
  With a path argument, appends it to the base URL."
  ([]
   (uri "/dir"))
  ([path]
   (if-let [port (:listen-port *pebble-ports*)]
     (str "https://localhost:" port path)
     (throw (ex-info "Pebble ports not configured. Wrap test in pebble fixture."
                     {:var '*pebble-ports*})))))

(defn management-uri
  "Returns the Pebble management API URL using current `*pebble-ports*`."
  ([]
   (management-uri ""))
  ([path]
   (if-let [port (:management-port *pebble-ports*)]
     (str "https://localhost:" port path)
     (throw (ex-info "Pebble ports not configured. Wrap test in pebble fixture."
                     {:var '*pebble-ports*})))))

(defn challenge-uri
  "Returns the challenge test server URL using current `*pebble-ports*`."
  ([]
   (challenge-uri ""))
  ([path]
   (if-let [port (:challenge-port *pebble-ports*)]
     (str "http://localhost:" port path)
     (throw (ex-info "Pebble ports not configured. Wrap test in pebble fixture."
                     {:var '*pebble-ports*})))))

(defn generate-pebble-config
  "Generates a Pebble config with the specified ports.

  `ports` is a map with keys `:listen-port` `:management-port` `:http-port` `:tls-port`.
  `overrides` is an optional map to deep-merge into the config."
  ([ports] (generate-pebble-config ports nil))
  ([ports overrides]
   (let [base (-> default-pebble-config
                  (assoc-in [:pebble :listenAddress]
                            (str "0.0.0.0:" (:listen-port ports)))
                  (assoc-in [:pebble :managementListenAddress]
                            (str "0.0.0.0:" (:management-port ports)))
                  (assoc-in [:pebble :httpPort] (:http-port ports))
                  (assoc-in [:pebble :tlsPort] (:tls-port ports)))]
     (if overrides
       (deep-merge base overrides)
       base))))

(defn write-temp-config
  "Writes config to a temp file and returns the path.
  The file is marked for deletion on JVM exit."
  [config]
  (let [temp-file (java.io.File/createTempFile "pebble-config" ".json")
        path (.getAbsolutePath temp-file)]
    (.deleteOnExit temp-file)
    (spit path (json/write-str config))
    path))

(defn pebble-start
  "Starts the Pebble ACME test server in the background.
  Returns the process map."
  ([config-path env]
   (pebble-start config-path env {}))
  ([config-path env {:keys [use-dnsserver?]
                     :or {use-dnsserver? true}}]
   (let [command (cond-> ["pebble" "-config" config-path]
                   (and use-dnsserver? (:dns-port *pebble-ports*))
                   (conj "-dnsserver" (str "127.0.0.1:" (:dns-port *pebble-ports*))))]
     (p/process command
                (cond-> {:out :string
                         :err :out}
                  env (assoc :extra-env env))))))

(defn pebble-stop
  "Stops the Pebble ACME test server.
  Takes the process map returned by `pebble-start`."
  [proc]
  (p/destroy proc))

(defn throw-unless-ready
  "Throws when `ready?` is false.

  An exited `proc` contributes its exit code and output to the ex-data. A
  still-running `proc` is destroyed; its output is lost because destroying a
  process closes its pipes."
  [ready? proc process-name]
  (when-not ready?
    (let [exited? (not (p/alive? proc))]
      (when-not exited?
        (p/destroy proc))
      (throw (ex-info (str process-name " did not become ready")
                      (cond-> {:process process-name}
                        exited? (assoc :exit (:exit @proc)
                                       :output (:out @proc))))))))

(defn challtestsrv-post
  "POST JSON payload to the challenge test server management API."
  [path payload]
  (http/request {:client http-client-opts
                 :uri (str (challenge-uri) path)
                 :method :post
                 :headers {"content-type" "application/json"}
                 :body (json/write-str payload)}))

(defn wait-for-challtestsrv
  "Wait until the challenge test server responds.

  Options:
  - `:timeout-ms` total wait time (default 5000).
  - `:interval-ms` delay between attempts (default 50)."
  ([]
   (wait-for-challtestsrv nil))
  ([{:keys [timeout-ms interval-ms]
     :or {timeout-ms 5000
          interval-ms 50}}]
   (let [deadline (+ (System/currentTimeMillis) timeout-ms)]
     (loop []
       (let [resp (try
                    (challtestsrv-post "/add-http01" {:token "ready" :content "ready"})
                    (catch Exception _ nil))]
         (cond
           (and resp (<= 200 (:status resp) 299))
           (do
             (challtestsrv-post "/del-http01" {:token "ready"})
             true)
           (>= (System/currentTimeMillis) deadline) false
           :else (do
                   (Thread/sleep interval-ms)
                   (recur))))))))

(defn challtestsrv-start
  "Starts the Pebble challenge test server and waits until it responds.
  Uses ports from `*pebble-ports*`. Throws with the server output if it
  does not become ready."
  []
  (let [proc (p/process ["pebble-challtestsrv"
                         "-management" (str ":" (:challenge-port *pebble-ports*))
                         "-dnsserver" (str ":" (:dns-port *pebble-ports*))
                         "-doh" ""
                         "-http01" (str ":" (:http-port *pebble-ports*))
                         "-https01" ""
                         "-tlsalpn01" (str ":" (:tls-port *pebble-ports*))]
                        {:out :string
                         :err :out})]
    (throw-unless-ready (wait-for-challtestsrv) proc "pebble-challtestsrv")
    proc))

(defn challtestsrv-stop
  "Stops the Pebble challenge test server."
  [proc]
  (p/destroy proc))

(defn challtestsrv-add-http01
  "Add a HTTP-01 challenge response to the test server."
  [token content]
  (challtestsrv-post "/add-http01" {:token token :content content}))

(defn challtestsrv-del-http01
  "Remove a HTTP-01 challenge response from the test server."
  [token]
  (challtestsrv-post "/del-http01" {:token token}))

(def http01-solver
  "HTTP-01 solver that serves key authorizations from the challenge test server."
  {:present (fn [_lease chall account-key]
              (let [token (::specs/token chall)]
                (challtestsrv-add-http01 token (challenge/key-authorization chall account-key))
                {:token token}))
   :cleanup (fn [_lease _chall state]
              (challtestsrv-del-http01 (:token state))
              nil)})

(defn challtestsrv-set-txt
  "Set a DNS TXT record for DNS-01 challenges."
  [host value]
  (challtestsrv-post "/set-txt" {:host host :value value}))

(defn challtestsrv-clear-txt
  "Clear a DNS TXT record."
  [host]
  (challtestsrv-post "/clear-txt" {:host host}))

(defn challtestsrv-add-tlsalpn01
  "Add a TLS-ALPN-01 challenge certificate to the test server."
  [host key-authorization]
  (challtestsrv-post "/add-tlsalpn01" {:host host :content key-authorization}))

(defn challtestsrv-del-tlsalpn01
  "Remove a TLS-ALPN-01 challenge certificate from the test server."
  [host]
  (challtestsrv-post "/del-tlsalpn01" {:host host}))

(defn set-renewal-info
  "Override Pebble's ARI response for the certificate in `cert-pem`.
  `ari-response` is a map encoded as the RenewalInfo JSON body."
  [cert-pem ari-response]
  (http/request {:client http-client-opts
                 :uri (management-uri "/set-renewal-info/")
                 :method :post
                 :headers {"content-type" "application/json"}
                 :body (json/write-str {:Certificate cert-pem
                                        :ARIResponse (json/write-str ari-response)})}))

(defn wait-for-pebble
  "Wait until Pebble responds to the directory endpoint.

  Options:
  - `:timeout-ms` total wait time (default 5000).
  - `:interval-ms` delay between attempts (default 50)."
  ([]
   (wait-for-pebble nil))
  ([{:keys [timeout-ms interval-ms]
     :or {timeout-ms 5000
          interval-ms 50}}]
   (let [url (uri "/dir")
         deadline (+ (System/currentTimeMillis) timeout-ms)]
     (loop []
       (let [resp (try
                    (http/request {:client http-client-opts
                                   :uri url
                                   :method :get})
                    (catch Exception _ nil))]
         (cond
           (and resp (<= 200 (:status resp) 299)) true
           (>= (System/currentTimeMillis) deadline) false
           :else (do
                   (Thread/sleep interval-ms)
                   (recur))))))))

(defn with-pebble
  "Runs `f` with a Pebble instance.
  Allocates random ports, binds `*pebble-ports*`, starts Pebble, and cleans up.

  Options:
  - `:env`              Environment variables for the Pebble process
  - `:config-overrides` Map to deep-merge into the Pebble config
  - `:with-challtestsrv` When true, also starts the challenge test server"
  ([f] (with-pebble {} f))
  ([{:keys [env config-overrides with-challtestsrv]} f]
   (let [ports (allocate-pebble-ports)
         config (generate-pebble-config ports config-overrides)
         config-path (write-temp-config config)]
     (binding [*pebble-ports* ports]
       (let [chall-proc (when with-challtestsrv
                          (challtestsrv-start))]
         (try
           (let [pebble-proc (pebble-start config-path env {:use-dnsserver? with-challtestsrv})]
             (try
               (throw-unless-ready (wait-for-pebble) pebble-proc "pebble")
               (f)
               (finally
                 (pebble-stop pebble-proc))))
           (finally
             (when chall-proc
               (challtestsrv-stop chall-proc)))))))))

(defn pebble-fixture
  "Test fixture for starting and stopping Pebble ACME test server.
  Allocates random ports and binds `*pebble-ports*`."
  [f]
  (with-pebble f))

(defn pebble-challenge-fixture
  "Test fixture for starting Pebble plus the challenge test server.
  Allocates random ports and binds `*pebble-ports*`."
  [f]
  (with-pebble {:env {"PEBBLE_VA_NOSLEEP" "1"}
                :with-challtestsrv true}
    f))

(defn pebble-alternate-roots-fixture
  "Test fixture for starting Pebble with alternate roots enabled plus challenge server.
  Allocates random ports and binds `*pebble-ports*`."
  [f]
  (with-pebble {:env {"PEBBLE_VA_NOSLEEP" "1"
                      "PEBBLE_ALTERNATE_ROOTS" "1"}
                :with-challtestsrv true}
    f))
