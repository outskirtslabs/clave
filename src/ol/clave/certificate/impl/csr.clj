(ns ol.clave.certificate.impl.csr
  "Pure Clojure PKCS#10 CSR generation with no external dependencies.

  Supports RSA (2048, 3072, 4096), ECDSA (P-256, P-384), and Ed25519.
  Automatically handles IDNA conversion for internationalized domains.
  Validates and normalizes Subject Alternative Names.

  No other extensions or key types are supported.

  If you need more features then you will need to use external tools to provide your own CSR."
  (:require
   [clojure.string :as str]
   [ol.clave.certificate.impl.x509 :as x509]
   [ol.clave.crypto.impl.core :as crypto]
   [ol.clave.crypto.impl.der :as der]
   [ol.clave.crypto.impl.parse-ip :as parse-ip]
   [ol.clave.errors :as errors])
  (:import
   [java.net InetAddress]
   [java.nio.charset StandardCharsets]
   [java.security KeyPair PublicKey Signature]
   [java.security.interfaces ECPublicKey RSAPublicKey]))

(set! *warn-on-reflection* true)

(defn- der-null
  "Encode DER NULL."
  []
  (byte-array [0x05 0x00]))

(defn- der-ia5-string-content
  "Return raw IA5String content bytes (no tag/length)."
  [s]
  (.getBytes ^String s StandardCharsets/US_ASCII))

;;; Subject DN Encoding

(def ^:private oid-dn
  "DN attribute OID mappings."
  {"CN" "2.5.4.3"
   "C" "2.5.4.6"
   "L" "2.5.4.7"
   "ST" "2.5.4.8"
   "O" "2.5.4.10"
   "OU" "2.5.4.11"})

(defn- encode-name
  "Encode X.500 Name (DN) as DER SEQUENCE OF RDN.

  Input: vector of [key value] pairs, e.g., [[:CN \"example.com\"] [:O \"Acme\"]]
  Output: DER-encoded Name"
  [dn-vec]
  (let [rdns (for [[attr value] dn-vec
                   :let [attr-str (str/upper-case (name attr))
                         oid (get oid-dn attr-str)]]
               (do
                 (when-not oid
                   (throw (ex-info "Unknown DN attribute" {:attribute attr-str})))
                 (let [atv (der/der-sequence (der/der-oid oid) (der/der-utf8-string value))]
                   (der/der-set atv))))]
    (apply der/der-sequence rdns)))

;;; SAN Validation & Normalization

(defn- validate-wildcard
  "Validate wildcard placement (RFC 6125 6.4.3): at most one `*`, and only as
  the entire first label."
  [dns-name]
  (cond
    (< 1 (count (filter #{\*} dns-name)))
    (throw (errors/ex errors/invalid-san
                      "Multiple wildcards not allowed"
                      {::errors/san dns-name}))

    (and (str/includes? dns-name "*") (not (str/starts-with? dns-name "*.")))
    (throw (errors/ex errors/invalid-san
                      "Wildcard must be first label with dot separator"
                      {::errors/san dns-name}))))

(defn- validate-dns-name
  "Validate an IDNA-encoded DNS name against the rules IDNA does not enforce.

  IDNA ToASCII with STD3 rules (RFC 3490 4.1, steps 3 and 8) already rejects
  non-LDH characters, leading or trailing hyphens, and labels outside 1 to 63
  octets. This adds:

  - a non-empty name without a root label (Baseline Requirements, dNSName)
  - at most 253 octets (RFC 1035 2.3.4)
  - no `--` in positions 3 and 4 except in `xn--` labels (RFC 5890 2.3.1)
  - a top-level label that is not all digits (RFC 1123 2.1)"
  [ascii]
  (let [labels (str/split ascii #"\." -1)
        fail   #(throw (errors/ex errors/invalid-san % {::errors/san ascii}))]
    (cond
      (str/blank? ascii)                           (fail "Empty DNS name")
      (str/ends-with? ascii ".")                   (fail "DNS name cannot end with a dot")
      (< 253 (count ascii))                        (fail "DNS name too long (max 253 octets)")
      (some #(re-matches #"(?!xn--)..--.*" %) labels) (fail "Reserved DNS label: \"--\" in positions 3 and 4")
      (re-matches #"[0-9]+" (last labels))         (fail "Top-level DNS label cannot be all digits"))))

(defn- normalize-dns-san
  "Normalize and validate a DNS SAN.

  Trims, lowercases and strips one trailing dot, checks wildcard placement,
  IDNA-encodes the name without its `*.` prefix, then validates the encoded
  name, prefix included, with [[validate-dns-name]]."
  [dns-value]
  (let [dns-name  (-> dns-value str/trim str/lower-case (str/replace #"\.$" ""))
        _         (validate-wildcard dns-name)
        wildcard? (str/starts-with? dns-name "*.")
        ascii     (cond->> (x509/idna-encode (cond-> dns-name wildcard? (subs 2)))
                    wildcard? (str "*."))]
    (validate-dns-name ascii)
    ascii))

(defn- normalize-ip-san
  "Normalize an IP address to InetAddress textual form."
  [ip-str]
  (try
    (let [addr (InetAddress/getByName ip-str)]
      (.getHostAddress addr))
    (catch Exception e
      (throw (errors/ex errors/invalid-ip
                        (str "Invalid IP address: " ip-str)
                        {::errors/ip ip-str
                         ::errors/cause (.getMessage e)})))))

(defn- parse-san
  "Parse a SAN string to determine if it's DNS or IP.

  Uses ol.clave.impl.parse-ip/ip-string->bytes for auto-detection:
  - If parse succeeds → IP SAN (IPv4 or IPv6)
  - If parse fails → DNS SAN (domain name)

  Note: ip-string->bytes returns [bytes scope-id] or nil. An IPv6 scope zone
  (RFC 4007) is rejected: an iPAddress SAN holds only the address octets, so the
  zone would be silently dropped."
  [san-str]
  (if-let [ip-result (parse-ip/ip-string->bytes san-str)]
    (let [[ip-bytes scope-id] ip-result]
      (when scope-id
        (throw (errors/ex errors/invalid-ip
                          "IP SANs cannot carry a scope zone"
                          {::errors/ip san-str})))
      {:type :ip
       :value (normalize-ip-san san-str)
       :bytes ip-bytes})
    {:type :dns
     :value (normalize-dns-san san-str)}))

(defn- normalize-sans
  "Normalize and deduplicate SANs.

  - DNS: lowercase, IDNA encode, validate (see [[normalize-dns-san]])
  - IP: parse and normalize (IPv6 canonical form)
  - Deduplicate: same type and normalized value, keeping the first

  Deduplication ignores `:bytes`: byte arrays compare by identity, so equal
  IP SANs would never compare equal."
  [san-strings]
  (first
   (reduce (fn [[sans seen :as acc] san]
             (let [k [(:type san) (:value san)]]
               (if (contains? seen k)
                 acc
                 [(conj sans san) (conj seen k)])))
           [[] #{}]
           (map parse-san san-strings))))

;;; GeneralName Encoding

(defn- encode-general-name
  "Encode a single GeneralName."
  [{:keys [type value bytes]}]
  (case type
    :dns (der/der-context-specific-primitive 2 (der-ia5-string-content value))
    :ip (der/der-context-specific-primitive 7 bytes)))

(defn- encode-general-names
  "Encode GeneralNames SEQUENCE."
  [sans]
  (apply der/der-sequence (map encode-general-name sans)))

;;; Attributes / Extensions

(defn- build-tls-feature-extension
  "Build TLS Feature extension for OCSP must-staple.

  OID: 1.3.6.1.5.5.7.1.24
  Value: SEQUENCE containing INTEGER 5 (status_request)"
  []
  (let [;; TLS Feature extension value: SEQUENCE { INTEGER 5 }
        feature-value (der/der-sequence (der/der-integer 5))
        ext-value (der/der-octet-string feature-value)]
    ;; Extension: OID + OCTET STRING value (non-critical by default)
    (der/der-sequence (der/der-oid "1.3.6.1.5.5.7.1.24") ext-value)))

(defn- build-attributes
  "Build attributes [0] IMPLICIT SET OF Attribute.

  Includes extensionRequest with subjectAltName extension.
  Optionally includes TLS Feature extension for OCSP must-staple.

  Note: sans cannot be empty (enforced by create-csr)."
  [sans san-critical must-staple]
  (let [general-names (encode-general-names sans)
        san-ext-value (der/der-octet-string general-names)
        ext-fields (if san-critical
                     [(der/der-oid "2.5.29.17")
                      (der/der-boolean true)
                      san-ext-value]
                     [(der/der-oid "2.5.29.17")
                      san-ext-value])
        san-extension (apply der/der-sequence ext-fields)
        ;; Build extensions sequence, optionally including TLS Feature
        all-extensions (if must-staple
                         [san-extension (build-tls-feature-extension)]
                         [san-extension])
        extensions (apply der/der-sequence all-extensions)
        attribute (der/der-sequence
                   (der/der-oid "1.2.840.113549.1.9.14")
                   (der/der-set extensions))
        content (apply der/concat-bytes [attribute])]
    (der/der-context-specific-constructed-implicit 0 content)))

;;; Algorithm Selection

(defn- ec-key-bits
  "Get EC key size in bits."
  [pub-key]
  (if (instance? ECPublicKey pub-key)
    (-> ^ECPublicKey pub-key
        (.getParams)
        (.getCurve)
        (.getField)
        (.getFieldSize))
    256))

(defn- rsa-key-bits
  "Get RSA key size in bits."
  [pub-key]
  (if (instance? RSAPublicKey pub-key)
    (.bitLength (.getModulus ^RSAPublicKey pub-key))
    2048))

(defn- pick-signature-algorithm
  "Select signature algorithm and OID based on public key type.

  Returns {:jca-name String :algorithm-identifier bytes}"
  [^PublicKey pub-key]
  (let [algo (.getAlgorithm pub-key)]
    (cond
      ;; Ed25519
      (or (= "EdDSA" algo) (= "Ed25519" algo))
      {:jca-name "Ed25519"
       :algorithm-identifier (der/der-sequence (der/der-oid "1.3.101.112"))}

      ;; ECDSA
      (or (= "EC" algo) (= "ECDSA" algo))
      (let [bits (ec-key-bits pub-key)]
        (if (> bits 256)
          {:jca-name "SHA384withECDSA"
           :algorithm-identifier (der/der-sequence (der/der-oid "1.2.840.10045.4.3.3"))}
          {:jca-name "SHA256withECDSA"
           :algorithm-identifier (der/der-sequence (der/der-oid "1.2.840.10045.4.3.2"))}))

      ;; RSA
      (= "RSA" algo)
      {:jca-name "SHA256withRSA"
       :algorithm-identifier (der/der-sequence (der/der-oid "1.2.840.113549.1.1.11") (der-null))}

      :else
      (throw (errors/ex errors/unsupported-key
                        (str "Unsupported key algorithm: " algo)
                        {::errors/algorithm algo})))))

(defn- detect-algorithm
  "Detect algorithm details from keypair.

  Returns keyword: :rsa-2048, :rsa-3072, :rsa-4096, :ec-p256, :ec-p384, :ed25519"
  [^KeyPair keypair]
  (let [pub (.getPublic keypair)
        algo (.getAlgorithm pub)]
    (cond
      (or (= "EdDSA" algo) (= "Ed25519" algo))
      :ed25519

      (or (= "EC" algo) (= "ECDSA" algo))
      (let [bits (ec-key-bits pub)]
        (if (> bits 256) :ec-p384 :ec-p256))

      (= "RSA" algo)
      (let [bits (rsa-key-bits pub)]
        (cond
          (>= bits 4096) :rsa-4096
          (>= bits 3072) :rsa-3072
          :else :rsa-2048))

      :else
      (throw (errors/ex errors/unsupported-key
                        (str "Unknown algorithm: " algo)
                        {::errors/algorithm algo})))))

;;; Public API

(defn create-csr
  "See [[ol.clave.certificate/csr]]"
  [^KeyPair key-pair sans & [opts]]
  (when (empty? sans)
    (throw (errors/ex errors/invalid-san
                      "SANs cannot be empty"
                      {::errors/sans sans})))
  (let [opts (or opts {})
        use-cn? (get opts :use-cn? false)
        must-staple (get opts :must-staple false)
        normalized-sans (normalize-sans sans)

        ;; Build subject DN (empty or CN from first DNS SAN, skipping IPs)
        subject (if use-cn?
                  (if-let [first-dns-san (first (filter #(= :dns (:type %)) normalized-sans))]
                    (encode-name [[:CN (:value first-dns-san)]])
                    ;; No DNS SANs found, use empty subject
                    (encode-name []))
                  (encode-name []))

        ;; Get public key info
        pub-key (.getPublic key-pair)
        spki (.getEncoded pub-key)

        ;; Build attributes with SANs (always non-critical per rfc)
        ;; Include TLS Feature extension if must-staple is requested
        attributes (build-attributes normalized-sans false must-staple)

        ;; Build CertificationRequestInfo
        version (der/der-integer 0)
        cri (der/der-sequence version subject spki attributes)

        ;; Pick signature algorithm
        alg-info (pick-signature-algorithm pub-key)
        sig-alg (:algorithm-identifier alg-info)

        ;; Sign the CRI
        sig (doto (Signature/getInstance (:jca-name alg-info))
              (.initSign (.getPrivate key-pair))
              (.update cri))
        sig-bytes (.sign sig)
        signature-bit-string (der/der-bit-string sig-bytes)

        ;; Assemble final CSR
        csr-der (der/der-sequence cri sig-alg signature-bit-string)

        ;; Generate PEM
        csr-pem (crypto/pem-encode "CERTIFICATE REQUEST" csr-der)

        ;; Generate Base64URL
        csr-b64url (crypto/base64url-encode csr-der)

        ;; Detect algorithm
        algorithm (detect-algorithm key-pair)]

    {:csr-pem csr-pem
     :csr-der csr-der
     :csr-b64url csr-b64url
     :algorithm algorithm
     :details {:jca-name (:jca-name alg-info)
               :sans normalized-sans}}))
