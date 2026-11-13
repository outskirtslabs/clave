(ns ol.clave.impl.csr-test
  "Comprehensive test suite for PKCS#10 CSR generation."
  (:require
   [charred.api :as json]
   [clojure.java.shell :as shell]
   [clojure.string :as str]
   [clojure.test :refer [are deftest is testing]]
   [ol.clave.certificate.impl.csr :as csr]
   [ol.clave.certificate.impl.keygen :as kg]
   [ol.clave.crypto.impl.der :as der]
   [ol.clave.errors :as errors])
  (:import
   [java.net InetAddress]
   [java.security KeyPairGenerator PublicKey]
   [java.util Base64]
   [org.bouncycastle.asn1 ASN1OctetString]
   [org.bouncycastle.asn1.pkcs PKCSObjectIdentifiers]
   [org.bouncycastle.asn1.x509
    Extension
    Extensions
    GeneralName
    GeneralNames]
   [org.bouncycastle.operator.jcajce JcaContentVerifierProviderBuilder]
   [org.bouncycastle.pkcs PKCS10CertificationRequest]))

;; -------------------------
;; Test Helpers
;; -------------------------

(def key-pair
  "Shared key pair for tests that do not depend on the key type."
  (kg/generate :p256))

(defn rsa-key-pair
  "Generates an RSA key pair of `bits`, for sizes keygen does not offer."
  [bits]
  (.generateKeyPair (doto (KeyPairGenerator/getInstance "RSA")
                      (.initialize (int bits)))))

;; -------------------------
;; CFSSL Verification Helpers
;; -------------------------

(defn cfssl-summary
  "Parses `csr-pem` with `cfssl certinfo` and returns the fields under test.

  cfssl uses Go's crypto/x509, an independent parser. `:signature-algorithm`
  is Go's x509.SignatureAlgorithm number: 4 SHA256-RSA, 10 ECDSA-SHA256,
  11 ECDSA-SHA384, 16 Ed25519. Throws when cfssl is missing or fails."
  [csr-pem]
  (let [{:keys [exit out err]} (shell/sh "cfssl" "certinfo" "-csr" "-" :in csr-pem)]
    (when-not (zero? exit)
      (throw (ex-info "cfssl certinfo failed" {:exit exit :err err})))
    (let [info (json/read-json out :key-fn keyword)]
      {:subject-cn          (get-in info [:Subject :CommonName])
       :dns                 (:DNSNames info)
       :ip                  (:IPAddresses info)
       :signature-algorithm (:SignatureAlgorithm info)})))

;; -------------------------
;; BouncyCastle Helpers
;; -------------------------

(defn bc-parse-csr
  "Parse CSR DER bytes using BouncyCastle.

  Returns PKCS10CertificationRequest object."
  [csr-der]
  (PKCS10CertificationRequest. csr-der))

(defn bc-get-sans
  "Extract all SANs from a BouncyCastle PKCS10CertificationRequest.

  Returns a vector of {:type :dns/:ip :value string} maps. IP values use
  InetAddress formatting, as `:details :sans` does."
  [^PKCS10CertificationRequest csr]
  (let [attr  (first (.getAttributes csr PKCSObjectIdentifiers/pkcs_9_at_extensionRequest))
        exts  (Extensions/getInstance (.getObjectAt (.getAttrValues attr) 0))
        names (.getNames (GeneralNames/fromExtensions exts Extension/subjectAlternativeName))]
    (mapv (fn [^GeneralName gn]
            (condp = (.getTagNo gn)
              GeneralName/dNSName
              {:type :dns :value (str (.getName gn))}

              GeneralName/iPAddress
              {:type  :ip
               :value (.getHostAddress
                       (InetAddress/getByAddress
                        (.getOctets (ASN1OctetString/getInstance (.getName gn)))))}))
          names)))

(defn bc-get-signature-algorithm-oid
  "Extract signature algorithm OID from BouncyCastle PKCS10CertificationRequest.

  Returns OID as string, e.g., '1.2.840.113549.1.1.11' for SHA256withRSA."
  [^PKCS10CertificationRequest csr]
  (-> csr
      (.getSignatureAlgorithm)
      (.getAlgorithm)
      (.getId)))

(defn bc-signature-valid?
  "Verifies the CSR's self-signature against `public-key` with BouncyCastle."
  [^PKCS10CertificationRequest csr public-key]
  (.isSignatureValid csr (.build (JcaContentVerifierProviderBuilder.) ^PublicKey public-key)))

;; -------------------------
;; DER Encoding Primitives Tests
;; -------------------------

(deftest test-der-sequence
  (testing "Empty sequence"
    (let [result (der/der-sequence)]
      (is (= [0x30 0x00] (vec result)))))

  (testing "Sequence with content"
    (let [result (der/der-sequence (der/der-integer 0))]
      (is (= 0x30 (aget result 0)))
      (is (= 3 (aget result 1))))) ; length of INTEGER 0

  (testing "Nested sequences"
    (let [inner (der/der-sequence (der/der-integer 1))
          outer (der/der-sequence inner (byte-array [0x05 0x00]))]
      (is (= 0x30 (aget outer 0))))))

(deftest test-der-integer
  (testing "Zero"
    (let [result (der/der-integer 0)]
      (is (= [0x02 0x01 0x00] (vec result)))))

  (testing "Positive integer"
    (let [result (der/der-integer 127)]
      (is (= 0x02 (aget result 0)))
      (is (pos? (aget result 1))))))

(deftest test-der-oid
  (testing "Common OIDs"
    ;; CN attribute
    (let [result (der/der-oid "2.5.4.3")]
      (is (= 0x06 (aget result 0))))

    ;; SHA256withRSA
    (let [result (der/der-oid "1.2.840.113549.1.1.11")]
      (is (= 0x06 (aget result 0)))))

  (testing "Invalid OID"
    (is (thrown? Exception (der/der-oid "1")))))

(deftest test-der-utf8-string
  (testing "ASCII strings"
    (let [result (der/der-utf8-string "example.com")]
      (is (= 0x0C (aget result 0)))))

  (testing "Unicode strings"
    (let [result (der/der-utf8-string "münchen")]
      (is (= 0x0C (aget result 0)))
      (is (> (alength result) (+ 2 (count "münchen")))))))

(deftest test-der-bit-string
  (testing "BIT STRING encoding"
    (let [data (byte-array [0x01 0x02 0x03])
          result (der/der-bit-string data)]
      (is (= 0x03 (aget result 0))) ; BIT STRING tag
      (is (= 0x00 (aget result 2))))))

(deftest test-der-set-sorting
  (testing "DER SET sorts elements lexicographically"
    ;; Create three different elements with different first bytes
    ;; After sorting: 0x02 (INTEGER) < 0x05 (NULL) < 0x0C (UTF8String)
    (let [int-elem (der/der-integer 1) ; starts with 0x02
          null-elem (byte-array [0x05 0x00]) ; starts with 0x05
          str-elem (der/der-utf8-string "a") ; starts with 0x0C

          ;; Pass in reverse order to verify sorting
          result (der/der-set str-elem null-elem int-elem)]

      (is (= 0x31 (aget result 0)) "Should be SET tag")

      ;; After tag and length, content should be sorted:
      ;; INTEGER (0x02), NULL (0x05), UTF8String (0x0C)
      (let [content-start 2 ; skip tag and length byte
            first-elem-tag (aget result content-start)
            second-elem-offset (+ content-start (alength int-elem))
            second-elem-tag (aget result second-elem-offset)
            third-elem-offset (+ second-elem-offset (alength null-elem))
            third-elem-tag (aget result third-elem-offset)]

        (is (= 0x02 first-elem-tag) "First should be INTEGER")
        (is (= 0x05 second-elem-tag) "Second should be NULL")
        (is (= 0x0C third-elem-tag) "Third should be UTF8String"))))

  (testing "Single element SET (no sorting needed)"
    (let [result (der/der-set (der/der-integer 42))]
      (is (= 0x31 (aget result 0)))
      (is (= 0x02 (aget result 2))))) ; INTEGER tag after SET header

  (testing "Empty SET"
    (let [result (der/der-set)]
      (is (= [0x31 0x00] (vec result)))))) ; unused bits

;; -------------------------
;; Key Type Tests
;; -------------------------

(defn key-type-facts
  "Creates a CSR for `key-pair` and returns what the key type determines."
  [key-pair]
  (let [result (csr/create-csr key-pair ["example.com"])
        bc-csr (bc-parse-csr (:csr-der result))]
    {:algorithm        (:algorithm result)
     :signature-oid    (bc-get-signature-algorithm-oid bc-csr)
     :signature-valid? (bc-signature-valid? bc-csr (.getPublic key-pair))}))

(deftest key-type-test
  (are [key-pair algorithm signature-oid]
       (= {:algorithm        algorithm
           :signature-oid    signature-oid
           :signature-valid? true}
          (key-type-facts key-pair))
    (kg/generate :rsa2048) :rsa-2048 "1.2.840.113549.1.1.11"
    (rsa-key-pair 3072)    :rsa-3072 "1.2.840.113549.1.1.11"
    (kg/generate :rsa4096) :rsa-4096 "1.2.840.113549.1.1.11"
    (kg/generate :p256)    :ec-p256  "1.2.840.10045.4.3.2"
    (kg/generate :p384)    :ec-p384  "1.2.840.10045.4.3.3"
    (kg/generate :ed25519) :ed25519  "1.3.101.112"))

;; -------------------------
;; Subject DN Tests
;; -------------------------

(defn csr-subject
  "Creates a CSR and returns its subject DN as BouncyCastle renders it."
  [sans opts]
  (str (.getSubject (bc-parse-csr (:csr-der (csr/create-csr key-pair sans opts))))))

(deftest subject-test
  (are [sans opts subject] (= subject (csr-subject sans opts))
    ["example.com" "www.example.com"] {}                ""
    ["example.com" "www.example.com"] {:use-cn? false}  ""
    ["example.com" "www.example.com"] {:use-cn? true}   "CN=example.com"
    ["*.example.com" "example.com"]   {:use-cn? true}   "CN=*.example.com"
    ["192.0.2.1" "example.com"]       {:use-cn? true}   "CN=example.com"
    ["192.0.2.1" "2001:db8::1"]       {:use-cn? true}   ""))

;; -------------------------
;; SAN Tests
;; -------------------------

(defn rejection
  "Returns [error-type message] for the error `create-csr` throws for `sans`,
  or nil when it accepts them."
  [sans]
  (try
    (csr/create-csr key-pair sans)
    nil
    (catch clojure.lang.ExceptionInfo e
      [(:type (ex-data e)) (ex-message e)])))

(deftest san-rejection-test
  (are [sans error] (= error (rejection sans))
    []                   [::errors/invalid-san "SANs cannot be empty"]
    ["*.*.example.com"]  [::errors/invalid-san "Multiple wildcards not allowed"]
    ["*.ex*ample.com"]   [::errors/invalid-san "Multiple wildcards not allowed"]
    ["*example.com"]     [::errors/invalid-san "Wildcard must be first label with dot separator"]
    ["foo*.example.com"] [::errors/invalid-san "Wildcard must be first label with dot separator"]
    ["example.*.com"]    [::errors/invalid-san "Wildcard must be first label with dot separator"]
    ["example..com"]     [::errors/invalid-idna "Invalid IDNA domain: example..com"]
    ["exa_mple.com"]     [::errors/invalid-idna "Invalid IDNA domain: exa_mple.com"]
    ["-example.com"]     [::errors/invalid-idna "Invalid IDNA domain: -example.com"]))

(defn csr-sans
  "Creates a CSR for `sans` and returns its SANs as [type value] pairs, both
  from `:details` and as decoded from the encoded CSR."
  [sans]
  (let [result (csr/create-csr key-pair sans)]
    {:details (mapv (juxt :type :value) (get-in result [:details :sans]))
     :encoded (mapv (juxt :type :value) (bc-get-sans (bc-parse-csr (:csr-der result))))}))

(deftest san-normalization-test
  (are [sans expected] (= {:details expected :encoded expected} (csr-sans sans))
    ["example.com"]                          [[:dns "example.com"]]
    ["sub.example.com"]                      [[:dns "sub.example.com"]]
    ["*.example.com"]                        [[:dns "*.example.com"]]
    ["*.api.example.com"]                    [[:dns "*.api.example.com"]]
    ["Example.COM"]                          [[:dns "example.com"]]
    ["example.com."]                         [[:dns "example.com"]]
    ["münchen.example" "www.münchen.example"] [[:dns "xn--mnchen-3ya.example"]
                                               [:dns "www.xn--mnchen-3ya.example"]]
    ["münchen.example.com"]                  [[:dns "xn--mnchen-3ya.example.com"]]
    ["café.example"]                         [[:dns "xn--caf-dma.example"]]
    ["xn--mnchen-3ya.example"]               [[:dns "xn--mnchen-3ya.example"]]
    ["192.0.2.1"]                            [[:ip "192.0.2.1"]]
    ["2001:db8::1"]                          [[:ip "2001:db8:0:0:0:0:0:1"]]
    ["example.com" "192.0.2.1" "2001:db8::1"] [[:dns "example.com"]
                                               [:ip "192.0.2.1"]
                                               [:ip "2001:db8:0:0:0:0:0:1"]]))

(deftest san-deduplication-test
  (are [sans expected] (= {:details expected :encoded expected} (csr-sans sans))
    ["example.com" "EXAMPLE.COM" "Example.Com" "www.example.com"]
    [[:dns "example.com"] [:dns "www.example.com"]]

    ["example.com" "example.com." "EXAMPLE.COM."]
    [[:dns "example.com"]]

    ["münchen.example" "MÜNCHEN.EXAMPLE"]
    [[:dns "xn--mnchen-3ya.example"]]

    ["192.0.2.1" "example.com" "192.0.2.1" "2001:db8::1" "2001:DB8:0:0::1"]
    [[:ip "192.0.2.1"] [:dns "example.com"] [:ip "2001:db8:0:0:0:0:0:1"]]))

;; -------------------------
;; Output Encoding Tests
;; -------------------------

(deftest output-encoding-test
  (let [{:keys [csr-der csr-b64url csr-pem]} (csr/create-csr key-pair ["example.com"])]
    (testing "base64url is unpadded, URL-safe, and decodes to the DER"
      (is (re-matches #"[A-Za-z0-9_-]+" csr-b64url))
      (is (= (seq csr-der) (seq (.decode (Base64/getUrlDecoder) ^String csr-b64url)))))

    (testing "PEM is armoured and its body decodes to the DER"
      (let [[begin & more] (str/split-lines csr-pem)
            end            (last more)
            body           (butlast more)]
        (is (= "-----BEGIN CERTIFICATE REQUEST-----" begin))
        (is (= "-----END CERTIFICATE REQUEST-----" end))
        (is (str/ends-with? csr-pem "\n"))
        (is (= (seq csr-der) (seq (.decode (Base64/getMimeDecoder) ^String (str/join body)))))))))

;; -------------------------
;; CFSSL Verification Tests
;; -------------------------

(deftest cfssl-key-type-test
  (are [key-pair signature-algorithm]
       (= {:subject-cn          "example.com"
           :dns                 ["example.com" "www.example.com"]
           :ip                  nil
           :signature-algorithm signature-algorithm}
          (cfssl-summary (:csr-pem (csr/create-csr key-pair
                                                   ["example.com" "www.example.com"]
                                                   {:use-cn? true}))))
    (kg/generate :rsa2048) 4
    (kg/generate :rsa4096) 4
    (kg/generate :p256)    10
    (kg/generate :p384)    11
    (kg/generate :ed25519) 16))

(deftest cfssl-san-test
  (are [sans expected]
       (= expected
          (-> (cfssl-summary (:csr-pem (csr/create-csr key-pair sans)))
              (select-keys [:subject-cn :dns :ip])))
    ["example.com" "192.0.2.1" "2001:db8::1"]
    {:subject-cn "" :dns ["example.com"] :ip ["192.0.2.1" "2001:db8::1"]}

    ["*.example.com" "example.com"]
    {:subject-cn "" :dns ["*.example.com" "example.com"] :ip nil}

    ["münchen.example" "www.münchen.example"]
    {:subject-cn "" :dns ["xn--mnchen-3ya.example" "www.xn--mnchen-3ya.example"] :ip nil}))

;; -------------------------
;; OCSP Must-Staple Extension Tests
;; -------------------------

(def ^:private tls-feature-oid
  "TLS Feature extension OID (OCSP must-staple)"
  "1.3.6.1.5.5.7.1.24")

(defn- bc-has-tls-feature-extension?
  "Check if CSR contains the TLS Feature extension (must-staple)."
  [^PKCS10CertificationRequest csr]
  (try
    (let [attrs (.getAttributes csr PKCSObjectIdentifiers/pkcs_9_at_extensionRequest)]
      (when (pos? (alength attrs))
        (let [attr-values (.getAttrValues (aget attrs 0))
              exts (Extensions/getInstance (.getObjectAt attr-values 0))
              tls-ext (.getExtension exts (org.bouncycastle.asn1.ASN1ObjectIdentifier. tls-feature-oid))]
          (some? tls-ext))))
    (catch Exception _
      false)))

(deftest must-staple-extension-included-when-configured
  (testing "TLS Feature extension is included when :must-staple true"
    (let [kp (kg/generate :p256)
          result (csr/create-csr kp ["test.example.com"] {:must-staple true})
          bc-csr (bc-parse-csr (:csr-der result))]
      (is (bc-has-tls-feature-extension? bc-csr)
          "CSR should contain TLS Feature extension"))))

(deftest must-staple-extension-excluded-when-not-configured
  (testing "TLS Feature extension is NOT included when :must-staple false"
    (let [kp (kg/generate :p256)
          result (csr/create-csr kp ["test.example.com"] {:must-staple false})
          bc-csr (bc-parse-csr (:csr-der result))]
      (is (not (bc-has-tls-feature-extension? bc-csr))
          "CSR should NOT contain TLS Feature extension")))

  (testing "TLS Feature extension is NOT included by default"
    (let [kp (kg/generate :p256)
          result (csr/create-csr kp ["test.example.com"])
          bc-csr (bc-parse-csr (:csr-der result))]
      (is (not (bc-has-tls-feature-extension? bc-csr))
          "CSR should NOT contain TLS Feature extension by default"))))
