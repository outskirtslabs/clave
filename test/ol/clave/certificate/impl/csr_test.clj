(ns ol.clave.certificate.impl.csr-test
  "Comprehensive test suite for PKCS#10 CSR generation."
  (:require
   [charred.api :as json]
   [clojure.java.shell :as shell]
   [clojure.string :as str]
   [clojure.test :refer [are deftest is testing]]
   [ol.clave.certificate.impl.csr :as csr]
   [ol.clave.certificate.impl.keygen :as kg]
   [ol.clave.errors :as errors])
  (:import
   [java.net InetAddress]
   [java.security KeyPairGenerator PublicKey]
   [java.util Base64]
   [org.bouncycastle.asn1 ASN1ObjectIdentifier ASN1OctetString]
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

(defn bc-extensions
  "Returns the Extensions from the CSR's extensionRequest attribute."
  ^Extensions [^PKCS10CertificationRequest csr]
  (let [attr (first (.getAttributes csr PKCSObjectIdentifiers/pkcs_9_at_extensionRequest))]
    (Extensions/getInstance (.getObjectAt (.getAttrValues attr) 0))))

(defn bc-sans
  "Extract all SANs from a BouncyCastle PKCS10CertificationRequest.

  Returns a vector of {:type :dns/:ip :value string} maps. IP values use
  InetAddress formatting, as `:details :sans` does."
  [^PKCS10CertificationRequest csr]
  (let [names (.getNames (GeneralNames/fromExtensions (bc-extensions csr)
                                                      Extension/subjectAlternativeName))]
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

(defn bc-signature-oid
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
;; Key Type Tests
;; -------------------------

(defn key-type-facts
  "Creates a CSR for `key-pair` and returns what the key type determines."
  [key-pair]
  (let [result (csr/create-csr key-pair ["example.com"])
        bc-csr (bc-parse-csr (:csr-der result))]
    {:algorithm        (:algorithm result)
     :signature-oid    (bc-signature-oid bc-csr)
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

(def long-dns-name
  "A 254-octet DNS name, one over the RFC 1035 limit."
  (str/join "." (concat (repeat 3 (apply str (repeat 63 "a"))) [(apply str (repeat 62 "a"))])))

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
    ["-example.com"]     [::errors/invalid-idna "Invalid IDNA domain: -example.com"]
    ["*.-example.com"]   [::errors/invalid-idna "Invalid IDNA domain: -example.com"]
    [""]                 [::errors/invalid-san "Empty DNS name"]
    ["."]                [::errors/invalid-san "Empty DNS name"]
    ["example.com.."]    [::errors/invalid-san "DNS name cannot end with a dot"]
    [long-dns-name]      [::errors/invalid-san "DNS name too long (max 253 octets)"]
    [(str "*." (subs long-dns-name 2))] [::errors/invalid-san "DNS name too long (max 253 octets)"]
    ["ab--cd.example"]   [::errors/invalid-san "Reserved DNS label: \"--\" in positions 3 and 4"]
    ["999.1.1.1"]        [::errors/invalid-san "Top-level DNS label cannot be all digits"]
    ["1.2.3"]            [::errors/invalid-san "Top-level DNS label cannot be all digits"]
    ["example.123"]      [::errors/invalid-san "Top-level DNS label cannot be all digits"]
    ["2001:db8::1%eth0"] [::errors/invalid-ip "IP SANs cannot carry a scope zone"]))

(defn csr-sans
  "Creates a CSR for `sans` and returns its SANs as [type value] pairs, both
  from `:details` and as decoded from the encoded CSR."
  [sans]
  (let [result (csr/create-csr key-pair sans)]
    {:details (mapv (juxt :type :value) (get-in result [:details :sans]))
     :encoded (mapv (juxt :type :value) (bc-sans (bc-parse-csr (:csr-der result))))}))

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
    ["*.münchen.example"]                    [[:dns "*.xn--mnchen-3ya.example"]]
    [" Example.COM. "]                       [[:dns "example.com"]]
    ["localhost"]                            [[:dns "localhost"]]
    ["1.example.com"]                        [[:dns "1.example.com"]]
    ["ab-cd.example"]                        [[:dns "ab-cd.example"]]
    ["192.0.2.1"]                            [[:ip "192.0.2.1"]]
    ["2001:db8::1"]                          [[:ip "2001:db8:0:0:0:0:0:1"]]
    ["example.com" "192.0.2.1" "2001:db8::1"] [[:dns "example.com"]
                                               [:ip "192.0.2.1"]
                                               [:ip "2001:db8:0:0:0:0:0:1"]]))

;; Vectors from Boulder's TestWellFormedIdentifiers (policy/pa_test.go at
;; letsencrypt/boulder 7a93d59) and certmagic's TestSubjectQualifiesForPublicCert
;; (certificates_test.go at caddyserver/certmagic cfd2020). Rows those suites
;; reject only by CA or public-trust policy (public suffixes, single labels,
;; label counts, private addresses) are in dns-san-vectors-accepted-test.

(deftest dns-san-vectors-rejected-test
  (are [san error-type] (= error-type (first (rejection [san])))
    ;; Boulder: characters outside LDH (RFC 3490 STD3 rules)
    "zomb!.com"                                   ::errors/invalid-idna
    "emailaddress@myseriously.present.com"        ::errors/invalid-idna
    "user:pass@myseriously.present.com"           ::errors/invalid-idna
    "www.zombo_com.com"                           ::errors/invalid-idna
    "www.zom_bo.com"                              ::errors/invalid-idna
    "[2001:db8:85a3:8d3:1319:8a2e:370:7348]"      ::errors/invalid-idna
    "[2001:db8:85a3:8d3:1319:8a2e:370:7348]:443"  ::errors/invalid-idna
    "2001:db8::/32"                               ::errors/invalid-idna
    "192.168.1.0/24"                              ::errors/invalid-idna
    "192.168.1.1:443"                             ::errors/invalid-idna
    "3fff:aaa:a:c0ff:ee:a:bad:deed:ffff"          ::errors/invalid-idna
    "3fff:aaa:a:c0ff:ee:a:bad:mead"               ::errors/invalid-idna
    ;; Boulder: bidi controls and a lone byte order mark (RFC 3491 Nameprep)
    "\uFEFF"                                      ::errors/invalid-idna
    "www.zom\u202Ebo.com"                         ::errors/invalid-idna
    "\u202Ewww.zombo.com"                         ::errors/invalid-idna
    "www.zom\u200Fbo.com"                         ::errors/invalid-idna
    "\u200Fwww.zombo.com"                         ::errors/invalid-idna
    ;; Boulder: label length and hyphen placement (RFC 1035 2.3.4, RFC 5890 2.3.1)
    "www.abcdefghijklmnopqrstuvwxyzabcdefghijklmnopqrstuvwxyzabcdefghijklmnopqrstuvwxyzabcdefghijklmnopqrstuvwxyzabcdefghijklmnopqrstuvwxyzabcdefghijklmnopqrstuvwxyz.com" ::errors/invalid-idna
    "www.-ombo.com"                               ::errors/invalid-idna
    "www.zomb-.com"                               ::errors/invalid-idna
    "xn--.net"                                    ::errors/invalid-idna
    "-0b.net"                                     ::errors/invalid-idna
    "-0.net"                                      ::errors/invalid-idna
    "-.net"                                       ::errors/invalid-idna
    "---.net"                                     ::errors/invalid-idna
    ;; Boulder: name length, 254 octets (RFC 1035 2.3.4)
    "www.0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef012345.com" ::errors/invalid-idna
    ;; Boulder: empty labels and root labels (BR dNSName)
    "..a"                                         ::errors/invalid-idna
    "a..a"                                        ::errors/invalid-idna
    ".a..a"                                       ::errors/invalid-idna
    "..foo.com"                                   ::errors/invalid-idna
    "....."                                       ::errors/invalid-idna
    ".a."                                         ::errors/invalid-idna
    "."                                           ::errors/invalid-san
    ".."                                          ::errors/invalid-san
    "a.."                                         ::errors/invalid-san
    ;; Boulder: wildcards (RFC 6125 6.4.3)
    "*"                                           ::errors/invalid-san
    "**"                                          ::errors/invalid-san
    "*.*"                                         ::errors/invalid-san
    "zombo*com"                                   ::errors/invalid-san
    ;; Boulder: all-numeric top-level label (RFC 1123 2.1)
    "0"                                           ::errors/invalid-san
    "1"                                           ::errors/invalid-san
    "www.zombo.163"                               ::errors/invalid-san
    "192.168.1.1.1"                               ::errors/invalid-san
    "192.168.1.256"                               ::errors/invalid-san
    ;; Boulder: reserved LDH labels (RFC 5890 2.3.1, BR 7.1.4.2.1)
    "bq--abwhky3f6fxq.jakacomo.com"               ::errors/invalid-san
    "bq---abwhky3f6fxq.jakacomo.com"              ::errors/invalid-san
    "h---test.hk2yz.org"                          ::errors/invalid-san
    ;; certmagic: placeholders and junk that leak in from configuration
    ""                                            ::errors/invalid-san
    " "                                           ::errors/invalid-san
    ".tld"                                        ::errors/invalid-idna
    "*.*.example.com"                             ::errors/invalid-san
    "sub.*.example.com"                           ::errors/invalid-san
    "*sub.example.com"                            ::errors/invalid-san
    "$hostname"                                   ::errors/invalid-idna
    "%HOSTNAME%"                                  ::errors/invalid-idna
    "{hostname}"                                  ::errors/invalid-idna
    "hostname!"                                   ::errors/invalid-idna
    "<hostname>"                                  ::errors/invalid-idna
    "# hostname"                                  ::errors/invalid-idna
    "// hostname"                                 ::errors/invalid-idna
    "user@hostname"                               ::errors/invalid-idna
    "hostname;"                                   ::errors/invalid-idna
    "\"hostname\""                                ::errors/invalid-idna))

(deftest dns-san-vectors-accepted-test
  (are [san normalized] (= [[:dns normalized]] (:details (csr-sans [san])))
    ;; Boulder: 240 octets is within the limit
    "www.ef0123456789abcdef013456789abcdef012345.789abcdef012345679abcdef0123456789abcdef01234.6789abcdef0123456789abcdef0.23456789abcdef0123456789a.cdef0123456789abcdef0123456789ab.def0123456789abcdef0123456789.bcdef0123456789abcdef012345.com"
    "www.ef0123456789abcdef013456789abcdef012345.789abcdef012345679abcdef0123456789abcdef01234.6789abcdef0123456789abcdef0.23456789abcdef0123456789a.cdef0123456789abcdef0123456789ab.def0123456789abcdef0123456789.bcdef0123456789abcdef012345.com"
    ;; Boulder policy, not syntax: single labels, label counts, public suffixes
    "localhost"                                   "localhost"
    "zombocom"                                    "zombocom"
    "a.b.c.d.e.f.g.h.i.j.k"                       "a.b.c.d.e.f.g.h.i.j.k"
    "example.internal"                            "example.internal"
    "co.uk"                                       "co.uk"
    "192.168.1.a1"                                "192.168.1.a1"
    ;; Boulder requires normalized input; clave normalizes it
    "CapitalizedLetters.com"                      "capitalizedletters.com"
    "www.zombo.com."                              "www.zombo.com"
    "zömbo.com"                                   "xn--zmbo-5qa.com"
    ;; RFC 3491 Nameprep maps U+FEFF to nothing
    "\uFEFFwww.zombo.com"                         "www.zombo.com"
    ;; certmagic: valid names
    "hostname"                                    "hostname"
    "Sub.Example.COM"                             "sub.example.com"
    "*.example.com"                               "*.example.com"))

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

(defn tls-feature-extension
  "Returns the CSR's TLS Feature extension as {:critical? :value}, with the
  value as unsigned bytes, or nil when the extension is absent."
  [result]
  (when-let [ext (.getExtension (bc-extensions (bc-parse-csr (:csr-der result)))
                                (ASN1ObjectIdentifier. "1.3.6.1.5.5.7.1.24"))]
    {:critical? (.isCritical ext)
     :value     (mapv #(bit-and % 0xff) (.getOctets (.getExtnValue ext)))}))

(deftest must-staple-test
  (testing "requested must-staple adds a non-critical SEQUENCE { INTEGER 5 }"
    (is (= {:critical? false :value [0x30 0x03 0x02 0x01 0x05]}
           (tls-feature-extension (csr/create-csr key-pair ["example.com"] {:must-staple true})))))

  (testing "no TLS Feature extension unless requested"
    (are [opts] (nil? (tls-feature-extension (csr/create-csr key-pair ["example.com"] opts)))
      {:must-staple false}
      {})))

