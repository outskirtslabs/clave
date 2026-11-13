(ns ol.clave.impl.jws-test
  (:require
   [clojure.test :refer [are deftest is testing]]
   [ol.clave.certificate.impl.keygen :as kg]
   [ol.clave.crypto.impl.core :as crypto]
   [ol.clave.crypto.impl.json :as json]
   [ol.clave.crypto.impl.jwk :as jwk]
   [ol.clave.crypto.impl.jws :as jws]
   [ol.clave.errors :as errors]
   [ol.clave.impl.test-util])
  (:import
   [java.nio.charset StandardCharsets]
   [java.security KeyPair PublicKey Signature]
   [javax.crypto Mac]
   [javax.crypto.spec SecretKeySpec]))

(def ^:private ^KeyPair sample-es256-keypair
  (kg/generate :p256))

(def ^:private ^KeyPair sample-ed25519-keypair
  (kg/generate :ed25519))

(defn decode-json
  "Decodes a base64url JSON segment of a JWS."
  [b64]
  (json/read-str (String. (crypto/base64url-decode b64) StandardCharsets/UTF_8)))

(defn decoded-public-jwk
  "The public JWK of `public-key` as it appears in decoded JWS JSON."
  [public-key]
  (json/read-str (jwk/jwk->canonical-json (jwk/public-jwk public-key))))

(defn signing-input
  "The JWS signing input: ASCII(protected '.' payload)."
  [{:keys [protected payload]}]
  (.getBytes (str protected "." payload) StandardCharsets/US_ASCII))

(defn signature-verifies?
  "Verifies a base64url `signature` over `message` with the JDK, independently
  of jws. ES256 signatures are R||S (RFC 7518 3.4), JCA's P1363 format."
  [alg ^PublicKey public-key ^bytes message signature]
  (let [verifier (doto (Signature/getInstance (case alg
                                                "ES256" "SHA256withECDSAinP1363Format"
                                                "EdDSA" "Ed25519"))
                   (.initVerify public-key)
                   (.update message))]
    (.verify verifier (crypto/base64url-decode signature))))

(defn decoded-jws
  "Decodes a flattened JWS JSON string and checks its signature."
  [jws-json alg public-key]
  (let [parsed (json/read-str jws-json)]
    {:protected        (decode-json (:protected parsed))
     :payload          (String. (crypto/base64url-decode (:payload parsed)) StandardCharsets/UTF_8)
     :signature-valid? (signature-verifies? alg public-key (signing-input parsed) (:signature parsed))}))

(defn hs256-b64
  "Base64url HMAC-SHA256 of `message` under `mac-key`, computed with the JDK."
  [^bytes mac-key ^bytes message]
  (let [mac (doto (Mac/getInstance "HmacSHA256")
              (.init (SecretKeySpec. mac-key "HmacSHA256")))]
    (crypto/base64url-encode (.doFinal mac message))))

(deftest protected-header-json-test
  (testing "header with kid"
    (let [header (jws/protected-header-json "ES256" "kid-123" "nonce-456" "https://example.com/acme" nil)]
      (is (= "{\"alg\":\"ES256\",\"kid\":\"kid-123\",\"nonce\":\"nonce-456\",\"url\":\"https://example.com/acme\"}"
             header))))
  (testing "header with jwk (no kid)"
    (let [jwk-json "{\"crv\":\"P-256\",\"kty\":\"EC\",\"x\":\"a\",\"y\":\"b\"}"
          header (jws/protected-header-json "ES256" nil "nonce-456" "https://example.com/acme" jwk-json)]
      (is (= "{\"alg\":\"ES256\",\"jwk\":{\"crv\":\"P-256\",\"kty\":\"EC\",\"x\":\"a\",\"y\":\"b\"},\"nonce\":\"nonce-456\",\"url\":\"https://example.com/acme\"}"
             header))))
  (testing "header without nonce"
    (let [header (jws/protected-header-json "ES256" "kid-123" nil "https://example.com/acme" nil)]
      (is (= "{\"alg\":\"ES256\",\"kid\":\"kid-123\",\"url\":\"https://example.com/acme\"}"
             header))))
  (testing "HS256 rejects nonce"
    (is (thrown-with-error-type? ::errors/invalid-header
                                 (jws/protected-header-json "HS256" "kid-123" "bad-nonce" "https://example.com" nil))))
  (testing "kid and jwk mutual exclusivity"
    (is (thrown-with-error-type? ::errors/invalid-header
                                 (jws/protected-header-json "ES256" "kid-123" nil "https://example.com" "{}"))))
  (testing "requires kid or jwk"
    (is (thrown-with-error-type? ::errors/invalid-header
                                 (jws/protected-header-json "ES256" nil nil "https://example.com" nil)))))

(deftest final-jws-json-test
  (testing "deterministic field order"
    (let [result (jws/final-jws-json "prot" "pay" "sig")]
      (is (= "{\"protected\":\"prot\",\"payload\":\"pay\",\"signature\":\"sig\"}" result)))))

(deftest protected-dot-payload-bytes-test
  (testing "creates ASCII concatenation"
    (let [bytes (jws/protected-dot-payload-bytes "abc" "def")
          str (String. bytes StandardCharsets/US_ASCII)]
      (is (= "abc.def" str)))))

(deftest encode-payload-b64-test
  (testing "encodes JSON payload as unpadded base64url"
    (is (= "eyJmb28iOiJiYXIifQ" (jws/encode-payload-b64 "{\"foo\":\"bar\"}"))))
  (testing "nil payload becomes empty string"
    (is (= "" (jws/encode-payload-b64 nil)))))

(deftest encode-protected-b64-test
  (is (= {:alg "ES256" :kid "kid-123" :nonce "nonce" :url "https://example.com"}
         (decode-json (jws/encode-protected-b64 "ES256" "kid-123" "nonce" "https://example.com" nil)))))

(deftest encode-signature-b64-test
  (let [message (.getBytes "test" StandardCharsets/UTF_8)]
    (testing "ES256 and EdDSA signatures verify against the public key"
      (are [alg key-pair]
           (signature-verifies? alg (.getPublic key-pair) message
                                (jws/encode-signature-b64 alg (.getPrivate key-pair) message))
        "ES256" sample-es256-keypair
        "EdDSA" sample-ed25519-keypair))
    (testing "HS256 is HMAC-SHA256 of the message"
      ;; python3: urlsafe_b64encode(hmac.new(b"secret", b"test", sha256).digest())
      (is (= "Aymga2LNFrM-tnkr6MYLFY2Jou46h2_Omogeu0iMCRQ"
             (jws/encode-signature-b64 "HS256" (.getBytes "secret" StandardCharsets/UTF_8) message)))))
  (testing "HS256 rejects non-byte-array"
    (is (thrown-with-error-type? ::errors/signing-failed
                                 (jws/encode-signature-b64 "HS256" "not-bytes" (byte-array 0))))))

(deftest jws-encode-json-test
  (testing "kid header, payload and a verifiable signature"
    (are [alg key-pair]
         (= {:protected        {:alg alg :kid "kid-123" :nonce "nonce-456" :url "https://acme.example.com/new-order"}
             :payload          "{\"identifier\":{\"type\":\"dns\",\"value\":\"example.com\"}}"
             :signature-valid? true}
            (decoded-jws (jws/jws-encode-json "{\"identifier\":{\"type\":\"dns\",\"value\":\"example.com\"}}"
                                              key-pair "kid-123" "nonce-456" "https://acme.example.com/new-order")
                         alg (.getPublic key-pair)))
      "ES256" sample-es256-keypair
      "EdDSA" sample-ed25519-keypair))
  (testing "embedded jwk instead of kid"
    (let [public-key (.getPublic sample-es256-keypair)]
      (is (= {:protected        {:alg "ES256" :jwk (decoded-public-jwk public-key) :nonce "nonce" :url "https://example.com"}
              :payload          "{\"foo\":1}"
              :signature-valid? true}
             (decoded-jws (jws/jws-encode-json "{\"foo\":1}" sample-es256-keypair nil "nonce" "https://example.com")
                          "ES256" public-key)))))
  (testing "POST-as-GET has an empty payload"
    (is (= {:protected        {:alg "ES256" :kid "kid" :nonce "nonce" :url "https://example.com"}
            :payload          ""
            :signature-valid? true}
           (decoded-jws (jws/jws-encode-json nil sample-es256-keypair "kid" "nonce" "https://example.com")
                        "ES256" (.getPublic sample-es256-keypair))))))

(deftest jws-encode-eab-test
  (testing "EAB binds the account JWK with an HMAC over the signing input (RFC 8555 7.3.4)"
    (are [key-or-pair public-key]
         (let [mac-key (.getBytes "super-secret-mac-key" StandardCharsets/UTF_8)
               parsed  (json/read-str (jws/jws-encode-eab key-or-pair mac-key "eab-kid-789"
                                                          "https://acme.example.com/directory"))]
           (= {:protected {:alg "HS256" :kid "eab-kid-789" :url "https://acme.example.com/directory"}
               :payload   (decoded-public-jwk public-key)
               :signature (hs256-b64 mac-key (signing-input parsed))}
              {:protected (decode-json (:protected parsed))
               :payload   (decode-json (:payload parsed))
               :signature (:signature parsed)}))
      sample-es256-keypair                (.getPublic sample-es256-keypair)
      (.getPublic sample-ed25519-keypair) (.getPublic sample-ed25519-keypair)))
  (testing "EAB rejects non-byte-array MAC key"
    (is (thrown-with-error-type? ::errors/invalid-eab
                                 (jws/jws-encode-eab sample-es256-keypair "not-bytes" "kid" "url")))))
