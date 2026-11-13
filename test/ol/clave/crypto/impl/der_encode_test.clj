(ns ol.clave.crypto.impl.der-encode-test
  "Unit tests for DER encoding primitives, asserted as exact bytes."
  (:require
   [clojure.test :refer [are deftest is testing]]
   [ol.clave.crypto.impl.der :as der]))

(defn unsigned
  "Returns `bs` as a vector of unsigned byte values."
  [^bytes bs]
  (mapv #(bit-and % 0xff) bs))

(deftest der-sequence-test
  (are [encoded expected] (= expected (unsigned encoded))
    (der/der-sequence)
    [0x30 0x00]

    (der/der-sequence (der/der-integer 0))
    [0x30 0x03 0x02 0x01 0x00]

    (der/der-sequence (der/der-sequence (der/der-integer 1)) (byte-array [0x05 0x00]))
    [0x30 0x07 0x30 0x03 0x02 0x01 0x01 0x05 0x00]))

(deftest der-length-test
  (testing "lengths of 128 and over use the long form"
    (are [n header] (= (into header (repeat n 0)) (unsigned (der/der-octet-string (byte-array n))))
      127 [0x04 0x7f]
      128 [0x04 0x81 0x80]
      300 [0x04 0x82 0x01 0x2c])))

(deftest der-integer-test
  (are [n expected] (= expected (unsigned (der/der-integer n)))
    0   [0x02 0x01 0x00]
    127 [0x02 0x01 0x7f]
    128 [0x02 0x02 0x00 0x80]
    256 [0x02 0x02 0x01 0x00]
    -1  [0x02 0x01 0xff]))

(deftest der-oid-test
  (are [oid expected] (= expected (unsigned (der/der-oid oid)))
    "2.5.4.3"               [0x06 0x03 0x55 0x04 0x03]
    "1.2.840.113549.1.1.11" [0x06 0x09 0x2a 0x86 0x48 0x86 0xf7 0x0d 0x01 0x01 0x0b])

  (testing "an OID needs at least two arcs"
    (is (thrown-with-msg? clojure.lang.ExceptionInfo #"Invalid OID" (der/der-oid "1")))))

(deftest der-utf8-string-test
  (are [s expected] (= expected (unsigned (der/der-utf8-string s)))
    "a"       [0x0c 0x01 0x61]
    "münchen" [0x0c 0x08 0x6d 0xc3 0xbc 0x6e 0x63 0x68 0x65 0x6e]))

(deftest der-bit-string-test
  (is (= [0x03 0x04 0x00 0x01 0x02 0x03]
         (unsigned (der/der-bit-string (byte-array [0x01 0x02 0x03]))))))

(deftest der-set-test
  (are [encoded expected] (= expected (unsigned encoded))
    (der/der-set)
    [0x31 0x00]

    (der/der-set (der/der-integer 42))
    [0x31 0x03 0x02 0x01 0x2a]

    ;; Elements sort by encoded bytes regardless of argument order.
    (der/der-set (der/der-utf8-string "a") (byte-array [0x05 0x00]) (der/der-integer 1))
    [0x31 0x08 0x02 0x01 0x01 0x05 0x00 0x0c 0x01 0x61]))
