(ns ol.clave.integration-alternate-test
  "Integration tests requiring Pebble with alternate roots enabled."
  (:require
   [clojure.test :refer [deftest is testing use-fixtures]]
   [ol.clave.impl.pebble-harness :as pebble]
   [ol.clave.impl.test-util :as util]))

(use-fixtures :once pebble/pebble-alternate-roots-fixture)

(deftest get-certificate-returns-alternate-chains
  (testing "get-certificate retrieves primary and alternate certificate chains"
    (let [[_session {:keys [chains preferred links]} _] (util/issue-certificate* (util/fresh-session))]
      (is (>= (count chains) 2)
          (str "Expected at least 2 chains with alternate roots, got " (count chains)))
      (is (= preferred (first chains))
          "Preferred should be first chain")
      (is (or (seq (:alternate links)) (seq (:up links)))
          "Links should include alternate or up URLs"))))
