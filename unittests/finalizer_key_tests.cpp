#include <boost/test/unit_test.hpp>
#include <eosio/chain/finalizer_keys.hpp>
#include <fc/io/json.hpp>

#include <algorithm>
#include <array>

using namespace eosio::chain;

namespace {
   template<typename T>
   T unpack_finalizer_value(const std::vector<char>& data) {
      fc::datastream<const char*> ds(data.data(), data.size());
      T value;
      fc::raw::unpack(ds, value);
      FC_ASSERT(ds.remaining() == 0, "Trailing finalizer value bytes");
      return value;
   }

   finalizer_private_key pq_finalizer_key() {
      fc::crypto::mldsa87::private_key::seed_type seed{};
      for (size_t i = 0; i < seed.size(); ++i)
         seed[i] = i;
      return fc::crypto::mldsa87::private_key(seed);
   }
}

BOOST_AUTO_TEST_SUITE(finalizer_key_tests)

BOOST_AUTO_TEST_CASE(bls_encoding_is_unchanged) try {
   auto legacy = fc::crypto::blslib::bls_private_key::generate();
   finalizer_private_key key = legacy;
   auto pub = key.get_public_key();
   std::vector<uint8_t> message(32, 1);
   auto sig = key.sign(message);
   BOOST_CHECK(!pub.is_pq());
   BOOST_CHECK(!sig.is_pq());
   BOOST_CHECK(fc::raw::pack(pub) == fc::raw::pack(legacy.get_public_key()));
   BOOST_CHECK(fc::raw::pack(sig) == fc::raw::pack(legacy.sign(message)));
   BOOST_CHECK(unpack_finalizer_value<finalizer_public_key>(fc::raw::pack(pub)) == pub);
   BOOST_CHECK(unpack_finalizer_value<finalizer_signature>(fc::raw::pack(sig)) == sig);
   BOOST_CHECK(finalizer_public_key(pub.to_string()) == pub);
   BOOST_CHECK(finalizer_signature(sig.to_string()) == sig);
   BOOST_CHECK(verify_finalizer_signature(pub, message, sig));
} FC_LOG_AND_RETHROW();

BOOST_AUTO_TEST_CASE(pq_encoding_and_domains) try {
   auto key = pq_finalizer_key();
   auto pub = key.get_public_key();
   std::vector<uint8_t> message(64, 2);
   auto sig = key.sign(message);
   auto pub_bytes = fc::raw::pack(pub);
   auto sig_bytes = fc::raw::pack(sig);
   BOOST_REQUIRE_EQUAL(pub_bytes.size(), 2594u);
   BOOST_REQUIRE_EQUAL(sig_bytes.size(), 4629u);
   BOOST_CHECK_EQUAL(pub_bytes[0], 0);
   BOOST_CHECK_EQUAL(pub_bytes[1], 1);
   BOOST_CHECK_EQUAL(sig_bytes[0], 0);
   BOOST_CHECK_EQUAL(sig_bytes[1], 1);
   BOOST_CHECK(unpack_finalizer_value<finalizer_public_key>(pub_bytes) == pub);
   BOOST_CHECK(unpack_finalizer_value<finalizer_signature>(sig_bytes) == sig);
   BOOST_CHECK(finalizer_public_key(pub.to_string()) == pub);
   BOOST_CHECK(finalizer_private_key(key.to_string()).get_public_key() == pub);
   BOOST_CHECK(finalizer_signature(sig.to_string()) == sig);
   BOOST_CHECK(fc::json::from_string(fc::json::to_string(fc::variant(pub), {})).as<finalizer_public_key>() == pub);
   BOOST_CHECK(fc::json::from_string(fc::json::to_string(fc::variant(sig), {})).as<finalizer_signature>() == sig);
   BOOST_CHECK(verify_finalizer_signature(pub, message, sig));
   message[0] ^= 1;
   BOOST_CHECK(!verify_finalizer_signature(pub, message, sig));
   message[0] ^= 1;
   using namespace fc::crypto::mldsa87;
   auto pop = key.pq_key().sign_raw(message, {finalizer_pop_context, sizeof(finalizer_pop_context) - 1});
   BOOST_CHECK(!verify_finalizer_signature(pub, message, finalizer_signature(std::move(pop))));
   finalizer_private_key bls = fc::crypto::blslib::bls_private_key::generate();
   BOOST_CHECK(!verify_finalizer_signature(pub, message, bls.sign(message)));
   BOOST_CHECK(!verify_finalizer_signature(bls.get_public_key(), message, sig));
} FC_LOG_AND_RETHROW();

BOOST_AUTO_TEST_CASE(pq_encoding_rejects_invalid_inputs) try {
   auto key = pq_finalizer_key();
   auto pub_bytes = fc::raw::pack(key.get_public_key());
   auto sig_bytes = fc::raw::pack(key.sign(std::vector<uint8_t>(64, 3)));
   for (const auto& bytes : {std::vector<char>{0, 0}, std::vector<char>{0, 5}, std::vector<char>{1}}) {
      BOOST_CHECK_THROW(unpack_finalizer_value<finalizer_public_key>(bytes), fc::exception);
      BOOST_CHECK_THROW(unpack_finalizer_value<finalizer_signature>(bytes), fc::exception);
   }
   pub_bytes.pop_back();
   sig_bytes.pop_back();
   BOOST_CHECK_THROW(unpack_finalizer_value<finalizer_public_key>(pub_bytes), fc::exception);
   BOOST_CHECK_THROW(unpack_finalizer_value<finalizer_signature>(sig_bytes), fc::exception);
   for (size_t size : {size_t(0), size_t(4626), size_t(4628)})
      BOOST_CHECK_THROW(finalizer_signature{std::vector<uint8_t>(size)}, fc::exception);
   auto text = key.sign(std::vector<uint8_t>(64, 3)).to_string();
   text.back() = text.back() == '1' ? '2' : '1';
   BOOST_CHECK_THROW(finalizer_signature{text}, fc::exception);
   BOOST_CHECK_THROW(finalizer_signature{std::string("SIG_MLDSA87_FINAL_") + std::string(100000, '1')}, fc::exception);
   BOOST_CHECK_THROW(finalizer_private_key{fc::crypto::private_key::generate()}, fc::exception);
} FC_LOG_AND_RETHROW();

BOOST_AUTO_TEST_CASE(falcon_encoding_and_expanded_signer) try {
   finalizer_private_key key{falcon1024::private_key::generate()};
   const auto pub = key.get_public_key();
   const auto digest = fc::sha256::hash(std::string("Falcon finalizer test"));
   const auto message = digest.to_uint8_span();
   const auto original = key.to_string();
   const auto bytes = key.falcon_key().raw_data();
   std::array<uint8_t, falcon1024::private_key_size> damaged{};
   BOOST_REQUIRE_EQUAL(bytes.size(), damaged.size());
   // Preserve f and g (and therefore the public key), leaving the 1024 bytes of F zeroed.
   std::copy_n(bytes.begin(), damaged.size() - 1024, damaged.begin());
   BOOST_CHECK_THROW(falcon1024::private_key{damaged}, fc::exception);
   const auto dynamic = key.sign(message);
   BOOST_REQUIRE(verify_finalizer_signature(pub, message, dynamic));

   key.expand();
   key.expand();
   const auto copied = key;
   const auto sig = copied.sign(message);
   BOOST_CHECK(verify_finalizer_signature(pub, message, sig));
   BOOST_CHECK(pub.algorithm() == finalizer_algorithm::falcon1024);
   BOOST_CHECK(sig.algorithm() == finalizer_algorithm::falcon1024);
   BOOST_CHECK(key.to_string() == original);
   BOOST_CHECK(finalizer_private_key(original).get_public_key() == pub);
   BOOST_CHECK(finalizer_public_key(pub.to_string()) == pub);
   BOOST_CHECK(finalizer_signature(sig.to_string()) == sig);
   BOOST_CHECK(fc::json::from_string(fc::json::to_string(fc::variant(pub), {})).as<finalizer_public_key>() == pub);
   BOOST_CHECK(fc::json::from_string(fc::json::to_string(fc::variant(sig), {})).as<finalizer_signature>() == sig);

   auto pub_bytes = fc::raw::pack(pub);
   auto sig_bytes = fc::raw::pack(sig);
   BOOST_REQUIRE_EQUAL(pub_bytes.size(), 1795u);
   BOOST_REQUIRE_EQUAL(sig_bytes.size(), 1282u);
   BOOST_CHECK_EQUAL(pub_bytes[0], 0);
   BOOST_CHECK_EQUAL(pub_bytes[1], 2);
   BOOST_CHECK_EQUAL(sig_bytes[0], 0);
   BOOST_CHECK_EQUAL(sig_bytes[1], 2);
   BOOST_CHECK(unpack_finalizer_value<finalizer_public_key>(pub_bytes) == pub);
   BOOST_CHECK(unpack_finalizer_value<finalizer_signature>(sig_bytes) == sig);

   // The first two coefficient bytes now encode a value outside the modulus.
   pub_bytes[3] = pub_bytes[4] = char(0xff);
   BOOST_CHECK_THROW(unpack_finalizer_value<finalizer_public_key>(pub_bytes), fc::exception);
   sig_bytes.pop_back();
   BOOST_CHECK_THROW(unpack_finalizer_value<finalizer_signature>(sig_bytes), fc::exception);
   auto text = sig.to_string();
   text.back() = text.back() == '1' ? '2' : '1';
   BOOST_CHECK_THROW(finalizer_signature{text}, fc::exception);
} FC_LOG_AND_RETHROW();

BOOST_AUTO_TEST_CASE(falcon_signature_domains_and_algorithm_binding) try {
   finalizer_private_key key{falcon1024::private_key::generate()};
   const auto pub = key.get_public_key();
   const auto digest = fc::sha256::hash(std::string("Falcon finalizer proof"));
   const auto message = digest.to_uint8_span();
   const auto sig = key.sign(message);
   const auto pop = falcon1024::sign_proof(key.falcon_key(), message);
   const auto public_key = key.falcon_key().get_public_key();
   BOOST_CHECK(falcon1024::verify_proof(message, public_key.raw_data(), pop));
   BOOST_CHECK(!falcon1024::verify_proof(message, public_key.raw_data(), sig.pq_sig()));
   BOOST_CHECK(!verify_finalizer_signature(pub, message, finalizer_signature(pop, finalizer_algorithm::falcon1024)));
   BOOST_CHECK(!verify_finalizer_signature(pub, message, pq_finalizer_key().sign(message)));
   BOOST_CHECK(!verify_finalizer_signature(pq_finalizer_key().get_public_key(), message, sig));
   BOOST_CHECK_THROW(finalizer_signature(sig.pq_sig(), finalizer_algorithm::mldsa87), fc::exception);
   auto malformed = key.falcon_key().sign(message);
   BOOST_REQUIRE(public_key.verify(message, malformed));
   malformed[0] ^= 1;
   BOOST_CHECK(!public_key.verify(message, malformed));
} FC_LOG_AND_RETHROW();

BOOST_AUTO_TEST_CASE(pq_finalizer_algorithms) try {
   struct suite {
      finalizer_algorithm algorithm;
      uint8_t             version;
      size_t              key_size;
      size_t              signature_size;
      const char*         name;
   };
   const suite cases[] = {
      {finalizer_algorithm::mldsa87,    1, 2592, 4627, "MLDSA87"},
      {finalizer_algorithm::falcon1024, 2, 1793, 1280, "FALCON1024"},
      {finalizer_algorithm::mldsa65,    3, 1952, 3309, "MLDSA65"},
      {finalizer_algorithm::falcon512,  4,  897,  666, "FALCON512"}
   };
   const auto digest = fc::sha256::hash(std::string("finalizer proof"));
   const auto message = digest.to_uint8_span();
   for (const auto& test : cases) {
      auto key = finalizer_private_key::generate(test.algorithm);
      const auto pub = key.get_public_key();
      const auto original = key.to_string();
      BOOST_REQUIRE(key.algorithm() == test.algorithm);
      BOOST_REQUIRE(pub.algorithm() == test.algorithm);
      BOOST_REQUIRE_EQUAL(pub.raw_data().size(), test.key_size);
      BOOST_CHECK(finalizer_public_key(test.algorithm, pub.raw_data()) == pub);
      BOOST_CHECK(finalizer_private_key(original).get_public_key() == pub);
      BOOST_CHECK(finalizer_public_key(pub.to_string()) == pub);
      BOOST_CHECK(pub.to_string().starts_with(std::string("PUB_") + test.name + "_"));
      BOOST_CHECK(original.starts_with(std::string("PVT_") + test.name + "_"));

      key.expand();
      const auto sig = key.sign(message);
      const auto proof = key.sign_proof(message);
      BOOST_CHECK(key.to_string() == original);
      BOOST_REQUIRE(sig.algorithm() == test.algorithm);
      BOOST_REQUIRE_EQUAL(sig.pq_sig().size(), test.signature_size);
      BOOST_REQUIRE_EQUAL(proof.size(), test.signature_size);
      BOOST_CHECK(sig.to_string().starts_with(std::string("SIG_") + test.name + "_FINAL_"));
      BOOST_CHECK(finalizer_signature(sig.to_string()) == sig);
      BOOST_CHECK(verify_finalizer_signature(pub, message, sig));
      BOOST_CHECK(pub.verify_proof(message, proof));
      BOOST_CHECK(verify_finalizer_proof(test.algorithm, message, pub.raw_data(), proof));
      BOOST_CHECK(!pub.verify_proof(message, sig.pq_sig()));
      BOOST_CHECK(!verify_finalizer_signature(pub, message, finalizer_signature(proof, test.algorithm)));
      BOOST_CHECK(!pub.verify_proof(message.first(31), proof));
      BOOST_CHECK_THROW(key.sign_proof(message.first(31)), fc::exception);

      // Transaction and permission encodings never substitute for finality keys or votes.
      const auto full = fc::crypto::public_key(pub.to_string());
      BOOST_CHECK_THROW(finalizer_public_key{full.to_key_id()}, fc::exception);
      const auto transaction = fc::crypto::private_key(original).sign(digest);
      const auto bytes = fc::raw::pack(transaction);
      std::vector<uint8_t> transaction_sig(bytes.begin() + 1 + test.key_size, bytes.end());
      BOOST_CHECK(!verify_finalizer_signature(pub, message, finalizer_signature(transaction_sig, test.algorithm)));
      BOOST_CHECK(!pub.verify_proof(message, transaction_sig));

      const auto packed_key = fc::raw::pack(pub);
      const auto packed_sig = fc::raw::pack(sig);
      BOOST_REQUIRE_EQUAL(packed_key.size(), test.key_size + 2);
      BOOST_REQUIRE_EQUAL(packed_sig.size(), test.signature_size + 2);
      BOOST_CHECK_EQUAL(packed_key[0], 0);
      BOOST_CHECK_EQUAL(packed_sig[0], 0);
      BOOST_CHECK_EQUAL(packed_key[1], test.version);
      BOOST_CHECK_EQUAL(packed_sig[1], test.version);
      BOOST_CHECK(unpack_finalizer_value<finalizer_public_key>(packed_key) == pub);
      BOOST_CHECK(unpack_finalizer_value<finalizer_signature>(packed_sig) == sig);
      for (const auto& other : cases) {
         if (test.algorithm == other.algorithm)
            continue;
         BOOST_CHECK_THROW(finalizer_signature(sig.pq_sig(), other.algorithm), fc::exception);
         BOOST_CHECK(!verify_finalizer_proof(other.algorithm, message, pub.raw_data(), proof));
      }
   }
} FC_LOG_AND_RETHROW();

BOOST_AUTO_TEST_SUITE_END()
