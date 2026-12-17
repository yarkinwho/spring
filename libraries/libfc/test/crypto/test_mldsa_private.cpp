#include <boost/test/unit_test.hpp>

#include <fc/crypto/private_key.hpp>
#include <fc/io/json.hpp>

#include <openssl/bytestring.h>
#include <openssl/mldsa.h>

#include <map>
#include <set>

using namespace fc;
using namespace fc::crypto;

namespace {
   template<typename T>
   T unpack_exact(const std::vector<char>& data) {
      datastream<const char*> ds(data.data(), data.size());
      T result;
      raw::unpack(ds, result);
      FC_ASSERT(!ds.remaining(), "Trailing bytes after test object");
      return result;
   }

   mldsa87::private_key::seed_type fixture_seed() {
      mldsa87::private_key::seed_type seed;
      for(size_t i = 0; i < seed.size(); ++i)
         seed[i] = i;
      return seed;
   }

   private_key fixture_key() {
      return private_key::regenerate<mldsa87::private_key>(mldsa87::private_key(fixture_seed()));
   }
}

BOOST_AUTO_TEST_SUITE(mldsa87_private_keys)

BOOST_AUTO_TEST_CASE(seed_encoding_and_public_key) try {
   auto key = fixture_key();
   auto seed = fixture_seed();
   std::vector<char> expected = {2};
   expected.insert(expected.end(), seed.begin(), seed.end());
   BOOST_CHECK(raw::pack(key) == expected);
   BOOST_CHECK_EQUAL(raw::pack_size(key), 33u);
   BOOST_CHECK(unpack_exact<private_key>(expected) == key);

   auto text = key.to_string({});
   BOOST_CHECK_EQUAL(text.substr(0, 12), "PVT_MLDSA87_");
   auto bytes = from_base58(text.substr(12));
   BOOST_REQUIRE_EQUAL(bytes.size(), 36u);
   BOOST_CHECK_EQUAL_COLLECTIONS(bytes.begin(), bytes.begin() + 32, seed.begin(), seed.end());
   BOOST_CHECK(private_key(text) == key);
   BOOST_CHECK(json::from_string(json::to_string(fc::variant(key), {})).as<private_key>() == key);

   auto pub = key.get_public_key();
   BOOST_CHECK_EQUAL(pub.which(), 3u);
   auto pub_bytes = raw::pack(pub);
   // This hash comes from the existing independent local-chain fixture using seed 00..1f.
   BOOST_CHECK_EQUAL(sha256::hash(pub_bytes.data() + 1, pub_bytes.size() - 1).str(),
                     "91dc389cfaa01470b7f66eee45a4ae9026d154817c754dfe22298b3fa241ffcd");

   static_assert(get_index<private_key::storage_type, ecc::private_key_shim>() == 0);
   static_assert(get_index<private_key::storage_type, r1::private_key_shim>() == 1);
   static_assert(get_index<private_key::storage_type, mldsa87::private_key>() == 2);
} FC_LOG_AND_RETHROW();

BOOST_AUTO_TEST_CASE(signature_interoperability) try {
   auto key = fixture_key();
   auto pub = key.get_public_key();
   auto digest = sha256::hash(std::string("FC ML-DSA-87 private key test"));
   constexpr uint8_t context[] = "Antelope-MLDSA87-Digest-v1";
   auto pub_bytes = raw::pack(pub);
   CBS encoded_key;
   CBS_init(&encoded_key, reinterpret_cast<const uint8_t*>(pub_bytes.data() + 1), pub_bytes.size() - 1);
   MLDSA87_public_key backend_key;
   BOOST_REQUIRE(MLDSA87_parse_public_key(&backend_key, &encoded_key));

   auto sig = key.sign(digest);
   auto another = key.sign(digest, false);
   BOOST_CHECK(sig != another);
   for(const auto& signed_digest : {sig, another}) {
      BOOST_CHECK_EQUAL(signed_digest.which(), 3u);
      BOOST_CHECK(public_key(signed_digest, digest) == pub);
      auto bytes = raw::pack(signed_digest);
      auto signature_data = reinterpret_cast<const uint8_t*>(bytes.data() + 1 + 2592);
      BOOST_REQUIRE(MLDSA87_verify(&backend_key, signature_data, 4627,
                                   reinterpret_cast<const uint8_t*>(digest.data()), digest.data_size(),
                                   context, sizeof(context) - 1));
      BOOST_CHECK(!MLDSA87_verify(&backend_key, signature_data, 4627,
                                  reinterpret_cast<const uint8_t*>(digest.data()), digest.data_size(), nullptr, 0));
      BOOST_CHECK_THROW(public_key(signed_digest, sha256::hash(std::string("different transaction"))), fc::exception);
   }
} FC_LOG_AND_RETHROW();

BOOST_AUTO_TEST_CASE(generation_and_wallet_serialization) try {
   auto key = private_key::generate_mldsa87();
   auto other = private_key::generate_mldsa87();
   BOOST_CHECK(!(key == other));
   BOOST_CHECK(key.get_public_key() != other.get_public_key());
   auto restored = private_key(key.to_string({}));
   auto digest = sha256::hash(std::string("restored wallet key"));
   BOOST_CHECK(public_key(restored.sign(digest), digest) == key.get_public_key());

   std::map<public_key, private_key> keys;
   for(const auto& value : {private_key::generate(), private_key::generate_r1(), key, other})
      keys.emplace(value.get_public_key(), value);
   BOOST_CHECK((unpack_exact<std::map<public_key, private_key>>(raw::pack(keys)) == keys));
   std::set<private_key> unique{key, restored, other};
   BOOST_CHECK_EQUAL(unique.size(), 2u);
} FC_LOG_AND_RETHROW();

BOOST_AUTO_TEST_CASE(invalid_private_key_input) try {
   auto text = fixture_key().to_string({});
   auto payload = from_base58(text.substr(12));
   std::vector<std::string> invalid = {
      "PVT_MLDSA87_", text + "0", text + " ", text + std::string("\0hidden", 7),
      "PVT_MLDSA87_" + std::string(100000, '1'),
      "PVT_UNKNOWN_" + text.substr(12), "INVALID_MLDSA87_" + text.substr(12)
   };
   auto changed = payload;
   changed.back() ^= 1;
   invalid.push_back("PVT_MLDSA87_" + to_base58(changed, {}));
   for(size_t size : {size_t(0), size_t(31), size_t(33), size_t(4896)}) {
      std::vector<char> bytes(size + 4);
      invalid.push_back("PVT_MLDSA87_" + to_base58(bytes, {}));
   }
   payload.push_back(0);
   invalid.push_back("PVT_MLDSA87_" + to_base58(payload, {}));
   checksummed_data<mldsa87::private_key> wrong_suite;
   wrong_suite.data = mldsa87::private_key(fixture_seed());
   wrong_suite.check = decltype(wrong_suite)::calculate_checksum(wrong_suite.data, "R1");
   invalid.push_back("PVT_MLDSA87_" + to_base58(raw::pack(wrong_suite), {}));

   for(const auto& value : invalid) {
      BOOST_CHECK_EXCEPTION(private_key{value}, fc::exception, [&](const fc::exception& e) {
         return e.to_detail_string().size() < 4096 && e.to_detail_string().find(value) == std::string::npos;
      });
   }

   auto bytes = raw::pack(fixture_key());
   bytes.pop_back();
   BOOST_CHECK_THROW(unpack_exact<private_key>(bytes), fc::exception);
   bytes = raw::pack(fixture_key());
   bytes.push_back(0);
   BOOST_CHECK_THROW(unpack_exact<private_key>(bytes), fc::exception);
   bytes = raw::pack(fixture_key());
   bytes[0] = 3;
   BOOST_CHECK_THROW(unpack_exact<private_key>(bytes), fc::exception);
} FC_LOG_AND_RETHROW();

BOOST_AUTO_TEST_CASE(defaults_copies_and_moves) try {
   mldsa87::private_key empty;
   auto digest = sha256::hash(std::string("private key lifetime"));
   BOOST_CHECK_THROW(raw::pack(empty), fc::exception);
   BOOST_CHECK_THROW(empty.get_public_key(), fc::exception);
   BOOST_CHECK_THROW(empty.sign(digest), fc::exception);

   mldsa87::private_key original(fixture_seed());
   auto expected = original.get_public_key();
   auto copy = original;
   auto moved = std::move(original);
   BOOST_CHECK(copy.get_public_key() == expected);
   BOOST_CHECK(moved.get_public_key() == expected);
   BOOST_CHECK_THROW(original.get_public_key(), fc::exception);
   empty = std::move(moved);
   BOOST_CHECK(empty.get_public_key() == expected);
   BOOST_CHECK_THROW(moved.sign(digest), fc::exception);
   moved = copy;
   BOOST_CHECK(moved.get_public_key() == expected);
} FC_LOG_AND_RETHROW();

BOOST_AUTO_TEST_CASE(shared_secret_rejected) try {
   auto pq = fixture_key();
   for(const auto& key : {private_key::generate(), private_key::generate_r1(), pq}) {
      BOOST_CHECK_THROW(pq.generate_shared_secret(key.get_public_key()), fc::exception);
      BOOST_CHECK_THROW(key.generate_shared_secret(pq.get_public_key()), fc::exception);
   }

   auto k1 = private_key::generate();
   auto other_k1 = private_key::generate();
   BOOST_CHECK(k1.generate_shared_secret(other_k1.get_public_key()) == other_k1.generate_shared_secret(k1.get_public_key()));
   auto r1 = private_key::generate_r1();
   auto other_r1 = private_key::generate_r1();
   BOOST_CHECK(r1.generate_shared_secret(other_r1.get_public_key()) == other_r1.generate_shared_secret(r1.get_public_key()));
} FC_LOG_AND_RETHROW();

BOOST_AUTO_TEST_CASE(signature_domain_separation) try {
   auto key = fixture_key();
   auto pub = std::get<mldsa87::public_key>(key.get_public_key()._storage);
   std::vector<uint8_t> message(64, 7);
   std::array<std::span<const uint8_t>, 4> contexts = {{
      {mldsa87::signature_context, sizeof(mldsa87::signature_context) - 1},
      {mldsa87::producer_signature_context, sizeof(mldsa87::producer_signature_context) - 1},
      {mldsa87::finality_signature_context, sizeof(mldsa87::finality_signature_context) - 1},
      {mldsa87::finalizer_pop_context, sizeof(mldsa87::finalizer_pop_context) - 1}
   }};

   for(size_t i = 0; i < contexts.size(); ++i) {
      auto sig = key.sign_raw(message, contexts[i]);
      BOOST_REQUIRE_EQUAL(sig.size(), mldsa87::signature_size);
      for(size_t j = 0; j < contexts.size(); ++j)
         BOOST_CHECK_EQUAL(pub.verify_raw(message, sig, contexts[j]), i == j);

      auto changed_message = message;
      changed_message[0] ^= 1;
      BOOST_CHECK(!pub.verify_raw(changed_message, sig, contexts[i]));
      sig.back() ^= 1;
      BOOST_CHECK(!pub.verify_raw(message, sig, contexts[i]));
      sig.pop_back();
      BOOST_CHECK(!pub.verify_raw(message, sig, contexts[i]));
   }
} FC_LOG_AND_RETHROW();

BOOST_AUTO_TEST_CASE(producer_context_envelope) try {
   auto key = fixture_key();
   auto digest = sha256::hash(std::string("producer block signing"));
   std::span<const uint8_t> context(mldsa87::producer_signature_context, sizeof(mldsa87::producer_signature_context) - 1);
   auto block_signature = key.sign_with_context(digest, context);
   auto restored = signature(block_signature.to_string());
   BOOST_CHECK(public_key::recover_with_context(restored, digest, context) == key.get_public_key());
   BOOST_CHECK_THROW(public_key(restored, digest), fc::exception);
   BOOST_CHECK_THROW(public_key::recover_with_context(key.sign(digest), digest, context), fc::exception);
   BOOST_CHECK_THROW(public_key::recover_with_context(restored, sha256::hash(std::string("other block")), context), fc::exception);

   for (const auto& pq : {private_key::generate_mldsa65(), private_key::generate_falcon512(),
                          private_key::generate_falcon1024()}) {
      BOOST_CHECK_THROW(pq.sign_with_context(digest, context), fc::exception);
      BOOST_CHECK_THROW(public_key::recover_with_context(pq.sign(digest), digest, context), fc::exception);
   }

   for(const auto& legacy : {private_key::generate(), private_key::generate_r1()}) {
      BOOST_CHECK_THROW(legacy.sign_with_context(digest, context), fc::exception);
      BOOST_CHECK_THROW(legacy.sign_raw({}, context), fc::exception);
      BOOST_CHECK_THROW(public_key::recover_with_context(legacy.sign(digest), digest, context), fc::exception);
   }
} FC_LOG_AND_RETHROW();

BOOST_AUTO_TEST_CASE(raw_signature_context_boundaries) try {
   auto key = fixture_key();
   auto pub = std::get<mldsa87::public_key>(key.get_public_key()._storage);
   auto digest = sha256::hash(std::string("context size limits"));
   std::vector<uint8_t> context(255, 1);
   auto sig = key.sign_raw({}, context);
   BOOST_CHECK(pub.verify_raw({}, sig, context));
   context.push_back(1);
   BOOST_CHECK(!pub.verify_raw({}, sig, context));
   BOOST_CHECK_THROW(key.sign_raw({}, context), fc::exception);
   BOOST_CHECK_THROW(key.sign_with_context(digest, context), fc::exception);
   BOOST_CHECK(!mldsa87::public_key().verify_raw({}, sig, {}));
   BOOST_CHECK_THROW(mldsa87::private_key().sign_raw({}, {}), fc::exception);
} FC_LOG_AND_RETHROW();

BOOST_AUTO_TEST_SUITE_END()
