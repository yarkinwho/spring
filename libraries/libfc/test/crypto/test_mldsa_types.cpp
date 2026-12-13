#include <boost/test/unit_test.hpp>

#include <fc/crypto/hex.hpp>
#include <fc/crypto/private_key.hpp>
#include <fc/io/json.hpp>

#include <openssl/mldsa.h>

#include <array>
#include <set>
#include <unordered_set>

using namespace fc;
using namespace fc::crypto;

namespace {
   // Keep the expected signing context independent of the production constant.
   constexpr uint8_t expected_context[] = "Antelope-MLDSA87-Digest-v1";

   template<typename T>
   T unpack_exact(const std::vector<char>& data) {
      datastream<const char*> ds(data.data(), data.size());
      T result;
      raw::unpack(ds, result);
      FC_ASSERT(!ds.remaining(), "Trailing bytes after test object");
      return result;
   }

   struct mldsa87_fixture {
      MLDSA87_private_key signing_key;
      std::vector<uint8_t> encoded_key = std::vector<uint8_t>(MLDSA87_PUBLIC_KEY_BYTES);
      sha256 digest = sha256::hash(std::string("FC ML-DSA-87 test"));

      mldsa87_fixture() {
         std::array<uint8_t, MLDSA_SEED_BYTES> seed;
         BOOST_REQUIRE(MLDSA87_generate_key(encoded_key.data(), seed.data(), &signing_key));
      }

      public_key get_public_key() const {
         return public_key(mldsa87::public_key(encoded_key));
      }

      std::vector<uint8_t> sign(const uint8_t* context = expected_context,
                                size_t context_size = sizeof(expected_context) - 1) const {
         std::vector<uint8_t> result(MLDSA87_SIGNATURE_BYTES);
         BOOST_REQUIRE(MLDSA87_sign(result.data(), &signing_key,
                                   reinterpret_cast<const uint8_t*>(digest.data()), digest.data_size(),
                                   context, context_size));
         return result;
      }

      signature wrap(std::vector<uint8_t> data) const {
         return signature(mldsa87::signature(mldsa87::public_key(encoded_key), std::move(data)));
      }
   };
}

BOOST_FIXTURE_TEST_SUITE(mldsa87_types, mldsa87_fixture)

BOOST_AUTO_TEST_CASE(round_trip) try {
   auto pub = get_public_key();
   auto encoded_sig = sign();
   auto sig = wrap(encoded_sig);
   BOOST_CHECK(pub.valid());
   BOOST_CHECK_EQUAL(pub.which(), 3u);
   BOOST_CHECK_EQUAL(sig.which(), 3u);

   std::vector<char> expected_pub = {3};
   expected_pub.insert(expected_pub.end(), encoded_key.begin(), encoded_key.end());
   auto expected_sig = expected_pub;
   expected_sig.insert(expected_sig.end(), encoded_sig.begin(), encoded_sig.end());
   BOOST_CHECK(raw::pack(pub) == expected_pub);
   BOOST_CHECK(raw::pack(sig) == expected_sig);
   BOOST_CHECK_EQUAL(raw::pack_size(pub), 2593u);
   BOOST_CHECK_EQUAL(raw::pack_size(sig), 7220u);
   BOOST_CHECK(unpack_exact<public_key>(expected_pub) == pub);
   BOOST_CHECK(unpack_exact<signature>(expected_sig) == sig);

   auto pub_text = pub.to_string({});
   auto sig_text = sig.to_string();
   BOOST_CHECK_EQUAL(pub_text.substr(0, 12), "PUB_MLDSA87_");
   BOOST_CHECK_EQUAL(sig_text.substr(0, 12), "SIG_MLDSA87_");
   BOOST_CHECK(public_key(pub_text) == pub);
   BOOST_CHECK(signature(sig_text) == sig);
   auto decoded_pub = from_base58(pub_text.substr(12));
   auto decoded_sig = from_base58(sig_text.substr(12));
   BOOST_REQUIRE_EQUAL(decoded_pub.size(), 2596u);
   BOOST_REQUIRE_EQUAL(decoded_sig.size(), 7223u);
   BOOST_CHECK_EQUAL_COLLECTIONS(decoded_pub.begin(), decoded_pub.end() - 4, expected_pub.begin() + 1, expected_pub.end());
   BOOST_CHECK_EQUAL_COLLECTIONS(decoded_sig.begin(), decoded_sig.end() - 4, expected_sig.begin() + 1, expected_sig.end());

   BOOST_CHECK(json::from_string(json::to_string(fc::variant(pub), {})).as<public_key>() == pub);
   BOOST_CHECK(json::from_string(json::to_string(fc::variant(sig), {})).as<signature>() == sig);
} FC_LOG_AND_RETHROW();

BOOST_AUTO_TEST_CASE(signature_binding) try {
   auto sig = wrap(sign());
   auto pub = get_public_key();
   auto wrong_digest = sha256::hash(std::string("another message"));
   auto wrong_context = wrap(sign(nullptr, 0));
   mldsa87_fixture other;
   auto wrong_key = signature(mldsa87::signature(mldsa87::public_key(other.encoded_key), sign()));
   auto changed = sign();
   changed.back() ^= 1;
   auto wrong_signature = wrap(changed);

   for(bool canonical : {false, true}) {
      BOOST_CHECK(public_key(sig, digest, canonical) == pub);
      BOOST_CHECK_THROW(public_key(sig, wrong_digest, canonical), fc::exception);
      BOOST_CHECK_THROW(public_key(wrong_context, digest, canonical), fc::exception);
      BOOST_CHECK_THROW(public_key(wrong_key, digest, canonical), fc::exception);
      BOOST_CHECK_THROW(public_key(wrong_signature, digest, canonical), fc::exception);
   }
} FC_LOG_AND_RETHROW();

BOOST_AUTO_TEST_CASE(invalid_sizes_and_streams) try {
   for(size_t size : {size_t(0), mldsa87::public_key_size - 1, mldsa87::public_key_size + 1}) {
      BOOST_CHECK_THROW(mldsa87::public_key{std::vector<uint8_t>(size)}, fc::exception);
   }
   for(size_t size : {size_t(0), mldsa87::signature_size - 1, mldsa87::signature_size + 1}) {
      BOOST_CHECK_THROW(wrap(std::vector<uint8_t>(size)), fc::exception);
   }

   auto pub = get_public_key();
   auto sig = wrap(sign());
   auto pub_bytes = raw::pack(pub);
   auto sig_bytes = raw::pack(sig);
   pub_bytes.pop_back();
   sig_bytes.pop_back();
   BOOST_CHECK_THROW(unpack_exact<public_key>(pub_bytes), fc::exception);
   BOOST_CHECK_THROW(unpack_exact<signature>(sig_bytes), fc::exception);
   pub_bytes = raw::pack(pub);
   sig_bytes = raw::pack(sig);
   pub_bytes.push_back(0);
   sig_bytes.push_back(0);
   BOOST_CHECK_THROW(unpack_exact<public_key>(pub_bytes), fc::exception);
   BOOST_CHECK_THROW(unpack_exact<signature>(sig_bytes), fc::exception);
   pub_bytes[0] = 4;
   sig_bytes[0] = 4;
   BOOST_CHECK_THROW(unpack_exact<public_key>(pub_bytes), fc::exception);
   BOOST_CHECK_THROW(unpack_exact<signature>(sig_bytes), fc::exception);

   // Concrete parsers must leave subsequent fields to their enclosing object.
   auto nested = raw::pack(std::make_pair(pub, sig));
   BOOST_CHECK((unpack_exact<std::pair<public_key, signature>>(nested) == std::make_pair(pub, sig)));
} FC_LOG_AND_RETHROW();

BOOST_AUTO_TEST_CASE(invalid_text) try {
   auto pub_text = get_public_key().to_string({});
   auto sig_text = wrap(sign()).to_string();
   for(const auto& suffix : {std::string("0"), std::string(" "), std::string("\0hidden", 7)}) {
      BOOST_CHECK_THROW(public_key(pub_text + suffix), fc::exception);
      BOOST_CHECK_THROW(signature(sig_text + suffix), fc::exception);
   }

   auto too_long_pub = std::string(mldsa87::public_key_prefix) + std::string(100000, '1');
   auto too_long_sig = std::string(mldsa87::signature_prefix) + std::string(100000, '1');
   BOOST_CHECK_EXCEPTION(public_key{too_long_pub}, fc::exception, [](const fc::exception& e) {
      return e.to_detail_string().size() < 4096;
   });
   BOOST_CHECK_EXCEPTION(signature{too_long_sig}, fc::exception, [](const fc::exception& e) {
      return e.to_detail_string().size() < 4096;
   });

   auto pub_bytes = from_base58(pub_text.substr(12));
   auto sig_bytes = from_base58(sig_text.substr(12));
   pub_bytes.back() ^= 1;
   sig_bytes.back() ^= 1;
   BOOST_CHECK_THROW(public_key(std::string(mldsa87::public_key_prefix) + to_base58(pub_bytes, {})), fc::exception);
   BOOST_CHECK_EXCEPTION(signature(std::string(mldsa87::signature_prefix) + to_base58(sig_bytes, {})), fc::exception,
                         [](const fc::exception& e) { return e.to_detail_string().size() < 4096; });
   pub_bytes = from_base58(pub_text.substr(12));
   sig_bytes = from_base58(sig_text.substr(12));
   pub_bytes.push_back(0);
   sig_bytes.push_back(0);
   BOOST_CHECK_THROW(public_key(std::string(mldsa87::public_key_prefix) + to_base58(pub_bytes, {})), fc::exception);
   BOOST_CHECK_THROW(signature(std::string(mldsa87::signature_prefix) + to_base58(sig_bytes, {})), fc::exception);

   checksummed_data<mldsa87::public_key> wrong_suite;
   wrong_suite.data = mldsa87::public_key(encoded_key);
   wrong_suite.check = decltype(wrong_suite)::calculate_checksum(wrong_suite.data, "R1");
   BOOST_CHECK_THROW(public_key(std::string(mldsa87::public_key_prefix) + to_base58(raw::pack(wrong_suite), {})), fc::exception);
} FC_LOG_AND_RETHROW();

BOOST_AUTO_TEST_CASE(containers_and_resources) try {
   auto pub = get_public_key();
   auto sig = wrap(sign());
   auto copy = signature(sig.to_string());
   BOOST_CHECK(sig == copy);
   BOOST_CHECK(!(sig < copy));
   BOOST_CHECK(!(copy < sig));
   BOOST_CHECK_EQUAL(hash_value(sig), hash_value(copy));
   std::unordered_set<signature> signatures{sig, copy};
   BOOST_CHECK_EQUAL(signatures.size(), 1u);

   auto another_sig = wrap(sign());
   std::set<public_key> keys{pub, public_key(sig, digest), public_key(another_sig, digest)};
   BOOST_CHECK_EQUAL(keys.size(), 1u);
   auto legacy_key = private_key::generate();
   BOOST_CHECK(legacy_key.get_public_key() < pub);
   BOOST_CHECK(legacy_key.sign(digest) < sig);
   BOOST_CHECK_THROW(legacy_key.generate_shared_secret(pub), std::bad_variant_access);

   auto changed = raw::pack(sig);
   changed.back() ^= 1;
   auto changed_sig = unpack_exact<signature>(changed);
   BOOST_CHECK(sig != changed_sig);
   BOOST_CHECK((sig < changed_sig) == (static_cast<uint8_t>(raw::pack(sig).back()) < static_cast<uint8_t>(changed.back())));
   BOOST_CHECK_EQUAL(sig.variable_size(), 7219u);
   using old_public_storage = std::variant<ecc::public_key_shim, r1::public_key_shim, webauthn::public_key>;
   using old_signature_storage = std::variant<ecc::signature_shim, r1::signature_shim, webauthn::signature>;
   BOOST_CHECK_EQUAL(sizeof(public_key), sizeof(old_public_storage));
   BOOST_CHECK_EQUAL(sizeof(signature), sizeof(old_signature_storage));
} FC_LOG_AND_RETHROW();

BOOST_AUTO_TEST_CASE(defaults_and_moves) try {
   mldsa87::public_key empty_key;
   mldsa87::signature empty_sig;
   BOOST_CHECK(!empty_key.valid());
   BOOST_CHECK_THROW(raw::pack(empty_key), fc::exception);
   BOOST_CHECK_THROW(raw::pack(empty_sig), fc::exception);
   BOOST_CHECK_THROW(empty_sig.recover(digest, false), fc::exception);
   BOOST_CHECK_THROW(signature(empty_sig).to_string(), fc::exception);
   BOOST_CHECK_THROW(mldsa87::signature(empty_key, sign()), fc::exception);

   auto key = mldsa87::public_key(encoded_key);
   auto moved_key = std::move(key);
   BOOST_CHECK(moved_key.valid());
   BOOST_CHECK(!key.valid());
   BOOST_CHECK_THROW(raw::pack(key), fc::exception);
   auto sig = mldsa87::signature(moved_key, sign());
   auto moved_sig = std::move(sig);
   BOOST_CHECK(moved_sig.recover(digest, true) == moved_key);
   BOOST_CHECK_THROW(raw::pack(sig), fc::exception);
   BOOST_CHECK_THROW(sig.recover(digest, true), fc::exception);
} FC_LOG_AND_RETHROW();

BOOST_AUTO_TEST_CASE(legacy_encodings) try {
   const std::array<std::pair<const char*, const char*>, 3> vectors = {{
      {"EOS6MRyAjQq8ud7hVNYcfnVPJqcVpscN5So8BhtHuGYqET5GDW5CV",
       "0002c0ded2bc1f1305fb0faac5e6c03ee3a1924234985427b6167ca569d13df435cf"},
      {"PUB_R1_6EPHFSKVYHBjQgxVGQPrwCxTg7BbZ69H9i4gztN9deKTEXYne4",
       "0102b0deed150ac513f4e0b62d2f7669cb3b36e79e3e7f0a9e021dd013a33eee9c66"},
      {"PUB_WA_WdCPfafVNxVMiW5ybdNs83oWjenQXvSt1F49fg9mv7qrCiRwHj5b38U3ponCFWxQTkDsMC",
       "020220b9dab512e892392a44a9f41f9433c9fbd80db864e9df5889c2407db3acbb9f010d6b656f73642e696e76616c6964"}
   }};
   for(size_t i = 0; i < vectors.size(); ++i) {
      public_key pub(vectors[i].first);
      BOOST_CHECK_EQUAL(pub.which(), i);
      BOOST_CHECK_EQUAL(pub.to_string({}), vectors[i].first);
      BOOST_CHECK_EQUAL(to_hex(raw::pack(pub)), vectors[i].second);
   }

   // Fixed ECC payloads test the codec independently of signature generation.
   const std::array<const char*, 2> signature_vectors = {{
      "SIG_K1_18eZoZozC16DxAWsfGzwNnJfZkCJ3Yw3VEogWoNy59BmoiJN734Q65SP7pvu88BSxoNUG691Agzde6e742NK27B5v6Umn",
      "SIG_R1_18eZoZozC16DxAWsfGzwNnJfZkCJ3Yw3VEogWoNy59BmoiJN734Q65SP7pvu88BSxoNUG691Agzde6e742NK27B4pZmWV"
   }};
   for(size_t i = 0; i < signature_vectors.size(); ++i) {
      signature sig(signature_vectors[i]);
      std::vector<char> expected(66);
      expected[0] = i;
      for(size_t j = 0; j < 65; ++j)
         expected[j + 1] = j;
      BOOST_CHECK_EQUAL(sig.which(), i);
      BOOST_CHECK_EQUAL(sig.to_string(), signature_vectors[i]);
      BOOST_CHECK(raw::pack(sig) == expected);
      BOOST_CHECK_EQUAL(sig.variable_size(), 0u);
   }

   // The WebAuthN assertion is the existing protocol_feature_tests fixture.
   const char* wa_text = "SIG_WA_2AAAuLJS3pLPgkQQPqLsehL6VeRBaAZS7NYM91UYRUrSAEfUvzKN7DCSwhjsDqe74cZNWKUU"
                        "GAHGG8ddSA7cvUxChbfKxLSrDCpwe6MVUqz4PDdyCt5tXhEJmKekxG1o1ucY3LVj8Vi9rRbzAkKPCzW"
                        "qC8cPcUtpLHNG8qUKkQrN4Xuwa9W8rsBiUKwZv1ToLyVhLrJe42pvHYBXicp4E8qec5E4m6SX11KuXE"
                        "RFcV48Mhiie2NyaxdtNtNzQ5XZ5hjBkxRujqejpF4SNHvdAGKRBbvhkiPLA25FD3xoCbrN26z72";
   signature wa_sig(wa_text);
   auto wa_bytes = raw::pack(wa_sig);
   BOOST_CHECK_EQUAL(wa_sig.which(), 2u);
   BOOST_CHECK_EQUAL(wa_sig.to_string(), wa_text);
   BOOST_CHECK_EQUAL(wa_bytes.size(), 220u);
   BOOST_CHECK_EQUAL(sha256::hash(wa_bytes.data(), wa_bytes.size()).str(),
                     "8a75551aeed160caf5c7b4fb76b024ceb1b5d55ee37c17f4e49f6142fdddb860");
   BOOST_CHECK(public_key(wa_sig, sha256("a2256be721c7d090ba13d6c37eee2a06c663473a40950d4f64f0a762dbe13d49")) ==
               public_key(vectors[2].first));

   static_assert(get_index<signature::storage_type, ecc::signature_shim>() == 0);
   static_assert(get_index<signature::storage_type, r1::signature_shim>() == 1);
   static_assert(get_index<signature::storage_type, webauthn::signature>() == 2);
} FC_LOG_AND_RETHROW();

BOOST_AUTO_TEST_SUITE_END()
