#include <boost/test/unit_test.hpp>

#include <fc/crypto/private_key.hpp>
#include <fc/crypto/sha512.hpp>
#include <fc/io/json.hpp>

#include <openssl/bytestring.h>
#include <openssl/mldsa.h>

#include <algorithm>

using namespace fc;
using namespace fc::crypto;

namespace {
   void check_transaction(const private_key& priv, const std::string& suite, uint8_t tag,
                          size_t private_size, size_t public_size, size_t signature_size) {
      const auto digest = sha256::hash(std::string("FC transaction"));
      const auto pub = priv.get_public_key();
      const auto sig = priv.sign(digest);
      const auto priv_bytes = raw::pack(priv);
      const auto pub_bytes = raw::pack(pub);
      auto sig_bytes = raw::pack(sig);
      BOOST_REQUIRE_EQUAL(priv_bytes.size(), 1 + private_size);
      BOOST_REQUIRE_EQUAL(pub_bytes.size(), 1 + public_size);
      BOOST_REQUIRE_EQUAL(sig_bytes.size(), 1 + public_size + signature_size);
      BOOST_CHECK_EQUAL(priv_bytes.front(), tag - 1);
      BOOST_CHECK_EQUAL(pub.which(), tag);
      BOOST_CHECK_EQUAL(sig.which(), tag);
      BOOST_CHECK_EQUAL(sig.variable_size(), public_size + signature_size);
      BOOST_CHECK(std::equal(pub_bytes.begin(), pub_bytes.end(), sig_bytes.begin()));
      BOOST_CHECK(raw::unpack<private_key>(priv_bytes) == priv);
      BOOST_CHECK(raw::unpack<public_key>(pub_bytes) == pub);
      BOOST_CHECK(raw::unpack<signature>(sig_bytes) == sig);

      const auto priv_text = priv.to_string({});
      const auto pub_text = pub.to_string({});
      const auto sig_text = sig.to_string();
      BOOST_CHECK(priv_text.starts_with("PVT_" + suite + "_"));
      BOOST_CHECK(pub_text.starts_with("PUB_" + suite + "_"));
      BOOST_CHECK(sig_text.starts_with("SIG_" + suite + "_"));
      BOOST_CHECK(private_key(priv_text) == priv);
      BOOST_CHECK(public_key(pub_text) == pub);
      BOOST_CHECK(signature(sig_text) == sig);
      BOOST_CHECK_EQUAL(hash_value(signature(sig_text)), hash_value(sig));
      BOOST_CHECK(json::from_string(json::to_string(fc::variant(sig), {})).as<signature>() == sig);
      BOOST_CHECK_THROW(private_key{priv_text + "0"}, parse_error_exception);
      BOOST_CHECK_THROW(public_key{pub_text + "0"}, fc::exception);
      BOOST_CHECK_THROW(signature{sig_text + "0"}, fc::exception);
      BOOST_CHECK_THROW(public_key{"PUB_" + suite + "_" + std::string(100000, '1')}, fc::exception);
      BOOST_CHECK_THROW(signature{"SIG_" + suite + "_" + std::string(100000, '1')}, fc::exception);

      for (bool canonical : {false, true}) {
         BOOST_CHECK(public_key(sig, digest, canonical) == pub);
         BOOST_CHECK_THROW(public_key(sig, sha256(), canonical), fc::exception);
      }
      sig_bytes.back() ^= 1;
      BOOST_CHECK_THROW(public_key(raw::unpack<signature>(sig_bytes), digest, false), fc::exception);
      sig_bytes.pop_back();
      BOOST_CHECK_THROW(raw::unpack<signature>(sig_bytes), fc::exception);
      const auto k1 = private_key::generate();
      BOOST_CHECK_THROW(k1.generate_shared_secret(pub), fc::exception);
      BOOST_CHECK_THROW(priv.generate_shared_secret(k1.get_public_key()), fc::exception);
   }
}

BOOST_AUTO_TEST_SUITE(pq_transaction_types)

BOOST_AUTO_TEST_CASE(account_key_ids) try {
   static_assert(std::variant_size_v<public_key::storage_type> == 11);
   static_assert(std::variant_size_v<signature::storage_type> == 7);
   static_assert(std::variant_size_v<private_key::storage_type> == 6);

   for (const auto& priv : {private_key::generate_mldsa87(), private_key::generate_falcon1024(),
                            private_key::generate_mldsa65(), private_key::generate_falcon512()}) {
      const auto pub = priv.get_public_key();
      const auto bytes = raw::pack(pub);
      const auto expected = pub.which() <= 4 ? key_hash::sha512 : key_hash::sha256;
      for (const auto hash : {key_hash::sha256, key_hash::sha512}) {
         const auto id = pub.to_key_id(hash);
         BOOST_CHECK(id.is_key_id());
         BOOST_CHECK(!id.valid());
         BOOST_CHECK_EQUAL(id.which(), pub.which() + 4);
         BOOST_CHECK_EQUAL(id.key_type(), pub.which());
         BOOST_CHECK(id.id_hash() == hash);
         BOOST_CHECK_EQUAL(is_key_hash_allowed(pub.which(), hash), hash == expected);
         BOOST_CHECK_EQUAL(id == pub.to_key_id(), hash == expected);
         BOOST_CHECK_THROW(id.to_key_id(), fc::exception);

         // Reconstruct the domain and tag order independently of to_key_id().
         std::string message = "Antelope-KeyID-v1";
         message.push_back(bytes.front());
         message.push_back(static_cast<char>(hash));
         message.append(bytes.data() + 1, bytes.size() - 1);
         auto packed = raw::pack(id);
         BOOST_REQUIRE_EQUAL(packed.size(), hash == key_hash::sha256 ? 34u : 66u);
         BOOST_CHECK_EQUAL(packed[0], pub.which() + 4);
         BOOST_CHECK_EQUAL(packed[1], static_cast<char>(hash));
         if (hash == key_hash::sha256) {
            const auto digest = sha256::hash(message);
            BOOST_CHECK(std::equal(packed.begin() + 2, packed.end(), digest.data()));
         } else {
            const auto digest = sha512::hash(message);
            BOOST_CHECK(std::equal(packed.begin() + 2, packed.end(), digest.data()));
         }
         BOOST_CHECK(raw::unpack<public_key>(packed) == id);
         BOOST_CHECK(public_key(id.to_string({})) == id);
         packed.pop_back();
         BOOST_CHECK_THROW(raw::unpack<public_key>(packed), fc::exception);
         packed[1] = 2;
         BOOST_CHECK_THROW(raw::unpack<public_key>(packed), fc::exception);
      }
   }
   BOOST_CHECK_THROW(private_key::generate().get_public_key().to_key_id(), fc::exception);
} FC_LOG_AND_RETHROW();

BOOST_AUTO_TEST_CASE(mldsa65_transaction) try {
   const auto priv = private_key::generate_mldsa65();
   check_transaction(priv, "MLDSA65", 5, 32, 1952, 3309);

   // Check the context independently of the FC signer and verifier.
   const auto digest = sha256::hash(std::string("ML-DSA-65 transaction"));
   const auto bytes = raw::pack(priv.sign(digest));
   const auto* key = reinterpret_cast<const uint8_t*>(bytes.data() + 1);
   const auto* sig = key + MLDSA65_PUBLIC_KEY_BYTES;
   CBS encoded;
   CBS_init(&encoded, key, MLDSA65_PUBLIC_KEY_BYTES);
   MLDSA65_public_key parsed;
   BOOST_REQUIRE(MLDSA65_parse_public_key(&parsed, &encoded));
   constexpr uint8_t context[] = "Antelope-MLDSA65-Digest-v1";
   BOOST_CHECK(MLDSA65_verify(&parsed, sig, MLDSA65_SIGNATURE_BYTES, digest.to_uint8_span().data(),
                              digest.data_size(), context, sizeof(context) - 1));
   BOOST_CHECK(!MLDSA65_verify(&parsed, sig, MLDSA65_SIGNATURE_BYTES, digest.to_uint8_span().data(),
                               digest.data_size(), mldsa87::signature_context, sizeof(mldsa87::signature_context) - 1));

   // The two ML-DSA suites share a seed length but have distinct checksums.
   auto wrong_suite = priv.to_string({});
   wrong_suite.replace(0, const_strlen(mldsa65::private_key_prefix), mldsa87::private_key_prefix);
   BOOST_CHECK_THROW(private_key{wrong_suite}, parse_error_exception);
} FC_LOG_AND_RETHROW();

BOOST_AUTO_TEST_CASE(falcon512_transaction) try {
   const auto priv = private_key::generate_falcon512();
   check_transaction(priv, "FALCON512", 6, 1281, 897, 666);

   const auto digest = sha256::hash(std::string("Falcon-512 transaction"));
   const auto bytes = raw::pack(priv.sign(digest));
   const auto pub = std::get<falcon512::public_key>(priv.get_public_key()._storage);
   const auto* sig = reinterpret_cast<const uint8_t*>(bytes.data() + 1 + falcon512::public_key_size);
   const std::string domain = "Antelope-Falcon512-Digest-v1";
   std::vector<uint8_t> message(domain.begin(), domain.end());
   message.insert(message.end(), digest.to_uint8_span().begin(), digest.to_uint8_span().end());
   BOOST_CHECK(pub.verify(message, {sig, falcon512::signature_size}));
   BOOST_CHECK(!pub.verify(digest.to_uint8_span(), {sig, falcon512::signature_size}));

   auto native = falcon512::private_key::generate();
   const auto expected = native.get_public_key();
   native.expand();
   const auto copy = native;
   BOOST_CHECK(copy.sign(digest).recover(digest, false) == expected);
   BOOST_CHECK_THROW(falcon512::signature(expected, copy.sign(digest.to_uint8_span())).recover(digest, false), fc::exception);

   auto key = raw::pack(priv);
   key[1] = 0x5a; // Falcon-1024 private-key header.
   BOOST_CHECK_THROW(raw::unpack<private_key>(key), fc::exception);
   key = raw::pack(priv);
   key.back() ^= 1;
   BOOST_CHECK_THROW(raw::unpack<private_key>(key), fc::exception);
   auto public_bytes = raw::pack(priv.get_public_key());
   public_bytes[1] = 10;
   BOOST_CHECK_THROW(raw::unpack<public_key>(public_bytes), fc::exception);
   public_bytes[1] = 9;
   public_bytes[2] = public_bytes[3] = char(0xff);
   BOOST_CHECK_THROW(raw::unpack<public_key>(public_bytes), fc::exception);
} FC_LOG_AND_RETHROW();

BOOST_AUTO_TEST_SUITE_END()
