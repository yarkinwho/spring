#include <boost/test/unit_test.hpp>

#include <openssl/bytestring.h>
#include <openssl/mldsa.h>

#include <array>

// Exercise the bundled backend without introducing a chain key or wire format.
BOOST_AUTO_TEST_SUITE(mldsa_backend)

BOOST_AUTO_TEST_CASE(seed_round_trip) {
   std::array<uint8_t, MLDSA87_PUBLIC_KEY_BYTES> encoded_public_key;
   std::array<uint8_t, MLDSA_SEED_BYTES> seed;
   MLDSA87_private_key private_key, restored_private_key;
   MLDSA87_public_key restored_public_key;

   BOOST_REQUIRE(MLDSA87_generate_key(encoded_public_key.data(), seed.data(), &private_key));
   BOOST_REQUIRE(MLDSA87_private_key_from_seed(&restored_private_key, seed.data(), seed.size()));
   BOOST_REQUIRE(MLDSA87_public_from_private(&restored_public_key, &restored_private_key));

   bssl::ScopedCBB encoded_restored_key;
   BOOST_REQUIRE(CBB_init(encoded_restored_key.get(), encoded_public_key.size()));
   BOOST_REQUIRE(MLDSA87_marshal_public_key(encoded_restored_key.get(), &restored_public_key));
   BOOST_REQUIRE_EQUAL(CBB_len(encoded_restored_key.get()), encoded_public_key.size());
   BOOST_CHECK_EQUAL_COLLECTIONS(encoded_public_key.begin(), encoded_public_key.end(),
                                 CBB_data(encoded_restored_key.get()),
                                 CBB_data(encoded_restored_key.get()) + CBB_len(encoded_restored_key.get()));

   BOOST_CHECK(!MLDSA87_private_key_from_seed(&restored_private_key, seed.data(), seed.size() - 1));
   CBS truncated_key;
   CBS_init(&truncated_key, encoded_public_key.data(), encoded_public_key.size() - 1);
   BOOST_CHECK(!MLDSA87_parse_public_key(&restored_public_key, &truncated_key));
}

BOOST_AUTO_TEST_CASE(signature_binding) {
   std::array<uint8_t, MLDSA87_PUBLIC_KEY_BYTES> encoded_public_key;
   std::array<uint8_t, MLDSA_SEED_BYTES> seed;
   std::array<uint8_t, MLDSA87_SIGNATURE_BYTES> signature;
   std::array<uint8_t, 32> digest{};
   constexpr uint8_t context[] = "Antelope-MLDSA87-Digest-v1";
   MLDSA87_private_key private_key;
   MLDSA87_public_key public_key;

   BOOST_REQUIRE(MLDSA87_generate_key(encoded_public_key.data(), seed.data(), &private_key));
   CBS encoded_key;
   CBS_init(&encoded_key, encoded_public_key.data(), encoded_public_key.size());
   BOOST_REQUIRE(MLDSA87_parse_public_key(&public_key, &encoded_key));
   BOOST_REQUIRE(MLDSA87_sign(signature.data(), &private_key, digest.data(), digest.size(),
                             context, sizeof(context) - 1));
   BOOST_REQUIRE(MLDSA87_verify(&public_key, signature.data(), signature.size(), digest.data(),
                               digest.size(), context, sizeof(context) - 1));

   digest[0] ^= 1;
   BOOST_CHECK(!MLDSA87_verify(&public_key, signature.data(), signature.size(), digest.data(),
                               digest.size(), context, sizeof(context) - 1));
   digest[0] ^= 1;
   BOOST_CHECK(!MLDSA87_verify(&public_key, signature.data(), signature.size(), digest.data(),
                               digest.size(), nullptr, 0));
   BOOST_CHECK(!MLDSA87_verify(&public_key, signature.data(), signature.size() - 1, digest.data(),
                               digest.size(), context, sizeof(context) - 1));

   seed[0] ^= 1;
   MLDSA87_private_key other_private_key;
   MLDSA87_public_key other_public_key;
   BOOST_REQUIRE(MLDSA87_private_key_from_seed(&other_private_key, seed.data(), seed.size()));
   BOOST_REQUIRE(MLDSA87_public_from_private(&other_public_key, &other_private_key));
   BOOST_CHECK(!MLDSA87_verify(&other_public_key, signature.data(), signature.size(), digest.data(),
                               digest.size(), context, sizeof(context) - 1));

   signature.back() ^= 1;
   BOOST_CHECK(!MLDSA87_verify(&public_key, signature.data(), signature.size(), digest.data(),
                               digest.size(), context, sizeof(context) - 1));
}

BOOST_AUTO_TEST_SUITE_END()
