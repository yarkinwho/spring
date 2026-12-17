#include <boost/test/unit_test.hpp>

#include <fc/crypto/private_key.hpp>

#include <algorithm>

using namespace fc;
using namespace fc::crypto;

BOOST_AUTO_TEST_SUITE(falcon1024_types)

BOOST_AUTO_TEST_CASE(encoding_and_recovery) try {
   const auto priv = private_key::generate_falcon1024();
   const auto pub = priv.get_public_key();
   const auto digest = sha256::hash(std::string("Falcon-1024 transaction"));
   const auto sig = priv.sign(digest);
   BOOST_CHECK_EQUAL(pub.which(), 4u);
   BOOST_CHECK_EQUAL(sig.which(), 4u);
   BOOST_CHECK_EQUAL(sig.variable_size(), 3073u);
   BOOST_CHECK_EQUAL(raw::pack_size(priv), 2306u);
   BOOST_CHECK_EQUAL(raw::pack_size(pub), 1794u);
   BOOST_CHECK_EQUAL(raw::pack_size(sig), 3074u);
   BOOST_CHECK_EQUAL(raw::pack(priv).front(), 3);
   BOOST_CHECK_EQUAL(raw::pack(pub).front(), 4);
   BOOST_CHECK_EQUAL(raw::pack(sig).front(), 4);
   BOOST_CHECK(priv.to_string({}).starts_with("PVT_FALCON1024_"));
   BOOST_CHECK(pub.to_string({}).starts_with("PUB_FALCON1024_"));
   BOOST_CHECK(sig.to_string().starts_with("SIG_FALCON1024_"));
   BOOST_CHECK(private_key(priv.to_string({})) == priv);
   BOOST_CHECK(public_key(pub.to_string({})) == pub);
   BOOST_CHECK(signature(sig.to_string()) == sig);
   BOOST_CHECK(raw::unpack<private_key>(raw::pack(priv)) == priv);
   BOOST_CHECK(raw::unpack<public_key>(raw::pack(pub)) == pub);
   BOOST_CHECK(raw::unpack<signature>(raw::pack(sig)) == sig);
   BOOST_CHECK(public_key(sig, digest, false) == pub);
   BOOST_CHECK(public_key(sig, digest, true) == pub);
   BOOST_CHECK_EQUAL(hash_value(signature(sig.to_string())), hash_value(sig));
   BOOST_CHECK(private_key::generate_mldsa87().get_public_key() < pub);
} FC_LOG_AND_RETHROW();

BOOST_AUTO_TEST_CASE(reject_invalid_signatures) try {
   const auto key = private_key::generate_falcon1024();
   const auto digest = sha256::hash(std::string("domain binding"));
   const auto sig = key.sign(digest);
   BOOST_CHECK_THROW(public_key(sig, sha256(), false), fc::exception);

   auto bytes = raw::pack(sig);
   const auto other = raw::pack(private_key::generate_falcon1024().get_public_key());
   std::copy(other.begin(), other.end(), bytes.begin());
   BOOST_CHECK_THROW(public_key(raw::unpack<signature>(bytes), digest), fc::exception);
   bytes = raw::pack(sig);
   bytes.back() ^= 1;
   BOOST_CHECK_THROW(public_key(raw::unpack<signature>(bytes), digest, false), fc::exception);
   bytes.pop_back();
   BOOST_CHECK_THROW(raw::unpack<signature>(bytes), fc::exception);

   auto native = falcon1024::private_key::generate();
   const auto pub = native.get_public_key();
   const auto raw_sig = native.sign(digest.to_uint8_span());
   BOOST_CHECK(pub.verify(digest.to_uint8_span(), raw_sig));
   BOOST_CHECK_THROW(falcon1024::signature(pub, raw_sig).recover(digest, false), fc::exception);
   native.expand();
   BOOST_CHECK(native.sign(digest).recover(digest, false) == pub);
} FC_LOG_AND_RETHROW();

BOOST_AUTO_TEST_CASE(reject_invalid_keys) try {
   const auto priv = private_key::generate_falcon1024();
   const auto k1 = private_key::generate();
   BOOST_CHECK_THROW(k1.generate_shared_secret(priv.get_public_key()), fc::exception);
   BOOST_CHECK_THROW(priv.generate_shared_secret(k1.get_public_key()), fc::exception);
   const auto text = priv.to_string({});
   auto bad = text;
   bad.back() = bad.back() == '1' ? '2' : '1';
   BOOST_CHECK_THROW(private_key{bad}, parse_error_exception);
   BOOST_CHECK_THROW(private_key{text + "0"}, parse_error_exception);
   BOOST_CHECK_THROW(public_key{"PUB_FALCON1024_" + std::string(3000, '1')}, fc::exception);
   BOOST_CHECK_THROW(signature{"SIG_FALCON1024_" + std::string(5000, '1')}, fc::exception);
   auto bytes = raw::pack(priv);
   bytes.back() ^= 1;
   BOOST_CHECK_THROW(raw::unpack<private_key>(bytes), fc::exception);
   auto key = raw::pack(priv.get_public_key());
   key[2] = key[3] = char(0xff);
   BOOST_CHECK_THROW(raw::unpack<public_key>(key), fc::exception);
   falcon1024::private_key empty;
   BOOST_CHECK_THROW(empty.expand(), fc::exception);
   BOOST_CHECK_THROW(empty.sign(sha256()), fc::exception);
} FC_LOG_AND_RETHROW();

BOOST_AUTO_TEST_SUITE_END()
