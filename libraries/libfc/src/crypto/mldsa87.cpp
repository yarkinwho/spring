#include <fc/crypto/mldsa87.hpp>
#include <fc/scoped_exit.hpp>

#include <openssl/bytestring.h>
#include <openssl/mem.h>
#include <openssl/mldsa.h>

#include <cstring>

namespace fc { namespace crypto { namespace mldsa87 {

static_assert(public_key_size == MLDSA87_PUBLIC_KEY_BYTES);
static_assert(signature_size == MLDSA87_SIGNATURE_BYTES);
static_assert(private_key_seed_size == MLDSA_SEED_BYTES);

namespace {
   bool parse_public_key(const std::vector<uint8_t>& data, MLDSA87_public_key& key) {
      if(data.size() != public_key_size)
         return false;

      CBS encoded_key;
      CBS_init(&encoded_key, data.data(), data.size());
      return MLDSA87_parse_public_key(&key, &encoded_key) == 1;
   }

   public_key public_from_private(const MLDSA87_private_key& key) {
      MLDSA87_public_key pub;
      FC_ASSERT(MLDSA87_public_from_private(&pub, &key) == 1, "Unable to derive ML-DSA-87 public key");
      std::vector<uint8_t> data(public_key_size);
      CBB encoded_key;
      CBB_init_fixed(&encoded_key, data.data(), data.size());
      auto cleanup = fc::make_scoped_exit([&]() { CBB_cleanup(&encoded_key); });
      FC_ASSERT(MLDSA87_marshal_public_key(&encoded_key, &pub) == 1, "Unable to encode ML-DSA-87 public key");
      FC_ASSERT(CBB_len(&encoded_key) == public_key_size, "Invalid ML-DSA-87 public key length");
      return public_key(std::move(data));
   }
}

public_key::public_key(std::vector<uint8_t> data) :
   public_key_data(std::move(data)) {
   FC_ASSERT(valid(), "Invalid ML-DSA-87 public key");
}

bool public_key::valid() const {
   MLDSA87_public_key key;
   return parse_public_key(public_key_data, key);
}

signature::signature(public_key p, std::vector<uint8_t> s) :
   key(std::move(p)), signature_data(std::move(s)) {
   FC_ASSERT(key.valid(), "Invalid ML-DSA-87 public key");
   FC_ASSERT(signature_data.size() == signature_size, "Invalid ML-DSA-87 signature length");
}

public_key signature::recover(const sha256& digest, bool) const {
   FC_ASSERT(signature_data.size() == signature_size, "Invalid ML-DSA-87 signature length");
   MLDSA87_public_key parsed_key;
   FC_ASSERT(parse_public_key(key.public_key_data, parsed_key), "Invalid ML-DSA-87 public key");

   // Verify the embedded key before returning it. The ECC canonicality flag cannot relax this check.
   FC_ASSERT(MLDSA87_verify(&parsed_key, signature_data.data(), signature_data.size(),
                           reinterpret_cast<const uint8_t*>(digest.data()), digest.data_size(),
                           signature_context, sizeof(signature_context) - 1) == 1,
             "Invalid ML-DSA-87 signature");
   return key;
}

size_t signature::get_hash() const {
   sha256::encoder encoder;
   encoder.write(reinterpret_cast<const char*>(key.public_key_data.data()), key.public_key_data.size());
   encoder.write(reinterpret_cast<const char*>(signature_data.data()), signature_data.size());
   auto digest = encoder.result();
   size_t result;
   std::memcpy(&result, digest.data(), sizeof(result));
   return result;
}

private_key::private_key(const seed_type& data) :
   seed(data), initialized(true) {
}

private_key::private_key(private_key&& other) noexcept :
   seed(other.seed), initialized(other.initialized) {
   other.clear();
}

private_key& private_key::operator=(private_key&& other) noexcept {
   if(this != &other) {
      seed = other.seed;
      initialized = other.initialized;
      other.clear();
   }
   return *this;
}

private_key::~private_key() {
   clear();
}

void private_key::clear() {
   OPENSSL_cleanse(seed.data(), seed.size());
   initialized = false;
}

private_key private_key::generate() {
   private_key result;
   MLDSA87_private_key expanded_key;
   auto cleanup = fc::make_scoped_exit([&]() { OPENSSL_cleanse(&expanded_key, sizeof(expanded_key)); });
   std::array<uint8_t, public_key_size> encoded_key;
   FC_ASSERT(MLDSA87_generate_key(encoded_key.data(), result.seed.data(), &expanded_key) == 1,
             "Unable to generate ML-DSA-87 private key");
   result.initialized = true;
   return result;
}

public_key private_key::get_public_key() const {
   FC_ASSERT(initialized, "Uninitialized ML-DSA-87 private key");
   MLDSA87_private_key expanded_key;
   auto cleanup = fc::make_scoped_exit([&]() { OPENSSL_cleanse(&expanded_key, sizeof(expanded_key)); });
   FC_ASSERT(MLDSA87_private_key_from_seed(&expanded_key, seed.data(), seed.size()) == 1,
             "Unable to expand ML-DSA-87 private key");
   return public_from_private(expanded_key);
}

signature private_key::sign(const sha256& digest, bool) const {
   FC_ASSERT(initialized, "Uninitialized ML-DSA-87 private key");
   MLDSA87_private_key expanded_key;
   auto cleanup = fc::make_scoped_exit([&]() { OPENSSL_cleanse(&expanded_key, sizeof(expanded_key)); });
   FC_ASSERT(MLDSA87_private_key_from_seed(&expanded_key, seed.data(), seed.size()) == 1,
             "Unable to expand ML-DSA-87 private key");
   std::vector<uint8_t> data(signature_size);
   FC_ASSERT(MLDSA87_sign(data.data(), &expanded_key,
                         reinterpret_cast<const uint8_t*>(digest.data()), digest.data_size(),
                         signature_context, sizeof(signature_context) - 1) == 1,
             "Unable to sign with ML-DSA-87 private key");
   return signature(public_from_private(expanded_key), std::move(data));
}

}}} // fc::crypto::mldsa87
