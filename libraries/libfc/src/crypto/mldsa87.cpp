#include <fc/crypto/mldsa87.hpp>

#include <openssl/bytestring.h>
#include <openssl/mldsa.h>

#include <cstring>

namespace fc { namespace crypto { namespace mldsa87 {

static_assert(public_key_size == MLDSA87_PUBLIC_KEY_BYTES);
static_assert(signature_size == MLDSA87_SIGNATURE_BYTES);

namespace {
   bool parse_public_key(const std::vector<uint8_t>& data, MLDSA87_public_key& key) {
      if(data.size() != public_key_size)
         return false;

      CBS encoded_key;
      CBS_init(&encoded_key, data.data(), data.size());
      return MLDSA87_parse_public_key(&key, &encoded_key) == 1;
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

}}} // fc::crypto::mldsa87
