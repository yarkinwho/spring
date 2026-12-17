#include <fc/crypto/falcon1024.hpp>
#include <fc/exception/exception.hpp>
#include <openssl/mem.h>
#include <openssl/rand.h>

#include "../../../falcon/upstream/falcon.h"

#include <algorithm>
#include <array>
#include <cstring>

extern "C" int falcon1024_validate_public_key(const uint8_t* data, size_t size);
extern "C" int falcon1024_validate_private_key(const uint8_t* data, size_t size, uint8_t* tmp);

namespace fc::crypto::falcon1024 {

namespace {
   constexpr unsigned logn = 10;
   static_assert(public_key_size == FALCON_PUBKEY_SIZE(logn));
   static_assert(private_key_size == FALCON_PRIVKEY_SIZE(logn));
   static_assert(signature_size == FALCON_SIG_PADDED_SIZE(logn));

   auto signature_message(const sha256& digest) {
      // Falcon has no context parameter. Sign the domain without its trailing NUL.
      constexpr char domain[] = "Antelope-Falcon1024-Digest-v1";
      std::array<uint8_t, sizeof(domain) - 1 + sizeof(sha256)> message;
      std::memcpy(message.data(), domain, sizeof(domain) - 1);
      std::memcpy(message.data() + sizeof(domain) - 1, digest.data(), digest.data_size());
      return message;
   }

   template<size_t N>
   struct secret_buffer : std::array<uint8_t, N> {
      ~secret_buffer() { OPENSSL_cleanse(this->data(), N); }
   };

   struct random_source {
      shake256_context rng;

      random_source() {
         secret_buffer<48> seed;
         FC_ASSERT(RAND_bytes(seed.data(), seed.size()) == 1, "Unable to seed Falcon-1024");
         shake256_init_prng_from_seed(&rng, seed.data(), seed.size());
      }

      ~random_source() { OPENSSL_cleanse(&rng, sizeof(rng)); }
   };
}

struct private_key::encoded_key : secret_buffer<private_key_size> {};
struct private_key::expanded_key : secret_buffer<FALCON_EXPANDEDKEY_SIZE(logn)> {};

public_key::public_key(std::vector<uint8_t> data) : data(std::move(data)) {
   FC_ASSERT(falcon1024_validate_public_key(this->data.data(), this->data.size()), "Invalid Falcon-1024 public key");
}

bool public_key::verify(std::span<const uint8_t> message, std::span<const uint8_t> signature) const {
   if (!valid() || signature.size() != signature_size)
      return false;

   std::array<uint8_t, FALCON_TMPSIZE_VERIFY(logn)> tmp;
   return falcon_verify(signature.data(), signature.size(), FALCON_SIG_PADDED, data.data(), data.size(),
                        message.data(), message.size(), tmp.data(), tmp.size()) == 0;
}

private_key::private_key(std::span<const uint8_t> data) {
   alignas(uint16_t) secret_buffer<8192> tmp;
   FC_ASSERT(falcon1024_validate_private_key(data.data(), data.size(), tmp.data()), "Invalid Falcon-1024 private key");
   auto key = std::make_shared<encoded_key>();
   std::copy(data.begin(), data.end(), key->begin());
   encoded = std::move(key);
}

private_key private_key::generate() {
   random_source source;
   secret_buffer<private_key_size> key;
   secret_buffer<FALCON_TMPSIZE_KEYGEN(logn)> tmp;
   FC_ASSERT(falcon_keygen_make(&source.rng, logn, key.data(), key.size(), nullptr, 0, tmp.data(), tmp.size()) == 0,
             "Unable to generate Falcon-1024 private key");
   return private_key(key);
}

std::span<const uint8_t> private_key::raw_data() const {
   FC_ASSERT(encoded, "Uninitialized Falcon-1024 private key");
   return *encoded;
}

public_key private_key::get_public_key() const {
   const auto key = raw_data();
   std::vector<uint8_t> data(public_key_size);
   secret_buffer<FALCON_TMPSIZE_MAKEPUB(logn)> tmp;
   FC_ASSERT(falcon_make_public(data.data(), data.size(), key.data(), key.size(), tmp.data(), tmp.size()) == 0,
             "Invalid Falcon-1024 private key");
   return public_key(std::move(data));
}

void private_key::expand() {
   if (expanded)
      return;

   // The expanded tree depends on its alignment. Keep it at a stable address across signer copies.
   const auto key = raw_data();
   auto tree = std::make_shared<expanded_key>();
   secret_buffer<FALCON_TMPSIZE_EXPANDPRIV(logn)> tmp;
   FC_ASSERT(falcon_expand_privkey(tree->data(), tree->size(), key.data(), key.size(), tmp.data(), tmp.size()) == 0,
             "Unable to expand Falcon-1024 private key");
   expanded = std::move(tree);
}

std::vector<uint8_t> private_key::sign(std::span<const uint8_t> message) const {
   const auto key = raw_data();
   random_source source;
   std::vector<uint8_t> signature(signature_size);
   size_t size = signature.size();
   int result;
   if (expanded) {
      secret_buffer<FALCON_TMPSIZE_SIGNTREE(logn)> tmp;
      result = falcon_sign_tree(&source.rng, signature.data(), &size, FALCON_SIG_PADDED, expanded->data(),
                                message.data(), message.size(), tmp.data(), tmp.size());
   } else {
      secret_buffer<FALCON_TMPSIZE_SIGNDYN(logn)> tmp;
      result = falcon_sign_dyn(&source.rng, signature.data(), &size, FALCON_SIG_PADDED, key.data(), key.size(),
                               message.data(), message.size(), tmp.data(), tmp.size());
   }
   FC_ASSERT(result == 0 && size == signature_size, "Unable to sign with Falcon-1024");
   return signature;
}

bool private_key::operator==(const private_key& other) const {
   return encoded == other.encoded || (encoded && other.encoded &&
          CRYPTO_memcmp(encoded->data(), other.encoded->data(), private_key_size) == 0);
}

bool private_key::operator<(const private_key& other) const {
   if (!encoded || !other.encoded)
      return !encoded && other.encoded;
   return *encoded < *other.encoded;
}

signature private_key::sign(const sha256& digest, bool) const {
   return signature(get_public_key(), sign(signature_message(digest)));
}

signature::signature(public_key p, std::vector<uint8_t> s) :
   key(std::move(p)), signature_data(std::move(s)) {
   FC_ASSERT(key.valid(), "Invalid Falcon-1024 public key");
   FC_ASSERT(signature_data.size() == signature_size, "Invalid Falcon-1024 signature length");
}

public_key signature::recover(const sha256& digest, bool) const {
   // Always verify the embedded key, including callers that skip ECC canonicality checks.
   FC_ASSERT(key.verify(signature_message(digest), signature_data), "Invalid Falcon-1024 signature");
   return key;
}

size_t signature::get_hash() const {
   const auto digest = sha256::hash(*this);
   size_t result;
   std::memcpy(&result, digest.data(), sizeof(result));
   return result;
}

} // namespace fc::crypto::falcon1024
