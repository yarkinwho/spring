#include <fc/crypto/falcon1024.hpp>
#include <fc/crypto/falcon512.hpp>
#include <fc/exception/exception.hpp>
#include <openssl/mem.h>
#include <openssl/rand.h>

#include "../../../falcon/upstream/falcon.h"

#include <algorithm>
#include <array>
#include <cstring>

extern "C" int falcon_validate_public_key(unsigned logn, const uint8_t* data, size_t size);
extern "C" int falcon_validate_private_key(unsigned logn, const uint8_t* data, size_t size, uint8_t* tmp);

namespace fc::crypto::falcon {

namespace {
   template<typename Params>
   constexpr bool valid_sizes() {
      return Params::public_key_size == FALCON_PUBKEY_SIZE(Params::logn) &&
             Params::private_key_size == FALCON_PRIVKEY_SIZE(Params::logn) &&
             Params::signature_size == FALCON_SIG_PADDED_SIZE(Params::logn);
   }

   static_assert(valid_sizes<falcon1024::parameters>());
   static_assert(valid_sizes<falcon512::parameters>());

   template<typename Params>
   auto signature_message(const sha256& digest) {
      // Falcon has no context parameter. Sign the domain without its trailing NUL.
      constexpr auto& domain = Params::signature_context;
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
         FC_ASSERT(RAND_bytes(seed.data(), seed.size()) == 1, "Unable to seed Falcon");
         shake256_init_prng_from_seed(&rng, seed.data(), seed.size());
      }

      ~random_source() { OPENSSL_cleanse(&rng, sizeof(rng)); }
   };
}

template<typename Params>
struct private_key<Params>::encoded_key : secret_buffer<Params::private_key_size> {};

template<typename Params>
struct private_key<Params>::expanded_key : secret_buffer<FALCON_EXPANDEDKEY_SIZE(Params::logn)> {};

template<typename Params>
public_key<Params>::public_key(std::vector<uint8_t> data) : data(std::move(data)) {
   FC_ASSERT(falcon_validate_public_key(Params::logn, this->data.data(), this->data.size()), "Invalid Falcon public key");
}

template<typename Params>
bool public_key<Params>::verify(std::span<const uint8_t> message, std::span<const uint8_t> signature) const {
   if (!valid() || signature.size() != Params::signature_size)
      return false;

   std::array<uint8_t, FALCON_TMPSIZE_VERIFY(Params::logn)> tmp;
   return falcon_verify(signature.data(), signature.size(), FALCON_SIG_PADDED, data.data(), data.size(),
                        message.data(), message.size(), tmp.data(), tmp.size()) == 0;
}

template<typename Params>
private_key<Params>::private_key(std::span<const uint8_t> data) {
   alignas(uint16_t) secret_buffer<8 << Params::logn> tmp;
   FC_ASSERT(falcon_validate_private_key(Params::logn, data.data(), data.size(), tmp.data()), "Invalid Falcon private key");
   auto key = std::make_shared<encoded_key>();
   std::copy(data.begin(), data.end(), key->begin());
   encoded = std::move(key);
}

template<typename Params>
private_key<Params> private_key<Params>::generate() {
   random_source source;
   secret_buffer<Params::private_key_size> key;
   secret_buffer<FALCON_TMPSIZE_KEYGEN(Params::logn)> tmp;
   FC_ASSERT(falcon_keygen_make(&source.rng, Params::logn, key.data(), key.size(), nullptr, 0, tmp.data(), tmp.size()) == 0,
             "Unable to generate Falcon private key");
   return private_key(key);
}

template<typename Params>
std::span<const uint8_t> private_key<Params>::raw_data() const {
   FC_ASSERT(encoded, "Uninitialized Falcon private key");
   return *encoded;
}

template<typename Params>
public_key<Params> private_key<Params>::get_public_key() const {
   const auto key = raw_data();
   std::vector<uint8_t> data(Params::public_key_size);
   secret_buffer<FALCON_TMPSIZE_MAKEPUB(Params::logn)> tmp;
   FC_ASSERT(falcon_make_public(data.data(), data.size(), key.data(), key.size(), tmp.data(), tmp.size()) == 0,
             "Invalid Falcon private key");
   return public_key<Params>(std::move(data));
}

template<typename Params>
void private_key<Params>::expand() {
   if (expanded)
      return;

   // The expanded tree depends on its alignment. Keep it at a stable address across signer copies.
   const auto key = raw_data();
   auto tree = std::make_shared<expanded_key>();
   secret_buffer<FALCON_TMPSIZE_EXPANDPRIV(Params::logn)> tmp;
   FC_ASSERT(falcon_expand_privkey(tree->data(), tree->size(), key.data(), key.size(), tmp.data(), tmp.size()) == 0,
             "Unable to expand Falcon private key");
   expanded = std::move(tree);
}

template<typename Params>
std::vector<uint8_t> private_key<Params>::sign(std::span<const uint8_t> message) const {
   const auto key = raw_data();
   random_source source;
   std::vector<uint8_t> signature(Params::signature_size);
   size_t size = signature.size();
   int result;
   if (expanded) {
      secret_buffer<FALCON_TMPSIZE_SIGNTREE(Params::logn)> tmp;
      result = falcon_sign_tree(&source.rng, signature.data(), &size, FALCON_SIG_PADDED, expanded->data(),
                                message.data(), message.size(), tmp.data(), tmp.size());
   } else {
      secret_buffer<FALCON_TMPSIZE_SIGNDYN(Params::logn)> tmp;
      result = falcon_sign_dyn(&source.rng, signature.data(), &size, FALCON_SIG_PADDED, key.data(), key.size(),
                               message.data(), message.size(), tmp.data(), tmp.size());
   }
   FC_ASSERT(result == 0 && size == Params::signature_size, "Unable to sign with Falcon");
   return signature;
}

template<typename Params>
bool private_key<Params>::operator==(const private_key& other) const {
   return encoded == other.encoded || (encoded && other.encoded &&
          CRYPTO_memcmp(encoded->data(), other.encoded->data(), Params::private_key_size) == 0);
}

template<typename Params>
bool private_key<Params>::operator<(const private_key& other) const {
   if (!encoded || !other.encoded)
      return !encoded && other.encoded;
   return *encoded < *other.encoded;
}

template<typename Params>
signature<Params> private_key<Params>::sign(const sha256& digest, bool) const {
   return signature<Params>(get_public_key(), sign(signature_message<Params>(digest)));
}

template<typename Params>
signature<Params>::signature(public_key<Params> p, std::vector<uint8_t> s) :
   key(std::move(p)), signature_data(std::move(s)) {
   FC_ASSERT(key.valid(), "Invalid Falcon public key");
   FC_ASSERT(signature_data.size() == Params::signature_size, "Invalid Falcon signature length");
}

template<typename Params>
public_key<Params> signature<Params>::recover(const sha256& digest, bool) const {
   // Always verify the embedded key, including callers that skip ECC canonicality checks.
   FC_ASSERT(key.verify(signature_message<Params>(digest), signature_data), "Invalid Falcon signature");
   return key;
}

template<typename Params>
size_t signature<Params>::get_hash() const {
   const auto digest = sha256::hash(*this);
   size_t result;
   std::memcpy(&result, digest.data(), sizeof(result));
   return result;
}

template class public_key<falcon1024::parameters>;
template class signature<falcon1024::parameters>;
template class private_key<falcon1024::parameters>;
template class public_key<falcon512::parameters>;
template class signature<falcon512::parameters>;
template class private_key<falcon512::parameters>;

} // namespace fc::crypto::falcon
