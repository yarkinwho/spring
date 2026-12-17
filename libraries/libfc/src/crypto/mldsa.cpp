#include <fc/crypto/mldsa65.hpp>
#include <fc/crypto/mldsa87.hpp>

#include <openssl/bytestring.h>
#include <openssl/mem.h>
#include <openssl/mldsa.h>

#include <cstring>

namespace fc::crypto::mldsa {

namespace {
   template<typename Params>
   struct backend;

   template<>
   struct backend<mldsa65::parameters> {
      static_assert(mldsa65::public_key_size == MLDSA65_PUBLIC_KEY_BYTES);
      static_assert(mldsa65::signature_size == MLDSA65_SIGNATURE_BYTES);
      static_assert(mldsa65::private_key_seed_size == MLDSA_SEED_BYTES);

      using public_key = MLDSA65_public_key;
      using private_key = MLDSA65_private_key;
      static constexpr auto generate_key = MLDSA65_generate_key;
      static constexpr auto private_key_from_seed = MLDSA65_private_key_from_seed;
      static constexpr auto public_from_private = MLDSA65_public_from_private;
      static constexpr auto marshal_public_key = MLDSA65_marshal_public_key;
      static constexpr auto parse_public_key = MLDSA65_parse_public_key;
      static constexpr auto sign = MLDSA65_sign;
      static constexpr auto verify = MLDSA65_verify;
   };

   template<>
   struct backend<mldsa87::parameters> {
      static_assert(mldsa87::public_key_size == MLDSA87_PUBLIC_KEY_BYTES);
      static_assert(mldsa87::signature_size == MLDSA87_SIGNATURE_BYTES);
      static_assert(mldsa87::private_key_seed_size == MLDSA_SEED_BYTES);

      using public_key = MLDSA87_public_key;
      using private_key = MLDSA87_private_key;
      static constexpr auto generate_key = MLDSA87_generate_key;
      static constexpr auto private_key_from_seed = MLDSA87_private_key_from_seed;
      static constexpr auto public_from_private = MLDSA87_public_from_private;
      static constexpr auto marshal_public_key = MLDSA87_marshal_public_key;
      static constexpr auto parse_public_key = MLDSA87_parse_public_key;
      static constexpr auto sign = MLDSA87_sign;
      static constexpr auto verify = MLDSA87_verify;
   };

   template<typename Params>
   bool parse_public_key(const std::vector<uint8_t>& data, typename backend<Params>::public_key& key) {
      if (data.size() != Params::public_key_size)
         return false;

      CBS encoded_key;
      CBS_init(&encoded_key, data.data(), data.size());
      return backend<Params>::parse_public_key(&key, &encoded_key) == 1;
   }

   // Keep BoringSSL's expanded secret local to a single operation.
   template<typename Params>
   struct expanded_key {
      typename backend<Params>::private_key key;

      ~expanded_key() { OPENSSL_cleanse(&key, sizeof(key)); }

      void expand(const typename private_key<Params>::seed_type& seed) {
         FC_ASSERT(backend<Params>::private_key_from_seed(&key, seed.data(), seed.size()) == 1,
                   "Unable to expand ML-DSA private key");
      }

      public_key<Params> get_public_key() const {
         typename backend<Params>::public_key pub;
         FC_ASSERT(backend<Params>::public_from_private(&pub, &key) == 1, "Unable to derive ML-DSA public key");
         std::vector<uint8_t> data(Params::public_key_size);
         bssl::ScopedCBB encoded_key;
         CBB_init_fixed(encoded_key.get(), data.data(), data.size());
         FC_ASSERT(backend<Params>::marshal_public_key(encoded_key.get(), &pub) == 1, "Unable to encode ML-DSA public key");
         FC_ASSERT(CBB_len(encoded_key.get()) == data.size(), "Invalid ML-DSA public key length");
         return public_key<Params>(std::move(data));
      }

      std::vector<uint8_t> sign(std::span<const uint8_t> message, std::span<const uint8_t> context) const {
         FC_ASSERT(context.size() <= 255, "ML-DSA context exceeds 255 bytes");
         std::vector<uint8_t> data(Params::signature_size);
         FC_ASSERT(backend<Params>::sign(data.data(), &key, message.data(), message.size(), context.data(), context.size()) == 1,
                   "Unable to sign with ML-DSA private key");
         return data;
      }
   };
}

template<typename Params>
public_key<Params>::public_key(std::vector<uint8_t> data) : data(std::move(data)) {
   FC_ASSERT(valid(), "Invalid ML-DSA public key");
}

template<typename Params>
bool public_key<Params>::valid() const {
   typename backend<Params>::public_key key;
   return parse_public_key<Params>(data, key);
}

template<typename Params>
bool public_key<Params>::verify_raw(std::span<const uint8_t> message, std::span<const uint8_t> signature,
                                    std::span<const uint8_t> context) const {
   if (signature.size() != Params::signature_size || context.size() > 255)
      return false;

   typename backend<Params>::public_key key;
   if (!parse_public_key<Params>(data, key))
      return false;

   return backend<Params>::verify(&key, signature.data(), signature.size(), message.data(), message.size(),
                                  context.data(), context.size()) == 1;
}

template<typename Params>
signature<Params>::signature(public_key<Params> p, std::vector<uint8_t> s) :
   key(std::move(p)), signature_data(std::move(s)) {
   FC_ASSERT(key.valid(), "Invalid ML-DSA public key");
   FC_ASSERT(signature_data.size() == Params::signature_size, "Invalid ML-DSA signature length");
}

template<typename Params>
public_key<Params> signature<Params>::recover(const sha256& digest, bool) const {
   return recover_with_context(digest, {Params::signature_context, sizeof(Params::signature_context) - 1});
}

template<typename Params>
public_key<Params> signature<Params>::recover_with_context(const sha256& digest, std::span<const uint8_t> context) const {
   // Verify the embedded key before returning it. The ECC canonicality flag cannot relax this check.
   FC_ASSERT(key.verify_raw(digest.to_uint8_span(), signature_data, context), "Invalid ML-DSA signature");
   return key;
}

template<typename Params>
size_t signature<Params>::get_hash() const {
   const auto digest = sha256::hash(*this);
   size_t result;
   std::memcpy(&result, digest.data(), sizeof(result));
   return result;
}

template<typename Params>
private_key<Params>::private_key(const seed_type& data) :
   seed(data), initialized(true) {
}

template<typename Params>
private_key<Params>::private_key(private_key&& other) noexcept :
   seed(other.seed), initialized(other.initialized) {
   other.clear();
}

template<typename Params>
private_key<Params>& private_key<Params>::operator=(private_key&& other) noexcept {
   if (this != &other) {
      seed = other.seed;
      initialized = other.initialized;
      other.clear();
   }
   return *this;
}

template<typename Params>
private_key<Params>::~private_key() {
   clear();
}

template<typename Params>
void private_key<Params>::clear() {
   OPENSSL_cleanse(seed.data(), seed.size());
   initialized = false;
}

template<typename Params>
private_key<Params> private_key<Params>::generate() {
   private_key result;
   expanded_key<Params> expanded;
   std::array<uint8_t, Params::public_key_size> encoded_key;
   FC_ASSERT(backend<Params>::generate_key(encoded_key.data(), result.seed.data(), &expanded.key) == 1,
             "Unable to generate ML-DSA private key");
   result.initialized = true;
   return result;
}

template<typename Params>
public_key<Params> private_key<Params>::get_public_key() const {
   FC_ASSERT(initialized, "Uninitialized ML-DSA private key");
   expanded_key<Params> expanded;
   expanded.expand(seed);
   return expanded.get_public_key();
}

template<typename Params>
signature<Params> private_key<Params>::sign(const sha256& digest, bool) const {
   return sign_with_context(digest, {Params::signature_context, sizeof(Params::signature_context) - 1});
}

template<typename Params>
signature<Params> private_key<Params>::sign_with_context(const sha256& digest, std::span<const uint8_t> context) const {
   FC_ASSERT(initialized, "Uninitialized ML-DSA private key");
   expanded_key<Params> expanded;
   expanded.expand(seed);
   return signature<Params>(expanded.get_public_key(), expanded.sign(digest.to_uint8_span(), context));
}

template<typename Params>
std::vector<uint8_t> private_key<Params>::sign_raw(std::span<const uint8_t> message, std::span<const uint8_t> context) const {
   FC_ASSERT(initialized, "Uninitialized ML-DSA private key");
   expanded_key<Params> expanded;
   expanded.expand(seed);
   return expanded.sign(message, context);
}

template class public_key<mldsa65::parameters>;
template class signature<mldsa65::parameters>;
template class private_key<mldsa65::parameters>;
template class public_key<mldsa87::parameters>;
template class signature<mldsa87::parameters>;
template class private_key<mldsa87::parameters>;

} // namespace fc::crypto::mldsa
