#include <eosio/chain/finalizer_keys.hpp>
#include <fc/crypto/base58.hpp>
#include <fc/crypto/ripemd160.hpp>

#include <fc/scoped_exit.hpp>
#include <openssl/mem.h>

#include <cstring>
#include <string_view>

namespace eosio::chain {

namespace {
   struct pq_parameters {
      finalizer_algorithm      algorithm;
      size_t                   public_key_size;
      size_t                   signature_size;
      std::string_view         signature_prefix;
      std::string_view         signature_type;
      std::span<const uint8_t> vote_context;
      std::span<const uint8_t> proof_context;
   };

   // Context strings are signed without the terminating NUL.
   template<size_t N>
   constexpr std::span<const uint8_t> context(const uint8_t (&value)[N]) {
      return {value, N - 1};
   }

   namespace ml87 = fc::crypto::mldsa87;
   namespace ml65 = fc::crypto::mldsa65;
   namespace f1024 = fc::crypto::falcon1024;
   namespace f512 = fc::crypto::falcon512;

   constexpr pq_parameters suites[] = {
      {finalizer_algorithm::mldsa87, ml87::public_key_size, ml87::signature_size,
       "SIG_MLDSA87_FINAL_", "MLDSA87_FINAL", context(ml87::finality_signature_context), context(ml87::finalizer_pop_context)},
      {finalizer_algorithm::falcon1024, f1024::public_key_size, f1024::signature_size,
       "SIG_FALCON1024_FINAL_", "FALCON1024_FINAL", context(f1024::finality_signature_context), context(f1024::finalizer_pop_context)},
      {finalizer_algorithm::mldsa65, ml65::public_key_size, ml65::signature_size,
       "SIG_MLDSA65_FINAL_", "MLDSA65_FINAL", context(ml65::finality_signature_context), context(ml65::finalizer_pop_context)},
      {finalizer_algorithm::falcon512, f512::public_key_size, f512::signature_size,
       "SIG_FALCON512_FINAL_", "FALCON512_FINAL", context(f512::finality_signature_context), context(f512::finalizer_pop_context)}
   };

   const pq_parameters& parameters(finalizer_algorithm algorithm) {
      for (const auto& suite : suites)
         if (algorithm == suite.algorithm)
            return suite;
      FC_ASSERT(false, "Invalid PQ finalizer algorithm");
   }

   fc::ripemd160 checksum(std::span<const uint8_t> data, std::string_view type) {
      fc::ripemd160::encoder encoder;
      encoder.write(reinterpret_cast<const char*>(data.data()), data.size());
      encoder.write(type.data(), type.size());
      return encoder.result();
   }

   std::string encode(std::span<const uint8_t> bytes, std::string_view prefix, std::string_view type) {
      auto check = checksum(bytes, type);
      std::vector<char> data(bytes.size() + sizeof(uint32_t));
      auto cleanup = fc::make_scoped_exit([&]() { OPENSSL_cleanse(data.data(), data.size()); });
      std::memcpy(data.data(), bytes.data(), bytes.size());
      std::memcpy(data.data() + bytes.size(), check.data(), sizeof(uint32_t));
      return std::string(prefix) + fc::to_base58(data, {});
   }

   std::vector<uint8_t> decode(const std::string& text, std::string_view prefix, std::string_view type, size_t size) {
      const size_t encoded_size = size + sizeof(uint32_t);
      FC_ASSERT(text.starts_with(prefix) && text.size() > prefix.size() &&
                text.size() <= prefix.size() + encoded_size * 138 / 100 + 1, "Invalid finalizer encoding length");
      FC_ASSERT(text.find_first_not_of(fc::crypto::pq_base58_chars, prefix.size()) == std::string::npos,
                "Invalid finalizer encoding");
      auto data = fc::from_base58(text.substr(prefix.size()));
      auto cleanup = fc::make_scoped_exit([&]() { OPENSSL_cleanse(data.data(), data.size()); });
      FC_ASSERT(data.size() == encoded_size, "Invalid finalizer encoding length");
      auto bytes = std::span(reinterpret_cast<const uint8_t*>(data.data()), size);
      auto check = checksum(bytes, type);
      FC_ASSERT(std::memcmp(data.data() + size, check.data(), sizeof(uint32_t)) == 0, "Invalid finalizer checksum");
      return {bytes.begin(), bytes.end()};
   }

   // Round-3 Falcon has no context parameter. Bind the purpose in the signed message.
   std::vector<uint8_t> falcon_message(std::span<const uint8_t> domain, std::span<const uint8_t> message) {
      std::vector<uint8_t> result;
      result.reserve(domain.size() + message.size());
      result.insert(result.end(), domain.begin(), domain.end());
      result.insert(result.end(), message.begin(), message.end());
      return result;
   }
}

size_t pq_public_key_size(finalizer_algorithm algorithm) {
   return parameters(algorithm).public_key_size;
}

finalizer_algorithm pq_algorithm_from_signature_size(size_t size) {
   for (const auto& suite : suites)
      if (size == suite.signature_size)
         return suite.algorithm;
   FC_ASSERT(false, "Invalid PQ QC signature size");
}

size_t pq_signature_size(finalizer_algorithm algorithm) {
   return parameters(algorithm).signature_size;
}

std::vector<uint8_t> falcon1024::sign_proof(const private_key& key, std::span<const uint8_t> digest) {
   return finalizer_private_key(key).sign_proof(digest);
}

bool falcon1024::verify_proof(std::span<const uint8_t> digest, std::span<const uint8_t> raw_key, std::span<const uint8_t> proof) {
   return verify_finalizer_proof(finalizer_algorithm::falcon1024, digest, raw_key, proof);
}

std::vector<uint8_t> falcon512::sign_proof(const private_key& key, std::span<const uint8_t> digest) {
   return finalizer_private_key(key).sign_proof(digest);
}

bool falcon512::verify_proof(std::span<const uint8_t> digest, std::span<const uint8_t> raw_key, std::span<const uint8_t> proof) {
   return verify_finalizer_proof(finalizer_algorithm::falcon512, digest, raw_key, proof);
}

bool verify_finalizer_proof(finalizer_algorithm algorithm, std::span<const uint8_t> digest,
                            std::span<const uint8_t> raw_key, std::span<const uint8_t> proof) {
   try {
      if (digest.size() != 32 || raw_key.size() != pq_public_key_size(algorithm) || proof.size() != pq_signature_size(algorithm))
         return false;
      const finalizer_public_key key(algorithm, {raw_key.begin(), raw_key.end()});
      return key.verify_proof(digest, proof);
   } catch (const fc::exception&) {
      return false;
   }
}

finalizer_public_key::finalizer_public_key(finalizer_algorithm algorithm, std::vector<uint8_t> bytes) {
   switch (algorithm) {
      case finalizer_algorithm::mldsa87:    key = ml87::public_key(std::move(bytes)); break;
      case finalizer_algorithm::falcon1024: key = f1024::public_key(std::move(bytes)); break;
      case finalizer_algorithm::mldsa65:    key = ml65::public_key(std::move(bytes)); break;
      case finalizer_algorithm::falcon512:  key = f512::public_key(std::move(bytes)); break;
      default: FC_ASSERT(false, "Invalid PQ finalizer algorithm");
   }
}

finalizer_public_key::finalizer_public_key(const fc::crypto::public_key& value) {
   std::visit([&]<typename Key>(const Key& pub) {
      constexpr auto type = fc::get_index<fc::crypto::public_key::storage_type, Key>();
      if constexpr (fc::crypto::is_pq_key(type))
         key = pub;
      else
         FC_ASSERT(false, "Expected a complete PQ finalizer public key");
   }, value._storage);
}

finalizer_public_key::finalizer_public_key(const std::string& text) {
   if (text.starts_with(ml87::public_key_prefix) || text.starts_with(f1024::public_key_prefix) ||
       text.starts_with(ml65::public_key_prefix) || text.starts_with(f512::public_key_prefix))
      *this = finalizer_public_key(fc::crypto::public_key(text));
   else
      key = bls_type(text);
}

std::string finalizer_public_key::to_string() const {
   return std::visit([](const auto& pub) {
      if constexpr (std::is_same_v<std::decay_t<decltype(pub)>, bls_type>)
         return pub.to_string();
      else
         return fc::crypto::public_key(pub).to_string({});
   }, key);
}

const std::vector<uint8_t>& finalizer_public_key::raw_data() const {
   return std::visit([](const auto& pub) -> const std::vector<uint8_t>& {
      if constexpr (requires { pub.raw_data(); })
         return pub.raw_data();
      FC_ASSERT(false, "Expected a PQ finalizer public key");
   }, key);
}

bool finalizer_public_key::verify(std::span<const uint8_t> message, std::span<const uint8_t> signature,
                                  std::span<const uint8_t> context) const {
   return std::visit([&](const auto& pub) {
      if constexpr (requires { pub.verify_raw(message, signature, context); })
         return pub.verify_raw(message, signature, context);
      else if constexpr (requires { pub.verify(message, signature); })
         return pub.verify(falcon_message(context, message), signature);
      else
         return false;
   }, key);
}

bool finalizer_public_key::verify_proof(std::span<const uint8_t> digest, std::span<const uint8_t> proof) const {
   return is_pq() && digest.size() == 32 && verify(digest, proof, parameters(algorithm()).proof_context);
}

finalizer_signature::finalizer_signature(pq_type bytes, finalizer_algorithm algorithm)
   : sig(pq_signature{algorithm, std::move(bytes)}) {
   FC_ASSERT(pq_sig().size() == pq_signature_size(algorithm), "Invalid PQ finalizer signature length");
}

finalizer_signature::finalizer_signature(const std::string& text) {
   for (const auto& suite : suites) {
      if (text.starts_with(suite.signature_prefix)) {
         sig = pq_signature{suite.algorithm, decode(text, suite.signature_prefix, suite.signature_type, suite.signature_size)};
         return;
      }
   }
   sig = bls_type(text);
}

std::string finalizer_signature::to_string() const {
   if (!is_pq())
      return bls_sig().to_string();
   const auto& suite = parameters(algorithm());
   return encode(pq_sig(), suite.signature_prefix, suite.signature_type);
}

std::strong_ordering finalizer_signature::operator<=>(const finalizer_signature& other) const {
   if (algorithm() != other.algorithm())
      return algorithm() <=> other.algorithm();
   return is_pq() ? pq_sig() <=> other.pq_sig() : bls_sig() <=> other.bls_sig();
}

finalizer_private_key::finalizer_private_key(ml87::private_key key) :
   key(pq_type::regenerate<ml87::private_key>(key)) {
}

finalizer_private_key::finalizer_private_key(ml65::private_key key) :
   key(pq_type::regenerate<ml65::private_key>(key)) {
}

finalizer_private_key::finalizer_private_key(pq_type key) : key(std::move(key)) {
   FC_ASSERT(pq_key().which() == ml87::private_key_type_index || pq_key().which() == ml65::private_key_type_index,
             "An FC finalizer private key must use ML-DSA");
}

finalizer_private_key::finalizer_private_key(const std::string& text) {
   if (text.starts_with(f1024::private_key_prefix)) {
      auto bytes = decode(text, f1024::private_key_prefix, f1024::type_prefix, f1024::private_key_size);
      auto cleanup = fc::make_scoped_exit([&]() { OPENSSL_cleanse(bytes.data(), bytes.size()); });
      key = f1024::private_key(bytes);
   } else if (text.starts_with(f512::private_key_prefix)) {
      auto bytes = decode(text, f512::private_key_prefix, f512::type_prefix, f512::private_key_size);
      auto cleanup = fc::make_scoped_exit([&]() { OPENSSL_cleanse(bytes.data(), bytes.size()); });
      key = f512::private_key(bytes);
   } else if (text.starts_with(ml87::private_key_prefix) || text.starts_with(ml65::private_key_prefix)) {
      key = pq_type(text);
   } else {
      key = bls_type(text);
   }
}

finalizer_private_key finalizer_private_key::generate(finalizer_algorithm algorithm) {
   switch (algorithm) {
      case finalizer_algorithm::bls:        return bls_type::generate();
      case finalizer_algorithm::mldsa87:    return ml87::private_key::generate();
      case finalizer_algorithm::falcon1024: return f1024::private_key::generate();
      case finalizer_algorithm::mldsa65:    return ml65::private_key::generate();
      case finalizer_algorithm::falcon512:  return f512::private_key::generate();
   }
   FC_ASSERT(false, "Invalid finalizer algorithm");
}

finalizer_algorithm finalizer_private_key::algorithm() const {
   if (const auto* ml = std::get_if<pq_type>(&key))
      return ml->which() == ml87::private_key_type_index ? finalizer_algorithm::mldsa87 : finalizer_algorithm::mldsa65;
   if (std::holds_alternative<f1024::private_key>(key))
      return finalizer_algorithm::falcon1024;
   if (std::holds_alternative<f512::private_key>(key))
      return finalizer_algorithm::falcon512;
   return finalizer_algorithm::bls;
}

finalizer_public_key finalizer_private_key::get_public_key() const {
   return std::visit([](const auto& priv) { return finalizer_public_key(priv.get_public_key()); }, key);
}

std::vector<uint8_t> finalizer_private_key::sign_pq(std::span<const uint8_t> message,
                                                     std::span<const uint8_t> context) const {
   if (const auto* falcon = std::get_if<f1024::private_key>(&key))
      return falcon->sign(falcon_message(context, message));
   if (const auto* falcon = std::get_if<f512::private_key>(&key))
      return falcon->sign(falcon_message(context, message));
   return pq_key().sign_raw(message, context);
}

finalizer_signature finalizer_private_key::sign(std::span<const uint8_t> message) const {
   if (!is_pq())
      return bls_key().sign(message);
   const auto& suite = parameters(algorithm());
   return finalizer_signature(sign_pq(message, suite.vote_context), suite.algorithm);
}

std::vector<uint8_t> finalizer_private_key::sign_proof(std::span<const uint8_t> digest) const {
   FC_ASSERT(digest.size() == 32, "Invalid finalizer proof digest");
   return sign_pq(digest, parameters(algorithm()).proof_context);
}

std::string finalizer_private_key::to_string() const {
   if (const auto* falcon = std::get_if<f1024::private_key>(&key))
      return encode(falcon->raw_data(), f1024::private_key_prefix, f1024::type_prefix);
   if (const auto* falcon = std::get_if<f512::private_key>(&key))
      return encode(falcon->raw_data(), f512::private_key_prefix, f512::type_prefix);
   return is_pq() ? pq_key().to_string({}) : bls_key().to_string();
}

bool verify_finalizer_signature(const finalizer_public_key& key, std::span<const uint8_t> message,
                                const finalizer_signature& signature) {
   if (key.algorithm() != signature.algorithm())
      return false;
   if (!key.is_pq())
      return bls12_381::verify(key.bls_key().jacobian_montgomery_le(), message, signature.bls_sig().jacobian_montgomery_le());
   return key.verify(message, signature.pq_sig(), parameters(key.algorithm()).vote_context);
}

} // namespace eosio::chain

namespace fc {
   void to_variant(const eosio::chain::finalizer_public_key& key, variant& value) {
      value = key.to_string();
   }

   void from_variant(const variant& value, eosio::chain::finalizer_public_key& key) {
      key = eosio::chain::finalizer_public_key(value.as_string());
   }

   void to_variant(const eosio::chain::finalizer_signature& sig, variant& value) {
      value = sig.to_string();
   }

   void from_variant(const variant& value, eosio::chain::finalizer_signature& sig) {
      sig = eosio::chain::finalizer_signature(value.as_string());
   }
} // namespace fc
