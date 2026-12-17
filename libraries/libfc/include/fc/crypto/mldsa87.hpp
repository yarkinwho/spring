#pragma once
#include <fc/crypto/mldsa.hpp>

namespace fc::crypto::mldsa87 {

struct parameters {
   static constexpr size_t public_key_size = 2592;
   static constexpr size_t private_key_seed_size = 32;
   static constexpr size_t signature_size = 4627;
   static constexpr uint8_t signature_context[] = "Antelope-MLDSA87-Digest-v1";
};

constexpr size_t type_index = 3;
constexpr size_t private_key_type_index = 2;
constexpr size_t public_key_size = parameters::public_key_size;
constexpr size_t private_key_seed_size = parameters::private_key_seed_size;
constexpr size_t signature_size = parameters::signature_size;
inline constexpr auto& signature_context = parameters::signature_context;
constexpr uint8_t producer_signature_context[] = "Antelope-MLDSA87-Block-v1";
constexpr uint8_t finality_signature_context[] = "Antelope-MLDSA87-Finality-v1";
constexpr uint8_t finalizer_pop_context[] = "Antelope-MLDSA87-Finalizer-PoP-v1";

constexpr const char* type_prefix = "MLDSA87";
constexpr const char* public_key_prefix = "PUB_MLDSA87_";
constexpr const char* signature_prefix = "SIG_MLDSA87_";
constexpr const char* private_key_prefix = "PVT_MLDSA87_";
constexpr const char* base58_chars = pq_base58_chars;

// Base58 bounds include the checksum, but exclude the text prefix.
constexpr size_t public_key_base58_size = (public_key_size + sizeof(uint32_t)) * 138 / 100 + 1;
constexpr size_t signature_base58_size = (public_key_size + signature_size + sizeof(uint32_t)) * 138 / 100 + 1;
constexpr size_t private_key_base58_size = (private_key_seed_size + sizeof(uint32_t)) * 138 / 100 + 1;

using public_key = mldsa::public_key<parameters>;
using signature = mldsa::signature<parameters>;
using private_key = mldsa::private_key<parameters>;

} // namespace fc::crypto::mldsa87
