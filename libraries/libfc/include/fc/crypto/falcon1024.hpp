#pragma once
#include <fc/crypto/falcon.hpp>

namespace fc::crypto::falcon1024 {

struct parameters {
   static constexpr size_t public_key_size = 1793;
   static constexpr size_t private_key_size = 2305;
   static constexpr size_t signature_size = 1280;
   static constexpr unsigned logn = 10;
   static constexpr char signature_context[] = "Antelope-Falcon1024-Digest-v1";
};

constexpr size_t type_index = 4;
constexpr size_t private_key_type_index = 3;
constexpr size_t public_key_size = parameters::public_key_size;
constexpr size_t private_key_size = parameters::private_key_size;
constexpr size_t signature_size = parameters::signature_size;
constexpr uint8_t finality_signature_context[] = "Antelope-Falcon1024-Finality-v1";
constexpr uint8_t finalizer_pop_context[] = "Antelope-Falcon1024-Finalizer-PoP-v1";

constexpr const char* type_prefix = "FALCON1024";
constexpr const char* public_key_prefix = "PUB_FALCON1024_";
constexpr const char* signature_prefix = "SIG_FALCON1024_";
constexpr const char* private_key_prefix = "PVT_FALCON1024_";
constexpr const char* base58_chars = pq_base58_chars;

// Base58 bounds include the checksum, but exclude the text prefix.
constexpr size_t public_key_base58_size = (public_key_size + sizeof(uint32_t)) * 138 / 100 + 1;
constexpr size_t signature_base58_size = (public_key_size + signature_size + sizeof(uint32_t)) * 138 / 100 + 1;
constexpr size_t private_key_base58_size = (private_key_size + sizeof(uint32_t)) * 138 / 100 + 1;

using public_key = falcon::public_key<parameters>;
using signature = falcon::signature<parameters>;
using private_key = falcon::private_key<parameters>;

} // namespace fc::crypto::falcon1024
