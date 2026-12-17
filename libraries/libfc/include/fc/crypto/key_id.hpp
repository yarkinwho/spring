#pragma once
#include <fc/exception/exception.hpp>

#include <compare>
#include <cstdint>
#include <vector>

namespace fc::crypto {

enum class key_hash : uint8_t { sha256 = 0, sha512 = 1 };

inline size_t key_hash_size(key_hash hash) {
   switch (hash) {
      case key_hash::sha256: return 32;
      case key_hash::sha512: return 64;
   }
   FC_ASSERT(false, "Unknown key hash algorithm");
}

// The public key variant identifies the signature scheme. The next byte
// selects the hash independently, followed by the fixed-width digest.
template<size_t Algorithm>
struct key_id {
   using data_type = key_id;
   static constexpr size_t algorithm = Algorithm;

   key_hash             hash = key_hash::sha256;
   std::vector<uint8_t> digest;

   const key_id& serialize() const { return *this; }
   auto operator<=>(const key_id&) const = default;

   // An authority reference cannot be used as a verification key.
   bool valid() const { return false; }

   template<typename Stream>
   friend Stream& operator<<(Stream& ds, const key_id& id) {
      FC_ASSERT(id.digest.size() == key_hash_size(id.hash), "Invalid key ID length");
      ds.write(reinterpret_cast<const char*>(&id.hash), 1);
      ds.write(reinterpret_cast<const char*>(id.digest.data()), id.digest.size());
      return ds;
   }

   template<typename Stream>
   friend Stream& operator>>(Stream& ds, key_id& id) {
      ds.read(reinterpret_cast<char*>(&id.hash), 1);
      id.digest.resize(key_hash_size(id.hash));
      ds.read(reinterpret_cast<char*>(id.digest.data()), id.digest.size());
      return ds;
   }
};

} // namespace fc::crypto
