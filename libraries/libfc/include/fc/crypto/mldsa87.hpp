#pragma once
#include <fc/crypto/common.hpp>
#include <fc/crypto/sha256.hpp>

#include <array>
#include <tuple>
#include <vector>

namespace fc { namespace crypto { namespace mldsa87 {

constexpr size_t type_index = 3;
constexpr size_t private_key_type_index = 2;
constexpr size_t private_key_seed_size = 32;
constexpr size_t public_key_size = 2592;
constexpr size_t signature_size = 4627;
constexpr uint8_t signature_context[] = "Antelope-MLDSA87-Digest-v1";

constexpr const char* type_prefix = "MLDSA87";
constexpr const char* public_key_prefix = "PUB_MLDSA87_";
constexpr const char* signature_prefix = "SIG_MLDSA87_";
constexpr const char* private_key_prefix = "PVT_MLDSA87_";
constexpr const char* base58_chars = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";

// Base58 bounds include the checksum, but exclude the text prefix.
constexpr size_t public_key_base58_size = (public_key_size + sizeof(uint32_t)) * 138 / 100 + 1;
constexpr size_t signature_base58_size = (public_key_size + signature_size + sizeof(uint32_t)) * 138 / 100 + 1;
constexpr size_t private_key_base58_size = (private_key_seed_size + sizeof(uint32_t)) * 138 / 100 + 1;

class signature;

class public_key {
   public:
      // Used for base58 de/serialization.
      using data_type = public_key;
      const public_key& serialize() const { return *this; }

      public_key() = default;
      explicit public_key(std::vector<uint8_t> data);

      bool valid() const;

      bool operator==(const public_key& o) const {
         return public_key_data == o.public_key_data;
      }

      bool operator<(const public_key& o) const {
         return public_key_data < o.public_key_data;
      }

      template<typename Stream>
      friend Stream& operator<<(Stream& ds, const public_key& k) {
         FC_ASSERT(k.public_key_data.size() == public_key_size, "Invalid ML-DSA-87 public key length");
         ds.write(reinterpret_cast<const char*>(k.public_key_data.data()), public_key_size);
         return ds;
      }

      template<typename Stream>
      friend Stream& operator>>(Stream& ds, public_key& k) {
         std::vector<uint8_t> data(public_key_size);
         ds.read(reinterpret_cast<char*>(data.data()), data.size());
         k = public_key(std::move(data));
         return ds;
      }

      friend class signature;
   private:
      std::vector<uint8_t> public_key_data;
};

class signature {
   public:
      // Used for base58 de/serialization.
      using data_type = signature;
      const signature& serialize() const { return *this; }

      signature() = default;
      signature(public_key p, std::vector<uint8_t> s);

      public_key recover(const sha256& digest, bool check_canonical) const;

      size_t variable_size() const {
         return key.public_key_data.size() + signature_data.size();
      }

      bool operator==(const signature& o) const {
         return key == o.key && signature_data == o.signature_data;
      }

      bool operator<(const signature& o) const {
         return std::tie(key, signature_data) < std::tie(o.key, o.signature_data);
      }

      // For container usage.
      size_t get_hash() const;

      template<typename Stream>
      friend Stream& operator<<(Stream& ds, const signature& s) {
         FC_ASSERT(s.signature_data.size() == signature_size, "Invalid ML-DSA-87 signature length");
         fc::raw::pack(ds, s.key);
         ds.write(reinterpret_cast<const char*>(s.signature_data.data()), signature_size);
         return ds;
      }

      template<typename Stream>
      friend Stream& operator>>(Stream& ds, signature& s) {
         public_key key;
         fc::raw::unpack(ds, key);
         std::vector<uint8_t> data(signature_size);
         ds.read(reinterpret_cast<char*>(data.data()), data.size());
         s = signature(std::move(key), std::move(data));
         return ds;
      }

   private:
      public_key           key;
      std::vector<uint8_t> signature_data;
};

class private_key {
   public:
      using seed_type = std::array<uint8_t, private_key_seed_size>;

      // Keep temporary checksum wrappers subject to the same secret cleanup.
      using data_type = private_key;
      const private_key& serialize() const { return *this; }

      private_key() = default;
      explicit private_key(const seed_type& data);
      private_key(const private_key&) = default;
      private_key& operator=(const private_key&) = default;
      private_key(private_key&& other) noexcept;
      private_key& operator=(private_key&& other) noexcept;
      ~private_key();

      static private_key generate();
      public_key get_public_key() const;
      signature sign(const sha256& digest, bool require_canonical = true) const;

      bool operator==(const private_key& o) const {
         return initialized == o.initialized && seed == o.seed;
      }

      bool operator<(const private_key& o) const {
         return std::tie(initialized, seed) < std::tie(o.initialized, o.seed);
      }

      template<typename Stream>
      friend Stream& operator<<(Stream& ds, const private_key& k) {
         FC_ASSERT(k.initialized, "Uninitialized ML-DSA-87 private key");
         ds.write(reinterpret_cast<const char*>(k.seed.data()), k.seed.size());
         return ds;
      }

      template<typename Stream>
      friend Stream& operator>>(Stream& ds, private_key& k) {
         private_key value;
         ds.read(reinterpret_cast<char*>(value.seed.data()), value.seed.size());
         value.initialized = true;
         k = std::move(value);
         return ds;
      }

   private:
      void clear();

      seed_type seed{};
      bool      initialized = false;
};

}

template<>
struct eq_comparator<mldsa87::signature> {
   static bool apply(const mldsa87::signature& a, const mldsa87::signature& b) {
      return a == b;
   }
};

template<>
struct less_comparator<mldsa87::signature> {
   static bool apply(const mldsa87::signature& a, const mldsa87::signature& b) {
      return a < b;
   }
};

template<>
struct eq_comparator<mldsa87::public_key> {
   static bool apply(const mldsa87::public_key& a, const mldsa87::public_key& b) {
      return a == b;
   }
};

template<>
struct less_comparator<mldsa87::public_key> {
   static bool apply(const mldsa87::public_key& a, const mldsa87::public_key& b) {
      return a < b;
   }
};

template<>
struct eq_comparator<mldsa87::private_key> {
   static bool apply(const mldsa87::private_key& a, const mldsa87::private_key& b) {
      return a == b;
   }
};

template<>
struct less_comparator<mldsa87::private_key> {
   static bool apply(const mldsa87::private_key& a, const mldsa87::private_key& b) {
      return a < b;
   }
};

}} // fc::crypto
