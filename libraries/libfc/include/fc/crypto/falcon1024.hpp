#pragma once
#include <fc/crypto/common.hpp>
#include <fc/crypto/sha256.hpp>
#include <fc/scoped_exit.hpp>
#include <openssl/mem.h>

#include <array>
#include <compare>
#include <memory>
#include <span>
#include <vector>

namespace fc::crypto::falcon1024 {

constexpr size_t type_index = 4;
constexpr size_t private_key_type_index = 3;
constexpr size_t public_key_size = 1793;
constexpr size_t private_key_size = 2305;
constexpr size_t signature_size = 1280;

constexpr const char* type_prefix = "FALCON1024";
constexpr const char* public_key_prefix = "PUB_FALCON1024_";
constexpr const char* signature_prefix = "SIG_FALCON1024_";
constexpr const char* private_key_prefix = "PVT_FALCON1024_";
constexpr const char* base58_chars = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
constexpr size_t public_key_base58_size = (public_key_size + sizeof(uint32_t)) * 138 / 100 + 1;
constexpr size_t signature_base58_size = (public_key_size + signature_size + sizeof(uint32_t)) * 138 / 100 + 1;

class public_key {
   public:
      using data_type = public_key;
      const public_key& serialize() const { return *this; }

      public_key() = default;
      explicit public_key(std::vector<uint8_t> data);

      // The constructor validates all coefficients. Only an empty or moved-from key can be invalid.
      bool valid() const { return data.size() == public_key_size; }
      const std::vector<uint8_t>& raw_data() const { return data; }
      bool verify(std::span<const uint8_t> message, std::span<const uint8_t> signature) const;
      auto operator<=>(const public_key&) const = default;

      template<typename Stream>
      friend Stream& operator<<(Stream& ds, const public_key& k) {
         FC_ASSERT(k.valid(), "Invalid Falcon-1024 public key");
         ds.write(reinterpret_cast<const char*>(k.data.data()), public_key_size);
         return ds;
      }

      template<typename Stream>
      friend Stream& operator>>(Stream& ds, public_key& k) {
         std::vector<uint8_t> data(public_key_size);
         ds.read(reinterpret_cast<char*>(data.data()), data.size());
         k = public_key(std::move(data));
         return ds;
      }

   private:
      std::vector<uint8_t> data;
};

class signature {
   public:
      using data_type = signature;
      const signature& serialize() const { return *this; }

      signature() = default;
      signature(public_key p, std::vector<uint8_t> s);

      public_key recover(const sha256& digest, bool check_canonical) const;
      size_t variable_size() const { return key.raw_data().size() + signature_data.size(); }
      size_t get_hash() const;
      auto operator<=>(const signature&) const = default;

      template<typename Stream>
      friend Stream& operator<<(Stream& ds, const signature& s) {
         FC_ASSERT(s.signature_data.size() == signature_size, "Invalid Falcon-1024 signature length");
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
      using data_type = private_key;
      const private_key& serialize() const { return *this; }

      private_key() = default;
      explicit private_key(std::span<const uint8_t> data);
      static private_key generate();

      std::span<const uint8_t> raw_data() const;
      public_key get_public_key() const;
      void expand();
      std::vector<uint8_t> sign(std::span<const uint8_t> message) const;
      signature sign(const sha256& digest, bool require_canonical = true) const;
      bool operator==(const private_key& other) const;
      bool operator<(const private_key& other) const;

      template<typename Stream>
      friend Stream& operator<<(Stream& ds, const private_key& k) {
         const auto data = k.raw_data();
         ds.write(reinterpret_cast<const char*>(data.data()), data.size());
         return ds;
      }

      template<typename Stream>
      friend Stream& operator>>(Stream& ds, private_key& k) {
         std::array<uint8_t, private_key_size> data;
         auto cleanup = fc::make_scoped_exit([&]() { OPENSSL_cleanse(data.data(), data.size()); });
         ds.read(reinterpret_cast<char*>(data.data()), data.size());
         k = private_key(data);
         return ds;
      }

   private:
      struct encoded_key;
      struct expanded_key;
      std::shared_ptr<const encoded_key>  encoded;
      std::shared_ptr<const expanded_key> expanded;
};

} // namespace fc::crypto::falcon1024
