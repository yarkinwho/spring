#pragma once
#include <fc/crypto/common.hpp>
#include <fc/crypto/sha256.hpp>

#include <array>
#include <compare>
#include <span>
#include <tuple>
#include <vector>

namespace fc::crypto::mldsa {

template<typename Params>
class public_key {
   public:
      using data_type = public_key;
      const public_key& serialize() const { return *this; }

      public_key() = default;
      explicit public_key(std::vector<uint8_t> data);

      bool valid() const;
      const std::vector<uint8_t>& raw_data() const { return data; }
      bool verify_raw(std::span<const uint8_t> message, std::span<const uint8_t> signature,
                      std::span<const uint8_t> context) const;
      auto operator<=>(const public_key&) const = default;

      template<typename Stream>
      friend Stream& operator<<(Stream& ds, const public_key& k) {
         FC_ASSERT(k.data.size() == Params::public_key_size, "Invalid ML-DSA public key length");
         ds.write(reinterpret_cast<const char*>(k.data.data()), k.data.size());
         return ds;
      }

      template<typename Stream>
      friend Stream& operator>>(Stream& ds, public_key& k) {
         std::vector<uint8_t> data(Params::public_key_size);
         ds.read(reinterpret_cast<char*>(data.data()), data.size());
         k = public_key(std::move(data));
         return ds;
      }

   private:
      std::vector<uint8_t> data;
};

template<typename Params>
class signature {
   public:
      using data_type = signature;
      const signature& serialize() const { return *this; }

      signature() = default;
      signature(public_key<Params> p, std::vector<uint8_t> s);

      public_key<Params> recover(const sha256& digest, bool check_canonical) const;
      public_key<Params> recover_with_context(const sha256& digest, std::span<const uint8_t> context) const;
      size_t variable_size() const { return key.raw_data().size() + signature_data.size(); }
      size_t get_hash() const;
      auto operator<=>(const signature&) const = default;

      template<typename Stream>
      friend Stream& operator<<(Stream& ds, const signature& s) {
         FC_ASSERT(s.signature_data.size() == Params::signature_size, "Invalid ML-DSA signature length");
         fc::raw::pack(ds, s.key);
         ds.write(reinterpret_cast<const char*>(s.signature_data.data()), s.signature_data.size());
         return ds;
      }

      template<typename Stream>
      friend Stream& operator>>(Stream& ds, signature& s) {
         public_key<Params> key;
         fc::raw::unpack(ds, key);
         std::vector<uint8_t> data(Params::signature_size);
         ds.read(reinterpret_cast<char*>(data.data()), data.size());
         s = signature(std::move(key), std::move(data));
         return ds;
      }

   private:
      public_key<Params>   key;
      std::vector<uint8_t> signature_data;
};

template<typename Params>
class private_key {
   public:
      using seed_type = std::array<uint8_t, Params::private_key_seed_size>;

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
      public_key<Params> get_public_key() const;
      signature<Params> sign(const sha256& digest, bool require_canonical = true) const;
      signature<Params> sign_with_context(const sha256& digest, std::span<const uint8_t> context) const;
      std::vector<uint8_t> sign_raw(std::span<const uint8_t> message, std::span<const uint8_t> context) const;

      bool operator==(const private_key& o) const {
         return initialized == o.initialized && seed == o.seed;
      }

      bool operator<(const private_key& o) const {
         return std::tie(initialized, seed) < std::tie(o.initialized, o.seed);
      }

      template<typename Stream>
      friend Stream& operator<<(Stream& ds, const private_key& k) {
         FC_ASSERT(k.initialized, "Uninitialized ML-DSA private key");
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

} // namespace fc::crypto::mldsa
