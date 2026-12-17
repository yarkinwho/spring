#pragma once

#include <fc/io/raw.hpp>
#include <fc/crypto/bls_private_key.hpp>
#include <fc/crypto/bls_public_key.hpp>
#include <fc/crypto/bls_signature.hpp>
#include <fc/crypto/falcon1024.hpp>
#include <fc/crypto/private_key.hpp>

#include <compare>
#include <variant>

namespace eosio::chain {

   namespace falcon1024 {
      using fc::crypto::falcon1024::private_key;
      using fc::crypto::falcon1024::private_key_size;
      using fc::crypto::falcon1024::public_key;
      using fc::crypto::falcon1024::public_key_size;
      using fc::crypto::falcon1024::signature_size;

      std::vector<uint8_t> sign_proof(const private_key& key, std::span<const uint8_t> digest);
      bool verify_proof(std::span<const uint8_t> digest, std::span<const uint8_t> raw_key, std::span<const uint8_t> proof);
   }

   namespace falcon512 {
      using fc::crypto::falcon512::private_key;
      using fc::crypto::falcon512::private_key_size;
      using fc::crypto::falcon512::public_key;
      using fc::crypto::falcon512::public_key_size;
      using fc::crypto::falcon512::signature_size;

      std::vector<uint8_t> sign_proof(const private_key& key, std::span<const uint8_t> digest);
      bool verify_proof(std::span<const uint8_t> digest, std::span<const uint8_t> raw_key, std::span<const uint8_t> proof);
   }

   enum class finalizer_algorithm : uint32_t {
      bls        = 0,
      mldsa87    = 1,
      falcon1024 = 2,
      mldsa65    = 3,
      falcon512  = 4
   };

   inline finalizer_algorithm pq_algorithm(uint32_t version) {
      auto algorithm = static_cast<finalizer_algorithm>(version);
      FC_ASSERT(algorithm >= finalizer_algorithm::mldsa87 && algorithm <= finalizer_algorithm::falcon512,
                "Unknown PQ finalizer version");
      return algorithm;
   }

   size_t pq_public_key_size(finalizer_algorithm algorithm);
   size_t pq_signature_size(finalizer_algorithm algorithm);
   finalizer_algorithm pq_algorithm_from_signature_size(size_t size);

   class finalizer_signature;

   bool verify_finalizer_proof(finalizer_algorithm algorithm, std::span<const uint8_t> digest,
                               std::span<const uint8_t> raw_key, std::span<const uint8_t> proof);

   class finalizer_public_key {
   public:
      using bls_type = fc::crypto::blslib::bls_public_key;
      using pq_type = fc::crypto::mldsa87::public_key;

      finalizer_public_key() = default;
      finalizer_public_key(bls_type key) : key(std::move(key)) {}
      finalizer_public_key(pq_type key) : key(std::move(key)) {}
      finalizer_public_key(falcon1024::public_key key) : key(std::move(key)) {}
      finalizer_public_key(fc::crypto::mldsa65::public_key key) : key(std::move(key)) {}
      finalizer_public_key(falcon512::public_key key) : key(std::move(key)) {}
      finalizer_public_key(finalizer_algorithm algorithm, std::vector<uint8_t> bytes);
      explicit finalizer_public_key(const fc::crypto::public_key& value);
      explicit finalizer_public_key(const std::string& text);

      finalizer_algorithm algorithm() const { return static_cast<finalizer_algorithm>(key.index()); }
      bool is_pq() const { return !std::holds_alternative<bls_type>(key); }
      const bls_type& bls_key() const { return std::get<bls_type>(key); }
      const pq_type& pq_key() const { return std::get<pq_type>(key); }
      const falcon1024::public_key& falcon_key() const { return std::get<falcon1024::public_key>(key); }
      const std::vector<uint8_t>& raw_data() const;
      bool verify_proof(std::span<const uint8_t> digest, std::span<const uint8_t> proof) const;
      std::string to_string() const;

      bool operator==(const finalizer_public_key&) const = default;
      std::strong_ordering operator<=>(const finalizer_public_key&) const = default;

      template<typename Stream>
      friend Stream& operator<<(Stream& ds, const finalizer_public_key& key) {
         if (!key.is_pq()) {
            fc::raw::pack(ds, key.bls_key());
         } else {
            // Zero cannot be a legacy BLS key length. The version fixes the key size.
            fc::raw::pack(ds, fc::unsigned_int(0));
            fc::raw::pack(ds, fc::unsigned_int(static_cast<uint32_t>(key.algorithm())));
            const auto& bytes = key.raw_data();
            FC_ASSERT(bytes.size() == pq_public_key_size(key.algorithm()), "Invalid PQ finalizer public key length");
            ds.write(reinterpret_cast<const char*>(bytes.data()), bytes.size());
         }
         return ds;
      }

      template<typename Stream>
      friend Stream& operator>>(Stream& ds, finalizer_public_key& key) {
         fc::unsigned_int size;
         fc::raw::unpack(ds, size);
         if (size.value == 96) {
            std::array<uint8_t, 96> data;
            ds.read(reinterpret_cast<char*>(data.data()), data.size());
            key = bls_type(data);
         } else {
            FC_ASSERT(size.value == 0, "Invalid finalizer public key format");
            fc::unsigned_int version;
            fc::raw::unpack(ds, version);
            const auto algorithm = pq_algorithm(version.value);
            std::vector<uint8_t> data(pq_public_key_size(algorithm));
            ds.read(reinterpret_cast<char*>(data.data()), data.size());
            key = finalizer_public_key(algorithm, std::move(data));
         }
         return ds;
      }

      friend std::ostream& operator<<(std::ostream& os, const finalizer_public_key& key) {
         return os << key.to_string();
      }

   private:
      friend bool verify_finalizer_signature(const finalizer_public_key&, std::span<const uint8_t>,
                                              const finalizer_signature&);
      bool verify(std::span<const uint8_t> message, std::span<const uint8_t> signature,
                  std::span<const uint8_t> context) const;

      // Alternative indices are the finalizer_algorithm wire versions.
      std::variant<bls_type, pq_type, falcon1024::public_key, fc::crypto::mldsa65::public_key, falcon512::public_key> key;
   };

   class finalizer_signature {
   public:
      using bls_type = fc::crypto::blslib::bls_signature;
      using pq_type = std::vector<uint8_t>;

      finalizer_signature() = default;
      finalizer_signature(bls_type sig) : sig(std::move(sig)) {}
      explicit finalizer_signature(pq_type sig, finalizer_algorithm algorithm = finalizer_algorithm::mldsa87);
      explicit finalizer_signature(const std::string& text);

      finalizer_algorithm algorithm() const {
         return is_pq() ? std::get<pq_signature>(sig).algorithm : finalizer_algorithm::bls;
      }
      bool is_pq() const { return std::holds_alternative<pq_signature>(sig); }
      const bls_type& bls_sig() const { return std::get<bls_type>(sig); }
      const pq_type& pq_sig() const { return std::get<pq_signature>(sig).bytes; }
      std::string to_string() const;

      bool operator==(const finalizer_signature&) const = default;
      std::strong_ordering operator<=>(const finalizer_signature& other) const;

      template<typename Stream>
      friend Stream& operator<<(Stream& ds, const finalizer_signature& sig) {
         if (!sig.is_pq()) {
            fc::raw::pack(ds, sig.bls_sig());
         } else {
            FC_ASSERT(sig.pq_sig().size() == pq_signature_size(sig.algorithm()), "Invalid PQ finalizer signature length");
            fc::raw::pack(ds, fc::unsigned_int(0));
            fc::raw::pack(ds, fc::unsigned_int(static_cast<uint32_t>(sig.algorithm())));
            ds.write(reinterpret_cast<const char*>(sig.pq_sig().data()), sig.pq_sig().size());
         }
         return ds;
      }

      template<typename Stream>
      friend Stream& operator>>(Stream& ds, finalizer_signature& sig) {
         fc::unsigned_int size;
         fc::raw::unpack(ds, size);
         if (size.value == 192) {
            std::array<uint8_t, 192> data;
            ds.read(reinterpret_cast<char*>(data.data()), data.size());
            sig = bls_type(data);
         } else {
            FC_ASSERT(size.value == 0, "Invalid finalizer signature format");
            fc::unsigned_int version;
            fc::raw::unpack(ds, version);
            const auto algorithm = pq_algorithm(version.value);
            pq_type data(pq_signature_size(algorithm));
            ds.read(reinterpret_cast<char*>(data.data()), data.size());
            sig = finalizer_signature(std::move(data), algorithm);
         }
         return ds;
      }

      friend std::ostream& operator<<(std::ostream& os, const finalizer_signature& sig) {
         return os << sig.to_string();
      }

   private:
      struct pq_signature {
         finalizer_algorithm algorithm;
         pq_type             bytes;
         bool operator==(const pq_signature&) const = default;
      };
      std::variant<bls_type, pq_signature> sig;
   };

   class finalizer_private_key {
   public:
      using bls_type = fc::crypto::blslib::bls_private_key;
      using pq_type = fc::crypto::private_key;

      finalizer_private_key() = default;
      finalizer_private_key(bls_type key) : key(std::move(key)) {}
      finalizer_private_key(fc::crypto::mldsa87::private_key key);
      finalizer_private_key(fc::crypto::mldsa65::private_key key);
      explicit finalizer_private_key(pq_type key);
      finalizer_private_key(falcon1024::private_key key) : key(std::move(key)) {}
      finalizer_private_key(falcon512::private_key key) : key(std::move(key)) {}
      explicit finalizer_private_key(const std::string& text);

      static finalizer_private_key generate(finalizer_algorithm algorithm);

      finalizer_algorithm algorithm() const;
      bool is_pq() const { return !std::holds_alternative<bls_type>(key); }
      const bls_type& bls_key() const { return std::get<bls_type>(key); }
      const pq_type& pq_key() const { return std::get<pq_type>(key); }
      const falcon1024::private_key& falcon_key() const { return std::get<falcon1024::private_key>(key); }
      void expand() {
         if (auto* falcon = std::get_if<falcon1024::private_key>(&key))
            falcon->expand();
         else if (auto* falcon = std::get_if<falcon512::private_key>(&key))
            falcon->expand();
      }
      finalizer_public_key get_public_key() const;
      finalizer_signature sign(std::span<const uint8_t> message) const;
      std::vector<uint8_t> sign_proof(std::span<const uint8_t> digest) const;
      std::string to_string() const;

   private:
      std::vector<uint8_t> sign_pq(std::span<const uint8_t> message, std::span<const uint8_t> context) const;
      std::variant<bls_type, pq_type, falcon1024::private_key, falcon512::private_key> key;
   };

   bool verify_finalizer_signature(const finalizer_public_key& key, std::span<const uint8_t> message,
                                   const finalizer_signature& signature);

} // namespace eosio::chain

namespace fc {
   void to_variant(const eosio::chain::finalizer_public_key& key, variant& value);
   void from_variant(const variant& value, eosio::chain::finalizer_public_key& key);
   void to_variant(const eosio::chain::finalizer_signature& sig, variant& value);
   void from_variant(const variant& value, eosio::chain::finalizer_signature& sig);
} // namespace fc
