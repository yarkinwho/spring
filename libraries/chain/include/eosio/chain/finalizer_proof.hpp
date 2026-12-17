#pragma once

#include <eosio/chain/config.hpp>
#include <eosio/chain/finalizer_keys.hpp>
#include <fc/crypto/bls_signature.hpp>

namespace eosio::chain {

   // BLS retains its original encoding. An empty length introduces the versioned PQ proof.
   class finalizer_proof {
   public:
      using bls_type = fc::crypto::blslib::bls_aggregate_signature;
      using pq_type = std::vector<std::vector<uint8_t>>;

      finalizer_proof() = default;
      finalizer_proof(const bls_type& sig) : value(sig) {}
      explicit finalizer_proof(pq_type signatures, finalizer_algorithm algorithm = finalizer_algorithm::mldsa87)
         : value(pq_proof{algorithm, std::move(signatures)}) {}

      finalizer_algorithm algorithm() const {
         return is_pq() ? std::get<pq_proof>(value).algorithm : finalizer_algorithm::bls;
      }
      bool is_pq() const { return std::holds_alternative<pq_proof>(value); }
      const bls_type& bls_sig() const { return std::get<bls_type>(value); }
      const pq_type& pq_signatures() const { return std::get<pq_proof>(value).signatures; }
      pq_type& pq_signatures() { return std::get<pq_proof>(value).signatures; }

      void aggregate(const fc::crypto::blslib::bls_signature& sig) {
         std::get<bls_type>(value).aggregate(sig);
      }

      void aggregate(const finalizer_proof& other) {
         std::get<bls_type>(value).aggregate(other.bls_sig());
      }

      const bls12_381::g2& jacobian_montgomery_le() const { return bls_sig().jacobian_montgomery_le(); }

      template<typename Stream>
      friend Stream& operator<<(Stream& ds, const finalizer_proof& proof) {
         if (!proof.is_pq()) {
            fc::raw::pack(ds, proof.bls_sig());
         } else {
            const auto& signatures = proof.pq_signatures();
            FC_ASSERT(signatures.size() <= config::max_pq_finalizers, "Too many PQ QC signatures");
            fc::raw::pack(ds, fc::unsigned_int(0));
            fc::raw::pack(ds, fc::unsigned_int(static_cast<uint32_t>(proof.algorithm())));
            fc::raw::pack(ds, fc::unsigned_int(signatures.size()));
            for (const auto& signature : signatures) {
               FC_ASSERT(signature.size() == pq_signature_size(proof.algorithm()), "Invalid PQ QC signature size");
               ds.write(reinterpret_cast<const char*>(signature.data()), signature.size());
            }
         }
         return ds;
      }

      template<typename Stream>
      friend Stream& operator>>(Stream& ds, finalizer_proof& proof) {
         fc::unsigned_int size;
         fc::raw::unpack(ds, size);
         if (size.value == 192) {
            std::array<uint8_t, 192> data;
            ds.read(reinterpret_cast<char*>(data.data()), data.size());
            proof.value = bls_type(fc::crypto::blslib::bls_signature(data));
         } else {
            FC_ASSERT(size.value == 0, "Unknown finalizer QC proof format");
            fc::unsigned_int version, count;
            fc::raw::unpack(ds, version);
            const auto algorithm = pq_algorithm(version.value);
            fc::raw::unpack(ds, count);
            FC_ASSERT(count.value <= config::max_pq_finalizers, "Too many PQ QC signatures");
            pq_type signatures;
            signatures.reserve(count.value);
            for (uint32_t i = 0; i < count.value; ++i) {
               std::vector<uint8_t> signature(pq_signature_size(algorithm));
               ds.read(reinterpret_cast<char*>(signature.data()), signature.size());
               signatures.push_back(std::move(signature));
            }
            proof = finalizer_proof(std::move(signatures), algorithm);
         }
         return ds;
      }

   private:
      struct pq_proof {
         finalizer_algorithm algorithm;
         pq_type             signatures;
      };
      std::variant<bls_type, pq_proof> value;
   };

} // namespace eosio::chain

namespace fc {
   inline void to_variant(const eosio::chain::finalizer_proof& proof, variant& value) {
      if (!proof.is_pq())
         to_variant(proof.bls_sig(), value);
      else
         to_variant(proof.pq_signatures(), value);
   }

   inline void from_variant(const variant& value, eosio::chain::finalizer_proof& proof) {
      if (value.is_string())
         proof = eosio::chain::finalizer_proof(eosio::chain::finalizer_proof::bls_type(value.as_string()));
      else {
         const auto& entries = value.get_array();
         FC_ASSERT(entries.size() <= eosio::chain::config::max_pq_finalizers, "Too many PQ QC signatures");
         // The JSON form is an array of uniformly sized signatures.
         FC_ASSERT(!entries.empty(), "Empty PQ QC signature array");
         const auto algorithm = eosio::chain::pq_algorithm_from_signature_size(entries.front().get_array().size());
         eosio::chain::finalizer_proof::pq_type signatures;
         signatures.reserve(entries.size());
         for (const auto& entry : entries) {
            const auto& bytes = entry.get_array();
            FC_ASSERT(bytes.size() == eosio::chain::pq_signature_size(algorithm), "Invalid PQ QC signature size");
            std::vector<uint8_t> signature;
            signature.reserve(bytes.size());
            for (const auto& byte : bytes) {
               FC_ASSERT(byte.is_uint64() || byte.is_int64(), "Invalid signature byte type");
               const auto value = byte.as_uint64();
               FC_ASSERT(value <= 255, "Invalid signature byte");
               signature.push_back(value);
            }
            signatures.push_back(std::move(signature));
         }
         proof = eosio::chain::finalizer_proof(std::move(signatures), algorithm);
      }
   }
}
