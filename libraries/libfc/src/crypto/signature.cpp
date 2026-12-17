#include <fc/crypto/signature.hpp>
#include <fc/crypto/common.hpp>
#include <fc/exception/exception.hpp>

namespace fc { namespace crypto {
   static_assert(fc::get_index<signature::storage_type, mldsa87::signature>() == mldsa87::type_index);
   static_assert(fc::get_index<signature::storage_type, falcon1024::signature>() == falcon1024::type_index);
   static_assert(std::size(config::signature_prefix) == std::variant_size_v<signature::storage_type>);

   struct hash_visitor : public fc::visitor<size_t> {
      template<typename SigType>
      size_t operator()(const SigType& sig) const {
         static_assert(sizeof(sig._data.data) == 65, "sig size is expected to be 65");
         //signatures are two bignums: r & s. Just add up least significant digits of the two
         return *(size_t*)&sig._data.data[32-sizeof(size_t)] + *(size_t*)&sig._data.data[64-sizeof(size_t)];
      }

      size_t operator()(const webauthn::signature& sig) const {
         return sig.get_hash();
      }

      size_t operator()(const falcon1024::signature& sig) const {
         return sig.get_hash();
      }

      size_t operator()(const mldsa87::signature& sig) const {
         return sig.get_hash();
      }
   };

   static signature::storage_type sig_parse_base58(const std::string& base58str)
   { try {
      if(prefix_matches(mldsa87::signature_prefix, base58str)) {
         constexpr auto prefix_size = const_strlen(mldsa87::signature_prefix);
         FC_ASSERT(base58str.size() <= prefix_size + mldsa87::signature_base58_size, "ML-DSA-87 signature text too long");
         FC_ASSERT(base58str.find_first_not_of(mldsa87::base58_chars, prefix_size) == std::string::npos,
                   "Invalid ML-DSA-87 signature text");
      } else if(prefix_matches(falcon1024::signature_prefix, base58str)) {
         constexpr auto prefix_size = const_strlen(falcon1024::signature_prefix);
         FC_ASSERT(base58str.size() <= prefix_size + falcon1024::signature_base58_size, "Falcon-1024 signature text too long");
         FC_ASSERT(base58str.find_first_not_of(falcon1024::base58_chars, prefix_size) == std::string::npos,
                   "Invalid Falcon-1024 signature text");
      }

      constexpr auto prefix = config::signature_base_prefix;

      const auto pivot = base58str.find('_');
      FC_ASSERT(pivot != std::string::npos, "No delimiter in string, cannot determine type: ${str}", ("str", base58str));

      const auto prefix_str = base58str.substr(0, pivot);
      FC_ASSERT(prefix == prefix_str, "Signature Key has invalid prefix: ${str}", ("str", base58str)("prefix_str", prefix_str));

      auto data_str = base58str.substr(pivot + 1);
      FC_ASSERT(!data_str.empty(), "Signature has no data: ${str}", ("str", base58str));
      return base58_str_parser<signature::storage_type, config::signature_prefix>::apply(data_str);
   } FC_RETHROW_EXCEPTIONS( warn, "error parsing signature",
                           ("str", prefix_matches(mldsa87::signature_prefix, base58str) ? mldsa87::signature_prefix :
                                   prefix_matches(falcon1024::signature_prefix, base58str) ? falcon1024::signature_prefix : base58str) ) }

   signature::signature(const std::string& base58str)
      :_storage(sig_parse_base58(base58str))
   {}

   size_t signature::which() const {
      return _storage.index();
   }

   template<class... Ts> struct overloaded : Ts... { using Ts::operator()...; };
   template<class... Ts> overloaded(Ts...) -> overloaded<Ts...>;

   size_t signature::variable_size() const {
      return std::visit(overloaded {
         [&](const auto& k1r1) {
            return static_cast<size_t>(0);
         },
         [&](const webauthn::signature& wa) {
            return static_cast<size_t>(wa.variable_size());
         },
         [&](const falcon1024::signature& pq) {
            return pq.variable_size();
         },
         [&](const mldsa87::signature& pq) {
            return pq.variable_size();
         }
      }, _storage);
   }

   std::string signature::to_string(const fc::yield_function_t& yield) const
   {
      auto data_str = std::visit(base58str_visitor<storage_type, config::signature_prefix>(yield), _storage);
      yield();
      return std::string(config::signature_base_prefix) + "_" + data_str;
   }

   std::ostream& operator<<(std::ostream& s, const signature& k) {
      s << "signature(" << k.to_string() << ')';
      return s;
   }

   bool operator == ( const signature& p1, const signature& p2) {
      return eq_comparator<signature::storage_type>::apply(p1._storage, p2._storage);
   }

   bool operator != ( const signature& p1, const signature& p2) {
      return !eq_comparator<signature::storage_type>::apply(p1._storage, p2._storage);
   }

   bool operator < ( const signature& p1, const signature& p2)
   {
      return less_comparator<signature::storage_type>::apply(p1._storage, p2._storage);
   }

   size_t hash_value(const signature& b) {
       return std::visit(hash_visitor(), b._storage);
   }
} } // eosio::blockchain

namespace fc
{
   void to_variant(const fc::crypto::signature& var, fc::variant& vo, const fc::yield_function_t& yield)
   {
      vo = var.to_string(yield);
   }

   void from_variant(const fc::variant& var, fc::crypto::signature& vo)
   {
      vo = fc::crypto::signature(var.as_string());
   }
} // fc
