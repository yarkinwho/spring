#include "eosio.bios.hpp"
#include <eosio/instant_finality.hpp>
#include <unordered_set>

namespace eosiobios {

struct pq_finalizer_format {
   size_t proof_size;
   const char* proof_size_error;
   bool (*verify)(uint64_t, const std::vector<char>&, const std::vector<char>&);
   void (*set_policy)(const eosio::finalizer_policy&);
};

// The test BIOS stores raw keys. Each supported parameter set has a distinct key size.
static pq_finalizer_format get_pq_format(size_t public_key_size) {
   switch (public_key_size) {
      case 2592:
         return {4627, "invalid ML-DSA-87 proof length", eosio::verify_mldsa87_finalizer_key,
                 eosio::set_finalizers_mldsa87};
      case 1793:
         return {1280, "invalid Falcon-1024 proof length", eosio::verify_falcon1024_finalizer_key,
                 eosio::set_finalizers_falcon1024};
      case 1952:
         return {3309, "invalid ML-DSA-65 proof length", eosio::verify_mldsa65_finalizer_key,
                 eosio::set_finalizers_mldsa65};
      case 897:
         return {666, "invalid Falcon-512 proof length", eosio::verify_falcon512_finalizer_key,
                 eosio::set_finalizers_falcon512};
      default:
         check(false, "invalid finalizer public key length");
         return {};
   }
}

void bios::setabi( name account, const std::vector<char>& abi ) {
   abi_hash_table table(get_self(), get_self().value);
   auto itr = table.find( account.value );
   if( itr == table.end() ) {
      table.emplace( account, [&]( auto& row ) {
         row.owner = account;
         row.hash  = eosio::sha256(const_cast<char*>(abi.data()), abi.size());
      });
   } else {
      table.modify( itr, eosio::same_payer, [&]( auto& row ) {
         row.hash = eosio::sha256(const_cast<char*>(abi.data()), abi.size());
      });
   }
}

void bios::setfinalizer( const finalizer_policy& finalizer_policy ) {
   // exensive checks are performed to make sure setfinalizer host function
   // will never fail

   require_auth( get_self() );

   check(finalizer_policy.finalizers.size() <= max_finalizers, "number of finalizers exceeds the maximum allowed");
   check(finalizer_policy.finalizers.size() > 0, "require at least one finalizer");

   eosio::finalizer_policy fin_policy;
   fin_policy.threshold = finalizer_policy.threshold;
   fin_policy.finalizers.reserve(finalizer_policy.finalizers.size());

   const std::string pk_prefix = "PUB_BLS";
   const std::string sig_prefix = "SIG_BLS";

   // use raw affine format (bls_g1 is std::array<char, 96>) for uniqueness check
   struct g1_hash {
      std::size_t operator()(const eosio::bls_g1& g1) const {
         std::hash<const char*> hash_func;
         return hash_func(g1.data());
      }
   };
   struct g1_equal {
      bool operator()(const eosio::bls_g1& lhs, const eosio::bls_g1& rhs) const {
         return std::memcmp(lhs.data(), rhs.data(), lhs.size()) == 0;
      }
   };
   std::unordered_set<eosio::bls_g1, g1_hash, g1_equal> unique_finalizer_keys;

   uint64_t weight_sum = 0;

   for (const auto& f: finalizer_policy.finalizers) {
      check(f.description.size() <= max_finalizer_description_size, "Finalizer description greater than max allowed size");

      // basic key format checks
      check(f.public_key.substr(0, pk_prefix.length()) == pk_prefix, "public key shoud start with PUB_BLS");
      check(f.pop.substr(0, sig_prefix.length()) == sig_prefix, "proof of possession signature should start with SIG_BLS");

      // check overflow
      check(std::numeric_limits<uint64_t>::max() - weight_sum >= f.weight, "sum of weights causes uint64_t overflow");
      weight_sum += f.weight;

      // decode_bls_public_key_to_g1 will fail ("check" function fails)
      // if the key is invalid
      const auto pk = eosio::decode_bls_public_key_to_g1(f.public_key);
      // duplicate key check
      check(unique_finalizer_keys.insert(pk).second, "duplicate public key");

      const auto signature = eosio::decode_bls_signature_to_g2(f.pop);

      // proof of possession of private key check
      check(eosio::bls_pop_verify(pk, signature), "proof of possession failed");

      std::vector<char> pk_vector(pk.begin(), pk.end());
      fin_policy.finalizers.emplace_back(eosio::finalizer_authority{f.description, f.weight, std::move(pk_vector)});
   }

   check(finalizer_policy.threshold > weight_sum / 2, "finalizer policy threshold must be greater than half of the sum of the weights");

   set_finalizers(std::move(fin_policy));
}

void bios::regpqkey( name account, uint64_t key_id, const std::vector<char>& public_key,
                     const std::vector<char>& proof ) {
   require_auth( account );
   const auto format = get_pq_format(public_key.size());
   check(proof.size() == format.proof_size, format.proof_size_error);

   pq_keys_table keys(get_self(), get_self().value);
   auto by_account = keys.get_index<"byaccount"_n>();
   check(by_account.find((uint128_t(account.value) << 64) | key_id) == by_account.end(), "key ID already registered");

   auto by_key = keys.get_index<"bykey"_n>();
   const auto key_hash = eosio::sha256(public_key.data(), public_key.size());
   for (auto itr = by_key.lower_bound(key_hash); itr != by_key.end() && itr->by_public_key() == key_hash; ++itr)
      check(itr->public_key != public_key, "public key already registered");

   check(format.verify(account.value, public_key, proof), "proof of possession failed");

   keys.emplace(account, [&]( auto& row ) {
      row.id = keys.available_primary_key();
      row.account = account;
      row.key_id = key_id;
      row.public_key = public_key;
   });
}

void bios::delpqkey( name account, uint64_t key_id ) {
   require_auth( account );

   pq_keys_table keys(get_self(), get_self().value);
   auto by_account = keys.get_index<"byaccount"_n>();
   auto itr = by_account.require_find((uint128_t(account.value) << 64) | key_id, "key is not registered");
   by_account.erase(itr);
}

void bios::setpqfin( uint64_t threshold, const std::vector<registered_finalizer>& finalizers ) {
   require_auth( get_self() );
   check(!finalizers.empty(), "require at least one finalizer");
   check(finalizers.size() <= 128, "number of PQ finalizers exceeds the maximum allowed");

   pq_keys_table keys(get_self(), get_self().value);
   auto by_account = keys.get_index<"byaccount"_n>();
   std::unordered_set<uint64_t> unique_accounts;
   uint64_t weight_sum = 0;

   eosio::finalizer_policy policy;
   policy.threshold = threshold;
   policy.finalizers.reserve(finalizers.size());
   for (const auto& f : finalizers) {
      check(unique_accounts.insert(f.account.value).second, "duplicate finalizer account");
      check(f.weight > 0, "finalizer weight must be positive");
      check(std::numeric_limits<uint64_t>::max() - weight_sum >= f.weight, "sum of weights causes uint64_t overflow");
      weight_sum += f.weight;
      auto itr = by_account.require_find((uint128_t(f.account.value) << 64) | f.key_id, "key is not registered");
      check(policy.finalizers.empty() || policy.finalizers.front().public_key.size() == itr->public_key.size(),
            "Mixed finalizer algorithms are not supported");
      policy.finalizers.emplace_back(eosio::finalizer_authority{f.account.to_string(), f.weight, itr->public_key});
   }
   check(threshold > weight_sum / 2 && threshold <= weight_sum, "invalid finalizer policy threshold");

   const auto format = get_pq_format(policy.finalizers.front().public_key.size());
   format.set_policy(policy);
}

void bios::onerror( ignore<uint128_t>, ignore<std::vector<char>> ) {
   check( false, "the onerror action cannot be called directly" );
}

void bios::setpriv( name account, uint8_t is_priv ) {
   require_auth( get_self() );
   set_privileged( account, is_priv );
}

void bios::setalimits( name account, int64_t ram_bytes, int64_t net_weight, int64_t cpu_weight ) {
   require_auth( get_self() );
   set_resource_limits( account, ram_bytes, net_weight, cpu_weight );
}

void bios::setprods( const std::vector<eosio::producer_authority>& schedule ) {
   require_auth( get_self() );
   set_proposed_producers( schedule );
}

void bios::setparams( const eosio::blockchain_parameters& params ) {
   require_auth( get_self() );
   set_blockchain_parameters( params );
}

void bios::reqauth( name from ) {
   require_auth( from );
}

void bios::activate( const eosio::checksum256& feature_digest ) {
   require_auth( get_self() );
   preactivate_feature( feature_digest );
   print( "feature digest activated: ", feature_digest, "\n" );
}

void bios::reqactivated( const eosio::checksum256& feature_digest ) {
   check( is_feature_activated( feature_digest ), "protocol feature is not activated" );
}

}
