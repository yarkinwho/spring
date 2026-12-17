#pragma once

#include <eosio/chain/finalizer_keys.hpp>
#include <eosio/chain/protocol_feature_manager.hpp>

namespace eosio::chain::webassembly {

   inline builtin_protocol_feature_t pq_finality_feature(finalizer_algorithm algorithm) {
      switch (algorithm) {
         case finalizer_algorithm::mldsa87:    return builtin_protocol_feature_t::mldsa87_finality;
         case finalizer_algorithm::falcon1024: return builtin_protocol_feature_t::falcon1024_finality;
         case finalizer_algorithm::mldsa65:    return builtin_protocol_feature_t::mldsa65_finality;
         case finalizer_algorithm::falcon512:  return builtin_protocol_feature_t::falcon512_finality;
         default: EOS_THROW(wasm_execution_error, "Unknown PQ finalizer algorithm");
      }
   }

} // namespace eosio::chain::webassembly
