#pragma once

#include <eosio/chain/transaction.hpp>
#include <eosio/chain/exceptions.hpp>

#include <algorithm>

namespace eosio { namespace chain {

   class controller;

   bool is_transaction_signature_type_disabled( const controller& control, size_t type );

   inline bool is_transaction_signature_type_disabled( const vector<string>& disabled_types, size_t type ) {
      EOS_ASSERT( type < std::size(fc::crypto::config::signature_prefix), authorization_exception,
                  "A key ID cannot authorize a transaction" );
      const auto* name = fc::crypto::config::signature_prefix[type];
      return std::find( disabled_types.begin(), disabled_types.end(), name ) != disabled_types.end();
   }

   inline void check_transaction_signing_keys( const signed_transaction& trx, const flat_set<public_key_type>& keys,
                                               const vector<string>& disabled_types ) {
      auto check_type = [&]( size_t type ) {
         EOS_ASSERT( !is_transaction_signature_type_disabled( disabled_types, type ), disabled_signature_type,
                     "Transaction signatures of type ${type} are disabled",
                     ("type", fc::crypto::config::signature_prefix[type]) );
      };

      for( const auto& sig : trx.signatures )
         check_type( sig.which() );
      for( const auto& key : keys )
         check_type( key.which() );
   }

} } /// namespace eosio::chain
