#pragma once

#include <eosio/chain/types.hpp>
#include <eosio/chain/finalizer_keys.hpp>


namespace eosio::chain {

   inline fc::logger vote_logger{"vote"};

   using bls_public_key          = fc::crypto::blslib::bls_public_key;
   using bls_signature           = fc::crypto::blslib::bls_signature;

   struct vote_message {
      block_id_type       block_id;
      bool                strong{false};
      finalizer_public_key finalizer_key;
      finalizer_signature  sig;

      auto operator<=>(const vote_message&) const = default;
      bool operator==(const vote_message&) const = default;
   };

   using vote_message_ptr = std::shared_ptr<vote_message>;

} // namespace eosio::chain

FC_REFLECT(eosio::chain::vote_message, (block_id)(strong)(finalizer_key)(sig));
