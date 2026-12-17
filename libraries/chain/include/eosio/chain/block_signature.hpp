#pragma once
#include <eosio/chain/exceptions.hpp>
#include <eosio/chain/types.hpp>

namespace eosio::chain {

   inline digest_type mldsa87_block_signing_digest(const chain_id_type& chain_id, const digest_type& block_id) {
      EOS_ASSERT(chain_id != chain_id_type::empty_chain_id(), block_validate_exception,
                 "ML-DSA-87 block signatures require a chain ID");
      return digest_type::hash(std::make_pair(chain_id, block_id));
   }

   inline signature_type sign_block_digest(const private_key_type& key, const digest_type& digest,
                                          const chain_id_type& chain_id) {
      const auto type = key.get_public_key().which();
      EOS_ASSERT(type <= fc::crypto::mldsa87::type_index, unactivated_key_type,
                 "Unsupported block signing algorithm");
      if (type == fc::crypto::mldsa87::type_index) {
         return key.sign_with_context(mldsa87_block_signing_digest(chain_id, digest),
                                     {fc::crypto::mldsa87::producer_signature_context,
                                      sizeof(fc::crypto::mldsa87::producer_signature_context) - 1});
      }
      return key.sign(digest);
   }

   inline public_key_type recover_block_signing_key(const signature_type& signature, const digest_type& digest,
                                                   const chain_id_type& chain_id) {
      EOS_ASSERT(signature.which() <= fc::crypto::mldsa87::type_index, unactivated_signature_type,
                 "Unsupported block signing algorithm");
      if (signature.which() == fc::crypto::mldsa87::type_index) {
         return public_key_type::recover_with_context(signature, mldsa87_block_signing_digest(chain_id, digest),
                                                     {fc::crypto::mldsa87::producer_signature_context,
                                                      sizeof(fc::crypto::mldsa87::producer_signature_context) - 1});
      }
      return public_key_type(signature, digest, true);
   }

} // namespace eosio::chain
