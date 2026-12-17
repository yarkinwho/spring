#include <boost/test/unit_test.hpp>
#include <eosio/testing/tester.hpp>
#include <eosio/chain/abi_serializer.hpp>
#include <eosio/chain/permission_object.hpp>
#include <eosio/chain/authorization_manager.hpp>
#include <eosio/chain/protocol_state_object.hpp>

#include <eosio/chain/resource_limits.hpp>
#include <eosio/chain/resource_limits_private.hpp>

#include <eosio/testing/tester_network.hpp>

#include <test_contracts.hpp>
#include "snapshot_suites.hpp"
#include <snapshot_tester.hpp>

#include <openssl/mldsa.h>

#include <array>

using namespace eosio;
using namespace eosio::chain;
using namespace eosio::testing;

namespace {
   struct mldsa87_test_key {
      mldsa87_test_key() {
         std::vector<uint8_t> encoded_key(MLDSA87_PUBLIC_KEY_BYTES);
         std::array<uint8_t, MLDSA_SEED_BYTES> seed;
         BOOST_REQUIRE(MLDSA87_generate_key(encoded_key.data(), seed.data(), &private_key));
         public_key = public_key_type(fc::crypto::mldsa87::public_key(std::move(encoded_key)));
      }

      signature_type sign(const digest_type& digest) const {
         std::vector<uint8_t> bytes(MLDSA87_SIGNATURE_BYTES);
         BOOST_REQUIRE(MLDSA87_sign(bytes.data(), &private_key,
                                   reinterpret_cast<const uint8_t*>(digest.data()), digest.data_size(),
                                   fc::crypto::mldsa87::signature_context, sizeof(fc::crypto::mldsa87::signature_context) - 1));
         return signature_type(fc::crypto::mldsa87::signature(
            std::get<fc::crypto::mldsa87::public_key>(public_key._storage), std::move(bytes)));
      }

      MLDSA87_private_key private_key;
      public_key_type     public_key;
   };

   template<auto Generate>
   struct pq_test_key {
      private_key_type private_key = Generate();
      public_key_type  public_key = private_key.get_public_key();

      signature_type sign(const digest_type& digest) const {
         return private_key.sign(digest);
      }
   };

   using falcon1024_test_key = pq_test_key<private_key_type::generate_falcon1024>;
   using mldsa65_test_key = pq_test_key<private_key_type::generate_mldsa65>;
   using falcon512_test_key = pq_test_key<private_key_type::generate_falcon512>;

   void activate_auth_feature(base_tester& chain, builtin_protocol_feature_t feature) {
      const auto& pfm = chain.control->get_protocol_feature_manager();
      const auto& digest = pfm.get_builtin_digest(feature);
      BOOST_REQUIRE(digest);
      chain.preactivate_protocol_features({*digest});
      chain.produce_block();
   }

   void activate_mldsa87(base_tester& chain) {
      activate_auth_feature(chain, builtin_protocol_feature_t::webauthn_key);
      activate_auth_feature(chain, builtin_protocol_feature_t::mldsa87_auth);
   }

   fc::variant permission_snapshot(base_tester& chain) {
      fc::mutable_variant_object data;
      auto writer = std::make_shared<variant_snapshot_writer>(data);
      chain.control->write_snapshot(writer);
      writer->finalize();
      return fc::variant(data);
   }

   signed_transaction pq_updateauth(base_tester& chain, permission_name permission, const authority& auth) {
      signed_transaction trx;
      trx.actions.emplace_back(vector<permission_level>{{"alice"_n, config::active_name}},
                               updateauth{"alice"_n, permission, config::active_name, auth});
      chain.set_transaction_headers(trx);
      return trx;
   }
}

BOOST_AUTO_TEST_SUITE(auth_tests)

BOOST_AUTO_TEST_CASE_TEMPLATE( mldsa87_permission_rejected, TESTER, validating_testers ) { try {
   TESTER chain( {}, nullptr, setup_policy::preactivate_feature_and_new_bios );
   chain.create_account("alice"_n);
   chain.produce_block();

   std::vector<uint8_t> encoded_key(MLDSA87_PUBLIC_KEY_BYTES);
   std::array<uint8_t, MLDSA_SEED_BYTES> seed;
   MLDSA87_private_key signing_key;
   BOOST_REQUIRE(MLDSA87_generate_key(encoded_key.data(), seed.data(), &signing_key));
   public_key_type pq_key{fc::crypto::mldsa87::public_key(std::move(encoded_key))};
   authority pq_auth(pq_key);

   auto& auth = chain.control->get_mutable_authorization_manager();
   const auto original = auth.get_permission({"alice"_n, config::active_name}).auth.to_authority();
   const auto parent = auth.get_permission({"alice"_n, config::owner_name}).id;
   const auto& pfm = chain.control->get_protocol_feature_manager();
   const auto& wa = pfm.get_builtin_digest(builtin_protocol_feature_t::webauthn_key);
   BOOST_REQUIRE(wa);

   for(uint32_t supported : {2u, 3u}) {
      BOOST_REQUIRE_EQUAL(chain.control->db().template get<protocol_state_object>().num_supported_key_types, supported);
      BOOST_CHECK_THROW(auth.create_permission("alice"_n, "pqtest"_n, parent,
                                               static_cast<const authority&>(pq_auth), false), unactivated_key_type);
      BOOST_CHECK_THROW(auth.create_permission("alice"_n, "pqtest"_n, parent, authority(pq_key), false), unactivated_key_type);
      BOOST_CHECK_THROW(chain.set_authority("alice"_n, config::active_name, pq_auth), unactivated_key_type);
      BOOST_CHECK(auth.find_permission({"alice"_n, "pqtest"_n}) == nullptr);
      BOOST_CHECK(auth.get_permission({"alice"_n, config::active_name}).auth.to_authority() == original);
      chain.set_authority("alice"_n, config::active_name, original);

      if(supported == 2) {
         chain.preactivate_protocol_features({*wa});
         chain.produce_block();
      }
   }
} FC_LOG_AND_RETHROW() }

template<typename Key>
void check_pq_authorization(base_tester& chain, builtin_protocol_feature_t feature) {
   chain.create_account("alice"_n);
   chain.produce_block();
   Key key;
   Key wrong_key;
   BOOST_CHECK_THROW(chain.set_authority("alice"_n, config::active_name, authority(key.public_key)), unactivated_key_type);
   auto trx = pq_updateauth(chain, "pqcustom"_n, authority(key.public_key));
   trx.signatures = {key.sign(trx.sig_digest(chain.get_chain_id(), {}))};
   auto cached = transaction_metadata::recover_keys(std::make_shared<packed_transaction>(trx), chain.get_chain_id(),
                                                    fc::microseconds::maximum(), transaction_metadata::trx_type::input);
   BOOST_CHECK_THROW(chain.push_transaction(trx), unactivated_signature_type);

   auto no_recovery = transaction_metadata::create_no_recover_keys(std::make_shared<packed_transaction>(trx),
                                                                 transaction_metadata::trx_type::read_only);
   auto trace = chain.control->push_transaction(no_recovery, fc::time_point::maximum(), fc::microseconds::maximum(),
                                                base_tester::DEFAULT_BILLED_CPU_TIME_US, true, 0);
   BOOST_REQUIRE(trace->except);
   BOOST_CHECK_EQUAL(trace->except->code(), unactivated_signature_type::code_value);

   activate_auth_feature(chain, feature);
   BOOST_CHECK_EQUAL(chain.control->db().get<protocol_state_object>().num_supported_key_types, 3u);
   const auto& limits = chain.control->get_resource_limits_manager();
   const auto before = limits.get_account_ram_usage("alice"_n);
   const auto& auth = chain.control->get_authorization_manager();
   const auto old_size = auth.get_permission({"alice"_n, config::active_name}).auth.get_billable_size();
   chain.set_authority("alice"_n, config::active_name, authority(key.public_key));
   BOOST_CHECK_EQUAL(limits.get_account_ram_usage("alice"_n) - before,
                     static_cast<int64_t>(shared_authority(authority(key.public_key.to_key_id())).get_billable_size() - old_size));
   trace = chain.control->push_transaction(cached, fc::time_point::maximum(), fc::microseconds::maximum(),
                                           base_tester::DEFAULT_BILLED_CPU_TIME_US, true, 0);
   BOOST_REQUIRE(!trace->except);
   chain.produce_block();
   BOOST_CHECK(chain.chain_has_transaction(trx.id()));

   BOOST_CHECK(auth.get_permission({"alice"_n, "pqcustom"_n}).auth.to_authority() == authority(key.public_key.to_key_id()));
   const auto id = key.public_key.to_key_id();
   auto update = [&](permission_name name, const authority& new_auth) {
      auto tx = pq_updateauth(chain, name, new_auth);
      tx.signatures = {key.sign(tx.sig_digest(chain.get_chain_id(), {}))};
      return chain.push_transaction(tx);
   };
   BOOST_CHECK_THROW(update("newperm"_n, authority(id)), action_validate_exception);
   BOOST_CHECK_THROW(update("pqcustom"_n, authority(wrong_key.public_key.to_key_id())), action_validate_exception);
   const auto alternate = id.id_hash() == fc::crypto::key_hash::sha256 ? fc::crypto::key_hash::sha512 : fc::crypto::key_hash::sha256;
   BOOST_CHECK_THROW(update("pqcustom"_n, authority(key.public_key.to_key_id(alternate))), action_validate_exception);
   authority duplicate(2, {{key.public_key, 1}, {id, 1}});
   BOOST_CHECK_THROW(update("pqcustom"_n, duplicate), action_validate_exception);
   BOOST_REQUIRE(update("pqcustom"_n, authority(id)));
   chain.produce_block();

   auto next = pq_updateauth(chain, "pqsecond"_n, authority(key.public_key));
   BOOST_CHECK_THROW(auth.get_required_keys(next, {id}), authorization_exception);
   BOOST_CHECK(auth.get_required_keys(next, {key.public_key, wrong_key.public_key}) == flat_set<public_key_type>{key.public_key});
   next.signatures = {wrong_key.sign(next.sig_digest(chain.get_chain_id(), {}))};
   BOOST_CHECK_THROW(chain.push_transaction(next), unsatisfied_authorization);
   next.signatures.clear();
   next.sign(chain.get_private_key("alice"_n, "active"), chain.get_chain_id());
   BOOST_CHECK_THROW(chain.push_transaction(next), unsatisfied_authorization);
   next.signatures = {key.sign(next.sig_digest(chain.get_chain_id(), {}))};
   chain.push_transaction(next);
   chain.produce_block();

   authority mixed(2, {{chain.get_public_key("alice"_n, "active"), 1}, {key.public_key, 1}});
   chain.set_authority("alice"_n, config::active_name, mixed, config::owner_name,
                       {{"alice"_n, config::owner_name}}, {chain.get_private_key("alice"_n, "owner")});
   auto both = pq_updateauth(chain, "mixed"_n, mixed);
   const auto digest = both.sig_digest(chain.get_chain_id(), {});
   both.signatures = {key.sign(digest)};
   BOOST_CHECK_THROW(chain.push_transaction(both), unsatisfied_authorization);
   both.signatures.push_back(key.sign(digest));
   BOOST_CHECK_THROW(chain.push_transaction(both), tx_duplicate_sig);
   both.signatures.resize(1);
   both.sign(chain.get_private_key("alice"_n, "active"), chain.get_chain_id());
   chain.push_transaction(both);
   chain.produce_block();
   BOOST_CHECK(chain.chain_has_transaction(both.id()));
}

BOOST_AUTO_TEST_CASE_TEMPLATE( mldsa87_authorization, TESTER, validating_testers ) { try {
   TESTER chain( {}, nullptr, setup_policy::preactivate_feature_and_new_bios );
   activate_auth_feature(chain, builtin_protocol_feature_t::webauthn_key);
   check_pq_authorization<mldsa87_test_key>(chain, builtin_protocol_feature_t::mldsa87_auth);
} FC_LOG_AND_RETHROW() }

BOOST_AUTO_TEST_CASE_TEMPLATE( falcon1024_authorization, TESTER, validating_testers ) { try {
   TESTER chain( {}, nullptr, setup_policy::preactivate_feature_and_new_bios );
   activate_mldsa87(chain);
   check_pq_authorization<falcon1024_test_key>(chain, builtin_protocol_feature_t::falcon1024_auth);
} FC_LOG_AND_RETHROW() }

BOOST_AUTO_TEST_CASE_TEMPLATE( mldsa65_authorization, TESTER, validating_testers ) { try {
   TESTER chain( {}, nullptr, setup_policy::preactivate_feature_and_new_bios );
   activate_mldsa87(chain);
   activate_auth_feature(chain, builtin_protocol_feature_t::falcon1024_auth);
   check_pq_authorization<mldsa65_test_key>(chain, builtin_protocol_feature_t::mldsa65_auth);
} FC_LOG_AND_RETHROW() }

BOOST_AUTO_TEST_CASE_TEMPLATE( falcon512_authorization, TESTER, validating_testers ) { try {
   TESTER chain( {}, nullptr, setup_policy::preactivate_feature_and_new_bios );
   activate_mldsa87(chain);
   activate_auth_feature(chain, builtin_protocol_feature_t::falcon1024_auth);
   activate_auth_feature(chain, builtin_protocol_feature_t::mldsa65_auth);
   check_pq_authorization<falcon512_test_key>(chain, builtin_protocol_feature_t::falcon512_auth);
} FC_LOG_AND_RETHROW() }

template<typename Key>
void check_pq_snapshot_permissions(tester& chain, const Key& key, builtin_protocol_feature_t feature) {
   // Snapshot restoration bypasses permission creation. Reject PQ state without the feature.
   auto& db = const_cast<chainbase::database&>(chain.control->db());
   const auto& permission = chain.control->get_authorization_manager().get_permission({"alice"_n, config::active_name});
   auto original = permission.auth.to_authority();
   BOOST_CHECK_THROW(chain.control->replace_account_keys("alice"_n, config::active_name, key.public_key), unactivated_key_type);
   db.modify(permission, [&](auto& p) { p.auth = authority(key.public_key); });
   auto invalid_state = permission_snapshot(chain);
   BOOST_CHECK_THROW(snapshotted_tester(chain.get_config(), std::make_shared<variant_snapshot_reader>(invalid_state), 2),
                     unactivated_key_type);
   db.modify(permission, [&](auto& p) { p.auth = original; });

   chain.produce_block();
   if(feature == builtin_protocol_feature_t::mldsa87_auth)
      activate_auth_feature(chain, builtin_protocol_feature_t::webauthn_key);
   activate_auth_feature(chain, feature);
   chain.set_authority("alice"_n, config::active_name, authority(key.public_key));
   chain.produce_block();
   chain.control->abort_block();
   const auto id = key.public_key.to_key_id();
   chain.control->replace_account_keys("alice"_n, config::active_name, key.public_key);
   BOOST_CHECK(permission.auth.to_authority() == authority(id));
   BOOST_CHECK_THROW(chain.control->replace_account_keys("alice"_n, config::active_name, id), action_validate_exception);
   BOOST_CHECK_THROW(chain.control->replace_producer_keys(id), unactivated_key_type);

   auto duplicate = authority(id);
   duplicate.threshold = 2;
   duplicate.keys.push_back({id, 1});
   db.modify(permission, [&](auto& p) { p.auth = duplicate; });
   auto duplicate_state = permission_snapshot(chain);
   BOOST_CHECK_THROW(snapshotted_tester(chain.get_config(), std::make_shared<variant_snapshot_reader>(duplicate_state), 10),
                     snapshot_exception);
   db.modify(permission, [&](auto& p) { p.auth = authority(id); });

   auto pq_state = permission_snapshot(chain);
   snapshotted_tester restored(chain.get_config(), std::make_shared<variant_snapshot_reader>(pq_state), 3);
   BOOST_REQUIRE(restored.control->is_builtin_activated(feature));
   BOOST_CHECK(restored.control->get_authorization_manager().get_permission({"alice"_n, config::active_name}).auth.to_authority()
               == authority(key.public_key.to_key_id()));
   auto trx = pq_updateauth(restored, "restored"_n, authority(key.public_key));
   trx.signatures = {key.sign(trx.sig_digest(restored.get_chain_id(), {}))};
   restored.push_transaction(trx);
   restored.produce_block();
   BOOST_CHECK(restored.chain_has_transaction(trx.id()));
}

BOOST_AUTO_TEST_CASE( mldsa87_snapshot_permissions ) { try {
   tester chain( setup_policy::preactivate_feature_and_new_bios );
   chain.create_account("alice"_n);
   chain.produce_block();
   chain.control->abort_block();
   mldsa87_test_key key;

   auto old_state = permission_snapshot(chain);
   snapshotted_tester old_restored(chain.get_config(), std::make_shared<variant_snapshot_reader>(old_state), 1);
   BOOST_CHECK(!old_restored.control->is_builtin_activated(builtin_protocol_feature_t::mldsa87_auth));

   int ordinal = 4;
   for(const std::string version : {"v2", "v3", "v4", "v5", "v6", "v8"}) {
      auto historical = buffered_snapshot_suite::load_from_file("snap_" + version);
      snapshotted_tester restored(chain.get_config(), buffered_snapshot_suite::get_reader(historical), ordinal++);
      BOOST_CHECK(!restored.control->is_builtin_activated(builtin_protocol_feature_t::mldsa87_auth));
      BOOST_CHECK(restored.control->get_authorization_manager().find_permission({"snapshot"_n, config::active_name}) != nullptr);
   }

   check_pq_snapshot_permissions(chain, key, builtin_protocol_feature_t::mldsa87_auth);
} FC_LOG_AND_RETHROW() }

BOOST_AUTO_TEST_CASE( falcon1024_snapshot_permissions ) { try {
   tester chain( setup_policy::preactivate_feature_and_new_bios );
   chain.create_account("alice"_n);
   chain.produce_block();
   activate_mldsa87(chain);
   chain.produce_block();
   chain.control->abort_block();
   falcon1024_test_key key;

   // ML-DSA-87 activation alone must not admit a Falcon permission in a snapshot.
   check_pq_snapshot_permissions(chain, key, builtin_protocol_feature_t::falcon1024_auth);
} FC_LOG_AND_RETHROW() }

template<typename Key>
void check_pq_transaction_memory(const Key& key, size_t public_key_size, size_t signature_size) {
   signed_transaction trx;
   auto chain_id = chain_id_type::empty_chain_id();
   packed_transaction unsigned_trx(trx);
   trx.signatures = {key.sign(trx.sig_digest(chain_id, {}))};
   auto packed = std::make_shared<packed_transaction>(trx);
   BOOST_CHECK_EQUAL(packed->get_estimated_size() - unsigned_trx.get_estimated_size(),
                     2 * (sizeof(signature_type) + public_key_size + signature_size));
   auto recovered = transaction_metadata::recover_keys(packed, chain_id, fc::microseconds::maximum(), transaction_metadata::trx_type::input);
   auto unrecovered = transaction_metadata::create_no_recover_keys(packed, transaction_metadata::trx_type::input);
   BOOST_CHECK_EQUAL(recovered->get_estimated_size() - unrecovered->get_estimated_size(),
                     sizeof(public_key_type) + public_key_size);
   BOOST_CHECK_THROW(transaction_metadata::recover_keys(packed, chain_id, fc::microseconds::maximum(),
                                                         transaction_metadata::trx_type::input, public_key_size + signature_size - 1),
                     sig_variable_size_limit_exception);
}

BOOST_AUTO_TEST_CASE( mldsa87_transaction_memory ) { try {
   check_pq_transaction_memory(mldsa87_test_key{}, fc::crypto::mldsa87::public_key_size, fc::crypto::mldsa87::signature_size);
} FC_LOG_AND_RETHROW() }

BOOST_AUTO_TEST_CASE( falcon1024_transaction_memory ) { try {
   check_pq_transaction_memory(falcon1024_test_key{}, fc::crypto::falcon1024::public_key_size, fc::crypto::falcon1024::signature_size);
} FC_LOG_AND_RETHROW() }

BOOST_AUTO_TEST_CASE( smaller_parameter_sets_transaction_memory ) { try {
   check_pq_transaction_memory(mldsa65_test_key{}, fc::crypto::mldsa65::public_key_size, fc::crypto::mldsa65::signature_size);
   check_pq_transaction_memory(falcon512_test_key{}, fc::crypto::falcon512::public_key_size, fc::crypto::falcon512::signature_size);
} FC_LOG_AND_RETHROW() }

template<typename Key>
void check_pq_intrinsics(base_tester& chain, const Key& key, bool activated) {
   auto escaped = [](const auto& value) {
      const char* hex = "0123456789abcdef";
      std::string result;
      for(unsigned char byte : fc::raw::pack(value)) {
         result += '\\';
         result += hex[byte >> 4];
         result += hex[byte & 15];
      }
      return result;
   };
   auto call_alice = [&]() {
      signed_transaction trx;
      action act;
      act.account = "alice"_n;
      act.authorization = {{"alice"_n, config::active_name}};
      trx.actions.push_back(act);
      chain.set_transaction_headers(trx);
      trx.sign(chain.get_private_key("alice"_n, "active"), chain.get_chain_id());
      return chain.push_transaction(trx);
   };

   const auto sig = key.sign(digest_type());
   auto install = [&](bool assert_key, const public_key_type& pub, size_t extra_sig = 0, size_t extra_key = 0) {
      const std::string intrinsic = assert_key ? "assert_recover_key" : "recover_key";
      const auto sig_size = std::to_string(fc::raw::pack_size(sig) + extra_sig);
      const auto key_size = std::to_string(fc::raw::pack_size(pub) + extra_key);
      const std::string call = "(call $verify (i32.const 8) (i32.const 40) (i32.const " + sig_size +
                               ") (i32.const 8000) (i32.const " + key_size + "))";
      const std::string verify_size = "(if (i32.ne " + call + " (i32.const " + key_size + ")) (then unreachable))";
      const std::string wast =
         "(module (import \"env\" \"" + intrinsic + "\" (func $verify (param i32 i32 i32 i32 i32)" +
         (assert_key ? "" : " (result i32)") + ")) (memory 1) "
         "(func (export \"apply\") (param i64 i64 i64) " + (assert_key ? call : verify_size) + ") "
         "(data (i32.const 40) \"" + escaped(sig) + "\") "
         "(data (i32.const 8000) \"" + escaped(pub) + "\"))";
      chain.set_code("alice"_n, wast.c_str());
      chain.produce_block();
   };

   for(bool assert_key : {false, true}) {
      install(assert_key, key.public_key);
      if(activated) {
         BOOST_REQUIRE(call_alice());
         install(assert_key, key.public_key, 1);
         BOOST_CHECK_THROW(call_alice(), crypto_api_exception);
      } else {
         BOOST_CHECK_THROW(call_alice(), unactivated_signature_type);
      }
   }
   if(activated) {
      install(true, key.public_key, 0, 1);
      BOOST_CHECK_THROW(call_alice(), crypto_api_exception);
      install(true, chain.get_public_key("alice"_n, "active"));
      BOOST_CHECK_THROW(call_alice(), crypto_api_exception);
   }
}

template<typename Key>
void check_pq_feature_isolation(tester& chain, const Key& key, builtin_protocol_feature_t feature,
                                builtin_protocol_feature_t dependency) {
   chain.create_account("alice"_n);
   chain.produce_block();
   const auto& pfm = chain.control->get_protocol_feature_manager();
   const auto& digest = pfm.get_builtin_digest(feature);
   BOOST_REQUIRE(digest);
   BOOST_CHECK_THROW(chain.preactivate_protocol_features({*digest}), protocol_feature_exception);
   activate_auth_feature(chain, dependency);
   check_pq_intrinsics(chain, key, false);

   activate_auth_feature(chain, feature);
   BOOST_REQUIRE(chain.control->is_builtin_activated(feature));
   chain.control->abort_block();
   BOOST_CHECK(!chain.control->is_builtin_activated(feature));
   chain.produce_block();
   BOOST_REQUIRE(chain.control->is_builtin_activated(feature));
   BOOST_CHECK_EQUAL(chain.control->db().get<protocol_state_object>().num_supported_key_types, 3u);

   vector<legacy::producer_key> schedule = {{"alice"_n, key.public_key}};
   BOOST_CHECK_THROW(chain.push_action(config::system_account_name, "setprods"_n, config::system_account_name,
                                       fc::mutable_variant_object()("schedule", schedule)), unactivated_key_type);
   check_pq_intrinsics(chain, key, true);
}

BOOST_AUTO_TEST_CASE( mldsa87_feature_isolation ) { try {
   tester chain( setup_policy::preactivate_feature_and_new_bios );
   check_pq_feature_isolation(chain, mldsa87_test_key{}, builtin_protocol_feature_t::mldsa87_auth,
                              builtin_protocol_feature_t::webauthn_key);
} FC_LOG_AND_RETHROW() }

BOOST_AUTO_TEST_CASE( falcon1024_feature_isolation ) { try {
   tester chain( setup_policy::preactivate_feature_and_new_bios );
   activate_auth_feature(chain, builtin_protocol_feature_t::webauthn_key);
   check_pq_feature_isolation(chain, falcon1024_test_key{}, builtin_protocol_feature_t::falcon1024_auth,
                              builtin_protocol_feature_t::mldsa87_auth);
} FC_LOG_AND_RETHROW() }

BOOST_AUTO_TEST_CASE_TEMPLATE( missing_sigs, TESTER, validating_testers ) { try {
   TESTER chain;

   chain.create_accounts( {"alice"_n} );
   chain.produce_block();

   BOOST_REQUIRE_THROW( chain.push_reqauth( "alice"_n, {permission_level{"alice"_n, config::active_name}}, {} ), unsatisfied_authorization );
   auto trace = chain.push_reqauth("alice"_n, "owner");

   chain.produce_block();
   BOOST_REQUIRE_EQUAL(true, chain.chain_has_transaction(trace->id));

} FC_LOG_AND_RETHROW() } /// missing_sigs

BOOST_AUTO_TEST_CASE_TEMPLATE( missing_multi_sigs, TESTER, validating_testers ) { try {
    TESTER chain;

    chain.produce_block();
    chain.create_account("alice"_n, config::system_account_name, true);
    chain.produce_block();

    BOOST_REQUIRE_THROW(chain.push_reqauth("alice"_n, "owner"), unsatisfied_authorization); // without multisig
    auto trace = chain.push_reqauth("alice"_n, "owner", true); // with multisig

    chain.produce_block();
    BOOST_REQUIRE_EQUAL(true, chain.chain_has_transaction(trace->id));

 } FC_LOG_AND_RETHROW() } /// missing_multi_sigs

BOOST_AUTO_TEST_CASE_TEMPLATE( missing_auths, TESTER, validating_testers ) { try {
   TESTER chain;

   chain.create_accounts( {"alice"_n, "bob"_n} );
   chain.produce_block();

   /// action not provided from authority
   BOOST_REQUIRE_THROW( chain.push_reqauth( "alice"_n, {permission_level{"bob"_n, config::active_name}}, { chain.get_private_key("bob"_n, "active") } ), missing_auth_exception);

} FC_LOG_AND_RETHROW() } /// transfer_test

/**
 *  This test case will attempt to allow one account to transfer on behalf
 *  of another account by updating the active authority.
 */
BOOST_AUTO_TEST_CASE_TEMPLATE( delegate_auth, TESTER, validating_testers ) { try {
   TESTER chain;

   chain.create_accounts( {"alice"_n,"bob"_n});
   chain.produce_block();

   auto delegated_auth = authority( 1, {},
                          {
                            { .permission = {"bob"_n,config::active_name}, .weight = 1}
                          });

   auto original_auth = chain.control->get_authorization_manager().get_permission({"alice"_n, config::active_name}).auth.to_authority();
   wdump((original_auth));

   chain.set_authority( "alice"_n, config::active_name,  delegated_auth );

   auto new_auth = chain.control->get_authorization_manager().get_permission({"alice"_n, config::active_name}).auth.to_authority();
   wdump((new_auth));
   BOOST_CHECK_EQUAL((new_auth == delegated_auth), true);

   chain.produce_block();
   chain.produce_block();

   auto auth = chain.control->get_authorization_manager().get_permission({"alice"_n, config::active_name}).auth.to_authority();
   wdump((auth));
   BOOST_CHECK_EQUAL((new_auth == auth), true);

   /// execute nonce from alice signed by bob
   auto trace = chain.push_reqauth("alice"_n, {permission_level{"alice"_n, config::active_name}}, { chain.get_private_key("bob"_n, "active") } );

   chain.produce_block();
   //todoBOOST_REQUIRE_EQUAL(true, chain_has_transaction(trace->id));

} FC_LOG_AND_RETHROW() }


BOOST_AUTO_TEST_CASE_TEMPLATE( update_auths, TESTER, validating_testers ) { try {
   TESTER chain;

   chain.create_account(name("alice"));
   chain.create_account(name("bob"));

   // Deleting active or owner should fail
   BOOST_CHECK_THROW(chain.delete_authority(name("alice"), name("active")), action_validate_exception);
   BOOST_CHECK_THROW(chain.delete_authority(name("alice"), name("owner")), action_validate_exception);

   // Change owner permission
   const auto new_owner_priv_key = chain.get_private_key(name("alice"), "new_owner");
   const auto new_owner_pub_key = new_owner_priv_key.get_public_key();
   chain.set_authority(name("alice"), name("owner"), authority(new_owner_pub_key), {});
   chain.produce_block();

   // Ensure the permission is updated
   permission_object::id_type owner_id;
   {
      auto obj = chain.template find<permission_object, by_owner>(boost::make_tuple(name("alice"), name("owner")));
      BOOST_TEST(obj != nullptr);
      BOOST_TEST(obj->owner == name("alice"));
      BOOST_TEST(obj->name == name("owner"));
      BOOST_TEST(obj->parent == 0);
      owner_id = obj->id;
      auto auth = obj->auth.to_authority();
      BOOST_TEST(auth.threshold == 1u);
      BOOST_TEST(auth.keys.size() == 1u);
      BOOST_TEST(auth.accounts.size() == 0u);
      BOOST_TEST(auth.keys[0].key.to_string({}) == new_owner_pub_key.to_string({}));
      BOOST_TEST(auth.keys[0].key == new_owner_pub_key);
      BOOST_TEST(auth.keys[0].weight == 1);
   }

   // Change active permission, remember that the owner key has been changed
   const auto new_active_priv_key = chain.get_private_key(name("alice"), "new_active");
   const auto new_active_pub_key = new_active_priv_key.get_public_key();
   chain.set_authority(name("alice"), name("active"), authority(new_active_pub_key), name("owner"),
                       { permission_level{name("alice"), name("active")} }, { chain.get_private_key(name("alice"), "active") });
   chain.produce_block();

   {
      auto obj = chain.template find<permission_object, by_owner>(boost::make_tuple(name("alice"), name("active")));
      BOOST_TEST(obj != nullptr);
      BOOST_TEST(obj->owner == name("alice"));
      BOOST_TEST(obj->name == name("active"));
      BOOST_TEST(obj->parent == owner_id);
      auto auth = obj->auth.to_authority();
      BOOST_TEST(auth.threshold == 1u);
      BOOST_TEST(auth.keys.size() == 1u);
      BOOST_TEST(auth.accounts.size() == 0u);
      BOOST_TEST(auth.keys[0].key == new_active_pub_key);
      BOOST_TEST(auth.keys[0].weight == 1u);
   }

   auto spending_priv_key = chain.get_private_key(name("alice"), "spending");
   auto spending_pub_key = spending_priv_key.get_public_key();
   auto trading_priv_key = chain.get_private_key(name("alice"), "trading");
   auto trading_pub_key = trading_priv_key.get_public_key();

   // Bob attempts to create new spending auth for Alice
   BOOST_CHECK_THROW( chain.set_authority( name("alice"), name("spending"), authority(spending_pub_key), name("active"),
                                           { permission_level{name("bob"), name("active")} },
                                           { chain.get_private_key(name("bob"), "active") } ),
                      irrelevant_auth_exception );

   // Create new spending auth
   chain.set_authority(name("alice"), name("spending"), authority(spending_pub_key), name("active"),
                       { permission_level{name("alice"), name("active")} }, { new_active_priv_key });
   chain.produce_block();
   {
      auto obj = chain.template find<permission_object, by_owner>(boost::make_tuple(name("alice"), name("spending")));
      BOOST_TEST(obj != nullptr);
      BOOST_TEST(obj->owner == name("alice"));
      BOOST_TEST(obj->name == name("spending"));
      BOOST_TEST(chain.template get<permission_object>(obj->parent).owner == name("alice"));
      BOOST_TEST(chain.template get<permission_object>(obj->parent).name == name("active"));
   }

   // Update spending auth parent to be its own, should fail
   BOOST_CHECK_THROW(chain.set_authority(name("alice"), name("spending"), authority{spending_pub_key}, name("spending"),
                                         { permission_level{name("alice"), name("spending")} }, { spending_priv_key }), action_validate_exception);
   // Update spending auth parent to be owner, should fail
   BOOST_CHECK_THROW(chain.set_authority(name("alice"), name("spending"), authority{spending_pub_key}, name("owner"),
                                         { permission_level{name("alice"), name("spending")} }, { spending_priv_key }), action_validate_exception);

   // Remove spending auth
   chain.delete_authority(name("alice"), name("spending"), { permission_level{name("alice"), name("active")} }, { new_active_priv_key });
   {
      auto obj = chain.template find<permission_object, by_owner>(boost::make_tuple(name("alice"), name("spending")));
      BOOST_TEST(obj == nullptr);
   }
   chain.produce_block();

   // Create new trading auth
   chain.set_authority(name("alice"), name("trading"), authority{trading_pub_key}, name("active"),
                       { permission_level{name("alice"), name("active")} }, { new_active_priv_key });
   // Recreate spending auth again, however this time, it's under trading instead of owner
   chain.set_authority(name("alice"), name("spending"), authority{spending_pub_key}, name("trading"),
                       { permission_level{name("alice"), name("trading")} }, { trading_priv_key });
   chain.produce_block();

   // Verify correctness of trading and spending
   {
      const auto* trading = chain.template find<permission_object, by_owner>(boost::make_tuple(name("alice"), name("trading")));
      const auto* spending = chain.template find<permission_object, by_owner>(boost::make_tuple(name("alice"), name("spending")));
      BOOST_TEST(trading != nullptr);
      BOOST_TEST(spending != nullptr);
      BOOST_TEST(trading->owner == name("alice"));
      BOOST_TEST(spending->owner == name("alice"));
      BOOST_TEST(trading->name == name("trading"));
      BOOST_TEST(spending->name == name("spending"));
      BOOST_TEST(spending->parent == trading->id);
      BOOST_TEST(chain.get(trading->parent).owner == name("alice"));
      BOOST_TEST(chain.get(trading->parent).name == name("active"));

   }

   // Delete trading, should fail since it has children (spending)
   BOOST_CHECK_THROW(chain.delete_authority(name("alice"), name("trading"),
                                            { permission_level{name("alice"), name("active")} }, { new_active_priv_key }), action_validate_exception);
   // Update trading parent to be spending, should fail since changing parent authority is not supported
   BOOST_CHECK_THROW(chain.set_authority(name("alice"), name("trading"), authority{trading_pub_key}, name("spending"),
                                         { permission_level{name("alice"), name("trading")} }, { trading_priv_key }), action_validate_exception);

   // Delete spending auth
   chain.delete_authority(name("alice"), name("spending"), { permission_level{name("alice"), name("active")} }, { new_active_priv_key });
   BOOST_TEST((chain.template find<permission_object, by_owner>(boost::make_tuple(name("alice"), name("spending")))) == nullptr);
   // Delete trading auth, now it should succeed since it doesn't have any children anymore
   chain.delete_authority(name("alice"), name("trading"), { permission_level{name("alice"), name("active")} }, { new_active_priv_key });
   BOOST_TEST((chain.template find<permission_object, by_owner>(boost::make_tuple(name("alice"), name("trading")))) == nullptr);

} FC_LOG_AND_RETHROW() }

BOOST_AUTO_TEST_CASE_TEMPLATE( update_auth_unknown_private_key, TESTER, validating_testers ) { try {
      TESTER  chain;
      chain.create_account(name("alice"));

      // public key with no corresponding private key
      fc::ecc::public_key_data data;
      data.data[0] = 0x80; // not necessary, 0 also works
      fc::sha256 hash = fc::sha256::hash("unknown key");
      std::memcpy(&data.data[1], hash.data(), hash.data_size() );
      fc::ecc::public_key_shim shim(data);
      fc::crypto::public_key new_owner_pub_key(std::move(shim));

      chain.set_authority(name("alice"), name("owner"), authority(new_owner_pub_key), {});
      chain.produce_block();

      // Ensure the permission is updated
      permission_object::id_type owner_id;
      {
         auto obj = chain.template find<permission_object, by_owner>(boost::make_tuple(name("alice"), name("owner")));
         BOOST_TEST(obj != nullptr);
         BOOST_TEST(obj->owner == name("alice"));
         BOOST_TEST(obj->name == name("owner"));
         BOOST_TEST(obj->parent == 0);
         owner_id = obj->id;
         auto auth = obj->auth.to_authority();
         BOOST_TEST(auth.threshold == 1u);
         BOOST_TEST(auth.keys.size() == 1u);
         BOOST_TEST(auth.accounts.size() == 0u);
         BOOST_TEST(auth.keys[0].key == new_owner_pub_key);
         BOOST_TEST(auth.keys[0].weight == 1);
      }
   } FC_LOG_AND_RETHROW()
}

BOOST_AUTO_TEST_CASE_TEMPLATE( link_auths, TESTER, validating_testers ) { try {
   TESTER chain;

   chain.create_accounts({name("alice"),name("bob")});

   const auto spending_priv_key = chain.get_private_key(name("alice"), "spending");
   const auto spending_pub_key = spending_priv_key.get_public_key();
   const auto scud_priv_key = chain.get_private_key(name("alice"), "scud");
   const auto scud_pub_key = scud_priv_key.get_public_key();

   chain.set_authority(name("alice"), name("spending"), authority{spending_pub_key}, name("active"));
   chain.set_authority(name("alice"), name("scud"), authority{scud_pub_key}, name("spending"));

   // Send req auth action with alice's spending key, it should fail
   BOOST_CHECK_THROW(chain.push_reqauth(name("alice"), { permission_level{"alice"_n, name("spending")} }, { spending_priv_key }), irrelevant_auth_exception);
   // Link authority for eosio reqauth action with alice's spending key
   chain.link_authority(name("alice"), name("eosio"), name("spending"), name("reqauth"));
   // Now, req auth action with alice's spending key should succeed
   chain.push_reqauth(name("alice"), { permission_level{"alice"_n, name("spending")} }, { spending_priv_key });

   chain.produce_block();

   // Relink the same auth should fail
   BOOST_CHECK_THROW( chain.link_authority(name("alice"), name("eosio"), name("spending"), name("reqauth")), action_validate_exception);

   // Unlink alice with eosio reqauth
   chain.unlink_authority(name("alice"), name("eosio"), name("reqauth"));
   // Now, req auth action with alice's spending key should fail
   BOOST_CHECK_THROW(chain.push_reqauth(name("alice"), { permission_level{"alice"_n, name("spending")} }, { spending_priv_key }), irrelevant_auth_exception);

   chain.produce_block();

   // Send req auth action with scud key, it should fail
   BOOST_CHECK_THROW(chain.push_reqauth(name("alice"), { permission_level{"alice"_n, name("scud")} }, { scud_priv_key }), irrelevant_auth_exception);
   // Link authority for any eosio action with alice's scud key
   chain.link_authority(name("alice"), name("eosio"), name("scud"));
   // Now, req auth action with alice's scud key should succeed
   chain.push_reqauth(name("alice"), { permission_level{"alice"_n, name("scud")} }, { scud_priv_key });
   // req auth action with alice's spending key should also be fine, since it is the parent of alice's scud key
   chain.push_reqauth(name("alice"), { permission_level{"alice"_n, name("spending")} }, { spending_priv_key });

} FC_LOG_AND_RETHROW() }

BOOST_AUTO_TEST_CASE_TEMPLATE( link_then_update_auth, TESTER, validating_testers ) { try {
   TESTER chain;

   chain.create_account(name("alice"));

   const auto first_priv_key = chain.get_private_key(name("alice"), "first");
   const auto first_pub_key = first_priv_key.get_public_key();
   const auto second_priv_key = chain.get_private_key(name("alice"), "second");
   const auto second_pub_key = second_priv_key.get_public_key();

   chain.set_authority(name("alice"), name("first"), authority{first_pub_key}, name("active"));

   chain.link_authority(name("alice"), name("eosio"), name("first"), name("reqauth"));
   chain.push_reqauth(name("alice"), { permission_level{"alice"_n, name("first")} }, { first_priv_key });

   chain.produce_block();
   chain.produce_block(fc::seconds(6)); // Wait at least 6 seconds for first push_reqauth transaction to expire.

   // Update "first" auth public key
   chain.set_authority(name("alice"), name("first"), authority{second_pub_key}, name("active"));
   // Authority updated, using previous "first" auth should fail on linked auth
   BOOST_CHECK_THROW(chain.push_reqauth(name("alice"), { permission_level{"alice"_n, name("first")} }, { first_priv_key }), unsatisfied_authorization);
   // Using updated authority, should succeed
   chain.push_reqauth(name("alice"), { permission_level{"alice"_n, name("first")} }, { second_priv_key });

} FC_LOG_AND_RETHROW() }

BOOST_AUTO_TEST_CASE_TEMPLATE( create_account, TESTER, validating_testers ) { try {
   TESTER chain;
   chain.create_account(name("joe"));
   chain.produce_block();

   // Verify account created properly
   const auto& joe_owner_authority = chain.template get<permission_object, by_owner>(boost::make_tuple(name("joe"), name("owner")));
   BOOST_TEST(joe_owner_authority.auth.threshold == 1u);
   BOOST_TEST(joe_owner_authority.auth.accounts.size() == 1u);
   BOOST_TEST(joe_owner_authority.auth.keys.size() == 1u);
   BOOST_TEST(joe_owner_authority.auth.keys[0].key.to_string({}) == chain.get_public_key(name("joe"), "owner").to_string({}));
   BOOST_TEST(joe_owner_authority.auth.keys[0].weight == 1u);

   const auto& joe_active_authority = chain.template get<permission_object, by_owner>(boost::make_tuple(name("joe"), name("active")));
   BOOST_TEST(joe_active_authority.auth.threshold == 1u);
   BOOST_TEST(joe_active_authority.auth.accounts.size() == 1u);
   BOOST_TEST(joe_active_authority.auth.keys.size() == 1u);
   BOOST_TEST(joe_active_authority.auth.keys[0].key.to_string({}) == chain.get_public_key(name("joe"), "active").to_string({}));
   BOOST_TEST(joe_active_authority.auth.keys[0].weight == 1u);

   // Create duplicate name
   BOOST_CHECK_EXCEPTION(chain.create_account(name("joe")), action_validate_exception,
                         fc_exception_message_is("Cannot create account named joe, as that name is already taken"));

   // Creating account with name more than 12 chars
   BOOST_CHECK_EXCEPTION(chain.create_account(name("aaaaaaaaaaaaa")), action_validate_exception,
                         fc_exception_message_is("account names can only be 12 chars long"));


   // Creating account with eosio. prefix with privileged account
   chain.create_account(name("eosio.test1"));

   // Creating account with eosio. prefix with non-privileged account, should fail
   BOOST_CHECK_EXCEPTION(chain.create_account(name("eosio.test2"), name("joe")), action_validate_exception,
                         fc_exception_message_is("only privileged accounts can have names that start with 'eosio.'"));

} FC_LOG_AND_RETHROW() }

BOOST_AUTO_TEST_CASE_TEMPLATE( any_auth, TESTER, validating_testers ) { try {
   TESTER chain;
   chain.create_accounts( {name("alice"), name("bob")} );
   chain.produce_block();

   const auto spending_priv_key = chain.get_private_key(name("alice"), "spending");
   const auto spending_pub_key = spending_priv_key.get_public_key();
   const auto bob_spending_pub_key = spending_priv_key.get_public_key();

   chain.set_authority(name("alice"), name("spending"), authority{spending_pub_key}, name("active"));
   chain.set_authority(name("bob"), name("spending"), authority{bob_spending_pub_key}, name("active"));

   /// this should fail because spending is not active which is default for reqauth
   BOOST_REQUIRE_THROW( chain.push_reqauth(name("alice"), { permission_level{"alice"_n, name("spending")} }, { spending_priv_key }),
                        irrelevant_auth_exception );

   chain.produce_block();

   //test.push_reqauth( "alice"_n, { permission_level{"alice"_n,"spending"} }, { spending_priv_key });

   chain.link_authority( name("alice"), name("eosio"), name("eosio.any"), name("reqauth") );
   chain.link_authority( name("bob"), name("eosio"), name("eosio.any"), name("reqauth") );

   /// this should succeed because eosio::reqauth is linked to any permission
   chain.push_reqauth(name("alice"), { permission_level{"alice"_n, name("spending")} }, { spending_priv_key });

   /// this should fail because bob cannot authorize for alice, the permission given must be one-of alices
   BOOST_REQUIRE_THROW( chain.push_reqauth(name("alice"), { permission_level{"bob"_n, name("spending")} }, { spending_priv_key }),
                        missing_auth_exception );


   chain.produce_block();

} FC_LOG_AND_RETHROW() }

// This test does not apply to Savanna testing for now, as setup_policy::preactivate_feature_and_new_bios
// does not load up bios contract for setfinalizer
BOOST_AUTO_TEST_CASE( no_double_billing ) {
try {
   fc::temp_directory tempdir;
   validating_tester chain( tempdir, true );
   chain.execute_setup_policy( setup_policy::preactivate_feature_and_new_bios );

   chain.produce_block();

   account_name acc1 = "bill1"_n;
   account_name acc2 = "bill2"_n;
   account_name acc1a = "bill1a"_n;

   chain.create_account(acc1);
   chain.create_account(acc1a);
   chain.produce_block();

   const chainbase::database &db = chain.control->db();

   using resource_usage_object = eosio::chain::resource_limits::resource_usage_object;
   using by_owner = eosio::chain::resource_limits::by_owner;

   auto create_acc = [&](account_name a) {

      signed_transaction trx;
      chain.set_transaction_headers(trx);

      authority owner_auth =  authority( chain.get_public_key( a, "owner" ) );

      vector<permission_level> pls = {{acc1, name("active")}};
      pls.push_back({acc1, name("owner")}); // same account but different permission names
      pls.push_back({acc1a, name("owner")});
      trx.actions.emplace_back( pls,
                                newaccount{
                                   .creator  = acc1,
                                   .name     = a,
                                   .owner    = owner_auth,
                                   .active   = authority( chain.get_public_key( a, "active" ) )
                                });

      chain.set_transaction_headers(trx);
      trx.sign( chain.get_private_key( acc1, "active" ), chain.get_chain_id()  );
      trx.sign( chain.get_private_key( acc1, "owner" ), chain.get_chain_id()  );
      trx.sign( chain.get_private_key( acc1a, "owner" ), chain.get_chain_id()  );
      return chain.push_transaction( trx );
   };

   create_acc(acc2);

   const auto &usage = db.get<resource_usage_object,by_owner>(acc1);

   const auto &usage2 = db.get<resource_usage_object,by_owner>(acc1a);

   BOOST_TEST(usage.cpu_usage.average() > 0U);
   BOOST_TEST(usage.net_usage.average() > 0U);
   BOOST_REQUIRE_EQUAL(usage.cpu_usage.average(), usage2.cpu_usage.average());
   BOOST_REQUIRE_EQUAL(usage.net_usage.average(), usage2.net_usage.average());
   chain.produce_block();

} FC_LOG_AND_RETHROW() }

BOOST_AUTO_TEST_CASE_TEMPLATE( stricter_auth, TESTER, validating_testers ) {
try {
   TESTER chain;

   chain.produce_block();

   account_name acc1 = "acc1"_n;
   account_name acc2 = "acc2"_n;
   account_name acc3 = "acc3"_n;
   account_name acc4 = "acc4"_n;

   chain.create_account(acc1);
   chain.produce_block();

   auto create_acc = [&](account_name a, account_name creator, int threshold) {

      signed_transaction trx;
      chain.set_transaction_headers(trx);

      authority invalid_auth = authority(threshold, {key_weight{chain.get_public_key( a, "owner" ), 1}}, {permission_level_weight{{creator, config::active_name}, 1}});

      vector<permission_level> pls;
      pls.push_back({creator, name("active")});
      trx.actions.emplace_back( pls,
                                newaccount{
                                   .creator  = creator,
                                   .name     = a,
                                   .owner    = authority( chain.get_public_key( a, "owner" ) ),
                                   .active   = invalid_auth//authority( chain.get_public_key( a, "active" ) ),
                                });

      chain.set_transaction_headers(trx);
      trx.sign( chain.get_private_key( creator, "active" ), chain.get_chain_id()  );
      return chain.push_transaction( trx );
   };

   try {
     create_acc(acc2, acc1, 0);
     BOOST_FAIL("threshold can't be zero");
   } catch (...) { }

   try {
     create_acc(acc4, acc1, 3);
     BOOST_FAIL("threshold can't be more than total weight");
   } catch (...) { }

   create_acc(acc3, acc1, 1);

} FC_LOG_AND_RETHROW() }

BOOST_AUTO_TEST_CASE_TEMPLATE( linkauth_special, TESTER, validating_testers ) { try {
   TESTER chain;

   const auto& tester_account = "tester"_n;
   std::vector<transaction_id_type> ids;

   chain.produce_block();
   chain.create_account("currency"_n);

   chain.produce_block();
   chain.create_account("tester"_n);
   chain.create_account("tester2"_n);
   chain.produce_block();

   chain.push_action(config::system_account_name, updateauth::get_name(), tester_account, fc::mutable_variant_object()
           ("account", "tester")
           ("permission", "first")
           ("parent", "active")
           ("auth",  authority(chain.get_public_key(tester_account, "first"), 5))
   );

   auto validate_disallow = [&] (const char *type) {
      BOOST_REQUIRE_EXCEPTION(
         chain.push_action(config::system_account_name, linkauth::get_name(), tester_account, fc::mutable_variant_object()
               ("account", "tester")
               ("code", "eosio")
               ("type", type)
               ("requirement", "first")),
         action_validate_exception,
         fc_exception_message_is(std::string("Cannot link eosio::") + std::string(type) + std::string(" to a minimum permission"))
      );
   };

   validate_disallow("linkauth");
   validate_disallow("unlinkauth");
   validate_disallow("deleteauth");
   validate_disallow("updateauth");
   validate_disallow("canceldelay");

} FC_LOG_AND_RETHROW() }

BOOST_AUTO_TEST_CASE_TEMPLATE( delete_auth, TESTER, validating_testers ) { try {
   TESTER chain;

   const auto& tester_account = "tester"_n;

   chain.produce_block();
   chain.create_account("eosio.token"_n);
   chain.produce_block();

   chain.set_code("eosio.token"_n, test_contracts::eosio_token_wasm());
   chain.set_abi("eosio.token"_n, test_contracts::eosio_token_abi());

   chain.produce_block();
   chain.create_account("tester"_n);
   chain.create_account("tester2"_n);
   chain.produce_block();

   transaction_trace_ptr trace;

   // can't delete auth because it doesn't exist
   BOOST_REQUIRE_EXCEPTION(
   trace = chain.push_action(config::system_account_name, deleteauth::get_name(), tester_account, fc::mutable_variant_object()
           ("account", "tester")
           ("permission", "first")),
   permission_query_exception,
   [] (const permission_query_exception &e)->bool {
      expect_assert_message(e, "permission_query_exception: Permission Query Exception\nFailed to retrieve permission");
      return true;
   });

   // update auth
   chain.push_action(config::system_account_name, updateauth::get_name(), tester_account, fc::mutable_variant_object()
           ("account", "tester")
           ("permission", "first")
           ("parent", "active")
           ("auth",  authority(chain.get_public_key(tester_account, "first")))
   );

   // link auth
   chain.push_action(config::system_account_name, linkauth::get_name(), tester_account, fc::mutable_variant_object()
           ("account", "tester")
           ("code", "eosio.token")
           ("type", "transfer")
           ("requirement", "first"));

   // create CUR token
   chain.produce_block();
   chain.push_action("eosio.token"_n, "create"_n, "eosio.token"_n, mutable_variant_object()
           ("issuer", "eosio.token" )
           ("maximum_supply", "9000000.0000 CUR" )
   );

   // issue to account "eosio.token"
   chain.push_action("eosio.token"_n, name("issue"), "eosio.token"_n, fc::mutable_variant_object()
           ("to",       "eosio.token")
           ("quantity", "1000000.0000 CUR")
           ("memo", "for stuff")
   );

   // transfer from eosio.token to tester
   trace = chain.push_action("eosio.token"_n, name("transfer"), "eosio.token"_n, fc::mutable_variant_object()
       ("from", "eosio.token")
       ("to", "tester")
       ("quantity", "100.0000 CUR")
       ("memo", "hi" )
   );
   BOOST_REQUIRE_EQUAL(transaction_receipt::executed, trace->receipt->status);

   chain.produce_block();

   auto liquid_balance = chain.get_currency_balance("eosio.token"_n, symbol(SY(4,CUR)), "eosio.token"_n);
   BOOST_REQUIRE_EQUAL(asset::from_string("999900.0000 CUR"), liquid_balance);
   liquid_balance = chain.get_currency_balance("eosio.token"_n, symbol(SY(4,CUR)), "tester"_n);
   BOOST_REQUIRE_EQUAL(asset::from_string("100.0000 CUR"), liquid_balance);

   trace = chain.push_action("eosio.token"_n, name("transfer"), "tester"_n, fc::mutable_variant_object()
       ("from", "tester")
       ("to", "tester2")
       ("quantity", "1.0000 CUR")
       ("memo", "hi" )
   );

   BOOST_REQUIRE_EQUAL(transaction_receipt::executed, trace->receipt->status);

   liquid_balance = chain.get_currency_balance("eosio.token"_n, symbol(SY(4,CUR)), "eosio.token"_n);
   BOOST_REQUIRE_EQUAL(asset::from_string("999900.0000 CUR"), liquid_balance);
   liquid_balance = chain.get_currency_balance("eosio.token"_n, symbol(SY(4,CUR)), "tester"_n);
   BOOST_REQUIRE_EQUAL(asset::from_string("99.0000 CUR"), liquid_balance);
   liquid_balance = chain.get_currency_balance("eosio.token"_n, symbol(SY(4,CUR)), "tester2"_n);
   BOOST_REQUIRE_EQUAL(asset::from_string("1.0000 CUR"), liquid_balance);

   // can't delete auth because it's linked
   BOOST_REQUIRE_EXCEPTION(
   trace = chain.push_action(config::system_account_name, deleteauth::get_name(), tester_account, fc::mutable_variant_object()
           ("account", "tester")
           ("permission", "first")),
   action_validate_exception,
   [] (const action_validate_exception &e)->bool {
      expect_assert_message(e, "action_validate_exception: message validation exception\nCannot delete a linked authority");
      return true;
   });

   // unlink auth
   trace = chain.push_action(config::system_account_name, unlinkauth::get_name(), tester_account, fc::mutable_variant_object()
           ("account", "tester")
           ("code", "eosio.token")
           ("type", "transfer"));
   BOOST_REQUIRE_EQUAL(transaction_receipt::executed, trace->receipt->status);

   // delete auth
   trace = chain.push_action(config::system_account_name, deleteauth::get_name(), tester_account, fc::mutable_variant_object()
           ("account", "tester")
           ("permission", "first"));

   BOOST_REQUIRE_EQUAL(transaction_receipt::executed, trace->receipt->status);

   chain.produce_block();;

   trace = chain.push_action("eosio.token"_n, name("transfer"), "tester"_n, fc::mutable_variant_object()
       ("from", "tester")
       ("to", "tester2")
       ("quantity", "3.0000 CUR")
       ("memo", "hi" )
   );
   BOOST_REQUIRE_EQUAL(transaction_receipt::executed, trace->receipt->status);

   chain.produce_block();

   liquid_balance = chain.get_currency_balance("eosio.token"_n, symbol(SY(4,CUR)), "tester"_n);
   BOOST_REQUIRE_EQUAL(asset::from_string("96.0000 CUR"), liquid_balance);
   liquid_balance = chain.get_currency_balance("eosio.token"_n, symbol(SY(4,CUR)), "tester2"_n);
   BOOST_REQUIRE_EQUAL(asset::from_string("4.0000 CUR"), liquid_balance);

} FC_LOG_AND_RETHROW() }/// delete_auth

BOOST_AUTO_TEST_SUITE_END()
