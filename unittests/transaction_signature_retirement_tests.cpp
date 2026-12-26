#include <boost/test/unit_test.hpp>
#include <eosio/testing/tester.hpp>
#include <eosio/chain/authorization_manager.hpp>
#include <eosio/chain/block_log.hpp>
#include "snapshot_suites.hpp"
#include <snapshot_tester.hpp>

#include <array>

using namespace eosio;
using namespace eosio::chain;
using namespace eosio::testing;

namespace {
   struct transaction_signer {
      builtin_protocol_feature_t feature;
      std::variant<private_key_type, mock::webauthn_private_key> key;

      public_key_type public_key() const {
         return std::visit([](const auto& key) { return key.get_public_key(); }, key);
      }

      signature_type sign(const digest_type& digest) const {
         return std::visit([&](const auto& key) { return key.sign(digest); }, key);
      }
   };

   using transaction_signers = std::array<transaction_signer, 7>;

   transaction_signers make_signers() {
      return {{
         {builtin_protocol_feature_t::disable_k1_transaction_signatures, tester::get_private_key("alice"_n, "active")},
         {builtin_protocol_feature_t::disable_r1_transaction_signatures, private_key_type::generate_r1()},
         {builtin_protocol_feature_t::disable_wa_transaction_signatures,
          tester::get_private_key<mock::webauthn_private_key>("alice"_n, "active")},
         {builtin_protocol_feature_t::disable_mldsa87_transaction_signatures, private_key_type::generate_mldsa87()},
         {builtin_protocol_feature_t::disable_falcon1024_transaction_signatures, private_key_type::generate_falcon1024()},
         {builtin_protocol_feature_t::disable_mldsa65_transaction_signatures, private_key_type::generate_mldsa65()},
         {builtin_protocol_feature_t::disable_falcon512_transaction_signatures, private_key_type::generate_falcon512()}
      }};
   }

   void prepare_account(base_tester& chain, const transaction_signers& signers) {
      chain.create_account("alice"_n);
      authority auth;
      auth.threshold = 1;
      for (const auto& signer : signers)
         auth.keys.push_back({signer.public_key(), 1});
      auth.sort_fields();
      chain.set_authority("alice"_n, config::active_name, auth);
      chain.produce_block();
   }

   signed_transaction permission_transaction(base_tester& chain, permission_name permission,
                                              const public_key_type& key, const transaction_signer& signer) {
      signed_transaction trx;
      trx.actions.emplace_back(vector<permission_level>{{"alice"_n, config::active_name}},
                               updateauth{"alice"_n, permission, config::active_name, authority(key)});
      chain.set_transaction_headers(trx);
      trx.signatures = {signer.sign(trx.sig_digest(chain.get_chain_id(), {}))};
      return trx;
   }

   transaction_trace_ptr push_metadata(base_tester& chain, const transaction_metadata_ptr& trx) {
      return chain.control->push_transaction(trx, fc::time_point::maximum(), fc::microseconds::maximum(),
                                              base_tester::DEFAULT_BILLED_CPU_TIME_US, true, 0);
   }

   fc::variant take_snapshot(base_tester& chain) {
      chain.control->abort_block();
      fc::mutable_variant_object data;
      auto writer = std::make_shared<variant_snapshot_writer>(data);
      chain.control->write_snapshot(writer);
      writer->finalize();
      return fc::variant(data);
   }
}

BOOST_AUTO_TEST_SUITE(transaction_signature_retirement_tests)

BOOST_AUTO_TEST_CASE_TEMPLATE(signature_type_isolation, TESTER, validating_testers) try {
   const auto signers = make_signers();
   const std::array<permission_name, 7> before_names = {
      "beforek"_n, "beforer"_n, "beforew"_n, "beforeml"_n, "beforefal"_n, "beforemls"_n, "beforefals"_n
   };
   const std::array<permission_name, 7> after_names = {
      "afterk"_n, "afterr"_n, "afterw"_n, "afterml"_n, "afterfal"_n, "aftermls"_n, "afterfals"_n
   };

   for (size_t disabled = 0; disabled < signers.size(); ++disabled) {
      TESTER chain;
      prepare_account(chain, signers);
      for (size_t i = 0; i < signers.size(); ++i) {
         auto trx = permission_transaction(chain, before_names[i], signers[i].public_key(), signers[i]);
         BOOST_REQUIRE(chain.push_transaction(trx));
      }
      chain.produce_block();

      const auto& auth = chain.control->get_authorization_manager();
      const auto key = signers[disabled].public_key();
      auto cached_trx = permission_transaction(chain, "cached"_n, key, signers[disabled]);
      BOOST_CHECK(auth.get_required_keys(cached_trx, {key}) == flat_set<public_key_type>{key});
      auto cached = transaction_metadata::recover_keys(std::make_shared<packed_transaction>(cached_trx), chain.get_chain_id(),
                                                       fc::microseconds::maximum(), transaction_metadata::trx_type::input);
      chain.preactivate_builtin_protocol_features({signers[disabled].feature});
      chain.produce_block();
      BOOST_REQUIRE(chain.control->is_builtin_activated(signers[disabled].feature));

      // The pending activation block must enforce retirement before it is committed.
      for (size_t i = 0; i < signers.size(); ++i) {
         auto trx = permission_transaction(chain, after_names[i], signers[i].public_key(), signers[i]);
         if (i == disabled)
            BOOST_CHECK_THROW(chain.push_transaction(trx), disabled_signature_type);
         else
            BOOST_REQUIRE(chain.push_transaction(trx));
      }
      auto trace = push_metadata(chain, cached);
      BOOST_REQUIRE(trace->except);
      BOOST_CHECK_EQUAL(trace->except->code(), disabled_signature_type::code_value);

      const auto& allowed = signers[(disabled + 1) % signers.size()];
      const auto allowed_key = allowed.public_key();
      BOOST_CHECK_THROW(auth.get_required_keys(cached_trx, {key}), unsatisfied_authorization);
      BOOST_CHECK(auth.get_required_keys(cached_trx, {key, allowed_key}) == flat_set<public_key_type>{allowed_key});
      auto mixed = permission_transaction(chain, "mixed"_n, allowed_key, allowed);
      mixed.signatures.push_back(signers[disabled].sign(mixed.sig_digest(chain.get_chain_id(), {})));
      BOOST_CHECK_THROW(chain.push_transaction(mixed), disabled_signature_type);

      auto read_only = transaction_metadata::create_no_recover_keys(std::make_shared<packed_transaction>(cached_trx),
                                                                   transaction_metadata::trx_type::read_only);
      trace = push_metadata(chain, read_only);
      BOOST_REQUIRE(trace->except);
      BOOST_CHECK_EQUAL(trace->except->code(), disabled_signature_type::code_value);

      // Retirement restricts transaction signatures, not the keys stored in permissions.
      auto registration = permission_transaction(chain, "registered"_n, key, allowed);
      BOOST_REQUIRE(chain.push_transaction(registration));
      BOOST_CHECK(auth.get_permission({"alice"_n, "registered"_n}).auth.to_authority()
                  == authority(fc::crypto::is_pq_key(key.which()) ? key.to_key_id() : key));
      const auto block = chain.produce_block();
      BOOST_CHECK_EQUAL(block->producer_signature.which(), 0u);
      BOOST_CHECK(chain.validating_node->is_builtin_activated(signers[disabled].feature));
      BOOST_CHECK_EQUAL(chain.validating_node->head().id(), chain.head().id());
   }
} FC_LOG_AND_RETHROW()

BOOST_AUTO_TEST_CASE(required_keys_prefer_pq) try {
   tester chain;
   const auto signers = make_signers();
   prepare_account(chain, signers);
   const auto& auth = chain.control->get_authorization_manager();
   const auto k1 = signers[0].public_key();
   const auto r1 = signers[1].public_key();
   transaction trx;
   trx.actions.emplace_back(vector<permission_level>{{"alice"_n, config::active_name}},
                            config::system_account_name, "reqauth"_n, fc::raw::pack("alice"_n));

   // The wallet supplies full keys even though the permission stores PQ key IDs.
   for (size_t i = 3; i < signers.size(); ++i) {
      const auto pq = signers[i].public_key();
      BOOST_CHECK(auth.get_required_keys(trx, {k1, r1, pq}) == flat_set<public_key_type>{pq});
      BOOST_CHECK_THROW(auth.get_required_keys(trx, {k1, pq, pq.to_key_id()}), authorization_exception);
   }

   const auto pq = signers[3].public_key();
   chain.set_authority("alice"_n, config::active_name, authority(2, {{k1, 1}, {r1, 1}, {pq, 1}}));
   chain.produce_block();
   const auto mixed = auth.get_required_keys(trx, {k1, r1, pq});
   BOOST_REQUIRE_EQUAL(mixed.size(), 2u);
   BOOST_CHECK_EQUAL(mixed.count(pq), 1u);
   BOOST_CHECK_NO_THROW(auth.check_authorization(trx.actions, mixed));

   // A lower-weight classical key can complete the threshold without displacing PQ.
   chain.set_authority("alice"_n, config::active_name, authority(2, {{k1, 2}, {r1, 1}, {pq, 1}}));
   chain.produce_block();
   const flat_set<public_key_type> complementary = {r1, pq};
   BOOST_CHECK(auth.get_required_keys(trx, {k1, r1, pq}) == complementary);
   BOOST_CHECK_NO_THROW(auth.check_authorization(trx.actions, complementary));

   chain.set_authority("alice"_n, config::active_name, authority(2, {{k1, 1}, {r1, 1}, {pq, 1}}));
   chain.produce_block();
   chain.preactivate_builtin_protocol_features({signers[3].feature});
   chain.produce_block();
   const flat_set<public_key_type> classical = {k1, r1};
   BOOST_CHECK(auth.get_required_keys(trx, {k1, r1, pq}) == classical);
   BOOST_CHECK_THROW(auth.get_required_keys(trx, {k1, pq}), unsatisfied_authorization);
} FC_LOG_AND_RETHROW()

BOOST_AUTO_TEST_CASE(required_keys_across_permissions) try {
   tester chain;
   chain.create_accounts({"alice"_n, "bob"_n, "carol"_n});
   const auto& auth = chain.control->get_authorization_manager();
   const auto k1 = chain.get_public_key("alice"_n, "active");
   const auto pq = private_key_type::generate_mldsa87().get_public_key();
   const auto r1 = private_key_type::generate_r1().get_public_key();
   chain.set_authority("bob"_n, config::active_name, authority(pq));
   const permission_level bob_active{"bob"_n, config::active_name};
   chain.set_authority("alice"_n, config::active_name, authority(1, {{k1, 1}}, {{bob_active, 1}}));
   chain.set_authority("carol"_n, config::active_name, authority(r1));
   chain.produce_block();

   const flat_set<public_key_type> available = {k1, r1, pq};
   transaction trx;
   trx.actions.emplace_back(vector<permission_level>{{"alice"_n, config::active_name}},
                            config::system_account_name, "reqauth"_n, fc::raw::pack("alice"_n));
   BOOST_CHECK(auth.get_required_keys(trx, available) == flat_set<public_key_type>{pq});

   chain.set_authority("alice"_n, config::active_name, authority(2, {{k1, 1}, {r1, 1}}, {{bob_active, 1}}));
   chain.produce_block();
   const auto delegated = auth.get_required_keys(trx, available);
   BOOST_REQUIRE_EQUAL(delegated.size(), 2u);
   BOOST_CHECK_EQUAL(delegated.count(pq), 1u);
   BOOST_CHECK_NO_THROW(auth.check_authorization(trx.actions, delegated));

   chain.set_authority("alice"_n, config::active_name, authority(1, {{k1, 1}}, {{bob_active, 1}}));
   chain.produce_block();
   // Carol's R1 requirement should not prevent Alice from using Bob's PQ key.
   trx.actions.emplace_back(vector<permission_level>{{"carol"_n, config::active_name}},
                            config::system_account_name, "reqauth"_n, fc::raw::pack("carol"_n));
   const flat_set<public_key_type> mixed = {r1, pq};
   BOOST_CHECK(auth.get_required_keys(trx, available) == mixed);
   BOOST_CHECK_NO_THROW(auth.check_authorization(trx.actions, mixed));

   // When both permissions use the same K1 key, a PQ signature would be irrelevant.
   chain.set_authority("carol"_n, config::active_name, authority(k1));
   chain.produce_block();
   const auto shared = auth.get_required_keys(trx, available);
   BOOST_CHECK(shared == flat_set<public_key_type>{k1});
   BOOST_CHECK_NO_THROW(auth.check_authorization(trx.actions, shared));
} FC_LOG_AND_RETHROW()

BOOST_AUTO_TEST_CASE(cumulative_retirement) try {
   tester chain;
   const auto signers = make_signers();
   prepare_account(chain, signers);

   // Keep the K1 governance key available until the last preactivation.
   chain.preactivate_builtin_protocol_features({signers[1].feature, signers[2].feature, signers[3].feature});
   chain.produce_block();
   auto before = permission_transaction(chain, "intermediate"_n, signers[4].public_key(), signers[4]);
   BOOST_REQUIRE(chain.push_transaction(before));
   chain.preactivate_builtin_protocol_features({signers[0].feature, signers[4].feature, signers[5].feature});
   chain.produce_block();

   // The same transaction must succeed only with the remaining Falcon-512 key.
   const auto& remaining = signers.back();
   auto trx = permission_transaction(chain, "remaining"_n, remaining.public_key(), remaining);
   const auto digest = trx.sig_digest(chain.get_chain_id(), {});
   for (size_t i = 0; i + 1 < signers.size(); ++i) {
      BOOST_REQUIRE(chain.control->is_builtin_activated(signers[i].feature));
      trx.signatures = {signers[i].sign(digest)};
      BOOST_CHECK_THROW(chain.push_transaction(trx), disabled_signature_type);
   }
   BOOST_CHECK(!chain.control->is_builtin_activated(remaining.feature));
   trx.signatures = {remaining.sign(digest)};
   BOOST_REQUIRE(chain.push_transaction(trx));
   chain.produce_block();
   BOOST_CHECK(chain.chain_has_transaction(trx.id()));
} FC_LOG_AND_RETHROW()

BOOST_AUTO_TEST_CASE(activation_rollback) try {
   tester chain;
   const auto signers = make_signers();
   prepare_account(chain, signers);
   const auto feature = builtin_protocol_feature_t::disable_k1_transaction_signatures;
   auto trx = permission_transaction(chain, "boundary"_n, signers[0].public_key(), signers[0]);
   const auto& auth = chain.control->get_authorization_manager();
   const flat_set<public_key_type> k1 = {signers[0].public_key()};

   chain.preactivate_builtin_protocol_features({feature});
   BOOST_CHECK(!chain.control->is_builtin_activated(feature));
   BOOST_CHECK(auth.get_required_keys(trx, k1) == k1);
   BOOST_REQUIRE(chain.push_transaction(trx));
   chain.produce_block();
   BOOST_REQUIRE(chain.chain_has_transaction(trx.id()));
   const auto activation_block_num = chain.head().block_num() + 1;
   BOOST_REQUIRE(chain.control->is_builtin_activated(feature));

   auto rejected = permission_transaction(chain, "rejected"_n, signers[0].public_key(), signers[0]);
   BOOST_CHECK_THROW(auth.get_required_keys(rejected, k1), unsatisfied_authorization);
   BOOST_CHECK_THROW(chain.push_transaction(rejected), disabled_signature_type);
   chain.control->abort_block();
   BOOST_CHECK(!chain.control->is_builtin_activated(feature));
   BOOST_CHECK(auth.get_required_keys(rejected, k1) == k1);
   chain.produce_block();
   BOOST_CHECK_EQUAL(chain.head().block_num(), activation_block_num);
   BOOST_REQUIRE(chain.control->is_builtin_activated(feature));
   BOOST_CHECK_THROW(auth.get_required_keys(rejected, k1), unsatisfied_authorization);
   BOOST_CHECK_THROW(chain.push_transaction(rejected), disabled_signature_type);

   auto pq = permission_transaction(chain, "pqafter"_n, signers[3].public_key(), signers[3]);
   BOOST_REQUIRE(chain.push_transaction(pq));
   chain.produce_block();
   BOOST_CHECK(chain.chain_has_transaction(pq.id()));
} FC_LOG_AND_RETHROW()

BOOST_AUTO_TEST_CASE(snapshot_restart_and_replay) try {
   tester chain(setup_policy::preactivate_feature_and_new_bios);
   chain.preactivate_builtin_protocol_features({builtin_protocol_feature_t::falcon512_auth});
   chain.produce_block();
   const auto signers = make_signers();
   prepare_account(chain, signers);
   auto before = permission_transaction(chain, "historical"_n, signers[0].public_key(), signers[0]);
   BOOST_REQUIRE(chain.push_transaction(before));
   chain.produce_blocks(3);
   const auto old_snapshot = take_snapshot(chain);

   const auto feature = builtin_protocol_feature_t::disable_k1_transaction_signatures;
   chain.preactivate_builtin_protocol_features({feature});
   chain.produce_block();
   auto after = permission_transaction(chain, "pqafter"_n, signers[3].public_key(), signers[3]);
   BOOST_REQUIRE(chain.push_transaction(after));
   chain.produce_blocks(3);
   const auto new_snapshot = take_snapshot(chain);

   {
      snapshotted_tester restored(chain.get_config(), std::make_shared<variant_snapshot_reader>(old_snapshot), 1);
      BOOST_CHECK(!restored.control->is_builtin_activated(feature));
      auto trx = permission_transaction(restored, "oldsnapshot"_n, signers[0].public_key(), signers[0]);
      BOOST_REQUIRE(restored.push_transaction(trx));
      restored.produce_block();
   }
   {
      snapshotted_tester restored(chain.get_config(), std::make_shared<variant_snapshot_reader>(new_snapshot), 2);
      BOOST_REQUIRE(restored.control->is_builtin_activated(feature));
      auto trx = permission_transaction(restored, "newsnapshot"_n, signers[0].public_key(), signers[0]);
      BOOST_CHECK_THROW(restored.push_transaction(trx), disabled_signature_type);
      trx.signatures = {signers[3].sign(trx.sig_digest(restored.get_chain_id(), {}))};
      BOOST_REQUIRE(restored.push_transaction(trx));
      restored.produce_block();
   }

   const auto head_id = chain.head().id();
   const auto last_produced = chain.get_last_produced_block_map();
   chain.close();
   chain.open();
   BOOST_CHECK_EQUAL(chain.head().id(), head_id);
   BOOST_REQUIRE(chain.control->is_builtin_activated(feature));
   auto rejected = permission_transaction(chain, "restarted"_n, signers[0].public_key(), signers[0]);
   BOOST_CHECK_THROW(chain.push_transaction(rejected), disabled_signature_type);
   chain.close();

   const auto cfg = chain.get_config();
   const auto genesis = block_log::extract_genesis_state(cfg.blocks_dir);
   BOOST_REQUIRE(genesis);
   std::filesystem::remove_all(cfg.state_dir);
   tester replay(cfg, *genesis);
   BOOST_CHECK_EQUAL(replay.head().id(), head_id);
   // Restore the tester's producer confirmation bookkeeping before producing again.
   replay.set_last_produced_block_map(last_produced);
   BOOST_REQUIRE(replay.control->is_builtin_activated(feature));
   const auto& auth = replay.control->get_authorization_manager();
   BOOST_CHECK(auth.get_permission({"alice"_n, "historical"_n}).auth.to_authority() == authority(signers[0].public_key()));
   BOOST_CHECK(auth.get_permission({"alice"_n, "pqafter"_n}).auth.to_authority() == authority(signers[3].public_key().to_key_id()));
   BOOST_CHECK_THROW(replay.push_transaction(rejected), disabled_signature_type);
   auto pq = permission_transaction(replay, "replayed"_n, signers[3].public_key(), signers[3]);
   BOOST_REQUIRE(replay.push_transaction(pq));
   replay.produce_block();
} FC_LOG_AND_RETHROW()

BOOST_AUTO_TEST_CASE(block_validation_modes) try {
   enum class mode { full, trusted, light };
   for (auto selected : {mode::full, mode::trusted, mode::light}) {
      fc::temp_directory temp;
      validating_tester chain(temp, [selected](controller::config& cfg) {
         if (selected == mode::trusted)
            cfg.trusted_producers.insert(config::system_account_name);
         if (selected == mode::light)
            cfg.block_validation_mode = validation_mode::LIGHT;
      }, true);
      chain.execute_setup_policy(setup_policy::full);
      const auto signers = make_signers();
      prepare_account(chain, signers);
      chain.preactivate_builtin_protocol_features({builtin_protocol_feature_t::disable_k1_transaction_signatures});
      chain.produce_blocks(2);
      BOOST_REQUIRE(chain.validating_node->is_builtin_activated(builtin_protocol_feature_t::disable_k1_transaction_signatures));

      auto trx = permission_transaction(chain, "blockcheck"_n, signers[0].public_key(), signers[3]);
      BOOST_REQUIRE(chain.push_transaction(trx));
      const auto valid = chain.produce_block_no_validation();
      BOOST_REQUIRE_EQUAL(valid->producer, config::system_account_name);
      auto invalid = std::make_shared<signed_block>(valid->clone());
      auto replaced = std::get<packed_transaction>(invalid->transactions.back().trx).get_signed_transaction();
      replaced.signatures = {signers[0].sign(replaced.sig_digest(chain.get_chain_id(), {}))};
      invalid->transactions.back().trx = packed_transaction(replaced);
      deque<digest_type> digests;
      for (const auto& receipt : invalid->transactions)
         digests.push_back(receipt.digest());
      invalid->transaction_mroot = calculate_merkle(std::move(digests));
      invalid->producer_signature = chain.get_private_key(valid->producer, "active").sign(invalid->calculate_id());

      BOOST_REQUIRE_EXCEPTION(chain.validate_push_block(invalid), fc::exception, [](const fc::exception& e) {
         return e.code() == disabled_signature_type::code_value;
      });
      BOOST_CHECK_EQUAL(chain.validating_node->head().id(), valid->previous);
      // The producer kept the original block; the validator received only the rejected copy.
      chain.skip_validate = true;
   }
} FC_LOG_AND_RETHROW()

BOOST_AUTO_TEST_SUITE_END()
