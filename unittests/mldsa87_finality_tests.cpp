#include <eosio/chain/block.hpp>
#include <eosio/chain/block_header_state_utils.hpp>
#include <eosio/chain/finalizer.hpp>
#include <eosio/chain/qc.hpp>
#include <fc/filesystem.hpp>

#include <boost/test/unit_test.hpp>
#include <fstream>

using namespace eosio::chain;

namespace {
   finalizer_private_key make_pq_key(uint8_t id) {
      fc::crypto::mldsa87::private_key::seed_type seed{};
      seed.fill(id);
      return fc::crypto::mldsa87::private_key(seed);
   }

   finalizer_private_key make_bls_key(uint8_t id) {
      std::array<uint8_t, 32> seed;
      seed.fill(id);
      return bls_private_key(seed);
   }

   std::vector<finalizer_private_key> make_pq_keys(finalizer_algorithm algorithm) {
      std::vector<finalizer_private_key> keys;
      for (size_t i = 0; i < 4; ++i) {
         keys.push_back(finalizer_private_key::generate(algorithm));
         keys.back().expand();
      }
      return keys;
   }

   finalizer_policy_ptr make_policy(const std::vector<finalizer_private_key>& keys, uint32_t generation) {
      auto policy = std::make_shared<finalizer_policy>();
      policy->generation = generation;
      policy->threshold = 3;
      for (size_t i = 0; i < keys.size(); ++i)
         policy->finalizers.push_back({"finalizer " + std::to_string(i), 1, keys[i].get_public_key()});
      return policy;
   }

   block_id_type make_block_id(uint32_t number) {
      auto id = fc::sha256::hash(std::string("PQ finality block ") + std::to_string(number));
      id._hash[0] = (id._hash[0] & 0xffffffff00000000) | fc::endian_reverse_u32(number);
      return id;
   }

   struct finality_fixture {
      digest_type chain_id = fc::sha256::hash(std::string("PQ finality test chain"));
      digest_type digest = fc::sha256::hash(std::string("PQ finality test digest"));
      block_id_type block_id = make_block_id(10);
      std::vector<finalizer_private_key> pq_keys = {make_pq_key(1), make_pq_key(2), make_pq_key(3), make_pq_key(4)};
      std::vector<finalizer_private_key> bls_keys = {make_bls_key(1), make_bls_key(2), make_bls_key(3), make_bls_key(4)};
      finalizer_policy_ptr pq_policy = make_policy(pq_keys, 2);
      finalizer_policy_ptr bls_policy = make_policy(bls_keys, 1);

      vote_message vote(const finalizer_private_key& key, bool strong = true) const {
         auto weak = create_weak_digest(digest);
         auto message = strong ? digest.to_uint8_span() : std::span<const uint8_t>(weak);
         auto sig = key.is_pq() ? key.sign(create_pq_finality_message(chain_id, message)) : key.sign(message);
         return {block_id, strong, key.get_public_key(), std::move(sig)};
      }

      aggregate_vote_result_t add(aggregating_qc_t& aggregate, const vote_message& message) const {
         auto weak = create_weak_digest(digest);
         return aggregate.aggregate_vote(0, message, block_id,
                  message.strong ? digest.to_uint8_span() : std::span<const uint8_t>(weak), chain_id);
      }

      qc_t pq_qc() const {
         aggregating_qc_t aggregate(pq_policy, {});
         for (size_t i : {size_t(2), size_t(0), size_t(1)})
            BOOST_REQUIRE(add(aggregate, vote(pq_keys[i])).result == vote_result_t::success);
         auto qc = aggregate.get_best_qc(10);
         BOOST_REQUIRE(qc);
         return *qc;
      }
   };

   finalizer_safety_information safety_info(uint32_t number) {
      block_ref lock(make_block_id(number), block_timestamp_type(number), fc::sha256::hash(std::to_string(number)), 0, 0);
      block_ref vote(make_block_id(number + 1), block_timestamp_type(number + 1), fc::sha256::hash(std::to_string(number + 1)), 0, 0);
      return {vote, lock, block_timestamp_type(number)};
   }

   std::map<std::string, std::string> configured_key(const finalizer_private_key& key) {
      return {{key.get_public_key().to_string(), key.to_string()}};
   }

   std::vector<char> read_safety_file(const std::filesystem::path& path) {
      std::ifstream input(path, std::ios::binary);
      BOOST_REQUIRE(input.good());
      return {std::istreambuf_iterator<char>(input), std::istreambuf_iterator<char>()};
   }

   void write_safety_file(const std::filesystem::path& path, const std::vector<char>& data) {
      std::ofstream output(path, std::ios::binary | std::ios::trunc);
      output.write(data.data(), data.size());
      BOOST_REQUIRE(output.good());
   }

   uint64_t safety_file_version(const std::filesystem::path& path) {
      auto data = read_safety_file(path);
      fc::datastream<const char*> stream(data.data(), data.size());
      uint64_t magic, version;
      fc::raw::unpack(stream, magic);
      fc::raw::unpack(stream, version);
      BOOST_REQUIRE_EQUAL(magic, finalizer_safety_information::magic);
      return version;
   }
}

BOOST_AUTO_TEST_SUITE(mldsa87_finality_tests)

BOOST_FIXTURE_TEST_CASE(restored_policies_require_activated_full_keys, finality_fixture) try {
   block_header_state state{};
   state.active_finalizer_policy = bls_policy;
   auto check = [&](bool activated) {
      eosio::chain::detail::validate_restored_policies(state, [&](builtin_protocol_feature_t) { return activated; });
   };
   BOOST_CHECK_NO_THROW(check(false));
   state.pending_finalizer_policy.emplace(2, pq_policy);
   BOOST_CHECK_THROW(check(false), action_validate_exception);
   BOOST_CHECK_NO_THROW(check(true));
   state.pending_finalizer_policy.reset();
   state.latest_qc_claim_block_active_finalizer_policy = pq_policy;
   BOOST_CHECK_THROW(check(false), action_validate_exception);
   auto mixed = std::make_shared<finalizer_policy>(*bls_policy);
   mixed->finalizers.back() = pq_policy->finalizers.back();
   state.proposed_finalizer_policies.emplace_back(3, mixed);
   BOOST_CHECK_THROW(check(true), action_validate_exception);
   state.proposed_finalizer_policies.clear();

   const auto id = public_key_type(pq_keys.front().get_public_key().pq_key()).to_key_id();
   auto proposal = std::make_shared<proposer_policy>();
   proposal->proposer_schedule.producers.push_back({"alice"_n, block_signing_authority_v0{1, {{id, 1}}}});
   state.latest_proposed_proposer_policy = proposal;
   BOOST_CHECK_THROW(check(true), unactivated_key_type);
} FC_LOG_AND_RETHROW()

BOOST_FIXTURE_TEST_CASE(pq_votes_require_quorum_and_valid_signatures, finality_fixture) try {
   aggregating_qc_t aggregate(pq_policy, {});
   auto first = vote(pq_keys[0]);
   auto wrong_key = first;
   wrong_key.sig = vote(pq_keys[1]).sig;
   BOOST_CHECK(add(aggregate, wrong_key).result == vote_result_t::invalid_signature);
   BOOST_CHECK(add(aggregate, vote(make_pq_key(9))).result == vote_result_t::unknown_public_key);
   auto wrong_kind = first;
   wrong_kind.strong = false;
   BOOST_CHECK(add(aggregate, wrong_kind).result == vote_result_t::invalid_signature);
   BOOST_CHECK(aggregate.aggregate_vote(0, first, block_id, digest.to_uint8_span(),
                fc::sha256::hash(std::string("other chain"))).result == vote_result_t::invalid_signature);

   BOOST_CHECK(add(aggregate, first).result == vote_result_t::success);
   BOOST_CHECK(add(aggregate, first).result == vote_result_t::duplicate);
   BOOST_CHECK(add(aggregate, vote(pq_keys[0], false)).result == vote_result_t::duplicate);
   BOOST_CHECK(add(aggregate, vote(pq_keys[1])).result == vote_result_t::success);
   BOOST_CHECK(!aggregate.is_quorum_met());
   BOOST_CHECK(!aggregate.get_best_qc(10));
   BOOST_CHECK(add(aggregate, vote(pq_keys[2])).result == vote_result_t::success);
   BOOST_REQUIRE(aggregate.is_quorum_met());
   auto qc = aggregate.get_best_qc(10);
   BOOST_REQUIRE(qc);
   finalizer_policies_t policies{digest, pq_policy, {}};
   BOOST_CHECK_NO_THROW(qc->verify_basic(policies));
   BOOST_CHECK_NO_THROW(qc->verify_signatures(policies, chain_id));
} FC_LOG_AND_RETHROW();

BOOST_FIXTURE_TEST_CASE(qc_binds_member_order_message_and_chain, finality_fixture) try {
   auto qc = pq_qc();
   finalizer_policies_t policies{digest, pq_policy, {}};
   BOOST_CHECK_NO_THROW(qc.verify_signatures(policies, chain_id));
   BOOST_CHECK_THROW(qc.verify_signatures(policies, fc::sha256::hash(std::string("other chain"))), invalid_qc_signature);
   BOOST_CHECK_THROW(qc.verify_signatures(policies), invalid_qc_signature);
   auto other_digest = policies;
   other_digest.finality_digest = fc::sha256::hash(std::string("other proposal"));
   BOOST_CHECK_THROW(qc.verify_signatures(other_digest, chain_id), invalid_qc_signature);

   auto reordered = qc;
   std::swap(reordered.active_policy_sig.sig.pq_signatures()[0], reordered.active_policy_sig.sig.pq_signatures()[1]);
   BOOST_CHECK_THROW(reordered.verify_signatures(policies, chain_id), invalid_qc_signature);
   auto duplicate = qc;
   duplicate.active_policy_sig.sig.pq_signatures()[1] = duplicate.active_policy_sig.sig.pq_signatures()[0];
   BOOST_CHECK_THROW(duplicate.verify_signatures(policies, chain_id), invalid_qc_signature);
   auto wrong_member = qc;
   wrong_member.active_policy_sig.strong_votes->reset(2);
   wrong_member.active_policy_sig.strong_votes->set(3);
   BOOST_CHECK_NO_THROW(wrong_member.verify_basic(policies));
   BOOST_CHECK_THROW(wrong_member.verify_signatures(policies, chain_id), invalid_qc_signature);

   using namespace fc::crypto::mldsa87;
   auto wrong_domain = qc;
   wrong_domain.active_policy_sig.sig.pq_signatures()[0] = pq_keys[0].pq_key().sign_raw(
      create_pq_finality_message(chain_id, digest.to_uint8_span()), {signature_context, sizeof(signature_context) - 1});
   BOOST_CHECK_THROW(wrong_domain.verify_signatures(policies, chain_id), invalid_qc_signature);
} FC_LOG_AND_RETHROW();

BOOST_FIXTURE_TEST_CASE(qc_rejects_inconsistent_bitmaps_and_proofs, finality_fixture) try {
   auto qc = pq_qc();
   finalizer_policies_t policies{digest, pq_policy, {}};
   auto missing = qc;
   missing.active_policy_sig.sig.pq_signatures().pop_back();
   BOOST_CHECK_THROW(missing.verify_basic(policies), invalid_qc);
   auto extra = qc;
   extra.active_policy_sig.sig.pq_signatures().push_back(extra.active_policy_sig.sig.pq_signatures().front());
   BOOST_CHECK_THROW(extra.verify_basic(policies), invalid_qc);
   auto overlap = qc;
   overlap.active_policy_sig.weak_votes = vote_bitset_t(4);
   overlap.active_policy_sig.weak_votes->set(0);
   BOOST_CHECK_THROW(overlap.verify_basic(policies), invalid_qc);
   auto size = qc;
   size.active_policy_sig.strong_votes->resize(5);
   BOOST_CHECK_THROW(size.verify_basic(policies), invalid_qc);
   auto algorithm = qc;
   algorithm.active_policy_sig.sig = finalizer_proof();
   BOOST_CHECK_THROW(algorithm.verify_basic(policies), invalid_qc);
   auto insufficient = qc;
   insufficient.active_policy_sig.strong_votes->reset(2);
   insufficient.active_policy_sig.sig.pq_signatures().pop_back();
   BOOST_CHECK_THROW(insufficient.verify_basic(policies), invalid_qc);
} FC_LOG_AND_RETHROW();

BOOST_FIXTURE_TEST_CASE(mixed_bls_pq_transition_requires_both_quorums, finality_fixture) try {
   aggregating_qc_t aggregate(bls_policy, pq_policy);
   for (size_t i = 0; i < 3; ++i)
      BOOST_REQUIRE(add(aggregate, vote(bls_keys[i])).result == vote_result_t::success);
   BOOST_CHECK(!aggregate.is_quorum_met());
   BOOST_CHECK(!aggregate.get_best_qc(10));
   for (size_t i = 0; i < 2; ++i)
      BOOST_REQUIRE(add(aggregate, vote(pq_keys[i])).result == vote_result_t::success);
   BOOST_CHECK(!aggregate.is_quorum_met());
   BOOST_REQUIRE(add(aggregate, vote(pq_keys[2])).result == vote_result_t::success);
   auto qc = aggregate.get_best_qc(10);
   BOOST_REQUIRE(qc);
   BOOST_REQUIRE(qc->pending_policy_sig);
   BOOST_CHECK(!qc->active_policy_sig.sig.is_pq());
   BOOST_CHECK(qc->pending_policy_sig->sig.is_pq());
   finalizer_policies_t policies{digest, bls_policy, pq_policy};
   BOOST_CHECK_NO_THROW(qc->verify_basic(policies));
   BOOST_CHECK_NO_THROW(qc->verify_signatures(policies, chain_id));

   auto missing = *qc;
   missing.pending_policy_sig.reset();
   BOOST_CHECK_THROW(missing.verify_basic(policies), invalid_qc);
   auto wrong_policy = policies;
   wrong_policy.pending_finalizer_policy.reset();
   BOOST_CHECK_THROW(qc->verify_basic(wrong_policy), invalid_qc);
   auto broken = *qc;
   broken.pending_policy_sig->sig.pq_signatures()[0][0] ^= 1;
   BOOST_CHECK_THROW(broken.verify_signatures(policies, chain_id), invalid_qc_signature);
} FC_LOG_AND_RETHROW();

BOOST_FIXTURE_TEST_CASE(pq_policy_gates_and_weak_qc, finality_fixture) try {
   const auto check_policy = [&](finalizer_algorithm algorithm, unsigned version, size_t signature_size) {
      const auto keys = make_pq_keys(algorithm);
      const auto policy = make_policy(keys, 3);
      const bool falcon1024_enabled = algorithm == finalizer_algorithm::falcon1024;
      const bool mldsa65_enabled = algorithm == finalizer_algorithm::mldsa65;
      const bool falcon512_enabled = algorithm == finalizer_algorithm::falcon512;
      BOOST_CHECK_NO_THROW(policy->validate(false, falcon1024_enabled, mldsa65_enabled, falcon512_enabled));
      BOOST_CHECK_THROW(policy->validate(true, !falcon1024_enabled, !mldsa65_enabled, !falcon512_enabled),
                        action_validate_exception);
      BOOST_CHECK_THROW(pq_policy->validate(false, true, true, true), action_validate_exception);
      auto mixed = *policy;
      mixed.finalizers[1].public_key = pq_keys[1].get_public_key();
      BOOST_CHECK_THROW(mixed.validate(true, true, true, true), action_validate_exception);
      auto diff = pq_policy->create_diff(*policy);
      BOOST_CHECK(pq_policy->apply_diff(diff) == *policy);

      aggregating_qc_t aggregate(policy, {});
      auto wrong_algorithm = vote(keys[0]);
      wrong_algorithm.sig = vote(pq_keys[0]).sig;
      BOOST_CHECK(add(aggregate, wrong_algorithm).result == vote_result_t::invalid_signature);
      BOOST_REQUIRE(add(aggregate, vote(keys[2], false)).result == vote_result_t::success);
      BOOST_REQUIRE(add(aggregate, vote(keys[1])).result == vote_result_t::success);
      BOOST_CHECK(!aggregate.is_quorum_met());
      BOOST_REQUIRE(add(aggregate, vote(keys[0], false)).result == vote_result_t::success);
      const auto qc = aggregate.get_best_qc(10);
      BOOST_REQUIRE(qc);
      BOOST_REQUIRE(qc->is_weak());
      finalizer_policies_t policies{digest, policy, {}};
      BOOST_CHECK_NO_THROW(qc->verify_basic(policies));
      BOOST_CHECK_NO_THROW(qc->verify_signatures(policies, chain_id));
      BOOST_CHECK_THROW(qc->verify_signatures(policies, fc::sha256::hash(std::string("another chain"))), invalid_qc_signature);

      signed_block block;
      quorum_certificate_extension extension;
      extension.qc = *qc;
      block.block_extensions.emplace_back(extension.extension_id(), fc::raw::pack(extension));
      BOOST_CHECK_NO_THROW(block.validate_and_extract_extensions());
      block.block_extensions.back().second.push_back(0);
      BOOST_CHECK_THROW(block.validate_and_extract_extensions(), invalid_block_extension);

      const auto& proof = qc->active_policy_sig.sig;
      BOOST_REQUIRE(proof.algorithm() == algorithm);
      const auto bytes = fc::raw::pack(proof);
      BOOST_REQUIRE_EQUAL(bytes.size(), 3u + 3u * signature_size);
      BOOST_CHECK_EQUAL(bytes[0], 0);
      BOOST_CHECK_EQUAL(bytes[1], version);
      BOOST_CHECK_EQUAL(bytes[2], 3);
      fc::variant encoded;
      fc::to_variant(proof, encoded);
      finalizer_proof decoded;
      fc::from_variant(encoded, decoded);
      BOOST_CHECK(fc::raw::pack(decoded) == bytes);
      auto mixed_entries = encoded.get_array();
      mixed_entries[1] = fc::variant(vote(pq_keys[1]).sig.pq_sig());
      BOOST_CHECK_THROW(fc::from_variant(fc::variant(mixed_entries), decoded), fc::exception);

      auto reordered = *qc;
      auto& signatures = reordered.active_policy_sig.sig.pq_signatures();
      std::swap(signatures[0], signatures[2]);
      BOOST_CHECK_THROW(reordered.verify_signatures(policies, chain_id), invalid_qc_signature);
      signatures[1] = vote(pq_keys[1]).sig.pq_sig();
      BOOST_CHECK_THROW(fc::raw::pack(reordered), fc::exception);
   };
   check_policy(finalizer_algorithm::falcon1024, 2, 1280);
   check_policy(finalizer_algorithm::mldsa65, 3, 3309);
   check_policy(finalizer_algorithm::falcon512, 4, 666);
} FC_LOG_AND_RETHROW();

BOOST_FIXTURE_TEST_CASE(pq_algorithm_transitions_require_both_quorums, finality_fixture) try {
   const auto falcon_keys = make_pq_keys(finalizer_algorithm::falcon1024);
   const auto mldsa65_keys = make_pq_keys(finalizer_algorithm::mldsa65);
   const auto falcon512_keys = make_pq_keys(finalizer_algorithm::falcon512);
   const auto falcon_policy = make_policy(falcon_keys, 3);
   const auto mldsa65_policy = make_policy(mldsa65_keys, 4);
   const auto falcon512_policy = make_policy(falcon512_keys, 5);
   const auto next_policy = make_policy(pq_keys, 6);

   auto transition = [&](const auto& active, const auto& active_keys, const auto& pending, const auto& pending_keys) {
      aggregating_qc_t aggregate(active, pending);
      for (size_t i : {2u, 0u, 1u})
         BOOST_REQUIRE(add(aggregate, vote(active_keys[i])).result == vote_result_t::success);
      for (size_t i : {1u, 0u})
         BOOST_REQUIRE(add(aggregate, vote(pending_keys[i])).result == vote_result_t::success);
      BOOST_CHECK(!aggregate.get_best_qc(10));
      BOOST_REQUIRE(add(aggregate, vote(pending_keys[2])).result == vote_result_t::success);
      const auto qc = aggregate.get_best_qc(10);
      BOOST_REQUIRE(qc);
      auto decoded = fc::raw::unpack<qc_t>(fc::raw::pack(*qc));
      BOOST_REQUIRE(decoded.pending_policy_sig);
      BOOST_CHECK(decoded.active_policy_sig.sig.algorithm() == active->algorithm());
      BOOST_CHECK(decoded.pending_policy_sig->sig.algorithm() == pending->algorithm());
      finalizer_policies_t policies{digest, active, pending};
      BOOST_CHECK_NO_THROW(decoded.verify_basic(policies));
      BOOST_CHECK_NO_THROW(decoded.verify_signatures(policies, chain_id));

      std::swap(decoded.active_policy_sig.sig, decoded.pending_policy_sig->sig);
      BOOST_CHECK_THROW(decoded.verify_basic(policies), invalid_qc);
      std::swap(decoded.active_policy_sig.sig, decoded.pending_policy_sig->sig);
      decoded.pending_policy_sig->sig.pq_signatures()[1][0] ^= 1;
      BOOST_CHECK_THROW(decoded.verify_signatures(policies, chain_id), invalid_qc_signature);
   };
   transition(pq_policy, pq_keys, falcon_policy, falcon_keys);
   transition(falcon_policy, falcon_keys, make_policy(pq_keys, 4), pq_keys);
   transition(falcon_policy, falcon_keys, mldsa65_policy, mldsa65_keys);
   transition(mldsa65_policy, mldsa65_keys, falcon512_policy, falcon512_keys);
   transition(falcon512_policy, falcon512_keys, next_policy, pq_keys);

   // Parameter changes within a family still require two independent proofs.
   transition(pq_policy, pq_keys, make_policy(mldsa65_keys, 3), mldsa65_keys);
   transition(falcon_policy, falcon_keys, make_policy(falcon512_keys, 4), falcon512_keys);
} FC_LOG_AND_RETHROW();

BOOST_FIXTURE_TEST_CASE(weak_qc_and_shared_pq_members, finality_fixture) try {
   auto pending = std::make_shared<finalizer_policy>(*pq_policy);
   pending->generation = 3;
   aggregating_qc_t aggregate(pq_policy, pending);
   BOOST_REQUIRE(add(aggregate, vote(pq_keys[0])).result == vote_result_t::success);
   BOOST_REQUIRE(add(aggregate, vote(pq_keys[1], false)).result == vote_result_t::success);
   BOOST_REQUIRE(add(aggregate, vote(pq_keys[2], false)).result == vote_result_t::success);
   auto qc = aggregate.get_best_qc(10);
   BOOST_REQUIRE(qc);
   BOOST_REQUIRE(qc->is_weak());
   finalizer_policies_t policies{digest, pq_policy, pending};
   BOOST_CHECK_NO_THROW(qc->verify_basic(policies));
   BOOST_CHECK_NO_THROW(qc->verify_signatures(policies, chain_id));
   auto inconsistent = *qc;
   inconsistent.pending_policy_sig->strong_votes->reset(0);
   inconsistent.pending_policy_sig->weak_votes->set(0);
   BOOST_CHECK_THROW(inconsistent.verify_basic(policies), invalid_qc);
} FC_LOG_AND_RETHROW();

BOOST_FIXTURE_TEST_CASE(policy_validation_and_bounded_proof_encoding, finality_fixture) try {
   BOOST_CHECK_NO_THROW(pq_policy->validate(true));
   BOOST_CHECK_THROW(pq_policy->validate(false), action_validate_exception);
   auto mixed = *pq_policy;
   mixed.finalizers[1].public_key = bls_keys[1].get_public_key();
   BOOST_CHECK_THROW(mixed.validate(true), action_validate_exception);
   auto duplicate = *pq_policy;
   duplicate.finalizers[1].public_key = duplicate.finalizers[0].public_key;
   BOOST_CHECK_THROW(duplicate.validate(true), action_validate_exception);
   auto too_many = *pq_policy;
   too_many.finalizers.resize(config::max_pq_finalizers + 1);
   BOOST_CHECK_THROW(too_many.validate(true), action_validate_exception);
   auto overflow = *pq_policy;
   overflow.finalizers[0].weight = std::numeric_limits<uint64_t>::max();
   BOOST_CHECK_THROW(overflow.validate(true), action_validate_exception);

   bls_aggregate_signature old;
   for (size_t i = 0; i < 3; ++i)
      old.aggregate(vote(bls_keys[i]).sig.bls_sig());
   finalizer_proof wrapped(old);
   BOOST_CHECK(fc::raw::pack(wrapped) == fc::raw::pack(old));
   BOOST_CHECK(fc::raw::pack(fc::raw::unpack<finalizer_proof>(fc::raw::pack(old))) == fc::raw::pack(old));

   finalizer_proof proof(finalizer_proof::pq_type(config::max_pq_finalizers, std::vector<uint8_t>(fc::crypto::mldsa87::signature_size)));
   auto bytes = fc::raw::pack(proof);
   BOOST_CHECK_EQUAL(fc::raw::unpack<finalizer_proof>(bytes).pq_signatures().size(), config::max_pq_finalizers);
   proof.pq_signatures().push_back(proof.pq_signatures().back());
   BOOST_CHECK_THROW(fc::raw::pack(proof), fc::exception);
   for (const auto& invalid : {std::vector<char>{0, 0, 0}, std::vector<char>{0, 5, 0}})
      BOOST_CHECK_THROW(fc::raw::unpack<finalizer_proof>(invalid), fc::exception);
   for (char version : {1, 2, 3, 4}) {
      const std::vector<char> oversized{0, version, char(0x81), 1};
      const std::vector<char> truncated{0, version, 1};
      BOOST_CHECK_THROW(fc::raw::unpack<finalizer_proof>(oversized), fc::exception);
      BOOST_CHECK_THROW(fc::raw::unpack<finalizer_proof>(truncated), fc::exception);
   }
} FC_LOG_AND_RETHROW();

BOOST_FIXTURE_TEST_CASE(safety_upgrade_preserves_inactive_keys, finality_fixture) try {
   fc::temp_directory directory;
   auto path = directory.path() / "safety.dat";
   const auto falcon = finalizer_private_key::generate(finalizer_algorithm::falcon1024);
   const auto mldsa65 = finalizer_private_key::generate(finalizer_algorithm::mldsa65);
   const auto falcon512 = finalizer_private_key::generate(finalizer_algorithm::falcon512);
   const auto old_state = safety_info(20);
   const auto first_state = safety_info(30);
   const auto next_state = safety_info(40);
   const auto falcon_state = safety_info(50);
   {
      my_finalizers_t finalizers(path, chain_id);
      finalizers.set_keys(configured_key(bls_keys[0]));
      finalizers.set_fsi(bls_keys[0].get_public_key(), old_state);
      BOOST_REQUIRE(finalizers.save_finalizer_safety_info());
   }
   BOOST_CHECK_EQUAL(safety_file_version(path), my_finalizers_t::safety_file_version_1);
   {
      my_finalizers_t finalizers(path, chain_id);
      finalizers.set_default_safety_information(first_state);
      finalizers.set_keys(configured_key(pq_keys[0]));
      BOOST_CHECK(finalizers.get_fsi(pq_keys[0].get_public_key()) == first_state);
      BOOST_REQUIRE(finalizers.save_finalizer_safety_info());
   }
   BOOST_CHECK_EQUAL(safety_file_version(path), my_finalizers_t::safety_file_version_2);
   {
      my_finalizers_t finalizers(path, chain_id);
      finalizers.set_default_safety_information(next_state);
      auto keys = configured_key(pq_keys[1]);
      keys.merge(configured_key(falcon));
      keys.merge(configured_key(mldsa65));
      keys.merge(configured_key(falcon512));
      finalizers.set_keys(keys);
      finalizers.set_fsi(falcon.get_public_key(), falcon_state);
      BOOST_REQUIRE(finalizers.save_finalizer_safety_info());
   }
   {
      my_finalizers_t finalizers(path, chain_id);
      auto states = finalizers.load_finalizer_safety_info();
      BOOST_REQUIRE_EQUAL(states.size(), 6u);
      BOOST_CHECK(states.at(bls_keys[0].get_public_key()) == old_state);
      BOOST_CHECK(states.at(pq_keys[0].get_public_key()) == first_state);
      BOOST_CHECK(states.at(pq_keys[1].get_public_key()) == next_state);
      BOOST_CHECK(states.at(falcon.get_public_key()) == falcon_state);
      BOOST_CHECK(states.at(mldsa65.get_public_key()) == next_state);
      BOOST_CHECK(states.at(falcon512.get_public_key()) == next_state);
   }
   {
      my_finalizers_t finalizers(path, chain_id);
      finalizers.set_keys(configured_key(bls_keys[0]));
      BOOST_CHECK(finalizers.get_fsi(bls_keys[0].get_public_key()) == old_state);
      BOOST_REQUIRE(finalizers.save_finalizer_safety_info());
   }
   BOOST_CHECK_EQUAL(safety_file_version(path), my_finalizers_t::safety_file_version_2);
} FC_LOG_AND_RETHROW();

BOOST_FIXTURE_TEST_CASE(json_proof_bounds_and_byte_validation, finality_fixture) try {
   auto qc = pq_qc();
   fc::variant encoded;
   fc::to_variant(qc.active_policy_sig.sig, encoded);
   finalizer_proof decoded;
   BOOST_CHECK_NO_THROW(fc::from_variant(encoded, decoded));
   BOOST_CHECK(fc::raw::pack(decoded) == fc::raw::pack(qc.active_policy_sig.sig));
   auto entries = encoded.get_array();
   entries.resize(config::max_pq_finalizers + 1);
   BOOST_CHECK_THROW(fc::from_variant(fc::variant(entries), decoded), fc::exception);
   entries = encoded.get_array();
   auto bytes = entries[0].get_array();
   bytes.pop_back();
   entries[0] = fc::variant(bytes);
   BOOST_CHECK_THROW(fc::from_variant(fc::variant(entries), decoded), fc::exception);
   for (const auto& invalid : {fc::variant(uint64_t(256)), fc::variant(int64_t(-1)), fc::variant(1.5)}) {
      entries = encoded.get_array();
      bytes = entries[0].get_array();
      bytes[0] = invalid;
      entries[0] = fc::variant(bytes);
      BOOST_CHECK_THROW(fc::from_variant(fc::variant(entries), decoded), fc::exception);
   }
} FC_LOG_AND_RETHROW();

BOOST_FIXTURE_TEST_CASE(safety_chain_binding_and_corruption, finality_fixture) try {
   fc::temp_directory directory;
   auto path = directory.path() / "safety.dat";
   {
      my_finalizers_t finalizers(path, chain_id);
      finalizers.set_keys(configured_key(pq_keys[0]));
      finalizers.set_fsi(pq_keys[0].get_public_key(), safety_info(20));
      BOOST_REQUIRE(finalizers.save_finalizer_safety_info());
   }
   const auto original = read_safety_file(path);
   {
      my_finalizers_t finalizers(path, fc::sha256::hash(std::string("other chain")));
      BOOST_CHECK_THROW(finalizers.set_keys(configured_key(pq_keys[0])), finalizer_safety_exception);
      BOOST_CHECK(finalizers.empty());
   }
   BOOST_CHECK(read_safety_file(path) == original);
   {
      my_finalizers_t finalizers(path);
      BOOST_CHECK_THROW(finalizers.load_finalizer_safety_info(), finalizer_safety_exception);
   }

   auto trailing = original;
   trailing.push_back(0);
   write_safety_file(path, trailing);
   {
      my_finalizers_t finalizers(path, chain_id);
      BOOST_CHECK_THROW(finalizers.load_finalizer_safety_info(), finalizer_safety_exception);
   }

   // Duplicate a complete record and recompute CRC, so rejection cannot rely on a checksum mismatch.
   constexpr size_t count_offset = 2 * sizeof(uint64_t) + sizeof(digest_type);
   constexpr size_t record_offset = count_offset + sizeof(uint64_t);
   BOOST_REQUIRE(original.size() > record_offset + sizeof(uint32_t));
   std::vector<char> duplicate(original.begin(), original.end() - sizeof(uint32_t));
   auto count = fc::raw::pack(uint64_t(2));
   std::copy(count.begin(), count.end(), duplicate.begin() + count_offset);
   duplicate.insert(duplicate.end(), original.begin() + record_offset, original.end() - sizeof(uint32_t));
   boost::crc_32_type crc;
   crc.process_bytes(duplicate.data(), duplicate.size());
   auto checksum = fc::raw::pack(uint32_t(crc.checksum()));
   duplicate.insert(duplicate.end(), checksum.begin(), checksum.end());
   write_safety_file(path, duplicate);
   {
      my_finalizers_t finalizers(path, chain_id);
      BOOST_CHECK_THROW(finalizers.load_finalizer_safety_info(), finalizer_safety_exception);
   }

   auto corrupt = original;
   corrupt.back() ^= 1;
   write_safety_file(path, corrupt);
   {
      my_finalizers_t finalizers(path, chain_id);
      BOOST_CHECK_THROW(finalizers.load_finalizer_safety_info(), finalizer_safety_exception);
   }
   corrupt = original;
   corrupt.resize(corrupt.size() / 2);
   write_safety_file(path, corrupt);
   {
      my_finalizers_t finalizers(path, chain_id);
      BOOST_CHECK_THROW(finalizers.load_finalizer_safety_info(), fc::exception);
   }
   BOOST_CHECK(read_safety_file(path) == corrupt);
} FC_LOG_AND_RETHROW();

BOOST_FIXTURE_TEST_CASE(persistence_failure_prevents_vote_broadcast, finality_fixture) try {
   fc::temp_directory directory;
   auto path = directory.path() / "safety.dat";
   my_finalizers_t finalizers(path, chain_id);
   finalizers.set_keys(configured_key(pq_keys[0]));
   auto genesis_id = make_block_id(0);
   block_ref genesis(genesis_id, block_timestamp_type(0), digest, 0, 0);
   finalizer_safety_information state{genesis, genesis, {}};
   finalizers.set_fsi(pq_keys[0].get_public_key(), state);

   auto proposal = std::make_shared<block_state>();
   proposal->block_id = make_block_id(1);
   proposal->header.previous = genesis_id;
   proposal->header.timestamp = block_timestamp_type(1);
   proposal->active_finalizer_policy = pq_policy;
   proposal->strong_digest = digest;
   proposal->core = finality_core::create_core_for_genesis_block(genesis_id, block_timestamp_type(0)).next(genesis, {0, false});
   finalizer eligible(pq_keys[0], state);
   BOOST_REQUIRE(eligible.maybe_vote(pq_keys[0].get_public_key(), proposal, digest, chain_id));

   // A directory at the file path makes persistence fail without changing process-wide permissions.
   BOOST_REQUIRE(std::filesystem::create_directory(path));
   size_t broadcasts = 0;
   finalizers.maybe_vote(proposal, [&](const auto&) { ++broadcasts; });
   BOOST_CHECK_EQUAL(broadcasts, 0u);
   BOOST_CHECK(finalizers.get_fsi(pq_keys[0].get_public_key()).last_vote.block_id == proposal->id());
} FC_LOG_AND_RETHROW();

BOOST_AUTO_TEST_SUITE_END()
