#include <boost/test/unit_test.hpp>
#include <eosio/chain/finalizer_keys.hpp>
#include <eosio/testing/tester.hpp>

using namespace eosio::chain;
using namespace eosio::testing;
using namespace eosio::chain::literals;

namespace {
   struct pq_enrollment_tester : tester {
      pq_enrollment_tester() {
         create_accounts({"alice"_n, "bob"_n});
         produce_block();
      }

      fc::mutable_variant_object registration(name account, uint64_t key_id, const finalizer_private_key& key,
                                               name proof_account, bool wrong_chain = false,
                                               bool wrong_context = false) {
         const auto public_key = key.get_public_key();
         const auto& raw_key = public_key.raw_data();
         fc::sha256::encoder encoder;
         if (wrong_chain)
            fc::raw::pack(encoder, fc::sha256::hash(std::string("another chain")));
         else
            fc::raw::pack(encoder, control->get_chain_id());
         fc::raw::pack(encoder, proof_account.to_uint64_t());
         encoder.write(reinterpret_cast<const char*>(raw_key.data()), raw_key.size());
         const auto digest = encoder.result();
         // A vote over the same digest must not count as proof of possession.
         const auto proof = wrong_context ? key.sign(digest.to_uint8_span()).pq_sig()
                                          : key.sign_proof(digest.to_uint8_span());
         BOOST_REQUIRE(public_key.verify_proof(digest.to_uint8_span(), proof) == !wrong_context);
         return fc::mutable_variant_object()
            ("account", account)("key_id", key_id)
            ("public_key", fc::to_hex(reinterpret_cast<const char*>(raw_key.data()), raw_key.size()))
            ("proof", fc::to_hex(reinterpret_cast<const char*>(proof.data()), proof.size()));
      }

      fc::mutable_variant_object member(name account, uint64_t key_id = 0, uint64_t weight = 1) {
         return fc::mutable_variant_object()("account", account)("key_id", key_id)("weight", weight);
      }

      void check_registration(finalizer_algorithm algorithm, const char* length_error) {
         const auto key = finalizer_private_key::generate(algorithm);
         for (const auto& data : {
               registration("alice"_n, 1, key, "bob"_n),
               registration("alice"_n, 1, key, "alice"_n, true),
               registration("alice"_n, 1, key, "alice"_n, false, true)}) {
            BOOST_REQUIRE_EXCEPTION(push_action("eosio"_n, "regpqkey"_n, "alice"_n, data),
                                    eosio_assert_message_exception, eosio_assert_message_is("proof of possession failed"));
         }

         const auto alice = registration("alice"_n, 1, key, "alice"_n);
         const auto other = algorithm == finalizer_algorithm::falcon512
                            ? finalizer_algorithm::falcon1024 : finalizer_algorithm::mldsa87;
         const auto bob = registration("bob"_n, 0, finalizer_private_key::generate(other), "bob"_n);
         auto malformed = alice;
         malformed["proof"] = bob["proof"];
         BOOST_REQUIRE_EXCEPTION(push_action("eosio"_n, "regpqkey"_n, "alice"_n, malformed),
                                 eosio_assert_message_exception, eosio_assert_message_is(length_error));
         BOOST_REQUIRE(push_action("eosio"_n, "regpqkey"_n, "alice"_n, alice));
         BOOST_REQUIRE(push_action("eosio"_n, "regpqkey"_n, "bob"_n, bob));

         auto policy = fc::mutable_variant_object()("threshold", 2)("finalizers", fc::variants{member("alice"_n, 1), member("bob"_n)});
         BOOST_REQUIRE_EXCEPTION(push_action("eosio"_n, "setpqfin"_n, "eosio"_n, policy),
                                 eosio_assert_message_exception, eosio_assert_message_is("Mixed finalizer algorithms are not supported"));
         policy["finalizers"] = fc::variants{member("bob"_n), member("alice"_n, 1)};
         BOOST_REQUIRE_EXCEPTION(push_action("eosio"_n, "setpqfin"_n, "eosio"_n, policy),
                                 eosio_assert_message_exception, eosio_assert_message_is("Mixed finalizer algorithms are not supported"));

         policy["threshold"] = 1;
         policy["finalizers"] = fc::variants{member("alice"_n, 1)};
         BOOST_REQUIRE(push_action("eosio"_n, "setpqfin"_n, "eosio"_n, policy));
         produce_block();
         const auto state = control->get_finalizer_state();
         BOOST_REQUIRE(state && !state->proposed_policies.empty());
         const auto& proposed = *state->proposed_policies.back().second;
         BOOST_REQUIRE_EQUAL(proposed.finalizers.size(), 1u);
         BOOST_CHECK(proposed.algorithm() == algorithm);
         BOOST_CHECK(proposed.finalizers.front().public_key == key.get_public_key());
      }
   };
}

BOOST_AUTO_TEST_SUITE(pq_enrollment_tests)

BOOST_FIXTURE_TEST_CASE(registration_and_deletion, pq_enrollment_tester) try {
   const auto policy = *head_active_finalizer_policy();
   const auto key = finalizer_private_key::generate(finalizer_algorithm::mldsa87);
   const auto data = registration("alice"_n, 0, key, "alice"_n);
   BOOST_REQUIRE_THROW(push_action("eosio"_n, "regpqkey"_n, "bob"_n, data), missing_auth_exception);
   BOOST_REQUIRE(push_action("eosio"_n, "regpqkey"_n, "alice"_n, data));
   produce_block();
   BOOST_REQUIRE_EXCEPTION(push_action("eosio"_n, "regpqkey"_n, "alice"_n, data),
                           eosio_assert_message_exception, eosio_assert_message_is("key ID already registered"));

   const auto duplicate_key = registration("alice"_n, 1, key, "alice"_n);
   BOOST_REQUIRE_EXCEPTION(push_action("eosio"_n, "regpqkey"_n, "alice"_n, duplicate_key),
                           eosio_assert_message_exception, eosio_assert_message_is("public key already registered"));

   const auto next_key = finalizer_private_key::generate(finalizer_algorithm::mldsa87);
   BOOST_REQUIRE(push_action("eosio"_n, "regpqkey"_n, "alice"_n, registration("alice"_n, 1, next_key, "alice"_n)));
   const auto erase = fc::mutable_variant_object()("account", "alice")("key_id", 0);
   BOOST_REQUIRE_THROW(push_action("eosio"_n, "delpqkey"_n, "bob"_n, erase), missing_auth_exception);
   BOOST_REQUIRE(push_action("eosio"_n, "delpqkey"_n, "alice"_n, erase));
   produce_block();
   BOOST_REQUIRE_EXCEPTION(push_action("eosio"_n, "delpqkey"_n, "alice"_n, erase),
                           eosio_assert_message_exception, eosio_assert_message_is("key is not registered"));
   BOOST_CHECK(*head_active_finalizer_policy() == policy);
   BOOST_CHECK(!head_pending_finalizer_policy());
} FC_LOG_AND_RETHROW()

BOOST_FIXTURE_TEST_CASE(proof_bindings_and_encoding, pq_enrollment_tester) try {
   const auto key = finalizer_private_key::generate(finalizer_algorithm::mldsa87);
   for (const auto& data : {
         registration("alice"_n, 0, key, "bob"_n),
         registration("alice"_n, 0, key, "alice"_n, true),
         registration("alice"_n, 0, key, "alice"_n, false, true)}) {
      BOOST_REQUIRE_EXCEPTION(push_action("eosio"_n, "regpqkey"_n, "alice"_n, data),
                              eosio_assert_message_exception, eosio_assert_message_is("proof of possession failed"));
   }

   auto data = registration("alice"_n, 0, key, "alice"_n);
   auto proof = data["proof"].as_string();
   proof[0] = proof[0] == '0' ? '1' : '0';
   data["proof"] = proof;
   BOOST_REQUIRE_EXCEPTION(push_action("eosio"_n, "regpqkey"_n, "alice"_n, data),
                           eosio_assert_message_exception, eosio_assert_message_is("proof of possession failed"));
   data["proof"] = "00";
   BOOST_REQUIRE_EXCEPTION(push_action("eosio"_n, "regpqkey"_n, "alice"_n, data),
                           eosio_assert_message_exception, eosio_assert_message_is("invalid ML-DSA-87 proof length"));
   data["public_key"] = "00";
   BOOST_REQUIRE_EXCEPTION(push_action("eosio"_n, "regpqkey"_n, "alice"_n, data),
                           eosio_assert_message_exception, eosio_assert_message_is("invalid finalizer public key length"));
} FC_LOG_AND_RETHROW()

BOOST_FIXTURE_TEST_CASE(falcon_registration_and_policy, pq_enrollment_tester) try {
   check_registration(finalizer_algorithm::falcon1024, "invalid Falcon-1024 proof length");
} FC_LOG_AND_RETHROW()

BOOST_FIXTURE_TEST_CASE(mldsa65_registration_and_policy, pq_enrollment_tester) try {
   check_registration(finalizer_algorithm::mldsa65, "invalid ML-DSA-65 proof length");
} FC_LOG_AND_RETHROW()

BOOST_FIXTURE_TEST_CASE(falcon512_registration_and_policy, pq_enrollment_tester) try {
   check_registration(finalizer_algorithm::falcon512, "invalid Falcon-512 proof length");
} FC_LOG_AND_RETHROW()

BOOST_FIXTURE_TEST_CASE(policy_submission, pq_enrollment_tester) try {
   const auto key = finalizer_private_key::generate(finalizer_algorithm::mldsa87);
   BOOST_REQUIRE(push_action("eosio"_n, "regpqkey"_n, "alice"_n, registration("alice"_n, 0, key, "alice"_n)));

   auto data = fc::mutable_variant_object()("threshold", 1)("finalizers", fc::variants{member("alice"_n)});
   BOOST_REQUIRE_THROW(push_action("eosio"_n, "setpqfin"_n, "alice"_n, data), missing_auth_exception);
   data["finalizers"] = fc::variants{};
   BOOST_REQUIRE_EXCEPTION(push_action("eosio"_n, "setpqfin"_n, "eosio"_n, data),
                           eosio_assert_message_exception, eosio_assert_message_is("require at least one finalizer"));
   data["finalizers"] = fc::variants{member("alice"_n), member("alice"_n)};
   BOOST_REQUIRE_EXCEPTION(push_action("eosio"_n, "setpqfin"_n, "eosio"_n, data),
                           eosio_assert_message_exception, eosio_assert_message_is("duplicate finalizer account"));
   data["finalizers"] = fc::variants{member("bob"_n)};
   BOOST_REQUIRE_EXCEPTION(push_action("eosio"_n, "setpqfin"_n, "eosio"_n, data),
                           eosio_assert_message_exception, eosio_assert_message_is("key is not registered"));
   data["finalizers"] = fc::variants{member("alice"_n)};
   data["threshold"] = 2;
   BOOST_REQUIRE_EXCEPTION(push_action("eosio"_n, "setpqfin"_n, "eosio"_n, data),
                           eosio_assert_message_exception, eosio_assert_message_is("invalid finalizer policy threshold"));
   data["threshold"] = 1;
   BOOST_REQUIRE(push_action("eosio"_n, "setpqfin"_n, "eosio"_n, data));
   produce_block();
   const auto state = control->get_finalizer_state();
   BOOST_REQUIRE(state);
   BOOST_REQUIRE(!state->proposed_policies.empty());
   BOOST_CHECK_EQUAL(state->proposed_policies.back().first, head().block_num());
   BOOST_CHECK_EQUAL(state->proposed_policies.back().second->finalizers.size(), 1u);
} FC_LOG_AND_RETHROW()

BOOST_AUTO_TEST_CASE(finalizer_state_lookup) try {
   tester chain;
   const auto state = chain.control->get_finalizer_state();
   BOOST_REQUIRE(state);
   BOOST_CHECK_EQUAL(state->block_id, chain.head().id());
   BOOST_CHECK_EQUAL(state->block_num, chain.head().block_num());
   BOOST_REQUIRE(state->finality_digest);
   BOOST_REQUIRE(state->active_policy);

   chain.produce_block();
   const auto previous = chain.control->get_finalizer_state(state->block_id);
   BOOST_REQUIRE(previous);
   BOOST_CHECK_EQUAL(previous->block_id, state->block_id);
   BOOST_CHECK(previous->finality_digest == state->finality_digest);
   BOOST_CHECK(*previous->active_policy == *state->active_policy);
   BOOST_CHECK(!chain.control->get_finalizer_state(fc::sha256::hash(std::string("unknown block"))));
   chain.produce_blocks(8);
   BOOST_CHECK(!chain.control->get_finalizer_state(state->block_id));

   tester legacy(setup_policy::preactivate_feature_and_new_bios);
   const auto legacy_state = legacy.control->get_finalizer_state();
   BOOST_REQUIRE(legacy_state);
   BOOST_CHECK_EQUAL(legacy_state->block_id, legacy.head().id());
   BOOST_CHECK(!legacy_state->finality_digest);
   BOOST_CHECK(!legacy_state->active_policy);
} FC_LOG_AND_RETHROW()

BOOST_AUTO_TEST_SUITE_END()
