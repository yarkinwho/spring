#include "pq.hpp"

#include <eosio/chain/chain_id_type.hpp>
#include <eosio/chain/finalizer_keys.hpp>
#include <eosio/chain/name.hpp>

#include <fc/crypto/hex.hpp>
#include <fc/scoped_exit.hpp>
#include <openssl/mem.h>

#include <fcntl.h>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <unistd.h>

using namespace eosio::chain;

void pq_actions::setup(CLI::App& app) {
   auto err_guard = [this](int (pq_actions::*fun)()) {
      int rc;
      try {
         rc = (this->*fun)();
      } catch (...) {
         // Decoding errors can contain private key material.
         std::cerr << "ERROR: PQ finalizer operation failed\n";
         throw CLI::RuntimeError(-1);
      }
      if (rc) throw CLI::RuntimeError(rc);
   };

   const bool falcon = family == pq_family::falcon;
   auto* sub = app.add_subcommand(falcon ? "falcon" : "mldsa",
                                  falcon ? "Falcon finalizer utility" : "ML-DSA finalizer utility");
   sub->require_subcommand();
   auto* create = sub->add_subcommand("create", "Create finalizer keys and proofs");
   create->require_subcommand(1);

   auto* key = create->add_subcommand("key", "Create a finalizer key pair and print the public key");
   key->add_option("-f,--file", opt->key_file, "New file for the private key")->required();
   opt->size = falcon ? 1024 : 87;
   auto* size = key->add_option("--size", opt->size, "Parameter set")->capture_default_str();
   if (falcon)
      size->check(CLI::IsMember({512, 1024}));
   else
      size->check(CLI::IsMember({65, 87}));
   key->callback([err_guard]() { err_guard(&pq_actions::create_key); });

   auto* pop = create->add_subcommand("pop", "Create a finalizer proof of possession");
   pop->add_option("-f,--file", opt->key_file, "Read the private key from this file instead of standard input");
   pop->add_option("--chain-id", opt->chain_id, "Chain ID in hexadecimal")->required();
   pop->add_option("--account", opt->account, "Account registering the finalizer key")->required();
   pop->callback([err_guard]() { err_guard(&pq_actions::create_pop); });
}

int pq_actions::create_key() {
   finalizer_algorithm algorithm;
   if (family == pq_family::falcon)
      algorithm = opt->size == 512 ? finalizer_algorithm::falcon512 : finalizer_algorithm::falcon1024;
   else
      algorithm = opt->size == 65 ? finalizer_algorithm::mldsa65 : finalizer_algorithm::mldsa87;
   const auto key = finalizer_private_key::generate(algorithm);
   const auto public_key = key.get_public_key();
   auto text = key.to_string();
   auto cleanup = fc::make_scoped_exit([&]() { OPENSSL_cleanse(text.data(), text.size()); });

   // Create a private file without following symlinks or replacing an existing key.
   int fd = open(opt->key_file.c_str(), O_WRONLY | O_CREAT | O_EXCL, 0600);
   if (fd < 0) {
      std::cerr << "ERROR: could not create private key file\n";
      return -1;
   }
   bool written = write(fd, text.data(), text.size()) == static_cast<ssize_t>(text.size()) &&
                  write(fd, "\n", 1) == 1;
   if (close(fd) != 0 || !written) {
      std::cerr << "ERROR: could not write private key file\n";
      return -1;
   }

   std::cout << "Public key: " << public_key.to_string() << "\n";
   return 0;
}

int pq_actions::create_pop() {
   if (opt->chain_id.size() != 64 || opt->account.empty()) {
      std::cerr << "ERROR: expected a 64-character chain ID and an account name\n";
      return -1;
   }
   const chain_id_type chain_id(opt->chain_id);
   const name account(opt->account);

   std::ifstream file;
   if (!opt->key_file.empty()) {
      file.open(opt->key_file);
      if (!file) {
         std::cerr << "ERROR: could not open private key file\n";
         return -1;
      }
   } else if (isatty(STDIN_FILENO)) {
      std::cerr << "ERROR: use --file or redirect the private key to standard input\n";
      return -1;
   }

   std::istream& input = file.is_open() ? file : std::cin;
   std::string text;
   text.reserve(4096);
   auto cleanup = fc::make_scoped_exit([&]() { OPENSSL_cleanse(text.data(), text.size()); });
   input >> std::setw(4096) >> text >> std::ws;
   const bool valid_prefix = family == pq_family::falcon
      ? text.starts_with("PVT_FALCON1024_") || text.starts_with("PVT_FALCON512_")
      : text.starts_with("PVT_MLDSA87_") || text.starts_with("PVT_MLDSA65_");
   if (!input.eof() || input.bad() || !valid_prefix) {
      std::cerr << "ERROR: expected one private key for the selected algorithm\n";
      return -1;
   }

   const finalizer_private_key key(text);
   const auto public_key = key.get_public_key();
   const auto& raw = public_key.raw_data();
   fc::sha256::encoder encoder;
   fc::raw::pack(encoder, chain_id);
   fc::raw::pack(encoder, account.to_uint64_t());
   encoder.write(reinterpret_cast<const char*>(raw.data()), raw.size());
   const auto proof = key.sign_proof(encoder.result().to_uint8_span());

   std::cout << "Proof of Possession: " << fc::to_hex(reinterpret_cast<const char*>(proof.data()), proof.size()) << "\n";
   std::cout << "Public key: " << public_key.to_string() << "\n";
   return 0;
}
