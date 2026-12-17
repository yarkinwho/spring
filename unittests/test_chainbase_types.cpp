#include <boost/test/unit_test.hpp>
#include <eosio/chain/database_utils.hpp>
#include <eosio/chain/authority.hpp>

#include <iostream>
#include <algorithm>
#include <filesystem>

namespace bip = boost::interprocess;
namespace fs  = std::filesystem;

using namespace chainbase;

template <class T, class A>
using bip_vector = bip::vector<T, A>;
   
using shared_string_vector = shared_vector<shared_string>;

struct book {
   shared_string        title;
   shared_string_vector authors;

   bool operator==(const book&) const = default;
};

FC_REFLECT(book, (title)(authors))

namespace fc::raw {
   template<typename Stream>
   inline void pack(Stream& s, const book& b) {
      fc::raw::pack(s, b.title);
      fc::raw::pack(s, b.authors);
   }

   template<typename Stream>
   inline void unpack(Stream& s, book& b) {
      fc::raw::unpack(s, b.title);
      fc::raw::unpack(s, b.authors);
   }
}

template <class V>
void check_pack_unpack(V &v, V &v2) {
   v.emplace_back(shared_string("Moby Dick"),               shared_string_vector{ "Herman Melville" });
   v.emplace_back(shared_string("All the President's Men"), shared_string_vector{ "Carl Bernstein", "Bob Woodward" });
   
   BOOST_REQUIRE(v[1].title == "All the President's Men");
   BOOST_REQUIRE(v[1].authors[1] == "Bob Woodward");

   // try pack/unpack
   constexpr size_t buffsz = 4096;
   char buf[buffsz];
   fc::datastream<char*> ds(buf, buffsz);

   fc::raw::pack(ds, v);
   ds.seekp(0);
   fc::raw::unpack(ds, v2);
   BOOST_REQUIRE(v2[1].title == "All the President's Men");
   BOOST_REQUIRE(v2[1].authors[1] == "Bob Woodward");
   BOOST_REQUIRE(v == v2);
}

BOOST_AUTO_TEST_CASE(chainbase_type_heap_alloc) {
   std::vector<book> v, v2;
   check_pack_unpack(v, v2);
      
   // check that objects inside the vectors are allocated within theheap
   BOOST_REQUIRE(!v[1].title.get_allocator());
   BOOST_REQUIRE(!v2[1].authors[0].get_allocator());      
}

BOOST_AUTO_TEST_CASE(chainbase_type_segment_alloc) {
   fc::temp_directory temp_dir;
   fs::path temp = temp_dir.path() / "pinnable_mapped_file_101";

   pinnable_mapped_file pmf(temp, true, 1024 * 1024, false, pinnable_mapped_file::map_mode::mapped);
   chainbase::allocator<book> alloc(pmf.get_segment_manager());
   bip_vector<book, chainbase::allocator<book>> v(alloc);
   bip_vector<book, chainbase::allocator<book>> v2(alloc);

   check_pack_unpack(v, v2);
   auto a  = v[1].title.get_allocator();
   auto a2 = v2[1].authors[0].get_allocator();
      
   // check that objects inside the vectors are allocated within the pinnable_mapped_file segment
   BOOST_REQUIRE(a  && (chainbase::allocator<book>)(*a) == alloc);
   BOOST_REQUIRE(a2 && (chainbase::allocator<book>)(*a2) == alloc);
}

template<typename SharedKey>
void check_chainbase_pq_authority(const eosio::chain::public_key_type& key, size_t key_size, size_t billable_size) {
   using namespace eosio::chain;
   shared_authority original{authority(key)};
   BOOST_REQUIRE(original.to_authority() == authority(key));
   BOOST_REQUIRE(original.keys[0].key == key);
   BOOST_REQUIRE(key == original.keys[0].key);
   BOOST_REQUIRE_EQUAL(original.get_billable_size(), billable_size);

   shared_authority copy(original);
   BOOST_REQUIRE(copy == original.to_authority());
   auto changed = std::get<SharedKey>(copy.keys[0].key.pubkey);
   std::string changed_bytes(changed.data.data(), changed.data.size());
   changed_bytes[0] ^= 1;
   changed.data = std::string_view(changed_bytes);
   BOOST_REQUIRE(changed.data != std::get<SharedKey>(original.keys[0].key.pubkey).data);
   BOOST_REQUIRE(original.to_authority() == authority(key));

   const auto packed_key = fc::raw::pack(key);
   BOOST_REQUIRE_EQUAL(packed_key.size(), key_size + 1);
   BOOST_REQUIRE_EQUAL(packed_key.front(), key.which());
   auto bytes = fc::raw::pack(original.keys[0].key);
   shared_public_key unpacked{fc::ecc::public_key_shim()};
   fc::datastream<const char*> ds(bytes.data(), bytes.size());
   fc::raw::unpack(ds, unpacked);
   BOOST_REQUIRE(unpacked == key);
   BOOST_REQUIRE_EQUAL(ds.remaining(), 0u);

   fc::temp_directory temp_dir;
   pinnable_mapped_file pmf(temp_dir.path() / "pq_authority", true, 1024 * 1024, false, pinnable_mapped_file::map_mode::mapped);
   chainbase::allocator<shared_authority> alloc(pmf.get_segment_manager());
   bip_vector<shared_authority, chainbase::allocator<shared_authority>> stored(alloc);
   stored.push_back(original);
   const auto& data = std::get<SharedKey>(stored.front().keys[0].key.pubkey).data;
   BOOST_REQUIRE(data.get_allocator());
   BOOST_REQUIRE((chainbase::allocator<shared_authority>)(*data.get_allocator()) == alloc);
   BOOST_REQUIRE(stored.front().to_authority() == authority(key));
   shared_authority moved(std::move(stored.front()));
   stored.clear();
   BOOST_REQUIRE(moved.to_authority() == authority(key));
   BOOST_REQUIRE(!std::get<SharedKey>(moved.keys[0].key.pubkey).data.get_allocator());

   SharedKey malformed;
   for(size_t length : {key_size - 1, key_size + 1}) {
      malformed.data = shared_string(std::string(length, '\0'));
      BOOST_CHECK_THROW(malformed.to_public_key(), fc::assert_exception);
   }
}

BOOST_AUTO_TEST_CASE(chainbase_mldsa87_authority) {
   using namespace eosio::chain;
   public_key_type key{fc::crypto::mldsa87::public_key(std::vector<uint8_t>(fc::crypto::mldsa87::public_key_size, 1))};
   check_chainbase_pq_authority<shared_mldsa87_key>(key, fc::crypto::mldsa87::public_key_size, 2611u);
}

BOOST_AUTO_TEST_CASE(chainbase_falcon1024_authority) {
   using namespace eosio::chain;
   const auto key = private_key_type::generate_falcon1024().get_public_key();
   BOOST_REQUIRE_EQUAL(key.which(), fc::crypto::falcon1024::type_index);
   check_chainbase_pq_authority<shared_falcon1024_key>(key, fc::crypto::falcon1024::public_key_size, 1812u);

   auto malformed = std::get<shared_falcon1024_key>(shared_authority(authority(key)).keys[0].key.pubkey);
   std::string bytes(malformed.data.data(), malformed.data.size());
   bytes[0] = 0;
   malformed.data = std::string_view(bytes);
   BOOST_CHECK_THROW(malformed.to_public_key(), fc::assert_exception);
}

BOOST_AUTO_TEST_CASE(chainbase_pq_key_ids) {
   using namespace eosio::chain;
   const auto ml87 = private_key_type::generate_mldsa87().get_public_key();
   const auto f1024 = private_key_type::generate_falcon1024().get_public_key();
   const auto ml65 = private_key_type::generate_mldsa65().get_public_key();
   const auto f512 = private_key_type::generate_falcon512().get_public_key();
   check_chainbase_pq_authority<shared_mldsa87_id>(ml87.to_key_id(), 65, 82);
   check_chainbase_pq_authority<shared_falcon1024_id>(f1024.to_key_id(), 65, 82);
   check_chainbase_pq_authority<shared_mldsa65_id>(ml65.to_key_id(), 33, 50);
   check_chainbase_pq_authority<shared_falcon512_id>(f512.to_key_id(), 33, 50);
}
