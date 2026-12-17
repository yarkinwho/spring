#include <fc/crypto/private_key.hpp>
#include <fc/utility.hpp>
#include <fc/exception/exception.hpp>
#include <fc/scoped_exit.hpp>

#include <openssl/mem.h>

namespace fc { namespace crypto {
   using namespace std;

   static_assert(fc::get_index<private_key::storage_type, mldsa87::private_key>() == mldsa87::private_key_type_index);
   static_assert(fc::get_index<private_key::storage_type, falcon1024::private_key>() == falcon1024::private_key_type_index);
   static_assert(fc::get_index<private_key::storage_type, mldsa65::private_key>() == mldsa65::private_key_type_index);
   static_assert(fc::get_index<private_key::storage_type, falcon512::private_key>() == falcon512::private_key_type_index);
   static_assert(std::size(config::private_key_prefix) == std::variant_size_v<private_key::storage_type>);

   struct public_key_visitor : visitor<public_key::storage_type> {
      template<typename KeyType>
      public_key::storage_type operator()(const KeyType& key) const
      {
         return public_key::storage_type(key.get_public_key());
      }
   };

   public_key private_key::get_public_key() const
   {
      return public_key(std::visit(public_key_visitor(), _storage));
   }

   struct sign_visitor : visitor<signature::storage_type> {
      sign_visitor( const sha256& digest, bool require_canonical )
      :_digest(digest)
      ,_require_canonical(require_canonical)
      {}

      template<typename KeyType>
      signature::storage_type operator()(const KeyType& key) const
      {
         return signature::storage_type(key.sign(_digest, _require_canonical));
      }

      const sha256&  _digest;
      bool           _require_canonical;
   };

   signature private_key::sign( const sha256& digest, bool require_canonical ) const
   {
      return signature(std::visit(sign_visitor(digest, require_canonical), _storage));
   }

   signature private_key::sign_with_context( const sha256& digest, std::span<const uint8_t> context ) const
   {
      FC_ASSERT(std::holds_alternative<mldsa87::private_key>(_storage), "Signature contexts require ML-DSA-87");
      return signature(std::get<mldsa87::private_key>(_storage).sign_with_context(digest, context));
   }

   std::vector<uint8_t> private_key::sign_raw( std::span<const uint8_t> message, std::span<const uint8_t> context ) const
   {
      if (const auto* key = std::get_if<mldsa65::private_key>(&_storage))
         return key->sign_raw(message, context);
      FC_ASSERT(std::holds_alternative<mldsa87::private_key>(_storage), "Raw signatures require ML-DSA");
      return std::get<mldsa87::private_key>(_storage).sign_raw(message, context);
   }

   struct generate_shared_secret_visitor : visitor<sha512> {
      generate_shared_secret_visitor( const public_key::storage_type& pub_storage )
      :_pub_storage(pub_storage)
      {}

      template<typename KeyType>
      sha512 operator()(const KeyType& key) const
      {
         if constexpr (requires { typename KeyType::public_key_type; }) {
            using PublicKeyType = typename KeyType::public_key_type;
            return key.generate_shared_secret(std::template get<PublicKeyType>(_pub_storage));
         } else {
            FC_THROW_EXCEPTION(assert_exception, "Post-quantum signatures do not support shared secrets");
         }
      }

      const public_key::storage_type&  _pub_storage;
   };

   sha512 private_key::generate_shared_secret( const public_key& pub ) const
   {
      FC_ASSERT(pub.which() == 0 || pub.which() == 1, "Shared secrets require a K1 or R1 public key");
      return std::visit(generate_shared_secret_visitor(pub._storage), _storage);
   }

   template<typename Data>
   string to_wif( const Data& secret, const fc::yield_function_t& yield )
   {
      const size_t size_of_data_to_hash = sizeof(typename Data::data_type) + 1;
      const size_t size_of_hash_bytes = 4;
      char data[size_of_data_to_hash + size_of_hash_bytes];
      data[0] = (char)0x80; // this is the Bitcoin MainNet code
      memcpy(&data[1], (const char*)&secret.serialize(), sizeof(typename Data::data_type));
      sha256 digest = sha256::hash(data, size_of_data_to_hash);
      digest = sha256::hash(digest);
      memcpy(data + size_of_data_to_hash, (char*)&digest, size_of_hash_bytes);
      return to_base58(data, sizeof(data), yield);
   }

   template<typename Data>
   Data from_wif( const string& wif_key )
   {
      auto wif_bytes = from_base58(wif_key);
      FC_ASSERT(wif_bytes.size() >= 5);
      auto key_bytes = vector<char>(wif_bytes.begin() + 1, wif_bytes.end() - 4);
      fc::sha256 check = fc::sha256::hash(wif_bytes.data(), wif_bytes.size() - 4);
      fc::sha256 check2 = fc::sha256::hash(check);

      FC_ASSERT(memcmp( (char*)&check, wif_bytes.data() + wif_bytes.size() - 4, 4 ) == 0 ||
                memcmp( (char*)&check2, wif_bytes.data() + wif_bytes.size() - 4, 4 ) == 0 );

      return Data(fc::variant(key_bytes).as<typename Data::data_type>());
   }

   template<typename Key>
   static private_key::storage_type parse_pq_private_key(const string& text, const char* prefix,
                                                         const char* type, size_t key_size)
   {
      const auto offset = const_strlen(prefix);
      FC_ASSERT(text.size() > offset && text.size() <= offset + (key_size + sizeof(uint32_t)) * 138 / 100 + 1,
                "Invalid private key length");
      FC_ASSERT(text.find_first_not_of(pq_base58_chars, offset) == string::npos, "Invalid private key text");
      auto data_str = text.substr(offset);
      auto clear_text = fc::make_scoped_exit([&]() { OPENSSL_cleanse(data_str.data(), data_str.size()); });
      auto bin = fc::from_base58(data_str);
      auto clear_binary = fc::make_scoped_exit([&]() { OPENSSL_cleanse(bin.data(), bin.size()); });
      FC_ASSERT(bin.size() == key_size + sizeof(uint32_t), "Invalid private key length");
      checksummed_data<Key> wrapped;
      fc::datastream<const char*> unpacker(bin.data(), bin.size());
      fc::raw::unpack(unpacker, wrapped);
      FC_ASSERT(decltype(wrapped)::calculate_checksum(wrapped.data, type) == wrapped.check, "Invalid private key checksum");
      return private_key::storage_type(std::move(wrapped.data));
   }

   static private_key::storage_type priv_parse_base58(const string& base58str)
   { try {
      if(base58str.starts_with(mldsa87::private_key_prefix))
         return parse_pq_private_key<mldsa87::private_key>(base58str, mldsa87::private_key_prefix,
                                                           mldsa87::type_prefix, mldsa87::private_key_seed_size);
      if(base58str.starts_with(falcon1024::private_key_prefix))
         return parse_pq_private_key<falcon1024::private_key>(base58str, falcon1024::private_key_prefix,
                                                             falcon1024::type_prefix, falcon1024::private_key_size);
      if(base58str.starts_with(mldsa65::private_key_prefix))
         return parse_pq_private_key<mldsa65::private_key>(base58str, mldsa65::private_key_prefix,
                                                           mldsa65::type_prefix, mldsa65::private_key_seed_size);
      if(base58str.starts_with(falcon512::private_key_prefix))
         return parse_pq_private_key<falcon512::private_key>(base58str, falcon512::private_key_prefix,
                                                            falcon512::type_prefix, falcon512::private_key_size);

      const auto pivot = base58str.find('_');

      if (pivot == std::string::npos) {
         // wif import
         using default_type = std::variant_alternative_t<0, private_key::storage_type>;
         return private_key::storage_type(from_wif<default_type>(base58str));
      } else {
         constexpr auto prefix = config::private_key_base_prefix;
         const auto prefix_str = base58str.substr(0, pivot);
         FC_ASSERT(prefix == prefix_str, "Private Key has invalid prefix");

         auto data_str = base58str.substr(pivot + 1);
         FC_ASSERT(!data_str.empty(), "Private Key has no data");
         return base58_str_parser<private_key::storage_type, config::private_key_prefix>::apply(data_str);
      }
   } catch(const fc::exception&) {
      // Decoder exceptions may contain the supplied secret, so discard their context.
      FC_THROW_EXCEPTION(parse_error_exception, "Invalid private key");
   } }

   private_key::private_key(const std::string& base58str)
   :_storage(priv_parse_base58(base58str))
   {}

   template<typename Key>
   static string pq_private_key_to_string(const Key& key, const char* prefix, const char* type, const fc::yield_function_t& yield)
   {
      checksummed_data<Key> wrapped;
      wrapped.data = key;
      wrapped.check = decltype(wrapped)::calculate_checksum(wrapped.data, type);
      auto packed = fc::raw::pack(wrapped);
      auto cleanup = fc::make_scoped_exit([&]() { OPENSSL_cleanse(packed.data(), packed.size()); });
      auto data_str = to_base58(packed, yield);
      auto clear_text = fc::make_scoped_exit([&]() { OPENSSL_cleanse(data_str.data(), data_str.size()); });
      return std::string(prefix) + data_str;
   }

   std::string private_key::to_string(const fc::yield_function_t& yield) const
   {
      auto which = _storage.index();

      if (which == 0) {
         using default_type = std::variant_alternative_t<0, private_key::storage_type>;
         return to_wif(std::template get<default_type>(_storage), yield);
      }

      if (which == mldsa87::private_key_type_index)
         return pq_private_key_to_string(std::get<mldsa87::private_key>(_storage), mldsa87::private_key_prefix,
                                         mldsa87::type_prefix, yield);
      if (which == falcon1024::private_key_type_index)
         return pq_private_key_to_string(std::get<falcon1024::private_key>(_storage), falcon1024::private_key_prefix,
                                         falcon1024::type_prefix, yield);
      if (which == mldsa65::private_key_type_index)
         return pq_private_key_to_string(std::get<mldsa65::private_key>(_storage), mldsa65::private_key_prefix,
                                         mldsa65::type_prefix, yield);
      if (which == falcon512::private_key_type_index)
         return pq_private_key_to_string(std::get<falcon512::private_key>(_storage), falcon512::private_key_prefix,
                                         falcon512::type_prefix, yield);

      auto data_str = std::visit(base58str_visitor<storage_type, config::private_key_prefix>(yield), _storage);
      return std::string(config::private_key_base_prefix) + "_" + data_str;
   }

   bool operator==( const private_key& p1, const private_key& p2 ) {
      return eq_comparator<private_key::storage_type>::apply(p1._storage, p2._storage);
   }

   bool operator<( const private_key& p1, const private_key& p2 )
   {
      return less_comparator<private_key::storage_type>::apply(p1._storage, p2._storage);
   }
} } // fc::crypto

namespace fc
{
   void to_variant(const fc::crypto::private_key& var, variant& vo, const fc::yield_function_t& yield)
   {
      vo = var.to_string(yield);
   }

   void from_variant(const variant& var, fc::crypto::private_key& vo)
   {
      vo = fc::crypto::private_key(var.as_string());
   }

} // fc
