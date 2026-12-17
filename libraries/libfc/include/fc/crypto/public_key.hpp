#pragma once
#include <fc/crypto/elliptic.hpp>
#include <fc/crypto/elliptic_r1.hpp>
#include <fc/crypto/elliptic_webauthn.hpp>
#include <fc/crypto/falcon1024.hpp>
#include <fc/crypto/falcon512.hpp>
#include <fc/crypto/key_id.hpp>
#include <fc/crypto/mldsa65.hpp>
#include <fc/crypto/mldsa87.hpp>
#include <fc/crypto/signature.hpp>
#include <fc/reflect/reflect.hpp>
#include <fc/reflect/variant.hpp>
#include <fc/static_variant.hpp>

namespace fc { namespace crypto {
   namespace config {
      constexpr const char* public_key_legacy_prefix = "EOS";
      constexpr const char* public_key_base_prefix = "PUB";
      constexpr const char* public_key_prefix[] = {
         "K1",
         "R1",
         "WA",
         mldsa87::type_prefix,
         falcon1024::type_prefix,
         mldsa65::type_prefix,
         falcon512::type_prefix,
         "MLDSA87ID",
         "FALCON1024ID",
         "MLDSA65ID",
         "FALCON512ID"
      };
   };

   using mldsa87_id = key_id<mldsa87::type_index>;
   using falcon1024_id = key_id<falcon1024::type_index>;
   using mldsa65_id = key_id<mldsa65::type_index>;
   using falcon512_id = key_id<falcon512::type_index>;

   constexpr bool is_pq_key(size_t type) {
      return type == mldsa87::type_index || type == falcon1024::type_index ||
             type == mldsa65::type_index || type == falcon512::type_index;
   }

   key_hash default_key_hash(size_t type);
   bool is_key_hash_allowed(size_t type, key_hash hash);

   class public_key
   {
      public:
         using storage_type = std::variant<ecc::public_key_shim, r1::public_key_shim, webauthn::public_key,
                                           mldsa87::public_key, falcon1024::public_key, mldsa65::public_key, falcon512::public_key,
                                           mldsa87_id, falcon1024_id, mldsa65_id, falcon512_id>;

         public_key() = default;
         public_key( public_key&& ) = default;
         public_key( const public_key& ) = default;
         public_key& operator= (const public_key& ) = default;

         public_key( const signature& c, const sha256& digest, bool check_canonical = true );
         static public_key recover_with_context( const signature& c, const sha256& digest,
                                                 std::span<const uint8_t> context );

         public_key( storage_type&& other_storage )
            :_storage(std::move(other_storage))
         {}

         bool valid()const;

         size_t which()const;

         bool is_key_id() const;
         size_t key_type() const;
         key_hash id_hash() const;
         public_key to_key_id() const;
         public_key to_key_id(key_hash hash) const;

         // serialize to/from string
         explicit public_key(const std::string& base58str);
         std::string to_string(const fc::yield_function_t& yield) const;

         storage_type _storage;

      private:
         friend std::ostream& operator<<(std::ostream& s, const public_key& k);
         friend bool operator==( const public_key& p1, const public_key& p2);
         friend bool operator!=( const public_key& p1, const public_key& p2);
         friend bool operator<( const public_key& p1, const public_key& p2);
         friend struct reflector<public_key>;
         friend class private_key;
   }; // public_key

} }  // fc::crypto

namespace fc {
   void to_variant(const crypto::public_key& var, variant& vo, const fc::yield_function_t& yield = fc::yield_function_t());

   void from_variant(const variant& var, crypto::public_key& vo);
} // namespace fc

FC_REFLECT(fc::crypto::public_key, (_storage) )
