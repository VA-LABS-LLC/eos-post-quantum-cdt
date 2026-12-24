/**
 *  @file
 *  @copyright defined in cdt/LICENSE
 *
 *  eosio::recover_key and eosio::assert_recover_key for the key types of key_layout.hpp, and the hash functions of the
 *  stock crypto.cpp, whose place in libeosio.a this object takes.
 */
#include "core/eosio/crypto.hpp"
#include "core/eosio/datastream.hpp"

extern "C" {
   struct __attribute__((aligned (16))) capi_checksum160 { uint8_t hash[20]; };
   struct __attribute__((aligned (16))) capi_checksum256 { uint8_t hash[32]; };
   struct __attribute__((aligned (16))) capi_checksum512 { uint8_t hash[64]; };

   __attribute__((eosio_wasm_import))
   void assert_sha256( const char* data, uint32_t length, const capi_checksum256* hash );
   __attribute__((eosio_wasm_import))
   void assert_sha1( const char* data, uint32_t length, const capi_checksum160* hash );
   __attribute__((eosio_wasm_import))
   void assert_sha512( const char* data, uint32_t length, const capi_checksum512* hash );
   __attribute__((eosio_wasm_import))
   void assert_ripemd160( const char* data, uint32_t length, const capi_checksum160* hash );
   __attribute__((eosio_wasm_import))
   void sha256( const char* data, uint32_t length, capi_checksum256* hash );
   __attribute__((eosio_wasm_import))
   void sha1( const char* data, uint32_t length, capi_checksum160* hash );
   __attribute__((eosio_wasm_import))
   void sha512( const char* data, uint32_t length, capi_checksum512* hash );
   __attribute__((eosio_wasm_import))
   void ripemd160( const char* data, uint32_t length, capi_checksum160* hash );
   __attribute__((eosio_wasm_import))
   int recover_key( const capi_checksum256* digest, const char* sig, size_t siglen, char* pub, size_t publen );
   __attribute__((eosio_wasm_import))
   void assert_recover_key( const capi_checksum256* digest, const char* sig, size_t siglen, const char* pub, size_t publen );
}

namespace eosio {

   void assert_sha256( const char* data, uint32_t length, const checksum256& hash ) {
      auto hash_data = hash.extract_as_byte_array();
      ::assert_sha256( data, length, reinterpret_cast<const capi_checksum256*>(hash_data.data()) );
   }

   void assert_sha1( const char* data, uint32_t length, const checksum160& hash ) {
      auto hash_data = hash.extract_as_byte_array();
      ::assert_sha1( data, length, reinterpret_cast<const capi_checksum160*>(hash_data.data()) );
   }

   void assert_sha512( const char* data, uint32_t length, const checksum512& hash ) {
      auto hash_data = hash.extract_as_byte_array();
      ::assert_sha512( data, length, reinterpret_cast<const capi_checksum512*>(hash_data.data()) );
   }

   void assert_ripemd160( const char* data, uint32_t length, const checksum160& hash ) {
      auto hash_data = hash.extract_as_byte_array();
      ::assert_ripemd160( data, length, reinterpret_cast<const capi_checksum160*>(hash_data.data()) );
   }

   checksum256 sha256( const char* data, uint32_t length ) {
      capi_checksum256 hash;
      ::sha256( data, length, &hash );
      return {hash.hash};
   }

   checksum160 sha1( const char* data, uint32_t length ) {
      capi_checksum160 hash;
      ::sha1( data, length, &hash );
      return {hash.hash};
   }

   checksum512 sha512( const char* data, uint32_t length ) {
      capi_checksum512 hash;
      ::sha512( data, length, &hash );
      return {hash.hash};
   }

   checksum160 ripemd160( const char* data, uint32_t length ) {
      capi_checksum160 hash;
      ::ripemd160( data, length, &hash );
      return {hash.hash};
   }

   public_key recover_key( const checksum256& digest, const signature& sig ) {
      auto digest_data = digest.extract_as_byte_array();
      auto sig_data    = pack(sig);

      // enough for every type but a WebAuthn key with a long relying party id
      char   small[256];
      size_t size = ::recover_key( reinterpret_cast<const capi_checksum256*>(digest_data.data()),
                                   sig_data.data(), sig_data.size(), small, sizeof(small) );
      if( size <= sizeof(small) )
         return unpack<public_key>( small, size );

      std::vector<char> large( size );
      ::recover_key( reinterpret_cast<const capi_checksum256*>(digest_data.data()),
                     sig_data.data(), sig_data.size(), large.data(), large.size() );
      return unpack<public_key>( large );
   }

   void assert_recover_key( const checksum256& digest, const signature& sig, const public_key& pubkey ) {
      auto digest_data = digest.extract_as_byte_array();
      auto sig_data    = pack(sig);
      auto key_data    = pack(pubkey);
      ::assert_recover_key( reinterpret_cast<const capi_checksum256*>(digest_data.data()),
                            sig_data.data(), sig_data.size(), key_data.data(), key_data.size() );
   }
}
