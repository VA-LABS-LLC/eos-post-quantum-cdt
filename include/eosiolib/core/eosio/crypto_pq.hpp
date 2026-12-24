/**
 *  @file
 *  @copyright defined in cdt/LICENSE
 */
#pragma once

#include "check.hpp"
#include "key_layout.hpp"
#include "serialize.hpp"

#include <array>
#include <cstdint>
#include <cstring>
#include <vector>

namespace eosio {

   /**
    *  The post-quantum key types, in the order the chain numbers them.
    *
    *  mldsa65 and slhdsa128s need the protocol feature PQ_KEYS, fndsa512 and fndsa1024 PQ_FNDSA_PRESTANDARD, mldsa44
    *  PQ_MLDSA44, mldsa87 PQ_MLDSA87. mayo1 and mayo2 (PQ_CANDIDATES) are for measurement only.
    *
    *  @ingroup public_key
    */
   enum class pq_key_type : uint8_t {
      mldsa65, slhdsa128s, fndsa512, fndsa1024, mldsa44, mldsa87, mayo1, mayo2
   };
   inline constexpr size_t pq_key_type_count = 8;

   /// Index of the first post-quantum type in eosio::public_key and eosio::signature
   inline constexpr size_t first_pq_key_index = CDT_KEY_LAYOUT_ALCOR ? 5 : 3;

   /// Size of the whole public key, which a signature carries and a finalizer registers
   constexpr size_t pq_public_key_size( pq_key_type t ) {
      constexpr size_t sizes[pq_key_type_count] = { 1952, 32, 897, 1793, 1312, 2592, 1456, 2928 };
      return sizes[static_cast<size_t>(t)];
   }

   /// Size of the raw signature, without the public key
   constexpr size_t pq_signature_size( pq_key_type t ) {
      constexpr size_t sizes[pq_key_type_count] = { 3309, 7856, 666, 1280, 2420, 4627, 464, 239 };
      return sizes[static_cast<size_t>(t)];
   }

   /**
    *  A post-quantum public key as accounts and producers hold it: 32 bytes, the SHA-256 of the whole public key
    *  (SLH-DSA-SHA2-128s: the key itself, which is 32 bytes).
    *
    *  @ingroup public_key
    */
   template<pq_key_type T>
   struct pq_public_key {
      static constexpr pq_key_type type = T;

      std::array<char, 32> key_id{};

      /// @cond OPERATORS
      friend bool operator == ( const pq_public_key& a, const pq_public_key& b ) { return a.key_id == b.key_id; }
      friend bool operator != ( const pq_public_key& a, const pq_public_key& b ) { return a.key_id != b.key_id; }
      friend bool operator <  ( const pq_public_key& a, const pq_public_key& b ) { return a.key_id <  b.key_id; }
      friend bool operator <= ( const pq_public_key& a, const pq_public_key& b ) { return a.key_id <= b.key_id; }
      friend bool operator >  ( const pq_public_key& a, const pq_public_key& b ) { return a.key_id >  b.key_id; }
      friend bool operator >= ( const pq_public_key& a, const pq_public_key& b ) { return a.key_id >= b.key_id; }
      /// @endcond
   };

   /**
    *  A post-quantum signature: the whole public key followed by the raw signature, on the heap. It can be larger than
    *  a contract's stack (8 KB).
    *
    *  @ingroup signature
    */
   template<pq_key_type T>
   struct pq_signature {
      static constexpr pq_key_type type = T;
      static constexpr size_t      key_size = pq_public_key_size(T);
      static constexpr size_t      size     = key_size + pq_signature_size(T);

      std::vector<char> data; ///< public key, then signature: `size` bytes

      /// The whole public key the signature carries. The chain checks the signature against this key.
      std::vector<char> carried_key()const {
         check( data.size() == size, "post-quantum signature has a wrong size" );
         return { data.begin(), data.begin() + key_size };
      }

      /// @cond OPERATORS
      friend bool operator == ( const pq_signature& a, const pq_signature& b ) { return a.data == b.data; }
      friend bool operator != ( const pq_signature& a, const pq_signature& b ) { return a.data != b.data; }
      /// @endcond
   };

   /// @cond IMPLEMENTATIONS
   template<typename T>
   std::vector<char> carried_key_of( const T& ) { return {}; }
   template<pq_key_type T>
   std::vector<char> carried_key_of( const pq_signature<T>& s ) { return s.carried_key(); }
   /// @endcond

   using mldsa65_public_key    = pq_public_key<pq_key_type::mldsa65>;
   using slhdsa128s_public_key = pq_public_key<pq_key_type::slhdsa128s>;
   using fndsa512_public_key   = pq_public_key<pq_key_type::fndsa512>;
   using fndsa1024_public_key  = pq_public_key<pq_key_type::fndsa1024>;
   using mldsa44_public_key    = pq_public_key<pq_key_type::mldsa44>;
   using mldsa87_public_key    = pq_public_key<pq_key_type::mldsa87>;
   using mayo1_public_key      = pq_public_key<pq_key_type::mayo1>;
   using mayo2_public_key      = pq_public_key<pq_key_type::mayo2>;

   using mldsa65_signature     = pq_signature<pq_key_type::mldsa65>;
   using slhdsa128s_signature  = pq_signature<pq_key_type::slhdsa128s>;
   using fndsa512_signature    = pq_signature<pq_key_type::fndsa512>;
   using fndsa1024_signature   = pq_signature<pq_key_type::fndsa1024>;
   using mldsa44_signature     = pq_signature<pq_key_type::mldsa44>;
   using mldsa87_signature     = pq_signature<pq_key_type::mldsa87>;
   using mayo1_signature       = pq_signature<pq_key_type::mayo1>;
   using mayo2_signature       = pq_signature<pq_key_type::mayo2>;

#if CDT_KEY_LAYOUT_ALCOR
   /// alcor-chain EM (secp256k1 over an Ethereum signed message) and ED (ed25519) keys and signatures, opaque bytes here
   template<typename Tag, size_t N>
   struct alcor_bytes {
      std::array<char, N> data{};

      /// @cond OPERATORS
      friend bool operator == ( const alcor_bytes& a, const alcor_bytes& b ) { return a.data == b.data; }
      friend bool operator != ( const alcor_bytes& a, const alcor_bytes& b ) { return a.data != b.data; }
      friend bool operator <  ( const alcor_bytes& a, const alcor_bytes& b ) { return a.data <  b.data; }
      friend bool operator <= ( const alcor_bytes& a, const alcor_bytes& b ) { return a.data <= b.data; }
      friend bool operator >  ( const alcor_bytes& a, const alcor_bytes& b ) { return a.data >  b.data; }
      friend bool operator >= ( const alcor_bytes& a, const alcor_bytes& b ) { return a.data >= b.data; }
      /// @endcond
   };
   struct em_tag {};
   struct ed_tag {};
   using em_public_key = alcor_bytes<em_tag, 33>;
   using em_signature  = alcor_bytes<em_tag, 65>;
   using ed_public_key = alcor_bytes<ed_tag, 32>;
   using ed_signature  = alcor_bytes<ed_tag, 96>; ///< public key (32 bytes), then signature (64 bytes)

   template<typename DataStream, typename Tag, size_t N>
   inline DataStream& operator<<( DataStream& ds, const alcor_bytes<Tag, N>& v ) { ds.write( v.data.data(), N ); return ds; }
   template<typename DataStream, typename Tag, size_t N>
   inline DataStream& operator>>( DataStream& ds, alcor_bytes<Tag, N>& v ) { ds.read( v.data.data(), N ); return ds; }
#endif

   /// @cond IMPLEMENTATIONS

   template<typename DataStream, pq_key_type T>
   inline DataStream& operator<<( DataStream& ds, const pq_public_key<T>& k ) {
      ds.write( k.key_id.data(), k.key_id.size() );
      return ds;
   }

   template<typename DataStream, pq_key_type T>
   inline DataStream& operator>>( DataStream& ds, pq_public_key<T>& k ) {
      ds.read( k.key_id.data(), k.key_id.size() );
      return ds;
   }

   template<typename DataStream, pq_key_type T>
   inline DataStream& operator<<( DataStream& ds, const pq_signature<T>& s ) {
      check( s.data.size() == pq_signature<T>::size, "post-quantum signature has a wrong size" );
      ds.write( s.data.data(), s.data.size() );
      return ds;
   }

   template<typename DataStream, pq_key_type T>
   inline DataStream& operator>>( DataStream& ds, pq_signature<T>& s ) {
      check( ds.remaining() >= pq_signature<T>::size, "post-quantum signature is cut short" );
      s.data.resize( pq_signature<T>::size );
      ds.read( s.data.data(), s.data.size() );
      return ds;
   }

   /// @endcond
}
