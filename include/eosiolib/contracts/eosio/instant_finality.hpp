#pragma once

#include "../../capi/eosio/types.h"
#include "../../core/eosio/crypto_bls_ext.hpp"
#include "../../core/eosio/crypto_pq.hpp"

#include <optional>
#include <string>
#include <vector>

/**
 * @defgroup instant_finality Instant_finality
 * @ingroup instant_finality
 * @ingroup contracts
 * @brief Defines C++ Instant Finality API
 */

namespace eosio {
    namespace internal_use_do_not_use {
        extern "C" {
            __attribute__((eosio_wasm_import))
            void set_finalizers( uint64_t packed_finalizer_format, const char* data, uint32_t len );
        } // extern "C"
    } //internal_use_do_not_use

    struct finalizer_authority {
        std::string           description;
        uint64_t              weight = 0;    // weight that this finalizer's vote has for meeting threshold
        std::vector<char>     public_key;    // Affine little endian non-montgomery g1

        EOSLIB_SERIALIZE(finalizer_authority, (description)(weight)(public_key));
    };
    struct finalizer_policy {
        uint64_t                          threshold = 0;
        std::vector<finalizer_authority>  finalizers;

        EOSLIB_SERIALIZE(finalizer_policy, (threshold)(finalizers));
    };

/**
 * Submits a finalizer policy change to Instant Finality
 *
 * @param finalizer_policy - finalizer policy to be set
 */
    inline void set_finalizers( const finalizer_policy& finalizer_policy ) {
        for (const auto& finalizer : finalizer_policy.finalizers)
            eosio::check(finalizer.public_key.size() == sizeof(bls_g1), "public key has a wrong size" );
        auto packed = eosio::pack(finalizer_policy);
        // format 0: BLS keys only
        internal_use_do_not_use::set_finalizers(0, packed.data(), packed.size());
    }

/**
 * Post-quantum finalizer keys, for hosts with the protocol feature PQ_FINALIZER_KEYS. A policy that names them requires
 * a post-quantum signature next to the BLS signature in every vote. Finalizer key types have their own numbers, not
 * those of eosio::public_key, and the key is whole, not its hash.
 */
    enum class pq_finalizer_key_type : uint8_t {
        fndsa512 = 0, fndsa1024 = 1, mldsa65 = 2, /* 3 is unused */ mldsa44 = 4, mldsa87 = 5, mayo1 = 6, mayo2 = 7
    };

/**
 * @return the finalizer key type of a post-quantum account key type; no value for SLH-DSA, which is too slow to vote
 */
    inline std::optional<pq_finalizer_key_type> to_finalizer_key_type( pq_key_type t ) {
        switch( t ) {
            case pq_key_type::mldsa65:    return pq_finalizer_key_type::mldsa65;
            case pq_key_type::fndsa512:   return pq_finalizer_key_type::fndsa512;
            case pq_key_type::fndsa1024:  return pq_finalizer_key_type::fndsa1024;
            case pq_key_type::mldsa44:    return pq_finalizer_key_type::mldsa44;
            case pq_key_type::mldsa87:    return pq_finalizer_key_type::mldsa87;
            case pq_key_type::mayo1:      return pq_finalizer_key_type::mayo1;
            case pq_key_type::mayo2:      return pq_finalizer_key_type::mayo2;
            case pq_key_type::slhdsa128s: break;
        }
        return {};
    }

    struct pq_finalizer_public_key {
        uint8_t               type = 0;      // pq_finalizer_key_type
        std::vector<char>     data;          // the whole public key

        friend bool operator == ( const pq_finalizer_public_key& a, const pq_finalizer_public_key& b ) {
            return a.type == b.type && a.data == b.data;
        }
        friend bool operator != ( const pq_finalizer_public_key& a, const pq_finalizer_public_key& b ) { return !(a == b); }

        EOSLIB_SERIALIZE(pq_finalizer_public_key, (type)(data));
    };
    struct finalizer_authority_v1 {
        std::string              description;
        uint64_t                 weight = 0;
        std::vector<char>        public_key;    // BLS, as in finalizer_authority
        pq_finalizer_public_key  pq_public_key;

        EOSLIB_SERIALIZE(finalizer_authority_v1, (description)(weight)(public_key)(pq_public_key));
    };
    struct finalizer_policy_v1 {
        uint64_t                             threshold = 0;
        std::vector<finalizer_authority_v1>  finalizers;

        EOSLIB_SERIALIZE(finalizer_policy_v1, (threshold)(finalizers));
    };

/**
 * Submits a finalizer policy with a post-quantum key for every finalizer. The host refuses the policy if the protocol
 * feature of a key type is not active, if a post-quantum key appears twice, or if a BLS key that is in the active, the
 * pending or a proposed policy comes with another post-quantum key than it has there.
 *
 * @param finalizer_policy - finalizer policy to be set
 */
    inline void set_finalizers( const finalizer_policy_v1& finalizer_policy ) {
        for (const auto& finalizer : finalizer_policy.finalizers)
            eosio::check(finalizer.public_key.size() == sizeof(bls_g1), "public key has a wrong size" );
        auto packed = eosio::pack(finalizer_policy);
        internal_use_do_not_use::set_finalizers(1, packed.data(), packed.size());
    }

} //eosio
