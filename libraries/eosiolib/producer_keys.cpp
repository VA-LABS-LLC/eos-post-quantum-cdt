/**
 *  @file
 *  @copyright defined in cdt/LICENSE
 *
 *  The functions of the stock eosiolib.cpp that handle public keys, for the key types of key_layout.hpp. build.sh renames
 *  the stock ones, so that they cannot be linked.
 */
#include "contracts/eosio/privileged.hpp"
#include "contracts/eosio/producer_schedule.hpp"

#include <limits>
#include <set>

extern "C" {
   __attribute__((eosio_wasm_import))
   int64_t set_proposed_producers( char* producer_data, uint32_t producer_data_size );
}

namespace eosio {

   std::optional<uint64_t> set_proposed_producers( const std::vector<producer_key>& prods ) {
      auto packed_prods = eosio::pack( prods );
      const int64_t ret = ::set_proposed_producers( packed_prods.data(), packed_prods.size() );
      if( ret >= 0 )
         return static_cast<uint64_t>(ret);
      return {};
   }

   bool block_signing_authority_v0::is_valid() const {
      uint32_t             sum_weights = 0;
      std::set<public_key> unique_keys;
      for( const auto& kw : keys ) {
         if( std::numeric_limits<uint32_t>::max() - sum_weights <= kw.weight )
            sum_weights = std::numeric_limits<uint32_t>::max();
         else
            sum_weights += kw.weight;
         unique_keys.insert( kw.key );
      }
      return threshold != 0                    // a threshold of 0 would need no signature at all
          && keys.size() == unique_keys.size() // no duplicate keys
          && sum_weights >= threshold;         // can be satisfied
   }

} // namespace eosio
