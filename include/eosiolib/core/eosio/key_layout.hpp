/**
 *  @file
 *  @copyright defined in cdt/LICENSE
 */
#pragma once

/**
 *  Which chain's key types eosio::public_key and eosio::signature hold. The types after WebAuthn differ between
 *  chains, so a contract built for one must not be deployed on the other. build.sh writes this file for the toolchain
 *  it makes, together with a libeosio.a built with the same value; do not change one without the other.
 *
 *    0  AntelopeIO Spring with the post-quantum prototype: the post-quantum types are 3 to 11
 *    1  alcor-chain with the post-quantum prototype: EM is 3 and ED is 4, the post-quantum types are 5 to 13
 */
#define CDT_KEY_LAYOUT_ALCOR 0
