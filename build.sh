#!/usr/bin/env bash
# build.sh <stock CDT 4.1.1 root> <output root> <spring|alcor>
# Makes a CDT with the post-quantum key types for one chain: a copy of the stock toolchain, the headers of this
# repository over it, and libeosio.a with the code that handles keys compiled against them. The compiler itself does not change.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
stock=$1; out=$2; chain=$3
case $chain in spring) alcor=0 ;; alcor) alcor=1 ;; *) echo "chain must be spring or alcor" >&2; exit 1 ;; esac
[ -x "$stock/bin/cdt-cpp" ] || { echo "no CDT in $stock" >&2; exit 1; }
[ ! -e "$out" ] || { echo "$out exists" >&2; exit 1; }
cp -a "$stock" "$out"
cp -R "$here/include/eosiolib" "$out/include/"
sed -i "s/^#define CDT_KEY_LAYOUT_ALCOR .*/#define CDT_KEY_LAYOUT_ALCOR $alcor/" "$out/include/eosiolib/core/eosio/key_layout.hpp"
grep -q "^#define CDT_KEY_LAYOUT_ALCOR $alcor\$" "$out/include/eosiolib/core/eosio/key_layout.hpp"
work=$(mktemp -d)
ar="$out/bin/llvm-ar"; lib="$out/lib/libeosio.a"
for f in crypto producer_keys; do
   "$out/bin/cdt-cpp" -O3 -c "$here/libraries/eosiolib/$f.cpp" -I "$out/include/eosiolib" -o "$work/$f.cpp.obj"
done
# eosiolib.cpp.obj was compiled with the old key types. Nothing in it that touches a key may be linked: not the two functions
# that producer_keys.cpp replaces, nor the inline functions and templates they use, which have the same names as those of
# a contract. So the structs with a key in them get another name, of the same length, in that object.
(cd "$work" && "$ar" x "$lib" eosiolib.cpp.obj)
LC_ALL=C sed -i 's/12producer_key/12producer_kez/g; s/10key_weight/10key_weighx/g; s/26block_signing_authority_v0/26block_signing_authority_vO/g' "$work/eosiolib.cpp.obj"
[ "$(grep -a -c 26block_signing_authority_vO8is_validEv "$work/eosiolib.cpp.obj")" -gt 0 ] || { echo "unexpected eosiolib.cpp.obj" >&2; exit 1; }
"$ar" d "$lib" crypto.cpp.obj eosiolib.cpp.obj
"$ar" rcs "$lib" "$work/crypto.cpp.obj" "$work/producer_keys.cpp.obj" "$work/eosiolib.cpp.obj"
"$ar" t "$lib"
