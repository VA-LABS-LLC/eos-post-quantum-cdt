# CDT 4.1.1 with post-quantum keys (prototype)

> [!WARNING]
> **Prototype for testing and discussion. It has had no external audit. Do not use it on a main network or with real
> assets.** Interfaces, key formats and feature digests can change. FN-DSA here follows a pre-standard version, and MAYO
> is a candidate, not a standard. Not affiliated with or endorsed by the upstream projects.
>
> **测试版，没有经过外部审计。不能用于主网，也不能用于真实资产。**

Repositories of this prototype:
[node (Spring and Alcor)](https://github.com/VA-LABS-LLC/eos-post-quantum-spring) ·
[system contracts](https://github.com/VA-LABS-LLC/eos-post-quantum-system-contracts) ·
[CDT headers](https://github.com/VA-LABS-LLC/eos-post-quantum-cdt) ·
[abieos](https://github.com/VA-LABS-LLC/eos-post-quantum-abieos) ·
[wallet](https://github.com/VA-LABS-LLC/eos-post-quantum-wallet)

Headers and one library source to lay over a stock CDT 4.1.1. The compiler itself does not change.

    build.sh <stock CDT root> <output root> <spring|alcor>

- `public_key` and `signature` gain eight post-quantum types: ML-DSA-65, SLH-DSA-SHA2-128s, FN-DSA-512, FN-DSA-1024,
  ML-DSA-44, ML-DSA-87, MAYO-1, MAYO-2. The ABI type names stay the same.
- Spring numbers them from 3, Alcor from 5 (its own EM and ED types are 3 and 4). Contracts are not interchangeable.
- `fndsa_verify` (Falcon verification inside a contract), `set_finalizers` format 1 (a post-quantum key per finalizer).
- In `libeosio.a`, the functions that handle keys are replaced, because the stock ones are compiled with the old types:
  `crypto.cpp` (`recover_key`, `assert_recover_key`) and `producer_keys.cpp` (`block_signing_authority_v0::is_valid`,
  `set_proposed_producers`).
- Not covered: the libraries for native unit tests (`libnative_eosio.a`) still have the old types.

The first commit holds the stock files, so `git diff` against it shows every change.
