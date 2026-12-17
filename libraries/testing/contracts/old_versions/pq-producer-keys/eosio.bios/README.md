# BIOS for independent PQ producer activation tests

This fixture uses the unchanged BIOS sources from Spring commit
`6f6f66de3f64c0c8d44f05ffedc0378d4f3fee80`, rebuilt with the CDT 4.1.0
PQ public-key/signature types and rebuilt eosio library on `yarkin/pq-consensus`.
It can decode ML-DSA-87 producer keys without importing the PQ finalizer PoP
intrinsic. Tests can therefore exercise `MLDSA87_BLOCK_SIGNATURES` independently
of `MLDSA87_FINALITY` through the actual `setprods` action.

The original, unchanged BLS bootstrap artifacts remain in `../../pq-migration/eosio.bios`.
This fixture does not add a production governance contract.

To reproduce, extract `libraries/testing/contracts/eosio.bios/eosio.bios.cpp`
and `eosio.bios.hpp` from that commit into one temporary directory. With the
rebuilt local CDT libraries, run:

```sh
~/code/antelope_repos/cdt/build/bin/cdt-cpp \
  -abigen -contract eosio.bios -std=c++2a \
  -I ~/code/antelope_repos/cdt/libraries/eosiolib/contracts \
  -I ~/code/antelope_repos/cdt/libraries/eosiolib/core \
  -I ~/code/antelope_repos/cdt/libraries/eosiolib/capi \
  -o eosio.bios.wasm eosio.bios.cpp
```

SHA-256:

- `eosio.bios.wasm`: `c8d82fdd7c8ab5e0f6082e9368d06013f8000416a8fcbe66399c84e839e783f0`
- `eosio.bios.abi`: `23f5cdf71c9d35ccd9f3269a2ce3bead4735f5d4f97ae26e3137a5bb9adb18aa`
