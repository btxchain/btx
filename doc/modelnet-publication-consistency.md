# Model publication consistency

PR 1442 on `release-0.34.19`. This page is the publication rule only. The import-staging sweep (PR 1443) and the store quota-word lock (PR 1445) are separate and are not part of this rule.

`hostmodel` and `executemodelimport` publish through `ImportPath`. That function used to demand-seed the new catalog entry and store that bit in the same `catalog.json` rename that adds the entry. After `removemodel`, importing the same files again did that while a local release still held the plaintext back. `GET /btx-model/2/manifests/<model_id>` then answered 200, `ext/free/grant` could issue a grant (it checks the seed bit, not the release), and `RefreshLocalPex` listed the model. Piece bytes stayed withheld because `/transfers/` and `/files/` call `PlaintextServeAllowed`.

Unseeding after `ImportPath` returns is not the fix. A `GET` in that gap still sees a demand seed, and a crash between the two catalog writes leaves `seeded: true` in `catalog.json`.

## Atomic rule

`ImportMayDemandSeed` is `PlaintextServeAllowed`. `ImportAndPublish` and `ExecuteImport` pass it into `ImportPath`. The predicate runs before the catalog lock, because it reads the catalog. `ImportPath` then applies that one bool inside the catalog write it already uses: `catalog.json.tmp`, `fsync`, and `rename` over `catalog.json` (`PersistLocked`). If the plaintext is held back, that rename stores `seeded: false`. It does not store a demand seed and delete it later.

A crash or restart reloads that file. There is no second catalog format and no later unseed for this decision. A reader, including one invoked after the rename and after the catalog lock is released, sees the bit that rename stored.

`PlaintextServeAllowed` is unchanged. Held-back plaintext is not downloadable. `/transfers/` and `/files/` still call it and still refuse the bytes. A distinct ciphertext object may still demand-seed. Empty allowlists and ordinary validation are unchanged. This is local publication state, not consensus.

While the entry is unseeded, manifest `GET` is 404, a free grant is not issued, and PEX listing skips it. Forcing the seed bit with `ModelCatalog::Seed` still does not serve the plaintext.

## Verify on Linux

These cases are in `src/test/modelnet_authz_tests.cpp`:

- `hostmodel_does_not_reseed_a_held_back_release`
- `executemodelimport_does_not_reseed_a_held_back_release`
- `held_back_reimport_is_invisible_to_a_concurrent_reader`
- `held_back_reimport_stays_unseeded_after_restart`
- `held_back_reimport_plaintext_stays_unserved`

## Checksums

`sha256sum` of the helper files this change edits:

```
027ba64245029dc3cdff5e1d974519daa46acd3b864f7a4d6c9ae8bf58c93d4d  src/modelnet/helper.cpp
e8255fadc243ca611e401481a211793c4d2c205788ec18b9b7223c78cc7e7852  src/modelnet/helper.h
6a76797c14080e0cf89401970c823b1946341b6518b9a0749ad943ec35ed9753  src/modelnet/helper_network02.cpp
```
