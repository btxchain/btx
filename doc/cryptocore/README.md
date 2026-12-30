# BTX CryptoCore integrated source documentation

This directory contains the cumulative package-2 specifications for the optional
CryptoCore services on BTX 0.34.19. The shipped release is v0.34.19.
`v0.34.18` is the previous shipped release. CryptoCore originally landed against
BTX 0.34.18 PR #990. Public monetary validation, mining,
seed derivation and historical signature semantics remain authoritative.
Consensus is unchanged. `automatic_spend_atoms` stays `"0"`.
`gpu_qualified` stays false.

Start with [architecture](architecture.md), [requirements](requirements.md),
[consensus preservation](consensus-preservation.md), [build/platforms](build-and-platforms.md),
[qualification](qualification-plan.md), and [integration coordination](COORDINATION.md).
The [audit](AUDIT.md) and [test scope](test-results.md) distinguish actual software
execution, synthetic fixtures and target-only gates.

Production bindings are described in [ModelNet](modelnet-integration.md),
[private application routing](swapnet-private-integration.md),
[custody and enrollment](custody-deployment-and-revocation.md),
[native wallet protection](wallet-protection.md), and
[release/build binding](release-and-build-binding.md).

The source tree includes schemas at `src/cryptocore/schemas`, nonsecret service
examples and acceptance tools under `contrib/cryptocore`, native CTest cases,
and the five dedicated full-node functional tests. The external ZIP distribution
contains the hash-checked source installer, complete cumulative overlay, ordered
patches and raw execution evidence. Paths to `evidence/`, `changes.json`,
`MANIFEST.json` or package installation tools in these documents refer to that
distribution; those archived execution files are not installed into the source tree.

Source inclusion never issues operational qualification, performs a wallet
conversion, starts a protected endpoint or transfers funds automatically.
Approved mode still has to be selected and qualified explicitly. See
[Operator notes (0.34.19)](#operator-notes-03419).

## Operator notes (0.34.19)

Public CryptoCore is on by default. Approved mode and the private gateway need
an explicit manifest. Method 0 wallets still unlock. Method 2 is used only when
a manifest is selected.

`migrateprotection` keeps a locked wallet's plaintext shielded row only when it
decodes as one complete tree-only record (no keys, notes, note classes, or
witnesses). Any other plaintext shielded row is refused.
