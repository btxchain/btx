# Consensus preservation and native compatibility

## What remains authoritative

The original native verifier determines monetary validity. No CryptoCore call is
added to block validation, the script interpreter, proof validation, mining,
issuance, difficulty, fork choice or `CPQPubKey::Verify`. Public validation does
not depend on an approved provider, credential registry, hardware token, remote
service, subscription or qualification clock.

The package's cumulative changes inventory pins every modified file's baseline,
first-package and final hashes. `evidence/protected-source.json` pins every
unchanged baseline file. The installer checks both before writing. The original
PQ implementation contains legitimate relative source symlinks; verification
accepts their exact pinned targets inside the checkout or the byte-identical
expanded representation from a source archive. Arbitrary new links are rejected.

Byte preservation is an auditable source property. Runtime compatibility is
separately tested and must still be checked against the branch's complete
historical and release acceptance corpus.

| Monetary property | Effect of this package |
|---|---|
| Existing holdings and native addresses | Preserved |
| Deterministic recovery seeds and private-key bytes | Preserved; wallet conversion only changes protection |
| Maximum supply, issuance and rewards | Preserved |
| Matrix computation, proof rules and mining parameters | Preserved |
| Transaction/block encodings and signature preimages | Preserved |
| Consensus activation heights and historical rules | Preserved |
| Native ML-DSA-44/current and historical SLH authority | Original native verifier remains authoritative |
| Optional protected-service outage | Protected operation unavailable; public chain validation continues |
| Mandatory network-wide upgrade or token migration | None introduced by this architecture |

## Native signature contract

| Case | Existing authority | New producer/adapter behavior |
|---|---|---|
| ML-DSA-44 native transaction digest | Existing native implementation and P2MR script | Sign the same 32 bytes with empty context and exact raw widths |
| Current SLH-DSA-SHAKE-128s | Original FIPS-205 activation flag and height rules | Pass original digest to the pure standard provider once |
| Historical SPHINCS+ | Original historical implementation | Preserve historical verification; never reinterpret it as current FIPS-205 |
| Stronger ML-DSA-87 | Off-chain enrolled transport/application only | No new native spending algorithm or coin conversion |

The native pure SLH wrapper applies `00 00` message preprocessing before its
SPHINCS core. OpenSSL performs the standardized preprocessing internally.
Prepending it in the adapter as well would be incompatible. The supplied
differential suite tests both directions, wrong context, mutated/truncated
signatures, expanded keys, reversed digest bytes and historical/current separation.

BCP/1 displays a `uint256` digest using `GetHex()`, reversed relative to the
in-memory bytes consumed by native signing. The adapter deliberately uses
`bytes.fromhex(digest)[::-1]` at that interface. It does not reverse transaction
IDs, destination scripts or unrelated hexadecimal fields. Native BCP algorithm
labels remain `ml_dsa_44` and `slh_dsa_128s`; provider names are translated at the
service boundary.

## Local BCP/1 changes

The local completeness checker accepts a correctly standardized SLH signature
in addition to its historical checking path and reports the explicit
`cryptocore_bcp1_slh_fips205` capability. It does not change chain validation.
The finalizer and current native mempool still decide whether a completed
transaction can be submitted in the active height context.

The funded watch-only test exposed missing signer metadata in a canonical
single-checksig P2MR leaf. `FillCanonicalDigests` now recovers its public key and
algorithm only after the existing structure and Merkle checks and only for that
exact canonical leaf. It does not rewrite sighash or infer an arbitrary script.
Returned digests and transaction bytes must agree between the independent nodes.
The custody account cannot broadcast and a complete package is not settlement.

`wallet_bcp1_slh_height.py` now exercises that distinction through actual RPCs.
With an isolated regtest activation at height 110, both historical and standard
signatures on the same digest produce complete local BCP packages with exact
original bytes. At tip 108 only the historical signature enters the mempool;
at tip 109 only the standard signature does. Rolling back restores the old
admission rule. Both corrupt variants fail, ordinary PSBT finalization rejects
the stale historical signature after activation, and the standard spend is
explicitly confirmed in block 110. No production activation height is changed.

## Executed whole-node differential

`feature_cryptocore_consensus.py` launches actual pristine and integrated daemons
on an isolated regtest network. It enables strict Profile-1 consensus with the
repository's small deterministic toy matrix parameters, mines in both directions,
compares chain tips and serialized UTXO hashes, submits malformed/invalid-target
blocks to both, exercises a reorganization, and performs full `-reindex=1`.
The candidate is also given unavailable optional service configuration; monetary
validation continues. The current binary hashes and exact results are recorded
by `run_acceptance.py` and its attached JSON/logs.

This is actual node execution, not a mocked verifier or a comparison of source
comments. It is also deliberately labeled **regtest toy ExactReplay**. It is not
historical mainnet replay, production matrix-size performance, GPU provider
qualification or the complete pre-existing PR release campaign. Those require
the team's real corpus/hardware and remain named release gates.

`feature_cryptocore_custody.py` additionally spends a funded native P2MR output
with actual provider-generated ML-DSA signatures, independent watch-only checks,
native finalization and mempool inspection. It proves no automatic broadcast,
then explicitly broadcasts and confirms only on isolated regtest. The wallet
functional test preserves address/script/descriptor identity, native message
signing and original-wallet recoverability across copy migration.

## Release rule

Run the complete existing branch release tests on the integrated commit and run
both binaries against the same historical chain corpus. Compare acceptance,
chain tips, UTXO state and required ExactReplay results; test mixed public nodes
under the release platform matrix. A future change to native algorithms,
signature encodings or accepted verification rules is a separate public
consensus proposal and must not be folded into this service integration.
