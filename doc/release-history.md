# Release history

v0.34.19 is the shipped release. `v0.34.18` is the previous shipped release.
Do not recut `v0.34.18` or earlier tags. These sections describe earlier BTX
release lines. They were moved from [README.md](../README.md), which describes
the current tree. Each section below keeps the version that line measured.

## Previous shipping release — v0.34.15

**Shipping tag was v0.34.15.** `CLIENT_VERSION_IS_RELEASE=true`.
`btxd -version` printed `v0.34.15`. P2P subversion was `/BTX:0.34.15/`.
Do not recut `v0.34.14` or `v0.34.13`.

Miner work remains the only consensus. The 0.34.14 activation height
stays mainnet block 244000, and an unset `-reorgpolicy` stays legacy.
A unique followed tip-child is ExactReplayed without waiting for a fresh
rcadmit ticket. EXL3 weights can be hosted beside GGUF and are generated
only through `BTX_EXL3_CLI`. HTLC callers can choose claim confirmation
depth, and a new lock whose refund time is already past is refused.
A trusted mirror asks for headers when its signer names a block it has
not seen, and it does not hold a pre-activation body for an attestation
that will not be requested.

Notes: [doc/release-notes/release-notes-0.34.15.md](release-notes/release-notes-0.34.15.md).
Archives: [GitHub releases](https://github.com/btxchain/btx/releases) — Linux CPU, Linux CUDA 13, macOS arm64 Metal.

## Previous release — v0.34.14

**Shipping tag was v0.34.14.** `CLIENT_VERSION_IS_RELEASE=true`.
`btxd -version` printed `v0.34.14`. P2P subversion was `/BTX:0.34.14/`.
Do not recut `v0.34.13` or `v0.34.12`.

Three consensus checks begin at mainnet block 244000. Below that height,
those checks stay compatible with 0.34.12. Standard policy, snapshot
bootstrap, wallet storage, and model-host behavior apply on the first run
of this binary.

- A 32-byte HTLC preimage is standard policy now and a consensus rule from
  block 244000.
- Recovery-proof verification joins the shielded block budget at 244000.
- From block 244000, a MatMul header that has only passed the compact-target
  precheck cannot become the best header. A body that passes full
  transaction validation can still lead. A qualified GPU digest mismatch
  stays a retryable local failure.
- Snapshot bootstrap uses the checksum-verified local manifest and rejects
  unsafe filenames.
- An unset `-reorgpolicy` stays legacy. Nodes that want the 0.34.13 hard
  ceiling set `-reorgpolicy=bounded`.
- Each free-grant use is consumed once. A release that is not downloadable
  is not seeded or served as plaintext.
- Encrypted wallets store PQ descriptor seeds as ciphertext.
- Park and catch-up attestation signatures require body-authenticated work.

Notes: [doc/release-notes/release-notes-0.34.14.md](release-notes/release-notes-0.34.14.md).
Archives: [GitHub releases](https://github.com/btxchain/btx/releases) — Linux CPU, Linux CUDA 13, macOS arm64 Metal.

## Earlier release — v0.34.13

**Shipping tag was v0.34.13.** `CLIENT_VERSION_IS_RELEASE=true`.
`btxd -version` printed `v0.34.13`. P2P subversion was `/BTX:0.34.13/`.
Do not recut `v0.34.12`.

This release keeps the 0.34.10 monetary baseline. It is not a change to
ExactReplay arithmetic, chainwork, difficulty, issuance, or wallet
balances. `automatic_spend_atoms` stays 0.

Trusted mirrors on `-reorgpolicy=bounded` retry activation once when the
stall window opens and a heavier header is already known. A no-progress
park still yields instead of livelocking selection. Pay With Compute
(PWC/1) is an off-consensus access ledger: qualification, receipts, and
grants do not move BTX. New `htlc_sha256` claim leaves require a 32-byte
preimage.

Notes: [doc/release-notes/release-notes-0.34.13.md](release-notes/release-notes-0.34.13.md).
Archives: [GitHub releases](https://github.com/btxchain/btx/releases) — Linux CPU, Linux CUDA 12/13, macOS arm64 Metal.

## Release candidate line — 0.34.12

0.34.12 was the previous release candidate line on the 0.34.10 monetary baseline. It does not
change ExactReplay consensus, issuance, or fork choice. A heavier header
tower that has no body cannot hold the only recovery slot, a silent peer
cannot keep that body from other peers, and a cancelled replay of an
already-retained body is retried without a new admission ticket.
That line printed `v0.34.12rc1` plus a git suffix. P2P subversion was
`/BTX:0.34.12/`. Tag **v0.34.12** stays where it was cut.

Notes: [doc/release-notes/release-notes-0.34.11.md](release-notes/release-notes-0.34.11.md).

## Historical development line — 0.34.10

The historical **0.34.10-dev** tree was on the 0.34.9 / 0.34.8 monetary baseline. It
does not change ExactReplay consensus, issuance, or fork choice. It fixes
RB-16 acquisition-escape **admission**: ExactReplay spends GPU on the
unique parent-connectable competing-tower frontier only; a retained
tip-child yields while that frontier exists. `btxd -version` prints
`v0.34.10` plus a git suffix. P2P subversion is `/BTX:0.34.10/`. Last
shipping tag **v0.34.9** is not recut.

Notes: [doc/release-notes/release-notes-0.34.10.md](release-notes/release-notes-0.34.10.md).

## Earlier shipping line — v0.34.9

**v0.34.9** was the previous long-lived shipping tag.
`CLIENT_VERSION_IS_RELEASE=true` on that tag. Seal and freeze
hashes are written when a tag is sealed (see
[doc/release-process.md](release-process.md)). The previous monetary tag is
**v0.34** (seal `dc46dee2`, freeze `ecfaa6c9`). Epoch A Profile 1 ExactReplay is
live on mainnet at height **185000**. EncDr stall recovery at height **199299**
is withdrawn. The shielded pool is closed at height **199300**. On that tag
the compiled assumeutxo pin is height **219000** (0.34.12 added **228000**;
the 199299 and 199300 pins were on the
withdrawn 0.34.1 branch and are removed; see
[#127](https://github.com/btxchain/btx/issues/127)). Nodes that already loaded
assumeutxo-199300 or assumeutxo-199299 must resync from an empty datadir.

The **0.34.1 monetary handover** remains community-fork context: further
monetary-consensus work is expected from forks, not from a continuing
operator release schedule. 0.34.9 is an isolated model plane on the
**0.34.6 monetary baseline**. It does not change ExactReplay, issuance, or
fork choice. See
[0.34.1 monetary handover](btx-validation-and-handover.md#0341-monetary-handover-community-forks).

- [Release notes](release-notes.md)
- [0.34.5 convergence notes](release-notes/release-notes-0.34.5.md)
- [0.34.7 Native Model Network](release-notes/release-notes-0.34.7.md)
- [0.34.8 notes](release-notes/release-notes-0.34.8.md)
- [0.34.9 shipping notes](release-notes/release-notes-0.34.9.md)
- [GitHub releases](https://github.com/btxchain/btx/releases) — Linux CPU, Linux CUDA 12/13, macOS arm64 Metal
- [AssumeUTXO snapshot 219000](https://github.com/btxchain/btx/releases/tag/assumeutxo-219000) (`btx-assumeutxo-219000.dat` SHA256 `78acb7dd7eeec2a17909c6c5f7e12ffa9b4ad2ffcbd9eb464421dcd960868e7b`)
- [AssumeUTXO snapshot 201500](https://github.com/btxchain/btx/releases/tag/assumeutxo-201500) (`btx-assumeutxo-201500.dat` SHA256 `08c52c8b34e878c4d48546cfec066bc48fceed51d7287b4ff7ec7b5727cf52c7`)

Catch-up on a **fresh** chainstate (`loadtxoutset` of assumeutxo-199300 /
assumeutxo-199299 is rejected; wipe that datadir and start empty):

```bash
btx-cli -rpcclienttimeout=0 loadtxoutset snapshot.dat
```

Use `loadtxoutset`, not `loadtxoutsetattested`. Do not mine on parent
`ff80e629…` — that hash is not on the majority chain.

## Historical shipping baseline — 0.34.9

Tag **v0.34.9** was the historical shipping client on the 0.34.8 monetary baseline. It
does not change ExactReplay, issuance, or fork choice. `btxd -version`
prints `v0.34.9`. Tester archives (`v0.34.9-dev.pr198.*`) stay published
and are not recut.

| Surface | What landed |
|---|---|
| **Registry independence** | Origins are disposable; `btx://` is identity. Walletless fetch. Hugging Face / ModelScope / local disk are origins, not catalogues of record. |
| **Host / share / retrieve** | `hostmodel` demand-seeds. `.btx` magnet analog and `btx://` retrieve `FREE_ONLY`. Unix `getmodel` is async (`status=running` + `job_id`). |
| **Checkout** | `exportmodelpath` rebuilds files under `checkout/<artifact>/` and hardlinks from `source_path` when SHA-384 still matches. |
| **Load** | `loadmodel` inventories SafeTensors. Optional `BTX_MODEL_CUDA_LOADER --hold --smoke` keeps tensors resident. `unloadmodel` SIGTERMs that child only. Never a network inference server. |
| **Generate** | `generatemodel` / `getmodelhostprofile`: GGUF + `BTX_LLAMA_CLI`, allowlisted SafeTensors + `BTX_MODEL_GENERATE`, or EXL3 + `BTX_EXL3_CLI`. EXL3 is not sent to llama.cpp. Unknown arch / pickle / custom code fail closed. CUDA smoke is **not** generate. |
| **Assumeutxo persist** | Pre-attestation historical hole bodies can persist without GETMMATTEST ([#163](https://github.com/btxchain/btx/issues/163)). |

Operator walkthrough: [doc/modelnet/end-to-end.md](modelnet/end-to-end.md),
[doc/modelnet/first-run.md](modelnet/first-run.md),
[doc/modelnet/generate.md](modelnet/generate.md),
[doc/modelnet/registry-independence.md](modelnet/registry-independence.md).
Notes: [doc/release-notes/release-notes-0.34.9.md](release-notes/release-notes-0.34.9.md).
