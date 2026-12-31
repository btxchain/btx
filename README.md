# BTX Node

**Candidate and evidence:** this source tree is **0.34.20** (`CLIENT_VERSION_MINOR=34`, `CLIENT_VERSION_BUILD=20`, `CLIENT_VERSION_RC=0`, `CLIENT_VERSION_IS_RELEASE=true`). The shipped release is **v0.34.20**. `v0.34.19` is the previous shipped release. `v0.34.18` is the release before that. `v0.34.17` was a prerelease. A release-build flag is not native qualification. See [native participation and release evidence](doc/modelnet/swarm/16_NATIVE_EXECUTION_AND_RELEASE_EVIDENCE.md) for the current defaults, RPC observations, complete helper build, and remaining hardware/deployment gates. Older version-labelled sections below describe their historical surface introduction.

BTX is **hard money** — MatMul proof of work, independently validated by
**ExactReplay** — plus an isolated **Native Model Network**.

The money is a post-quantum, AI-infrastructure-friendly blockchain derived
from an earlier Bitcoin Knots v29.2 codebase. It replaces Bitcoin's SHA-256d
proof of work with **MatMul PoW** (matrix multiplication over a finite
field), adds **post-quantum transaction signatures** via witness v2 P2MR
outputs, enforces reduced-data transaction constraints (BIP 110-style) from
genesis, and implements **Dandelion++ transaction relay** (BIP 156) for
network-layer anonymity.

**0.34.7** connected that money to **discovery**, **public-model retrieval**,
**release campaigns**, **creation bounties**, and **preservation**. Later
0.34 lines added origin-independent fetch, `.btx` / `btx://` retrieve,
checkout, optional GPU **load**, and **local generate** when the replica
matches this host. This branch is **0.34.20**. The map of processes,
documents, and in-process records is
[doc/modelnet/swarm/00_THIS_TREE.md](doc/modelnet/swarm/00_THIS_TREE.md).
A BTX node already has compute; the Native Model Network delivers models
to it. Inference is **local after acquire**. BTX is not a remote inference
marketplace.

A **shielded transaction pool** with lattice-based confidential transactions
operated from genesis and was **closed at height 199300**. The remaining
shielded balance is treated as burned. Nodes past that height do not maintain
shielded state. Do not read this tree as shipping a live shielded pool.

This repository contains the full node implementation, wallet, mining
infrastructure, Native Model Network helper, and test suites.

This working tree is **0.34.20** (`CLIENT_VERSION_MINOR=34`,
`CLIENT_VERSION_BUILD=20`, `CLIENT_VERSION_RC=0`,
`CLIENT_VERSION_IS_RELEASE=true`). `btxd -version` prints `v0.34.20`.
The shipped release is **v0.34.20**. Do not recut `v0.34.19`, `v0.34.18`, or earlier tags.

Notes: [doc/release-notes-0.34.20.md](doc/release-notes-0.34.20.md).
Structure: [doc/modelnet/swarm/00_THIS_TREE.md](doc/modelnet/swarm/00_THIS_TREE.md).

**Signer and mirror operators:** the #1302 correction separates incomplete local
validation from chargeable attestation refusals while retaining request-flood
protection. See [attestation availability and recovery](doc/attestation-refusal-recovery.md)
for the exact behavior, signer-first rollout and targeted ban recovery. Match the
binary to its source commit; the published version label alone does not identify
the fix. [BTX Atlas](gui/atlas/README.md) now exposes the node's validation tier
and signed-frontier observations without inferring remote signer availability.

## Current delivery bounds

`btxd` is the control plane. Native helper discovery and verified FREE acquisition can populate an empty catalog; execution still needs local authority. Automatic spend atoms stay 0. `preparefundmodelrelease` builds an unsigned plan and does not spend.

Advertised capability is separate from qualified capability. A local model can run with an empty provider key. A KV page is copied only when fingerprints match. Recovery of a recorded balance does not stop a device and does not spend.

Two physical hosts, three peers, a second GPU, Windows, macOS, offline images, and the release gates remain later work.

## Later releases

The next releases are the path to a fully autonomous network.

- Peers find each other and admit a local group.
- A participant acquires a verified model from another participant.
- A person submits a task or a prompt and receives work from a model on an admitted machine.
- A qualified machine trains on an authorized recipe, and a second machine checks the result.
- A private defensive case runs under an explicit customer grant.
- Accepted work settles in BTX only under a mandate the operator signed.

Before any of those are claimed, the verifications still required are two physical hosts, a second GPU, Windows, macOS, a linked remote execution engine, an offline release image, the hardware profiles, and the sealed acceptance catalogue. Two local ranks on one machine are not two hosts. Spend stays 0 until a mandate exists.

## Start here

This README is the **human** front door. It is not the agent operations
manual and not the long essay.

| You are | Read |
|---|---|
| Humans | [HUMANS.md](HUMANS.md) then [doc/modelnet/end-to-end.md](doc/modelnet/end-to-end.md) |
| Agents | [AGENTS.md](AGENTS.md) |
| Operators | [doc/modelnet/README.md](doc/modelnet/README.md) and [doc/btx-download-and-go.md](doc/btx-download-and-go.md) |
| Essay | [doc/design/btx-decentralized-frontier-ai-lab.md](doc/design/btx-decentralized-frontier-ai-lab.md) |

## Documentation

- [Native Model Network](doc/btx-model-network.md)
  - [Pay With Compute](doc/btx-model-network.md#pay-with-compute)
  - [Use BTX for models (end to end)](doc/btx-model-network.md#use-btx-for-models-end-to-end)
  - [Native Model Network (0.34.7)](doc/btx-model-network.md#native-model-network-0347)
- [Validation and the 0.34.1 handover](doc/btx-validation-and-handover.md)
  - [0.34.1 monetary handover (community forks)](doc/btx-validation-and-handover.md#0341-monetary-handover-community-forks)
  - [Notice to trusted-mirror operators: repoint or move to consensus](doc/btx-validation-and-handover.md#notice-to-trusted-mirror-operators-repoint-or-move-to-consensus)
  - [Automatic convergence (0.34.5)](doc/btx-validation-and-handover.md#automatic-convergence-0345)
  - [MatMul v4.7 transition](doc/btx-validation-and-handover.md#matmul-v47-transition)
  - [GPU-verified network (three-phase)](doc/btx-validation-and-handover.md#gpu-verified-network-three-phase)
- [BTX protocol](doc/btx-protocol.md)
  - [Chain Parameters](doc/btx-protocol.md#chain-parameters)
  - [MatMul Proof of Work](doc/btx-protocol.md#matmul-proof-of-work)
  - [Post-Quantum Cryptography](doc/btx-protocol.md#post-quantum-cryptography)
  - [Shielded Pool](doc/btx-protocol.md#shielded-pool)
  - [Dandelion++ Transaction Relay](doc/btx-protocol.md#dandelion-transaction-relay)
  - [CTV + CSFS Covenants](doc/btx-protocol.md#ctv--csfs-covenants)
  - [Architecture](doc/btx-protocol.md#architecture)
  - [Using BTX As A Service Primitive](doc/btx-protocol.md#using-btx-as-a-service-primitive)
- [Node guide](doc/btx-node-guide.md)
  - [Building from Source](doc/btx-node-guide.md#building-from-source)
  - [Running a Node](doc/btx-node-guide.md#running-a-node)
  - [Wallet Operations](doc/btx-node-guide.md#wallet-operations)
  - [Key Management](doc/btx-node-guide.md#key-management)
  - [Shielded Transfer Builder](doc/btx-node-guide.md#shielded-transfer-builder)
  - [Mining](doc/btx-node-guide.md#mining)
  - [Running Tests](doc/btx-node-guide.md#running-tests)
  - [RPC Interface](doc/btx-node-guide.md#rpc-interface)
  - [Network Configuration](doc/btx-node-guide.md#network-configuration)
- [Release history](doc/release-history.md): earlier release lines.

## This tree — 0.34.20

**This branch reports v0.34.20.** The shipped release is
v0.34.20. `btxd` is the monetary node and, by default, the
swarm participant. With Modelnet compiled, `-modelnet` is on. `btxd` starts
`btx-modeld` and the swarm observer thread. The observer supervises the
packaged `btx-guardd` over private inherited stdio and records readiness in
`modeldir/swarm/guard-process.json`. Guard readiness grants no execution
authority. The hosted gateway and capability tools are optional programs. They are not
required for that default. There is no separate `btx-swarmd` or
`btx-paynetd`, because the swarm is the thread already running inside
`btxd`.

The tree is not release-qualified: `production_qualified`, `gpu_qualified`,
and `physical_two_host_qualified` stay false. Automatic spend stays 0. The
process map, the public contract, and the in-process records are in
[doc/modelnet/swarm/00_THIS_TREE.md](doc/modelnet/swarm/00_THIS_TREE.md).
Notes: [doc/release-notes-0.34.20.md](doc/release-notes-0.34.20.md).
Earlier releases: [doc/release-history.md](doc/release-history.md).

## What 0.34.20 adds

Automatic wallet coin selection leaves out a P2MR coin whose timelock is not met, and selects coins on fixed-pubkey descriptors when the wallet holds every key. Signing and funding RPCs refuse to replace a caller's timelock with one in the other unit (block height or time). A rejected BCP/1 signature leaves the package as it was. A replaced `bounty-store.json` keeps its chain facts, and `removemodel` and quota eviction delete no model bytes while `catalog.json` cannot be read. A fee bump keeps the SLH-DSA leaf of the original. A fully validating node above block 244000 uses the bounded catch-up budget again, also beside a longer unverified side chain. `btxd` refuses governor and model options it cannot read, keeps the mode set by `setresourcegovernormode`, and allows one model helper per directory. Model search pages over every match and keeps its index over a restart. Atlas signs payments with many inputs, accepts a 32 KiB SwapNet v1 invitation, and drops a stale prepared review. ComputeNet records supervisor faults. SwapNet settles an offline refund without `-txindex` and can replace an early incoming EVM claim withdrawal. An auto-update download tries the next address of a host before its deadline. The published archives keep the 0.34.19 macOS minos 13, Metal, ZeroMQ, and CUDA runtime layout. Consensus is unchanged. Details: [doc/release-notes-0.34.20.md](doc/release-notes-0.34.20.md).

## What 0.34.19 added

0.34.19 published the Linux CPU archive, the CUDA 13 archive, and the Apple Silicon archive. `automatic_spend_atoms` stays `"0"`. The shielded pool stays closed. Stage-3 proof authority stays off. A new SwapNet BTX lock remains an ML-DSA-44 key.

The public CryptoCore provider is on by default. Approved mode and the private gateway stay explicit. ComputeNet compiles by default. `-computenet` and `-computenethost` stay off until set. Wallet, ModelNet, SwapNet, launcher, and meter limits are in [doc/release-notes-0.34.19.md](doc/release-notes-0.34.19.md). `production_qualified` stays false. `gpu_qualified` stays false. `physical_two_host_qualified` stays false. Funded payment stays false.

0.34.19 also finishes an auto-update download from a server that sends `Content-Length`, keeps ModelNet files with a field of the wrong type, restores bounty chain facts from a file that reappears, counts retrieve progress on a whole-file stream, reports a restored retrieve job as running once its worker starts, treats a non-integer governor-permit `upload_bps` as unreadable, refuses a bounty `memory_bytes` below 1, and has `analyzepsbt` name the updater for a fully signed P2MR multisig whose lock is still unmet. ComputeNet no longer copies every retained ledger record for each new record, and a refused write keeps the earlier records. Consensus is unchanged.

## Get a node

1. **Install** the [v0.34.20 release](https://github.com/btxchain/btx/releases/tag/v0.34.20).
   That page has the Linux x86-64 CPU archive, a CUDA 13 archive, and an Apple Silicon archive.
   The published CUDA 13 archive needs a matching Blackwell image. An RTX 20-series card falls back to CPU. Ampere and Ada have no matching image in that archive.
   See [Download-and-Go](doc/btx-download-and-go.md#download-and-verify-the-archive)
   for compatibility and checksum verification, or [build from source](doc/btx-node-guide.md#building-from-source)
   if you need a different platform or the Qt desktop.
2. **Fast-start** on a **fresh** chainstate with the highest compiled
   assumeutxo pin, height **228000** since 0.34.12
   ([assumeutxo-228000](https://github.com/btxchain/btx/releases/tag/assumeutxo-228000),
   `assumeutxo-228000.dat` SHA256
   `45392da4550a66ccd4ed949cc0e47cb2197dbf2fd238f79367c921adf8508890`).
   Use `loadtxoutset`, not `loadtxoutsetattested`. Details and withdrawn-pin
   warnings: [Earlier shipping line — v0.34.9](doc/release-history.md#earlier-shipping-line--v0349).
3. **Run** `btxd`. Daemon config: [Running a Node](doc/btx-node-guide.md#running-a-node).
   Operator walkthrough: [doc/btx-download-and-go.md](doc/btx-download-and-go.md).
4. **Models** (optional): isolated helper `btx-modeld`. Copy-paste host /
   search / retrieve / run / bounty:
   [doc/modelnet/end-to-end.md](doc/modelnet/end-to-end.md). Index:
   [doc/modelnet/README.md](doc/modelnet/README.md). Host, seed, search,
   share, watch folder, doctor, **load**, and **generate**:
   [doc/modelnet/first-run.md](doc/modelnet/first-run.md),
   [doc/modelnet/generate.md](doc/modelnet/generate.md). CLI wrapper:
   [contrib/modelnet/btx-model](contrib/modelnet/btx-model)
   (people: stderr hints; agents: `--json`). Optional cloud / follow / events
   / profile **fail closed** if the helper lacks the method — not a PASS:
   [doc/modelnet/storage-backends.md](doc/modelnet/storage-backends.md).
   Filesystem `-modelwatch` is not a publisher watch.
   0.34.9 workflow: local or planned HF/torrent import → local or
   `setcloudstorage` (R2 AUTO = SOURCE_FILES) → VerifiedManifest →
   `exportmodellink` / `.btx` share → `getmodel FREE_ONLY` → checkout →
   `loadmodel` / `generatemodel` when the host profile matches.
   Integrity ≠ authorship. No auto-spend. No remote inference.

Ordinary free model retrieval does not require buying BTX.

## Contributing

**This tree is 0.34.20** (`CLIENT_VERSION_IS_RELEASE=true`, `CLIENT_VERSION_BUILD=20`). The shipped release is **v0.34.20**. `btxd -version` prints `v0.34.20`. The **0.34.1 monetary handover** still
stands: further monetary-consensus work is expected from community forks,
not from a continuing operator release schedule on this line. The Native
Model Network is an isolated in-tree plane on the 0.34.6 monetary baseline;
it does not revoke the handover.

See
[0.34.1 monetary handover](doc/btx-validation-and-handover.md#0341-monetary-handover-community-forks), then
[doc/btx-fork-golden-self-sufficiency.md](doc/btx-fork-golden-self-sufficiency.md)
and [doc/release-process.md](doc/release-process.md).

Do not open a PR against this repository whose purpose is “please bless our
golden” or “please ship our next monetary-consensus feature as an official
release.” Fork, measure, seal, ship.

Coding style for anyone working in a fork still lives in
[CONTRIBUTING.md](CONTRIBUTING.md).

---

## License

Released under the [MIT License](COPYING).

Copyright (c) 2009-2025 The Bitcoin Core developers
Copyright (c) 2026 The BTX developers

<!-- SWAPNET-INTEGRATION-BEGIN -->
## SwapNet: native peer-to-peer asset exchange

SwapNet discovers signed swap providers over existing BTX peers and coordinates bilateral SHA-256 HTLC exchanges using separate native and external-chain wallets. It starts with the node so a normal launch dogfoods discovery. A new journal participates as a taker. Set `-swapnetmode=maker` to serve configured markets. To advertise a public offer, follow the [maker setup](doc/swapnet/OPERATIONS.md#maker-activation-and-public-offers) and publish it explicitly with `publishswapoffer`. Use `-swapnet=0` to leave the engine stopped. No separate SwapNet daemon or hosted exchange account is required. Spending requires explicit owner-issued budget mandates and exact signed terms.

Start with `btx-cli getswapnetworkinfo`, `getswapbootstrapinfo`, and `listswapassets`. Read [the specification](doc/swapnet/SPECIFICATION.md), [operations](doc/swapnet/OPERATIONS.md), [RPC reference](doc/swapnet/RPC.md), and [release qualification](doc/swapnet/TESTING_AND_RELEASE.md) before authorizing funds. Provider advertisements do not certify reserves. A local source build is not automatically a mainnet-qualified release.
<!-- SWAPNET-INTEGRATION-END -->
