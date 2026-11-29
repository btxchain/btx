# BTX Node

**Candidate and evidence:** this source tree is **0.34.18** (`CLIENT_VERSION_MINOR=34`, `CLIENT_VERSION_BUILD=18`, `CLIENT_VERSION_RC=0`, `CLIENT_VERSION_IS_RELEASE=true`); the last final shipping tag recorded here is **v0.34.16**. The `v0.34.18` tag on this branch is a prerelease. `v0.34.17` is the previous prerelease. A release-build flag is not native qualification. See [native participation and release evidence](doc/modelnet/swarm/16_NATIVE_EXECUTION_AND_RELEASE_EVIDENCE.md) for the current defaults, RPC observations, complete helper build, and remaining hardware/deployment gates. Older version-labelled sections below describe their historical surface introduction.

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
matches this host. This branch is **0.34.18**. The map of processes,
documents, and in-process records is
[doc/modelnet/swarm/00_THIS_TREE.md](doc/modelnet/swarm/00_THIS_TREE.md).
A BTX node already has compute; the Native Model Network delivers models
to it. Inference is **local after acquire**. BTX is not a remote inference
marketplace.

When Modelnet is compiled, `-modelnet` defaults on. `btxd` starts a
supervised `btx-modeld` and the swarm observer thread in the same process.
That is the default participation path: a node takes part in the swarm by
running, without a second daemon or an extra flag. `-modelnet=0` is how an
operator leaves it off. A swarm failure does not stop the monetary node.

About every two seconds the thread reads `catalog.json` into
`modeldir/swarm/observers.json` when the catalog is usable. Those rows are
observers only: no compute grant, no seeding, and no spend. An empty catalog alone authorizes no work. Native helper discovery and
verified acquisition can populate it when an eligible admitted source exists.

The thread refreshes the local mesh, integrates the catalog, runs
`SwarmFormPlane`, and publishes the live record. `FormationPlane` does not
exec a sidecar, open a socket, add a DNS seed, broadcast, or spend. Native
LAN discovery, PQ1 admission and verified acquisition now run in the helper,
with measured status in `getmodelnetworkinfo.native_participation`.

Once, then latched: a memory decode of the fixed public text `abcdefgh` for
8 bytes; a vllm pull returns `ENGINE_ABSENT`; one CPU AdamW step on a
sequence-4 hidden-8 network; a loopback exchange of two ranks on one host;
an integer replay of 8 pairs; one snapshot; one realm seat. That legacy
process-local fixture refuses a second host; the native helper participation
path has separate network observations and deployment tests.

Once, then latched: `TickBind` runs the in-process requirement, the 12-step
node cycle, the module check, and the safe-slice check. `passed()`,
`gpu_passed()`, and `windows_passed()` stay false. Spend returns the string
`0`. Release returns `UNQUALIFIED`.

There is no `btx-swarmd` and no `btx-paynetd` on this path. The swarm is the
thread `btxd` already started. A separate swarm program would make
participation optional. Model RPCs go to the helper `btxd` supervises.
Retrieval is `FREE_ONLY` and automatic spend atoms stay `0`. A verified
catalog entry is subscribed with no further switch. The native helper now
acquires verified FREE models from admitted peers into a bounded default
1 GiB headless store, subject to explicit disablement and available sources.
No available verified source means no fabricated acquisition. Detail:
[doc/modelnet/swarm/00_THIS_TREE.md](doc/modelnet/swarm/00_THIS_TREE.md).

Two markets sit on the model plane:

- **Release campaigns** pay to open an existing private model into the
  public commons.
- **Bounties** fund a capability that does not yet exist.

Research markets **use** the money; they do not redefine consensus. A
popular model does not get extra monetary authority. Ordinary **free
retrieval** does not require buying BTX.

A **shielded transaction pool** with lattice-based confidential transactions
operated from genesis and was **closed at height 199300**. The remaining
shielded balance is treated as burned. Nodes past that height do not maintain
shielded state. Do not read this tree as shipping a live shielded pool.

This repository contains the full node implementation, wallet, mining
infrastructure, Native Model Network helper, and test suites.

This working tree is **0.34.18** (`CLIENT_VERSION_MINOR=34`,
`CLIENT_VERSION_BUILD=18`, `CLIENT_VERSION_RC=0`,
`CLIENT_VERSION_IS_RELEASE=true`). `btxd -version` prints `v0.34.18`.
The last final shipping tag is **v0.34.16**. The `v0.34.18` tag on this
branch is a prerelease. `v0.34.17` is the previous prerelease. Do not recut `v0.34.16` or earlier final tags.

Notes: [doc/release-notes-0.34.18.md](doc/release-notes-0.34.18.md).
Structure: [doc/modelnet/swarm/00_THIS_TREE.md](doc/modelnet/swarm/00_THIS_TREE.md).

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

## Pay With Compute

Pay With Compute lets a resource operator quote access in normalized BTX
compute rather than money. The frozen Profile-1 ExactReplay workload is the
common denominator: one P1E is one execution of `btx-rc-p1e-v1`, accounted in
integer microunits. A Compute Passport estimates a machine. A fresh
qualification proves that machine can do the work now. Useful jobs earn
issuer-signed receipts. Those receipts satisfy one resource-specific
agreement. An external service can verify the resulting access grant.

There is no transferable compute token and no automatic BTX spend. P1E does
not measure every AI workload. HBM, KV cache, low-precision throughput, and
fabric stay in the passport's capability vector. Details:
[doc/pay-with-compute.md](doc/pay-with-compute.md).

## Table of Contents

- [Current delivery bounds](#current-delivery-bounds)
- [Later releases](#later-releases)
- [Start here](#start-here)
- [Pay With Compute](#pay-with-compute)
- [This tree — 0.34.18](#this-tree--03418)
- [Previous shipping release — v0.34.15](#previous-shipping-release--v03415)
- [Previous release — v0.34.14](#previous-release--v03414)
- [Earlier release — v0.34.13](#earlier-release--v03413)
- [Earlier shipping line — v0.34.9](#earlier-shipping-line--v0349)
- [This tree — 0.34.11](#this-tree--03411)
- [Historical development line — 0.34.10](#historical-development-line--03410)
- [Get a node](#get-a-node)
- [Use BTX for models (end to end)](#use-btx-for-models-end-to-end)
- [Native Model Network (0.34.7)](#native-model-network-0347)
- [0.34.1 monetary handover (community forks)](#0341-monetary-handover-community-forks)
- [Notice to trusted-mirror operators: repoint or move to consensus](#notice-to-trusted-mirror-operators-repoint-or-move-to-consensus)
- [Automatic convergence (0.34.5)](#automatic-convergence-0345)
- [MatMul v4.7 transition](#matmul-v47-transition)
- [GPU-verified network (three-phase)](#gpu-verified-network-three-phase)
- [Chain Parameters](#chain-parameters)
- [MatMul Proof of Work](#matmul-proof-of-work)
- [Post-Quantum Cryptography](#post-quantum-cryptography)
- [Shielded Pool](#shielded-pool)
- [Dandelion++ Transaction Relay](#dandelion-transaction-relay)
- [CTV + CSFS Covenants](#ctv--csfs-covenants)
- [Building from Source](#building-from-source)
- [Running a Node](#running-a-node)
- [Wallet Operations](#wallet-operations)
- [Key Management](#key-management)
- [Shielded Transfer Builder](#shielded-transfer-builder)
- [Mining](#mining)
- [Running Tests](#running-tests)
- [RPC Interface](#rpc-interface)
- [Network Configuration](#network-configuration)
- [Architecture](#architecture)
- [Contributing](#contributing)
- [License](#license)

---

## This tree — 0.34.18

**This branch reports v0.34.18.** The `v0.34.18` tag is a prerelease, not
the final shipping tag. `v0.34.17` is the previous prerelease. `btxd` is the monetary node and, by default, the
swarm participant. With Modelnet compiled, `-modelnet` is on. `btxd` starts
`btx-modeld` and the swarm observer thread. The observer supervises the
packaged `btx-guardd` over private inherited stdio and records readiness in
`modeldir/swarm/guard-process.json`. Guard readiness grants no execution
authority. The hosted gateway and capability tools are optional programs. They are not
required for that default. There is no separate `btx-swarmd` or
`btx-paynetd`, because the swarm is the thread already running inside
`btxd`.

The candidate is not release-qualified. Automatic spend stays 0. The
process map, the public contract, and the in-process records are in
[doc/modelnet/swarm/00_THIS_TREE.md](doc/modelnet/swarm/00_THIS_TREE.md).
Notes: [doc/release-notes-0.34.18.md](doc/release-notes-0.34.18.md).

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

Notes: [doc/release-notes/release-notes-0.34.15.md](doc/release-notes/release-notes-0.34.15.md).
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

Notes: [doc/release-notes/release-notes-0.34.14.md](doc/release-notes/release-notes-0.34.14.md).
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

Notes: [doc/release-notes/release-notes-0.34.13.md](doc/release-notes/release-notes-0.34.13.md).
Archives: [GitHub releases](https://github.com/btxchain/btx/releases) — Linux CPU, Linux CUDA 12/13, macOS arm64 Metal.

## Earlier shipping line — v0.34.9

**v0.34.9** was the previous long-lived shipping tag.
`CLIENT_VERSION_IS_RELEASE=true` on that tag. Seal and freeze
hashes are written when a tag is sealed (see
[doc/release-process.md](doc/release-process.md)). The previous monetary tag is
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
[0.34.1 monetary handover](#0341-monetary-handover-community-forks).

- [Release notes](doc/release-notes.md)
- [0.34.5 convergence notes](doc/release-notes/release-notes-0.34.5.md)
- [0.34.7 Native Model Network](doc/release-notes/release-notes-0.34.7.md)
- [0.34.8 notes](doc/release-notes/release-notes-0.34.8.md)
- [0.34.9 shipping notes](doc/release-notes/release-notes-0.34.9.md)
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

## This tree — 0.34.12

0.34.12 was the previous release candidate line on the 0.34.10 monetary baseline. It does not
change ExactReplay consensus, issuance, or fork choice. A heavier header
tower that has no body cannot hold the only recovery slot, a silent peer
cannot keep that body from other peers, and a cancelled replay of an
already-retained body is retried without a new admission ticket.
That line printed `v0.34.12rc1` plus a git suffix. P2P subversion was
`/BTX:0.34.12/`. Tag **v0.34.12** stays where it was cut.

Notes: [doc/release-notes/release-notes-0.34.11.md](doc/release-notes/release-notes-0.34.11.md).

## Historical development line — 0.34.10

The historical **0.34.10-dev** tree was on the 0.34.9 / 0.34.8 monetary baseline. It
does not change ExactReplay consensus, issuance, or fork choice. It fixes
RB-16 acquisition-escape **admission**: ExactReplay spends GPU on the
unique parent-connectable competing-tower frontier only; a retained
tip-child yields while that frontier exists. `btxd -version` prints
`v0.34.10` plus a git suffix. P2P subversion is `/BTX:0.34.10/`. Last
shipping tag **v0.34.9** is not recut.

Notes: [doc/release-notes/release-notes-0.34.10.md](doc/release-notes/release-notes-0.34.10.md).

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

Operator walkthrough: [doc/modelnet/end-to-end.md](doc/modelnet/end-to-end.md),
[doc/modelnet/first-run.md](doc/modelnet/first-run.md),
[doc/modelnet/generate.md](doc/modelnet/generate.md),
[doc/modelnet/registry-independence.md](doc/modelnet/registry-independence.md).
Notes: [doc/release-notes/release-notes-0.34.9.md](doc/release-notes/release-notes-0.34.9.md).

## Get a node

1. **Install** the [v0.34.16 stable archive](https://github.com/btxchain/btx/releases/tag/v0.34.16)
   or choose the [v0.34.18 prerelease](https://github.com/btxchain/btx/releases/tag/v0.34.18)
   for testing. The v0.34.18 upload is the Linux x86-64 CPU archive, plus a CUDA 13 archive when that asset is on the page.
   [v0.34.17](https://github.com/btxchain/btx/releases/tag/v0.34.17) is the previous prerelease.
   See [Download-and-Go](doc/btx-download-and-go.md#download-and-verify-the-archive)
   for compatibility and checksum verification, or [build from source](#building-from-source)
   if you need a different platform or the Qt desktop.
2. **Fast-start** on a **fresh** chainstate with the highest compiled
   assumeutxo pin, height **228000** since 0.34.12
   ([assumeutxo-228000](https://github.com/btxchain/btx/releases/tag/assumeutxo-228000),
   `assumeutxo-228000.dat` SHA256
   `45392da4550a66ccd4ed949cc0e47cb2197dbf2fd238f79367c921adf8508890`).
   Use `loadtxoutset`, not `loadtxoutsetattested`. Details and withdrawn-pin
   warnings: [Historical shipping baseline — v0.34.9](#historical-shipping-baseline--0349).
3. **Run** `btxd`. Daemon config: [Running a Node](#running-a-node).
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

## Use BTX for models (end to end)

Copy-paste path on this tree. Full walkthrough:
[doc/modelnet/end-to-end.md](doc/modelnet/end-to-end.md). People:
[HUMANS.md](HUMANS.md). Agents: [AGENTS.md](AGENTS.md) (`btx-model --json`).
Generate contract: [doc/modelnet/generate.md](doc/modelnet/generate.md).
Bounties: [doc/bounties.md](doc/bounties.md). Nothing below spends BTX.

```bash
# 0. Helper (packaged btxd starts btx-modeld; or standalone:)
contrib/modelnet/btx-model doctor

# 1. Host a GGUF, SafeTensors, or EXL3 path (pin + signed search card + demand-seed)
contrib/modelnet/btx-model host /path/to/model.gguf
contrib/modelnet/btx-model ls
contrib/modelnet/btx-model show NAME

# 2. Share (magnet analog — .btx is a card, not weights)
contrib/modelnet/btx-model link NAME ./model.btx
contrib/modelnet/btx-model share NAME

# 3. Search (default LOCAL; NETWORK may be visible to peers)
contrib/modelnet/btx-model search
contrib/modelnet/btx-model search "coding agent" --scope NETWORK
contrib/modelnet/btx-model search --format gguf --fits --sort size_asc
contrib/modelnet/btx-model search --format exl3
btx-cli searchbounties

# 4. Retrieve free (unix getmodel is async: status=running + job_id)
contrib/modelnet/btx-model get NAME
contrib/modelnet/btx-model get ./model.btx
contrib/modelnet/btx-model get 'btx://…'
contrib/modelnet/btx-model ls --incomplete

# 5. Run locally when this host matches (GGUF+llama.cpp, allowlisted ST+adapter, or EXL3+BTX_EXL3_CLI)
export BTX_MODEL_GENERATE="$PWD/contrib/modelnet/generate_local.py"
# export BTX_LLAMA_CLI=/path/to/llama-cli          # GGUF
# export BTX_EXL3_CLI=/path/to/exl3-generate       # EXL3 only; same stdin JSON contract, not llama.cpp
# export BTX_MODEL_CUDA_LOADER=...cuda_safetensors_load  # optional hold; not generate
contrib/modelnet/btx-model path NAME
contrib/modelnet/btx-model host-profile
contrib/modelnet/btx-model load NAME
contrib/modelnet/btx-model generate NAME "Hello" --max-new-tokens 32
contrib/modelnet/btx-model unload NAME

# 6. Bounty: draft locally, then publish / search / fund on the wallet path.
# Isolated-regtest proof: test/functional/feature_modelnet_bounty_lifecycle.py
contrib/modelnet/btx-model bounty-draft "coding agent"
contrib/modelnet/btx-model bounty-draft --validate '<draft_id>'
# createbountydraft → publishbounty → searchbounties → prepare/sign/submit funding
# mine past award_height → preparebountyaward → submitbountyaward
# or, if unspent past refund_height → preparebountyrefund → submitbountyrefund
# Helper approve is not a chain spend. automatic_spend_atoms stays 0.
```

`--fits` is remaining **storage** quota, not RAM/VRAM. Unknown architecture
and pickle fail closed. CUDA `--hold --smoke` is not generate. `FREE_ONLY`
never becomes paid because a timer expired. Fund a release or bounty lot
only through an explicit wallet confirmation.

## Native Model Network (0.34.7)

**BTX is a decentralized frontier AI lab:** hard money plus an isolated
model plane. 0.34.7 connects that money to discovery, public-model
retrieval, release campaigns, creation bounties, and preservation.

Search for models by name or **what they do**. Discover new releases from
the network. Download public models from independent peers. Support a
**release campaign** to open an existing private model. Fund or pursue a
**bounty** for a capability that does not yet exist. Once you have the
artifact, run it **locally** and help preserve it.

Inference is **local after acquire**. After pieces are complete,
`exportmodelpath` rebuilds a checkout; `loadmodel` may keep SafeTensors
resident on a GPU; `generatemodel` produces tokens only when the replica
matches this host profile (GGUF+llama.cpp, allowlisted SafeTensors+
`BTX_MODEL_GENERATE`, or EXL3+`BTX_EXL3_CLI`). Unknown architectures, pickle, and custom code fail closed. EXL3 is not sent to llama.cpp.
CUDA `--hold --smoke` is not generate. BTX is not a remote inference
marketplace. Ordinary free retrieval does not require buying BTX.
Research markets use the money; they do not redefine consensus. A popular
model does not get extra monetary authority.

### Open Model Network

BTX 0.34.7 lets users discover, fund, retrieve, verify, preserve and locally
run open AI models.

- **PUBLIC** — download now
- **FUNDING** — contribute BTX to buy an existing private model into the open commons
- **JUST RELEASED** — retrieve the model from the swarm
- **BOUNTY** — fund or deliver a capability that does not yet exist

Search:

```
"qwen coder"
"coding agent"
"Japanese legal model"
```

Browse: newest models, active release campaigns, nearly funded, recently
unlocked.

Inference is **local**. Model search is **decentralized**. Peer counts are
**observed network views**, not a global census. No central account or email
is required. Automatic spend remains **zero**.

The desktop Models page provides the same search / feed / funding
experience without a terminal. Agents use structured RPC
(`searchmodels` → `getmodeleconomyentry` → download or
`preparefundmodelrelease`). They do not scrape terminals and they do not
spend unless the wallet is explicitly authorized.

#### For users

Search by name, alias, description, use case, family, architecture, tags,
or language. See observed providers, availability, public/release state, and
funding progress. Then download, fund, keep, or seed.

Network search queries may be visible to peers you query. Use
`scope: LOCAL` to keep the query on this node.

#### For model creators

Import a model, publish signed metadata, and make it public immediately —
or encrypt, create a SHA-256 `KEY_RELEASE_ONLY` campaign, let the network
discover it, take community funding, reveal the committed secret to claim,
and the model becomes a public `btx://` resource.

Build the model. Set the release target. Let the network buy it into the
open commons.

#### For AI agents

`searchmodels` → `getmodeleconomyentry` → if `downloadable_now` then
`getmodel`; elif `fundable_now` then prepare funding (wallet must sign);
else monitor `getmodelfeed` / `getmodelfeedsequence`. No email. No
autonomous spend.

Example:

```bash
btx-cli searchmodels '{"text":"coding agent","scope":"NETWORK"}'
```

Results may be public (providers observed, high availability, Download) or
fundable (release campaign · 371/500 BTX confirmed · 129 remaining). The
desktop client shows the same cards.

- Isolated helper `btx-modeld` (strict PQ1 or fail closed). Monetary
  `btxd` stays up if the helper dies.
- Default automatic spend is **zero**. `FREE_ONLY` never becomes paid
  because a timer expired.
- Model ACL, seeding, and relays never write BanMan, AddrMan, or fork
  choice.
- Remote/paid inference is **off the roadmap**. Local generate is
  `generatemodel` on a complete replica that matches this host; it never
  opens a network inference port.

Operator and researcher docs: [doc/modelnet/README.md](doc/modelnet/README.md),
[doc/modelnet/first-run.md](doc/modelnet/first-run.md),
[doc/modelnet/generate.md](doc/modelnet/generate.md),
[doc/modelnet/registry-independence.md](doc/modelnet/registry-independence.md),
[doc/modelnet/model-economy.md](doc/modelnet/model-economy.md),
[doc/modelnet/feed.md](doc/modelnet/feed.md).
People vs agents: [HUMANS.md](HUMANS.md) / [AGENTS.md](AGENTS.md).
0.34.8 optional cloud/events/watches (RPCs exist; shipping
`IS_RELEASE=true` on **v0.34.9**; helpers still fail-close if an older
helper lacks the method; live R2 WAN is **HONEST_NOT_RUN**):
[doc/modelnet/storage-backends.md](doc/modelnet/storage-backends.md),
[doc/modelnet/watches.md](doc/modelnet/watches.md).
Release notes: [doc/release-notes/release-notes-0.34.7.md](doc/release-notes/release-notes-0.34.7.md),
[doc/release-notes/release-notes-0.34.8.md](doc/release-notes/release-notes-0.34.8.md),
[doc/release-notes/release-notes-0.34.9.md](doc/release-notes/release-notes-0.34.9.md)
(shipping tag **v0.34.9**). Hosted Control Plane / walletless discovery (not a live CEX
IdP): [doc/hosted/README.md](doc/hosted/README.md),
[doc/modelnet/hcp/](doc/modelnet/hcp/).

### Model bounties (demand-side)

Release campaigns start from an **already identified** encrypted model and fund
disclosure of its release key. **Model bounties** are the opposite offer: a
requester publishes a capability need, fixed evaluation policy, council roster,
and refund timeline **before** any winning `model_id` exists. Contributors
inspect immutable signed terms, then fund **their own** escrow lots through the
wallet. Creators submit candidates; installed evaluators run the stated profiles;
council policy approvers accept an exact candidate; council transaction signers
may authorize an award transaction. There is **no** chain opcode that
automatically pays a winner — settlement is ordinary BTX spends from the
frozen script trees.

Trust label (terms and economy views):
`COUNCIL_CUSTODIAL_AUTHORITY_WITH_INDIVIDUAL_REFUND_PATHS`. Benchmarks and
reports evaluate models under stated conditions; they are **not** consensus
oracles. The council M-of-N controls the award branch and could collude or fail
to act. Each funding lot still carries the contributor’s **own** refund key on
a CLTV branch after the disclosed height if that output remains unspent; refund
does not require the council, the helper, or any indexer to cooperate. A
competing award or claim branch may still race the same UTXO.

Escrow reuses existing P2MR templates only — no new opcode:

- Contributor lot: `mr(cltv_multi_pq(locktime,m,keys…),refund(height,refund_key))`
- Staged winner payout: `mr(htlc_sha256(hash,claimant),refund(height,original_refund_key))`

This tree is **0.35.0rc1** (`CLIENT_VERSION_IS_RELEASE=true`). Bounty
coordination shipped in **v0.34.7** and continues here on the isolated
helper; the wallet still signs every spend. See
[doc/bounties.md](doc/bounties.md) and
[doc/bounty-rpc.md](doc/bounty-rpc.md).

Agents default to read-only discovery (`searchbounties`, `getbounty`,
`getbountyeconomy`). Funding, evaluation execution, and signing require explicit
user approval or a finite mandate ([AGENTS.md](AGENTS.md)).

---

## 0.34.1 monetary handover (community forks)

**v0.34.1 is the monetary-consensus handover.** Further monetary-consensus
enhancements are expected to come from **community forks and modifications,
not from a continuing operator release schedule on this line.** That is a
handover, not a roadmap.

**v0.34.15** is the last shipping tag recorded here. This candidate is
**0.35.0rc1** (`CLIENT_VERSION_IS_RELEASE=true`, `CLIENT_VERSION_RC=1`).
The Native Model Network is an **isolated in-tree plane** on the 0.34.6
monetary baseline: it does not change ExactReplay, issuance, or fork choice,
and it does not revoke this handover. See
[Native Model Network (0.34.7)](#native-model-network-0347) and
[Historical shipping baseline — v0.34.9](#historical-shipping-baseline--0349).

The two documents that make the handover real, rather than a slogan:

- [doc/btx-fork-golden-self-sufficiency.md](doc/btx-fork-golden-self-sufficiency.md)
  — how a fork adds its own ExactReplay golden, reseals against its own freeze,
  and mines without asking this line to bless a device.
- [doc/release-process.md](doc/release-process.md) — how a third party cuts
  the next seal, corpus, and tarballs from this code without the original
  machines or keys.

### What makes that claim verifiable

1. **A consensus node validates independently.** With no pin, no signers, and
   no threshold configured, it accepts a block because **this node
   ExactReplay'd it**, never because a key signed it.
2. **Archives are ADDR-only pointers.** They run `-matmulvalidation=relay`,
   report `chain_oracle=false`, and refuse to start if handed a pin, a key, a
   serve flag, a blocklist, or open attestors.
3. **Mining admission is a byte-exact TensorOps self-test**, not a
   device-name string. Any hardware that proves byte-exact INT8→INT32 GEMM
   qualifies, regardless of vendor.
4. **The golden manifest is a local mining-admission belt, not a network
   blessing.** A fork adds its own row, rebuilds, reseals against **its**
   freeze, and other nodes ExactReplay the resulting blocks regardless of
   whose manifest produced them. Do not ask this repository to bless a
   golden.
5. **`-miningpeermesh`** means the mining peer set is no longer hardcoded to
   operator domains. When set, it replaces the compiled list entirely.
6. **Observed in production:** the network produced and accepted blocks up to
   **199328** while both operator nodes sat at **199300**. Consensus formed
   without us.

### What is still ours (say this plainly)

A handover document that hides remaining dependencies is not a handover.

- **Bootstrap still depends on operator-run hosts.** The three DNS seeds
  (`node.btx.dev`, `node.btxchain.org`, `node.btx.tools`) and **both** compiled
  fixed seeds in `src/chainparamsseeds.h` resolve to operator-run machines.
  New-node introduction currently goes through us. The fix is community-run
  seeds across distinct ASNs, regenerated into `chainparamsseeds.h`. That is
  an invitation, not a future operator deliverable from this repo.
- **Trusted-mode nodes follow a pin they configured, not a compiled-in key.**
  That mode is opt-in and only for CPU-only machines that cannot ExactReplay.
  After v0.34.1 the original operator does not commit to running signers; see
  [Notice to trusted-mirror operators](#notice-to-trusted-mirror-operators-repoint-or-move-to-consensus).
  Consensus miners and GPU full nodes do not use it.

### Notice to trusted-mirror operators: repoint or move to consensus

If you run `-matmulvalidation=trusted`, read this before upgrading.

**The pin is your choice, not ours.** There is no compiled-in signer key
anywhere in this tree — `grep` `chainparams.cpp` and you will not find one.
Your `-matmultrustedpubkey` entries and your `-matmultrustedthreshold` are
config lines you own. They point at whichever GPU nodes *you* decided to
trust. If that is currently the original operator's keys, it is because those
were the keys that existed, not because the software prefers them.

**We are stepping back.** After v0.34.1 the original operator no longer
commits to running attestation signers. Nodes in `trusted` mode follow a pin;
if the keys you have listed stop signing, your node stops advancing. That is
not a defect, it is what delegated validation means.

**Your options, in order of preference:**

1. **Move to `-matmulvalidation=consensus`.** This is the real fix. A consensus
   node needs no pin, no signers, and no threshold — it accepts a block because
   *this node* ExactReplay'd it. It requires a GPU that passes the byte-exact
   TensorOps self-test. No permission from anyone is involved.
2. **Repoint the pin at signers you actually trust.** Any GPU node running a
   local signing key can attest. Configure two independent ones and keep
   `-matmultrustedthreshold=2`. Mainnet refuses a 1-of-1 quorum for good
   reason: a single stolen key would be sole proof-of-work authority for your
   node.
3. **Revoke specific keys without changing your pin** using
   `-matmulattestationblocklist=<hex>`. Attestations from a blocked key are
   never counted, even if the key is still listed. It is fail-closed: a block
   that would leave you below your own threshold is refused.

**What a trusted mirror is not.** The startup banner says it plainly — a
trusted mirror performs ordinary block, body, and script validation but
delegates the Profile-1 ExactReplay verdict to a configured quorum. It is not
an independently validating full node. That is a reasonable trade for a
CPU-only machine. It should be a deliberate choice, not an inherited default.

Consensus miners and GPU full nodes are unaffected by any of this. They never
consult a pin.

## Automatic convergence (0.34.5)

A node that has fallen behind the majority — inherited datadir, frozen
tip, or a parked deep fork — recovers on binary upgrade with no operator
action, no `invalidateblock`, and no snapshot surgery. Header sync walks
forward from the batch terminal. GPU ExactReplay budget is spent on the
lowest unverified body whose parent is connectable. A stale node
(default 600s) may acquire at most two strictly-heavier competing towers
out to tip+2048.

Switching onto an acquired deep fork stays gated. A parked deep majority
fork is un-parked only once its entire suffix is locally
ExactReplay-verified (`BLOCK_HAVE_DATA` + `BLOCK_EXACT_REPLAY_VERIFIED`,
a bit set only by a local byte-exact re-execution of the block's MatMul
PoW). A forged or header-only tower fails that re-execution and stays
parked. The depth-6 dump-and-run park is intact.

Recovery is permissionless: the node re-derives majority truth by
re-running the GPU-native proof of work, not by trusting a peer, a
signed checkpoint, a quorum shortcut, or a CPU oracle. Details:
[0.34.5 release notes](doc/release-notes/release-notes-0.34.5.md).

## MatMul v4.7 transition

Mainnet Epoch A uses one atomic `nMatMulV4Height = nMatMulBMX4CHeight =
nMatMulRCHeight = 185000` tuple. Testnet and signet heights remain disabled, as
do Epochs B–D, DRLT, and coupled RC. EncDr ExactReplay digest is unchanged
(`b4777985…`).

The transition deliberately separates verification authority from workload
size:

1. **Epoch A:** Profile 1 mining with epsilon-zero ExactReplay required for
   every claimed block; succinct proofs may run only as optional shadow data.
2. **Epoch B:** Profile 1 with both a mandatory durable proof and ExactReplay.
3. **Epoch C:** Profile 1 with the succinct proof as consensus authority;
   ExactReplay becomes an optional audit.
4. **Epoch D:** Profile 2 with succinct-proof authority, activated at a
   separate height with its own workload/difficulty calibration.

Profile 1 is the live ExactReplay epoch. Profile 2 is retained
for the later proof-authoritative workload; it is not a routine-replay
requirement for Epoch A. The 182-byte digest-only header and header-derived
work statement are preserved across the transition. See the
[canonical transition roadmap](doc/btx-matmul-v4.7-transition-roadmap.md)
and [ExactReplay launch-candidate gates](doc/matmul-v4-exact-replay-launch-candidate.md).

While Epoch A still uses ExactReplay as consensus authority, a validating
node runs `-matmulvalidation=consensus` and needs no pin. CPU archives that
cannot ExactReplay may opt into trusted-mirror with attestors they choose;
that is community-fork topology, not a shipped signer set. The 0.34.1
monetary handover still applies. This tree is **0.35.0rc1**. Historical
notes live in
[doc/btx-gpu-verified-network-transition.md](doc/btx-gpu-verified-network-transition.md).

**Shielded pool (closed).** The pool operated from genesis. At height
**199300** it is closed in both directions: no new shielded credits, no
shielded spends, remaining balance treated as burned. Nodes past that height
do not maintain shielded state. Pre-close history (125000/128000 sunset rules,
Smile v2 launch figures, ring-size notes) is documentation of a finished
feature, not a live surface. See [Shielded Pool](#shielded-pool).

---

## GPU-verified network (three-phase)

That three-phase topology is **community-fork work**. The 0.34.1 monetary
handover still applies. This tree is **0.35.0rc1**.

Profile 1 ExactReplay is the Epoch-A consensus check. It needs a qualified
GPU. The recommended mode is `-matmulvalidation=consensus`: **this node**
ExactReplays and needs no attestor pin. The network designates no canonical
ExactReplay attestors.

CPU-only machines that cannot ExactReplay may **opt in** to
`-matmulvalidation=trusted` and pin attestors they independently trust and
can reach. Public IBD/RPC seeds can stay on ordinary VPS hardware only
under that operator-trust topology, not as independent validation.
Discover reachable attestors/archives via the
`MATMUL_ATTESTATION_ARCHIVE` / `MATMUL_TRUSTED_MIRROR` service flags.
Prefer M≥2 independent signers. There is no shipped default pin; following
a stale unpublished set rejects real attestations as `untrusted-signer`.

The project is moving the public introduction layer off MatMul authority
in three releases so the public network does not take on unsustainable GPU
infra before difficulty, peering, and attestor diversity can carry it:

1. **Consensus dump floor + CPU archives as light clients of a local pin.**
   Mainnet `nBits` cannot go easier than compact `0x1f0a3d70` from height
   **191714** (ASERT half-life 14400 at 191715). P2P catch-up is fixed so
   CPU archives can pull headers and attestations from GPU peers they
   chose to follow. Still an operator-trust topology, not independent
   validation. Still 1-of-1 if the operator pins a single key.
2. **Add GPU attestors you trust (M-of-N).** Repeat `-matmultrustedpubkey`,
   raise `-matmultrustedthreshold`. Archives that remain CPU stay on
   `trusted` with **your** keys. Independent miners keep talking to seeds.
   Adding `N` with `M=1` is only availability; `M≥2` is what removes a
   single key as PoW authority for that archive.

```ini
# Default validating node: ExactReplay, no pin.
matmulvalidation=consensus
# Opt-in trusted-mirror (CPU-only). Supply YOUR keys — none ship:
# matmulvalidation=trusted
# matmultrustedpubkey=<compressed secp256k1 of an attestor you trust>
# matmultrustedpubkey=<second independent attestor>
# matmultrustedthreshold=2
```

```bash
btx-cli getmatmultrustedstatus
# consensus default: configured=false (no pin). That is expected.
# trusted opt-in: configured=true and trusted_signer_pubkeys = the keys
# you listed, not a repository-published set.
```

A miner that omits a pin still ExactReplays. `getmatmulattestedtip` is
empty until you pin attestors you can reach; that is telemetry, not
consensus. Do not load `-matmulattestationsignerkeyfile` on a miner.
3. **Convert public seeds to discovery relays.** Each public DNS/`addnode`
   host runs `-matmulvalidation=relay`: ADDR only, no pin, no GETMMATTEST,
   no `NODE_NETWORK`. Archives that opt into trusted-mirror follow GPU
   attestors they pin locally; GPU attestors stay off DNS (`-discover=0`).
   See
   [doc/design/0.34-discovery-relay.md](doc/design/0.34-discovery-relay.md).

Full contract, roll order, and what is *not* dropped (Epochs B–D, light
clients, `nBits` as difficulty):
[doc/btx-gpu-verified-network-transition.md](doc/btx-gpu-verified-network-transition.md).
Trusted-mirror mechanics:
[doc/btx-matmul-trusted-rpc-mirrors.md](doc/btx-matmul-trusted-rpc-mirrors.md).

---

## Chain Parameters

| Parameter | Value |
|---|---|
| **PoW Algorithm** | MatMul PoW (matrix multiplication over F_{2^31 - 1}) |
| **Block Time** | 90 s target spacing from genesis |
| **Block Limits** | 24 MB serialized, 24 MWU weight, 480k sigops cost |
| **Max Supply** | 21 000 000 BTX |
| **Initial Block Reward** | 20 BTX |
| **Halving Interval** | 525 000 blocks |
| **Difficulty Adjustment** | ASERT (aserti3-2d), per-block, active from block 0 |
| **Address Format** | Bech32m witness v2 P2MR: `btx1z...` (HRP `btx`) |
| **Shielded Address Format** | `btxs1...` (Bech32m shielded) |
| **Mainnet P2P Port** | 19335 |
| **Mainnet RPC Port** | 19334 |
| **Consensus Outputs** | P2MR-only witness v2 `OP_2 <32>` + `OP_RETURN` (mainnet/testnet/testnet4) |
| **Consensus Features** | Reduced-data limits from genesis (BIP 110-style) |
| **PQ Signatures** | ML-DSA-44 (primary) + SLH-DSA-SHAKE-128s (backup) via witness v2 P2MR |
| **Shielded Pool** | Lattice-based confidential transactions, active from genesis; new shielded credits disabled at block 125000 |
| **Default Shielded Ring Size** | 8 |
| **Supported Shielded Ring Sizes** | 8..32 on the current wire / consensus surface |
| **Dandelion++ Relay** | Stem-then-fluff privacy relay, activates at block 250 000 |

### Block Reward Schedule

| Block Range | Reward |
|---|---|
| 0 -- 524 999 | 20 BTX |
| 525 000 -- 1 049 999 | 10 BTX |
| 1 050 000 -- 1 574 999 | 5 BTX |
| 1 575 000 -- 2 099 999 | 2.5 BTX |
| ... | halves every 525 000 blocks until 0 |

---

## MatMul Proof of Work

MatMul PoW is an AI-infrastructure-friendly proof of work based on the paper
*"Proofs of Useful Work from Arbitrary Matrix Multiplication"*
(Komargodski, Schen, Weinstein —
[arXiv:2504.09971](https://arxiv.org/abs/2504.09971), April 2025).

Instead of brute-force hashing, miners perform matrix multiplications over a
Mersenne prime field (q = 2^31 - 1). The core work unit — large dense matrix
multiplication — is the same operation that dominates GPU workloads for
training and **local** inference. That is why a BTX node already has
compute. The 0.34.7 Native Model Network then **delivers models and
optional payment** to that node. BTX does not sell remote inference and
does not expose an inference endpoint.

> **MatMul v4.7 Resident Curriculum — Epoch A is live at height 185000.**
> The implementation preserves the 182-byte digest-only header and a
> header-derived work statement, but divides the consensus change into four
> separately activated epochs:
>
> - **A:** Profile 1 with epsilon-zero ExactReplay authority and optional
>   shadow proofs.
> - **B:** Profile 1 with a mandatory durable proof **and** ExactReplay.
> - **C:** Profile 1 with the succinct proof as authority; ExactReplay becomes
>   optional audit policy.
> - **D:** Profile 2 with proof authority and an atomic workload/difficulty
>   recalibration.
>
> Profile 1 is four sequential rounds, 16 FFN layers, `b_seq=16,384`, and
> `T_leaf=1,024`. Profile 2 is approximately 16 times heavier and is not a
> routine validator requirement at launch. Sampled/Freivalds carriers and
> unfinished GKR/FRI machinery are never allowed to silently become
> authority. Mainnet schedules Epoch A at the release-selected atomic `H_A`
> (v4 = BMX4C = RC, with a final-binary RC ASERT rescale);
> testnet and signet heights remain disabled, and Epochs B–D require
> separate future activation heights. See the
> [canonical roadmap](doc/btx-matmul-v4.7-transition-roadmap.md) and
> [Epoch-A launch gates](doc/matmul-v4-exact-replay-launch-candidate.md).

### MatMul v4.7 — Profile 1 ExactReplay build and measurement

The Epoch-A consensus oracle is full Profile 1 ExactReplay. Accelerated
implementations must be byte-identical to the portable reference. In
production `strict-device` mode, a device mismatch is a local accelerator
failure: the block remains retryable and the announcing peer is neither
punished nor given a cached invalid verdict. It does NOT quarantine the
provider -- a sole device disagreement cannot take a healthy provider out of
service (`IsUnconfirmedMismatch`); only an `ExecutionFailure` is quarantinable
(`IsQuarantinableExecutionFailure`, src/matmul/matmul_v4_rc_gkr.cpp). The
portable oracle is available only through the explicit pre-activation
`auto-fallback` or offline `cpu-diagnostic` policies; it is not an automatic
inline production retry.

**Build with full acceleration.** The portable CPU path remains the
deterministic oracle, not the Epoch-A performance baseline:

```bash
# CUDA (e.g. sm_120 / Blackwell-class; see src/CMakeLists.txt for native MXFP4 recipes)
cmake -B build -DBTX_ENABLE_CUDA_EXPERIMENTAL=ON -DBTX_CUDA_ARCHITECTURES=120
# AMD ROCm/HIP and Apple Metal are selected the same way via their backend TUs.
cmake --build build -j
```

**Select the mining backend** (auto-detects the best admissible device by
default; override per run):

```bash
BTX_MATMUL_V4_BACKEND=auto   # developer convenience; may resolve to CPU
BTX_MATMUL_V4_BACKEND=cuda   # request a specific backend
BTX_MATMUL_V4_BACKEND=cpu    # force the portable scalar path
```

Production qualification must additionally require the requested backend and
fail on any fallback; selecting a backend name without checking device
coverage telemetry is not certification.

**Benchmark Profile 1 end to end:**

```bash
cmake --build build --target matmul-v4-rc-harness
BTX_MATMUL_V4_BACKEND=metal \
  build/bin/matmul-v4-rc-harness \
  --base-production --episodes 100 --backend metal \
  --source-revision "$(git rev-parse --short=12 HEAD)" \
  --out profile1-metal-loaded-100.json
```

Use the strict CUDA equivalent on NVIDIA. Activation review requires at least
100 continuous dimension-bound samples, frozen cross-machine digest parity,
and actual-consensus back-to-back/reorg scenarios—not a toy run, sampled
carrier timing, or a Profile 2 replay.

### Currently active pre-v4.7 algorithm

### How It Works

1. **Seed derivation**: Two deterministic seeds (`seed_a`, `seed_b`) are derived
   from the previous block hash and current height. Miners cannot choose
   favorable matrices.

2. **Matrix generation**: Seeds expand into two n x n matrices (A, B) over F_q.

3. **Noise injection**: A low-rank noise perturbation (rank r) is generated from
   the block header and nonce, producing A' = A + E and B' = B + F. This
   prevents precomputation.

4. **Matrix multiplication**: The miner computes C' = A' x B' — a standard
   dense matrix product.

5. **Transcript hashing**: The result is canonicalized into block-sized chunks,
   compressed with a deterministic vector, and hashed with SHA-256.

6. **Difficulty check**: If the transcript hash meets the target, the block is
   valid.

### Two-Phase Validation

- **Phase 1** (O(1)): Checks header fields, dimension bounds, seed validity,
  and that the digest meets the target. Every node runs this on every block.
- **Phase 2** (O(n^3)): Reconstructs matrices, performs the full multiplication,
  and verifies the transcript hash. Rate-limited to 8 verifications per peer
  per minute. Only applied to recent blocks (last 1000 on mainnet).

From block `61000`, mainnet validation switches to the
product-committed digest path for MatMul proof-of-work hardening. The
historical bootstrap/ASERT/pre-hash mainnet schedule remains frozen at
`50000`; only the newer post-launch hardening activations live at `61000`.
The current source of truth for that transition and its regression coverage is
[doc/btx-matmul-product-digest-mining-fix-2026-04-03.md](doc/btx-matmul-product-digest-mining-fix-2026-04-03.md).

### Parameters by Network

| Parameter | Mainnet | Testnet | Regtest |
|---|---|---|---|
| Matrix dimension (n) | 512 | 256 | 64 |
| Transcript block size (b) | 16 | 8 | 8 |
| Noise rank (r) | 8 | 4 | 4 |
| Pre-hash epsilon bits | 10 (18 from block 50 000) | 10 | 10 |
| Validation window | 1000 | 500 | 10 |
| Phase 2 ban threshold | 3 | unlimited | unlimited |

### Block Header

The BTX block header extends Bitcoin's 80-byte header:

```
nVersion        (4 bytes)      Block version
hashPrevBlock   (32 bytes)     Previous block hash
hashMerkleRoot  (32 bytes)     Transaction merkle root
nTime           (4 bytes)      Block timestamp
nBits           (4 bytes)      Difficulty target (compact)
nNonce64        (8 bytes)      64-bit mining nonce
matmul_digest   (32 bytes)     SHA-256 of MatMul transcript
matmul_dim      (2 bytes)      Matrix dimension used
seed_a          (32 bytes)     Deterministic seed for matrix A
seed_b          (32 bytes)     Deterministic seed for matrix B
```

Total serialized header: ~182 bytes.

For the full MatMul PoW specification, see
[doc/btx-matmul-pow-spec.md](doc/btx-matmul-pow-spec.md).

---

## Post-Quantum Cryptography

BTX implements **NIST-standardized post-quantum digital signatures** through a
new output type called **P2MR** (Pay-to-Merkle-Root), activated as **witness
version 2**.

### Algorithms

| Algorithm | Role | Pubkey | Signature | Type |
|---|---|---|---|---|
| **ML-DSA-44** (Dilithium) | Primary | 1312 bytes | 2420 bytes | Lattice-based |
| **SLH-DSA-SHAKE-128s** (SPHINCS+) | Backup | 32 bytes | 7856 bytes | Hash-based |

BTX keeps ML-DSA-44 as the active primary algorithm today. Falcon-512 is not
enabled yet, but this branch reserves P2MR soft-fork slots for a future Falcon
activation path once implementations, audits, and operational tooling are
mature enough to ship safely.

### P2MR Design

P2MR uses a **hybrid two-leaf Merkle tree**:

- **Primary leaf**: `<1312-byte-pubkey> OP_CHECKSIG_MLDSA` — lattice-based
  ML-DSA-44 signature for everyday transactions.
- **Backup leaf**: `<32-byte-pubkey> OP_CHECKSIG_SLHDSA` — stateless
  hash-based SLH-DSA signature for key-compromise recovery.

The witness program is a 32-byte Merkle root: `OP_2 <merkle-root>`. Addresses
use Bech32m encoding with witness version 2, giving the prefix `btx1z...`.

### Script Opcodes

| Opcode | Function |
|---|---|
| `OP_CHECKSIG_MLDSA` | Verify ML-DSA-44 signature against P2MR sighash |
| `OP_CHECKSIG_SLHDSA` | Verify SLH-DSA-SHAKE-128s signature against P2MR sighash |
| `OP_CHECKSIGADD_MLDSA` | Accumulate ML-DSA signature result for threshold multisig |
| `OP_CHECKSIGADD_SLHDSA` | Accumulate SLH-DSA signature result for threshold multisig |
| `OP_CHECKTEMPLATEVERIFY` | Enforce CTV template hash in P2MR leaves |
| `OP_CHECKSIGFROMSTACK` | Verify externally provided message signatures in P2MR leaves |

Reserved for future P2MR soft forks and intentionally left inactive today:

| Reserved Opcode | Current Meaning |
|---|---|
| `OP_CHECKSIG_FALCON` | P2MR `OP_SUCCESS` reservation for future Falcon checksig |
| `OP_CHECKSIGADD_FALCON` | P2MR `OP_SUCCESS` reservation for future Falcon multisig |
| `OP_CHECKSIGFROMSTACK_FALCON` | P2MR `OP_SUCCESS` reservation for future Falcon CSFS/oracle paths |

### Wallet Integration

- **Descriptor format**: `mr(<mldsa-key>,pk_slh(<slhdsa-key>))`, plus CTV/CSFS
  leaf forms `ctv(...)`, `ctv_pk(...)`, `csfs(...)`, and `csfs_pk(...)`
- **Multisig descriptors**: `mr(multi_pq(...))` and `mr(sortedmulti_pq(...))`
- **Timelocked multisig descriptors**: `mr(cltv_multi_pq(...))`,
  `mr(csv_multi_pq(...))`, `mr(ctv_multi_pq(...))`, plus sorted variants
- **Miniscript integration**: P2MR context supports PQ key and threshold fragments
- **HD derivation**: Purpose `87h` for P2MR descriptors
- **Relay policy**: P2MR-only enforcement with watch-only guardrails

For the full PQ specification and tutorials, see:
- [doc/btx-pqc-spec.md](doc/btx-pqc-spec.md)
- [doc/btx-pq-multisig-spec.md](doc/btx-pq-multisig-spec.md)
- [doc/btx-pq-multisig-tutorial.md](doc/btx-pq-multisig-tutorial.md)
- [doc/btx-key-management-guide.md](doc/btx-key-management-guide.md)
- [doc/falcon-softfork-readiness-analysis-2026-03-29.md](doc/falcon-softfork-readiness-analysis-2026-03-29.md)

---

## Shielded Pool

BTX **had** a shielded transaction pool, active from genesis, using
lattice-based zero-knowledge proofs. **As of height 199300 the pool is
closed in both directions.** The remaining shielded balance is treated as
burned. Nodes past that height do not maintain shielded state, do not
accept shielded transactions, and do not run shielded proving or
verification as live work. Coinbase auto-shielding is inert on mainnet
past the close (`-autoshieldcoinbase` does not reopen the pool).

The shielded pool's value soundness is covered by a tiered formal-verification
suite — an accounting firewall (turnstile / supply floor / velocity cap), the
C-002 verifier-relation bindings (serial↔key and value/inflation), and a
reduction of forgery hardness to Module-SIS — with 21 machine-checked
obligations plus paper-rigorous proofs per tier. See
[formal-verification/PLAN.md](formal-verification/PLAN.md) (run `python3
formal-verification/run_all.py`).

### Production Status

As of `2026-03-23`, the pre-sunset reset-chain launch architecture was:

- `DIRECT_SMILE` as the default direct `z_sendmany` backend,
- default direct ring size `8`, configurable up to `32` on the current wire
  surface via `-shieldedringsize`,
- wallet-built transparent deposit (`z_shieldcoinbase` and compatible
  coinbase-only `z_shieldfunds` sweeps after `61000`),
  fully shielded direct send, note merge, and mixed shielded-to-transparent
  unshield all running on the `v2_send` transaction family,
- shared-ring `BATCH_SMILE` ingress on the pre-sunset bridge-in path,
- full account-leaf payloads committed in registry state so future spend
  reconstruction comes from authenticated consensus data,
- lean consumed-leaf transaction witnesses on wire
  (`leaf_index + account_leaf_commitment + sibling_path`),
- egress, rebalance, and settlement flows aligned with the same shielded state
  model,
- legacy MatRiCT and receipt-backed ingress retained only as non-launch
  residual tooling.

Those pre-close sunset rules (block `125000` / `128000`) are historical.
**Height 199300 is the close:** both directions disabled, remaining
balance burned, no shielded state on nodes past that height.

The hard-fork launch protocol is final for this chain. Larger recursive CT
anonymity sets are not part of that protocol and are explicitly rejected by
prover and verifier instead of falling back to the old prototype multi-level CT
branch.

Current measured launch-surface figures on the pre-`61000` baseline surface are:

- headline mixed-L1 throughput at a `50/50` block-space split between
  direct `1x2 v2_send` and a canonical transparent `1-in/2-out` P2MR send:
  `3,263 tx/block`, about `36.26 TPS` at `90 s`
  (`199` shielded + `3,064` transparent)
- proofless deposit `v2_send` (prefork compatibility only; not part of the
  post-`61000` direct-send readiness surface): `19,172` bytes, `221 ms`
  sample build, `1,251 tx/block` (`13.90 TPS` at `90 s`)
- live wallet `1x2 v2_send`: `60,218` bytes, `22.71 s` sample wallet first-prove,
  `398 tx/block` at the 24 MB serialized cap.
- canonical redesign-report `1x2 v2_send`: `60,110` bytes,
  `51,099` proof bytes, `10.20 s` build, `304.26 ms` verify,
  `399 tx/block`.
- `2x2 v2_send`: `70,272` bytes, `61,091` proof bytes, `7.29 s` build,
  `481.09 ms` verify, `341 tx/block`.
- `2x4 v2_send`: `101,918` bytes, `84,111` proof bytes, `5.09 s` build,
  `538.55 ms` verify, `235 tx/block`.
- mixed unshield `v2_send` (prefork compatibility only; post-`61000` unshield
  moves to bridge/egress): `44,330` bytes, `10.88 s` sample build,
  `541 tx/block` (`6.01 TPS`)
- Smile ingress `63 leaves / 8 spends / 8 proof shards / 1 reserve`:
  `312,364` bytes, `281,622` proof bytes, `109.86 s` build,
  `5.69 s` verify, `76 tx/block`
  (`4,788` represented ingress leaves / block at the proven launch ceiling).
- `32-output v2_egress`: `470,168` bytes, `433` proof bytes,
  `463.14 ms` full pipeline, `9.99 ms` verify, `51 tx/block`
  (`1,632` represented outputs / block).
- representative rebalance / settlement capacity from the live netting report:
  - `32x95`: rebalance `38,073` bytes / `6,880` proof bytes /
    `2.63 ms` build / `0.36 ms` validate / `630 tx/block`
  - `64x99`: rebalance `75,753` bytes / `13,760` proof bytes /
    `6.22 ms` build / `0.63 ms` validate / `316 tx/block`
  - settlement anchors remain `433` proof bytes and scale to `2,400 tx/block`
    by shielded verify units

These are the current measured launch-surface figures for the reset-chain
Smile-default protocol. For the current architecture, readiness report, and
benchmark details, see
[doc/btx-shielded-production-status-2026-03-20.md](doc/btx-shielded-production-status-2026-03-20.md).
For the completed genesis-reset launch checklist, see
[doc/btx-smile-v2-genesis-readiness-tracker-2026-03-20.md](doc/btx-smile-v2-genesis-readiness-tracker-2026-03-20.md).
For the post-launch proof-size / TPS optimization workstream built on that
baseline, see
[doc/btx-smile-v2-optimization-tracker-2026-03-21.md](doc/btx-smile-v2-optimization-tracker-2026-03-21.md)
and
[doc/btx-postlaunch-optimization-roadmap.md](doc/btx-postlaunch-optimization-roadmap.md).
For the shielded hardening fork at `61000`, audit closeout, and remaining
security roadmap, see [doc/security/README.md](doc/security/README.md).
For the transaction-family migration and mixed send benchmark details, see
[doc/btx-smile-v2-transaction-family-transition-2026-03-23.md](doc/btx-smile-v2-transaction-family-transition-2026-03-23.md).
The mixed headline assumes a `24 MB` serialized block cap, `90 s` target block
time, `12 MB` reserved for direct `1x2 v2_send` at `60,218` bytes, and
`12 MB` reserved for a measured transparent `witness_v2_p2mr` send at
`3,916` bytes.

The shielded pool is built on lattice-based confidential transaction protocols
providing:

- **Confidential amounts**: Pedersen-style commitments hide transaction values
- **Ring signatures**: Each spend references a ring of decoy commitments,
  hiding the true input among decoys
- **Range proofs**: Prove output values are non-negative without revealing them
- **Balance proofs**: Cryptographic guarantee that inputs equal outputs plus fees
- **Nullifier-based double-spend prevention**: Each note produces a unique
  nullifier; the global nullifier set prevents replay

### Transaction Types

| Type | Description |
|---|---|
| **Shield** (transparent -> shielded) | Prefork compatibility deposit on proofless `v2_send`; post-`61000` general public-flow `V2_SEND` is retired, and all new shielded credits are disabled at the `125000` shielded sunset |
| **Unshield** (shielded -> transparent) | Prefork compatibility unshield on mixed `v2_send`; post-`61000` transparent settlement moves to explicit bridge/egress surfaces |
| **Fully shielded** (shielded -> shielded) | Transfer within the pool on post-fork `DIRECT_SMILE` `v2_send` |

### Auto-Shield Coinbase

Automatic coinbase shielding is disabled by default. If an operator explicitly
starts a pre-sunset test or compatibility node with `-autoshieldcoinbase=1`,
the wallet may sweep mature coinbase outputs before shielded pool credits are
disabled. At and after the configured pool-credit disable height (`125000` on
mainnet), the wallet auto-shield path is inert to avoid building transactions
consensus will reject.

```bash
# Default production behavior: leave auto-shield off.
btxd

# Historical/pre-sunset compatibility only.
btx-cli z_shieldcoinbase
```

### Shielded RPCs

| RPC | Description |
|---|---|
| `z_getnewaddress` | Generate a new shielded address |
| `z_listaddresses` | List all shielded addresses in the wallet |
| `z_getbalance` | Shielded balance with optional minimum confirmations |
| `z_gettotalbalance` | Combined transparent + shielded balance |
| `z_listunspent` | List unspent shielded notes |
| `z_sendmany` | Historical/pre-sunset shielded-recipient sends; after sunset, only strict transparent exits can be accepted |
| `z_shieldcoinbase` | Historical/pre-sunset mature coinbase shielding compatibility |
| `z_shieldfunds` | Historical/pre-sunset transparent shielding compatibility; after `61000`, limited to mature coinbase compatibility sweeps and disabled once new pool credits are disabled |
| `z_mergenotes` | Historical/pre-sunset note consolidation; disabled after the shielded sunset |
| `z_viewtransaction` | Decode shielded transaction details (with viewing keys) |
| `z_exportviewingkey` | Export KEM viewing key for auditors |
| `z_importviewingkey` | Import viewing key for watch-only monitoring |

### Selective Disclosure (View Grants)

Transactions can include **CViewGrant** entries that encrypt viewing keys to
designated auditors using ML-KEM. This allows selective transparency for
compliance or audit workflows without compromising privacy for other
participants. Up to 8 view grants per transaction.

For detailed setup and operations, see
[doc/btx-shielded-pool-guide.md](doc/btx-shielded-pool-guide.md). For the
focused bridge view-grant production gate, see
[doc/btx-bridge-view-grants-readiness.md](doc/btx-bridge-view-grants-readiness.md).

---

## Dandelion++ Transaction Relay

BTX implements **Dandelion++** (BIP 156), a privacy-enhancing protocol for
transaction relay that prevents adversaries from linking transactions to their
originating IP addresses.

### How It Works

1. **Stem phase**: The originating node sends the transaction to one randomly
   chosen peer. That peer forwards it to one more peer, creating a random walk
   (~10 hops expected).

2. **Fluff phase**: After stem relaying, a node probabilistically (10% per hop)
   transitions the transaction to standard diffusion relay, making it appear to
   originate from the fluff point.

| Parameter | Value |
|---|---|
| Activation Height | Block 250 000 |
| Service Flag | `NODE_DANDELION` (bit 30) |
| Epoch Interval | ~600 s |
| Stem Probability | 90% per hop |
| Relay Destinations | 2 outbound peers per epoch |
| Embargo Timer | Exponential, mean 39 s |

```bash
# Disable Dandelion++ (opt-out, default: enabled)
btxd -dandelion=0
```

For the full protocol specification, see
[doc/dandelion-pp-implementation-spec-v2.md](doc/dandelion-pp-implementation-spec-v2.md).

---

## CTV + CSFS Covenants

P2MR includes covenant and oracle primitives:

- **CTV (`OP_CHECKTEMPLATEVERIFY`)**: Template-constrained spends for vaults
  and payment trees.
- **CSFS (`OP_CHECKSIGFROMSTACK`)**: Message-based oracle signatures (ML-DSA-44
  or SLH-DSA-128s) with optional spender CHECKSIG.
- **DoS hardening**: Explicit validation-weight charging for ML-DSA, SLH-DSA,
  and CSFS; 10,000-byte consensus caps for P2MR script elements.

L2 profile: Supported constructions include CTV vaults/payment trees and CSFS
delegation closes. `SIGHASH_ANYPREVOUT` (APO) is not implemented.

---

## Building from Source

### Requirements

- **C++ compiler**: GCC 11.1+ or Clang 16.0+
- **CMake**: 3.22+
- **Boost**: 1.73.0+
- **libevent**: 2.1.8+
- **Python**: 3.10+ (for functional tests)

Optional: SQLite 3.7.17+ (descriptor wallets), Qt 5.11+/6.2+ (GUI).
ZeroMQ 4.0+ is required by the default shipped-node configuration.
The tested macOS recipe below uses the versioned Boost 1.85 Homebrew formula;
do not let an existing build directory mix it with another Boost header tree.

The source-build baseline is Ubuntu 22.04 LTS (glibc 2.35) with GCC 11.1+.
The prebuilt Linux archives do **not** share that floor: the
`*-x86_64-linux-gnu*.tar.gz` assets published for v0.34.8-rc1 are linked
against `GLIBC_2.38` and `GLIBCXX_3.4.32`, so they load on Ubuntu 24.04 and
Debian 13 but not on Ubuntu 22.04 or Debian 12. The `GLIBCXX_*` / `CXXABI_*`
libstdc++ nodes are a separate requirement from the libc node, and `ldd`
showing no missing `.so` names covers neither. Build from source on the older
LTS, or see [doc/linux-release-builds.md](doc/linux-release-builds.md) and
[doc/btx-download-and-go.md](doc/btx-download-and-go.md).

The published 0.35.0rc1 Linux archive is a separate set from those 0.34.8
assets. In the rc1 report, `btxd` still loads at `GLIBC_2.38`, while `btx-qt`
and the bundled GnuTLS need `GLIBC_2.43`. That `btxd` imports OpenSSL 3.2
from the archive's `lib/` directory. Point only that process at `lib/`.

### Linux (Ubuntu/Debian)

The commands below are the supported source-build path on Ubuntu 22.04/Debian
12; they do not make the prebuilt archives load there.

`python3-zmq` is the Python test helper. The C++ library for `-DWITH_ZMQ=ON`
(the CMake default) is `libzmq3-dev`.

```bash
sudo apt-get update
sudo apt-get install -y build-essential cmake pkg-config \
  libboost-dev libevent-dev libsqlite3-dev \
  libzmq3-dev libssl-dev python3 python3-zmq

cmake -B build -DBUILD_GUI=OFF -DWITH_MODELNET=OFF
cmake --build build -j$(nproc)
```

`WITH_MODELNET=ON` (the CMake default) needs OpenSSL **3.5+** with
**ML-KEM-768** and **ML-DSA-44**. Ubuntu 22.04 and 24.04 apt ship OpenSSL
**3.0.x** (`libssl-dev`); that cannot host the helper, and Homebrew
`openssl@3` is not a Linux prefix. Either build OpenSSL 3.5 into a prefix
and pass `-DOPENSSL_ROOT_DIR=/path/to/openssl-3.5` together with
`-DOPENSSL_SSL_LIBRARY=.../libssl.so` and
`-DOPENSSL_CRYPTO_LIBRARY=.../libcrypto.so` so CMake does not mix 3.5
headers with the distro 3.0 libs, or keep `-DWITH_MODELNET=OFF` for a
monetary-only tree. See [doc/build-unix.md](doc/build-unix.md).

### macOS

Apple Silicon builds that validate or mine with Metal require full Xcode and
the separately downloadable Metal toolchain. The Command Line Tools alone are
not sufficient.

```bash
sudo xcode-select --switch /Applications/Xcode.app/Contents/Developer
xcodebuild -downloadComponent MetalToolchain
xcrun -f metal

brew install cmake ninja pkgconf boost@1.85 libevent zeromq libomp openssl@3

cmake -S . -B build-btx -G Ninja \
  -DCMAKE_BUILD_TYPE=Release \
  -DCMAKE_PREFIX_PATH=/opt/homebrew \
  -DBoost_INCLUDE_DIR="$(brew --prefix boost@1.85)/include" \
  -DWITH_ZMQ=ON \
  -DBTX_ENABLE_METAL=ON \
  -DBUILD_GUI=OFF
cmake --build build-btx --target btxd btx-cli -j2

./build-btx/bin/btxd -daemon -server
./build-btx/bin/btx-cli getsetupstatus
```

See the [macOS build guide](doc/build-osx.md) for GUI/model-network targets,
status checks, and troubleshooting.

### Convenience Script

```bash
scripts/build_btx.sh build-btx
```

### Windows 11 Quickstart

Use the BTX Windows wrapper for a native Windows 11 build:

```powershell
powershell -ExecutionPolicy Bypass -File .\contrib\devtools\build-btx-windows.ps1 `
  -InstallDependencies
```

That wrapper bootstraps a short-path standalone `vcpkg`, builds a
wallet-enabled headless node, and runs a regtest smoke test. See
[doc/btx-windows-11-compile-handbook.md](doc/btx-windows-11-compile-handbook.md)
for the step-by-step handbook and
[doc/build-windows-msvc.md](doc/build-windows-msvc.md) for the full Windows
build walkthrough.

For native CLI release assembly without Guix, see
`scripts/release/cut_local_release.py` together with
[doc/btx-github-release-automation.md](doc/btx-github-release-automation.md).
For the prepackaged Linux CPU/CUDA release matrix, supported GPU hardware, and
target-host driver requirements, see
[doc/linux-release-builds.md](doc/linux-release-builds.md).

If you only need the generic precompiled Windows x64 CLI archive from this
branch, use the files in `contrib/prebuilt/windows/`.

### Build Options

| Option | Default | Description |
|---|---|---|
| `BUILD_DAEMON` | ON | Build `btxd` |
| `BUILD_CLI` | ON | Build `btx-cli` |
| `BUILD_GUI` | OFF | Build `btx-qt` (default off). Linux: `qt6-base-dev qt6-tools-dev` and `-DWITH_QT_VERSION=6`. |
| `BUILD_WALLET_TOOL` | auto | Build `btx-wallet` |
| `BUILD_TESTS` | ON | Build unit test suite |
| `BUILD_BENCH` | OFF | Build benchmark binary |
| `ENABLE_WALLET` | ON | Enable wallet support |
| `WITH_SQLITE` | auto | SQLite wallet backend |
| `WITH_MODELNET` | ON | Native Model Network (`btx-modeld`, `btx-modelcheck`, `btx-open`). Needs OpenSSL 3.5+ with ML-KEM-768 / ML-DSA-44 for the helper. Monetary-only: `-DWITH_MODELNET=OFF`. |

### Platform-Specific Guides

- [Linux/Unix](doc/build-unix.md)
- [macOS](doc/build-osx.md)
- [Windows (MinGW)](doc/build-windows.md)
- [Windows (MSVC)](doc/build-windows-msvc.md)
- [Windows 11 Step-by-Step Handbook](doc/btx-windows-11-compile-handbook.md)
- [FreeBSD](doc/build-freebsd.md)

---

## Running a Node

### Fast-Start Validating Nodes

BTX releases are designed to support a fast-start validating-node workflow for
binary users: install a precompiled archive, load the latest matching rollback
snapshot, and begin using wallet, mining, and service RPCs before a full
historical sync finishes.

Fast-start support in the current tree:

- `main`: supported; compiled assumeutxo heights through **228000**
  (`01049090…`, since 0.34.12; 219000 `dc51220b…` is still compiled). Load
  `https://github.com/btxchain/btx/releases/download/assumeutxo-228000/assumeutxo-228000.dat`
  with `loadtxoutset` on a fresh chainstate. Do **not** load
  assumeutxo-199300 (`ff80e629…`) or assumeutxo-199299 (`f12a27d0…`);
  those bases are on the withdrawn 0.34.1 branch and 0.34.5 rejects them.
  A node that already loaded one of those pins must resync from an empty
  datadir.
- `regtest`: supported for default-consensus development and CI flows
- `testnet`, `testnet4`, and `signet`: snapshot tooling exists, but there are no compiled assumeutxo entries yet, so fast-start bootstrap is not currently supported there

For the current stable and prerelease archives, follow the
[manual download and checksum steps](doc/btx-download-and-go.md#download-and-verify-the-archive)
and the [fresh-chainstate snapshot steps](doc/btx-download-and-go.md#1-fast-sync-with-assumeutxo).
The signed [one-shot installer](doc/btx-download-and-go.md#signed-final-releases-btx-agent-setuppy)
requires a release that publishes its manifest, detached checksum signature and
the matching snapshot manifest for bootstrap.

On a signed release with those assets, use `--preset miner` for a pruned,
mining-oriented setup, or `--preset service` for an RPC-oriented node that is
ready to issue `easy` / `normal` / `hard` / `idle` MatMul service challenges
through `listmatmulservicechallengeprofiles`,
`getmatmulservicechallengeplan`, and
`issuematmulservicechallengeprofile`. The planner and profile RPCs now return
`issue_defaults` / `profile_issue_defaults` so agents can round-trip directly
into `getmatmulservicechallenge` or `issuematmulservicechallengeprofile`
without re-deriving difficulty math by hand. Service operators can also watch
`getdifficultyhealth.service_challenge_registry` for shared-registry health,
run `solvematmulservicechallenge` with explicit `time_budget_ms` /
`solver_threads` limits for background clients, and use the stateless final
flag on `verifymatmulserviceproof` / `verifymatmulserviceproofs` when they need
pure verification without local registry lookups. In `--json` mode, the
installer now keeps bootstrap progress on stderr and returns a machine-readable
summary that includes the installed `btxd` / `btx-cli` paths, the generated
fast-start config, and miner-preset handoff commands for
`contrib/mining/start-live-mining.sh`. For private GitHub releases, export one
of `BTX_GITHUB_TOKEN`, `GITHUB_TOKEN`, or `GH_TOKEN` first so the installer can
authenticate the release-asset downloads.

For the full operator flow, see
[doc/btx-download-and-go.md](doc/btx-download-and-go.md),
[doc/assumeutxo.md](doc/assumeutxo.md), and
[contrib/faststart/README.md](contrib/faststart/README.md).

### Starting the Daemon

```bash
# Foreground
./build/bin/btxd

# Background daemon
./build/bin/btxd -daemon

# Testnet
./build/bin/btxd -testnet -daemon

# Regtest (local testing)
./build/bin/btxd -regtest -daemon
```

### Configuration

Create `~/.btx/btx.conf`:

```ini
server=1
listen=1
port=19335

rpcuser=btxrpc
rpcpassword=your_secure_password
rpcport=19334

dbcache=4096
maxmempool=300

# Fast node (recommended):
prune=4096
# Archival node:
# prune=0

# Bootstrap peers
minimumchainwork=0
retainshieldedcommitmentindex=1
dnsseed=1
fixedseeds=1
addnode=node.btx.dev:19335
addnode=node.btxchain.org:19335
addnode=node.btx.tools:19335
```

Or generate a profile automatically:

```bash
# Fast node (recommended default)
./contrib/devtools/gen-btx-node-conf.sh fast > ~/.btx/btx.conf

# Archival node
./contrib/devtools/gen-btx-node-conf.sh archival > ~/.btx/btx.conf
```

The baseline config keeps `retainshieldedcommitmentindex=1` so shielded
wallets and assumeutxo-backed nodes restart without rebuilding the commitment
lookup index from historical shielded data. Set it to `0` only if you
intentionally want the slower externalized-retention posture.

### Checking Status

```bash
btx-cli getblockchaininfo     # Chain state, sync progress
btx-cli getpeerinfo           # Connected peers
btx-cli getmininginfo         # Mining parameters
btx-cli getmempoolinfo        # Memory pool status
```

### Data Directory

| OS | Default Path |
|---|---|
| Linux | `~/.btx/` |
| macOS | `~/Library/Application Support/BTX/` |
| Windows | `%APPDATA%\BTX\` |

---

## Wallet Operations

### Creating a Wallet

```bash
# Create a new descriptor wallet
btx-cli createwallet "mywallet"
```

Descriptor wallets are required. Default address type is `p2mr`
(`btx1z...`).

For the separately deployed browser wallet, public gateway, and detached
document-signing security boundary, see
[doc/browser-wallet-backend.md](doc/browser-wallet-backend.md). Node JSON-RPC
must remain private; browser code never receives RPC credentials.

### Receiving and Sending

```bash
# Get a new receiving address
btx-cli -rpcwallet=mywallet getnewaddress
# Returns: btx1z...

# Check balance
btx-cli -rpcwallet=mywallet getbalance

# Send BTX
btx-cli -rpcwallet=mywallet sendtoaddress "btx1z..." 1.5

# Shielded balance
btx-cli -rpcwallet=mywallet z_gettotalbalance

# Send to shielded address
btx-cli -rpcwallet=mywallet z_sendmany '[{"address":"btxs1...","amount":1.0}]'
```

### Backup

```bash
# Verify integrity before taking a production backup
btx-cli -rpcwallet=mywallet z_verifywalletintegrity

# Backup wallet file
btx-cli -rpcwallet=mywallet backupwallet "/path/to/backup.dat"

# Preferred: full encrypted bundle archive
btx-cli -rpcwallet=mywallet \
  -stdinwalletpassphrase \
  -stdinbundlepassphrase \
  backupwalletbundlearchive "/path/to/mywallet.bundle.btx"

# Restore from archive
btx-cli -stdinbundlepassphrase \
  restorewalletbundlearchive "restored" "/path/to/mywallet.bundle.btx"

# Restore a browser self-custody .btxwallet JSON bundle
btx-cli restorewalletbundle "webwallet" "/path/to/btx-wallet.btxwallet.json"

# Or import that browser bundle into an existing blank descriptor wallet
btx-cli -rpcwallet=webwallet importwalletbundle "/path/to/btx-wallet.btxwallet.json"

# Export a native descriptor wallet as a browser-compatible .btxwallet file
# This file contains plaintext PQ master seed material.
btx-cli -rpcwallet=mywallet exportwalletbundle "/path/to/mywallet.btxwallet.json"
```

### Wallet Encryption

```bash
btx-cli -rpcwallet=mywallet encryptwallet "your_passphrase"
btx-cli -rpcwallet=mywallet walletpassphrase "your_passphrase" 60
btx-cli -rpcwallet=mywallet walletlock
```

For BTX-native treasury, multisig, timelocked recovery, backup, restore, and
AI-safe operating guidance, see
[doc/btx-key-management-guide.md](doc/btx-key-management-guide.md).

## Key Management

BTX's recommended operational model is:

- descriptor wallets only
- P2MR receive/change descriptors
- watch-only coordinators for planning and accounting
- isolated signer wallets or external signers for authorization
- bundle archive backups plus restore drills

Use these docs together:

- [doc/btx-key-management-guide.md](doc/btx-key-management-guide.md)
- [doc/btx-pq-multisig-tutorial.md](doc/btx-pq-multisig-tutorial.md)
- [doc/managing-wallets.md](doc/managing-wallets.md)
- [doc/btx-shielded-pool-guide.md](doc/btx-shielded-pool-guide.md)
- [doc/external-signer.md](doc/external-signer.md)

---

## Shielded Transfer Builder

BTX includes a deterministic operator tool for multisig-to-shielded transfer
bundles at:

- `contrib/shielded_transfer_builder.py`

The builder exposes four explicit phases:

1. `plan`
2. `simulate`
3. `execute`
4. `release`

It is intended for large or operationally sensitive transfers where operators
want:

- a canonical JSON bundle containing the exact unsigned PSBT plan
- deterministic destination ordering and transaction ordering
- authoritative fee convergence through `z_fundpsbt`
- exact finalized mempool preflight before broadcast
- controlled input locking during review and execution

This flow is historical/pre-sunset only. After the v0.32 sunset, new shielded
credits are disabled by consensus; do not use `z_fundpsbt` or bridge ingress as
current production shielded ingress.

Example:

```bash
python3 contrib/shielded_transfer_builder.py plan \
  --datadir=/path/to/datadir \
  --chain=main \
  --rpcwallet=signer-1 \
  --signer-wallet=signer-1 \
  --signer-wallet=signer-2 \
  --signer-wallet=signer-3 \
  --destination=btxs1...=1000.00000000 \
  --destination=btxs1...=500.00000000 \
  --bundle=/tmp/transfer-bundle.json
```

The builder reports and consumes the following fee-analysis fields from the
daemon:

- `fee_authoritative`
- `required_mempool_fee`
- `estimated_vsize`
- `estimated_sigop_cost`

For the full operator workflow, lock behavior, auth/config lookup order, and
artifact model, see
[doc/shielded-transfer-builder.md](doc/shielded-transfer-builder.md).

---

## Mining

### Overview

BTX uses MatMul PoW for mining. The built-in solver is available through RPC
for regtest/testnet mining. For production mainnet mining, use
`getblocktemplate` / `submitblock`.

### Regtest Mining (Testing)

```bash
./build/bin/btxd -regtest -daemon
./build/bin/btx-cli -regtest createwallet "miner"
ADDR=$(./build/bin/btx-cli -regtest -rpcwallet=miner getnewaddress)
./build/bin/btx-cli -regtest generatetoaddress 10 "$ADDR"
./build/bin/btx-cli -regtest -rpcwallet=miner getbalance
# -> 200.00000000 (10 blocks x 20 BTX)
```

### Attestor pin (optional; operator-chosen)

The recommended miner config is `-matmulvalidation=consensus` with **no**
`-matmultrustedpubkey`. This node ExactReplays; the network designates no
canonical attestors.

If you cannot ExactReplay, or you want `getmatmulattestedtip` telemetry,
`-matmulvalidation=trusted` / extra `-matmultrustedpubkey` lines are
**your** pin:

1. Join the published seeds (`dnsseed=1`, `addnode=node.btx.dev:19335`, …).
   Those hosts are peer introduction, not attestation authority.
2. Discover reachable attestors/archives via
   `MATMUL_ATTESTATION_ARCHIVE` / `MATMUL_TRUSTED_MIRROR`, then pin keys
   you independently trust (prefer M≥2). Fast-start writes no pin unless
   you pass `--matmul-validation=trusted` and `--matmul-trusted-pubkey`.
3. Confirm on **local** RPC: `getmatmultrustedstatus` shows the keys you
   configured. P2P does not push keys. Do not take signer pubs from a
   random remote RPC.

`contrib/faststart` `--preset miner` defaults to `matmulvalidation=consensus`.
`contrib/devtools/gen-btx-node-conf.sh` does the same.

### Production Mining (getblocktemplate)

```bash
./build/bin/btx-cli getblocktemplate '{"rules": ["segwit"]}'
```

The template includes MatMul-specific fields (`matmul_dim`, `seed_a`,
`seed_b`, `target`). External miners should:

1. Fetch the template via `getblocktemplate`
2. Generate matrices A, B from `seed_a`, `seed_b`
3. Iterate nonces, applying noise and computing the MatMul transcript
4. When the transcript hash meets the target, submit via `submitblock`

### Mining Best Practices

- Keep the node healthy and near tip before mining. `getmininginfo` exposes a
  `chain_guard` section that reports peer count, near-tip peers, freshness
  windows, mesh refresh settings, and a recommended action for operators.
- The chain guard stays conservative around recently active lagging peers, but
  it discounts long-idle stale peers so a few dead outbound connections do not
  pause otherwise healthy mining sessions.
- For normal operation, avoid `connect=`-only peer islands. Prefer normal peer
  discovery plus optional `addnode=` hints so the node can recover from stale
  peer sets on its own.
- If you use the bundled solo-mining helpers, keep enough automatic peer
  capacity available for discovery; the helper restart path now uses
  `-maxconnections=32` by default instead of a tiny connection budget.
- Back up the mining reward wallet together with its descriptors, not just the
  wallet database file.
- Prefer `btxd` / `btx-cli` in scripts and service files.
- If you intentionally drive local solo mining through `generatetoaddress`,
  use a health-aware supervisor instead of a blind shell loop so the miner can
  react to repeated RPC failures or prolonged `chain_guard` warnings.
- For actual idle-time mining, give that supervisor an explicit local idleness
  probe via `--should-mine-command='...'` so chain health alone is not treated
  as permission to keep mining while the machine is busy.

Portable helper scripts for that workflow live in
[`contrib/mining`](contrib/mining):

```bash
# Start a supervised solo-mining loop
contrib/mining/start-live-mining.sh \
  --datadir="$HOME/.btx" \
  --wallet=miner \
  --should-mine-command='/usr/local/bin/btx-should-mine-now' \
  --address-file=/path/to/miner-address.txt

# Back up the mining wallet + descriptors
contrib/mining/backup-wallet.sh \
  --datadir="$HOME/.btx" \
  --wallet=miner
```

### Mining RPCs

| Command | Description |
|---|---|
| `getmininginfo` | Current mining state, difficulty, algorithm |
| `getmatmultrustedstatus` | Attestor pin (`trusted_signer_pubkeys`, `threshold`) and attested tip |
| `getmatmulattestedtip` | Highest-work block with quorum (GBT parent) |
| `getblocktemplate` | Block template for external mining |
| `submitblock` | Submit a solved block |
| `generatetoaddress` | Mine N blocks (regtest/testnet) |
| `getnetworkhashps` | Estimated network hash rate |

### Genesis Block Generator

```bash
./build/bin/btx-genesis --timestamp "BTX genesis" --max-tries 200000 --backend cpu
./build/bin/btx-genesis --timestamp "BTX genesis" --max-tries 200000 --backend metal
```

Backend selection: `BTX_MATMUL_BACKEND` (`cpu|metal|mlx|cuda`).

To run `btxd` with CUDA selected as the MatMul backend on a CUDA-enabled
build:

```bash
BTX_MATMUL_BACKEND=cuda ./build/bin/btxd \
  -datadir="$HOME/.btx" \
  -server=1
```

CUDA builds automatically detect all supported visible NVIDIA devices and use
them for host-prepared MatMul digest batches. For multi-GPU selection,
weighting, and per-device pool-slot tuning, see
[doc/btx-cuda-multi-device.md](doc/btx-cuda-multi-device.md).

To verify that the local CUDA backend is compiled and runtime-ready:

```bash
./build/bin/btx-matmul-backend-info --backend cuda
```

Prepackaged Linux releases include separate CPU-only, CUDA 12, and CUDA 13
archives. See [doc/linux-release-builds.md](doc/linux-release-builds.md) for
the archive names, supported GPU targets, and NVIDIA driver requirements.

---

## Running Tests

### Unit Tests

```bash
ctest --test-dir build
./build/bin/test_btx --log_level=warning
./build/bin/test_btx --run_test=matmul_tests
```

### Functional Tests

```bash
build/test/functional/test_runner.py
build/test/functional/test_runner.py --jobs=4
build/test/functional/test_runner.py wallet_basic.py
```

### BTX-Specific Test Gates

```bash
# Consensus rules verification
scripts/test_btx_consensus.sh build-btx

# Full parallel gate (unit + functional + BTX scripts)
scripts/test_btx_parallel.sh build-btx

# Dual-node P2P connectivity check
scripts/m12_dual_node_p2p_readiness.sh --build-dir build-btx

# Single-node lifecycle smoke
scripts/m15_single_node_wallet_lifecycle.sh \
  --build-dir build-btx \
  --artifact /tmp/btx-m15-single-node.json \
  --node-label mac-host

# Full lifecycle matrix smoke
scripts/m15_full_lifecycle_matrix.sh \
  --build-dir build-btx \
  --centos-build-dir build-btx-centos \
  --artifact /tmp/btx-m15-matrix.json \
  --log-dir /tmp/btx-m15-matrix-logs
```

Typical pass markers:
`M15 single-node lifecycle checks passed (mac-host):`
`Overall status: pass`

### Full CI Matrix (Local)

```bash
scripts/ci/run_local_mac_matrix.sh all
```

For changes touching `src/libbitcoinpqc/**`, also run the local fuzz
smoke recipe before merge:

```bash
cd src/libbitcoinpqc/fuzz
make fuzz-smoke
```

---

## RPC Interface

BTX exposes a JSON-RPC interface compatible with Bitcoin Core. Connect using
`btx-cli` or any Bitcoin RPC client library.

| Category | Description |
|---|---|
| Blockchain | Block queries, chain state, UTXO info |
| Mining | Block templates, generation, submission |
| Wallet | Address management, sending, receiving, backup |
| Shielded | z_sendmany, z_getbalance, viewing keys, recovery/egress surfaces |
| Network | Peer management, banning, network info |
| Raw Transactions | Transaction creation, signing, decoding |

### ZeroMQ Notifications

```bash
btxd -zmqpubhashtx=tcp://127.0.0.1:28332 \
     -zmqpubhashblock=tcp://127.0.0.1:28332
```

---

## Network Configuration

### Networks

| Network | P2P Port | Chain ID | Purpose |
|---|---|---|---|
| Mainnet | 19335 | `main` | Production network |
| Testnet | 29335 | `test` | Public test network |
| Testnet4 | 48333 | `testnet4` | Updated test network |
| Signet | 38333 | `signet` | Custom-challenge test network |
| Regtest | 18444 | `regtest` | Local development and testing |

### DNS Seeds (Mainnet)

```
node.btx.tools
```

Current fixed public fallback peers compiled into `chainparamsseeds.h`:

```
146.190.179.86:19335
164.90.246.229:19335
```

### Custom Regtest / Devnet Identity

```bash
./build/bin/btxd -regtest \
  -regtestmsgstart=0a0b0c0d \
  -regtestport=19444 \
  -regtestgenesisntime=1700001234 \
  -regtestgenesisnonce=42 \
  -regtestgenesisbits=2070ffff \
  -regtestgenesisversion=4
```

All nodes in a devnet must use the same override tuple.

---

## Architecture

### Source Layout

```
src/
  matmul/               MatMul PoW implementation
    matmul_pow.h/cpp      Solve and verify functions
    field.h/cpp           Finite field arithmetic (F_{2^31 - 1})
    matrix.h/cpp          Matrix operations
    noise.h/cpp           Low-rank noise generation
    transcript.h/cpp      Canonical transcript and compression
  shielded/             Shielded pool core
    bundle.h/cpp          Shielded transaction bundles
    note.h/cpp            Note commitment and nullifier
    validation.h/cpp      Shielded proof verification
    ringct/               MatRiCT direct-spend fallback / failover proof system
    smile2/               SMILE v2 proving stack and launch-hardening work
    v2_bundle.h/cpp       Shielded v2 bundle implementation
    v2_ingress.h/cpp      Shielded v2 ingress proofs
    v2_egress.h/cpp       Shielded v2 egress proofs
    v2_proof.h/cpp        Shielded v2 proof verification
    bridge.h/cpp          Bridge operator helpers
  dandelion.h/cpp       Dandelion++ privacy relay
  libbitcoinpqc/        Post-quantum crypto library (ML-DSA + SLH-DSA)
  pqkey.h/cpp           PQ key generation, signing, verification
  script/pqm.h/cpp      P2MR Merkle hashing, proofs, script building
  consensus/params.h    Consensus parameters (MatMul, ASERT, P2MR, monetary)
  kernel/chainparams.cpp  Network-specific chain parameters
  primitives/block.h    Block header (extended for MatMul fields)
  pow.cpp/h             PoW verification and solving entry points
  validation.cpp        Block and transaction validation
  node/miner.cpp        Block template assembly
  wallet/
    shielded_wallet.h/cpp   Shielded key management, note scanning
    shielded_rpc.cpp        z_* RPC implementations
test/
  functional/           Python functional tests
  fuzz/                 Fuzz testing
scripts/
  build_btx.sh          Convenience build script
  test_btx_consensus.sh Consensus test gate
  test_btx_parallel.sh  Parallel test gate
doc/
  btx-matmul-pow-spec.md    MatMul PoW specification
  btx-pqc-spec.md           Post-quantum script profile
  btx-shielded-pool-guide.md Shielded pool operations guide
  btx-mining-ops.md          Mining operations runbook
```

### Key Differences from Bitcoin

1. **PoW**: MatMul PoW replaces SHA-256d. Block headers carry `nNonce64`,
   `matmul_digest`, `matmul_dim`, `seed_a`, `seed_b`.
2. **Post-quantum signatures**: Witness v2 P2MR outputs with ML-DSA-44 and
   SLH-DSA via `OP_CHECKSIG_MLDSA` / `OP_CHECKSIG_SLHDSA`.
3. **Shielded pool**: Lattice-based confidential transactions active from
   genesis, with new shielded credits disabled at the v0.32 sunset. Auto-shield
   is default-off and inert after the pool-credit disable height.
4. **Block time**: 90 s (vs. Bitcoin's 600 s).
5. **Difficulty**: ASERT per-block adjustment from block 0.
6. **Data limits**: BIP 110-style constraints restrict OP_RETURN to 83 bytes
   and scriptPubKey to 34 bytes, preventing inscription-style data.
7. **Halving**: Every 525 000 blocks with 20 BTX initial reward (same 21M cap).
8. **Address format**: HRP `btx`; P2MR `btx1z...`; shielded `btxs1...`.
9. **Dandelion++ relay**: Stem-then-fluff privacy relay (BIP 156) from block
   250 000.

### Upstream Reference

BTX was originally forked from Bitcoin Knots v29.2:
[Bitcoin Knots](https://github.com/bitcoinknots/bitcoin)

---

## Using BTX As A Service Primitive

The RPC surface also supports:

- Difficulty and challenge introspection for external products
- Useful-work rate limiting
- Spam prevention and abuse pricing
- AI endpoint admission control
- Layered "proof of AI" architectures where BTX gates access and a separate
  verifiable inference layer proves model execution

---

## Contributing

**This tree is 0.35.0rc1** (`CLIENT_VERSION_IS_RELEASE=true`). The **0.34.1 monetary handover** still
stands: further monetary-consensus work is expected from community forks,
not from a continuing operator release schedule on this line. The Native
Model Network is an isolated in-tree plane on the 0.34.6 monetary baseline;
it does not revoke the handover.

See
[0.34.1 monetary handover](#0341-monetary-handover-community-forks), then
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

SwapNet discovers signed swap providers over existing BTX peers and coordinates bilateral SHA-256 HTLC exchanges using separate native and external-chain wallets. It starts with the node so a normal launch dogfoods discovery. A new journal participates as a taker. Set `-swapnetmode=maker` to publish a market, or `-swapnet=0` to leave the engine stopped. No separate SwapNet daemon or hosted exchange account is required. Spending requires explicit owner-issued budget mandates and exact signed terms.

Start with `btx-cli getswapnetworkinfo`, `getswapbootstrapinfo`, and `listswapassets`. Read [the specification](doc/swapnet/SPECIFICATION.md), [operations](doc/swapnet/OPERATIONS.md), [RPC reference](doc/swapnet/RPC.md), and [release qualification](doc/swapnet/TESTING_AND_RELEASE.md) before authorizing funds. Provider advertisements do not certify reserves. A local source build is not automatically a mainnet-qualified release.
<!-- SWAPNET-INTEGRATION-END -->
