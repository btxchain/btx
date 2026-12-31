# BTX Native Model Network

## Release and evidence

This source is **0.34.20**. Use `btxd -version` to check your installed build.
v0.34.19 is the shipped release. Published archives are **v0.34.19**.
See [Download-and-Go](../btx-download-and-go.md) for release links and archive
verification. A release-build flag does not establish native qualification.

The [process map](swarm/00_THIS_TREE.md) and
[native execution evidence](swarm/16_NATIVE_EXECUTION_AND_RELEASE_EVIDENCE.md)
describe this 0.34.20 tree. The shipped release is **v0.34.19**. `v0.34.18`
is the previous shipped release. The Native Model Network shipped
in 0.34.7. Older version labels below record when features were introduced,
including 0.34.8 first-run and HCP, and 0.34.9 host, load, generate and
registry independence.

**Readers:** people start at [HUMANS.md](../../HUMANS.md). Autonomous agents
start at [AGENTS.md](../../AGENTS.md). The strategic essay is
[btx-decentralized-frontier-ai-lab.md](../design/btx-decentralized-frontier-ai-lab.md).
This README is the in-tree operator index for the model plane.

**Dual door:** people start at [HUMANS.md](../../HUMANS.md) (desktop +
how-to). Agents start at [AGENTS.md](../../AGENTS.md) (`btx-model --json`).
The files are complementary, not duplicates.

> BTX pieces are the unit of verification and swarm exchange. They do not
> have to be the unit of cloud storage. A hyperscale origin should bootstrap
> decentralization, not impose its billing model on the swarm.

**A BTX node already has compute. BTX gives it models and money.**

The canonical share form is `btx://<resource-token>`. The client resolves it,
retrieves it **free where possible**, verifies it, and makes it available for
**local** use. Optional BTX payments settle scarce delivery or public
release. They are not an admission charge to research participation, not a
remote-inference tariff, and not a consensus privilege. The helper verifies
neither kind on chain (`paid_chain_verify=false`): a delivery payment is a
quote and a local journal entry, and a release funding is observed on chain
only through `getmodelfundingsettlement`.

This is **not** a remote inference marketplace. There is no inference seller,
inference endpoint, inference tariff, or cloud fallback. A model that does
not match this host's generate profile yields
`INCOMPATIBLE_HOST_PROFILE`, not a paid remote run. Local one-shot generate
is [generate.md](generate.md). CUDA `--hold --smoke` is not generate.

## Authority

Implementers and operators: **start with the v1.1 root addendum**, then this
directory. People should read [HUMANS.md](../../HUMANS.md) first; agents
should read [AGENTS.md](../../AGENTS.md). This README
is an in-tree operator index (addendum §13.2), not a replacement for the
specification and not a rewrite of B0.

| Document | Role |
|---|---|
| **Root addendum** `BTX_Model_Network_v1.1_Root_Addendum.md` (`BTX-SPEC-0347-MODELNET-ROOT-1.1`, v1.1.1) | **Entry point.** §1.3 overrides win. Packaged with the 1.1 spec, not copied into this tree. |
| **B0** `BTX_0.34.7_PQ_Native_Model_Network_Specification.md` (`BTX-SPEC-0347-MODELS-PQ` rev **2.0**) | Unchanged baseline. Actual ID/revision as locked; “base 1.0” is only the dependency label. **Do not rewrite B0 bytes.** |
| Operator override | Reuse 0.34.6 `htlc_sha256` / `buildhtlcclaim` / `buildhtlcrefund`. Do **not** add `htlc_sha256_tx`. |

B0 SHA-384 (two lines concatenate with no whitespace):

```text
dcc94d534964bca13fccb9a87c2b78808608d0a6bdcf3a72d3c22203bee5cb4b
a8039f650a05e25730ec55c24c285e1c
```

**Precedence:** explicit 1.1 overrides, then B0. Conversation drafts have no
authority. D01: local use is the end of acquisition; paid/remote inference
is removed from the product language, not deferred.

This tree reports partial features through a **capabilities** object. Those
bits are **not** a substitute for `planning/acceptance-matrix.csv` or the
sealed native acceptance catalogue. Existing Boost/e2e results describe the
scope actually executed; source files and local process tests do not qualify
physical multi-host, GPU, WAN, or platform deployment profiles. Qt Models-first pages ship in `src/qt` (`btx:`
never enters the payment parser). `btx-qt` needs Qt 6 headers in the same
compile tree. CLI / `btx-modeld` / `btx-open` remain the no-Qt surfaces.

Truncated explanatory URIs (`btx://…`) in these pages are **placeholders**.
Complete format vectors are in the spec package `examples/resource-uris.txt`.

## Product contract

| Participant | Immediate useful activity | Not required |
|---|---|---|
| Researcher | Download an immutable model, keep a reproducibility reference, use it locally | Coins, mining, public identity, public upload |
| Community member | Capped disk/egress for selected collections | A GPU, a paid plan, a storage token |
| Lab / publisher | Signed collections and exact checkpoints | A BTX-operated account |
| Router operator | Introduce hosts; resolve signed records | Monetary validation or payload storage |
| Commercial mirror | Optional paid delivery where free supply is insufficient (quote and local journal; `paid_chain_verify=false`) | Influence over free ranking, consensus, or collection policy |

Fresh headless `btxd` defaults to a bounded **1 GiB** payload budget,
automatic spending **0**, and runtime execution **off**. Explicit
`-modelstorage=0`, a saved disable decision, and zero or malformed
`BTX_MODEL_STORAGE` keep storage disabled. An explicit positive budget or
explicit `auto` retains its configured behavior. GUI consent handling remains
separate. **Demand-seed** remains the default (`-modelseed=auto`): verified
complete public models are served inside the budget. A held-back release is
not demand-seeded on re-import: importing the same files again while that
release still holds the plaintext back stores the catalog entry unseeded.
Authenticated native LAN contacts can introduce a first free model; the
helper verifies its bytes before registering observer membership.
Preserve-rare remains explicit.

`btx-model` in this source:

- `cloud test` exits 0 only when `probe_ok` is true.
- `init` exits unsuccessfully until `identity_ready`.
- `pins` fails if `listmodels` does not return an array of objects. An empty array is a real empty inventory.
- `cloud add` sends an idempotency key. `--idempotency-key` replays the same key.
- `link` sends a caller-anchored export path and reports a helper refusal.
- `open` previews the token from the selected local card.
- The SafeTensors generate path loads SafeTensors only and refuses pickle and other weight formats.

## Finding a first peer

Native IPv4 LAN discovery uses multicast `239.192.0.35:29448` with TTL 1 on
private interfaces. Each hint must complete strict PQ1 and a matching-network
availability exchange before it becomes an authenticated observation. Read
`getmodelnetworkinfo.native_participation`, including `lan_error` when no
eligible private interface exists. A loopback-only test has no physical LAN
qualification. `ModelDNSSeeds()` remains empty: isolated WAN machines still
need an enrolled operator `-modelpeer=<host:port>` (alias `-modelseednode`) or
an independently operated bootstrap deployment. No public seed service is
created by source code or by a peer counter.

## Architecture

`btx-modeld` can still be a supervised child of `btxd`. That child is the
catalog, piece, and PQ1 helper. It is separate from the swarm thread. The
swarm control plane is a thread inside `btxd`. `btxd` starts that thread
when `-modelnet` is on. `btxd` does not start `btx-swarmd` or `btx-paynetd`.
On helper start, a `catalog.json`, `watches.json`, `channels.json`,
`safety_advisories.json`, or `bounty-store.json` field of the wrong type is
kept. The helper starts. Catalog, watch, and channel saves are refused until
the file is repaired. Safety keeps the other reports and refuses to save over
the damaged file. A restored `bounty-store.json` reloads chain facts before
the next change is saved. Whole-file retrieve progress counts streamed bytes,
so `getmodeljob` does not stay at 0 percent. A restored retrieve job reports
`running` once its worker starts. The whole-file shortcut stays until one
piece has arrived. A `governor-permit.json` whose `upload_bps` is not an
integer is unreadable. The host socket is closed. `preparebountyevaluation`
refuses `memory_bytes` below 1. `automatic_spend_atoms` stays `"0"`. Consensus
is unchanged.
The observer also supervises `btx-guardd` over private inherited stdio;
`modeldir/swarm/guard-process.json` reports its actual PID, readiness,
restart count, and error. `execution_authorized` remains false until a
separate owner-authorized operation is supplied.

```
  researcher / CLI / btx-qt
           |  unix JSON-RPC (fail-closed if helper down)
           v
      btx-modeld                 btxd (monetary)
      catalog, pieces, PQ1      ExactReplay, mempool, wallet
      supervised child          swarm observer thread
      /btx-model/2/              sendmodels hints only
           |                     |
           +-- never BanMan, AddrMan, cs_main, fork choice, issuance
```

- `btxd` — monetary node. Model introduction stays on the `sendmodels` hint
  path. Model methods proxy to the helper; they do not execute models. When
  `-modelnet` is on (default 1), `src/init.cpp` calls
  `modelnet::StartSwarmObserver` after the model helper. The observer is a
  thread in `btxd`. `-modelnet=0` disables it. Monetary consensus continues
  if the swarm pass fails. `btxd` does not start `btx-swarmd` or
  `btx-paynetd`.
- `btx-modeld` — isolated helper. It can still be a supervised child. That
  process is separate from the swarm thread. Strict **PQ1** or fail closed.
  If this process dies, monetary BTX stays up.
- `btx-modelcheck` — header-only SafeTensors/GGUF structure check. Never
  executes pickle, `.pt`, Python, `.so`, or CUDA kernels.
- `btx-open` — preview-only URI dispatcher (exactly one argument, no shell).

`SwarmObserveCatalog` reconciles verified, explicitly complete catalog entries
into `modeldir/swarm/observers.json`, removing entries that become ineligible or
disappear. A missing catalog clears existing subscriptions. Subscriptions are observers only: no compute
grant, no seeding, no spend.

`SwarmFormPlane` does not exec a sidecar, open a socket, add a DNS seed,
broadcast, or spend.

The first observer pass, then latched, is an internal conformance pass:
memory echo of `abcdefgh` for 8 bytes, vllm returns `ENGINE_ABSENT`, one CPU
AdamW step (sequence 4, hidden 8), loopback two-rank exchange with
`physical_hosts` 1, integer replay of 8 pairs, one snapshot, one realm seat.
`Hosts(2)` is refused.

`TickBind` then runs the in-process checks once. `passed()`, `gpu_passed()`,
and `windows_passed()` stay false. Spend is `"0"`. Release is `UNQUALIFIED`.

**Hosted Control Plane.** `btx-hcpd` is a loopback gateway with **34 typed REST
operations** and **no** `/rpc` passthrough.
`btx-hosted` is the walletless discovery preset (`automatic_spend_atoms=0`).
OAuth is never in `btxd`. There is no public HTTP capability API on `btxd` or
`btx-modeld`. Spec, strategy, integration guide, and acceptance catalogue:
[hcp/](hcp/). People/operator index: [../hosted/README.md](../hosted/README.md).
In-process OAUTH_LAB is not a live CEX IdP. QUIC remains NONSHIPPING.

Build with `-DWITH_MODELNET=ON` (default). A monetary-only binary uses
`-DWITH_MODELNET=OFF`. That OFF tree is money only: no `bitcoin_modelnet`
library, no `btx-modeld` / `btx-modelcheck` / `btx-open`, and no model-plane
args or RPCs in `btxd`. Prove it without configuring a second cmake tree:

```bash
contrib/modelnet/check-with-modelnet-off.sh
```

The script grep-checks that `src/modelnet/CMakeLists.txt` returns immediately
when `WITH_MODELNET` is off, that `src/init.cpp` and `src/rpc/modelnet.cpp`
wrap model-plane code in `#ifdef ENABLE_MODELNET` (the `#cmakedefine` from
`cmake/bitcoin-build-config.h.in`), and compiles a throwaway translation unit
with `ENABLE_MODELNET` unset so those guarded excerpts are dropped.

## Economic framework (free-first, market-second)

Default retrieval mode is **`FREE_ONLY`**. Automatic BTX spend is **zero**.

| Mode | Behavior |
|---|---|
| `FREE_ONLY` | Zero-price grants only. Never becomes paid because a deadline expires. |
| `FREE_FIRST_APPROVAL` | Keep free work; a marginal paid plan needs a fresh exact quote. |
| `FREE_FIRST_BUDGET` | Automate only under a preapproved finite budget. |
| `EXPLICIT_PAID` | User deliberately selects a paid provider. |

There are **no** protocol emissions for hosting, no rewards for advertised
capacity, no compulsory staking, and no privileged release-pool commission.
Providers are paid by buyers or voluntary sponsors in ordinary BTX.
Hosting revenue is storage/egress, not GPU mining, and must not be
scheduled as if serving files consumed the ExactReplay GPU.

HTLC success proves a 32-byte preimage was revealed. It does **not** prove
the model is useful, safe, aligned, or the file the publisher described.

Paid **wallet funding** RPCs freeze an exact `htlc_sha256` round
(`preparemodelfunding` / `signmodelfunding` / `submitmodelfunding`).
`buildmodelhtlcclaim` / `buildmodelhtlcrefund` build unsigned 0.34.6
SHA-256 templates. HASH160 `htlc_tx` is recovery-only. Automatic spend is 0.
`capabilities.paid_retrieval=true` with `paid_chain_verify=false`.

## What this tree actually implements

Honest capabilities (`getmodelnetworkinfo` → `capabilities`):

| Capability | In this tree |
|---|---|
| Compact `btx://` URI, decode/encode | yes |
| Streaming import, 4 MiB pieces, SHA-384, chunk proofs | yes |
| Structure qualification (SafeTensors/GGUF) | yes |
| `FREE_ONLY` retrieve over PQ1 `/hello`, manifests, pieces | yes (octet-stream piece body) |
| Seed / pin / list / manifest | yes |
| `btx-open` preview | yes |
| `loadmodel` / `unloadmodel` | yes — optional CUDA hold+smoke; never a network server |
| `generatemodel` / `getmodelhostprofile` | yes — host-profile match; pickle/unknown arch fail closed |
| Paid retrieve, quotes, campaign RPCs | **quotes + campaign objects yes**; helper `preparemodelfunding` / `sign` / `submit` / `buildmodelhtlcclaim` implemented (no auto-spend; `paid_chain_verify=false`) |
| CUDA qualification | **isolated worker** (`BTX_CUDA_QUAL_WORKER`); node result `NOT_RUN_CUDA_ISOLATION` (no option enables runtime qualification); capability `cuda_qualification=true` for the worker path |
| Browser bridge | **false** (optional, never native PQ fallback) |
| Remote inference | **false** — removed from the roadmap (v1.1 D01) |
| Worker pool / connection ceilings / cert pin | yes (8/32 workers/queue; 16 inbound; 8 outbound; 2/netgroup; TOFU SPKI pin) |

In-tree capability bits are not CSV PASS and not a B0 rewrite. The bar is
[planning/acceptance-matrix.csv](../../planning/acceptance-matrix.csv).

## Docs in this directory

| File | Topic |
|---|---|
| [end-to-end.md](end-to-end.md) | **Copy-paste:** host, search, retrieve, run, bounty |
| [howto.md](howto.md) | **How to test and use** every hosting scenario (fail-fast) |
| [first-run.md](first-run.md) | Host / seed / search / share / watch / doctor / load / generate |
| [generate.md](generate.md) | **0.34.9-dev** local generate; host-profile match; CUDA smoke is not generate |
| [registry-independence.md](registry-independence.md) | **0.34.9-dev** multi-origin verified artifact resolver. Origins are disposable; `btx://` is identity. Walletless fetch; monetary plane stays. OCI/OMS are additive, not replacements. |
| [architecture.md](architecture.md) | Process split, sockets, data dirs |
| [economics.md](economics.md) | What is paid, what is not, metrics |
| [free-first-policy.md](free-first-policy.md) | Retrieval modes and planner |
| [reciprocity-v1.1.md](reciprocity-v1.1.md) | Local observed-service accounting |
| [resource-uri-v1.md](resource-uri-v1.md) | `btx://` Bech32m token |
| [pq-transport.md](pq-transport.md) | Strict PQ1 TLS |
| [htlc-reuse.md](htlc-reuse.md) | 0.34.6 HTLC reuse |
| [isolation.md](isolation.md) | Monetary / model plane boundary |
| [research-identities.md](research-identities.md) | ML-DSA identities, not wallet keys |
| [model-access-policy.md](model-access-policy.md) | ACL never BanMan |
| [collections-and-circles.md](collections-and-circles.md) | Signed community objects |
| [community-router.md](community-router.md) | CPU introducers, not consensus |
| [web-bridge-boundary.md](web-bridge-boundary.md) | Optional browser edge |
| [propagation.md](propagation.md) | Demand-seed default, preserve-rare, release (D11) |
| [rpc.md](rpc.md) | JSON-RPC catalogue — includes search/directory/indexer methods |
| [../bounties.md](../bounties.md) | Model bounties lifecycle, escrow, bridge, GUI |
| [../bounty-rpc.md](../bounty-rpc.md) | Bounty RPC names and contracts |
| [http.md](http.md) | PQ1 `/btx-model/2/` peer API |
| [swarm.md](swarm.md) | Rarest-first swarm, endgame, partial serve |
| [connectivity.md](connectivity.md) | NAT, relay, hole punch, provider routing |
| [reachability.md](reachability.md) | AutoNAT-style dial-back, host advertisement |
| [relay.md](relay.md) | Bounded model relay, PQ1 through-forward |
| [hole-punching.md](hole-punching.md) | DCUtR-inspired direct upgrade |
| [provider-routing.md](provider-routing.md) | Signed provider records, not a generic DHT |
| [search.md](search.md) | Search vs identity vs availability vs trust; `ModelSearchRecord`; query privacy |
| [directory.md](directory.md) | Observed directory entries, swarm health, reconstructability |
| [indexers.md](indexers.md) | Optional `NODE_MODEL_INDEX` explorers; import/export |
| [bootstrap.md](bootstrap.md) | Introduction only; survive bootstrap loss |
| [network-roaming.md](network-roaming.md) | Address/sleep epochs |
| [connectivity-test-lab.md](connectivity-test-lab.md) | Namespace NAT lab |
| [cuda-not-run.md](cuda-not-run.md) | Isolated CUDA worker; default runtime check is NOT_RUN_CUDA_ISOLATION; loadmodel smoke ≠ generate |
| [examples.md](examples.md) | DOC-01 executable CLI examples |
| [recovery.md](recovery.md) | DOC-03 helper / campaign / HTLC recovery |
| [agent-recipes.md](agent-recipes.md) | Agent door (never spend; no remote inference) |
| [capability-evidence.md](capability-evidence.md) | **0.34.9-dev** local run/capability evidence; not vendor naming |
| [storage-backends.md](storage-backends.md) | Piece vs cloud object; MinIO/cloud RPCs exist; R2 AUTO; this candidate `IS_RELEASE=true`, release evidence separate; live R2 WAN **HONEST_NOT_RUN** |
| [cloud-seeding.md](cloud-seeding.md) | Origin as bootstrap, not billing model; fail closed |
| [events.md](events.md) | Local event journal |
| [watches.md](watches.md) | Filesystem `-modelwatch` vs publisher watch; `.btx` drop retrieves |
| [mirroring.md](mirroring.md) | Profiles + keep/follow; no auto-spend |
| [hcp/](hcp/) | Hosted control plane (HCP/1); last shipping tag v0.34.8 |
| [crf/](crf/) | Cognitive Reserve v1.1 (negotiated HCP/1 extension; not a fifth plane) |
| [hcp/01_CEX_2030s_Strategy.md](hcp/01_CEX_2030s_Strategy.md) | Strategy paper (not a shipping claim) |
| [hcp/02_Hosted_Control_Plane_Implementation_Spec.md](hcp/02_Hosted_Control_Plane_Implementation_Spec.md) | Normative HCP/1 spec (BTX-HCP-001) |
| [hcp/03_CEX_Integration_Guide.md](hcp/03_CEX_Integration_Guide.md) | Partner/operator integration guide |
| [hcp/ACCEPTANCE_TESTS.md](hcp/ACCEPTANCE_TESTS.md) | 120 native cases + J01–J12 catalogue |
| [../hosted/README.md](../hosted/README.md) | Hosted-plane operator index + evidence pointers |

Reference codecs and schema checks: [contrib/modelnet/](../../contrib/modelnet/README.md).
`contrib/modelnet/validate-doc-examples.sh` runs the examples. Dependency pin:
`contrib/modelnet/dependency-lock.md` (DOC-02; not an SPDX dump, not CSV PASS).

## Later releases

These are the next releases toward a fully autonomous network:

- Peers discover and admit a local group.
- A participant acquires a verified model from another participant.
- A person submits a task or prompt and receives model work.
- A qualified machine trains on an authorized recipe and a second machine checks it.
- A private defensive case runs under an explicit customer grant.
- Accepted work settles in BTX only under an operator-signed mandate.

The verifications still required before those claims are two physical hosts, a second GPU, Windows, macOS, a linked remote execution engine, an offline release image, the hardware profiles, and the sealed acceptance catalogue. Two local ranks are not two hosts. Spend stays 0 until a mandate exists.
