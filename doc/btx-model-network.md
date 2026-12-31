# Native Model Network

Moved from [README.md](../README.md). This tree is **0.34.20**. The shipped release is **v0.34.20**. `v0.34.19` is the previous shipped release.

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
[doc/modelnet/swarm/00_THIS_TREE.md](modelnet/swarm/00_THIS_TREE.md).

Two markets sit on the model plane:

- **Release campaigns** pay to open an existing private model into the
  public commons.
- **Bounties** fund a capability that does not yet exist.

Research markets **use** the money; they do not redefine consensus. A
popular model does not get extra monetary authority. Ordinary **free
retrieval** does not require buying BTX.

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
[doc/pay-with-compute.md](pay-with-compute.md).

## Use BTX for models (end to end)

Copy-paste path on this tree. Full walkthrough:
[doc/modelnet/end-to-end.md](modelnet/end-to-end.md). People:
[HUMANS.md](../HUMANS.md). Agents: [AGENTS.md](../AGENTS.md) (`btx-model --json`).
Generate contract: [doc/modelnet/generate.md](modelnet/generate.md).
Bounties: [doc/bounties.md](bounties.md). Nothing below spends BTX.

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

Operator and researcher docs: [doc/modelnet/README.md](modelnet/README.md),
[doc/modelnet/first-run.md](modelnet/first-run.md),
[doc/modelnet/generate.md](modelnet/generate.md),
[doc/modelnet/registry-independence.md](modelnet/registry-independence.md),
[doc/modelnet/model-economy.md](modelnet/model-economy.md),
[doc/modelnet/feed.md](modelnet/feed.md).
People vs agents: [HUMANS.md](../HUMANS.md) / [AGENTS.md](../AGENTS.md).
0.34.8 optional cloud/events/watches (RPCs exist; shipping
`IS_RELEASE=true` on **v0.34.9**; helpers still fail-close if an older
helper lacks the method; live R2 WAN is **HONEST_NOT_RUN**):
[doc/modelnet/storage-backends.md](modelnet/storage-backends.md),
[doc/modelnet/watches.md](modelnet/watches.md).
Release notes: [doc/release-notes/release-notes-0.34.7.md](release-notes/release-notes-0.34.7.md),
[doc/release-notes/release-notes-0.34.8.md](release-notes/release-notes-0.34.8.md),
[doc/release-notes/release-notes-0.34.9.md](release-notes/release-notes-0.34.9.md)
(shipping tag **v0.34.9**). Hosted Control Plane / walletless discovery (not a live CEX
IdP): [doc/hosted/README.md](hosted/README.md),
[doc/modelnet/hcp/](modelnet/hcp/).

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

This tree is **0.34.20** (`CLIENT_VERSION_IS_RELEASE=true`, `CLIENT_VERSION_BUILD=20`). The shipped release is **v0.34.20**. `btxd -version` prints `v0.34.20`. Bounty
coordination shipped in **v0.34.7** and continues here on the isolated
helper; the wallet still signs every spend. See
[doc/bounties.md](bounties.md) and
[doc/bounty-rpc.md](bounty-rpc.md).

Agents default to read-only discovery (`searchbounties`, `getbounty`,
`getbountyeconomy`). Funding, evaluation execution, and signing require explicit
user approval or a finite mandate ([AGENTS.md](../AGENTS.md)).
