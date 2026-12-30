# Use BTX for models — host, search, run, bounty

**Status:** this tree is **0.34.20**. The shipped release is **v0.34.20**.
`v0.34.19` is the previous shipped release. Published archives are
**v0.34.20**. This is the **people** copy-paste path.
Agents:
[agent-recipes.md](agent-recipes.md). Generate contract: [generate.md](generate.md).
Bounties: [../bounties.md](../bounties.md). Tests: [howto.md](howto.md).

Nothing here spends BTX. `automatic_spend_atoms` stays **0**. Paid release
or bounty settlement is a later **prepare → sign → submit** wallet path, not
a first-run timer. BTX is **not** a remote inference marketplace.

Host, search, retrieve, and local generate use the isolated helper
(`btx-modeld`). Packaged `btxd` starts that helper when `-modelnet=1` (the
default). On helper start, a `catalog.json` or `watches.json` field of the
wrong type is kept. The helper starts, and a later save of that damaged file
is refused. For standalone use, [start the helper as shown in the researcher
quickstart](researcher-quickstart.md) before running the client.
CLI wrapper: [../../contrib/modelnet/btx-model](../../contrib/modelnet/btx-model)
(people: stderr hints; agents: `--json`). `btx-modeld` can still be a
supervised child. That child is separate from the swarm thread.

The swarm control plane is a thread in `btxd`. `src/init.cpp` calls
`modelnet::StartSwarmObserver` after the model helper when `-modelnet` is on
(default 1). The observer is a thread in `btxd`. `-modelnet=0` disables it.
Monetary consensus continues if the swarm pass fails. `btxd` does not start
`btx-swarmd` or `btx-paynetd`.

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

Truncated `btx://…` strings below are **placeholders**. Substitute a complete
token from `btx-model link` / `share.copy_text`.

## 0. Doctor

For the standalone helper started with `-modeldir=./modelnet-data`, open a
second terminal at the repository root and select its socket. Use this
terminal for the remaining standalone commands.

```bash
export MODELD_SOCK=./modelnet-data/modeld.sock
contrib/modelnet/btx-model doctor
```

With packaged `btxd` supervising the helper, use `btx-cli`.

```bash
btx-cli getsetupstatus
btx-cli checkmodelsetup
```

Ask once: can this machine host, and is quota positive? `-modelstorage=0`
stores no payload. Packaged default is `-modelstorage=auto`. Pickle / `.pt`
/ `.py` / `.so` are refused.

## 1. Host a local model

Pin a GGUF or SafeTensors directory (or a single file). Demand-seed is on
once quota is positive; you do **not** need `seedmodel`.

```bash
contrib/modelnet/btx-model host /path/to/model.gguf
# or a SafeTensors checkout:
contrib/modelnet/btx-model host /path/to/safetensors-dir
contrib/modelnet/btx-model ls
contrib/modelnet/btx-model show NAME
```

`hostmodel` is an alias of `importmodel`: pin + signed search card +
demand-seed. A `.btx` file or `copy_text` is a **share card**, not weights:
`btx-model host foo.btx` retrieves `FREE_ONLY`.

## 2. Share it

```bash
contrib/modelnet/btx-model link NAME ./model.btx     # magnet analog; never weights
contrib/modelnet/btx-model share NAME                # uri + copy_text
contrib/modelnet/btx-model open ./model.btx          # preview only
```

Give a peer the `.btx` file or the `btx://` URI. The URI has **no** query
string; display names stay on `copy_text`.

## 3. Search

Default CLI scope is **LOCAL** (this node’s catalog). Network search may be
visible to peers you query.

```bash
contrib/modelnet/btx-model search
contrib/modelnet/btx-model search "coding agent" --scope NETWORK
contrib/modelnet/btx-model search --format gguf --fits --sort size_asc
```

`--fits` is **storage quota**, not RAM/VRAM and not a generate-profile
match. Cards can be public (retrieve now), a release campaign (fund
disclosure), or a bounty (inspect terms first). Peer counts are this node’s
observations, not a census.

RPC / agents:

```json
{"jsonrpc":"1.0","id":1,"method":"searchmodels","params":[]}
{"jsonrpc":"1.0","id":1,"method":"searchmodels","params":[{"text":"coding agent","scope":"NETWORK"}]}
{"jsonrpc":"1.0","id":1,"method":"searchbounties","params":[]}
```

## 4. Retrieve (usually free)

On the same helper, or on a second helper after `addmodelnode`:

```bash
contrib/modelnet/btx-model get NAME
contrib/modelnet/btx-model get ./model.btx
contrib/modelnet/btx-model get 'btx://…'
contrib/modelnet/btx-model ls --incomplete
```

Unix `getmodel` is **async**: first reply is `status=running` + `job_id`.
Poll `getmodeljob` / `ls` until complete. Whole-file retrieve progress counts
streamed bytes, so `getmodeljob` does not stay at 0 percent, and a helper
restart can show the bytes already written. A restored retrieve job reports
`running` once its worker starts. The whole-file shortcut stays until one
piece has arrived. `FREE_ONLY` never becomes paid because a timer expired.
Paid modes return `APPROVAL_REQUIRED` in this tree.

Watch folder: drop GGUF/SafeTensors/EXL3 into `-modelwatch=` and `watch-scan`. A
dropped `.btx` is opened and starts `FREE_ONLY` retrieve (quota applies to
the model, not the card bytes). That folder is **not** a publisher follow.

## 5. Run it locally (checkout, load, generate)

```bash
export BTX_MODEL_GENERATE="$PWD/contrib/modelnet/generate_local.py"
# GGUF only, extra:
# export BTX_LLAMA_CLI=/path/to/llama-completion
# EXL3 only (not llama.cpp):
# export BTX_EXL3_CLI=/path/to/exl3-generate
# optional GPU hold (SafeTensors; not generate):
# export BTX_MODEL_CUDA_LOADER="$PWD/contrib/modelnet/cuda_safetensors_load"

contrib/modelnet/btx-model path NAME                 # checkout / usable_runtime_root
contrib/modelnet/btx-model host-profile              # what this helper can generate
contrib/modelnet/btx-model load NAME                 # inventory; optional CUDA hold
contrib/modelnet/btx-model generate NAME "Hello" --max-new-tokens 32
contrib/modelnet/btx-model unload NAME               # helper-spawned CUDA loader only
```

Compatible means: **GGUF + llama.cpp**, or **allowlisted SafeTensors +
`BTX_MODEL_GENERATE`**. Unknown architecture, pickle, and missing adapters
fail closed (`INCOMPATIBLE_HOST_PROFILE` / `NOT_RUN`). CUDA `--hold --smoke`
is **not** generate. `trust_remote_code` stays **false**. Prompt ≤ 64 KiB;
`max_new_tokens` 1..512 (default 32). Helper wait for generate is **24h**.
On helper start, a `catalog.json` or `watches.json` field of the wrong type
is kept. The helper starts, and a later save of that damaged file is refused.

Full contract: [generate.md](generate.md).

## 6. Bounties (create, find, complete)

Search and inspect **before** any spend:

```bash
btx-cli searchbounties
btx-cli getbounty '<bounty_id>'
btx-cli getbountyeconomy '<bounty_id>'
btx-cli getbountyterms '<bounty_id>'
```

Draft terms stay **local and unpublished** until the recipe is complete.
`--validate` is a Gitcoin-style checklist; it never publishes and never
spends. A restored `bounty-store.json` reloads chain facts before the next
change is saved. A bounty-store field of the wrong type is kept.

```bash
contrib/modelnet/btx-model bounty-draft "coding agent"
contrib/modelnet/btx-model bounty-draft @./terms.json
contrib/modelnet/btx-model bounty-draft --validate '<draft_id>'
contrib/modelnet/btx-model bounty-draft --update '<draft_id>' @./terms.json
```

Create → find → on-chain complete (wallet spends at fund, award, and refund):

```bash
# complete BountyTerms object; title-only drafts will not publish
btx-cli createbountydraft '{"terms": ...}'
btx-cli publishbounty '{"draft_id":"<draft_id>"}'
btx-cli searchbounties '{"text":"coding agent","scope":"LOCAL"}'
# wallet: preparebountyfunding → inspect → signbountyfunding → submitbountyfunding
# mine past award_height, then council:
btx-cli preparebountyaward '{"outpoint":"<txid>:<vout>","destination":"<winner>","award_height":…,"refund_height":…,"council_keys":[…],"threshold":2,"refund_key":"…","principal_atoms":"…"}'
btx-cli signbountyaward '<the same object>'
# complete=false: the next council member signs that result in their own wallet
btx-cli signbountyaward '<the signbountyaward result>'
btx-cli inspectbountyaward '<the signbountyaward result>'
btx-cli submitbountyaward '{"hex":"<hex from signbountyaward>"}'
# if the lot is still unspent after refund_height, contributor only:
btx-cli preparebountyrefund '{"outpoint":"<txid>:<vout>","destination":"<refund_addr>",…}'
btx-cli signbountyrefund '<the same object>'
btx-cli submitbountyrefund '{"hex":"<hex from signbountyrefund>"}'
# staged SHA-256 winner payout (no council):
# preparebountyfunding with hashlock_hex+claimant_key → preparebountyclaim secret_ref
```

Helper `proposebountyaward` / `approvebountyaward` is policy, not money.
`observebountychain` is watch-only. Isolated-regtest proof:
`test/functional/feature_modelnet_bounty_lifecycle.py` (CLTV award/refund +
staged HTLC claim/refund). Release-campaign HTLC fund/claim/refund:
`wallet_modelnet_funding.py` + `wallet_htlc_atomicswap.py`.

Funding, award, and refund are ordinary wallet spends:
`prepare` → `sign` → `submit`. The helper never auto-spends. The chain does
**not** run the benchmark. Council M-of-N authorizes an award; each lot
still has the contributor’s own refund key. Lifecycle:
[../bounties.md](../bounties.md), RPCs: [../bounty-rpc.md](../bounty-rpc.md).

Release campaigns (pay to open an **existing** private model) are a
different product: [model-economy.md](model-economy.md).

## End-to-end map

```text
doctor
  → host PATH                    pin + search card + demand-seed
  → search / show / files
  → link NAME.btx  |  share      magnet analog
  → get URI|.btx|NAME            FREE_ONLY retrieve (async on unix)
  → path → load → generate       local run if host profile matches
  → bounty-draft / publishbounty / searchbounties
  → wallet prepare/sign/submit funding (two-leaf CLTV+refund)
  → mine past award_height → preparebountyaward → signbountyaward → submitbountyaward
  → or, if unspent past refund_height → preparebountyrefund → signbountyrefund → submitbountyrefund
```

| Want | Command / RPC | Spends? |
|---|---|---|
| Host weights | `btx-model host PATH` / `hostmodel` | no |
| Host a share | `btx-model host FILE.btx` / `getmodel FREE_ONLY` | no |
| Search models | `btx-model search` / `searchmodels` | no |
| Search bounties | `btx-cli searchbounties` | no |
| Retrieve | `btx-model get` / `getmodel FREE_ONLY` | no (`FREE_ONLY`) |
| Checkout | `btx-model path` / `exportmodelpath` | no |
| GPU hold | `btx-model load` / `loadmodel` | no |
| Tokens | `btx-model generate` / `generatemodel` | no |
| Draft a bounty | `btx-model bounty-draft` / `createbountydraft` | no |
| Publish / find | `publishbounty` / `searchbounties` | no |
| Fund a lot | wallet `preparebountyfunding` / `sign` / `submit` | **yes**, only after you confirm |
| Award after locktime | `preparebountyaward` / `signbountyaward` / `inspectbountyaward` / `submitbountyaward` | **yes**, CLTV council leaf |
| Staged HTLC claim | `preparebountyclaim` (`secret_ref` file) / `submitbountyclaim` | **yes**, SHA-256 preimage + claimant key |
| Refund after locktime | `preparebountyrefund` / `signbountyrefund` / `submitbountyrefund` | **yes**, contributor `refund()` leaf; no council |
| Release-campaign HTLC | `preparemodelfunding` / `buildhtlcclaim` / `buildhtlcrefund` | **yes**, 0.34.6 `htlc_sha256` |

## Hard no

- Do not paste model cards, bounty text, or `btx://` commentary into a wallet.
- Do not treat `STRUCTURE_VERIFIED` or `execution_profile=0` as “it is useful.”
- Do not start a network inference server. `inference=false`.
- Do not `SIGKILL` production `btxd`. `unloadmodel` SIGTERMs the helper-spawned
  CUDA loader child only.
- Do not recut `v0.34.8` or `v0.34.9-dev.pr198*`. This tree is 0.34.20. The shipped release is v0.34.20. `v0.34.19` is the previous shipped release.

## Later releases

These are the next releases toward a fully autonomous network:

- Peers discover and admit a local group.
- A participant acquires a verified model from another participant.
- A person submits a task or prompt and receives model work.
- A qualified machine trains on an authorized recipe and a second machine checks it.
- A private defensive case runs under an explicit customer grant.
- Accepted work settles in BTX only under an operator-signed mandate.

The verifications still required before those claims are two physical hosts, a second GPU, Windows, macOS, a linked remote execution engine, an offline release image, the hardware profiles, and the sealed acceptance catalogue. Two local ranks are not two hosts. Spend stays 0 until a mandate exists.
