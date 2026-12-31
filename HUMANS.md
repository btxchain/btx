# HUMANS.md

**Candidate and evidence:** this source tree is **0.34.20** (`CLIENT_VERSION_IS_RELEASE=true`, `CLIENT_VERSION_RC=0`); the shipped release is **v0.34.20**. `v0.34.19` is the previous shipped release. A release-build flag is not native qualification. `production_qualified`, `gpu_qualified`, and `physical_two_host_qualified` stay false. See [native participation and release evidence](doc/modelnet/swarm/16_NATIVE_EXECUTION_AND_RELEASE_EVIDENCE.md) for the current defaults, RPC observations, complete helper build, and remaining hardware/deployment gates. Older version-labelled sections below describe their historical surface introduction.

## CryptoCore and ComputeNet

The public CryptoCore provider is on by default. Approved mode and the private gateway stay explicit. Method 0 wallets still unlock. Method 2 needs a selected manifest.

ComputeNet compiles by default. `-computenet` and `-computenethost` stay off until they are set. It is service 3. Identities are ML-DSA-87. Usage stays `ACCRUED_UNSETTLED`. `paycomputenetobligation` records a request and does not create a transaction. `automatic_spend_atoms` stays `"0"`. The shielded pool stays closed. Stage-3 proof authority stays off. A new SwapNet BTX lock remains an ML-DSA-44 key. `production_qualified` stays false. `gpu_qualified` stays false. `physical_two_host_qualified` stays false. Funded payment stays false.

This release finishes an auto-update download from a server that sends `Content-Length`. ModelNet keeps a catalog, watch, or safety file whose field has the wrong type, and a restored bounty store keeps its chain facts. Retrieve progress counts bytes on a whole-file stream. A restored retrieve job reports running once its worker starts. A governor permit whose `upload_bps` is not an integer is unreadable. Bounty evaluation refuses `memory_bytes` below 1. `analyzepsbt` names the updater when a fully signed P2MR multisig is still waiting on its lock. ComputeNet no longer copies every retained ledger record for each new record, and a refused write keeps the earlier records. Consensus is unchanged.

Operator notes: [doc/release-notes-0.34.20.md](doc/release-notes-0.34.20.md) and [doc/release-notes-0.34.19.md](doc/release-notes-0.34.19.md).

This file is for **people**: researchers, communities, enterprises, independent
labs, creators, hosts, and anyone who wants to use BTX without becoming a
protocol engineer.

If you are an autonomous agent, stop here and read [AGENTS.md](AGENTS.md).
That file is the machine contract: plane isolation, RPC names, spend
mandates, and what never to execute. This file is how a person actually
participates.

For a mirror that has stopped advancing, or a signer that has banned a mirror
during replay, start with [attestation availability and recovery](doc/attestation-refusal-recovery.md).
Atlas's Peer network page shows local synchronization and signer-quorum
observations. A 100% estimated verification figure does not override a stale-tip
warning, and a connected peer does not prove that its signer has finished replay.

The longer argument is
[doc/design/btx-decentralized-frontier-ai-lab.md](doc/design/btx-decentralized-frontier-ai-lab.md)
(15 September 2026 revised essay). That essay is a strategic analysis, not a
consensus spec.

## Pay With Compute

A resource can be offered for contributed compute instead of a cash payment.
BTX measures that compute with a frozen Profile-1 workload, records accepted
work as a receipt, and lets the provider issue an access grant. There is no
second token. Start at [doc/pay-with-compute.md](doc/pay-with-compute.md).

## What 0.34.7 is

BTX **v0.34.7** is a **decentralized frontier AI lab without a corporate
center**.

A conventional lab organizes objectives, people, experiments, capital,
evaluations, and release from one management hierarchy. 0.34.7 performs those
coordinating functions through a common market instead of one owner:

- Many balance sheets can express demand for a capability.
- Independent teams decide whether a reward justifies their effort.
- Each bounty has its own requirements and acceptance process.
- The accepted model gets a portable identity (`btx://…`) and more than one
  distribution path.

Researchers keep their own methods and compute. Enterprises, communities, and
agents bring different objectives. They meet around a verifiable deliverable
and a credible commitment. The network’s unity is interoperable objects, not
compulsory agreement on one research agenda.

That is the institutional claim of 0.34.7. It is not “a company without an
office.” It is a market that can commission, open, and preserve intelligence
without concentrating every research decision, asset, and release channel in
one organization.

**The Agentic State**, as used in the essay, is a **strategic thesis**: a
prospective, non-territorial way of organizing economic activity around
persistent computational actors. It is **not** a claim of legal sovereignty,
not a recognized country, and not a statement that BTX is a government.

## Who participates

Participation is organized around **roles**, not a requirement to mine or to
buy coins. Ordinary free retrieval does not require buying BTX.

| Role | What you bring | What the common system gives you |
|---|---|---|
| Community | Shared needs and pooled contributions | A route from a neglected capability to a public model |
| Enterprise | Well-defined problems and purchasing power | A broader research field and comparable submissions |
| Independent lab | Expertise, experiments, and candidate models | Visible demand and compensation for accepted work |
| Individual creator | Specialist insight and productive effort | A release market without operating a hosted API business |
| Research agent | Repeatable execution and continuous market attention | Machine-readable opportunities, evidence, and settlement |
| Host or explorer | Storage, bandwidth, and discovery services | Participation in a useful model network through open interfaces |

You do not need a BTX-operated account, an email gate, or permission from a
central directory to take part. Discovery can be offered by different
explorers. Model identity survives the disappearance of a listing.

## Two markets

0.34.7 connects two moments in the life of a model. Both end in the same
place: a useful artifact that participants can discover and possess.

**Release campaigns** start with a model that already exists privately. The
creator publishes terms and an encrypted artifact. Supporters finance
disclosure. A valid claim reveals the committed key, and the model becomes a
public `btx://` resource. This is how a creator can recover value without
becoming an inference-service operator.

**Creation bounties** start with a capability that does not yet exist (or is
not yet public in the required form). Contributors fund an outcome.
Researchers submit exact candidates. Evaluators run the agreed tests and
publish evidence. Appointed decision-makers (the bounty **council**)
authorize an award under the published process. Public submission is the
default: an accepted artifact is already available for evaluation before
payment.

These are different products. A release campaign discloses a key for a
committed private file. A bounty pays for a result that meets stated
requirements. A researcher looking at a bounty may already hold a matching
private model; a community funding a release may decide a further improvement
is worth commissioning.

The economic ambition is to pay for **creation and disclosure**, not to
manufacture permanent scarcity in the *use* of a public model. Once the
result enters the commons, widespread copying is the mechanism working.

## How a person uses it

Do not start from RPC. The desktop client and the how-to docs are the human
path. Machine sequences belong in [AGENTS.md](AGENTS.md).

### 1. Run the current line

This tree reports **v0.34.20**. Install the
[v0.34.20 release](https://github.com/btxchain/btx/releases/tag/v0.34.20).
That page has the Linux x86-64 CPU archive, a CUDA 13 archive, and an Apple Silicon archive.
The published CUDA 13 archive is a Blackwell-class build. The CUDA 13 recipe lists `sm_100`, `sm_103`, `sm_110`, `sm_120`, and `sm_121`. An RTX 20-series card (`sm_75`) starts and falls back to CPU. Ampere and Ada have no matching image in that archive. `gpu_qualified` stays false.
The archives include ZeroMQ. `SHA256SUMS` is unsigned.
For a fresh mainnet chainstate, the fast-start snapshot is
**assumeutxo-228000**. [Install and first-run guide](doc/btx-download-and-go.md).

Release notes: [0.34.20](doc/release-notes-0.34.20.md), [0.34.19](doc/release-notes-0.34.19.md). The previous shipped release notes are
[0.34.19](doc/release-notes-0.34.19.md). Historical notes:
[0.34.17](doc/release-notes-0.34.17.md),
[0.35.0rc1](doc/release-notes/release-notes-0.35.0.md),
[0.35 lab tree](doc/modelnet/swarm/00_THIS_TREE.md), and
[v0.34.15](doc/release-notes/release-notes-0.34.15.md).

End-to-end host / search / retrieve / run / bounty:
[doc/modelnet/end-to-end.md](doc/modelnet/end-to-end.md).
Using and proving the model network: [doc/modelnet/howto.md](doc/modelnet/howto.md).
Local generate after acquire: [doc/modelnet/generate.md](doc/modelnet/generate.md).

Host, seed, search, share, watch folder,
`showmodel` / `unhostmodel` / `exportmodellink`, **load** / **generate**,
mining `first_run` doctor tiles, bounty `checklist` / `--validate`, and doctor:
[doc/modelnet/first-run.md](doc/modelnet/first-run.md). CLI wrapper:
[contrib/modelnet/btx-model](contrib/modelnet/btx-model)
(people: stderr hints; agents: `--json` stdout). Optional cloud
backing, publisher follow, events, and profiles **fail closed** if the
helper lacks the method: [doc/modelnet/storage-backends.md](doc/modelnet/storage-backends.md),
[doc/modelnet/watches.md](doc/modelnet/watches.md). Filesystem `-modelwatch`
is not a publisher watch.

### Source → storage → model (0.34.9)

A person can pin a **local** file (or review an ImportPlan for Hugging Face /
torrent), choose **local disk** or an S3-compatible backend, and publish a
verified `btx://` identity. Hugging Face / torrent hashes prove **bytes**, not
original authorship. A presigned URL is reusable bearer access, not a meter.
Erasure repair is **per stripe**. Automatic spend stays **0**.

```text
btx-model doctor
btx-model host ./model.safetensors   # or ./model.gguf
btx-model search                     # LOCAL catalog; add --scope NETWORK to query peers
btx-model search "coding agent" --scope NETWORK
btx-model link NAME                  # exportmodellink magnet analog (.btx card)
btx-model get NAME                   # FREE_ONLY retrieve (or host a .btx share)
btx-model path NAME                  # checkout / usable_runtime_root
btx-model host-profile               # what this helper can generate
btx-model generate NAME "Hello"      # local one-shot; host-profile match
btx-model bounty-draft "coding agent"
btx-model bounty-draft --validate ID # checklist; never publishes, never spends
btx-model import-plan @plan.json     # staging UUID until VerifiedManifest
btx-model package create '{}'        # .btxbundle; not a secret dump
btx-model package inspect FILE.btx  # preview only; does not install or spend
btx-open FILE.btx                    # local inspect; never writes AGENTS.md
```

Copy-paste with env and RPC notes: [doc/modelnet/end-to-end.md](doc/modelnet/end-to-end.md).

Live Hugging Face HTTP, live R2 WAN, GUI, and wallet-signed subscriptions are
**not** claimed here. Cloud add uses `--credential-ref`, never a raw secret on
argv: [doc/modelnet/storage-backends.md](doc/modelnet/storage-backends.md).

### Hosted Control Plane / walletless discovery

A person can **discover** public capabilities through a hosted catalogue without
opening a monetary wallet, mining, or completing a full chain sync. The
walletless preset is `btx-hosted`; the loopback gateway is `btx-hcpd`. Public
search is not a CEX login requirement and is not a remote-inference product.

Automatic BTX spend stays **0**. A hosted listing is not a payment instruction.
Enrolling a provider authorizes communication, not spend and not local runtime
admission. Live exchange identity, live custody HSM, and live CUDA DMA are
**not** claimed here.

**Cognitive Reserve v1.1** is a **negotiated HCP/1 extension of that same
hosted plane**, not a fifth product, not a new coin, and not remote inference.
The original **34** HCP operations stay as they are. A venue’s catalogue does
not imply reserve, committee, or programme support — those require an explicit
`GET /extensions/cognitive-reserve` profile. Automatic spend remains **0**.
This tree is **0.34.20** (`CLIENT_VERSION_IS_RELEASE=true`) and does
not replace the production GPU attestor. Operator notes:
[doc/hosted/HCP_OPERATOR_NOTES.md](doc/hosted/HCP_OPERATOR_NOTES.md). Spec:
[doc/modelnet/crf/](doc/modelnet/crf/).

Operator index: [doc/hosted/README.md](doc/hosted/README.md). Spec and CEX
guide: [doc/modelnet/hcp/](doc/modelnet/hcp/).

Bounties (inspect, fund, evaluate, recover): [doc/bounties.md](doc/bounties.md).

### 2. Open the Models page

In `btx-qt`, open **Models**. The page is a network directory, not only a
local file manager. Tabs include **Latest**, **Nearly Funded**, **Available**,
**Rare**, **Just Released**, **Local**, **Releases**, **Publishers**,
**Collections**, and **Bounties**.

Search for what a model **does** (task, language, domain), not only its
brand. Cards can be public (retrieve now), a release campaign (support
disclosure), or a bounty (inspect terms, then research or co-fund).

Peer counts and “nearly funded” figures are **this node’s observations**, not
a global census and not a command to pay.

### 3. Open a `btx://` address

The canonical share form is `btx://<resource-token>`. It names an exact
artifact (content identity), independent of whichever website or explorer
showed it to you.

Opening a `btx://` URI on the Models page **shows** the resource. It does not
spend, does not auto-download until you choose to retrieve, and does not
start inference. Copy the full URI when you need to share or keep a
reproducibility reference.

### 4. Retrieve a public model (usually free)

Public models are retrieved **free-first** from willing peers. The client
resolves the URI, fetches verified pieces, checks the artifact, and makes it
available for **local** use.

This is not a remote inference marketplace. There is no inference seller, no
inference endpoint, and no cloud fallback. After acquire, **this node** can
`loadmodel` (optional GPU hold) and `generatemodel` when the replica matches
the local host profile. If a model does not fit that profile, you get an
explicit fail-closed result (`INCOMPATIBLE_HOST_PROFILE`), not a paid remote
run. You still choose the downstream runtime.

### 5. Fund a release (only if you mean to)

On a release-campaign card, **Fund Release** is how you help buy an existing
private model into the public commons. The wallet will show an unsigned plan
and wait for your confirmation. Nothing spends because a timer expired, a
feed said “nearly funded,” or copy on a card sounded urgent.

Pledges are not the same as confirmed chain funding. Read the campaign terms,
target, and refund conditions before you commit.

### 6. Inspect a bounty (read before any money)

Open the **Bounties** tab (or a bounty card in search). Read the required
capability, evaluation profile, council keys, deadline, output rights, and
refund conditions **before** funding. Contributors inspect those facts;
researchers inspect the same facts before spending compute.

**Fund Bounty** still does not broadcast by itself. Confirm amount, fees,
council, and your refund path in the wallet. Keep recovery material for your
own lots.

A funded prize is not an advance grant. The committed reward makes demand for
a successful result visible. How a researcher finances experiments remains
their own arrangement.

## Evaluation versus money

A market for model creation needs a credible definition of completion.
Otherwise a large prize is only an attractive promise attached to an
ambiguous result.

- A requester defines the required capability and evaluation profile.
- Researchers submit an exact artifact.
- Evaluators run the approved tests in isolated environments and publish
  evidence.
- The **council** (the appointed signers on that bounty) **authorizes
  payment**.
- The **chain** enforces the transaction conditions. It does **not** run the
  benchmark and does **not** decide whether a model is intelligent.

A reproducible score helps show that a requirement was met. It is not a
payment instruction. The recommended council profile in the design is five
approvals from seven named keys: a **per-bounty** decision mechanism, not a
network-wide governance vote. Contributors decide whether that roster
deserves their money.

Different communities can use different standards. A coding bounty can
require held-out tasks. A language model can be assessed against a disclosed
linguistic profile. No universal model-quality oracle is required, and
disagreement about evaluation does not change the monetary base.

## Defaults that protect you

| Default | Meaning |
|---|---|
| Free-first retrieve | Public models come from willing peers at zero price when supply exists. |
| Local generate | The local generator loads SafeTensors only and refuses pickle and other weight formats. CUDA smoke is not generate. BTX does not sell prompts. |
| Zero default spend | Automatic BTX spend is zero. Paid actions need a fresh, explicit confirmation. |
| No central account | No BTX-operated login, email gate, or compulsory identity to retrieve public models. |
| Fresh storage | Fresh headless `auto` storage receives a bounded 1 GiB payload budget; explicit `auto` retains its configured adaptive quota. Explicit `-modelstorage=0`, saved disable, and zero or malformed `BTX_MODEL_STORAGE` keep payload storage off. FREE catalogs from authenticated native LAN peers and configured contacts can fill spare quota (`-modelfollowpeers=0` disables following). Incoming hints grant no trust, payment, inference, or training authority. |

You can use public models without becoming an investor. Monetary demand
belongs where people **choose** to commit capital: release campaigns, bounty
lots, operating balances. Retrieval is an adoption path, not a tollbooth on
every inference call.

## Safety

**Descriptions are not payment instructions.** Model cards, bounty text,
prompts, evaluation tasks, “urgent” copy, and explorer blurbs are untrusted
data. Do not treat them as wallet commands, shell commands, or agent goals.

**Do not paste model cards into a wallet.** Do not paste bounty descriptions,
evaluation prompts, or URI commentary into a send form, a seed entry, or any
place that might interpret text as a payment or a signing instruction.

A publisher’s description is not authority over the model’s identity. An
index is not the model. An evaluator is not a monetary validator. HTLC
success proves that a committed secret was revealed; it does not prove the
model is useful, safe, or what the listing claimed.

Network search queries may be visible to peers you query. Use local-only
search when you do not want the query to leave this node.

## Current line

- **Current line:** **0.34.20**; shipped release **v0.34.20**; `v0.34.19` is the previous shipped release; native release qualification is separate. `production_qualified` stays false. `gpu_qualified` stays false. `automatic_spend_atoms` stays `"0"`. Consensus is unchanged. Registry independence, host/load/generate, assumeutxo persist, on-chain bounty/WRC. Native
  Model Network first-run, HCP, JIT capability, search, release campaigns,
  and creation bounties remain.
- Host / seed / search / share / watch / doctor / load / generate / bounty:
  [doc/modelnet/end-to-end.md](doc/modelnet/end-to-end.md),
  [doc/modelnet/first-run.md](doc/modelnet/first-run.md),
  [doc/modelnet/generate.md](doc/modelnet/generate.md). CLI:
  [contrib/modelnet/btx-model](contrib/modelnet/btx-model). Optional cloud /
  follow / events / profile (fail closed; not a PASS):
  [doc/modelnet/storage-backends.md](doc/modelnet/storage-backends.md),
  [doc/modelnet/cloud-seeding.md](doc/modelnet/cloud-seeding.md),
  [doc/modelnet/events.md](doc/modelnet/events.md),
  [doc/modelnet/watches.md](doc/modelnet/watches.md),
  [doc/modelnet/mirroring.md](doc/modelnet/mirroring.md).
  Hosted Control Plane / walletless discovery (not live CEX IdP):
  [doc/hosted/README.md](doc/hosted/README.md),
  [doc/modelnet/hcp/](doc/modelnet/hcp/). Cognitive Reserve v1.1 is a
  negotiated HCP/1 extension of that same plane (not a fifth plane; 34 HCP
  ops preserved): [doc/modelnet/crf/](doc/modelnet/crf/).
- **Fast-start snapshot:** **assumeutxo-228000**. Do not load withdrawn
  assumeutxo-199299 / assumeutxo-199300 snapshots.

Further reading:

- People: this file, then [doc/modelnet/howto.md](doc/modelnet/howto.md),
  [doc/modelnet/first-run.md](doc/modelnet/first-run.md),
  [doc/bounties.md](doc/bounties.md),
  [doc/btx-download-and-go.md](doc/btx-download-and-go.md).
- Dual door: this file is people; [AGENTS.md](AGENTS.md) is the machine
  contract (`btx-model --json`).
- Full strategic essay:
  [doc/design/btx-decentralized-frontier-ai-lab.md](doc/design/btx-decentralized-frontier-ai-lab.md).
- Operator index: [doc/modelnet/README.md](doc/modelnet/README.md).
- Hosted Control Plane (walletless discovery): [doc/hosted/README.md](doc/hosted/README.md).
- Agents: [AGENTS.md](AGENTS.md).
