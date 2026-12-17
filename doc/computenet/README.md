# ComputeNet native implementation and handoff

ComputeNet adds optional, provider-controlled compute to the existing BTX node. It uses the existing CryptoCore provider, vault, protected deployment policy and private-message construction. **CryptoCore and ComputeNet compile by default in this changeset; runtime ComputeNet and worker hosting remain separately opt-in.** This implements the requested next-version CryptoCore assumption without turning every monetary node into a compute provider.

The source baseline is `btxchain/btx` commit `92c2a3dee5506cc10908a860c32967eec6884a00`, which matches the uploaded specification's audited baseline. The package supplies every changed source file in `source-overlay/`, a cumulative binary-safe `changeset.patch`, ordered commit patches and a Git bundle requiring the recorded base. It does not duplicate the unchanged upstream repository; apply the changeset to a complete checkout of the exact base or reconcile it with the user's newer branch. Existing PWC qualification, ModelNet compute-economy, SwapNet, wallet and monetary responsibilities remain with their original modules. The new `computenet` RPC namespace does not replace their interfaces.

The delivered native scope includes canonical signed records, provider offers and immutable quotes, owner mandates, capacity reservations, explicit ready/start authorization, a real supervised fixed CPU worker, cumulative signed usage, requester acceptance, durable liabilities, encrypted enrolled-peer records, bounded discovery and restart fencing. `btx-computenet-tool` signs owner/requester records with a dedicated CryptoCore identity. The Python SDK is a typed local client with no third-party runtime dependencies. An optional ModelNet verifier binds native model/artifact identity to independently checked exported bytes; it grants no execution permission.

The included CPU engine is `btx-cpu-matmul-v1`: deterministic integer matrix multiplication with bounded public synthetic inputs. It is useful execution and accounting evidence. It does not qualify arbitrary containers, model inference, GPU execution, private customer environments, macOS or Windows isolation. Native usage acceptance creates `ACCRUED_UNSETTLED` obligations. This source does not generate a wallet transaction or claim paid/withdrawable balances. Read the acceptance matrix and raw receipts before deciding which deployment gates are satisfied.

Recorded execution includes the complete Linux daemon/CLI/worker/tool build, native regtest with ComputeNet disabled or unavailable, and two actual daemon processes mutually authenticating over localhost BTX P2P, including with wallets disabled. The native RPC registry retained all 744 original methods and added 19 ComputeNet methods. A separate native service/transport test executes the full fixed CPU lifecycle with encrypted records, physical stop and explicit requester acceptance. Both campaigns used one physical host and CryptoCore PublicTest; neither is funded settlement or Approved deployment evidence. See [TESTING.md](TESTING.md) for the exact receipts and remaining gates.

## Reading order

| Document | Purpose |
|---|---|
| [ARCHITECTURE.md](ARCHITECTURE.md) | Ownership, trust boundaries, integration points and compatibility |
| [PROTOCOL.md](PROTOCOL.md) | Canonical bytes, record roles, leases, meters and private delivery |
| [RPC.md](RPC.md) | Exact implemented RPC objects, responses, authority and error handling |
| [OPERATIONS.md](OPERATIONS.md) | Build, identity provisioning, opt-in policy, drain and recovery |
| [worker.md](worker.md) | Native process boundary, supported workload and physical stop evidence |
| [THREAT_MODEL.md](THREAT_MODEL.md) | Concrete threats, mitigations and unresolved qualification |
| [SDK.md](SDK.md) | Generic client use, signed-record handling and external integration |
| [MIGRATION.md](MIGRATION.md) | Baseline comparison, rollout, backup, rollback and merge recommendation |
| [TESTING.md](TESTING.md) | Reproduction commands and evidence interpretation |
| [IMPLEMENTATION_GAPS.md](IMPLEMENTATION_GAPS.md) | Remaining software features, operational limits and separate release qualification |
| [cursor/ORCHESTRATOR.md](cursor/ORCHESTRATOR.md) | Cursor Grok 4.7 coordinator prompt and agent work sequence |

Machine-readable implemented contracts live under `contrib/computenet/contracts/native/v1`. The original proposed contracts remain unchanged in the package's `input_spec` directory. Generated JSON views are not the signed representation. Source registries, command receipts and the 146-row acceptance audit are delivered with the package evidence, alongside the original failures and skips.

## Release position

Use the changeset as a reviewable integration candidate on the recorded BTX base. It contains implemented and tested native features, plus explicit unfinished software requirements: a usable buyer coordinator, encrypted full-history reconciliation, broader owner enrollment, general model/image execution, pause/epoch recovery, safe history compaction and native payout. These are implementation work, not merely unavailable hardware tests. Complete the required software and the separate physical-host, monetary-node performance, Approved CryptoCore deployment and target-platform gates before a production hosting release. A successful signature, test workload or compilation does not establish those separate facts. No test evidence in this package issues a cryptographic deployment certificate.
