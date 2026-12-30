# ComputeNet native implementation and handoff

ComputeNet adds optional, provider-controlled compute to the existing BTX node. It uses the existing CryptoCore provider, vault, protected deployment policy and private-message construction. CryptoCore and ComputeNet compile by default in this tree. The public CryptoCore provider (`Mode::PublicTest`) is the default. Approved mode stays on an explicit manifest. Runtime ComputeNet and worker hosting stay off until `-computenet` and `-computenethost` are set. ComputeNet is service 3. Identities are ML-DSA-87. Accepted usage stays `ACCRUED_UNSETTLED`.

This source is release 0.34.19. ComputeNet is already in the tree. Build this checkout. Existing PWC qualification, ModelNet compute-economy, SwapNet, wallet and monetary responsibilities remain with their original modules. The `computenet` RPC namespace does not replace their interfaces.

The delivered native scope includes canonical signed records, provider offers and immutable quotes, owner mandates, capacity reservations, explicit ready/start authorization, a real supervised fixed CPU worker, cumulative signed usage, requester acceptance, durable liabilities, encrypted enrolled-peer records, bounded discovery and restart fencing. This tree also includes the buyer coordinator, measured isolated CPU offers, the persisted commercial book, pause and resume, an owner epoch for an interrupted attempt that never started and was never billed, history pages, and the buyer identity on the lease. `paycomputenetobligation` records the obligation and does not spend. `automatic_spend_atoms` stays `"0"`. `btx-computenet-tool` signs owner/requester records with a dedicated CryptoCore identity. The Python SDK is a typed local client with no third-party runtime dependencies. An optional ModelNet verifier binds native model/artifact identity to independently checked exported bytes; it grants no execution permission.

The included CPU engine is `btx-cpu-matmul-v1`: deterministic integer matrix multiplication with bounded public synthetic inputs. It is useful execution and accounting evidence. It does not qualify arbitrary containers, model inference, GPU execution, private customer environments, macOS or Windows isolation. Native usage acceptance creates `ACCRUED_UNSETTLED` obligations. This source does not generate a wallet transaction or claim paid/withdrawable balances. Read the acceptance matrix and raw receipts before deciding which deployment gates are satisfied.

Recorded execution includes the complete Linux daemon/CLI/worker/tool build, native regtest with ComputeNet disabled or unavailable, and two actual daemon processes mutually authenticating over localhost BTX P2P, including with wallets disabled. `src/rpc/computenet.cpp` registers 23 ComputeNet methods. A separate native service/transport test executes the full fixed CPU lifecycle with encrypted records, physical stop and explicit requester acceptance. Both campaigns used one physical host and the public CryptoCore provider. `physical_two_host_qualified` is false. Funded settlement is false. Approved CryptoCore is not the default. See [TESTING.md](TESTING.md) for the exact receipts and remaining gates.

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

Release 0.34.19 already contains the ComputeNet work below. Do not apply a changeset onto `92c2a3dee5506cc10908a860c32967eec6884a00`.

In this tree:

- The public CryptoCore provider is the default. Approved CryptoCore is not the default.
- An offer is capacity only after a measured isolated CPU run. Advertised slots stay within measured CPU affinity.
- Commercial allowlists, operator-name bindings, and an off-chain unit price persist in the datadir book (`commercial/book.txt`). An empty allowlist still admits. Export and import store reputation as evidence and do not change local Observe counters. A non-BTX unit requires that SwapNet operator on the local allowlist. That operator stays on the SwapNet allowlist while the price is active. A ComputeNet offer from outside the ComputeNet allowlist is not stored. The native meter stays BTX atoms.
- The buyer coordinator is `contrib/computenet/examples/buyer.py`. The lease carries the buyer identity as `requester_identity`.
- Pause and resume are signed. Pause suspends the worker, and paused wall time is not a charge. Usage or a wall fault that overlaps that pause does not fence the service. An owner epoch applies to an interrupted attempt that never started and was never billed. A started hold stays fenced until it is reaped.
- History pages cover one lease, one attempt, and one requester. A page does not accept usage or create debt. `checkpointcomputenetledger` drops superseded record bodies and keeps liabilities, the owner epoch, and replay bounds. ComputeNet no longer copies every retained ledger record for each new record. A refused write keeps the earlier records.
- `btx-computed --meter-window` accepts 1 through 3600000 milliseconds. The CUDA host hour run printed `active_ms` 3600000, `ACTIVE_LIMIT_REACHED`, and `charge_atoms` 3600000. `ACTIVE_LIMIT` stays a fault.
- `automatic_spend_atoms` stays `"0"`. `paycomputenetobligation` binds one accepted obligation and does not spend.
- `getcomputenetstatus` reports health and does not launch work.

Still unfinished:

- `gpu_qualified` is false. The pinned CUDA isolation profile `linux-exec-sealed-cuda-matmul-v1` does not complete the kernel. The unsandboxed kernel proof is not that profile.
- `physical_two_host_qualified` is false. Funded settlement is false. Approved CryptoCore is not the default.
- A live authenticated daemon pair still has to recover a missing history interval after disconnect. Broader owner enrollment, general model and image execution, and archive export of retained authority history are still open. Driving the buyer across two full daemon TCP endpoints, including loss and restart, is still open. That drive has no hidden renewal, provider switch, or spending.
- Monetary-node performance under compute load and the target-platform gates remain separate from a passing signature, workload, or compile.
