# ComputeNet threat model

v0.34.20 is the shipped release. ComputeNet is already in this tree. `production_qualified` stays false.

## Protected assets and assumptions

The protected assets are monetary-node availability, wallet/custody authority, exact owner resource and spend limits, provider capacity, private control metadata, enrolled identities, authoritative receipt/obligation history and honest operational status. The attacker may control a public peer, advertised provider, requester input, malformed envelope, relayed message, signed but unauthorized role, untrusted filesystem entry or interrupted network connection. The attacker may also retry valid prior records and force crashes between protocol steps.

The trusted components are the independently provisioned CryptoCore provider and its selected operating environment, protected local authority configuration, native service/ledger implementation and installed pinned worker supervisor. The general host administrator remains trusted for the declared public CPU profile. This package does not claim that a malicious host cannot inspect process memory, that public signed claims prove physical hardware, or that software test results establish confidential execution.

## Threats, enforcement and remaining proof

| Threat | Native enforcement | Residual boundary or qualification |
|---|---|---|
| Cross-network/service replay | Genesis and service are inside canonical signed bytes and private CryptoCore binding; distinct domain and storage namespace | Inspect the actual genesis at deployment and retain independent rollback checkpoints |
| Key/algorithm substitution | Exact ML-DSA-87 canonical DER identity; exact ML-KEM-1024 roster; no algorithm fallback | Enrollment authenticity is local provisioning, not an advertisement's self-assertion |
| Role escalation | Kind-to-role mapping plus exact owner/provider/requester identity checks | Current owner anchor is explicit; future multi-owner enrollment needs its own policy review |
| Cached private key after retirement | Per-private-operation boundary guard rechecks current vault/context/key pins and named qualification before using the owned key | Guard implementation and deployment authority state must stay protected; no test credential becomes a production credential |
| Public relay hijacks a private route | Only the enrolled encrypted ChannelHello matching both fresh connection challenges establishes routing; public offers and captured business records cannot prove live-peer ownership | Explicit bootstrap may target an unhelpful peer; encryption prevents disclosure but cannot guarantee delivery |
| Lost response creates duplicate hold/debt | Stable IDs, exact duplicate records, reservation idempotency and durable callback-before-ack | Clients must retain IDs and query/retry the exact original operation |
| Replay tombstone consumes uncommitted work | Inbox/economic mutation and replay acceptance share the durable application boundary | A separate pre-apply tombstone must not be added during optimization |
| Receipt forgery or charge inflation | CryptoCore signature, lease/job/attempt/quote/profile/epoch bindings, chained cumulative sequence, exact arithmetic and caps | Provider-observed execution is a signed claim; customer acceptance/evaluation remains explicit |
| Provider receipt auto-spends wallet | Ledger has no transaction capability; obligations and payment states are distinct | Native payout and chain-confirmation reconciliation require new qualified integration |
| RPC method injection | Finite native commands, strict single-object methods, no remote arbitrary method-name dispatch | Native RPC authentication remains necessary; SDK allowlists do not constrain a stolen admin cookie |
| Unauthorized local owner change | Owner/principal derived from authenticated configured username, not IP or JSON | Protect RPC configuration and credentials using existing BTX deployment controls |
| Public metadata leak | Public record allowlist contains only bounded Offer/Capability terms | Operators must not encode private account/customer data into allowed public tokens |
| Flood or memory exhaustion | Fixed peer/frame/queue/page/roster/catalog limits, independent budgets, off-thread expensive work | Valid-identity floods can exhaust finite discovery space; rate/performance qualification is still required |
| Discovery exhausts economic state | Separate remote public catalog and economic journal | Checkpoint/pruning design must preserve high-water evidence; do not evict liabilities |
| Malformed inbound drops an outbound ACK | Independent receive/send exception scopes | Test loss, replay and churn on actual network paths, not only in-process delivery |
| Child obtains wallet/cookies | Fresh exec, closed inherited descriptors, private socket/token, controlled environment, syscall restrictions | No private payload qualification; inspect final process/UID layout on target host |
| Caller selects host executable/shell | One fixed engine and exact independently pinned sealed worker binary | New image/model runtimes need a distinct allowlisted profile, not a permissive option |
| File path/symlink substitution | Private owned paths, no-follow checks, locked journals, exact descriptors; optional ModelNet verifier retains read-only file descriptors | An externally writable file can change without immutable storage; use the verifier's Recheck and qualified sealed/read-only storage before execution |
| Network/cloud-credential exfiltration | Fixed CPU child denies outbound networking and filesystem/credential access after sandbox entry | General container/cloud isolation is not supplied by this profile |
| Unbounded processes, CPU or memory | One process per fixed job, selected CPU affinity, memory limits, finite active/wall time, syscall allowlist, bounded result | GPU/device/microVM limits remain unqualified and those workloads are refused |
| Cancel/restart frees live work | DRAINING retains capacity; exact supervisor reaping required; restart fences ambiguous admitted work | Human recovery must correlate exact attempt and process state; no force-close RPC erases evidence |
| Time rollback or epoch reuse | Wall-clock validity checks, monotonic execution intervals, sequence/epoch checks and durable state | Full rollback of all local state plus its trust checkpoint is outside a filesystem-only guarantee |
| Hidden derivative upload | Current child has no model/derivative uploader or network access; model binding grants no execution/upload authority | A future uploader must independently recheck customer grants and output classification at the release boundary |

## Isolation classification

`linux-exec-sealed-seccomp-cpu-v1` executes a bounded public synthetic kernel in a freshly exec'd child with a private inherited socketpair and sealed token. Native tests exercise attempted prohibited system calls and actual physical termination. This is an intentionally narrow supported profile. It is not an OCI container, microVM, confidential VM, verified GPU environment or enterprise approval for private source, credentials, model weights or prompts.

Unsupported native sandbox/platform capabilities cause `SANDBOX_UNAVAILABLE` or an explicit test skip; they never select an unsandboxed fallback. The direct `--worker-child` command is not a public entry point and refuses when the required private descriptor/token is absent. A process exit without trusted physical-stop evidence does not establish final charge correctness.

## Logging and metadata

Public discovery may log record IDs, public identity, profile, region and bounded rejection codes. Private application records, customer payloads, vault material, RPC credentials, tokens and swap preimages must not be placed in public logs or fixtures. The current public CPU profile carries only declared public arguments/results. The SDK default exception rendering omits remote error message/data. Developers may still inspect an exception object explicitly; that is not a redaction boundary for a malicious local application.

Tests use generated PublicTest identities, synthetic arguments and temporary private state. Retain raw test failures for engineering evidence while excluding credentials and temporary private key material from the distributable source/evidence archive. Never relabel a synthetic test manifest, fixture signature or generated key as independently qualified hardware/deployment evidence.

## Required follow-up security work

Before widening this runtime, complete target-host identity/revocation and process-account qualification, long-running adverse-load and monetary-node latency measurements, crash/reconnect testing at every transition, realistic enrolled-peer churn, whole-node regression and the exact platform isolation campaign. A general image/model runtime, GPU path, protected customer data, multi-owner trust registry, evidence pruning and native settlement each need concrete independent review and tests. The Cursor work assignments keep these tasks separate so passing a fixed CPU test cannot silently close them.
