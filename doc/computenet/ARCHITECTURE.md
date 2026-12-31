# Architecture, ownership and compatibility

v0.34.20 is the shipped release. ComputeNet is already in this tree. Consensus is unchanged. `automatic_spend_atoms` stays `"0"`.

## Authority remains explicit

The owner controls capacity and spend limits; a requester identifies the intended work; the provider commits resources and reports observed execution. These are separate identities and records. The provider node uses a dedicated ML-DSA-87 identity from the existing CryptoCore vault, with purpose `IDENTITY` and an explicit ComputeNet signing context. Wallet keys and private RPC credentials do not enter a worker.

The user's requested CryptoCore default is implemented at build configuration: `BTX_WITH_CRYPTOCORE=ON`, with `WITH_COMPUTENET=ON` requiring it. Runtime defaults remain `-computenet=0` and `-computenethost=0`; a persisted local owner policy must also enable positive capacity. Merely compiling CryptoCore, discovering an offer, importing a model or opening a node does not authorize computation or payment.

```mermaid
flowchart TD
    O["Local owner and requester tools"] --> R["Authenticated ComputeNet RPC"]
    P["BTX peer messages"] --> T["Bounded ComputeNet transport"]
    R --> S["Native ComputeNet service"]
    T --> S
    S --> L["Durable lease and liability ledger"]
    S --> C["Existing CryptoCore provider and vault"]
    S --> G["Existing local resource governor"]
    G --> W["Supervised sealed CPU worker"]
    W --> S
    M["Optional ModelNet verifier"] --> L
```

This diagram shows authority and evidence flow. The optional ModelNet verifier does not execute a model or write a ledger event by itself; the service must validate and bind any future authorized runtime integration.

## Source ownership map

| Source | Responsibility | Compatibility rule |
|---|---|---|
| `src/computenet/protocol.*` | Bounded canonical records, roles, field registry and exact atom arithmetic | New domain and service ID; no reinterpretation of old records |
| `src/computenet/crypto.*` | Adapter to `btx::cryptocore::Provider` | No alternative backend or silent PublicTest fallback |
| `src/computenet/ledger.*` | Durable owner policy, lease state, receipt chain, replay and liabilities | Own journal; no wallet transaction capability |
| `src/computenet/mailbox.*` | Durable business inbox/outbox and requester evidence | No execution/debt transition; ephemeral ChannelHello is refused |
| `src/computenet/service.*` | Typed control API, trusted evidence production, worker supervision | Only trusted supervisor produces provider evidence |
| `src/computenet/identity.*` | Purpose-scoped vault loading and peer enrollment | Recheck qualification/key identity at signing boundaries |
| `src/computenet/private_transport.*` | CryptoCore recipient encryption and exact record/binding verification | Local roster supplies keys; no message can enroll itself |
| `src/computenet/transport.*` | Bounded peer queues, discovery and private record routing | Expensive verification/journaling runs off monetary message handling |
| `src/computenet/worker/*` | Fresh sealed exec, fixed CPU engine, process meter, limits and reap | No caller-selected shell, image, executable, model runtime or egress |
| `src/computenet/modelnet_bridge.*` | Native URI/manifest and independent file-digest verification | Optional verifier; existing ModelNet identities stay authoritative |
| `src/computenet/node.*` | Node startup/shutdown, RPC principals, real governor callback | Service failure reports unavailability and preserves monetary operation |
| `src/rpc/computenet.cpp` | Separate RPC registration | Preserve old PWC and ModelNet method names |
| `src/shared_p2p/core.h` | Service ID 3, independent budget and catalog | SwapNet remains 1; ModelNet remains 2; PQ1 requirements stay intact |
| `src/net_processing.cpp`, `src/protocol.*` | Narrow known-message dispatch | Unknown ComputeNet data does not become an arbitrary RPC request |
| `src/init.cpp`, `src/rpc/register.h`, `src/rpc/client.cpp`, `src/CMakeLists.txt` | Narrow lifetime, registration, argument conversion and build anchors | Review these edits independently against the exact baseline |
| `contrib/computenet/*` | Contracts, generic SDK, examples, source audit and qualification helpers | No production mock fallback or proprietary application dependency |

`contrib/computenet/audit_source.py` produces an exact base/working source register, existing RPC list, old/new path map and compatibility checks. Run it after the final edit; a historical register is not the final package hash inventory.

## Existing modules retain their domains

PWC remains in `src/rpc/compute.cpp` and its qualification implementation. The source audit enumerates nine PWC RPC methods. Existing compute-economy logic remains in `src/modelnet/compute_economy.cpp`; the audit records its 29 registered methods. Legacy ModelNet per-record domain strings of the form `BTX/<record_type>/v1\0`, the `BTX/035/SignedRecord/v1\0` domain and existing PWC network binding are not reused for ComputeNet signatures. Signed legacy byte fixtures must remain stable through replay tests.

The shared core separates catalogs and sessions by genesis and service. ComputeNet's record domain is `BTX/ComputeNet/Record/v1`; its private-message application is `BTX/ComputeNet/Private/v1`. A ComputeNet signed advertisement cannot satisfy ModelNet's PQ1 session admission. Public discovery signatures identify a record issuer; they do not prove that a relay owns that issuer's private key.

SwapNet's wallet bridge continues to use its private typed HTLC import path and authenticated internal callback. ComputeNet does not forward a remote method name into it, obtain its wallet authority, manufacture a settlement transaction or reinterpret a usage receipt as a swap confirmation. Existing wallet and ModelNet account relationships must be reviewed in the preserved source rather than inferred from similarly named `compute` RPCs.

## Persistence and bounded work

The economic journal is separately locked and hash chained, fsynced before acknowledgement, and bound to network/provider/owner identities. Uncertain writes fence the service. ComputeNet no longer copies every retained ledger record for each new record. A refused write keeps the earlier records. It stores policy, canonical signed records, replay progress and trusted physical-stop observations. Recovery replays the actual journal and retains unclosed admitted work as fenced capacity; a process restart does not prove a job stopped.

Public remote discovery uses a distinct bounded catalog. It must not consume the economic journal's record capacity or cause private liabilities to be evicted. Expired discovery entries disappear from active pages while their high-water evidence still blocks old-sequence replay. Journal migration or pruning requires a separately reviewed checkpoint design; deleting records to regain capacity is not an operator recovery procedure.

The transport uses finite per-peer/global queues, service budgets and round-robin inbound work. The native message thread performs only bounded dispatch and queue operations. These controls reduce compute interference; only the requested before/after monetary-node performance campaign can establish acceptable latency under adversarial load.

## Scope boundaries

The worker executes one public deterministic CPU engine. A fixed syscall allowlist and sealed executable are a narrow sandbox profile, not proof of confidential computing or general container isolation. The ModelNet bridge verifies storage identity and exported bytes; model execution remains a separate runtime qualification. Proprietary Seicurity pricing, customer hierarchy, evaluator canaries, model ranking and 35/65 allocations remain application concerns outside native BTX.
