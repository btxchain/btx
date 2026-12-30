# Native RPC, signer and error contract

v0.34.19 is the shipped release. ComputeNet is already in this tree. `automatic_spend_atoms` stays `"0"`.

The implemented methods are registered in `src/rpc/computenet.cpp`; parameter conversion for `btx-cli` is in `src/rpc/client.cpp`. Their handlers use `src/computenet/service.cpp` and node-bound transport. Every method accepts **one object** named `request`. Reads that need no fields may omit it; examples below pass `{}` explicitly. Unknown keys, duplicate keys, inappropriate JSON types and unsupported methods are refused.

Successful results have `protocol_version: 1`. Monetary values are decimal atom strings, not floating point. Count/time request fields accept canonical unsigned decimal strings or exact JSON integers under native limits. Strings that carry IDs must be lowercase 64-digit hex. `envelope_hex` is lowercase hex of the complete canonical binary record, at most 32 KiB before hex expansion. All authorization comes from authenticated RPC principal configuration and verified canonical signatures; a JSON `owner`, `role`, `authorized` or `paid` assertion creates no authority.

## Implemented methods

| Method | Exact request fields | Authority and result |
|---|---|---|
| `getcomputenetstatus` | None | Authenticated local RPC; separate service, crypto, hosting, meter/recovery, transport and settlement health. Does not launch work |
| `getcomputenetcapabilities` | None | Authenticated local RPC; supported profiles, binary digest, protocol and size limits |
| `getcomputenetpolicy` | None | Configured local owner; current policy and digest |
| `setcomputenetpolicy` | `hosting_enabled`, `draining`, `capacity_slots`, `per_requester_slots`, `max_active_ms`, `price_atoms_per_hour`, `region` | Configured local owner; replaces policy subject to occupied-lease restrictions |
| `publishcomputenetoffer` | None | Configured local owner; creates signed public offer for installed available capacity |
| `listcomputenetoffers` | Optional `limit`, `cursor` | Observed nonexpired public offers; always incomplete discovery |
| `getcomputenetoffer` | `offer_id` | Exact live signed offer and read-only decoded fields |
| `quotecomputenetlease` | `offer_id`, `requester_identity`, `max_active_ms`, `slots`, `max_atoms`, `artifact_digest`, `input_digest` | Configured owner or matching requester principal; provider-local signed terms; `request_id` is zero for this local path |
| `reservecomputenetlease` | `mandate_hex`, `reservation_hex` | Owner or configured requester; both signatures checked, reservation must reference supplied mandate; returns lease and duplicate flag |
| `startcomputenetjob` | `envelope_hex` | Owner or configured requester; exact signed `job` prepares runtime, exact signed `start` admits the clock after readiness |
| `cancelcomputenetjob` | `envelope_hex` | Owner or configured requester; exact signed `cancel`, requests physical teardown |
| `importcomputenetrecord` | `envelope_hex` | Owner or configured signed principal; bounded known non-provider record; cannot forge trusted provider evidence |
| `getcomputenetlease` | `lease_id` | Owner or configured lease requester; lease accounting and physical/recovery state |
| `getcomputenetjob` | `job_id` | Same lease scope; returns associated lease/job state |
| `listcomputenetreceipts` | `lease_id`, optional `limit`, `cursor` | Same lease scope; canonical evidence page |
| `verifycomputenetreceipt` | `envelope_hex` | Verifies historical signature, network and decoded structure; never proves payment |
| `getcomputenetsettlementstatus` | `lease_id` | Same lease scope; exact accrued obligations, `PAYMENT_UNQUALIFIED`, paid/withdrawable false |
| `sendcomputenetrecord` | `envelope_hex`, `peer_id` | Owner or configured local identity; durable local signed outbox then explicit encrypted peer queue |
| `listcomputenetmessages` | `direction`, optional `limit`, `cursor` | Owner or configured local identity; `direction` is `inbox` or `outbox`, authenticated evidence only |
| `pausecomputenetlease` | `note_hex` | Owner or the signed sender; pause one hold. Wall time while paused is not a charge |
| `resumecomputenetlease` | `note_hex` | Owner or the signed sender; resume the same hold. The pause gap is not billed |
| `checkpointcomputenetledger` | None | Configured local owner; drop superseded record bodies and keep liabilities, the owner epoch, and replay bounds |
| `paycomputenetobligation` | `note_hex` | Configured local owner; bind one accepted obligation. Status stays `PAYMENT_UNQUALIFIED`. Does not spend. No transaction is created |

`src/rpc/commercial.cpp` registers these additional local owner methods. Their request objects stay in that file. This index does not restate them. `automatic_spend_atoms` stays `"0"`. None of them spend.

- `setcomputenetallowlist` — replace the ComputeNet allowlist. An empty list still admits.
- `setmodelnetallowlist` — replace the ModelNet allowlist. An empty list still admits. The model helper admits a download by the accepted socket address or its transport pin: bind that address to a listed identity with `bindswapnetoperator`. `X-BTX-From` is not used for this check. A change applies to the next piece, without a restart. While `commercial/book.txt` is missing, downloads are refused. The next change or a restart of `btxd` writes it again. A helper that btxd does not start (`-modelrpcsocket`) needs `-modelcommercialbook=<datadir>/commercial/book.txt`.
- `setswapnetallowlist` — replace the SwapNet allowlist. An empty list still admits. A set list refuses an unlisted `swprov` advertisement, and it refuses a new quote or proposal from an unlisted counterparty. A swap that is already under way still completes or refunds. A non-BTX unit requires that operator on this list.
- `bindswapnetoperator` — bind an operator name to an identity.
- `setcommercialprice` — store the off-chain unit price. The native meter stays BTX atoms.
- `exportcommercialbook` — export allowlists, bindings, price, and reputation evidence.
- `importcommercialbook` — adopt an exported book. Imported reputation is evidence and does not change local Observe counters. An older statement never replaces a newer one of the same signer; `importreputationstatement` returns `stored: false` for it.

Page limits are 1 through 64, default 32. Omit an initial cursor; a present cursor must be an exact nonempty record ID. The returned `next_cursor` is the last included record when another page remains. A missing next cursor describes only this node's current observation. `complete: false` is not a network failure and must not be rewritten to “all providers.”

Local receipt pages remain the node's own journal. Private history uses record kinds `history_request` (19) and `history_page` (20). A page covers one lease, attempt, and requester. The cursor is the last covered usage receipt id; 32 zero bytes start at sequence 1. A page holds 1 through 8 receipts, refuses a missing id, a sequence gap, or an overlapping usage window, and does not accept usage or create debt. The latest cumulative usage still does not prove the missing intermediates. `paycomputenetobligation` records the bound unpaid obligation and does not submit a wallet transaction.

Current hosting policy is bounded to 32 capacity slots, at least one per-requester slot, a maximum active duration of one hour, BTX-only exact prices and a region token of at most 64 characters. A qualified job consumes exactly one slot. `artifact_digest` must match the installed worker binary. The response quote binds its exact cost, input, policy, runtime, requester and deadline. A revision or expiry may require a new quote and fresh owner authority; it cannot silently alter an existing accepted lease.

## Reply semantics

An envelope view contains `record_id`, `envelope_hex`, `kind`, `signer_role`, `genesis`, `sender`, `recipient`, `sequence`, `created_ms`, `expires_ms` and `fields`. It is a convenience view of signed bytes. Consumers must check `envelope_hex`, not trust edits to the view.

A lease view reports its lease/quote/mandate/job/attempt IDs, the provider identity, and the buyer identity as `requester_identity`, plus state, active and accepted active milliseconds, charged/accepted/maximum atoms, maximum duration, physical-stop and recovery flags, last receipt ID and result ID. `charged_atoms` is the provider's validated meter amount; `accepted_atoms` is the requester-accepted amount. Neither is a wallet balance.

`verifycomputenetreceipt` reports `signature_valid`, `currently_expired`, `payment_confirmed: false` and whether this service has accepted the exact record into its terms/evidence state. A historical signature can remain verifiable after expiration; it cannot authorize fresh work. A received mailbox record is evidence, not automatic consent to its terms.

`sendcomputenetrecord` returns `record_id`, `duplicate`, `queued` and `delivery_confirmed: false`. Queueing does not prove remote acceptance. Retain the original record bytes and IDs, read the local outbox after timeout, then reconcile the exact private reply. Never create a replacement lease or payment merely because a response was lost. The explicit `peer_id` is a local BTX connection identifier, not an authenticated identity by itself; encryption uses the locally enrolled recipient key, and only the fresh two-challenge private handshake establishes an authenticated route.

The node exposes `next_local_sequence` across its economic ledger and durable outbox. In the ledger it counts the records of the node identity and of the identity that `-computenetprincipal` binds to the RPC user. The signer/owner must coordinate sequence allocation and retain the resulting original signed record. Reading a next sequence is not a lock or a spending grant; concurrent signers need a single local authority coordinator and must handle conflicts without mutating previously authorized records.

## CLI and local SDK examples

```sh
btx-cli -regtest getcomputenetstatus '{}'
btx-cli -regtest getcomputenetcapabilities '{}'
btx-cli -regtest listcomputenetoffers '{"limit":16}'
btx-cli -regtest getcomputenetpolicy '{}'
btx-cli -regtest listcomputenetmessages '{"direction":"inbox","limit":16}'
```

Owner-only examples require an RPC username configured with `-computenetowner`. A loopback source address alone is insufficient. The same object shapes are available in the generic SDK; see [SDK.md](SDK.md). HTTP gateway paths and WebSocket subscriptions in the original specification are proposals, not implemented endpoints.

## Dedicated signing tool

```sh
btx-computenet-tool sign --manifest /absolute/protected/requester-manifest.json < approved-request.json > signed-record.json
```

`approved-request.json` must contain exactly `genesis`, `kind`, `recipient`, `sequence`, `created_ms`, `expires_ms`, `fields` and `regtest`. These values are an already reviewed signing request. `fields` must exactly match the native kind registry and all values are strings. The manifest provides the sender identity and private key; the tool derives the signer role and nonce. `regtest: true` permits explicit CryptoCore PublicTest only for synthetic regtest qualification. It is not an Approved deployment switch.

The signer refuses provider record kinds, which are produced only by the trusted native service/supervisor, and internal ChannelHello proofs, which belong to the transport's fresh connection handshake. It emits the canonical envelope view. It does not reserve capacity, start a worker, accept usage or transmit payment. Submit the resulting business record through the appropriate typed local method or encrypted `sendcomputenetrecord`. The output can contain business metadata; keep it private and do not place it in a public offer feed.

## Errors and retry decisions

The authoritative symbolic error catalog is generated in `contrib/computenet/contracts/native/v1/errors.json`. Native errors have no automatic retry instruction. Node RPC wraps the symbolic code and message in its normal RPC error representation; application decisions must preserve the original IDs and inspect current state.

| Codes | Required interpretation |
|---|---|
| `INVALID_ARGUMENT`, `UNSUPPORTED_VERSION`, `FRAME_TOO_LARGE` | Correct the version or shape locally; do not reinterpret unknown wire formats |
| `SIGNATURE_INVALID`, `WRONG_GENESIS`, `WRONG_RECIPIENT`, `WRONG_ROLE` | Authentication/authority mismatch; do not downgrade algorithms or enroll a supplied key |
| `EXPIRED`, `CLOCK_ROLLBACK` | Inspect time and original terms; a new live commitment needs fresh explicit authority |
| `REPLAY`, `CONFLICT`, `METER_REPLAY`, `RECEIPT_GAP` | Reconcile exact records, sender sequence, idempotency key and receipt chain |
| `NOT_FOUND`, `INVALID_STATE` | Query the original lease/job/inbox and verify ordering; absence is not proof of no remote execution |
| `HOSTING_DISABLED`, `POLICY_CHANGED`, `RESOURCE_EXHAUSTED` | Local provider policy/capacity refuses admission; no automatic host enablement |
| `SPEND_NOT_AUTHORIZED` | Obtain an authorized exact mandate/principal; never borrow another application's cookie or wallet authority |
| `RECOVERY_REQUIRED`, `PERSISTENCE_FAILURE` | Stop new work and follow physical/state reconciliation; do not delete the journal |
| `UNSAFE_PATH`, `SANDBOX_UNAVAILABLE` | Refuse execution on this path/platform; no unsandboxed fallback |
| `CRYPTOCORE_UNAVAILABLE`, `CONFIDENTIALITY_UNQUALIFIED` | Restore independently qualified crypto/runtime policy or keep the request refused |
| `PAYMENT_UNQUALIFIED` | Liability is recorded separately; no native payment completion or fiat liquidity is implied |

Worker and node boundary failures may include additional subsystem messages. Preserve them in operator evidence without interpreting a message string as signed authority. The SDK redacts remote error text from its default exception rendering and never retries an ambiguous mutation automatically.
