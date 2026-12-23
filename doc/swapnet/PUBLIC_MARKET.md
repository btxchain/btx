# Public signed offers, version 1

## Security objective

SwapNet is an independently settled native exchange path, not a custodian or a privileged matching venue. The threat model includes a financially conflicted intermediary. No named intermediary misconduct is assumed to have been publicly proven. Visible unfavorable prices remain lawful protocol inputs; users choose whether to accept. The protocol prevents hidden changes to agreed consideration and unnecessary custody, not voluntary transfers or concentration of holdings.

## Wire identity and signatures

An offer is `{body, signature}` signed by the native provider identity under `BTX/SWAPNET/PUBLIC-OFFER/1`. Public CryptoCore signatures on that record are `BTXCCPUB1`. Private financial messages stay separate. `automatic_spend_atoms` stays `0`. New BTX locks stay ML-DSA-44 inside `mr(htlc_sha256(...), refund(...))`. The body binds version, exact BTX network genesis, provider, random offer ID, monotonic sequence, issue/expiry times, kind, exact input/output asset identifiers, tiers and a withdrawal flag. Every amount is a canonical nonnegative decimal integer string in atoms. Floating point never participates in price comparison or authorization.

Each tier specifies exact taker input, gross output, maker fee, maximum receive-network fee and a finite slot count. The minimum net output is gross minus the two disclosed output-side deductions. Outgoing fees remain separately authorized in the paying asset. Public offers do not add an unbounded spend grant.

Limits in the implementation are authoritative: a record is at most 24 KiB, maximum offer TTL 300 seconds, at most eight tiers, at most 64 slots, 2,048 live remote records and a bounded persistent replay ledger. Remote records are also bounded per peer group that first delivered them: at most 512 live offers and 2,048 replay rows from one group. When the catalog is full, the offer that expires first in the most crowded group is dropped, choosing the group as directory eviction does; a dropped offer that arrives again through another peer is admitted under that peer's group. Replay rows are never dropped early. The node's own offers do not count against these remote bounds. The parser rejects unknown fields, invalid signatures, noncanonical amounts, duplicate tiers, invalid chains, expired/future records and sequence equivocation.

## Indicative versus firm

An indicative offer reserves no financial capacity. It cannot be accepted directly; the user requests a fresh requester-bound signed quote.

A firm offer creates a durable local reservation for its finite slots before publication. Capacity accounting includes other public offers, current outstanding maker quotes, existing mandate-held and spent totals, per-trade and fee limits, and a fresh independently observed local balance. This is a local protocol promise, not proof of reserves or on-chain collateral. A modified maker can lie, and an owner can spend externally; the actual HTLC funding is the stronger counterparty evidence.

A requester chooses one offer revision and tier and signs the request. The maker atomically assigns one available slot to that exact RFQ. A repeated RFQ resolves the same allocation. Two distinct requesters cannot consume the same slot. The generated legacy quote is bound to the requester and original exact economics; a public bound quote cannot change its quantities during proposal handling.

If a mandate rejects a quote after the row is written, the firm slot, maker inventory, and requester quota are released. No transaction is created. The requester receives the decline, and that slot is available again.

## Capacity handoff

The public hold remains until it is represented by a requester-specific maker quote. At proposal acceptance, the maintained coordinator creates the reverse maker-debit quote. The Store reservation code credits public capacity only when the exact original signed quote, initiator, nonce, inverse assets and quantities match; a reused nonce is not enough. The hold-to-monetary-reservation transition occurs in the same SQLite transaction as the normal reservation update. All other public slots still count against the mandate.

Withdrawal releases unallocated slots and publishes a higher-sequence tombstone. Bound requester quotes remain available until their original expiry; signed agreements and durable operations are not revoked by deleting an advertisement. Expiry releases only uncommitted capacity. Restart reconstructs the same slot states from the financial journal.

## Discovery protocol

Legacy `swhello` version 2 remains unchanged. New peers exchange `swcap` only after normal SwapNet admission. `swoget` requests bounded keyset pages; `swopage` returns signed records and continuation state. `swoffer` relays one signed update. `sworeq` carries the signed directed request for a public tier. Unknown capability commands are ignored by old peers; only negotiated-capable peers carry extensions.

Pagination binds each reply to a pending random request token and checks ordering/cursor progress. Receivers verify signatures before accepting records or learning provider routes. Records can be relayed by anyone; no trusted market server controls admission. Bounded route alternatives and retries preserve delivery when one forwarding peer becomes unavailable.

A direct public-tier request is not broadcast to every node when a maker route is known. This reduces information exposure; it is not end-to-end encryption and does not establish anonymity. The private RFQ protocol remains available, with its existing disclosure properties.

A saved public quote request keeps its `request_id` when the native queue throws. Poll `getswapquotes` with that id; the retry uses the same id. The caller still gets the error if the request was never saved.

## Failure records

A signed explicit refusal is retained with its signer and request binding. Silence is a local timeout, not proof of maker malice. No automatic collateral penalty or global reputation ban is imposed. A provider can charge a wide spread; the recipient can decline. No official oracle, price floor, affiliated token or market-maker whitelist is required.

## Publication and withdrawal results

A successful local commit returns the signed offer or withdrawal and its offer ID.
When `committed_locally` is true, inspect that ID before acting again. Publishing
without an offer ID creates a new offer and can reserve additional firm capacity.
`advertised` means at least one native peer queue accepted the announcement.
The `dissemination` fields count the attempted queues, accepted enqueues and
transport exceptions, and report whether the shared local catalog recorded the
announcement. A peer enqueue does not confirm remote receipt.
If the RPC response itself is lost, inspect the local offers before resubmitting. A publication with `renew_until` echoes it in the result, and a withdrawal that ends a standing offer lists any other offer it withdrew under `standing_offers_withdrawn`.

## Standing indicative offers

`publishswapoffer` with `renew_until` keeps one indicative offer standing for an
owner-authorized market policy and pair. When the current offer has 60 seconds or
less left, the node signs a new offer with a new offer ID and disseminates it like
any local publication; the earlier offer runs out on its own. The new offer takes
its tiers from the policy installed for that pair at that moment, so an owner who
changes the rate changes the next offer. A new offer is signed only if it lasts at
least 120 seconds longer than the current one; otherwise the last offer runs out
and the renewal ends.

Each standing offer lives 300 seconds: `ttl` may be omitted with `renew_until`
and otherwise must be 300 (without `renew_until` it still defaults to 120).
`renew_until` is at least 300 seconds and at most 24 hours ahead and not after the
policy expires. A new offer is therefore signed about every four minutes, and the
renewal keeps at most three local rows per pair, counting the rows kept for 300
seconds after expiry; offers the owner publishes or withdraws by hand count on top. Only indicative offers can stand:
they reserve no capacity, and a quote on one still runs the finality, inventory
and mandate checks. The renewal reads only local journal and store state (mode,
policy, mandate, `renew_until`) and calls no chain driver.

The renewal ends when `renew_until` is reached, when the policy for the pair is
removed, expires or now belongs to another principal, when its mandate is revoked
or expired, or when the owner withdraws either the current or the previous
standing offer; the other one is then withdrawn as well. A node that was down
past `renew_until` does not resume. Outside maker mode the renewal waits. Any error
while preparing or signing the next offer is recorded and retried after 30 seconds
until `renew_until`.

The renewal writes the successor and its standing-row link in one transaction,
before dissemination. A failed link does not leave a live unlinked offer. The
standing row stays on the previous offer, `last_reason` is `RENEW_FAILED`, and
the same 30-second retry applies.

`getswapmakercapacity` lists each entry under `standing_offers` with its current
offer ID and expiry, `renew_until`, `state` (`active` or `stopped`) and
`last_reason`. For 60 seconds of each cycle the new offer and the one it replaces
are both live, so both appear in `listswappublicoffers` and in the public offer
count.
