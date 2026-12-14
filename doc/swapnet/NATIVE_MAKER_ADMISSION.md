# Native maker admission

Integration candidate based on PR #990 at
`7bb07f2c99bdb4e1dd5dc125343bb1c4ab9ce06a`. This implements the admission part of
[issue #1277](https://github.com/btxchain/btx/issues/1277) in the loaded native
market, and the unfinished-relationship limit requested in
[issue #706](https://github.com/btxchain/btx/issues/706).

## Owner controls

`setswapmakerpolicy` accepts one request object with `sell_asset`, `buy_asset`,
and `policy`. Both assets must be canonical asset identifiers, must differ,
and must name the exact pair whose outgoing inventory is protected. The
method requires a native authenticated owner. At most 16 pair policies are
stored. `getswapmakerpolicies` is also owner-only and returns the stored
policies and the defaults used for unconfigured pairs.

| Field | Default | Enforced meaning |
|---|---|---|
| `min_input_atoms` | `"1"` | Minimum taker input, raised to the exact integer amount needed for the received output to exceed maker and receive-network fees |
| `inventory_floor_atoms` | `"0"` | Maker outgoing atoms that must remain above all live quote and public-slot reservations |
| `max_quotes_per_requester` | `8` | Maximum unfinished relationships plus unconsumed live quotes for the authenticated remote signing identity; range 1–256 |

Amounts are canonical decimal strings, with the runtime's existing atom-range
validation. Boolean values are not integers. Changing this policy cannot
change a quote's signed price or alter an existing settlement authorization.
It does not create a mandate and `automatic_spend_atoms` remains `"0"`.

The limit key is the **authenticated envelope signer**, passed by both native
RFQ paths. The RFQ `requester` field is a hash incorporating a fresh nonce and
cannot be used for a stable quota. A new nonce, connection, or source address
does not reset the signing identity's count. A new signing identity can evade
it: this is an admission limit, not proof of independent people or owners.

Counts span pairs for that identity; the incoming pair's configured threshold
is applied. Active relationships in either direction are counted
conservatively. A quote already consumed by a negotiation is counted once,
as that relationship. Terminal `complete`, `refunded`, `cancelled`, and
`rejected` history does not consume a new admission slot. Active relationships
remain counted after the 60-second quote hold expires.

## Configuring a first consumer maker

Set the requester limit to **1** for a small, restricted consumer pilot and
choose an inventory floor and maximum trade size from the operator's actual
risk budget. The default 8 alone does not prevent the five-request example
in #1277; operator selection is material. `setswapmarket` still controls the
maximum input size, exact rational rate, fee caps, expiry, and finite mandate.
There is no universal safe amount or inventory floor supplied by this patch.

Public firm offers keep their signed consideration. Admission refusal during
quote generation returns the unquoted public slot through the #1393 path;
an already signed/durably reserved quote is not silently released or repriced.
An idempotent retry of an existing quote remains valid after a policy is
tightened. New requests obey the tighter policy immediately. No policy update
cancels funded recovery or reduces a finite mandate's accounting.

## Transaction and retention properties

Requester attribution and the quote reservation are inserted in one SQLite
transaction. The same lock serializes count checking and admission, including
concurrent RFQs. Signing stays outside the SQL lock; a signer failure retains
its durable reservation until expiry, as before. A retry uses the same quote.

The additive tables are `sn_maker_admission_policies` and
`sn_maker_requesters`. Attribution for expired quotes is deleted on the next
quote request. At most the existing 256 live maker quote entries remain;
active negotiation accounting comes from the independently bounded native
journal. Restart does not reset the count. Existing pre-upgrade live quotes
lack identity attribution and expire under the pre-existing lifetime; existing
native negotiations are still counted by their authenticated peer field.

## Deliberately separate pricing design

The older `liquidity.py` reference implementation has target inventory,
spread, and skew fields. Those fields are rejected by the new native RPC.
Automatically applying them to an already advertised firm offer would change
its consideration or require a separate durable price-policy binding at
acceptance. That pricing work is outside this admission patch. The native
maker continues to use the owner's exact rational market price. A future
pricing extension must bind the issued quote and owner strategy, preserve
firm commitments, and receive separate regression coverage.

## Tests

`contrib/swapnet/tests/test_native_maker_admission.py` exercises signed native
RFQs and public slots with real SQLite; identity rotation, a second honest
requester, policy authorization, minimum/floor checks, 12 concurrent requests,
idempotency, restart, active and consumed relationships, 1,000 completed quote
lifetimes, and invalid policy fields. Chain inventory remains a deterministic
fixture. These tests do not establish funded-chain or production qualification.
