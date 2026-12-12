# Liquidity controls

For the native public market, start with the [market CLI guide](CLI_MARKET.md).
From the matching BTX source checkout, run
`python3 contrib/swapnet/tools/btx_market.py --regtest status` with `btx-cli`
on your path to read a local regtest node's wallet, peer and verifier readiness.
The native RPC is
`getswapreadiness`. The [market RPC reference](RPC_MARKET.md) lists the request
fields for `previewswap` and `confirmswap`. To inspect a stored preview, see
[`getswaptradepreview`](RPC.md#getswaptradepreview).

## Earlier liquidity API

The table below describes the earlier liquidity implementation. Its onboarding,
preview and confirmation method names differ from the native public market.
Use the corresponding reference for the implementation you are operating.

At release-0.34.18, the native public market does not expose
`setswapmakerpolicy` or `getswapmakerpolicies`. The earlier liquidity layer's
inventory floor, target/skew and per-requester outstanding quote policy are not
wired into native RFQ admission. Native quote expiry and the global maker quote
limit do not provide those controls: one requester can occupy the available
quote capacity or inventory until the holds expire. Treat the controls listed
below as capabilities of the earlier implementation, not as protection supplied
by a native maker. This integration gap is tracked in
[issue #1277](https://github.com/btxchain/btx/issues/1277).

| Method | Scope | Purpose |
|---|---|---|
| getswapmode | read | Admission mode and preserved recovery status |
| setswapmode | owner | Persist observe/trade/maker/recovery mode |
| getswaponboarding | read | Honest local prerequisites without spending |
| getswapexecutionpolicy | read | Owner-configured execution guard document |
| setswapexecutionpolicy | owner | Install integer-only price/fee/reference limits |
| previewswapquote | trade | Bind an exact quote and caps without authorizing funds |
| confirmswapquote | trade | Explicit consent, mandate and idempotent acceptance |
| setswapmakerpolicy | owner | Min size, inventory floor/skew and requester limits |
| getswapmakerpolicies | owner | Inspect local strategies |
| getswapmarkethealth | owner | Bounded local outcome/concentration page |
| exportswapreceipt | audit | Opt-in public-term/tx-reference disclosure |
| getswappeercoreinfo | read | Shared core status, not liquidity or trust proof |
| setupswapbitcoin | owner | Plan or explicitly create a separate watch-only wallet |

`previewswapquote` requires `quote_id`, `max_local_fee_atoms`, and optionally `refund_fee_atoms`, `claim_fee_atoms`. Fee units remain asset-specific: outgoing/refund fees use the sold asset; the taker claim cap uses the bought asset. A preview cannot extend a quote's expiry.

`confirmswapquote` requires `preview_id` and literal `consent: true`, with either `mandate_id` or explicit `create_single_trade_mandate: true`. Only an actual owner can request the latter. The one-trade authorization interval is displayed in the preview. It is not an unlimited recurring budget.

`setupswapbitcoin` without consent returns a plan. With consent, it creates only a private-keys-disabled descriptor watch wallet if necessary and binds the local policy. It does not install Bitcoin, sync a blockchain, create funded inventory, import a seed or send a transaction. Multiple possible funding wallets require selection.

A missing EVM `deployment` manifest prevents new EVM trades, but not existing recovery. The manifest's `creation_hash` must be the pinned init code. For an existing approved deployment, add that manifest to the local asset policy after active obligations finish or use the reviewed migration workflow. Never point the driver at a different contract while obligations are active.

Distinct provider identities and configured reference names are not proof of economically independent owners. Price protection is opt-in owner policy, not consensus or an official exchange rate.
