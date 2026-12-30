# Market RPC request catalog

All native RPCs take **one request object** as their first argument. Amounts are decimal atom strings. Owner authority comes from native authentication, never request fields. Exact schemas are in `contrib/swapnet/schemas/`.

| Method | Object fields | Required |
|---|---|---|
| `getswapauthinfo` |  |  |
| `getswapmode` |  |  |
| `setswapmode` | `mode` | `mode` |
| `getswaphealth` |  |  |
| `getswapnetworkinfo` |  |  |
| `getswapcapabilities` |  |  |
| `getswapreadiness` |  |  |
| `listswappublicoffers` | `after`, `limit`, `sell_asset`, `buy_asset` |  |
| `publishswapoffer` | `sell_asset`, `buy_asset`, `sizes`, `kind`, `slots`, `ttl`, `offer_id`, `renew_until` | `sell_asset`, `buy_asset`, `sizes` |
| `withdrawswapoffer` | `offer_id` | `offer_id` |
| `getswapmakercapacity` |  |  |
| `requestpublicswapquote` | `provider`, `offer_id`, `tier` | `provider`, `offer_id` |
| `acceptswapquote` | `quote_id`, `mandate_id`, `max_local_fee_atoms`, `refund_fee_atoms`, `claim_fee_atoms` | `quote_id`, `mandate_id`, `max_local_fee_atoms` |
| `setswapmarket` | `market`, `mandate_id`, `max_local_fee_atoms`, `refund_fee_atoms`, `claim_fee_atoms`, `enabled` | `market`, `mandate_id`, `max_local_fee_atoms`, `refund_fee_atoms`, `claim_fee_atoms` |
| `setswapmarkets` | `markets` | `markets` |
| `previewswap` | `quote_id`, `max_local_fee_atoms`, `refund_fee_atoms`, `claim_fee_atoms`, `min_receive_atoms` | `quote_id`, `max_local_fee_atoms` |
| `confirmswap` | `preview_id` | `preview_id` |
| `createswapinvite` | `endpoints`, `ttl`, `allow_private` | `endpoints` |
| `inspectswapinvite` | `uri`, `allow_private` | `uri` |
| `connectswapinvite` | `uri`, `endpoint_index`, `allow_private`, `allow_dns` | `uri` |
| `exportswapreceipt` | `swap_id` | `swap_id` |
| `verifyswapreceipt` | `receipt` | `receipt` |
| `listswaprefusals` | `request_id` | `request_id` |
| `setswapexecutionpolicy` | `policy` | `policy` |
| `getswapexecutionpolicy` |  |  |
| `setupswapbitcoin` | `policy` | `policy` |
| `getsharedp2pinfo` |  |  |
| [`getswapdirectory`](../../contrib/swapnet/schemas/rpc-getswapdirectory.schema.json) |  |  |
| [`getswappairreference`](../../contrib/swapnet/schemas/rpc-getswappairreference.schema.json) | `sell_asset`, `buy_asset` |  |
| [`publishswapdirectory`](../../contrib/swapnet/schemas/rpc-publishswapdirectory.schema.json) |  |  |
| [`setswappairreference`](../../contrib/swapnet/schemas/rpc-setswappairreference.schema.json) | `sell_asset`, `buy_asset`, `buy_atoms` | `sell_asset`, `buy_asset`, `buy_atoms` |

`getswappairreference` accepts either filter independently, or neither. A reference must include a BTX leg. The node also requires distinct assets and enforces the supported chain-ID and atom ranges.

Native mutation methods require review in Atlas. Read privileges are separately enumerated in the Rust allowlist. Preview is not confirmation; inspection is not connection; advertised firm capacity is not on-chain collateral. See the implementation authority map for exact scopes.

`setswappairreference` signs `buy_atoms` for one coin of `sell_asset`: 10^8 atoms for BTX, BTC and LTC, and 10^18 wei for native EVM. An ERC-20 asset id does not state its decimals, so a token cannot be the sell side of a pair reference, and an offer that sells a token casts no pair-reference vote. `sufficient` on a reference means the signed observations agree numerically. It is not a price, a liquidity check, or a spend.
