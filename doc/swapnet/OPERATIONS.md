# Operations and first-run guide

## First launch

Install the qualified binary with its matched Python runtime/standard library and `cryptography`. The Linux release archive carries them in `lib/`: the `libpython3.*.so.1.0` that btxd links, its `python3.*/` standard library and the build host's `cryptography`. Start it through `bin/btxd` or `bin/btx-qt`. Launch BTX normally. SwapNet starts with the node, in taker mode on a new journal, so discovery and quote requests are exercised by everyone running the build. A saved maker or observe choice is kept. `-swapnetmode=maker` enables [maker activity](#maker-activation-and-public-offers). `-swapnet=0` leaves the engine stopped. Existing peer connections discover compatible nodes; no new port, seed list, domain name, hosted service, or external identity registration is required. If that start fails, the node does not finish starting. Taker mode does not spend.

Run `getswapnetworkinfo`, `getswapbootstrapinfo` and `listswapassets`. `getswapwalletinfo` is owner scope. An empty provider list or `awaiting_compatible_peer` is an accurate state, not an error to hide. Discovery alone never spends.

Load exactly one native wallet or select one with `-swapnetwallet=<name>`. The binding is persisted and cannot be switched by an unprivileged caller. `createwallet` does not load that wallet on the next start; `loadwallet` is required, and `getswapnetworkinfo` reports `wallet_loaded` and `wallet_warning` until it is loaded. Unlock the native wallet through its normal owner workflow when an authorized operation requires it. Wallet-unloaded, locked, read-only or ambiguous-wallet conditions fail rather than choosing somebody else's funds.

Deadline planning uses a fixed spacing for each chain: 90 seconds for BTX and 600 seconds for Bitcoin, with a fast bound of half that spacing and a slow bound of twice that spacing. A recent stall or a one-second sample does not change the lock. A hello that arrives before the peer's SwapNet runtime is up is retried until that peer admits. Rejected packets increment `packet_errors` and the last few codes are in `recent_packet_errors`.

A maker can cancel an unfunded quote. After the taker has funded the long leg, cancellation does not release that contract; the funds stay locked until the agreed refund height or timestamp. Configure Python 3.11 or newer and the `cryptography` package before building. Both are required by the in-process worker.

## External-chain prerequisites

For Bitcoin swaps, set `wallet` to the loaded funding wallet and `watch_wallet` to a separate loaded descriptor wallet with private keys disabled. Both use the same verified Bitcoin RPC endpoint. Public HTLC descriptors are imported into the watch wallet. Funding, change and signing stay with the funding wallet.

Litecoin uses the same P2WSH HTLC and BIP143 signing as Bitcoin, with the asset family `ltc`, 150-second planning spacing and 12 confirmations by default. Litecoin Core 0.21 has no descriptor wallets, so its `watch_wallet` is a legacy wallet created with private keys disabled; the node imports each HTLC address there with `importmulti`. Its `walletcreatefundedpsbt` does not accept `include_unsafe` or `minconf`, so the node passes the confirmed inputs itself. Litecoin has no automatic discovery: set the asset policy with `setswapassetpolicy`. On regtest, MWEB activates at height 432 and the first MWEB block needs a peg-in transaction before it can be mined.

The host attempts to discover an already-running same-network Bitcoin node using standard local cookie locations. It requires an appropriate loaded wallet and chain verification. Automatic discovery does not download a blockchain, install a daemon, or create funded liquidity. A configured Bitcoin policy can specify its loopback URL, local cookie path, wallet, fee rate and confirmations with `setswapassetpolicy`.

EVM requires a deliberately configured loopback full-node endpoint and a locally approved contract: exact genesis, chain ID, deployed address and runtime hash. The address is where the funds sit, so the node still pins it. The runtime hash lets the node reject any other code at that address.

The open artifact is `contrib/swapnet/contracts/SwapNetHTLC.sol`, compiled with the profile in `contracts/foundry.toml`: solc 0.8.24 (`0.8.24+commit.e11b9ed9`), EVM version shanghai, optimizer on, 200 runs, `bytecode_hash = none`. Cancun produces the same bytecode for this contract. Paris does not. That build's runtime keccak256 is `a06e30bad714ff02db5a2401a898bd7194d1c475b61bdab312ae194b1509e45d`. Its creation-code keccak256 is `401e81e4ab795f39e48b76bda608771e10078e23cfc1d807983b05ee3da97cde`.

A runtime match does not prove the lock was written by this contract. Other init code can store a Locked record during creation and then return this runtime. Both sides would then pin the same address and the same runtime hash with no ETH behind the lock.

Anyone can deploy that creation code through the permissionless deterministic-deployment proxy `0x4e59b44847b379578588920cA78FbF26c0B4956C`. The proxy has no owner and no admin key. The salt is keccak256 of the UTF-8 string `BTX/SWAPNET/HTLC/1`, which is `6c32ecc2f6028d26d3ac1321496eb9cff36cf20907d51a348ebc8113aa45139c`. The resulting address is `0x944C528F2e206a93CEb32B4723cd25DAa8f303EF`. A second deployment finds the same contract. The release does not send that transaction and does not appoint a deployer. The address is a recommendation: it is fixed by the proxy, the salt, and this creation code, so owners who pin it share one deployment without trusting a deployer. Pin it together with the runtime hash above. An owner who pins a different address has to check the creation transaction against the creation-code hash. A different compiler setting is a different contract. `getswapwalletinfo` exposes the separately generated public EVM account address. The owner must provision that account with test ETH/gas before test trading. No BTX key is converted into an Ethereum key. Unknown tokens are disabled.

As of 2026-12-31, `eth_getCode` at `0x944C528F2e206a93CEb32B4723cd25DAa8f303EF` returns `0x` on Ethereum mainnet (chain 1) and on BNB Smart Chain (chain 56). The deterministic-deployment proxy is present on both chains. Until someone sends the pinned creation transaction, a configured EVM asset fails closed with `CONTRACT_UNDEPLOYED`. `listswapassets` and `getswapreadiness` report that code and the operator message. The node does not invent another contract address, and it does not treat an empty address as a usable HTLC. Issue [#1064](https://github.com/btxchain/btx/issues/1064) records this missing public-chain deployment.

BNB Smart Chain uses the same EVM route as a second asset: `evm:<BSC genesis>:56:native`. BSC has the `finalized` tag the driver requires, accepts EIP-1559 type-2 transactions and has a base fee of zero, so the driver's maximum fee per gas equals the priority fee its node reports (0.05 gwei on mainnet in December 2026). The deterministic-deployment proxy exists on BSC, so the pinned creation code lands at the same `0x944C528F2e206a93CEb32B4723cd25DAa8f303EF`; as of 2026-12-31 that address still has no code on BSC, as on Ethereum mainnet (issue #1064), and the asset stays unusable until someone sends the creation transaction and the owner pins its manifest. The node reports `CONTRACT_UNDEPLOYED` while that code is absent. On the funding side, `max_local_fee_atoms` must exceed `refund_fee_atoms`, because the EVM driver keeps the refund allowance in reserve and funds only with the rest. To qualify the profile locally, start anvil with `--chain-id 56 --base-fee 0`, deploy the pinned creation code through the proxy, and run `qualification/live_market.py`; it accepts another chain ID only from a client that reports itself as anvil.

Use independently operated chain clients with suitable historical transaction/block availability. `txindex=1` is recommended for qualification. Pruned or stale clients may lack evidence needed for a spend or recovery; the node must not guess.

## Agent access and budgets

Create ordinary authenticated BTX RPC users and restrict their allowed RPCs. Owner policy is separate from application input. A mandate's `principal` must equal the namespaced authenticated identity: `rpc:<username>` for a named RPC user, or `owner:cookie` for the local cookie and the local Qt console. A wallet-restricted RPC user is not a SwapNet owner and can act only on the wallet named by that restriction. Owner-only methods include mandate creation/revocation, market/policy changes and recovery export. Granting `-swapnetowner` gives broad policy authority, not merely permission to read prices.

All amounts are strings in the specified asset's atomic units. Set cumulative, per-trade, fee and expiry limits before trading. The maker's market policy includes an exact asset pair, rational price, size cap, fee terms, expiry and its outgoing mandate. Market configuration is owner intent; it is not taken from advertisements or incoming RFQs.

## Maker activation and public offers

Maker mode allows the node to serve configured markets. For a new public offer,
first configure a market and an owner mandate for the asset the maker pays.
Then publish the offer explicitly with `publishswapoffer` or the
[market CLI](CLI_MARKET.md).

A firm offer requires eligible spendable inventory in its payout asset. BTX
outputs need 20 confirmations by default, so an incoming payment can appear in
the wallet before SwapNet can use it for an offer. A separately configured
reverse pair can still quote when it has its own funded payout asset and valid
mandate.

To keep an indicative offer listed without republishing it by hand, publish it
once with `renew_until` (see
[standing indicative offers](PUBLIC_MARKET.md#standing-indicative-offers)).

Once a top-up qualifies, explicitly publish any missing firm offer. An existing
market policy can be reused within its remaining mandate and available capacity.
Check your [existing offers](PUBLIC_MARKET.md#publication-and-withdrawal-results)
before retrying a publish request with an unknown outcome.

## Trading workflow

Read `listswapproviders`/`searchswaps`, call `requestswapquote` with exact sell asset, buy asset and atomic input size, then poll `getswapquotes` for that request. Compare minimum receive amounts rather than unadjusted headline prices. Accept a specific quote using `acceptswapquote`, an existing mandate ID and explicit local fee authorization. Monitor `getswap` and `listswapoperations`; `getswapevents` supports bounded event polling.

The node's worker continues already authorized execution/recovery while RPC callers disconnect. A timed-out RPC does not imply that no action occurred. Query the durable swap/operation IDs before issuing a new order. Do not repeat a commercial trade under a fresh quote merely because the first HTTP request timed out.

## Quote, renewal, and refund behavior

A saved public quote request keeps its `request_id` when the native queue throws. Poll `getswapquotes` with that id; the retry uses the same id. The caller still gets the error if the request was never saved.

A standing indicative renewal writes the successor and its standing-row link in one transaction, before dissemination. A failed link does not leave a live unlinked offer. The standing row stays on the previous offer with `last_reason` `RENEW_FAILED`, and the renewal retries after 30 seconds. See [standing indicative offers](PUBLIC_MARKET.md#standing-indicative-offers).

A responder can refund its own leg when the counterparty client is refused, times out, or has no RPC cookie. The broadcast is that already prepared local refund, after the local lock is mature, the leg is confirmed and unclaimed, and the secret is still unexposed. An ordinary RPC failure does not broadcast that refund: the session stays funded and the error is stored on it.

If a mandate rejects a quote after the row is written, the firm slot, maker inventory, and requester quota are released. No transaction is created. The requester receives the decline, and the firm slot is available again.

Public CryptoCore signatures are `BTXCCPUB1`. Private financial messages stay separate. `automatic_spend_atoms` stays `0`. New BTX locks stay ML-DSA-44 inside `mr(htlc_sha256(...), refund(...))`.

## Routine monitoring

`getswaphealth` checks audit continuity and reports worker errors/backlog. `getswaprouteinfo` distinguishes network reachability from price availability. `getswaprecoveryinfo` confirms whether durable refund material exists without returning it. Low gas, stale chain state, missing wallets, malformed contracts and insufficient inventory must be resolved locally; they are not reasons to bypass safety checks.

Preserve disk capacity and private datadir permissions. Keep the process and both chain verifiers online during obligations. Back up the native wallet and export the encrypted SwapNet recovery bundle after important state changes. A backup taken before funding cannot be assumed to contain later operations.

## Shutdown and disable behavior

Normal shutdown joins the embedded worker before native wallet teardown. Stop new market activity and revoke unused mandates before planned maintenance. Do not use `-swapnet=0` as a cancellation command: it disables the recovery worker too, while HTLC deadlines keep progressing on the chains. Pending funded swaps require continued operation or an independently tested recovery path.

## Distribution

Linux compilation is the initial local integration path. `scripts/release/package_release_archive.py` copies the libpython that btxd links, that interpreter's standard library and the modules the SwapNet sources import into the Linux archive; btxd uses that standard library only when the libpython it loaded is the archive's copy. macOS and Windows require a packaged matched interpreter/development ABI, standard library and cryptography dependency plus native wallet/Qt regression tests. Existing Qt functionality is preserved; RPC console access is supplied, not an invented new graphical trading panel. No cross-platform binary qualification is claimed by the source archive.
