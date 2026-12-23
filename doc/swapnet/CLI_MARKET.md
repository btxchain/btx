# Market CLI

The wrapper invokes the real `btx-cli` as an argument array with `-stdin`; it never shells a URI or embeds a recovery password in command-line arguments. It shares the node's RPC authentication and wallet restrictions. It does not implement a second signing engine.

Examples (all amounts are atoms; use a disposable regtest node first):

```sh
python3 contrib/swapnet/tools/btx_market.py --cli /path/to/btx-cli --regtest status
python3 contrib/swapnet/tools/btx_market.py --regtest offers
python3 contrib/swapnet/tools/btx_market.py --regtest --datadir /path/to/regtest-node --rpcport 18477 status
python3 contrib/swapnet/tools/btx_market.py --regtest --request inspect.json invite-inspect
python3 contrib/swapnet/tools/btx_market.py --regtest --request connect.json invite-connect
python3 contrib/swapnet/tools/btx_market.py --regtest --request publish.json publish
python3 contrib/swapnet/tools/btx_market.py --regtest --request request.json request-public
python3 contrib/swapnet/tools/btx_market.py --regtest --request preview.json preview
python3 contrib/swapnet/tools/btx_market.py --regtest --request confirmation.json confirm
```

Use `--rpcport` when the selected local node uses a custom RPC port. Without that option, the native CLI uses its usual configuration.

Use `--help` for the exact command spelling and fields shipped by the wrapper. The request files are ordinary method objects, not positional lists; the wrapper supplies one object to the RPC. Never put real keys or a passphrase into a shared example. An inspect call has no network side effects; an explicit connect call requests one peer connection; neither grants spend authority.

To verify a saved receipt on regtest, put `{"swap_id":"YOUR_SWAP_ID"}` in `export.json` and run both commands from the matching source checkout.

```sh
python3 contrib/swapnet/tools/btx_market.py --regtest --request export.json --output receipt.json receipt-export
python3 contrib/swapnet/tools/btx_market.py --regtest --receipt-file receipt.json receipt-verify
```

`--receipt-file` supplies the unchanged export as the RPC's `receipt` field. A file already containing `{"receipt": {...}}` still uses `--request`.

The reviewed Atlas UI is preferable for interactive monetary consent. CLI confirmation is an explicit operator action and must use a preview generated for the same authenticated principal and wallet.

## Operator notes

`request-public` returns the saved `request_id` when the native queue throws after the request is stored. Poll that id. The command still returns the error if the request was never saved.

`publish` with `renew_until` writes each successor and its standing-row link in one transaction. A failed link does not leave a live unlinked offer. The standing row stays on the previous offer.

A mandate that rejects a quote after the row is written releases the firm slot, maker inventory, and requester quota. No transaction is created. Confirmation leaves `automatic_spend_atoms` at `0`.

A responder can refund its own leg when the counterparty client is refused, times out, or has no RPC cookie. An ordinary RPC failure does not broadcast that refund.

Public CryptoCore signatures are `BTXCCPUB1`. Private financial messages stay separate. New BTX locks stay ML-DSA-44 inside `mr(htlc_sha256(...), refund(...))`.
