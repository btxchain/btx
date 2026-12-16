# 0.34.19

0.34.19 continues from the shipped 0.34.18 tree (`6a971bc6`). Script, issuance, fork choice, and who qualifies are unchanged. `automatic_spend_atoms` remains `"0"`. The shielded pool stays closed. Stage-3 proof authority stays off. A new SwapNet BTX lock remains an ML-DSA-44 key inside `mr(htlc_sha256(...), refund(...))`. `production_qualified` stays false.

## CryptoCore

CryptoCore compiles by default. A protected endpoint still starts only when its configuration is present. An ordinary wallet still uses the existing passphrase derivation until `-walletcryptocoremanifest` is set. No provider, hardware token, or institutional credential is required to validate or to spend. The private gateway remains a local Linux process. It is not a peer and it does not sign blocks. OpenSSL 3.5 or newer is required to compile the default build. Windows and macOS builds keep platform services off.

## Fixes

The FastStart agent token is sent only to GitHub hosts. A nested `mr()` backup descriptor is parsed by walking an explicit heap stack, so a deep tree does not overflow the thread stack, a normal `mr()` descriptor still parses, the walk does not add a new rejection depth, and script consensus is unchanged. A moved-from PQ key can be copied and destroyed without reading a null pointer, and the secret it replaces is wiped. The signer does not return a signature for a CTV leaf that commits to a different transaction. `send`, `sendall`, and `walletprocesspsbt` sign the same `preferred_pq_algo` leaf the fee was sized for. SLH-DSA message proofs use the mode `verifymessage` already checks. A malformed capability request returns an error instead of stopping `btx-capabilityd`. SwapNet observation reads the UTXO set when the funding transaction cannot be fetched, so an unspent lock is not reported as absent. A wallet bundle larger than 32 MiB can be restored within a finite bound. A model's recovery export keeps that funding's own refund height.

An inbound peer that refused transaction relay is not used as a stem relay. Default mempool limits can hold one max-standard transaction and a child. The Send tab refuses a payee the node's standardness rules already reject, and a `btx:` amount cannot expand without a bound. An empty transaction input list is not shown as sent from this wallet. Wallet selection understands a `commit()` leaf the script rules already allow. The AVX2 self-test runs only when the CPU has AVX2. A snapshot fetch rejects a manifest path equal to the snapshot path and prefers an outbound peer.

ModelNet refuses an unknown hosted command, fails closed on a record whose JSON types are wrong, keeps replies inside the reader's buffer, counts a truncated search before hiding rows, serves a suffix range from the end of the object, keeps only verified bounty records, and removes an evicted model's checkout. Overlapping qualification redeems succeed once.
