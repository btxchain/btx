# 0.34.20

0.34.20 continues from the shipped 0.34.19 tree (`ed77e695`). Consensus, fork choice, issuance, script, relay policy, and who qualifies are unchanged. `automatic_spend_atoms` remains `"0"`. The shielded pool stays closed. Stage-3 proof authority stays off. A new SwapNet BTX lock remains an ML-DSA-44 key inside `mr(htlc_sha256(...), refund(...))`. `production_qualified`, `gpu_qualified`, and `physical_two_host_qualified` stay false.

## Wallet

Automatic coin selection leaves out a P2MR coin while the timelock of the leaf the wallet would sign with is not met in the next block. This covers CLTV and CSV, by height and by median time past. Before, `sendtoaddress` could return a txid for a non-final transaction that was never broadcast. `listunspent` shows `spendable: false` for that coin until the lock is met. `getbalance` still counts it. Inputs that the caller selects are handled as before. When the wallet would sign with a locked leaf and another leaf is open, select the open leaf with `p2mr_leaf`.

A coin on a descriptor made of fixed pubkeys, such as `mr(K1)` or `mr(multi_pq(1,K1,K2))`, is now selected when the wallet holds every key in the script in other descriptors. Swap, escrow, and shared multisig outputs in that form are still not selected automatically. The size estimate tries P2MR leaves in the same order as the signer.

`walletprocesspsbt` and `signrawtransactionwithwallet` with `adjust_timelocks`, and `send`, `sendall`, and `walletcreatefundedpsbt`, refuse to replace a lock the caller set in the other unit (block height or time). Before, that lock was overwritten and the wallet signed without it. The error names both values. A zero lock and a raise within the same unit work as before.

`send`, `sendall`, and `walletcreatefundedpsbt` set the anti-fee-sniping height after the leaf locks. They leave it out while a leaf with a time lock can still be selected. A PSBT from an older version or another wallet can carry such a height, and signing a time leaf in it with `adjust_timelocks` is then refused. Create that PSBT with `locktime` 0 or with the lock of the leaf.

## ModelNet

When `bounty-store.json` is replaced while the helper runs, the chain facts of the new file are read. A file without a `chain` entry leaves the facts in memory. A `chain` entry that does not parse makes the file unreadable: it is kept, and bounty changes are refused until it is repaired. This also applies at helper start, where such a file used to load with no facts.

While `catalog.json` is kept because it cannot be read, `removemodel` and quota eviction delete no model bytes. `removemodel` reports that refusal as `IO`. `IN_USE` still means that a transfer is running or the model is loaded. If the write of a readable `catalog.json` fails, for example on a full disk, `removemodel` can still delete the pieces first.

## Auto-update

When the update host has several addresses, each address gets an equal share of what is left of the 20-second download deadline. An address that does not answer no longer uses up the whole deadline. Name resolution is not bounded by that deadline.

## Credits

repch1c wrote these fixes (#1739, #1740, #1748, #1749). Jpp-matata found the ModelNet and auto-update problems.
