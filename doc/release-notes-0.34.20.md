# 0.34.20

0.34.20 continues from the 0.34.19 tree (`ed77e695`). Consensus, fork choice, issuance, script, relay policy, and who qualifies are unchanged. `automatic_spend_atoms` remains `"0"`. The shielded pool stays closed. Stage-3 proof authority stays off. A new SwapNet BTX lock remains an ML-DSA-44 key inside `mr(htlc_sha256(...), refund(...))`. `production_qualified`, `gpu_qualified`, and `physical_two_host_qualified` stay false.

## Catch-up

From mainnet block 244000 an unverified header cannot lead `m_best_header`. The catch-up scheduling that read that header therefore saw no backlog, and a fully validating node caught up at about one block per minute.

The existing bounded catch-up budget for ExactReplay applies again above that height. It needs at least 8 claimed headers on top of the next block and verified progress: one block connected in sequence during initial sync or when the tip is at least 12 minutes old, two otherwise. A failed replay of a child of the tip, a reorg, or an invalidation ends the lift. One replay is in flight at a time, and every block is still fully replayed.

During initial sync, or when the tip is at least 12 minutes old, the node again spreads block requests over several peers, fetches ahead of a retained body, and limits background snapshot downloads. A header request can start from the claimed headers, with the active tip kept in the locator. A peer is no longer asked again for headers it has already delivered.

When the heaviest claimed header chain lies beside the chain the node follows, both rules read the backlog from the best header that a connected peer has on the followed chain. A longer unverified side chain therefore does not switch them off.

When the node cancels its own request for a later block while an earlier one is being verified, and that block arrives anyway, the body is dropped as before. The node no longer waits 60 seconds before it asks the same peer again once the earlier block is connected. The block is admitted and verified as any other.

With `-matmulvalidation=economic`, which mainnet refuses, a node that has no room left to queue another block for verification accepts that block directly and keeps the peer. Before, a node syncing over several local connections could disconnect all of them. Consensus and trusted mode are unchanged.

## Wallet

Automatic coin selection leaves out a P2MR coin while the timelock of the leaf the wallet would sign with is not met in the next block. This covers CLTV and CSV, by height and by median time past. Before, `sendtoaddress` could return a txid for a non-final transaction that was never broadcast. `listunspent` shows `spendable: false` for that coin until the lock is met. `getbalance` still counts it. Inputs that the caller selects are handled as before. When the wallet would sign with a locked leaf and another leaf is open, select the open leaf with `p2mr_leaf`.

A coin on a descriptor made of fixed pubkeys, such as `mr(K1)` or `mr(multi_pq(1,K1,K2))`, is now selected when the wallet holds every key in the script in other descriptors. Swap, escrow, and shared multisig outputs in that form are still not selected automatically. The size estimate tries P2MR leaves in the same order as the signer.

`walletprocesspsbt` and `signrawtransactionwithwallet` with `adjust_timelocks`, and `send`, `sendall`, and `walletcreatefundedpsbt`, refuse to replace a lock the caller set in the other unit (block height or time). Before, that lock was overwritten and the wallet signed without it. The error names both values. A zero lock and a raise within the same unit work as before.

`send`, `sendall`, and `walletcreatefundedpsbt` set the anti-fee-sniping height after the leaf locks. They leave it out while a leaf with a time lock can still be selected. A PSBT from an older version or another wallet can carry such a height, and signing a time leaf in it with `adjust_timelocks` is then refused. Create that PSBT with `locktime` 0 or with the lock of the leaf.

`bumpfee`, `psbtbumpfee`, and the fee bump in the Qt wallet keep the SLH-DSA leaf when every own P2MR input of the original used it. Before, the replacement was sized for ML-DSA and the mempool could refuse it after the wallet had recorded it. A replacement whose total fee is too low is now an error.

`walletprocesspsbt` with `htlc_presign` refuses a funding output that an unconfirmed transaction in the mempool already spends, as documented. Before, the check did not see that spend. To presign a replacement of an unconfirmed claim, pass `allow_mempool_spent_funding`. SwapNet does so for its replacements.

`-walletdepositnotify` and `getdepositstatus` no longer report every later unconfirmed payment as reorged once the wallet has seen a reorg. A reorged deposit that is mined again sends `deposit.confirmations_changed`.

`btx-cli` passes a base64 PSBT or a hex transaction to `prepareexternalsign`, `getsigningdigests`, and `finalizeexternalsign`.

A `-maxscriptsize` below the default no longer stops a wallet from loading its descriptors. Relay still uses the configured value.

A rejected BCP/1 signature leaves the package as it was. Before, a failed `InsertSignature` could clear a signature that was already there. `buildhtlcclaim` treats a JSON null option as unset. A non-null option is unchanged.

`listunspent` and `listsinceblock` no longer copy the descriptor cache for every entry. Their output is the same.

The shielded wallet no longer drops a note when it moves that note to its SMILE nullifier and another note already has that nullifier. An unconfirmed note that was rekeyed on unlock is removed when its transaction leaves the mempool. A rotated shielded address is followed over every rotation, and a revoked address on the way is refused.

## Node and RPC

A mode set with `setresourcegovernormode` is saved in `settings.json` and used after a restart. It takes precedence over `resourcegovernor` in `btx.conf`. `-resourcegovernor` on the command line still goes first. The new reply field `persisted` is false with `-nosettings` or when the file cannot be written.

`btxd` refuses to start when it cannot read `-modelstorage`, `-modelstorageautocap`, `-modelfreespacereserve`, `-modeluploadlimit`, `-modelseed`, `-miningmaxintensity`, `-governoridleseconds`, or `-governorcooldownseconds`. Before, such a value was ignored, read as 0, or stopped only the model helper. The message names the option. Write `-modeluploadlimit=auto` in lower case.

When one ZMQ address cannot be used, for example an IP address the machine does not have yet, only that notification is left out and a warning names it. Before, all ZMQ notifications were dropped. An address that is already in use still stops the start.

`btx-cli lightwatch` accepts `addr(...)` descriptors.

## ModelNet

When `bounty-store.json` is replaced while the helper runs, the chain facts of the new file are read. A file without a `chain` entry leaves the facts in memory. A `chain` entry that does not parse makes the file unreadable: it is kept, and bounty changes are refused until it is repaired. This also applies at helper start, where such a file used to load with no facts.

While `catalog.json` is kept because it cannot be read, `removemodel` and quota eviction delete no model bytes. `removemodel` reports that refusal as `IO`. `IN_USE` still means that a transfer is running or the model is loaded. If the write of a readable `catalog.json` fails, for example on a full disk, `removemodel` can still delete the pieces first.

One `btx-modeld` and one `btx-capabilityd` at a time can use a model directory. A second one stops with an error. Before, two helpers on one directory overwrote each other's catalog. A second `btxd` with the same `-modeldir` runs without ModelNet until the first one stops.

A relative `-modeldir` given to `btxd` is taken from the network data directory. A store that an earlier version created in the start folder stays in use there, with a warning that names its full path. Set `-modeldir` to that full path to keep using it from any folder.

`btxd` copies the error output of its model helper to `debug.log`, on lines that begin with `model helper:`. When the helper has exited, `getmodelnetworkinfo` includes its exit code and last lines.

`buildmodelhtlcclaim` and `buildmodelhtlcrefund` accept an address in `destination`, which used to end the helper. `fee_atoms` and `amount_atoms` take a canonical decimal string or an integer. A `fee_atoms` string was ignored before and is now applied. The helper's `preparemodelfunding`, `signmodelfunding`, and `submitmodelfunding` read `amount_atoms`, `max_atoms`, `fee_atoms`, and `fee_cap_atoms` in the same way. A value that is neither form is an error.

`watchmodelcollection`, `getmodelevents`, `waitformodelevent`, `getmodelwatchactions`, and `observemodelchannel` answer `INVALID_PARAMETER` to a field of the wrong type or out of range. This includes a `cursor` that is not a number.

A journal or residency file with a float or an integer that does not fit is skipped. Before, that field could stop the helper. `MaterializeFile` reports a filesystem error when it cannot create the destination. It does not abort.

Model search that orders or filters by providers, local state, or funding looks at every match before it cuts a page. `searchpublishers` counts over all matches. `exportmodelindex` and `listmodelsearchrecords` honor `cursor`, `limit`, and `updated_after` and return a `next_cursor`.

The search index is loaded when the helper starts, so aliases work at once after a restart. Index servers added with `addmodelindex` are kept over a restart. An alias set on two own models is refused as ambiguous until one of them drops it.

`updatemodelsearchrecord` replaces only the fields it is given. Use `publishmodelsearchrecord` to replace a whole record. Publishing, updating, removing, and importing search records report an error when `search-index.json` cannot be saved.

`generatemodel` and `chatmodel` open a split GGUF model from its first shard. A valid SafeTensors file is no longer refused as a pickle because of its header length.

`btx-capability ensure`, `resolve`, and `plan` use the recipe file they are given and fail when it cannot be read. `ensure` without a recipe, a path, or `--plan-id` is an error. `btx-capability prefetch --recipe` reads a `.btx` or `.json` file, or inline JSON, and prefetches under that recipe's id. Any other value is still taken as an id.

`btx-security configure` checks a new `local.json` before it replaces the one in use.

`btx-hcpd` reads chunked request bodies, in time linear in their size, and answers `400` to a malformed or conflicting `Content-Length`.

## ComputeNet

When the supervisor stops a worker for a fault, such as a revoked governor permit or a lost worker, the provider signs a fault record before the stop. The lease then counts as faulted. A cancellation by the buyer is unchanged. A charge that the global ComputeNet budget refuses no longer uses up the budget of the peer. When one of two connections to the same identity closes, records go over the other one. ComputeNet stays opt-in.

## SwapNet

A BTX refund made while the Bitcoin side is unreachable is settled on a node without `-txindex`, also when an earlier replacement of that refund confirmed. A fee-raised retry of an EVM withdrawal that was prepared but not sent is broadcast while the earlier one is pending. An incoming EVM claim withdrawal can be replaced before the swap reaches `withdrawing`. If SwapNet Host startup fails, the store is closed. An EVM lock whose on-chain terms differ from the agreed ones is reported as a conflict. The lock format is unchanged.

## Atlas

A request to the node may be 2 MiB, so a payment with many inputs can be signed and sent. At the limit of eight transaction plans, a new plan replaces the oldest sent or never-signed one.

Wallet > Coins lists up to 4000 coins and says when there are more. The overview shows the balance on reused addresses. Sent amounts in the history CSV stay numbers. Models > Peers shows the model peers the node returns.

Settings reads `btx.conf` as `btxd` does, and clearing a field removes the setting. An empty `key=` line written by an earlier version stays until it is removed by hand or given a value. A failed write to the audit log leaves no partial line.

One malformed SwapNet offer, quote, swap, or invitation endpoint no longer hides the others in its list. The Research view releases its 3D scene when it switches to metadata or is closed during an import.

A SwapNet v1 invitation URI may be up to 32 KiB, so a post-quantum invitation fits. Other `btx:` and `btx-p2p:` URIs stay at 4096 bytes. An invitation is not also kept in the ordinary link list. The maker panel and the operation dialog drop a prepared review when the wallet changes, the dialog closes, or the bridge epoch changes.

## Auto-update

When the update host has several addresses, each address gets an equal share of what is left of the 20-second download deadline. An address that does not answer no longer uses up the whole deadline. Name resolution is not bounded by that deadline.

An update built from source also installs `btx-modeld`, `btx-guardd`, and the other command-line programs of a release archive.

## Release scripts

`publish_github_release.py` passes its API version header to `curl` correctly. `cut_release.py --draft` and `cut_local_release.py --draft` create a draft. The macOS Qt bundle checks the first dependency of an executable and every slice of a universal binary for Homebrew paths. The archive check for the ML-DSA random source also reads every slice of a universal binary.

A Linux archive that includes the GUI keeps Qt-only libraries in `lib/qt-private`. The later runtime copy no longer places those libraries in `lib/`. A macOS archive check refuses a BTX program whose Mach-O minos is not 13.0, and refuses an archive that is missing the Metal libraries under `btx-<version>/libexec/metal`. The macOS Python bundle must match the tested cffi pin as well as cryptography.

## Contributed tools

The `contrib/mining` scripts check that a process named in a PID file is the one they started. `live-mining-loop.sh` keeps running on the bash of macOS while every peer is disabled. `extract_preimage()` in `contrib/wbtx` finds a confirmed claim in the last 5000 blocks without `-txindex`. `git-remote-btx` reports `BTX035_STATE` for a corrupt `btx-git-sha` or an unreadable ref journal.

## Credits

imaginarytek wrote the catch-up, ComputeNet, shielded wallet, SwapNet, release script, SwapNet view, model watch, Atlas invitation, wallet signature, ModelNet journal, and `git-remote-btx` fixes (#1760, #1761, #1765, #1794–#1805) and reported two failing tests. jarekpiot reported the slow catch-up (#1150). repch1c wrote the other changes (#1739, #1740, #1748–#1759, #1762–#1764, #1766–#1790), tested #1760, #1761, and #1765, and proposed the fallback for a side chain. Jpp-matata found the problems behind #1748 and #1749 and the test gaps covered by #1766.
