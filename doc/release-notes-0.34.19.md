# 0.34.19

0.34.19 is the shipped release. It continues from the previous shipped 0.34.18 tree (`6a971bc6`). Script, issuance, and who qualifies are unchanged. Consensus block validity is unchanged. On a consensus node, `-deepforkautoresolve` no longer treats a quorum made only of that node's own secp256k1 and ML-DSA-44 keys as a reason to stay on a losing tip. `automatic_spend_atoms` remains `"0"`. The shielded pool stays closed. Stage-3 proof authority stays off. A new SwapNet BTX lock remains an ML-DSA-44 key inside `mr(htlc_sha256(...), refund(...))`. `production_qualified` stays false. `gpu_qualified` stays false. `physical_two_host_qualified` stays false.

## CryptoCore

`BTX_WITH_CRYPTOCORE` stays ON by default. A monetary-only tree (`-DWITH_MODELNET=OFF`) leaves CryptoCore out unless it is set to ON, so that tree can still configure with an older distribution OpenSSL. The public provider (`Mode::PublicTest`) is active in-process on Linux x86_64, Linux x86_64 CUDA 13 (the same sources), macOS arm64, and Windows. ModelNet uses it for new release artifacts while public PQ1 transport stays in place. SwapNet hashes its network id with it at startup and signs public messages as BTXCCPUB1. Older wallet signatures still verify. Ordinary wallet encryption stays derivation method 0. Method 2 is available on those platforms. Approved mode and the private gateway still require an explicit manifest or config. A missing private config does not stop monetary validation. `production_qualified` stays false. `automatic_spend_atoms` stays `"0"`. Consensus is unchanged. `BTX_CRYPTOCORE_PLATFORM_SERVICES` defaults ON on Linux, Darwin, and Windows. The configure-time fatal error for non-Linux is gone. Approved executable binding captures the running process on Linux, macOS, and Windows. Public startup does not call it. An explicit `-DBTX_WITH_CRYPTOCORE=OFF` build remains the compatibility check. No provider, hardware token, or institutional credential is required to validate or to spend. The private gateway is not a peer and it does not sign blocks. OpenSSL 3.5 or newer is required to compile the default build.

## ComputeNet

`WITH_COMPUTENET` stays ON by default and configure fails if CryptoCore is OFF. ComputeNet is service 3. SwapNet stays 1 and ModelNet stays 2. Participation and worker hosting stay off until `-computenet` and `-computenethost` are set. Identities are CryptoCore ML-DSA-87. Private records use the existing ML-KEM-1024/ML-DSA-87/AES-256-GCM construction. The installed worker is the pinned public `btx-cpu-matmul-v1` profile. Accepted usage remains `ACCRUED_UNSETTLED`. Local allowlists for ComputeNet, ModelNet, and SwapNet are empty until the operator sets them, and an empty list stays open. Local reputation counts come only from leases this process observed. A reputation statement is stored as evidence and is not added to those counts. A commercial quote names a unit of account, the SwapNet operator's 32-byte identity, and that operator's name. `setcommercialprice` stores the price, and a published offer records it as commercial terms. Allowlists, operator-name bindings, and that price are restored from the datadir. ModelNet upload admission and SwapNet route learning consult the same book. The local owner can export that book and adopt another operator's export. Imported reputation evidence stays a statement. A unit other than BTX is admitted only when that operator is on the local SwapNet allowlist. The native meter stays BTX atoms. `paycomputenetobligation` records an owner request and does not create a transaction. `automatic_spend_atoms` stays `"0"`. `production_qualified` stays false.

## Fixes

Packaged macOS Metal libraries compile with an explicit deployment target and language version. Portable `libexec/metal` libraries are Metal 3.0 for macOS 13. TensorOps libraries are Metal 4.0 for macOS 26.4. A macOS 27 build host no longer stamps those libraries, or `btxd`, with the host OS. Those stamps are the ones macOS 26 requires to load a packaged library, so a daemon start can use the precompiled kernels without `MTLCompilerService`. Consensus is unchanged.

A shielded address or viewing key that could not be saved is not handed out, and the wallet keeps the last saved address set. A running ModelNet whole-file stream ends when the model is withdrawn or the peer leaves the allowlist. That stream keeps the whole-file shortcut until one piece has arrived, so a short first read does not drop it onto piece requests. Retrieve progress counts streamed bytes on that whole-file stream, so `getmodeljob` does not stay at 0 percent, and a helper restart can show the bytes already written. `joinpsbts` drops P2MR signatures that commit to the old transaction, and `analyzepsbt` names the signer when a P2MR input lacks only its signatures. After a P2MR multisig leaf has enough signatures, `analyzepsbt` names the updater when the lock or template is still unmet. A ModelNet bounty, pin, or seed change that could not be saved is dropped, and the saved store is read again. An unreadable bounty file keeps the last good in-memory store across later helper binds. Events publish only after that save. `unhostmodel` still stops seeding when the pin could not be removed, and a failed catalog write is reported as `IO`. A safety pin that could not be saved is dropped from memory, and pinning writes only the publisher list. A safety report that could not be saved still blocks the subject in this process. Atlas records a clean RPC rejection as `REJECTED` and an unknown outcome as `UNKNOWN`, and an interrupted RPC read is retried. Atlas web views ignore a stale wallet, SwapNet, or network reply after the operator has moved on. Atlas Models shows the format, size, and served bytes that native `listmodels` reports. The Qt ModelNet page reads JSON numbers through bounded accessors, keeps a campaign poll on the generation that started it, and does not repeat a failed RPC. Fund Release asks for the helper preview and does not spend. A shielding transaction shows the shielded debit. BCP/1 refuses a derivation index that overflows or is at least 2^31. Watch-only readiness does not ask for the chain when the wallet has none. The ComputeNet worker closes a store directory listing that could not be opened. Bounty evaluation rejects a mistyped profile, timeout, memory bound, or cancel flag instead of throwing. ModelNet lab scripts close a unix RPC socket when connect, encoding, or a read fails. The inline Metal LT ALU kernels compile, and a Metal result still has to match the CPU reference. Nullifier miss-cache lookups recheck the database before recording a miss. `Poly256::InfNorm` saturates `INT32_MIN`. BDLOP opening checks refuse a commitment of the wrong size. The unshield window cap saturates without a signed overflow. Those shielded helpers do not change what a block accepts: accept paths already reject `INT32_MIN`, the BDLOP opening helpers are unused outside tests, the window cap is unchanged at 5000 bps, and the node serializes nullifier lookups under `cs_main`. Consensus is unchanged.

The HTTP JSON-RPC body limit is 64 MiB, so `submitblock` can carry a 24 MB block. `submitblock`, block proposals, `DecodeHexBlk`, compact-block reconstruction, chunked block assembly, and inbound `block` messages refuse a serialized block above 24,000,000 bytes. `getblocktemplate` reports `rpc_max_block_serialized_size` as 24000000. REST `getutxos` stays capped at 32 MiB. Consensus block size is unchanged.

The FastStart agent token is sent only to GitHub hosts. A nested `mr()` backup descriptor is parsed by walking an explicit heap stack, so a deep tree does not overflow the thread stack, a normal `mr()` descriptor still parses, the walk does not add a new rejection depth, and script consensus is unchanged. A moved-from PQ key can be copied and destroyed without reading a null pointer, and the secret it replaces is wiped. The signer does not return a signature for a CTV leaf that commits to a different transaction. `send`, `sendall`, and `walletprocesspsbt` sign the same `preferred_pq_algo` leaf the fee was sized for. SLH-DSA message proofs use the mode `verifymessage` already checks. A malformed capability request returns an error instead of stopping `btx-capabilityd`. SwapNet observation reads the UTXO set when the funding transaction cannot be fetched, so an unspent lock is not reported as absent. A wallet bundle larger than 32 MiB can be restored within a finite bound. A model's recovery export keeps that funding's own refund height.

An inbound peer that refused transaction relay is not used as a stem relay. Default mempool limits can hold one max-standard transaction and a child. The Send tab refuses a payee the node's standardness rules already reject, and a `btx:` amount cannot expand without a bound. An empty transaction input list is not shown as sent from this wallet. Wallet selection understands a `commit()` leaf the script rules already allow. The AVX2 self-test runs only when the CPU has AVX2. A snapshot fetch rejects a manifest path equal to the snapshot path and prefers an outbound peer.

ModelNet refuses an unknown hosted command, fails closed on a record whose JSON types are wrong, keeps replies inside the reader's buffer, counts a truncated search before hiding rows, serves a suffix range from the end of the object, keeps only verified bounty records, and removes an evicted model's checkout. Overlapping qualification redeems succeed once.

## Later operator behavior

After the v2 handshake, the ML-KEM key pair is released. The secure allocator wipes the secret before that memory returns to the pool. The key is single-use. Consensus is unchanged.

A held-back ModelNet release is stored unseeded in the same catalog rename. Importing those files again, while the release still holds the plaintext back, leaves the catalog entry unseeded. Abandoned import staging is swept at helper start, after import-journal recovery, and not in the catalog constructor. The sweep leaves a completed artifact in place and does not rewrite the catalog. The store quota is read under its lock.

A cadence hold is not disarmed by a stale tip. Idle time past two target spacings adds bounded credit from the last connected tip. The hold stays off during initial block download, below height 61000, and during snapshot catch-up. A recovery escape skips arming a new hold. An anchor that is already armed still paces until it folds. The hold is local policy.

`btx-model link` sends a caller-anchored export path and reports a helper refusal. `btx-model open` previews the token from the selected local card. `automatic_spend_atoms` stays `"0"`.

Atlas asks the operator to choose a verified, complete local model before a question is sent to that model. The choice is local. It does not spend, and it is not remote inference.

A launcher cold start that fails its health check restores the previous installation and stops the failed candidate. With restart disabled, the updater leaves the serving daemon running, keeps that serving release, and reports that a restart is still required.

The local generator loads SafeTensors only and refuses pickle and other weight formats.

SwapNet stays off block-relay-only, feeler, and addr-fetch links. Those connections carry no SwapNet frames.

A bounty refund after an award keeps the same `mr(...)` lock. The refund height must be above the award height. An equal or lower height is refused.

`secret_ref` is a server path. A wallet-restricted caller is refused before the node reads it, so the error does not show whether the file exists. Preimage bytes stay off the wire.

A BCP/1 field of the wrong JSON type fails as a type error. A number that is not a 64-bit integer fails as an invalid parameter.

`createpsbt` refuses `p2mr_leaf`. It has no descriptor from which to store the leaf. `utxoupdatepsbt`, `descriptorprocesspsbt`, and `walletprocesspsbt` still apply a leaf. `walletcreatefundedpsbt` still resolves an index against the wallet descriptor.

`walletcreatefundedpsbt` sizes each P2MR input for the `p2mr_leaf` on that input, and `signrawtransactionwithwallet` signs the `preferred_pq_algo` leaf that fee was sized for.

`bumpfee` and `psbtbumpfee` count external P2MR witness sigops, so the replacement fee covers that sigop size.

Shielded relay size includes transparent-input sigops. The fee follows that size. Block weight is unchanged.

A locked wallet's tree-only shielded state can migrate. A row with keys, notes, or witnesses cannot. That row needs native recovery first. The shielded pool stays closed.

A SwapNet responder can refund its own mature local leg when the counterparty chain client is refused, times out, or has no RPC cookie. The secret stays unexposed. A generic RPC failure does not broadcast that refund.

A mandate rejection releases the quote. An expired, revoked, or over-budget mandate releases the uncommitted maker quote, the requester quota, and the public slot.

An interrupted S3 body read is retried. A real zero-length read still ends the body.

The Node binding uses tar 8.1.12, which refuses a symlink that resolves outside the extraction directory.

A leftover `swapnet.catalog.new` does not stick publishing off. A regular leftover is removed before the next publish. A symlink stays an error. The committed catalog changes only by rename.

A control socket that does not fit `sun_path` moves under the private runtime directory. A path that still does not fit is an error. The node does not skip the control plane in that case.

Inside the existing ML-DSA mempool window, a default wallet send signs the SLH-DSA leaf. Outside that window, ML-DSA remains the default. No shipped network sets a disable height. SwapNet locks stay ML-DSA-44.

An offer is capacity only after a measured isolated CPU run. The one-hour meter on the CUDA host reached `active_ms` 3600000 with `ACTIVE_LIMIT_REACHED` and a charge equal to that active time. That limit stays a fault. `gpu_qualified` stays false. The unsandboxed CUDA kernel matched the CPU digest. The isolation profile did not complete the kernel. `physical_two_host_qualified` stays false. Two nodes were simulated on one CUDA host. Funded payment stays false. `automatic_spend_atoms` stays `"0"`.

Pause suspends the running ComputeNet worker and does not bill that wall time; an active non-BTX SwapNet operator cannot be removed from the allowlist; a ComputeNet offer outside that allowlist is not stored; reputation import requires the commercial owner; an all-zero unit account is refused; ComputeNet stays off block-relay-only, feeler, and addr-fetch links; and `automatic_spend_atoms` stays `"0"`.

## Bounds, replies, and operator paths

Issuance is unchanged. On a consensus node, `-deepforkautoresolve` no longer treats a quorum made only of that node's own secp256k1 and ML-DSA-44 keys as a reason to stay on a losing tip. Script rules are unchanged. A recovery-exit membership proof is refused when its optional flag is not 0 or 1, or when its parent count is not below the tree depth. `automatic_spend_atoms` remains `"0"`. The shielded pool stays closed. A new SwapNet BTX lock remains an ML-DSA-44 key inside `mr(htlc_sha256(...), refund(...))`. `production_qualified` stays false. `gpu_qualified` stays false. A node with no pin, attestor, or trusted provider still validates.

The HTTP JSON-RPC server still refuses a request body above 64 MiB. `btx-cli` leaves the reply uncapped, so it can read a JSON-RPC reply larger than that request limit. `submitblock` of a 24 MB block still fits the server request. A serialized block above 24,000,000 bytes is refused on `submitblock`, on a block proposal, and on inbound block relay. REST `getutxos` stays capped at 32 MiB.

A set ModelNet allowlist is enforced by `btx-modeld` on the next piece. The helper admits the accepted socket address or its transport pin, and that address is bound to a listed identity with `bindswapnetoperator`. `X-BTX-From` is not used for this check. A set SwapNet allowlist refuses a new quote or proposal from an unlisted counterparty. A swap that is already under way still completes or refunds. An empty list stays open. Consensus is unchanged.

A 0.34.19 node answers a peer that signed with a wallet signature in that same wallet profile, so a swap with a 0.34.18 peer can still finish. Offers, directory records, and invitations stay `BTXCCPUB1`. A 0.34.18 node does not see those new public records. Learned directory contacts are checked again at startup without waiting for RPC warmup.

Shielded bundle, v2 payload, and RC carrier deserialize fail closed when a claimed count or length cannot fit the remaining bytes. Nested vectors grow as they are read. A complete well-formed payload still round-trips and still produces the same bytes.

Mining-template packing charges each policy-verify root once. After the evaluation cap it skips further policy-verify candidates and keeps filling the template with candidates that do not need that check. A candidate that cannot enter this template stays failed. A not-ready shielded package stays eligible.

A `MMATTEST` or `MMATTESTPQ` message clears hammer strikes only after at least one attestation is Accepted, Duplicate, or Heard. An invalid or unknown-hash message leaves earlier strikes in place. A provisional RC compact block that fails Phase-2 is left unpunished. The block is still invalid. Chunked block send no longer holds the message-processing lock. Attested snapshot request buckets refill from the steady clock.

Wallet load, rescan, and unlock take `cs_shielded` before the mempool replay, so `cs_shielded` comes before `cs_main`. `GetSigningProvider` merges PQ keys across every descriptor. A 32-byte bounty `secret_ref` is read as raw bytes. A time-locked bounty spend reads the tip under `cs_wallet` and refuses if that tip cannot be read. `combinepsbt` checks SLH-DSA partial signatures with the same FIPS 205 flag the next block uses. `importwalletbundle` checks the bundle path. A failed `restorewalletbundle` removes the wallet it created. Recovery-exit witnesses stay current with the note tree. A confirmed shielded spend leaves the mempool spend index. The nullifier set counts a duplicate once, updates the accumulator after the write commits, and rechecks the database before recording a miss. The shielded pool stays closed.

The gateway reads the current enrollment publication on every handshake, after TLS has verified the peer certificate and before it checks the enrollment. A rotated or renewed key works on the first connection. On Windows, an object ACE with no GUID still finds the SID, so a write grant to Everyone is seen.

FastStart leaves a node running once the snapshot is loaded. If bootstrap fails or is interrupted before that, it stops a node it started itself, retries while the node is still warming up, and reports whether the stop was accepted. An RPC password on the command line stays out of that report.

ComputeNet mailbox quotas follow the reserved lease. A long lease can still store its usage, result, and stop. From one provider, records outside those leases stay at 256, plus one answer for each local quote request. The quota applies when a record is admitted. A journal that already holds more still opens. An authenticated peer's frame waits in the bounded queue of 8 frames and 128 KiB until the byte budget covers it. A frame beyond that queue is dropped. The worker meter never grows a report by more than the wall time since the previous report. After a job reaches its active limit, a restart closes the stopped lease and does not sign a second fault. A journal that already recorded a fault after the stop still opens. The buyer continues a remote purchase over a new connection with `reconnect` and the original signed bytes.

ModelNet lists another node's signed release campaign in a peer's release feed. Bounty records stay out of the model feed. A piece upload takes its upload slot after pacing. On regtest, search fan-out may reach a loopback peer. Other chains still refuse that dial. SwapNet and ModelNet consult the commercial book the same way ComputeNet does. An empty list still admits when the book is readable. A book that failed to load refuses admission.

The Linux resource governor counts `/proc/loadavg` against the number of hardware threads, with a floor of four. A v4 MatMul challenge advertises the v4 dimension bounds. A service challenge refuses an overhead outside the same range redeem already checks. The collocated-signer warning counts a local PQ signer and the PQ pin. `attested_utxo_snapshot.h` includes `cs_main` so a Mac build sees that lock.

An attested OTC offer keeps the bond vault address. The shielded transfer builder uses the chain's 24 MB block weight. A SwapNet journal scan continues past a corrupt row. A local public offer is written durably. A non-durable catalog write restores full sync even when the transaction throws. Swarm peer reads stay bounded and refuse redirects. A worker may read a realm manifest. Autoupdate treats chain flags the way `btxd` does, including a false override such as `-testnet4=0`.

## Later review on this branch

This round applies pull requests 1677 through 1688 and 1690 through 1727. Pull request 1722 landed. Pull request 1582 landed, including the HAVE_DATA re-admit and the `FindUniqueCompetingAttestedIndex` trusted-mirror rollback guard. `MAX_BLOCK_SERIALIZED_SIZE` and `MAX_BLOCK_WEIGHT` stay 24000000. `automatic_spend_atoms` stays `"0"`.

On a consensus node, `-deepforkautoresolve` no longer treats a quorum made only of that node's own secp256k1 and ML-DSA-44 keys as a reason to stay on a losing tip. A vote from another pinned signer still parks the longer branch. The longer branch must still be strictly heavier, stored, and either ExactReplay-verified by this node or seen live. Block validity and ExactReplay-before-ConnectTip are unchanged. After connecting a tip, and after authenticated chainwork refresh, stored HAVE_DATA descendants are re-offered to `setBlockIndexCandidates` through `TryAddBlockIndexCandidate`. Park, deferral, and trusted-mirror gates still apply. A trusted mirror whose tip already has quorum stays on that tip when a competing attested branch is off the signed frontier and has equal or lower work.

A missing `commercial/book.txt` refuses ModelNet downloads. The next allowlist change or a restart of `btxd` writes the book again. An empty list still admits when the book is readable.

A set SwapNet allowlist refuses an unlisted `swprov` advertisement before the catalog stores or relays it. A new quote or proposal from an unlisted counterparty is still refused. A swap already under way still completes or refunds. An empty list stays open.

FastStart drops `Authorization` when a redirect changes scheme, host, or port, or when the next URL is not https. `btx-agent-setup.py` does the same, and it refuses a download that has no SHA-256.

A swap with signed Bitcoin, Litecoin, or BTX funding that was not sent can be cancelled after its mandate expires or is revoked, or after its own lock expires. The node also closes that swap itself, unlocks the inputs, and returns the reserved budget.

`sweeptoself` creates one transaction. If more UTXOs remain, `inputs_remaining` is not 0. Call it again with `minconf=1`. `getaddressinfo` reports an `mr()` descriptor for a P2MR address when re-expanding that descriptor matches the script. `analyzepsbt` sizes a signed P2MR input from its real witness. `psbtbumpfee` can bump a P2MR multisig payment from a cosigner's wallet.

ComputeNet keeps mailbox room so an open lease can still close. An HCP change that cannot be saved is undone and answered with 500.

An Approved SwapNet private identity rereads the manifest as root. The wallet, ComputeNet identity, and SwapNet private router do the same, and they use that root-only parse. A refused SwapNet route is not recorded. `BlobStore.put_stream` keeps the stored artifact when the same bytes arrive again, and it refuses a conflicting manifest.

An archive member that is not a file, a directory, or the published hard link is refused.

Atlas talks to the local node. The node still refuses a serialized block above 24,000,000 bytes. Atlas itself does not change consensus.

## Close-out after the first 0.34.19 archives

Consensus is unchanged. Script, issuance, fork choice, and what a block accepts stay as they were. `automatic_spend_atoms` stays `"0"`. The shielded pool stays closed. Stage-3 proof authority stays off. New SwapNet BTX locks stay ML-DSA-44. `production_qualified`, `gpu_qualified`, and `physical_two_host_qualified` stay false.

Auto-update finishes a download from a server that sends `Content-Length`. The download loop leaves when the response is closed, and it uses `read1()` so a slow peer cannot hold `read()` past the deadline. Auto-update stays on by default on mainnet.

`btx-modeld` starts when `catalog.json` or `watches.json` has a field of the wrong type. Catalog, watches, and channels keep the damaged file and refuse a later save. A safety report with a field of the wrong type is skipped; the other reports still apply, and the next save does not write over the damaged file.

A restored `bounty-store.json` is parsed before it changes memory. A file that appears after it was missing is read in full, including chain facts, before a change is saved. A file the store wrote itself is not re-read this way, so `reorgbountychain` keeps its undo steps.

Retrieve progress counts streamed bytes on a whole-file stream, so `getmodeljob` does not stay at 0 percent, and a helper restart can show the bytes already written. A restored retrieve job reports `running` once its worker starts. The stream still keeps the whole-file shortcut until one piece has arrived.

A `governor-permit.json` whose `upload_bps` is not an integer is unreadable. The host socket is closed. `1.5`, `1048576.0`, and `1e6` leave no CLOSE-WAIT socket. An integer `1048576` still applies.

`preparebountyevaluation` refuses `memory_bytes` below 1, the same way it refuses a timeout outside 1..600000.

After a P2MR multisig leaf has enough signatures, `analyzepsbt` names the updater when the lock or template is still unmet. A P2MR input that lacks only its signatures still names the signer. This does not change which coins the wallet selects and does not change what a signing RPC accepts.

ComputeNet no longer copies every retained ledger record for each new record. A refused write keeps the earlier records. Mailbox admission still validates first, writes the journal, and then adds the record. A failed mailbox commit fences the mailbox. No ComputeNet rule, limit, error code, or journal format changed. Accepted usage stays `ACCRUED_UNSETTLED`. `automatic_spend_atoms` stays `"0"`.

The published CUDA 13 archive needs a matching Blackwell image. An RTX 20-series card falls back to CPU. Ampere and Ada have no matching image in that archive. `gpu_qualified` stays false.
