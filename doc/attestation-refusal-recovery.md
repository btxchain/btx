# Attestation availability and trusted-mirror recovery

This runbook accompanies the #1302 correction. That correction landed on
`release-0.34.18`, reviewed against
`6baa4fdd1493fcebb4b835882c20a92fc576871f`. This tree is `release-0.34.19`.
v0.34.19 is the shipped release. It describes P2P request
accounting and operator diagnostics. It does not change MatMul proof validation,
signing eligibility, the configured quorum, chain selection, or monetary rules.
An archive labelled `v0.34.18` does not necessarily contain this correction:
verify its source commit and binary digest.

## What failed

[Issue #1302](https://github.com/btxchain/btx/issues/1302) reports a signer
banning a mirror during ordinary synchronization and the mirror subsequently
remaining at one height for 13 hours. That duration and the GPU timings are
reporter observations, not independently reproduced production measurements.

The source contains two different `not_validated` paths. A block index marked
with `BLOCK_FAILED_MASK` is a failed block. Later, a request for an otherwise
eligible, unconnected block without a local ExactReplay verification bit can
reach a local signer. This later branch and the failed-block branch previously
incremented the same refusal counter. Exact-but-unconnected blocks already use
the separate, neutral `competing_sibling` branch. A mirror receiving signatures
through push can progress across many
blocks without a successful request-response serving event to reset that
counter. Normal retries then accumulate toward the hammer ban.

The refusal labels are sampled local serve-log reasons. They are not a negative
response message on the wire. This correction introduces no `pending` message,
wire negotiation, subscription queue, or new promise to deliver a signature.

## Request accounting after the correction

The existing validation and eligibility gates remain in place. The later
unconnected, incomplete-validation branch records `validation_pending` and returns without
adding a refusal strike. It also does not erase earlier strikes. A known block
index is not proof that the signer has completed replay or even retained every
block byte; no new statement is signed merely because a peer requested it.

An independent per-peer ingress budget covers `GETMMATTEST` and `GETMMATPQ`
together before the serving handler's block-index lookup. It starts with 32
tokens and refills one token per 500 milliseconds (two per second). This stays
above the existing combined live/historical refill capacity of 1.25 responses
per second and leaves headroom for pending probes. Exhaustion records
`ingress_rate_limited` and follows the existing
hammer-strike path. This budget bounds entry into the serving handler's
block-index and attestation-store work; earlier generic dispatch and the
existing signed-frontier deferral can run before it. Switching request types
does not create a second budget. Its refill uses monotonic elapsed time so a
backward system-clock adjustment does not freeze this ingress allowance. The
existing live/historical serving budgets still bound responses and signing
work and retain their existing wall-clock accounting.

| Condition | Behavior |
|---|---|
| Known failed block (`BLOCK_FAILED_MASK`) | Keep the `not_validated` strike and refusal. |
| Eligible, unconnected block lacks local ExactReplay verification and a cached answer | Record `validation_pending`; no refusal strike, no reset, no new signature. |
| Eligible block is locally exact but not connected, with no cached answer | Preserve the separate neutral `competing_sibling` branch. |
| Active-chain block lacks local ExactReplay verification, with no cached answer | Preserve the existing historical re-verification admission, deferral and rate-limit branches. |
| Independent ingress budget exhausted | Record `ingress_rate_limited`; add the existing hammer strike. |
| Request fails Profile-1, canonical-chain, historical-serving or serving-budget policy | Preserve the existing decision and accounting at that branch. |
| Successful logical serving after spending its response token | Preserve the existing refusal-counter reset. |
| Signature pushed because a signer completed a block | Preserve push behavior; do not fabricate a request-response success or change the counter on that basis. |

The threshold remains 32 chargeable refusals and the existing aggressive-peer
ban policy remains in use. The strike counter saturates at that threshold, so
a permitted peer that remains connected cannot overflow it with more refusals.
Existing NoBan/manual permissions and trusted-mirror handling of its pinned
attestor remain unchanged; this fix adds no new requester-role privilege for
mirrors, signers, a pinned key, or a service-bit claim. In particular, a mirror
claiming the signer as its pin is not
a fact the signer can use as authenticated remote authorization.

The policy distinction also matters for
[issue #142](https://github.com/btxchain/btx/issues/142) and
[PR #957](https://github.com/btxchain/btx/pull/957): a local validation deferral
does not authorize historical scans, change response-budget accounting, or
make locally unvalidated data authoritative. Preserve those policies when
resolving conflicts with later source changes.

## Collect evidence before recovery

Run the following on the affected mirror and, with the signer's operator, on
the signer. Record which node produced each result, its exact binary/source
version, and a common time reference. Do not publish credentials, cookie paths,
private keys, or private operator endpoint details in a public issue.

```sh
btx-cli getblockchaininfo
btx-cli getmatmultrustedstatus
btx-cli getmatmulattestedtip
btx-cli getpeerinfo
btx-cli listbanned
```

Inspect these facts separately:

- `getblockchaininfo.blocks`, `headers`, `bestblockhash`, `is_stale`,
  `competing_heavier_header`, and `matmulvalidationmode` describe this node.
- `matmul_signed_frontier` is the highest locally stored configured-key quorum,
  including hashes without block data. `on_active_chain=false` deserves
  investigation; it is not by itself proof of a ban or an invalid chain.
- `getmatmulattestedtip` reports a quorum block available to this node. It can
  differ from the signed frontier. Compare hashes as well as heights.
- `getmatmultrustedstatus` identifies local signer/serving configuration,
  configured keys and quorum reachability. A reachable configured threshold
  does not establish live network reachability to every signer.
- `getpeerinfo` is this node's current connection observation. A missing peer
  can have several causes. The mirror's `listbanned` cannot reveal a ban held
  by the signer.
- On the signer, correlate the mirror's actual source IP/subnet and connection
  time with the serve log and `Aggressive P2P is penalized` event. The sampled
  serve log is not an exhaustive count of requests or refusals.

After the correction, `validation_pending` distinguishes incomplete local
validation from the retained failed-block `not_validated` path. A persistent
pending state may still require investigation of replay performance, missing
bodies, disk access, signer configuration, or other synchronization work. The
patch repairs incorrect peer penalties; it cannot make an unavailable signer
complete its work.

## Deployment and targeted recovery

1. Build and test the exact integration commit. Retain the previous binary,
   configuration, datadir backup policy and a record of the new binary digest.
   Follow the package test plan; a passing Atlas test is not a daemon or
   ExactReplay qualification.
2. Upgrade the serving signer first in an operator-controlled restart. The
   signer owns the incorrect penalty in this incident. Updating only the
   requesting mirror cannot change an old signer's accounting. Roll out the
   same tested daemon build to other servers/mirrors as appropriate.
3. On the signer, inspect `listbanned`. If an entry is confirmed to be the
   incident's mirror and the updated signer is running, remove that exact
   entry. Preserve unrelated bans. Use an IP/subnet as returned by
   `listbanned`, not a `host:port` endpoint.

   ```sh
   btx-cli setban "<exact-mirror-IP-or-subnet-from-listbanned>" remove
   ```

4. Let the existing peer connection policy reconnect the mirror, or perform
   an explicit connection operation appropriate to the configured topology.
   Confirm the resulting connection on both sides. The code change does not
   automatically clear existing bans.
5. Observe several successive replay/attestation cycles, including retries
   before the signer finishes a block. Check the mirror's connected height,
   active-tip hash and signed frontier. Verify that ordinary pending retries
   do not produce a new aggressive-peer ban. Do not require every healthy
   request to receive an immediate signature.
6. If the node still stalls, preserve the new logs and diagnostics and resolve
   the observed cause. Do not change a pin, reduce quorum, invalidate a block,
   disable validation or clear all bans merely to make the UI advance.

A temporary `whitelist=noban@<single-mirror-IP>` on the signer is an
operator-controlled workaround for an old binary, not the permanent fix. It
requires a configuration change and restart; it grants a broader no-ban
permission than this accounting correction. Use only a specifically trusted
endpoint, review the actual inbound/outbound direction and remove the exception
after the corrected build is verified. Do not use a broad subnet or enable
`allowdangerousnoban` for this incident. An existing ban may still need separate
inspection and targeted removal. `matmulattestationserve=0` also changes the
node's serving role and is not equivalent to this correction.

## Atlas and Qt operator surfaces

Atlas's **Peer network → MatMul synchronization** panel uses existing
`getblockchaininfo` observations. It displays validation tier, connected height,
known header height and any returned signed-frontier metrics. Missing fields
stay unavailable. It distinguishes an operator-trusted mirror from a node
performing local ExactReplay.

The global synchronization banner remains visible when the daemon reports a
stale tip, a competing heavier header chain, or a stored quorum outside the
active chain even if the estimated `verificationprogress` is 100%. Estimated
progress is not a guarantee of a current chain tip. The GUI does not read a
remote signer's refusal count, detect its ban list, automatically unban peers,
alter keys/quorum or trigger chain recovery. Use **Inspect chain status** for
the local record and the signer's operator diagnostics for its state.

Qt remains available. The same RPC observations and the node's peer/ban tools
can be used there. This change does not retire Qt or claim native Atlas parity.

## Acceptance evidence

Daemon tests must reproduce the old chargeable pending path and show that
ordinary repeated deferrals stay connected after the fix. Also verify failed
blocks, historical/refusal policies, unknown-hash floods, mixed legacy/PQ
requests, ingress refill, logical-response accounting and success reset. Run
the real message handler; a helper-only test does not establish that the
handler calls the helper correctly. Use disposable local peers and datadirs.

Atlas regressions are in `gui/atlas/tests/attestation-status.test.mjs`. They
cover native stale-tip warnings at 100% estimated verification, frontier
attention, malformed/missing fields, distinct validation tiers, warning arrays
and view refresh with no write operation. Run the complete frontend suite from
the repository root:

```sh
cd gui/atlas
node --test tests/*.test.mjs
node tests/static-audit.mjs
```

Record the exact commit, toolchain, command, return code and raw log for each
run. Reporter production observations, executed local tests, historical
validation records and supplied-but-unrun acceptance steps are different
evidence classes. No source package alone proves a branch ready for mainnet
deployment.
