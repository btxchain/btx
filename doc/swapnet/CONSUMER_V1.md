# SwapNet first consumer release: phone takers and always-on makers

**Specification and implementation assessment — 14 December 2026 (Japan time)**

Audited base: PR #990, `release-0.34.18`, commit
`7bb07f2c99bdb4e1dd5dc125343bb1c4ab9ce06a`.

Status: **integration candidate; regtest execution only; not production qualified**.
This document specifies the first consumer product, identifies the source work
included here, and separates it from the unavailable PQ Wallet/qID application
and the unpublished two-watchtower demonstration. It does not authorize a
deployment, public maker, mainnet trade, post, merge, or release.

## 1. Decision and scope

The first consumer release should support a phone acting as the **taker and
secret holder**, in either BTC→BTX or BTX→BTC, against an identified maker with
continuous chain monitoring and a functioning signing/broadcast service.
The taker funds the longer lock first; the maker funds the shorter lock second.
The taker claims the short leg and reveals the secret. The maker then claims the
long leg. The chain names do not determine which party creates the secret or
which lock must be longer.

Watchtowers can be deferred for this restricted product, subject to the
operational and recovery gates below. They cannot be declared unnecessary for
arbitrary user-to-user swaps or for intermittently connected makers. A maker
that checks once a day is not an always-on maker. A client-enforced cutoff also
does not stop a malicious client from submitting a late claim: the existing
HTLC claim branch has no expiry predicate.

The implementation in this package contains:

* An optional, explicit `min_refund_margin` signing policy in both native
  `walletprocesspsbt` and `buildhtlcclaim`, plus CLI parameter conversion.
* An overflow-safe shared native policy header and isolated boundary tests.
* Exact chain-UTXO amount/script binding in the native presign guard.
* A private, regtest-only consumer integration library at
  `contrib/swapnet/swapnet/consumer.py`. It derives contract scripts locally,
  verifies signed terms and configured index quorums, checks timing before
  funding and before reveal, persists authenticated recovery and exposure
  state, creates exact approval plans, and supports real BTC signing and
  verification, refund recovery, and confirmation/reorg tracking.
* Regression tests for those components and interface vectors for independent
  implementations.

It does **not** contain an iOS/Android application, the external qID signer,
qID Connect transport implementation, a deployed offer board, a public maker,
or a new BTX light-consensus verifier. The native wallet remains the reference
for BTX monetary signing. No public HTTP wallet or general RPC proxy is added.

## 2. Evidence and independent source findings

The primary discussion is [issue #706](https://github.com/btxchain/btx/issues/706).
The relevant developments are:

| Evidence | What it establishes | What it does not establish |
|---|---|---|
| [11 December report by repch1c](https://github.com/btxchain/btx/issues/706#issuecomment-7622467756) | The contributor reports both directions on regtest at `328acef6`, using two light wallets, two towers, existing HTLC calls, `htlc_presign`, and `finalizepsbt preimages`. | The wallet-side demo source and full write-up were not present in the fetched discussion. This package cannot honestly claim to reproduce that unpublished program. |
| [14 December Japan-time comment by jarekpiot](https://github.com/btxchain/btx/issues/706#issuecomment-7682149892) | A concrete product restriction: phone takers, online makers, recovery, cutoff, caps, signed offers, and towers later. | It is a proposal, not deployment evidence or proof that daily maker monitoring is sufficient. |
| [Earlier index/recovery review](https://github.com/btxchain/btx/issues/706#issuecomment-6884827056) | A maker-controlled index can induce premature preimage disclosure; recovery must precede payment; extra planning headroom is necessary. | Two hostnames do not prove independent operators, and agreeing indexes do not establish consensus finality. |
| [Project response on transport](https://github.com/btxchain/btx/issues/706#issuecomment-6885659503) | The release remains node-to-node; separate wallets can build on existing native spend calls; regtest and zero automatic spending remain the posture. | It does not promise an already implemented non-`sw*` responder entrance. |

At the pinned head, the following protections already existed and are retained:

* `walletprocesspsbt` requires `sign=true`, an explicit selected claim leaf, and
  `DEFAULT` or `ALL` sighash for `htlc_presign`. `NONE`, `SINGLE`, and
  `ANYONECANPAY` are rejected for this mode.
* Only the current size-constrained SHA-256 claim leaf is presigned. Legacy
  SHA-256 and HASH160 recovery templates do not become new consumer contracts.
* Presigning ordinarily requires a known, unspent, confirmed funding output at
  the requested depth and a known sibling refund leaf which is not final.
* The native claim builder matches the complete HTLC descriptor to the funding
  script and checks the hashlock, output amount, fees, funding depth and refund
  finality before returning a claim.
* `finalizepsbt preimages` requires a 32-byte secret that matches a selected
  current SHA-256 claim leaf. Existing signatures continue to bind the outputs.
* `test/functional/wallet_htlc_presign.py` already covers changed outputs,
  forbidden sighashes, missing/wrong preimages, missing keys, unknown or shallow
  funding, and the refund boundary.

The principal native gap demonstrated by that code is a **positive safety
margin** before the refund boundary. A claim one block before a height refund
could pass the default guard even though a consumer release needs more time
for inclusion, reorgs, fee adjustment and maker reaction. The new parameter
addresses that local signing-policy gap without changing the HTLC script.

The new UTXO comparison additionally refuses caller-supplied PSBT amount/script
data that differs from the actual chain coin. A signature over false data may
be unspendable yet still be combined with a preimage later. An incomplete or
invalid claim must not be mistaken for safe permission to disclose the secret.

## 3. Exact native RPC contract

Both calls accept `min_refund_margin`, an integer greater than or equal to zero.
Its default is zero, preserving the existing callers' policy. A positive value
cannot be combined with `allow_late_claim=true`.

```json
{
  "htlc_presign": true,
  "p2mr_leaf": {"<txid>:<vout>": 0},
  "sighashtype": "ALL",
  "min_confirmations": 20,
  "min_refund_margin": 40
}
```

This options object is for `walletprocesspsbt`. For `buildhtlcclaim`, pass
`min_confirmations` and `min_refund_margin` in its options object alongside
the descriptor, prevout, preimage, owned destination and absolute fee.

| Refund domain | Chain position | Positive margin requirement |
|---|---|---|
| Height lock | Wallet's synchronized tip height `h` | `refund_height - h > min_refund_margin` |
| Time lock | Tip median time past `t` | `refund_time - t > min_refund_margin` |

The equality boundary is rejected for a positive margin. No wall-clock-to-height
conversion is used. The subtraction is ordered to avoid signed overflow.
An `INT64_MAX` margin refuses safely. Invalid or unavailable positions refuse.
At margin zero the pre-existing height and MTP finality boundaries remain
unchanged. The native claim builder also refuses a height-depth target that
would enter the configured margin before the requested depth can be reached.

`min_refund_margin` on `walletprocesspsbt` is meaningful only with
`htlc_presign=true`; the other native signing modes are unchanged. It does not
modify a presigned transaction already distributed to someone else. It is not
a consensus rule, a covenant, a claim-expiry script, or an instruction to any
watchtower. The finalizer remains a transaction finalizer, not a chain watcher.

**A remote RPC check cannot protect a secret already sent in the request.**
`buildhtlcclaim` receives a preimage as an argument, and `finalizepsbt preimages`
does too. The consumer must complete its own verification before handing that
argument to an owner-controlled local signer/finalizer. Never send the secret
to the maker's server to ask whether a claim would be safe. Failure or
`complete=false` does not make that disclosure reversible.

## 4. Product state and UI requirements

The UI must distinguish the following facts:

| State or action | Meaning |
|---|---|
| Signed terms | Both parties authenticated the exact agreement; no funding exists yet. |
| Recovery ready | The current encrypted metadata was written, synchronized and read back successfully. |
| Funding destination shown | The agreed contract was independently derived, current chain timing checked, and recovery verified. No automatic payment is authorized. |
| Long funding observed | The exact outpoint, amount and script satisfy the long chain's policy. |
| Short funding observed | The exact maker output satisfies the short chain's policy and the remaining cross-chain gap is acceptable. |
| Claim approved | The owner approved a particular outpoint, payout, amount and fee. |
| Preimage exposed | Irreversible from the wallet's perspective, including signer errors or crashes after the exposure record. |
| Signed | Validated transaction bytes exist locally. This is not a broadcast receipt. |
| Broadcast or accepted | An endpoint was contacted or acknowledged a transaction. This is not confirmation. |
| Confirmed | Independently checked inclusion reaches the selected depth. Reorg monitoring continues. |
| Refund available | The timeout branch can be used; it does not automatically cancel the claim branch. |
| Recovery required | Local or restored state must be reconciled; do not create new funding from an old backup. |

In particular, “taker done at step 4” is too early if step 4 only means signing
or broadcasting. Until the received leg has sufficient confirmation, the phone
must retain a way to rebroadcast or fee-bump the same authorized transaction,
detect a reorg, and show a recovery action. A phone may be offline after that
receipt reaches policy depth, subject to the remaining reorg risk. The maker
must continue monitoring the secret and its own claim until completion.

On index disagreement the UI should say which chain observation is unavailable
or inconsistent and preserve recovery options. It must not offer an “ignore
and reveal anyway” button. The built-in unsafe native RPC overrides are not
part of the consumer policy surface.

## 5. Terms, identity and locally derived scripts

The consumer terms domain is `BTX/SWAPNET/CONSUMER-TERMS/1`. The signed message is
that domain, a colon, and the SHA-256 identity of its canonical body. Canonical
encoding reuses SwapNet's existing restricted JSON profile: ASCII field names,
bounded printable strings, integers, canonical decimal atom strings, no
floating-point amounts, no duplicate keys, and no ambiguous extra fields.

The body binds:

* The full two-leg `Agreement`, including both chain-qualified assets, amounts,
  hashlock, keys, exact output commitments, deadlines, fees, identities and nonce.
* An exact origin, a maximum 120-second terms lifetime, the locally installed
  policy identity and a locally reserved swap index.

Both parties sign the **swap terms**. A qID login, an origin check alone, a board
entry, or a provider's `signed_ok` flag is not approval of a transfer. The new
terms authority must be implemented as a narrow qID Connect message with a
transaction-specific approval UI; its wire transport is outside this repo.

The local wallet reserves the swap context before it requests terms. The
reference journal keeps a durable monotonic counter and supplies a fresh
random 32-byte nonce. Verification compares the received context with the
expected local context. A different agreement may not reuse a retained context,
even after the earlier swap completed or under a different maker label. This
prevents reuse of a secret that may already have become public. A fresh random
nonce also protects against counter rollback after restoring an old backup.

The reference library derives BTC P2WSH and the exact two-leaf ML-DSA-44 BTX
P2MR contract locally. It checks the committed output against that derivation,
requires the taker's key in the long refund branch and short claim branch, and
requires wallet-owned payout scripts supplied by the trusted local signer/UI.
The native BTX key profile is deliberately limited to ML-DSA-44 for v1, matching
the existing SwapNet adapter. It does not silently add classical BTX signatures
or a legacy HTLC template.

`consumer.py` uses **script hex** for the consumer profile's `payout` and
`refund_payout` fields. Existing node-to-node drivers use address strings in
those fields. An adapter must not pass this consumer object directly into an
old `UTXODriver` path: the signature domain and the address/script representation
are intentionally explicit. A qID implementation must reproduce the canonical
term bytes and independently derive the same scripts.

## 6. Independent chain verification

Each source has an installed source ID, chain identity, URL origin and operator
ID. These associations are local configuration, not fields an index may supply
about itself. Two URLs operated by the same organization/backend do not count
as two independent operators, and a maker-operated source cannot count toward
the taker's quorum.

The reference checks at least two and at most eight configured views per chain.
They must agree on the exact output, value, script, funding block, tip anchor
and depth. Sources must be distinct operators, current, on the configured
genesis, and free of an unspent/depth contradiction. Identical-looking data
from unconfigured sources is refused. Disagreement refuses new funding and
preimage exposure. Receipt timestamps are assigned by the local transport;
network JSON must never choose them or claim its own operator identity.

This strict common-tip design has a real liveness cost: two honest endpoints
may momentarily report adjacent tips. Retry and wait for a common anchor rather
than selecting whichever response lets the swap proceed. A production client
can use three or more independently operated services and a carefully specified
common-chain proof protocol, but cannot turn a failed two-source check into a
silent one-source fallback.

The reference remains hard-gated to regtest because agreeing indexes are not
consensus verification. Both genesis identities are pinned: the default native
BTX regtest genesis is `521ad0951ed299e9c56aeb7db8188972772067560351b8e55adf71dbed532360`.
The BTC identity is `BTC_REGTEST_GENESIS` from the existing asset module. A
`network="regtest"` label cannot enable real BTX; custom-genesis labs need a
reviewed profile change. A production BTX light verifier must verify the actual
BTX work/header rules and canonical-chain selection at the release's ruleset.
An ordinary Bitcoin Merkle proof recipe cannot simply be advertised as a
complete verifier for BTX's MatMul/ExactReplay rules. A Merkle proof also proves
inclusion, not that an output remains unspent or that a future reorg is
impossible. The exact trust model and residual risk must be independently
reviewed before a consumer mainnet release.

Refund recovery must not depend forever on the maker or on both original
indexes. Once the full contract and funding outpoint are backed up, the timeout
transaction can be prepared and signed offline. Its `nLockTime` and non-final
sequence enforce the timeout; it still needs a functioning broadcast route
and chain maturity to confirm. The reference includes this explicit offline
refund mode. If the capsule predates the payment and lacks its outpoint, the
wallet must discover that exact locally derived script on the appropriate
chain and authenticate the funding output before adopting it into recovery.

## 7. Timing, depth and maker obligations

The included regtest policy starts with the existing conservative depth shape:
20 BTX confirmations and 6 BTC confirmations. It also contains positive
per-chain claim margins, a settlement gap, 600 seconds of planning headroom,
source freshness limits, caps and a 300-second maximum maker outage assumption.
Those values are executable **lab policy**, not a calibrated mainnet safety
guarantee or a claim that one BTX/0.01 BTC is a suitable financial launch cap.
The configured amount caps have to be reviewed against mainnet liquidity,
consensus behavior and the product's loss budget before release.

Height comparisons must remain in each chain's own domain. The implementation
never subtracts a BTC block height from a BTX block height. Cross-chain time
planning uses explicit fast/slow block-time assumptions and adds settlement
margin plus planning headroom. These are engineering assumptions, not hard
lower or upper bounds on proof-of-work arrival times. Bootstrap, stalled
chains, reorganizations, bursts and exceptional fee conditions require separate
qualification and may require refusing new swaps.

The maker must provision and test:

1. Continuous monitoring of both locks and the short-leg claim, including
   unconfirmed transactions and competing chain views where its node supports
   them. The maker should learn and act on an authenticated revealed secret
   promptly; waiting until after the short refund time is not a strategy.
2. A signer that can spend the long leg within the approved budget, with
   sufficient fee reserve, a replacement policy, and independently usable
   broadcasts. The private key boundary and authority are distinct from a web
   front end or offer board.
3. Durable idempotent state for already signed or submitted transactions,
   crash/restart recovery, and a per-identity unfinished-swap budget backed by
   global inventory/exposure limits. Identity limits alone are not Sybil
   resistance.
4. Safe short-leg funding admission: authenticate and accept firm terms within
   their quote lifetime, then enforce the separately agreed funding window and
   remaining time budget. A 120-second quote expiry is not a reason to discard
   an accepted obligation while a BTC funding transaction is confirming. Do not
   replace an accepted firm offer with newly priced terms without reapproval.
5. A refund/reconciliation path that recognizes the claim and refund race.
   CLTV makes a refund possible; it does not make the competing claim invalid.

The consumer's cutoff is useful protection for its own behavior, but the maker
must budget for a malicious taker who ignores it. If the maker's response time,
fee capability or available time gap is unbounded, towers cannot safely be
deferred on the theory that the honest phone will stop at a particular time.

## 8. Recovery and seed design

“Recoverable from the seed” must mean **seed-controlled keys plus recoverable
authenticated swap metadata**. A seed does not reconstruct a counterparty's
keys, negotiated amounts, deadlines, output destination, funding outpoint, or
an observed transaction solely by being restored. The ordinary timeout branch
also does not require the swap preimage: it requires the refund key, the full
contract, funding outpoint/value, destination, fee and locktime.

The reference accepts a dedicated 32-byte consumer subroot from the local
wallet authority. Never pass a BTX wallet's raw seed into the existing foreign
key vault or a network parser. The conversion from an actual qID/phone wallet
seed to this subroot and its PQ key-generation API must be versioned and
reviewed by the wallet owner. Python cannot promise secure-enclave storage,
locked memory or complete secret zeroization.

Derivation uses HKDF-SHA256 with the domain
`BTX/SWAPNET/CONSUMER-DERIVE/1`, both genesis identities, swap index, random
nonce, purpose and rejection counter. Purpose labels are distinct for the
preimage, BTC claim key, BTC refund key, BTX claim seed and BTX refund seed.
BTC scalars use rejection sampling over the secp256k1 order. The PQ seed outputs
are an interface contract for qID, not an implementation of an unavailable qID
key library.

The recovery journal encrypts each body with AES-GCM under a separate,
domain-derived key. The capsule format is a versioned magic header, random
12-byte nonce and authenticated ciphertext. Its authentication binds the
network policy identity; its contents preserve all signed terms, signatures,
keys' derivation context, outpoints, recorded spends, revision and exposure
state. The SQLite row also checks its session ID and revision. Files require
owner-private directories and file modes on POSIX; writes are atomic, flushed,
synchronized, and read back through authentication before funding instructions
or a first reveal can proceed.

CAS revisions reject stale concurrent updates. Exposure is persisted and
exported before the local signing callback receives the preimage. A callback
exception, failed transaction validation, disk failure or missing return does
not roll that state back to “secret.” Completed records are retained; active
financial recovery records are never evicted by age or peer pressure. The
default journal cap is 64 records, bounded at 1,024; admission stops when full.
The default unfinished-swap cap is two per maker operator. The user must retain
the recovery history and not use fresh journals as a way to evade exposure
limits.

An authenticated old capsule is not freshness proof. Restore always enters
`RECOVERY_REQUIRED` and conservatively treats the secret as potentially
exposed. It cannot show a fresh funding destination or silently create a new
claim. It can discover a missing long outpoint, construct the exact timeout
refund, or hand full metadata to a trusted local/native recovery signer. The
reference does not claim cryptographic rollback prevention against deletion of
all newer state and backups.

## 9. Signing and confirmation interfaces

The reference's `claim_plan` binds the session revision, short outpoint, chain,
exact payout script, output atoms, fee atoms, `ALL` sighash and zero automatic
spending. The user approves its exact `plan_id`. Before reveal the journal
fetches fresh chain observations, repeats the quorum and timing checks, checks
the current recovery capsule, and persists exposure.

Approval plans are copied at method entry, before any caller callback can
mutate them. The signer receives another detached copy, and the returned bytes
are detached before validation and persistence. The current clock and evidence
freshness are checked again after durable export, immediately before the secret
handoff. A stalled export leaves conservative exposure state and refuses to
invoke the signer. Both signing entry points require a callable trusted current
clock; integer clock values are rejected. Deterministic tests use clock
callbacks too, including a callback that advances during simulated slow I/O.

`reveal_to_local_signer` is a **private local function**, not a remote callback
or a public API accepting a host address. The supplied signing and transaction
verification functions are part of the trusted wallet implementation. They
must parse actual returned bytes and enforce the exact input, output, fee,
sighash, leaf/control proof, preimage and next-block validity. A received
`verified=true` field cannot satisfy that contract.

The package supplies `sign_btc_consumer_transaction` and
`verify_btc_consumer_transaction`: they build the canonical BTC one-input
P2WSH spend, verify the branch and preimage, require `SIGHASH_ALL`, validate
canonical low-S ECDSA, bind the input amount/outpoint and destination, and
refuse the wrong chain. These serializers are never used for BTX transactions.
The BTX implementation must use qID/native BTX serialization and signatures;
the compiled native RPC changes and existing presign path are the reference.

Signing records `CLAIM_SIGNED` or `REFUND_SIGNED`, not settlement. The
`confirmation_update` method binds independent observations to the exact
locally validated spending txid and funding outpoint. An unconfirmed spend is
not terminal. Sufficient depth records confirmation, and a later agreeing
reorg observation reopens the pending state. Conflicting spends require
reconciliation. A restore or failed first signing is deliberately not a silent
authorization for unlimited automatic retries or a different payout.

The package does not provide an automatic broadcast loop or mobile background
execution. A product adapter must supply and qualify those, retain exact signed
bytes, use independently controlled broadcast paths, and avoid presenting a
network timeout as proof that a transaction was not submitted.

## 10. Watchtower decision

**Defer towers for v1 only under the restricted architecture and after its
availability/recovery gates pass.** The maker's permanent service can perform
the observation and timely long-leg claim that a tower otherwise provides.
No consumer funds should be entrusted to an assumption that an intermittently
connected maker will wake before an arbitrary long lock expires.

Deferral is conditional on monitored service, bounded outages, adequate
cross-chain gap, operational fee management, private signer availability,
independent chain visibility, and crash/restart qualification. It also requires
phone-side confirmation monitoring and independent refund recovery. This
reduces the first product's scope; it does not provide a protocol guarantee
against offline losses.

For v2 towers, the existing `htlc_presign` plus `finalizepsbt preimages` route
is the appropriate primitive for a transaction-bound noncustodial BTX claim.
The tower should receive the already approved PSBT, never a private key. A
fixed presignature commits to outputs and fees: a tower cannot invent a higher
fee without separately approved variants or a reviewed fee-bump mechanism.
Tower authentication, task binding, anti-replay, expiry, quotas, persistence,
incentives, independent observations, redundant broadcasts, monitoring and
reorg behavior still need implementation and audit. Shipping those cannot be
inferred from one successful regtest presign test.

## 11. Contributor answers, ready for review but not posted

### repch1c: Is presign followed by finalization with the preimage the expected tower path?

Yes, for the native transaction-bound SHA-256 P2MR claim. The code already
supports storing the claim signature before the secret is known, and later
adding only the matching secret to complete the exact transaction. Keep
`DEFAULT`/`ALL`, the selected current claim leaf, exact output and fee binding,
and no private key in the tower. Validate the PSBT and local chain context
before task acceptance and again before action. The finalizer alone is not a
watchtower or a freshness check.

### repch1c: What guards beyond depth and “refund not final” should a light signer copy?

Copy a **positive cutoff margin**, full script and control-block commitment,
exact chain/genesis/outpoint/value, independently owned claim/refund/payout
keys, fee caps, complete output commitment, reorg/canonical-chain checks,
current unspent state, source freshness, both-chain timeout gap and extra
planning headroom. Add local context uniqueness, authenticated metadata
readback before payment, explicit owner approval, irreversible exposure
journaling, validated returned bytes, independent broadcast and confirmation
tracking. Treat maker-provided transactions and remote finalizers as untrusted.
The new native `min_refund_margin` and UTXO binding implement two of those
guards; the consumer library implements the policy/recovery boundary.

### MendeMatthias: Must the taker be a `sw*` peer?

The HTLC spending conditions do not require the claimant to run a P2P node.
Keep the current node-to-node SwapNet transport and implement the consumer
adapter as a separate wallet/maker application using the same monetary
contracts and local signing primitives. The current responder implementation
expects its negotiated identity/key/agreement path; the presence of an HTTP
page is not an alternate authenticated entrance. A new narrow terms message
must preserve those bindings rather than accepting a hashlock and keys from
an untrusted form. There is no need to change consensus for this product.

### Is there a public test maker or an implemented mobile signer?

No such deployment is created by this package. The fetched issue said the demo
source would follow publication agreement; it did not expose a reproducible
external qID release. The supplied workflow remains regtest and must not claim
those external components are implemented or audited.

### Offer board, depth and walk-away cost

One board of signed offers is a reasonable first discovery surface. It can
censor, delay, order or correlate queries even when it cannot forge valid
offers. Signed offers are not proof of inventory or settlement. Existing
market admission/firm-offer controls should be used and independently tested;
do not reprice an already accepted signed obligation as an anti-abuse measure.

Keep conservative BTX depth and launch caps. Consider a small-BTC amount/depth
tier only after explicitly evaluating double-spend/reorg exposure; it is not
automatically safe because the amount is small. Index agreement and block
depth solve different problems.

The taker's ability to wait after the maker locks is an embedded economic
option. Short quote lifetime, bounded unfinished swaps, minimum economic size,
inventory/exposure caps and a carefully chosen short-leg duration reduce its
cost. They do not eliminate strategic aborts, and a long duration designed to
accommodate daily maker check-ins worsens the option. Bonds and tower payment
can be deferred, but the residual cost must be priced or capped.

## 12. Acceptance gates and integration recommendation

| Gate | Required evidence before consumer production |
|---|---|
| Native wallet build and RPC regression | Compile exact integrated source; run expanded HTLC presign and claim/refund functional tests, including both boundary domains. |
| qID signer interoperability | Real qID keys, derivation version, scripts, PSBT fields, `ALL` signature semantics, output mutation negatives and native acceptance; no substitution of fixture keys. |
| Independent chain verification | Defined BTX/BTC trust and proof model; correct work/chain selection, unspent checks, reorgs, independence and source outages. |
| End-to-end regtest | Both swap directions, explicit funding approval, maker-never-locks, taker offline, maker offline, lock reorg, claim reorg, fee spikes, double submission and recovery. |
| Mobile lifecycle | Process suspension, phone loss, reinstall, restored seed plus latest and old metadata, offline refund, failed write/readback and unavailable indexes. |
| Maker service | Bounded outage drills, always-on observation, signer failover, fee budget, late adversarial claim and restart persistence. |
| Privacy | No secret or private key in maker/index/telemetry logs; bounded retention, operator privacy review and optional privacy transport. |
| Economic release | Explicit caps, inventory limits, transaction minimums, outstanding-swap policy, abort exposure and support/recovery procedures. |
| Independent security review | Review the native diff, client trust boundaries, cryptographic integration, protocol races and recoverability on the final commit. |

Recommend integrating the native guards and reference client code into a
review branch, retaining the regtest gate. The source patch is appropriate for
that review after the complete package's build/test report is checked. Do not
turn the presence of these files or isolated tests into a consumer mainnet
release approval. The unchanged external client, signer, proof and operational
gates are concrete work, not a wording qualification.

Run isolated tests from the repository root:

```bash
python3 -m pytest -q contrib/swapnet/tests/test_consumer.py \
  contrib/swapnet/tests/test_native_htlc_claim_policy.py \
  contrib/swapnet/tests/test_consumer_native_contract.py
```

The native header test compiles the actual production policy and executes 25
boundary cases. The consumer tests use real AES-GCM and BTC ECDSA, local fake
index observations and test-only identity keys. They do not run a public
network, implement qID, execute the unpublished two-tower demo, or establish
production qualification. Consult the package's final verification report for
which complete native builds and functional gates were actually executed.

The separate native contract test compiles the actual `pqm.cpp`, `pqkey.cpp`,
`hash.cpp` and portable SHA-256 sources with unused functions removed at link
time. It compares claim/refund leaf bytes, output commitment and both control
blocks across C++ and Python; no script builder, cryptographic hash or PQ
key-size function is replaced by a stub. The public fixture file
`consumer_v1_vectors.json` provides derivation and contract-encoding vectors.
Its repeated-byte ML-DSA public keys are structural fixtures, not a qID
signature-interoperability result.

## Source map

* Native presign guard/options: `src/wallet/rpc/spend.cpp`.
* Native claim/refund builders: `src/wallet/shielded_rpc.cpp`.
* Shared margin arithmetic: `src/wallet/htlc_claim_policy.h`.
* CLI parameter conversion: `src/rpc/client.cpp`.
* Presign implementation: `src/script/sign.cpp`, `src/psbt.cpp`.
* Finalizer preimage handling: `src/rpc/rawtransaction.cpp`.
* Native contract construction: `src/script/pqm.cpp`, `src/script/descriptor.cpp`.
* Existing wallet functional tests: `test/functional/wallet_htlc_presign.py`.
* Existing policy/terms: `contrib/swapnet/swapnet/policy.py`, `terms.py`, `adapters.py`.
* New private consumer component: `contrib/swapnet/swapnet/consumer.py`.
* Consumer regressions: `contrib/swapnet/tests/test_consumer.py`.
* Native isolated arithmetic test: `contrib/swapnet/tests/htlc_claim_policy.cpp`.
