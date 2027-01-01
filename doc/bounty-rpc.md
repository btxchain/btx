# Bounty RPC reference

Normative names and roles for the 0.34.7 model bounty plane. Machine-readable
inventory:
[contrib/modelnet/bounty/schemas/rpc-catalog.json](../contrib/modelnet/bounty/schemas/rpc-catalog.json).
Payload shapes:
[contrib/modelnet/bounty/schemas/](../contrib/modelnet/bounty/schemas/).

`btxd` with `-DWITH_MODELNET=ON` proxies model-plane methods to `btx-modeld`
when `-modelrpcsocket` is set; wallet-side methods execute in the wallet.
If the helper is down, proxied calls **fail closed**. This source tree is
**0.34.20**. The shipped release is **v0.34.20**. `v0.34.19` is the previous
shipped release. `CLIENT_VERSION_IS_RELEASE` is **true**. Evidence rows live in
[contrib/modelnet/bounty/tests/acceptance-matrix.csv](../contrib/modelnet/bounty/tests/acceptance-matrix.csv).

**Authentication:** write paths require caller authentication and caller-scoped
`idempotency_key` where marked in the catalog. **Bridge:** public HTTP routes are
read-only allowlisted views; never wallet, evaluation-run, recovery import, or
mandate writes. **Money:** new amounts are canonical decimal strings (atoms).
`prepare`, `approve`, `sign`, and `submit` are distinct authorities.

**This build.** `preparebountyaward` and `preparebountyrefund` take a plan with a destination, a funding outpoint, heights, keys, and `fee_atoms`. They return an unsigned spend (`complete=false`). `signbountyaward` and `signbountyrefund` rebuild that spend and sign it. A refund needs the refund key in this wallet; an award needs one council key, and is complete when enough council wallets have signed. They do not read challenges or policy approvals. `secret_ref` is only on the claim calls. `exportbountyrecovery` is helper state: it lists observed lots and does not check ownership. `createagentmandate` stores a helper budget when `owner_approval_ref` is present; `revokeagentmandate` blocks later `reservemandate` calls. Wallet signing does not read mandates. `resolvebountychallenge` returns a signed envelope for that call and does not store it. `cancelbountyevaluation` does not change the job id `runbountyevaluation` returns.

Overview: [bounties.md](bounties.md). Model-plane baseline RPCs:
[modelnet/rpc.md](modelnet/rpc.md).

## Catalog (`rpc-catalog.json`)

61 methods: `searchbounties, getmodelbounties, getmodelfeed, gettrendingmodels, getbounty, getbountyeconomy, getbountyterms, getmodeleconomyentry, getmodeldirectoryentry, getbountycapabilities, createbountydraft, validatebountyterms, publishbounty, revisebounty, nominatebountyevaluator, acceptbountyappointment, listbountyevaluators, pledgebounty, withdrawbountypledge, freezebountyfundinground, preparebountyfunding, inspectbountytransaction, signbountyfunding, submitbountyfunding, getbountyfunding, exportbountyrecovery, commitbountysubmission, revealbountysubmission, getbountysubmission, listbountysubmissions, withdrawbountysubmission, preparebountyevaluation, runbountyevaluation, getbountyevaluationjob, cancelbountyevaluation, publishbountyevaluation, listbountyevaluations, createbountychallenge, listbountychallenges, resolvebountychallenge, proposebountyaward, preparebountyaward, inspectbountyaward, approvebountyaward, signbountyaward, submitbountyaward, getbountyaward, preparebountyclaim, signbountyclaim, submitbountyclaim, preparebountyrefund, signbountyrefund, submitbountyrefund, getbountyevents, watchbounty, unwatchbounty, getagentmandate, createagentmandate, revokeagentmandate, getagentactivity, importbountyrecovery`.

## Method reference

All write actions require caller authentication and caller-scoped idempotency. Public bridge routes are read-only allowlisted views. New monetary amounts are canonical decimal strings. `prepare`, `approve`, `sign` and `submit` are distinct authorities/actions.

## `searchbounties`
Role: **READER** · Process boundary: **MODEL** · Effect: **READ**

| Argument | Contract |
|---|---|
| `query` | Structured query: text, object kinds, filters, scope, sort, page limit, opaque cursor. No global-completeness claim. |

Result: `BountyResultPage`.
Network work is bounded and cancellable. LOCAL scope must send no network requests.
For LOCAL scope the helper applies `limit` and does not read a cursor; the returned `cursor` is the store sequence, not a page position, so asking with it returns the first page again.

## `getmodelbounties`
Role: **READER** · Process boundary: **MODEL** · Effect: **READ**

| Argument | Contract |
|---|---|
| `query` | Structured query: text, object kinds, filters, scope, sort, page limit, opaque cursor. No global-completeness claim. |

Result: `BountyResultPage`.
Network work is bounded and cancellable. LOCAL scope must send no network requests.
For LOCAL scope the helper applies `limit` and does not read a cursor; the returned `cursor` is the store sequence, not a page position, so asking with it returns the first page again.

## `getmodelfeed`
Role: **READER** · Process boundary: **MODEL** · Effect: **READ**

| Argument | Contract |
|---|---|
| `query` | Structured query: text, object kinds, filters, scope, sort, page limit, opaque cursor. No global-completeness claim. |

Result: `FeedPage`.
Network work is bounded and cancellable. LOCAL scope must send no network requests.

## `gettrendingmodels`
Role: **READER** · Process boundary: **MODEL** · Effect: **READ**

| Argument | Contract |
|---|---|
| `query` | Structured query: text, object kinds, filters, scope, sort, page limit, opaque cursor. No global-completeness claim. |

Result: `DiscoveryResultPage`.
Network work is bounded and cancellable. LOCAL scope must send no network requests.

## `getbounty`
Role: **READER** · Process boundary: **MODEL+READ_ONLY_CHAIN** · Effect: **READ**

| Argument | Contract |
|---|---|
| `ref` | Typed URI or explicit kind/id reference; never auto-interpret as payment destination. |

Result: `BountyEntry`.
Unknown chain facts are null/UNKNOWN; no wallet-specific data on public interface.

## `getbountyeconomy`
Role: **READER** · Process boundary: **MODEL+READ_ONLY_CHAIN** · Effect: **READ**

| Argument | Contract |
|---|---|
| `ref` | Typed URI or explicit kind/id reference; never auto-interpret as payment destination. |

Result: `BountyEconomy`.
Unknown chain facts are null/UNKNOWN; no wallet-specific data on public interface.

## `getbountyterms`
Role: **READER** · Process boundary: **MODEL+READ_ONLY_CHAIN** · Effect: **READ**

| Argument | Contract |
|---|---|
| `ref` | Typed URI or explicit kind/id reference; never auto-interpret as payment destination. |

Result: `SignedBountyTerms`.
Unknown chain facts are null/UNKNOWN; no wallet-specific data on public interface.

## `getmodeleconomyentry`
Role: **READER** · Process boundary: **MODEL+READ_ONLY_CHAIN** · Effect: **READ**

| Argument | Contract |
|---|---|
| `ref` | Typed URI or explicit kind/id reference; never auto-interpret as payment destination. |

Result: `ModelEconomyEntry`.
Unknown chain facts are null/UNKNOWN; no wallet-specific data on public interface.

## `getmodeldirectoryentry`
Role: **READER** · Process boundary: **MODEL+READ_ONLY_CHAIN** · Effect: **READ**

| Argument | Contract |
|---|---|
| `ref` | Typed URI or explicit kind/id reference; never auto-interpret as payment destination. |

Result: `ModelDirectoryEntry`.
Unknown chain facts are null/UNKNOWN; no wallet-specific data on public interface.

## `getbountycapabilities`
Role: **READER** · Process boundary: **MODEL** · Effect: **READ**

| Argument | Contract |
|---|---|
| None | No arguments. |

Result: `CapabilityObject`.
Return supported record/schema/script/evaluation profiles and implementation version; do not advertise unexecuted features.

## `createbountydraft`
Role: **REQUESTER_DRAFTER** · Process boundary: **MODEL** · Effect: **LOCAL_WRITE**

| Argument | Contract |
|---|---|
| `terms` | BountyTerms payload |
| `idempotency_key` | caller-scoped unique string |

Result: `DraftResult`.
Local only; no publication or deposit.

## `validatebountyterms`
Role: **REQUESTER_DRAFTER** · Process boundary: **MODEL+READ_ONLY_CHAIN** · Effect: **LOCAL_READ**

| Argument | Contract |
|---|---|
| `terms` | BountyTerms payload |

Result: `ValidationReport`.
Checks timeline, bounds, capability and script profile; does not validate future quality.

## `publishbounty`
Role: **REQUESTER_DRAFTER** · Process boundary: **MODEL_SIGNER** · Effect: **PUBLICATION**

| Argument | Contract |
|---|---|
| `draft_id` | local draft id |
| `expected_terms_id` | digest of user-reviewed immutable terms |
| `idempotency_key` | caller-scoped |

Result: `PublicationResult`.
Signs exact terms with research key; no wallet spend. Validates current public-record capability.

## `revisebounty`
Role: **REQUESTER_DRAFTER** · Process boundary: **MODEL_SIGNER** · Effect: **PUBLICATION**

| Argument | Contract |
|---|---|
| `bounty_id` | old bounty id |
| `terms` | new full terms |
| `idempotency_key` | caller-scoped |

Result: `PublicationResult`.
Creates a distinct bounty/terms id; old deposits never migrate implicitly.

## `nominatebountyevaluator`
Role: **CONTRIBUTOR_SIGNER** · Process boundary: **MODEL** · Effect: **PUBLICATION**

| Argument | Contract |
|---|---|
| `bounty_id` | id |
| `nominee_identity` | PQ identity |
| `nominee_key` | full PQ key or authenticated reference |
| `pledge_ref` | nonbinding nomination basis |
| `idempotency_key` | caller-scoped |

Result: `NominationResult`.
No seat or spending authority yet; eligibility validated at frozen funding transaction.

## `acceptbountyappointment`
Role: **EVALUATOR_REPORT_SIGNER** · Process boundary: **MODEL_SIGNER** · Effect: **PUBLICATION**

| Argument | Contract |
|---|---|
| `terms_id` | immutable id |
| `appointment` | scope/conflicts/deadlines/roster acceptance |
| `idempotency_key` | caller-scoped |

Result: `SignedAppointment`.
Does not authorize spending or establish independent identity.

## `listbountyevaluators`
Role: **READER** · Process boundary: **MODEL** · Effect: **READ**

| Argument | Contract |
|---|---|
| `bounty_id` | id |
| `cursor` | optional |
| `limit` | 1..100 |

Result: `EvaluatorPage`.
Apply common bounds, errors, versioning, provenance and role rules.

## `pledgebounty`
Role: **REQUESTER_DRAFTER** · Process boundary: **MODEL_SIGNER** · Effect: **PUBLICATION**

| Argument | Contract |
|---|---|
| `bounty_id` | id |
| `principal_atoms` | decimal string |
| `idempotency_key` | caller-scoped |

Result: `SignedPledge`.
Nonbinding; must never be presented as confirmed funding.

## `withdrawbountypledge`
Role: **REQUESTER_DRAFTER** · Process boundary: **MODEL_SIGNER** · Effect: **PUBLICATION**

| Argument | Contract |
|---|---|
| `pledge_id` | id |
| `idempotency_key` | caller-scoped |

Result: `PledgeResult`.
Withdraws a pledge, not money already deposited.

## `freezebountyfundinground`
Role: **REQUESTER_DRAFTER** · Process boundary: **MODEL** · Effect: **LOCAL_WRITE**

| Argument | Contract |
|---|---|
| `terms_id` | id |
| `round` | complete proposed contributors, council and funding transaction |
| `idempotency_key` | caller-scoped |

Result: `FrozenRound`.
No output mutation after signatures. Nomination percentages derive from exact principal outputs.

## `preparebountyfunding`
Role: **CONTRIBUTOR_SIGNER** · Process boundary: **WALLET** · Effect: **PREPARE**

One `options` object, the funding plan:

| Field | Contract |
|---|---|
| `principal_atoms` | exact user-selected decimal amount (required) |
| `council_keys` | council pubkeys |
| `threshold` | m |
| `award_height` | CLTV height of the council leaf |
| `refund_height` | CLTV height of the refund leaf; must exceed `award_height` |
| `refund_key` | contributor refund pubkey; omitted: this wallet generates one |
| `fee_reserve_atoms` | fee ceiling |

`round_id` and `lot_id` are carried through to the result; the wallet does not look them up.
The staged variant (`hashlock_hex`, `claimant_key`) is described in the RPC help.

Result: `FundingPlan` (the plan with the escrow descriptor and `unsigned_hex`).
Validate full tree, all outputs, fee allocation, ownership and authorization.

## `inspectbountytransaction`
Role: **CONTRIBUTOR_SIGNER|COUNCIL_TX_SIGNER|RECOVERY_SIGNER** · Process boundary: **WALLET** · Effect: **LOCAL_READ**

| Argument | Contract |
|---|---|
| `options` | the plan object that `preparebountyfunding` returned, plus `hex` (or `transaction`); without either, the plan's `unsigned_hex` is inspected |

Result: `TransactionInspection`.
No signing. Returns full authorized/unauthorized diff, scripts, fee and spend branches.

## `signbountyfunding`
Role: **CONTRIBUTOR_SIGNER** · Process boundary: **WALLET** · Effect: **SIGN**

| Argument | Contract |
|---|---|
| `options` | the plan object that `preparebountyfunding` returned, plus `hex`; without it, the plan's `unsigned_hex` is signed |

Result: `PartiallySignedTransaction` (the plan with the signed `hex` and `txid`).
Existing supported SIGHASH_ALL only; no implicit ANYONECANPAY.

## `submitbountyfunding`
Role: **CONTRIBUTOR_SIGNER** · Process boundary: **WALLET** · Effect: **BROADCAST**

| Argument | Contract |
|---|---|
| `plan_id` | id |
| `signed_transaction` | supported serialized transaction |
| `authorization_ref` | approved policy scope |
| `idempotency_key` | caller-scoped |

Result: `BroadcastResult`.
Live revalidation; duplicate retries return same outcome.

## `getbountyfunding`
Role: **READER** · Process boundary: **READ_ONLY_CHAIN** · Effect: **READ**

| Argument | Contract |
|---|---|
| `bounty_id` | id |
| `round_id` | optional |
| `cursor` | optional |
| `limit` | 1..100 |

Result: `FundingPage`.
Public outpoints and attributed chain completeness. Private ownership requires separate authorized context.

## `exportbountyrecovery`
Role: **RECOVERY_SIGNER** · Process boundary: **WALLET** · Effect: **LOCAL_READ**

| Argument | Contract |
|---|---|
| `bounty_id` | id |
| `lot_ids` | owned lots |

Result: `RecoveryManifest`.
Helper state, not a wallet export. `lot_ids` filters observed lots; it does not check that this wallet owns them. No seed or private keys. Each lot is `lot_id`, `outpoint`, and `amount_atoms`. Keep the funding plan (the `preparebountyfunding` result with descriptor, keys and heights) to rebuild a refund.

## `commitbountysubmission`
Role: **CREATOR** · Process boundary: **MODEL_SIGNER** · Effect: **PUBLICATION**

| Argument | Contract |
|---|---|
| `bounty_id` | id |
| `commitment` | salted submission commitment |
| `payout_binding` | authenticated payout key/script reference |
| `idempotency_key` | caller-scoped |

Result: `SubmissionCommitment`.
An artifact digest is not an originality/ownership proof.

## `revealbountysubmission`
Role: **CREATOR** · Process boundary: **MODEL_SIGNER** · Effect: **PUBLICATION**

| Argument | Contract |
|---|---|
| `commitment_id` | id |
| `submission` | Submission payload |
| `nonce_ref` | authorized local secret reference or explicit value |
| `idempotency_key` | caller-scoped |

Result: `SignedSubmission`.
Must match commitment. Public model ID, ciphertext/secret hash when sealed.

## `getbountysubmission`
Role: **READER** · Process boundary: **MODEL** · Effect: **READ**

| Argument | Contract |
|---|---|
| `submission_id` | id |

Result: `SubmissionEntry`.
Apply common bounds, errors, versioning, provenance and role rules.

## `listbountysubmissions`
Role: **READER** · Process boundary: **MODEL** · Effect: **READ**

| Argument | Contract |
|---|---|
| `bounty_id` | id |
| `cursor` | optional |
| `limit` | 1..100 |

Result: `SubmissionPage`.
Apply common bounds, errors, versioning, provenance and role rules.

## `withdrawbountysubmission`
Role: **CREATOR** · Process boundary: **MODEL_SIGNER** · Effect: **PUBLICATION**

| Argument | Contract |
|---|---|
| `submission_id` | id |
| `reason` | inert text |
| `idempotency_key` | caller-scoped |

Result: `SubmissionUpdate`.
Cannot erase already public bytes or rewrite a settled award.

## `preparebountyevaluation`
Role: **EVALUATOR_RUNNER** · Process boundary: **EVALUATION** · Effect: **PREPARE**

| Argument | Contract |
|---|---|
| `submission_id` | id |
| `profile_id` | installed approved harness profile |
| `resources` | bounded device/time/memory/disk request |
| `idempotency_key` | caller-scoped |

Result: `EvaluationPlan`.
No execution yet; refuse unknown or unsafe harness capability.
`preparebountyevaluation` refuses `memory_bytes` below 1, the same way it
refuses a timeout outside 1..600000. A restored `bounty-store.json` keeps
chain facts and reloads them before the next change is saved. A replaced `bounty-store.json` without a `chain` entry leaves the facts in memory. A `chain` entry that does not parse makes the file unreadable, and bounty changes are refused until it is repaired.
`automatic_spend_atoms` stays `"0"`. Consensus is unchanged.

## `runbountyevaluation`
Role: **EVALUATOR_RUNNER** · Process boundary: **EVALUATION** · Effect: **EXECUTE**

| Argument | Contract |
|---|---|
| `plan_id` | id |
| `execution_approval_ref` | explicit local approval |
| `idempotency_key` | caller-scoped |

Result: `EvaluationJob`.
Isolated child process. The call returns when the child exits or `timeout_ms` passes (default 15000, at most 600000). No wallet/signing keys or arbitrary network.

## `getbountyevaluationjob`
Role: **EVALUATOR_RUNNER** · Process boundary: **EVALUATION** · Effect: **LOCAL_READ**

| Argument | Contract |
|---|---|
| `job_id` | id |

Result: `EvaluationJobStatus`.
Apply common bounds, errors, versioning, provenance and role rules.

## `cancelbountyevaluation`
Role: **EVALUATOR_RUNNER** · Process boundary: **EVALUATION** · Effect: **LOCAL_WRITE**

| Argument | Contract |
|---|---|
| `job_id` | id |
| `idempotency_key` | caller-scoped |

Result: `EvaluationJobStatus`.
A running job cannot be cancelled yet: its `job_id` is returned only when `runbountyevaluation` returns. On a finished job the call changes nothing.

## `publishbountyevaluation`
Role: **EVALUATOR_REPORT_SIGNER** · Process boundary: **MODEL_SIGNER** · Effect: **PUBLICATION**

| Argument | Contract |
|---|---|
| `job_id` | locally verified execution evidence |
| `report` | EvaluationReport payload |
| `idempotency_key` | caller-scoped |

Result: `SignedEvaluationReport`.
Result signature is not an award transaction signature.

## `listbountyevaluations`
Role: **READER** · Process boundary: **MODEL** · Effect: **READ**

| Argument | Contract |
|---|---|
| `submission_id` | id |
| `cursor` | optional |
| `limit` | 1..100 |

Result: `EvaluationPage`.
Apply common bounds, errors, versioning, provenance and role rules.

## `createbountychallenge`
Role: **CREATOR|CONTRIBUTOR_SIGNER|EVALUATOR_REPORT_SIGNER** · Process boundary: **MODEL_SIGNER** · Effect: **PUBLICATION**

| Argument | Contract |
|---|---|
| `bounty_id` | id |
| `submission_id` | id |
| `challenge` | bounded typed evidence/claim |
| `idempotency_key` | caller-scoped |

Result: `SignedChallenge`.
Apply common bounds, errors, versioning, provenance and role rules.

## `listbountychallenges`
Role: **READER** · Process boundary: **MODEL** · Effect: **READ**

| Argument | Contract |
|---|---|
| `bounty_id` | id |
| `cursor` | optional |
| `limit` | 1..100 |

Result: `ChallengePage`.
Apply common bounds, errors, versioning, provenance and role rules.

## `resolvebountychallenge`
Role: **COUNCIL_POLICY_APPROVER** · Process boundary: **MODEL_SIGNER** · Effect: **PUBLICATION**

| Argument | Contract |
|---|---|
| `challenge_id` | id |
| `resolution` | precommitted-policy result/evidence |
| `idempotency_key` | caller-scoped |

Result: a signed envelope for this call, with `revokes_released_signature: false`.
The resolution is not stored. A later `listbountychallenges` still lists only challenges created with `createbountychallenge`. It cannot revoke a released transaction signature or a confirmed payment.

## `proposebountyaward`
Role: **COUNCIL_POLICY_APPROVER** · Process boundary: **WALLET+MODEL** · Effect: **PREPARE**

| Argument | Contract |
|---|---|
| `bounty_id` | id |
| `submission_id` | id |
| `acceptance_id` | id |
| `lot_ids` | exact covered lots |
| `mode` | PUBLIC_PAYOUT or STAGED_RELEASE |
| `idempotency_key` | caller-scoped |

Result: `AwardProposal`.
Complete transaction binding; no payment yet.

## `preparebountyaward`
Role: **COUNCIL_TX_SIGNER** · Process boundary: **WALLET** · Effect: **PREPARE**

| Argument | Contract |
|---|---|
| `outpoint` | funded lot `txid:vout` |
| `destination` | winner address |
| `award_height` | CLTV height on the council leaf |
| `council_keys` | exact council pubkeys |
| `threshold` | m |
| `refund_key` | contributor refund pubkey used at funding |
| `principal_atoms` | exact escrow value |
| `fee_atoms` | absolute spend fee |

Result: unsigned CLTV council spend (`unsigned_hex`, `complete=false`). This wallet must hold at least one of the `council_keys`. `signbountyaward` adds this wallet's signatures; `submitbountyaward` takes the signed `hex`.
Helper `approvebountyaward` is not this spend. `automatic_spend_atoms` stays 0.

## `inspectbountyaward`
Role: **COUNCIL_TX_SIGNER** · Process boundary: **WALLET** · Effect: **LOCAL_READ**

| Argument | Contract |
|---|---|
| `options` | the object that `preparebountyaward` returned, plus `hex`; without it, the plan's signed or unsigned hex is inspected |

Result: `AwardInspection`.
Recompute inputs, principal, reserves, output keys, exact tree, fees and deadlines.

## `approvebountyaward`
Role: **COUNCIL_POLICY_APPROVER** · Process boundary: **MODEL_SIGNER** · Effect: **PUBLICATION**

| Argument | Contract |
|---|---|
| `award_id` | id |
| `decision` | APPROVE or REJECT |
| `evidence_ids` | exact reports/challenge resolutions |
| `idempotency_key` | caller-scoped |

Result: `SignedPolicyApproval`.
Explicitly not a transaction signature.

## `signbountyaward`
Role: **COUNCIL_TX_SIGNER** · Process boundary: **WALLET** · Effect: **SIGN**

| Argument | Contract |
|---|---|
| `options` | the same object as `preparebountyaward`, or the result of another council member's `signbountyaward`; the wallet builds the spend again and signs it |

Result: the signed CLTV spend (`complete=true`, `hex`) once the threshold is reached. Before that: `complete=false`, `signatures` (how many are there), and `psbt`. Council members with their own wallets pass the whole result on: the next member calls `signbountyaward` with it as `options`. A `psbt` for another outpoint, destination, fee, or height is refused, and a signature that is not valid is dropped. A wallet without a council key gets an error.
The call does not read challenges or `approvebountyaward`. The only height check is the CLTV height against the tip.

## `submitbountyaward`
Role: **COUNCIL_TX_SIGNER** · Process boundary: **WALLET** · Effect: **BROADCAST**

| Argument | Contract |
|---|---|
| `award_id` | id |
| `signed_transaction` | actual fully signed transaction |
| `idempotency_key` | caller-scoped |

Result: `BroadcastResult`.
No atomicity claim across separate transactions/rounds.

## `getbountyaward`
Role: **READER** · Process boundary: **MODEL+READ_ONLY_CHAIN** · Effect: **READ**

| Argument | Contract |
|---|---|
| `award_id` | id |

Result: `AwardEntry`.
Apply common bounds, errors, versioning, provenance and role rules.

## `preparebountyclaim`
Role: **CREATOR** · Process boundary: **WALLET** · Effect: **PREPARE**

| Argument | Contract |
|---|---|
| `outpoint` | funded staged `txid:vout` |
| `destination` | claimant payout address |
| `secret_ref` | local 32-byte preimage file (64 hex chars or raw). Inline `preimage`/`secret` is refused. A wallet-restricted `-rpcauth` user is refused |
| `hashlock_hex` | SHA-256 hashlock that must match `SHA256(secret_ref)` |
| `claimant_key` | PQ claimant pubkey (this wallet must hold the key) |
| `refund_key` / `refund_height` | original contributor refund leaf |
| `fee_atoms` | absolute fee |

Result: signed spend (`selected_path=claim`, `locktime=0`). Preimage is never returned. `submitbountyclaim` broadcasts. Unclaimed lots still refund after `refund_height` via `preparebountyrefund`.

## `signbountyclaim`
Role: **CREATOR** · Process boundary: **WALLET** · Effect: **SIGN**

| Argument | Contract |
|---|---|
| `plan_id` | id |
| `expected_transaction_id` | exact fingerprint |
| `authorization_ref` | explicit approval/mandate |
| `idempotency_key` | caller-scoped |

Result: `SignedSpend`.
Signature release is a consequential action; no read API may call it.

## `submitbountyclaim`
Role: **CREATOR** · Process boundary: **WALLET** · Effect: **BROADCAST**

| Argument | Contract |
|---|---|
| `plan_id` | id |
| `signed_transaction` | actual transaction |
| `idempotency_key` | caller-scoped |

Result: `BroadcastResult`.
Timelock is earliest spend; show any conflicting transaction.

## `preparebountyrefund`
Role: **RECOVERY_SIGNER** · Process boundary: **WALLET** · Effect: **PREPARE**

| Argument | Contract |
|---|---|
| `options` | the same plan shape as `preparebountyaward`: destination, funding outpoint, `refund_height`, keys, and `fee_atoms` |

Result: unsigned refund-leaf spend (`unsigned_hex`, `complete=false`).
`secret_ref` is not an argument here; it belongs to the claim calls. Council and helper may be offline. Does not create a new funding transaction.

## `signbountyrefund`
Role: **RECOVERY_SIGNER** · Process boundary: **WALLET** · Effect: **SIGN**

| Argument | Contract |
|---|---|
| `options` | the same object as `preparebountyrefund`; the wallet builds the spend again and signs it |

Result: `SignedSpend`.
Signature release is a consequential action; no read API may call it.

## `submitbountyrefund`
Role: **RECOVERY_SIGNER** · Process boundary: **WALLET** · Effect: **BROADCAST**

| Argument | Contract |
|---|---|
| `plan_id` | id |
| `signed_transaction` | actual transaction |
| `idempotency_key` | caller-scoped |

Result: `BroadcastResult`.
Timelock is earliest spend; show any conflicting transaction.

## `getbountyevents`
Role: **READER** · Process boundary: **MODEL** · Effect: **READ**

| Argument | Contract |
|---|---|
| `bounty_id` | optional |
| `cursor` | opaque snapshot/change cursor |
| `limit` | 1..100 |

Result: `BountyEventPage`.
Node-local cursor, epoch/gap detection, explicit event authority.

## `watchbounty`
Role: **READER** · Process boundary: **MODEL** · Effect: **LOCAL_WRITE**

| Argument | Contract |
|---|---|
| `bounty_id` | id |
| `policy` | local polling/notification filter only |
| `idempotency_key` | caller-scoped |

Result: `WatchResult`.
Watching does not download, evaluate or spend.

## `unwatchbounty`
Role: **READER** · Process boundary: **MODEL** · Effect: **LOCAL_WRITE**

| Argument | Contract |
|---|---|
| `watch_id` | id |
| `idempotency_key` | caller-scoped |

Result: `WatchResult`.
Apply common bounds, errors, versioning, provenance and role rules.

## `getagentmandate`
Role: **OPERATOR** · Process boundary: **WALLET** · Effect: **LOCAL_READ**

| Argument | Contract |
|---|---|
| `mandate_id` | id |

Result: `MandateView`.
Authenticated owner-only; no public explorer access.

## `createagentmandate`
Role: **OPERATOR** · Process boundary: **WALLET** · Effect: **AUTHORIZE**

| Argument | Contract |
|---|---|
| `mandate` | AgentMandate payload |
| `owner_approval_ref` | explicit secure approval |
| `idempotency_key` | caller-scoped |

Result: `MandateView`.
Stored on the helper. Any present `owner_approval_ref` is enough. A missing finite budget is rejected, and `all_recipients: true` is rejected. Wallet signing does not read this record.

## `revokeagentmandate`
Role: **OPERATOR** · Process boundary: **WALLET** · Effect: **AUTHORIZE**

| Argument | Contract |
|---|---|
| `mandate_id` | id |
| `idempotency_key` | caller-scoped |

Result: `MandateView`.
Blocks new `reservemandate` reservations under this mandate. The wallet signing RPCs do not read mandates: an agent with wallet RPC access can still sign.

## `getagentactivity`
Role: **OPERATOR** · Process boundary: **WALLET** · Effect: **LOCAL_READ**

| Argument | Contract |
|---|---|
| `mandate_id` | optional owned id |
| `cursor` | opaque |
| `limit` | 1..100 |

Result: `AgentActivityPage`.
Redacted local audit data, never central telemetry.

## `importbountyrecovery`
Role: **RECOVERY_SIGNER** · Process boundary: **WALLET** · Effect: **LOCAL_WRITE**

| Argument | Contract |
|---|---|
| `manifest` | bounded RecoveryManifest object, not an arbitrary host path |
| `idempotency_key` | caller-scoped |

Result: `RecoveryImportResult`.
Revalidates network, scripts and outpoint lineage; no automatic broadcast.
