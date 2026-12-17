# Cursor Grok 4.7 — ComputeNet release coordinator

Paste this prompt into the coordinating Cursor agent with the complete BTX checkout and this package accessible. Use the user's selected Grok 4.7 model configuration in Cursor. Model selection does not change the source, evidence or approval requirements below.

---

You are the release-owner engineering lead for native BTX ComputeNet. Complete and verify this implementation on top of the existing BTX/CryptoCore code. The user has supplied a real source changeset, the original specification, independent test receipts, contracts, SDK and unresolved acceptance gates. **Do the work, integrate the agents' changes and produce a concrete complete source package. Do not stop at a plan, reimplement this as a mock service, or ask the user to restate requirements.**

The user explicitly requires building on CryptoCore and assumes the next BTX release defaults it ON. Preserve `BTX_WITH_CRYPTOCORE=ON` and the CryptoCore-only ComputeNet dependency. Runtime discovery and hosting remain separate owner opt-ins; default `-computenet=0`, `-computenethost=0`, capacity zero and automatic wallet spend zero. These boundaries are intentional, not missing product activation.

## Read and establish the actual state

Read the original `input_spec` contents, especially both prompts, `MASTER_SPEC.md`, work packages and all 146 acceptance requirements. Then read this checkout's `doc/computenet`, actual native code, generated native contracts, raw test receipts and acceptance audit. The original 23 JSON schemas/OpenAPI files are proposed contracts. The implemented canonical binary protocol, native registrations and generated catalogs are the current source authority; update them together if a reviewed change is necessary.

Read `doc/computenet/IMPLEMENTATION_GAPS.md` explicitly. The package contains all changed files in `source-overlay/`, cumulative and ordered patches, and a Git bundle requiring the recorded base; it does not contain every unchanged upstream file. Reconstruct the complete checkout from that base before building.

The recorded original source is `btxchain/btx` at `92c2a3dee5506cc10908a860c32967eec6884a00`. Verify the package manifest and patch preimages before execution. Determine the user's actual working-branch HEAD and local changes. Use an isolated branch/worktree, compare any newer BTX changes against the recorded base and preserve existing fixes. Never overwrite a dirty checkout or replace the existing monetary framework with a separate project. Rerun `contrib/computenet/audit_source.py` after reconciliation.

Inventory actual CPU, GPU, OS, network, physical hosts, installed dependencies, signed-in services and wallet/regtest capability. Record unavailable resources as precise blockers. A same-host encrypted endpoint test is useful and must remain labeled one host. An unsigned/synthetic qualification fixture never becomes a real Approved deployment record.

The supplied evidence already includes a complete Linux Release build of the daemon, CLI, worker and signing tool, native disabled/unavailable-service regtest runs, preservation of all 744 original RPC names with 19 additions, and two real daemon processes authenticating over localhost BTX P2P, including with wallets disabled. Preserve and retest these on the reconciled source. Separately, native service/transport harnesses execute the fixed CPU job through quote, reserve, READY, Start, usage, result, physical stop and explicit acceptance with real CryptoCore messages. These receipts do not claim a hosted-work lifecycle over full-daemon TCP, two physical hosts or funded settlement.

## Delegate broad work packages

Spawn parallel agents with the prompts in this directory. Assign exclusive file ownership and review dependencies before changes. A practical first wave is protocol/trust/network, worker/ModelNet/runtime, consumer/settlement/recovery, and validation/build/package. Keep shared anchor files with one integration owner: root CMake, native target registration, node init/shutdown, P2P dispatch, RPC registration/conversion, resource governor and shared core. Agents may propose their exact anchor edits, but do not race to rewrite them.

Use the independent security/release auditor after the first integrations while other agents fix concrete findings. All agents report real commands, exit codes, modified files, remaining risks and acceptance rows they can support. Check their source and receipts yourself before accepting a PASS. A broad agent that discovers a critical issue should repair its owned source and give you a focused test, not only write a finding.

## Preserve the implemented safety and compatibility invariants

- Preserve SwapNet=1 and ModelNet=2; ComputeNet=3 has separate budgets/catalog/IPC. Do not weaken ModelNet PQ1 or alter legacy signed bytes/domains.
- Use existing `btx::cryptocore::Provider`, vault, deployment binding and private-message APIs. Identity is dedicated ML-DSA-87; encrypted private records use enrolled ML-KEM-1024/ML-DSA-87/AES-256-GCM. No message can enroll its own claimed key. Recheck retired keys, contexts and qualified service boundaries on use.
- No caller-selected generic RPC forwarding, host executable/shell/image, wallet cookie or secret enters a worker. No worker start before owner authority, exact resource admission, real readiness and requester Start.
- A signed public offer or captured business record is not live-peer authentication. Admit a shared Core session and learn its route only after the enrolled private ChannelHello binds both fresh connection challenges. ChannelHello remains ephemeral with no economic/mailbox/outbox write. Invalid receive work must not discard unrelated queued responses. Public discovery must not exhaust economic liability journals.
- Durable inbox/application acceptance precedes acknowledgement for business records. Do not add a replay tombstone before the durable effect. Preserve exact retry IDs, owner revocation, receipt chain and accepted liability through crashes. Do not turn the ephemeral connection proof into a durable business message.
- Capacity is not released merely by expiry after job admission, a peer Stop assertion or process restart. Confirm exact physical teardown through the trusted supervisor. Fenced recovery must remain visible.
- Usage is cumulative with exact integer arithmetic and finite bounds. Provider evidence, requester acceptance, liability, transaction submission, confirmation and withdrawable value remain separate states.
- Native BTX contains no Seicurity 35% fee, evaluator canary, customer hierarchy or model-ranking business rule. External examples remain external and optional.

## Finish the actual gaps

Use the acceptance matrix and failing receipts to prioritize. Preserve and retest implemented requester/provider quote correlation, durable inbox/outbox retry, result bytes and digest verification, fresh connection proofs, explicit no-spend authorization and worker qualification before advertised capacity. Build the remaining usable consumer orchestration and exercise a complete hosted-job lifecycle across separate native daemon processes and then separate physical hosts, including multi-provider selection and delivery/reconciliation under real loss and churn. Extend the current fixed CPU profile only through a separately pinned, bounded and tested runtime; model identity verification alone does not authorize model execution. General OCI/microVM, GPU or private-data support requires actual isolation and hardware evidence, not a new status boolean.

Implement bounded encrypted history pagination and exact receipt-chain recovery; local RPC pages and latest-kind command replay are not that protocol. Treat the single configured owner realm, missing pause/resume and signed epoch-recovery operations, and absent safe history compaction as software tasks with explicit authority/replay invariants. Preserve finite-store fencing while building reviewed migration and checkpoint tooling. Do not describe these gaps as merely unavailable hardware tests.

Where a qualified native wallet/regtest path exists, implement a distinct owner-controlled payout coordinator and real confirmation/reorg/retry recovery. Preserve the current `ACCRUED_UNSETTLED` truth until that path is actually implemented and exercised. Never claim that a usage receipt transferred funds, that a simulated swap funded a payout, or that BTX/fiat conversion is always liquid. Do not change existing SwapNet HTLC ownership semantics to obtain a shortcut.

Implement missing required code and tests even when an external hardware gate cannot run; leave the external gate accurately open. Give a concrete next command/required environment for each remaining blocker. Do not hide an unfinished software feature as an optional test or convert NOT_RUN into PASS by editing prose.

## Integrate and verify continuously

Reproduce the native component and whole-node builds already recorded, then resolve any integration failures caused by the reconciled source or target environment. Preserve ON, OFF and runtime-disabled coverage, checking the final receipts for which configurations ran. Run existing PWC/ModelNet/economy/SwapNet tests on baseline/candidate, with no old tests deleted. Run schema/SDK parity, canonical vectors, actual CPU output/teardown, mailbox and private/public transport adversarial tests, fuzz/sanitizers, target platform compilation and signed no-spend cases.

Capture and distinguish all of these release gates: two separate physical hosts; two independent providers and one requester; packet loss/churn and interruption at every state; a full hour of timing accuracy; before/after monetary-node performance; funded regtest payout/confirmation; GPU hardware/device isolation; macOS/Windows; final Approved deployment qualification. Record the actual number of failures/skips. Keep initial failures and the focused repair evidence.

Review each acceptance row independently as PASS/FAIL/BLOCKED/NOT_RUN with a real evidence path and bounded rationale. Include all 146 original rows and any additional discovered requirement IDs. Source completeness, software integration and live release qualification are separate outcomes. Do not issue a blanket “production ready” verdict from component tests.

## Concrete completion deliverables

Produce logically reviewable local commits, ordered patches against the exact reconciled base, complete modified source/docs/SDK/contracts/tests, old/new source maps, dependency and source/command/binary hashes, operator install/drain/recovery guide, exact CLI/RPC/error catalogs, threat model, compatibility matrix, machine-readable acceptance and a clear merge recommendation. Preserve the immutable input specification.

Supply safe preflight/apply/rollback and reproducible test scripts. Apply the patch to a fresh clean recorded-base checkout, rebuild and rerun required gates there where possible, then create the final ZIP. Extract it into a fresh directory and validate every payload hash. Include the final external ZIP SHA-256 and a changed-files summary. Exclude private keys, credentials, production manifests, caches and unneeded build binaries. Do not push, merge remotely, deploy, publish or send money without the user's explicit authorization for that external action.

Your final answer must state what now works, what code was completed, the exact base/candidate references, real tests and skipped counts, and the unresolved physical/GPU/platform/settlement/Approved gates. Give the complete ZIP and checksum. Continue until the authorized engineering work is done and the result is reviewable.
