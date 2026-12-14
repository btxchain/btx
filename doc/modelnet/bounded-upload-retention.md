# Bounded upload retention and live request accounting

Audit and integration specification, 14 December 2026 (JST).

Audited base: PR #990, `release-0.34.18`, commit
`7bb07f2c99bdb4e1dd5dc125343bb1c4ab9ce06a`.

The implementation removes indefinitely retained upload peer keys, preserves
outstanding requests when upload policy changes, and holds upload reservations
until native responses are sent or abandoned. Whole-file responses use the same
admission budget as piece responses. A separate patch incorporates the bounded
remote-work maintenance scan from PR #1212.

**Production qualification remains false.** The package contains executable
isolated regressions, churn and concurrency checks, sanitizer results, original
scheduler fairness tests, and a native security component test. These results
do not constitute a complete daemon build, live PQ1 transport acceptance, a
multi-host measurement, or a mainnet release qualification. The package-level
verification report records any additional integration compilation performed
after this component audit.

## 1. Independent assessment of PR #1395

[PR #1395](https://github.com/btxchain/btx/pull/1395), reviewed at
`6099310e9e689bad0cfd6f6cac994a42c9c2f1ee`, correctly identifies four maps in
`UploadSchedulerDrr` whose keys survive a peer's last request:
`m_id_active`, `m_ng_active`, `m_id_deficit`, and `m_ng_deficit`. `Release`
decrements active counts and erases a queued request, but does not erase the
keys. The actual live admission sequence is enqueue, run an epoch, select,
account accepted work, and eventually release. Rejected requests also run the
epoch before rejection, so even peers that never receive a slot leave deficit
keys behind.

The baseline probe compiles the original scheduler with only a read-only
key-count accessor added to its header. It drives the same call sequence as
the original live wrapper. It does not replace scheduler behavior with a
Python model. With four requests held open, the baseline keeps 16 map keys.
After 10,000 distinct refused peers it keeps 20,016. After releasing the four
requests and serving another 10,000 distinct peers, it keeps 60,016 keys while
the active count is zero. These are measured key counts, not measured RSS or
an estimate of bytes per peer.

The PR's choice to add a separate release operation is sound. The generic
`Release` operation is also used by multi-selection, multi-epoch scheduler
clients that rely on carried credit. Erasing that credit on every generic
release changes fairness. The integrated implementation preserves generic
`Release` behavior and uses `ReleaseAndForgetIdlePeer` on the synchronous
runtime paths. It retains a shared identity or netgroup while **any** active
or waiting request still refers to it. Both completion and refusal use this
cleanup. Unknown and duplicate completion IDs have no effect.

The PR alone does not address policy replacement or the lifetime of a slot
during a socket write. The following independently verified adjacent defects
are included in this package because otherwise resource and active-request
accounting would remain misleading.

## 2. Additional source findings and implemented behavior

| Finding on the pinned base | Consequence | Integrated change |
| --- | --- | --- |
| `setmodeluploadpolicy` assigns a newly constructed scheduler to `g_drr`. | Existing requests disappear from active counts, and IDs restart at 1. A completion for an old request can release a newly admitted request with the reused ID. | Reconfigure admission in place. Preserve active and waiting requests, IDs, all class and peer credit, and byte/request counters. |
| The piece handler's stack guard releases the slot when `HandleNativeRequest` returns. `SslWriteAll` runs later. | A slow response no longer counts as active while it occupies a socket worker and retains its response bytes. | The response owns an upload lease until the last response owner releases it. The socket handler's existing lexical scope covers both successful writes and failure/stop exits. |
| `/files/` bypasses upload admission, although the 64 MiB size cap from #936 is already present. | A whole-file reader can bypass the piece path's active-slot limit. | Non-empty file streams acquire the same response-owned lease. A 64 MiB request remains admissible even though its size exceeds one DRR quantum. |
| The remote-work maintenance scan submits every runnable row in a page of up to 64 records, advancing its cursor before submission. The shared queue holds 8 jobs. | A full queue throws and the cursor moves past work that was not admitted. Local requests can be crowded out by one maintenance pass. | PR #1212: submit at most two remote-work items per pass, stop before an item a full queue cannot admit, and advance only past skipped or successfully submitted work. |

The baseline probe also demonstrates the policy replacement defect: an old
request ID is reused after construction of the replacement scheduler, and
releasing that old ID cancels the new request. The new policy test holds three
requests, reduces the budget to one, confirms that all three remain active,
and verifies that further admission waits until enough requests drain. A
stale completion cannot cancel a later request because the sequence is not
reset.

## 3. Resource invariants

The live wrapper is now a small production module,
`src/modelnet/upload_admission.cpp`, included in the ModelNet CMake target.
It contains the actual process-wide scheduler, mutex, admission, release,
policy, telemetry, and lease implementation. The standalone tests link this
module directly; they do not provide an alternative live wrapper.

At each completed runtime operation:

- There are no retained refused or waiting runtime requests. A denied request
  is removed before the mutex is released.
- If `A` requests are active, at most `4 * A` keys remain across the four
  identity/netgroup maps. Shared keys reduce this total.
- The configured live slot limit is clamped to 1 through 1,024. The default
  remains four slots, with the original per-identity and per-netgroup limits.
- Each runtime identity and netgroup string is at most 256 bytes. Actual
  network callers use the accepted address and derived netgroup; callers do
  not gain authority to substitute arbitrary peer identities.
- Consequently the runtime has at most 1,024 retained requests and 4,096
  retained peer-map keys. There can be one transient admission under the
  mutex. This bounds scheduler state, not the memory of the entire helper.
- Lowering the slot budget below current activity does not erase active
  requests. The existing requests drain. Admission resumes only when the
  active count permits it.
- Request ID zero is never issued. Exhaustion of the 64-bit sequence fails
  closed instead of wrapping into an old ID.

The general-purpose scheduler remains usable by callers with a waiting queue.
It is not assigned a new arbitrary queue cap: the existing scale tests
intentionally exercise 10,000 waiting peer states. The hard runtime bound is
enforced at the real synchronous wrapper and does not erase the credit
semantics required by those general-purpose callers.

Accounting counters describe **admission**, not bytes delivered to a peer.
`getmodeluploadinfo` now exposes `ready`, `tracked_peer_keys`,
`admitted_bytes`, `admitted_requests`, and `slot_limit`, in addition to the
existing policy and active fields. Cumulative byte and request counts are
decimal strings. They survive policy updates. There is no payment,
qualification, consensus, fork-choice, wallet, or automatic-spend change.

## 4. Lease ownership, failure and lock ordering

`ModelUploadLease::Acquire` allocates the lease and its shared ownership
control block before it acquires a slot. A memory allocation failure during
that preparation cannot orphan a reservation. The scheduler finishes
allocations in activation before changing active counters. If enqueue has
succeeded but a later admission allocation throws, the wrapper removes the
pending request and its idle keys before propagating the exception.

`NativeResponse` carries a shared lease. Copying a response shares the one
reservation; destroying a copy cannot release a reservation still held by
another response owner. A non-successful subpiece validation returns before
the local lease is transferred into the response and therefore releases its
slot immediately. A successful piece response transfers its lease to the
response. `HandlePq1Fd` keeps that response alive across the write. A
successful whole-file response keeps its lease across all verified-piece
writes. Early returns, exceptions, cancellation and failed socket writes
release ownership through the same mechanism.

The upload module uses a dedicated mutex. The existing Network02 RPC lock
may call into the upload module. The upload module never calls back into
Network02, the catalog or a network transport while holding its own lock.
Lease destruction therefore does not invert those locks. Policy updates and
admissions use the same upload mutex and observe a consistent scheduler.

The existing transfer and connection deadlines, byte verification, 64 MiB
whole-file size cap, grant verification and origin stampede guards remain in
place. This change does not introduce a new aggregate deadline for a complete
whole-file response. The existing write timeout is per write invocation;
that limitation is recorded rather than described as a new end-to-end
latency guarantee. Blocking filesystem work also remains subject to its
existing behavior.

## 5. Grants, replay and discovery compatibility

[PR #848](https://github.com/btxchain/btx/pull/848) proposes returning a
FreeGrant use after a failed request. Its comments record both an initial
landing and an explicit subsequent reversal: the maintainer rejected
changing what the grant pays for. This package does not silently restore
that policy change. A request that reaches the existing redemption check can
still spend its use before a later 429 or validation error. A retry that
requires a fresh grant must obtain one. Successful uses remain single-use;
no replay history is removed by upload peer cleanup.

The upload maps contain local resource accounting, not signed grants or
replay evidence. Erasing a key only after its last request disappears cannot
make a grant valid again. Grant issuance rate limits and redeemed-use
storage are untouched. The native regression cases obtain fresh grants for
separate attempts where required and verify the existing replay behavior
through the original authz suite at the full-build gate.

Model search and provider discovery are also not treated as disposable
upload state. Issue #998 reports that signed search records with expiry zero
can occupy the capped index indefinitely. The report and current source
also show that legitimate local model and bounty publications use expiry
zero and do not have a periodic sequence-bumping refresh. Applying a local
TTL by itself would make legitimate discovery disappear and sequence floors
would prevent readmitting the same version. This package records that
finding and leaves it as a separate publication/refresh protocol design
gate; it does not claim to have solved #998 by deleting valid discovery.

## 6. Adjacent PR and issue disposition

| Source | Source audit on `7bb07f2c` | Package disposition |
| --- | --- | --- |
| [#1395](https://github.com/btxchain/btx/pull/1395) | Four upload maps retain idle keys. | Implemented with active-state, policy and response-lifetime extensions. Do not apply the original patch again on top. |
| [#1212](https://github.com/btxchain/btx/pull/1212) | Remote-work scan still advances before an unbounded submission loop. | Integrated as a separate small patch with original contributor attribution and native component regressions. |
| [#936](https://github.com/btxchain/btx/pull/936) | The 64 MiB server cap and regression are already present. | Preserve the cap; additionally share the upload lease budget for smaller streams. |
| [#343](https://github.com/btxchain/btx/pull/343) | Idle-window pruning exists for provider exchange, grant issue and origin stampede. | Preserve it; #1395 addresses the scheduler omitted from that earlier work. |
| [#834](https://github.com/btxchain/btx/pull/834) | Search jobs have a 64-job retained-results bound and corrected completion/cancellation accounting. Comments confirm the earlier landing. | Already present; no duplicate patch. |
| [#828](https://github.com/btxchain/btx/pull/828) | Provider observations retain expiry and are pruned against the provider cache. Comments confirm the earlier landing. | Already present; no duplicate patch. |
| [#904](https://github.com/btxchain/btx/pull/904) | S3 over-limit unchunked bodies are refused, and TLS retry states at socket timeout produce errors. | The proposed fixes are already present. The PR's separate total-request/slow-drip limitation is not claimed fixed here. |
| [#876](https://github.com/btxchain/btx/pull/876) | Capability request reads have the five-second absolute request deadline. | Already present. Its noted reply-write timeout/backlog limitations remain separate. |
| [#848](https://github.com/btxchain/btx/pull/848) | Failed-use refund is absent after the maintainer's explicit reversal. | Preserve present grant semantics; no automatic reintroduction. |
| [#998](https://github.com/btxchain/btx/issues/998) | Indefinite signed search lifetime is real; automatic publication refresh is absent. | Documented protocol/liveness design gate, not a destructive retention shortcut. |

For #1212, the queue remains eight jobs and the worker count remains two.
Target-host filtering, package allowlists, owner execution policy, pause,
signature verification and the worker's final admission checks are unchanged.
A local submission can still fill the queue between the scan's check and
`Submit`; the cursor then remains before the refused item. The existing
evaluation scan's cursor-before-submit behavior and expired-work retry
behavior are not silently changed by the remote-work patch.

## 7. Executed checks and remaining gates

The following checks were executed independently in this package's Linux
environment with GCC 14.2.0:

| Check | Result and evidence scope |
| --- | --- |
| Actual production scheduler/admission tests | 11 cases pass. Includes 10,000 refused and 10,000 completed peers, shared active/waiting keys, 20,000-step legacy/fixed admission comparison, policy drain/ID preservation, lease copies and exceptions, large stream admission, key and slot boundaries, and 16,000 concurrent requests with 4,000 policy updates. |
| Mutation checks | Six source mutants compile and fail a regression assertion: retaining refused keys, retaining completed keys, resetting on policy change, releasing a lease before its response, forgetting a shared active identity, and erasing generic carried credit. Compilation failure does not count as a detected mutant. |
| Baseline reproduction | Original scheduler retains 60,016 keys with zero active work; replacing it reuses an outstanding request ID and permits a stale completion to cancel the replacement request. |
| AddressSanitizer and UndefinedBehaviorSanitizer | All 11 production cases pass with `ASAN_OPTIONS=detect_leaks=0`. The original run with LeakSanitizer enabled is retained as a failed environment attempt: LeakSanitizer reports that it cannot run under this host's ptrace environment. No LeakSanitizer pass is claimed. |
| ThreadSanitizer | All 11 production cases pass, including real concurrent admission/release/policy operations. |
| Original upload scale suite | All 13 original test bodies and 82,171 assertions pass against the production scheduler, policy, bulk controller and UniValue. Only the unused daemon fixture include and fixture registration are removed in a temporary copy. |
| Changed helper and native authz source | Syntax compilation succeeds using the configured native build flags and actual headers/dependencies. Object-compilation results performed by the integrator are recorded in the package's main verification report. |
| Remote-work security component | The actual CMake component target builds with warnings as errors. Three filtered native cases pass: skipped-ID discovery, two submissions per tick, and full-queue cursor retention. Relinking the same tests against the original service makes both new cases fail with `SEC_JOB_QUEUE_LIMIT`; the original skipped-ID case still passes. The supplied synthetic static sandbox probe is used; no real network or funds are involved. |

Four new tests in `modelnet_authz_tests` exercise the actual native request
handler: a piece response retaining its slot across response copies;
whole-file responses sharing the piece budget; an invalid subpiece returning
its slot; and `setmodeluploadpolicy` preserving a live response reservation.
These cases are included and compile, but a linked `test_btx` execution is a
remaining gate unless the package-level report records a later run.

Before release, run the linked native suites
`modelnet_upload_retention_tests`, `modelnet_upload_scale_tests`,
`modelnet_authz_tests`, `modelnet_r10_security_tests`,
`modelnet_network02_tests`, `modelnet_network02_ef_tests`,
`modelnet_network02_remain_tests`, and the relevant live retrieval functional
tests. Exercise real slow PQ1 readers, cancellation, timeout, shared
netgroups and live downward policy changes. Confirm that telemetry remains
active through blocked writes, another request is refused at the cap, and
closing the blocked sockets returns every key. Repeat the server size-cap
test and verify that stream and piece requests share capacity. These are
integration gates, not results inferred from the isolated tests.

## 8. Reproduction and merge recommendation

Run the standalone production tests without third-party Python packages:

```sh
python3 contrib/modelnet/test_upload_retention.py --mutations --json upload-retention.json
python3 contrib/modelnet/test_upload_retention.py --sanitize thread --json upload-retention-tsan.json
python3 contrib/modelnet/test_upload_retention.py --sanitize address --json upload-retention-asan.json
```

On a host with LeakSanitizer's ptrace limitation, record that limitation and
rerun address/undefined checks with `ASAN_OPTIONS=detect_leaks=0`; keep both
logs. To reproduce the original defect, add `--baseline-root` pointing to a
clean checkout of the pinned base. The probe instruments only a key-count
accessor in a temporary header.

The original scale tests need Boost headers. A nonstandard installation can
be supplied explicitly:

```sh
python3 contrib/modelnet/test_upload_scale_isolated.py --boost-include /path/to/include --json upload-scale.json
```

Use `--config-include /path/to/build/src` if the build's configured headers
are required by the platform. The runner creates its fixture-adapted copy in
a temporary directory and records the source hashes and exact substitutions.

For the independently linked security component, use the reproducible runner
with its existing CMake project and synthetic probe:

```sh
python3 contrib/modelnet/test_remote_work_scan.py --build-dir build/security --json security-queue.json
```

The optional `--baseline-root /path/to/clean/990` argument substitutes only the
original `service.cpp` in a copied overlay and requires the two new regressions
to fail for the demonstrated queue-limit reason. Use `--cmake`, `--ninja`,
`--sqlite-include`, and `--sqlite-library` for nonstandard development tools.
The equivalent unwrapped build and test commands are:

```sh
cmake -S test/util/model_security -B build/security -DCMAKE_BUILD_TYPE=Debug
cmake --build build/security --target security-tests security-probe -j2
build/security/security-tests build/security/security-probe build/security/queue-results/summary.json mesh-remote-work-scan
```

SQLite development files are required. The two new queue-saturation cases
use the Linux static sandbox probe. The test program takes the probe path,
report path, and optional test-name filter in that order.

**Merge recommendation:** accept the resource-retention direction of #1395
and integrate this expanded patch set against the exact pinned base after
review of the changed runtime surface and execution of the outstanding
native gates. Keep #1212 as a separate commit. Preserve generic DRR credit,
FreeGrant policy, valid discovery and consensus. Do not apply both the
upstream #1395 patch and this implementation independently: they cover the
same release sites, and the runtime wrapper has moved into its own compiled
module. A complete build must include that new CMake source and rebuild
callers of `NativeResponse`; it is not a binary-compatible object replacement.

No remote branch, PR, comment, release or production process was changed by
this audit and implementation.
