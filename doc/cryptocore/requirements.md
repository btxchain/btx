# Cumulative requirements and integration acceptance

## Baseline and meaning of completion

This source tree is 0.34.20. The shipped release is v0.34.19.
This matrix covers the complete CryptoCore package for BTX 0.34.18 PR #990 at
`6baa4fdd1493fcebb4b835882c20a92fc576871f`. It retains the original C01–C12
requirements and records the implementation response to audit findings A01–A08.
The source overlay includes both packages' code and the follow-up corrections.
An installer accepting the branch name alone is insufficient: source preimages,
protected-file scope and the resulting build must match the recorded evidence.

**Implementation addressed** means the source contains the production path,
rejection behavior, schemas and executable acceptance mechanism. It does not
mean every target platform, operating environment, physical device or historical
chain corpus was available in this execution session. The final `AUDIT.md`,
`evidence/verification.json` and underlying logs govern the reported execution
status. Component evidence must retain its fixture mode and scope.

The package supports controlled integration work. Merge/release acceptance is
conditional on the applicable gates below. Deployment qualification is a
separate decision based on exact installation evidence. No statement in this
matrix grants the containing application a CMVP certificate or declares every
BTX operation an approved cryptographic service.

## Original workstreams: C01–C12

| ID | Required outcome | Cumulative implementation | Acceptance boundary |
|---|---|---|---|
| **C01 — Cryptographic inventory** | Identify algorithms, implementations, dependencies, key roles and trust boundaries | Source inventory tooling, pinned baseline/source manifests, provider evidence, build/library identity and component contracts describe public and optional paths. Ordinary peer transport, native verification, specialized privacy mechanisms, external chains and compatibility edges remain separately classified. | Regenerate inventory on the integrated source and final linked binaries. Include dynamically loaded signer/provider modules and deployment-specific libraries. A text scan is not an independent proof of cryptographic soundness. |
| **C02 — Validated provider** | Controlled initialization, integrity, self-tests, approved service selection and no silent fallback | Isolated OpenSSL context; explicit module/configuration pins; trusted filesystem loading; approved property selection; latched failures; per-operation indicators; version-2 application/build/release/service qualification. | Run authentic-provider positive and negative matrices. Record actual module, configuration, library, executable, operating environment and named services. Synthetic records test enforcement and are never production qualification. |
| **C03 — PQ1 hardening** | Explicit production selection, enrolled identity, current revocation, exact negotiation and downgrade resistance | ModelNet helper startup selects the shared runtime before default contexts. Enrolled mutual TLS, endpoint/organization/service/application binding, exporter proof and authorization on reads/writes replace implicit first-use trust for the selected profile. Public PQ1 is retained independently. | Native runtime and actual cryptographic component tests execute. The required two-real-helper transfer/release/unlock test remains blocked on this host by named AF_UNIX creation and must run on the target executor. Pure-PQ TLS construction qualification is additional evidence. |
| **C04 — Private financial transport** | A functioning alternative dispatcher, confidential authenticated delivery, durable operation identity and authorized recovery | Native `PrivateRouter` feeds the existing SwapNet Engine and responses. Current qualified identity signatures, direct endpoint binding, explicit private profile, reconnect and the existing durable journal are invoked in production. Startup preflight/offline recovery protect historical obligations. `BTXPM1` remains a reusable recipient-encryption primitive. | Execute real TLS routing/identity/rotation/rollback tests and application lifecycle/replay tests. Financial ledger doubles are labeled. No integrated application-relay confidentiality claim is inferred from the separate primitive; the implemented private route is direct. |
| **C05 — Native signatures** | Qualified signing compatible with exact existing monetary and message semantics | Provider/native differential tests, canonical raw-key imports/exports, BCP/1 digest byte-order handling, algorithm-name translation and independent native finalization. The authoritative consensus verifier and historical SLH rules remain unchanged. Private application signatures have an explicit separate format. | Test valid/invalid vectors, contexts, encodings and historical SLH boundaries; run the funded native custody lifecycle and mandatory consensus comparison. A different off-chain signing profile cannot change accepted monetary witnesses. |
| **C06 — Wallet, storage and key lifecycle** | Approved entropy/protection services, explicit provenance and authenticated migrations preserving recovery | Purpose/context-bound encrypted vault, key lifecycle controls, native ModelNet `BTXENC3`, native wallet `BTXAUTH2`/PBKDF2 protection and offline database conversion, generic authenticated container/KWP migration, bounded exclusive outputs and retained source recovery. | Test exact source preservation, actual native reload/unlock, address/descriptor/seed identity, wrong password, corruption, interruption and no-overwrite behavior. Legacy origin stays legacy. Wallet protection does not qualify unchanged native wallet generation/signing; qualified custody keys use a separate lifecycle. |
| **C07 — External custody** | Operational external signing with independent transaction review and qualified device boundaries | Two distinct watch-only nodes, exact RPC scopes, finite approvals, key allowlists, independent digest/input/signature checks, durable idempotency, native finalization and mempool review. External signer adapter verifies device/service qualification and returned signatures without software fallback. | The actual funded three-daemon regtest lifecycle has executed. Approved-mode custody requires genuine deployment evidence. Physical HSM firmware, driver, token and PQ approved-service qualification remain unexecuted external gates. A classical-only HSM certificate does not qualify its PQ service. |
| **C08 — APIs, SDK and CLI** | Same authorization policy at every financially consequential entry point | Typed PQ gateway, bounded authenticated local IPC, Python SDK/remote client, CLI and management interfaces. Native RPC accounts are narrowly wallet scoped. Separate user credentials and actual peer credentials determine authority; caller JSON cannot select an arbitrary privileged principal. | Run common policy, concurrency, replay, native-bridge and API tests. The real separate-UID socket test requires an appropriate isolated executor and is outstanding here. No unrestricted public wallet RPC or ordinary browser-TLS equivalence is introduced. |
| **C09 — Evidence** | Portable signed records, batches, historical verification and renewal | Signed receipts, durable hash chains, inclusion proofs, explicit historical key evaluation, renewal/checkpoint contracts and receipt-only native/private historical signature verification. Live authorization remains a separate predicate. | Test tampering, sequence omission, duplicate operations, receipt/quote/bilateral signatures, archived enrollment proofs and revocation. External timestamp/monotonic witness and long-term retention evidence must be supplied by the deployment; signer timestamps do not prove historical existence. |
| **C10 — Stronger profiles** | Explicit ML-KEM-1024/ML-DSA-87 services without redefining public profiles | Separately versioned stronger TLS profile and private financial identity selection, AES-256 and approved SHA-384/512 services. Live high-profile identity downgrades and external compatibility are rejected. | Execute actual parameter/profile tests and qualify the exact service construction. Existing native coins and canonical SHA-256 identifiers remain unchanged. No complete-system CNSA 2.0 or government-approval claim follows from these parameter sets. |
| **C11 — External integrations** | Enforced classification and rejection of unqualified routes/edges | Policy route classifications, private settlement allowlists and explicit BTC/LTC/EVM compatibility. Browser, conventional HTTPS/OAuth, external bank and unsupported rail boundaries remain separate. Public SwapNet compatibility is preserved. | Default strict private commitments reject foreign routes. Explicit compatibility reports classical external authorization and cannot be selected by high mode. Test the actual caller decisions; changing a label cannot qualify an external system. |
| **C12 — Independent validation and release** | Reproducible integration, adversarial tests, signed updates and honest qualification evidence | Exact preimage installer, protected-source checks, native/Python/functional suites, finite acceptance runner, signed release/entrypoint verification, monotonic acceptance, provider-policy/build binding and measured service benchmarks. | Run every required gate for the final commit. OS-blocked tests, public Windows/macOS builds, historical-mainnet replay, production accelerator/load campaigns, independent review, laboratory and physical-device qualification remain distinct recorded tasks. Missing evidence is never converted into a pass. |

### Native-only settlement is an intentional restriction

The default private policy allows only `btx:<exact-genesis>:0:native` for new
commitments. Existing SwapNet exchanges require two different assets. They
therefore cannot execute a foreign-chain exchange under that default policy.
The package supplies no replacement native-to-native transfer protocol.

An operator can choose `COMPATIBILITY` and list complete foreign asset
identifiers. Those routes remain `QUANTUM_VULNERABLE_EXTERNAL`; the private
channel protects communication, while external settlement retains its own
cryptography. High mode refuses compatibility. Previously authorized recovery
is not removed merely because a new policy excludes the original asset.

## Audit findings: A01–A08

| Finding | Implemented resolution | Concrete closure evidence and remaining gate |
|---|---|---|
| **A01 — Production ModelNet provider selection** | Native daemon option, supervisor forwarding, initialization before worker/context creation, shared provider-bound context, enrolled certificate/key loading, exporter binding and per-I/O checks. Failure cannot select public fallback. Native encrypted release paths use the selected storage service. | Run `cryptocore_modelnet_runtime_tests` and the authentic approved-storage matrix. Run `cryptocore_modelnet_process` on a host supporting the helper's Unix listener. The latter gate was not executed successfully on this host. Preserve public/no-manifest interoperability. |
| **A02 — Private SwapNet routing** | Native transport is attached to the existing Engine dispatcher and response callback. Current financial identity signing is invoked by `NativeIdentity`. Direct endpoint/identity policy, reconnect, durable journal identity, strict routes, historical receipt review and migration/recovery are integrated. | Native router, manifest/rotation/restart and ML-DSA identity tests execute. The complete application suite includes negotiation/recovery/replay and route decisions. The actual whole-daemon optional-service failure test executes. Test fixtures remain distinguished from native funded settlement and deployment qualification. |
| **A03 — Separate-user deployment permissions** | Gateway directory checks admit the explicitly configured policy UID; final directory/socket UID/GID and actual connected credentials remain strict. Restricted group, sysusers/tmpfiles paths, service units and UID renderer agree. | Run native socket framing/dispatcher tests and configuration checks. `cryptocore_policy_socket_tests` must run with real distinct identities and named sockets on an isolated supported runner. Its host-related exit 77 is an outstanding gate. Do not remove checks or run both roles as root to satisfy it. |
| **A04 — Native storage and wallet integration** | Production ModelNet read/write binding, versioned artifact conversion, native `CCrypter`/wallet integration, PBKDF2/AES-GCM protection and an actual offline wallet-database migrator. New formats have explicit readers; seeds and native derivation are preserved. | Run actual native artifact functions/utilities and `wallet_cryptocore_protection.py`. Require unchanged source bytes, successful native reopening, exact identity/descriptor preservation and failure without partial publication. Legacy/custom cryptography remains inventoried; rewrapping is not provenance promotion. |
| **A05 — Restart-safe revocation** | Shared `EnrollmentCheckpoint` persists epoch/hash and checks an independent authority record. The Python authority publishes authenticated bounded snapshots from signed credentials/revocations and retains export history. Policy dispatch rechecks current authority. | Test old snapshot after restart, same-epoch equivocation, old service-state restore, authority mismatch, interrupted publication, live revocation and bounded export. A genuine independent backup/rollback domain must be provisioned. Simultaneous rollback of all administrator-controlled anchors is outside the software guarantee. |
| **A06 — Custody independence** | Distinct explicit endpoints, pinned stable node IDs and process-instance IDs; actual private-key-disabled wallets; exact wallet RPC restrictions; native BCP metadata/algorithm binding and independent verification. Coordinator broadcast remains absent. | `feature_cryptocore_custody.py` has executed against three real local daemons with a funded P2MR lifecycle, alias rejection, signature/finalization review, exact retry and explicit isolated confirmation. Repeat against the final binary; approved and physical-device runs need their genuine separate evidence. |
| **A07 — Build and release qualification binding** | Exact running application/mapped-library identity, distinct ELF objects, approved operation scopes, provenance, authenticated accepted release and noncircular provider-policy projection. Descriptor-based launch and signed fixed entrypoints prevent unreviewed binary/script substitution. | Actual-provider negative tests reject changed applications/libraries, altered acceptance/policy, expiry and missing scopes. Test final-descriptor replacement, counter rollback/equivocation and C++/Python policy-vector agreement. Provision an independently authenticated bootstrap and final installation qualification; a candidate cannot issue its own trust. |
| **A08 — Public build/platform isolation** | `BTX_WITH_CRYPTOCORE` stays on by default. The public provider (`Mode::PublicTest`) is active in-process on Linux x86_64, Linux x86_64 CUDA 13 (the same sources), macOS arm64, and Windows. `BTX_CRYPTOCORE_PLATFORM_SERVICES` defaults `ON` on Linux, Darwin, and Windows. The configure-time fatal error for non-Linux is gone. Approved executable binding captures the running process on Linux, macOS, and Windows. Public startup does not call it. Ordinary wallet encryption stays derivation method 0. Method 2 is available on those platforms. Approved mode and the private gateway still require an explicit manifest or config. A missing private config does not stop monetary validation. `production_qualified` stays false. `automatic_spend_atoms` stays `"0"`. Consensus is unchanged. Private-service absence or failure does not stop the monetary daemon. Existing public networking and recovery paths retain ordinary operation. | Build the default-on configuration and one explicit `-DBTX_WITH_CRYPTOCORE=OFF` compatibility configuration. Execute the optional-service daemon test. Public Windows and macOS build/test jobs were not run in this environment and remain separate required platform gates. Unsupported approved platform loaders must fail closed. |

## Release gate sequence

### G1 — Source and package integrity

Verify the ZIP's separately supplied digest and every manifest entry. The
installer must recognize the exact pristine baseline, first-package preimage or
already installed final image; it must reject unexpected modifications. Apply
the cumulative overlay or the appropriate ordered patch sequence, once. Verify
protected consensus/mining/derivation files and inspect every allowed exception.
Validate all schemas and every configuration example, including entrypoint,
launch, deployment-accept, ModelNet and private SwapNet documents. Schema validity
is not runtime qualification: placeholder hashes and credentials remain unusable.

### G2 — Build and dependency boundaries

Build the native daemon, CLI, wallet tool, model helper and CryptoCore
executables with the recorded dependency/toolchain configuration. The default
build keeps `BTX_WITH_CRYPTOCORE` `ON`. The public provider (`Mode::PublicTest`)
is active in-process on Linux x86_64, Linux x86_64 CUDA 13 (the same sources),
macOS arm64, and Windows. Ordinary wallet encryption stays derivation method 0.
Method 2 is available on those platforms. Approved mode and the private gateway
still require an explicit manifest or config. A missing private config does not
stop monetary validation. `production_qualified` stays false.
`automatic_spend_atoms` stays `"0"`. Consensus is unchanged.
`BTX_CRYPTOCORE_PLATFORM_SERVICES` defaults `ON` on Linux, Darwin, and Windows.
The configure-time fatal error for non-Linux is gone. Approved executable binding captures the running process on Linux, macOS, and Windows. Public startup does not call it. An explicit `-DBTX_WITH_CRYPTOCORE=OFF` build remains
the compatibility check. An unrelated public target does not gain a required
provider. Retain the baseline platform toolchain requirements, plus OpenSSL 3.5
where CryptoCore is compiled. Record actual binaries and loaded library
identities, not only CMake success. A failed build cannot reuse stale binaries as successful acceptance.

### G3 — Cryptographic enforcement

Use the authentic selected provider and supported integrity configuration.
Positive operations must pass the required self-tests/approved indicators.
Modified or missing modules/configuration, unapproved requests, failed
self-tests, wrong key purposes/origins and missing qualified services must fail
before protected operations or state mutation. TLS must reject classical-only
peers, wrong parameters, unknown organizations, endpoint/network/profile
mismatches, expired/revoked credentials and unauthorized rotations. Approved
TLS construction is separately qualified; approved primitives alone are not
that qualification.

### G4 — Actual application integration and recovery

Run production caller tests, not only reusable library tests. ModelNet must
transfer an actual artifact and create/authenticate a new encrypted release
between real helpers. Private SwapNet must use its real dispatcher and identity
callbacks; public queues cannot become a financial fallback. Verify durable
operation identity through disconnection/restart and rejection of replayed
financial authority. Legacy journal preflight must preserve exact old terms,
and offline recovery must remain locked against new commitments.

Exercise native wallet conversion through the compiled migrator and daemon,
including unusual exact password bytes, wrong-password/corruption failure,
source preservation and native identity equivalence. Execute funded custody
with actual distinct watch-only nodes and narrowly scoped accounts. Verify that
returning a signed result does not broadcast it. Physical signing is tested
separately with the real qualified device.

### G5 — Deployment identity and restart protection

Run the actual separate-user IPC listener/client test, including a forged socket
inode whose owning process has the wrong credentials. Verify runtime paths,
units and allocated service accounts. Test revocation with stale snapshots and
service backups, restart, authority publication interruption and missing state.
Keep the independent checkpoint outside the service restore domain.

Test replaced executables, libraries, interpreters, scripts, provider policies
and accepted-release records. The launcher must use the authenticated opened
executable descriptor and reviewed fixed entrypoint. Preserve monotonic release
and authority state. Mutable `current` links, unreviewed application imports and
replacing every trust anchor are not qualified deployment patterns.

### G6 — Monetary equivalence and public interoperability

Run pristine and candidate binaries with identical fixtures. Compare accepted
and rejected blocks/transactions, chain tips and UTXO state; test mixed-version
peers, reorganizations, restart and reindex. Preserve original native signature
and historical SLH semantics, mining computation, issuance and activation
heights. The supplied toy Profile-1 strict ExactReplay regtest is a finite
software regression. Historical-mainnet replay and production accelerator
acceptance require the real corpus and hardware and remain separate gates.

### G7 — Qualified deployment and release decision

After software gates pass, bind the actual immutable payload and provider-policy
digest into a threshold-signed version-2 release. Accept it through an existing
independently authenticated bootstrap, then issue the reviewed per-service
qualification record and additional TLS/device records. Generate or explicitly
qualify keys under the correct purpose and scope. Measure throughput with the
actual intended profile and deployment topology; component microbenchmarks do
not establish a fleet SLA.

Use `--strict` on the acceptance runner for the release decision. A required
skip, missing provenance or unsupported OS facility must produce an outstanding
or failed gate, not a passing label. Source integration can proceed with those
gates recorded; production qualification cannot be inferred from that decision.

## Explicitly unexecuted or externally supplied requirements

The current execution evidence does **not** establish:

- Successful two-real-helper ModelNet process acceptance on this host; the
  required named AF_UNIX listener was prohibited. The native component path is
  tested separately, and the process harness remains supplied for another host.
- Successful real separate-UID policy-socket acceptance on this restricted host.
  A supported isolated Linux runner must execute the supplied test.
- Public Windows/macOS build and runtime acceptance. Linux compilation cannot
  stand in for those platform jobs.
- Physical HSM firmware/driver/token qualification or its approved PQ service.
- An independently approved production operating environment, real installation
  qualification ceremony, accredited laboratory review or a product certificate.
- Historical-mainnet ExactReplay, the production Profile-1 hardware campaign,
  fleet-scale performance, external timestamp/witness availability, or the
  cryptographic security of an external bank/browser/foreign-chain endpoint.

These limitations are concrete acceptance requirements, not omitted runtime
bindings. Keep them separate from passed software tests in the PR evidence.
All original obligations remain covered by this matrix; an unavailable physical
or institutional input must not be fabricated or replaced with a test fixture.

## Where to find the contracts and evidence

Read [architecture](architecture.md), [ModelNet integration](modelnet-integration.md),
[private financial integration](swapnet-private-integration.md),
[custody/deployment](custody-deployment-and-revocation.md),
[wallet protection](wallet-protection.md),
[historical receipt review](historical-receipt-verification.md), and
[release/build binding](release-and-build-binding.md) for exact interfaces and
formats. [Whole-integration acceptance](whole-integration-acceptance.md) defines
the runner, required tests, dependency inputs and result labels.

The workstream reports under `evidence/` retain actual command results and test
boundaries. The final coordinator report must bind those results to the exact
integrated commit and binaries, record every skip/blocker, and attach the final
ZIP digest. Later source changes invalidate the affected build/evidence and
require the corresponding finite checks again.
