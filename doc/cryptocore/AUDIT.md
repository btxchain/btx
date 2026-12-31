# BTX CryptoCore package 2 — integration audit and handoff

This source tree is 0.34.20. The shipped release is v0.34.19.
**Baseline:** BTX 0.34.18, PR #990, commit
`6baa4fdd1493fcebb4b835882c20a92fc576871f`.

**Decision:** the cumulative source is ready for controlled integration and
target-environment acceptance. The eight source/application findings have
implemented resolutions and executable regressions. This is not unconditional
production qualification: three required native host-dependent gates, the
branch's complete platform/history release campaign, and actual deployment or
hardware qualification remain explicitly distinguished from the tests executed.

The current PR head was rechecked through read-only repository metadata and
still matches the pinned baseline. No source was pushed, merged or deployed.
The package can be applied to that pristine baseline or to the exact first
package's source images; it contains the complete cumulative overlay, not only
the incremental fragments. The full contents and hashes are in `MANIFEST.json`,
`changes.json` and `evidence/source-package-counts.json`.

## A01–A08 resolution

| Finding | Delivered implementation | Acceptance result / exact boundary |
|---|---|---|
| A01 ModelNet runtime | Daemon option and supervisor forwarding; selection before helper workers; default provider-bound contexts; enrolled certificate/key loading; network/exporter binding; per-I/O revocation/qualification; real native BTXENC3 release paths | 122 production-entrypoint component checks and actual-provider artifact tests pass. Two-helper and separate-UID approved-wrapper gates are implemented but blocked by this host. |
| A02 Private financial routing | Private router is attached to the existing Engine dispatcher and response path; versioned native financial identity signing; reconnect/stable operation IDs; route classification; migration preflight and explicit offline recovery | Native routing/configuration/identity and full application suites pass. The whole daemon proves protected-service outage cannot expose financial traffic through a public fallback. Direct private sessions are the implemented route; a general relay primitive is separately classified. |
| A03 Deployment permissions | Distinct policy/gateway users; explicitly accepted policy-owned directory; restricted GID; inode checks before/after connect; actual peer credentials; aligned units/paths and UID renderer | Source and policy tests pass. The real distinct-user named-socket gate requires the target Linux executor; no check was removed or roles collapsed to root. |
| A04 Wallet/storage integration | Actual ModelNet writer/reader and converter; native CCrypter/wallet hooks; BTXAUTH2 plus PBKDF2-HMAC-SHA512; explicit copy-to-new-wallet migration and native reload; historical readers and source retention | Native wallet functional test passes, including exact unusual passwords, identity preservation, signing, password rotation, tamper rejection and relocking. Native derivation/key bytes are preserved; old key generation is not reclassified as qualified. |
| A05 Restart revocation | Shared persistent epoch/hash checkpoint plus independently administered authority record; Python publication from signed credentials/revocations; current policy recheck; authorized gateway key rotation | Native checkpoint/rotation and authenticated publication tests pass. Restoring only old snapshots/service state cannot revive a revoked key. Independent backup/rollback domains are required; simultaneous rollback of every administrative trust anchor is outside the filesystem guarantee. |
| A06 Custody independence | Explicit distinct endpoints, pinned stable IDs and process IDs; private-key-disabled wallets; exact wallet-scoped RPC; BCP metadata/algorithm binding; independent prevout/digest/finalization/mempool checks | Full funded workflow passes against three real daemons. Coordinator does not broadcast; test explicitly broadcasts and confirms only on isolated regtest. Physical-HSM/approved custody runs require their genuine installation evidence. |
| A07 Build qualification | Actual ELF/application/libcrypto/libssl identity; distinct inode roles; signed immutable payload and fixed entrypoints; final-descriptor execution; accepted release and named services/key origin; noncircular provider policy | Actual-provider build/policy/service negative matrices pass, as do root-namespace launcher/race tests and C++/Python digest vectors. Test records are synthetic enforcement fixtures, not issued deployment qualification. |
| A08 Public/platform isolation | CryptoCore defaults off; Linux service gate; public runtime independent of protected service availability | Complete enabled Linux and public-off builds with ModelNet off and on pass; public daemon starts/stops with networking disabled. Public helper rejects unavailable approved services. Actual Windows/macOS release jobs were not run here. |

The complete original C01–C12 matrix is retained in `docs/requirements.md`.
`COORDINATION.md` provides six parallel worker lanes, interface ownership,
commit sequence and completion evidence for the integration lead.

## What was actually built and run

The complete original source archive was verified, then the pristine and
integrated daemons were built with the wallet and normal ZeroMQ support. The
candidate also builds the ModelNet helper/tool, native CryptoCore bridge/gateway
and all dedicated tests. Two separate public configurations with CryptoCore off
were built from the final source, first with ModelNet off and then in a fresh
ModelNet-on build. Both daemons successfully started, answered RPCs and stopped
on empty isolated regtests. The public ModelNet helper executes without the
approved runtime and rejects an explicit approved-service selection. Its smoke
test does not claim a public PQ1 network exchange.

The whole-integration runner's status is intentionally
`PASS_WITH_ENVIRONMENT_GATES`. It does not convert skipped tests into success.
The report captures exact commands, deadlines, logs, source provenance and
executable hashes. The principal observed results are:

| Executed check | Result |
|---|---|
| Required native CTest registration | 17 present; 14 pass; 3 explicit host/fixture skips |
| Complete CryptoCore Python suite | 125 run; 117 pass and 8 skips under ordinary UID |
| Same suite in isolated root namespace | 124 pass; only the prohibited named Unix listener remains skipped |
| Complete SwapNet Python suite | 929 pass; 1 pre-existing SQLite log-hook environment skip |
| Native wallet conversion | Pass |
| Funded three-daemon external custody | Pass |
| BCP/SLH historical/current height boundary | Pass |
| Protected-service outage and restart | Pass |
| Mixed pristine/integrated chain, UTXO, reorg and full reindex | Pass on strict toy Profile-1 regtest |
| Actual FIPS-provider primitive operations | 30 checks pass |
| Actual provider integrity/self-test failure matrix | 10 cases pass |
| Actual standard/high TLS and encrypted-envelope suites | 34 checks each pass |
| Actual approved-provider/native signature differential | 28 checks pass |
| Actual-provider build/policy/service enforcement | 34 cases pass with synthetic records |
| Actual-provider v2 key-lifecycle enforcement | 19 cases pass with synthetic records |
| Native ModelNet storage using actual approved provider | 10 checks pass |
| Actual primitive benchmark | 17 rows; no production capacity claim |

These are separate kinds of evidence. Mock signatures in control-flow tests are
not called PQ interoperability. Native PUBLIC_TEST operations are not called
approved deployments. Actual module indicators and synthetic installation-record
tests are not called laboratory qualification. Every detailed result retains
its mode and limitations.

## Additional audit findings corrected in this package

The implementation was revised in response to concrete test/review findings:

1. **Native custody metadata and labels.** A funded watch-only path lacked
   canonical signer metadata, and Python provider names differed from native
   BCP labels. Metadata recovery is now limited to the exact canonical checked
   single-signature leaf; explicit label translation preserves transaction bytes.
2. **Failed native wallet unlock.** Authentication failure while loading a
   protected seed could leave the wallet's master key in memory. The unlock RPC
   now relocks on every failed completion; the real daemon corruption test proves it.
3. **Storage version honesty and mutable input.** New container headers name KWP
   correctly; the authenticated old reader preserves the first version's actual
   operation. Plaintext release now follows full authentication of a private
   ciphertext snapshot, closing source mutation between verification passes.
4. **Release hash cycle.** A provider manifest could not hash a claim that hashed
   its accepted release while that release hashed the full manifest. Version 2
   uses the explicit provider-policy projection, excluding only the claim's own
   top-level digest. Every other policy field remains bound and tested.
5. **Build ambiguity and executable replacement.** Three build roles now require
   distinct native mapped objects. Launch verifies and executes the same final
   opened descriptor. A changed pathname cannot inherit an earlier verification.
6. **Authorized gateway rotation.** A newer snapshot previously retained the
   old expected key. The gateway now selects the unique current credential in
   its fixed scope, accepts authenticated greater versions and rejects same-version
   substitution, rollback or continuing old sessions.
7. **BCP height coverage.** The previous tests did not prove the local SLH
   completeness change at activation. The new funded native height test covers
   both encodings, opposite mempool decisions, rollback, corruption and confirmation.
8. **Cumulative installation assurance.** The scope verifier now authenticates
   the inventory before using it. Cross-inventory checks require every unchanged
   baseline file and every first-package source image; an omitted first-package
   file cannot silently produce different pristine and incremental installs.
9. **Acceptance artifact hygiene.** The final archive scan found a successful
   height-boundary test retaining disposable regtest databases alongside its
   evidence. The test now writes its nonsecret report outside its node directory;
   the runner requires successful functional tests to remove their runtime data.
   Temporary wallets and chain databases are excluded from the source archive.

The source installer/patch acceptance additionally checks pristine and
first-package application, idempotency, interrupted roll-forward, reverse/forward
patch equivalence, preserved original source, altered preimages, protected-file
tampering, changed links/hardlinks and a tampered empty scope inventory. Its
machine record is `evidence/package-application-audit.json`.

## Consensus, mining and recovery outcome

There is no intentional consensus change. The original monetary verifier,
transaction/block encodings, seed derivation, activation heights, mining/proof
code, issuance and supply rules remain byte-preserved. Approved-service health
cannot become a condition of block validity.

The mixed-node test ran actual pristine and candidate binaries, mined from both,
compared chain/UTXO state at three points, obtained matching invalid-block
decisions, reorganized and fully reindexed both. A protected-service outage did
not stop monetary validation. This provides concrete runtime compatibility
evidence for that isolated corpus. It is not the mainnet-history or production
accelerator ExactReplay campaign still required by the branch's release process.

The new BCP/SLH test is particularly relevant. Both signature versions can be
locally complete packages for historical recovery. At tip 108 only the legacy
signature is accepted for the next block; at tip 109 only the standardized
signature is accepted with the test's height-110 activation. Rollback restores
the old rule. Local completeness therefore does not bypass active monetary
validation. The package never changes the real network's activation height.

Existing wallets, addresses and seeds keep their current behavior unless an
operator explicitly chooses the new protection/migration path. That migration
copies authenticated secret bytes into a new wallet and preserves the original;
it neither rotates coins nor invents a new recovery derivation. Qualified new
treasury keys are an external custody lifecycle using ordinary independently
authorized native transactions.

## What adding the code to PR #990 enables

The branch gains connected optional cryptographic services rather than only
unused helper APIs. An explicitly provisioned installation can use enrolled PQ
ModelNet, native AES-GCM artifacts, private application routing/identity,
independent custody, authenticated wallet protection, durable revocation and
release/build-bound evidence through common provider services.

Adding source does not migrate existing databases, activate private endpoints,
install a FIPS module, issue credentials, qualify an HSM or make every public
BTX communication approved. Public operation stays available. Selected protected
operations require their actual configuration, authenticated identities, key
origin and deployment records; otherwise they fail closed.

Default strict private settlement permits native BTX only. Existing SwapNet
exchanges require two different assets, so that policy rejects their foreign
legs. Explicit compatibility permits selected external routes with a visible
quantum-vulnerable classification; the stronger profile refuses that downgrade.
The package does not add a native-to-native exchange protocol.

## Gates that must remain explicit

| Gate | Why it remains / how to close it |
|---|---|
| Real policy socket with separate service accounts | This host denies named AF_UNIX listeners. Execute the supplied UID/GID/inode/peer-credential test on an isolated target Linux system. |
| Two real ModelNet helpers | Their local RPC Unix listeners cannot start here. Execute the supplied transfer/release/unlock process test on the target runner. |
| Combined approved ModelNet runtime under independent UIDs | The one-UID namespace cannot create the actual authority/service separation. Run the compiled approved wrapper with exact provider/library fixtures and distinct mapped identities. |
| Windows/macOS and complete branch release matrix | Actual platform executors, historical corpus and production matrix/accelerator environment were not present. Retain existing PR gates and run them on the final integrated commit. |
| Production cryptographic deployment | Supply independently reviewed exact module/environment/application/library/service/key-origin evidence and resolve the pure-PQ TLS construction under the applicable security policy. |
| Physical HSM | Select the actual vendor/device/firmware/provider and exercise its approved PQ services, faults and independent verification. Software policy tests cannot establish it. |
| Production load and independent review | Run realistic approved-profile workloads and the required laboratory/security review against the immutable release. |

The module-validation reference remains NIST certificate #5586, with the exact
OpenSSL FIPS Provider version and permitted configuration defined by the official
certificate/security policy and vendor publication. Loading that module does
not grant the containing application its own certificate. Primary references are
in `docs/standards-research.md`; the source design enforces explicit approved
selection and per-operation indicators as documented by OpenSSL.

## Integration sequence

Use the cumulative installer or the ordered patches, verify all preimages,
review the six continuation changesets, then run the finite acceptance command
against an independent pristine baseline. Complete the remaining target gates
with `--strict`, attach exact build/source/test evidence to the reviewed commit,
and use the team's normal authorization to propose integration into PR #990.
No package script performs that remote action.

The final artifact was checked for the requested naming restrictions, complete
source/spec/schema inclusion, checksum integrity and accidental runtime/private
material. It contains source, tests, nonsecret examples and evidence; it does
not contain a provider binary, production private key or fabricated operational
qualification.
