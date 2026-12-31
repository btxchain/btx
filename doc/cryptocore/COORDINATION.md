# Integration coordination — Grok 4.7 Extra High and parallel Cursor workers

## Objective and baseline

This source tree is 0.34.20. The shipped release is v0.34.19.
Integrate the supplied cumulative implementation into a branch derived from
PR #990 at `6baa4fdd1493fcebb4b835882c20a92fc576871f`, preserving all monetary
semantics. This package supersedes package 1's application-binding and deployment
instructions. Use the working implementations and tests provided here; the
remaining work is checkout-specific integration and execution of target gates.

The original package's ZIP SHA-256 was
`dec52ed12806b7eaebd86ac25d205bd3fa47d12115dc9b8572e29d01ff1b4d59`.
Its exact source images remain recognized by this installer. An unrelated
descendant of the PR does not qualify merely because its branch name matches.

Read the checkout's `AGENTS.md`. Preserve its separation of monetary, model and
hosted authority; preserve explicit prepare/approve/sign/broadcast boundaries.
The supplied tests use isolated regtest funds and test-owned processes. They are
not authorization to operate a real treasury, publish a release or alter a
production service.

## Lead worker

The lead owns source application, shared schemas, CMake, release-policy interfaces,
commit ordering and the final evidence record. Create an integration worktree,
run the package verifier and preflight, apply the cumulative overlay once, then
create separate worktrees for the workers. Do not ask each worker to apply the
same overlay independently onto a moving shared branch.

Use `changes.json` and numbered patches as the review map. First-package branches
need only the continuation patches if using patch-based integration; pristine
branches need the full series. The hash-verified installer handles either state.
Keep each lane's edits separate and integrate reviewed commits in order.

## Parallel assignments

| Worker | Ownership | Required completion evidence |
|---|---|---|
| 1 — provider/build | `src/cryptocore/provider.cpp`, build identity, common service headers, dependency configuration | Actual approved provider matrices; no fallback; public provider (`Mode::PublicTest`) active in-process by default; approved mode stays on an explicit manifest; exact binary/library hashes |
| 2 — ModelNet | `src/modelnet/`, `src/modeld.cpp`, ModelNet crypto tool and runtime tests | Real two-helper transfer on a host permitting Unix sockets; enrollment/revocation; native BTXENC3 conversion and release lifecycle |
| 3 — private application | `src/swapnet/`, `contrib/swapnet/` | Actual dispatcher routing, current identity signing, historical receipt review, strict route policy, migration preflight, reconnect/recovery |
| 4 — custody/wallet | `src/wallet/`, custody RPC, Python custody/node adapters | Funded isolated regtest lifecycle; genuine distinct node identity; watch-only restrictions; wallet migration/rotation/corruption and byte-order regressions |
| 5 — policy/deployment | Python identity/policy/IPC/release, enrollment checkpoints, units and provisioning | Real separate-user socket test; restored old revocation state rejected; signed entrypoint and provider-policy binding |
| 6 — independent acceptance | Tests, baseline/source evidence, schemas, package manifest and final audit | Full baseline/candidate comparison; required target gates; no skipped test reported as a pass; final integrity/content scan |

The lead owns `provider-manifest.schema.json`, `deployment-qualification.schema.json`,
release/accepted-release schemas and root build files. Interface changes require
the consuming lanes to update in the same integration sequence. Workers must not
independently invent new signature domains, algorithm aliases or policy exclusions.

## Integration sequence

1. **Source gate.** Verify manifest and baseline/first-package preimages. Review
   the protected-source inventory. Preserve the exact native verifier, mining,
   chain parameters, seed derivation and historical SLH code.
2. **Build gate.** `BTX_WITH_CRYPTOCORE` stays `ON` by default. The public
   provider (`Mode::PublicTest`) is active in-process on Linux x86_64, Linux
   x86_64 CUDA 13 (the same sources), macOS arm64, and Windows. Ordinary wallet
   encryption stays derivation method 0. Method 2 is available on those
   platforms. Approved mode and the private gateway still require an explicit
   manifest or config. A missing private config does not stop monetary
   validation. `production_qualified` stays false. `automatic_spend_atoms` stays
   `"0"`. Consensus is unchanged. `BTX_CRYPTOCORE_PLATFORM_SERVICES` defaults
   `ON` on Linux, Darwin, and Windows. The configure-time fatal error for
   non-Linux is gone. Approved executable binding captures the running process on Linux, macOS, and Windows. Public startup does not call it.
   An explicit `-DBTX_WITH_CRYPTOCORE=OFF` build remains the compatibility
   check. Include the full daemon, CLI, wallet tool, ModelNet helper,
   provisioning tool, gateway and native service bridge. Preserve normal
   release dependencies.
3. **Application gate.** Run all native and Python suites with the compiled CLI;
   run wallet migration, funded custody, BCP/SLH activation-height regression,
   optional-service outage and mixed-version
   strict ExactReplay/reindex functional tests. `run_acceptance.py` records this
   finite sequence. Use separate port seeds for concurrently running harnesses.
4. **Deployment gate.** Execute real ModelNet helper and separate-account IPC
   tests on an isolated Linux runner with required socket/UID capabilities. Run
   the authentic provider and qualification-negative matrices. Synthetic fixture
   records are not production qualifications.
5. **Consensus release gate.** Run the branch's required historical/mainnet and
   production Profile-1 accelerator campaigns using the actual release hardware
   and corpus. The supplied toy regtest result does not substitute for them.
6. **Release gate.** Bind the complete immutable application payload and the
   versioned provider-policy digest, verify threshold PQ release signatures,
   accept the monotonic release, provision independent per-service qualification
   records, and launch only accepted native entrypoints. Hardware custody needs
   its own exact vendor/device evidence.

Only after the assigned repository gates pass should the lead propose the tested
commits for the PR branch using the operator's normal push/review authorization.
No source package script performs that remote action.

## Shared contracts that must remain exact

* Native BCP algorithms are `ml_dsa_44` and `slh_dsa_128s`; the provider APIs use
  their standardized algorithm names. The adapter translates deliberately.
* Monetary signing consumes the original 32-byte digest in native byte order
  and the original empty context. The chain verifier is unchanged.
* A stronger transport/application profile does not strengthen existing native
  coin authorization or create a whole-system CNSA claim.
* Public discovery, private financial execution, historical evidence and already
  authorized recovery have separate admission rules. A historical signature is
  not a new authorization.
* The independently retained enrollment checkpoint is outside a service's
  rollback/backup domain. Restoring all trust anchors together is outside the
  local filesystem anti-rollback guarantee.
* Accepted release payloads are immutable versioned directories. Installation
  manifests and qualification/acceptance records live outside the payload to
  avoid hash cycles. Only `qualification_claim_sha384` is excluded from the
  provider-policy projection; no other mutable-field exception exists.

## Final handoff record

Record the original and integrated commit IDs; exact build flags; source and
dependency manifests; native, Python and functional results; every skipped or
blocked gate; actual provider/configuration/application/library hashes; selected
service profiles; hardware/laboratory evidence where applicable; and the final
ZIP SHA-256. Attach logs to the reviewed commit. Any integration edit invalidates
the affected test/build identities and requires the corresponding finite rerun.
