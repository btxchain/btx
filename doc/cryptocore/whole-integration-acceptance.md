# Whole-integration acceptance and platform builds

The second-package runner replaces the earlier component-only acceptance script. It builds and tests the integrated daemon and application services, compares a separately built pristine PR #990 daemon, executes every native CryptoCore test including the actual ModelNet process case, executes the Python application suites with the real native bridge, and runs all four whole-node functional gates. It downloads no dependencies and creates no qualification claims.

The same script is delivered as `tools/run_acceptance.py` in the package and `contrib/cryptocore/tools/run_acceptance.py` in the source overlay. Both copies have identical contents.

## Required configured builds

Use a reviewed compiler/dependency environment and two separate out-of-tree build directories. The full candidate build must enable:

```text
BTX_WITH_CRYPTOCORE=ON
BTX_CRYPTOCORE_PLATFORM_SERVICES=ON
BTX_CRYPTOCORE_TESTS=ON
WITH_MODELNET=ON
WITH_SQLITE=ON
ENABLE_WALLET=ON
BUILD_DAEMON=ON
BUILD_CLI=ON
BUILD_WALLET_TOOL=ON
WITH_ZMQ=ON
```

`BTX_CRYPTOCORE_PLATFORM_SERVICES` defaults `ON` on Linux, Darwin, and Windows. The configure-time fatal error for non-Linux is gone. The Linux acceptance runner still passes the cache variable. The candidate requires the selected OpenSSL 3.5 or later development libraries. Approved deployment additionally requires the exact validated provider and configuration covered by its applicable qualification; the test runner does not substitute the surrounding library version for that evidence. ZMQ is included because the mixed-version strict replay fixture exercises the branch's notification/replay behavior. Supply a Python interpreter with the project's reviewed test dependencies (`pytest`, `jsonschema`, `cryptography`, `pyzmq`) installed. The runner records their actual versions. Existing version pins remain in the repository's tested requirements files; the runner does not install a new dependency version implicitly.

Build the pristine source at commit `6baa4fdd1493fcebb4b835882c20a92fc576871f` separately. Do not enable CryptoCore in that build. Its source must be either a clean Git checkout at that commit or a complete source tree verified against `evidence/baseline-source.json`. Upstream source symlinks are checked by exact target and must remain within the baseline tree. File contents, symlink identity, unexpected files and source/build association are all checked. This is source provenance, independent of the SHA-256 bindings recorded for the actual executables.

Run from an isolated Linux test machine with free regtest ports:

```sh
python3 tools/run_acceptance.py \
  --repo /absolute/integrated-source \
  --build /absolute/candidate-build \
  --baseline-build /absolute/baseline-build \
  --baseline-source /absolute/pristine-source \
  --baseline-source-manifest /absolute/package/evidence/baseline-source.json \
  --cmake /absolute/reviewed/bin/cmake \
  --ctest /absolute/reviewed/bin/ctest \
  --python /absolute/reviewed/bin/python3 \
  --jobs 4 \
  --report /absolute/results/integration-acceptance.json
```

A clean Git baseline does not need `--baseline-source-manifest`. Optional repeated `--python-path` arguments identify already installed reviewed dependency directories. Every stage has a finite deadline, configured through `--test-timeout` and `--build-timeout`. A timeout terminates only the child process group created for that stage. Each functional test has separate data and a distinct port seed. The runner selects actual binaries explicitly through the branch's supported environment variables, rejects stale binaries after a failed build, and refuses to replace an existing acceptance report.

## Required execution

| Stage | What it establishes |
|---|---|
| Native provider, transport, HSM-policy, public transport, enrollment, signing, replay and build-identity tests | Runtime integration and negative cases of each compiled service. Software HSM fixtures do not qualify physical devices. |
| Native ModelNet runtime, separate real-process case and approved runtime | Shared library, actual model helper paths, and the approved provider/build/identity/artifact path are mandatory. Missing named-socket or independent-UID facilities are recorded skips. |
| Native application identity at both PQ parameter profiles | Current and archived signatures are tested at ML-DSA-44 and ML-DSA-87 without granting historical evidence execution authority. |
| Python CryptoCore suite | Actual native command bridge must be present and execute; missing native tests are an error. Current identity, policy, evidence, deployment and migration tests run. |
| Python SwapNet suite | Complete application suite including private routing, historical evidence and recovery tests. |
| Native wallet protection | Actual wallet-database migration, unchanged identity/descriptors, password edge cases, rollback-safe failure and corrupted protected-seed lock state. |
| Funded custody | Two real independent watch-only nodes, scoped RPC, two approvals, native signature interoperability, no automatic broadcast, explicit regtest confirmation. |
| Optional-service isolation | Missing protected services do not stop monetary validation or enable public financial fallback. |
| Mixed-version consensus | Pristine/candidate toy Profile-1 strict ExactReplay, mutual block acceptance, UTXO comparison, invalid-block decisions, reorganization, restart and full regtest reindex. |

CTest JUnit and pytest JUnit documents are parsed instead of assuming that exit code zero means every test ran. Python unittest results explicitly identify skips and failures. Exit 77 remains a skip. A missing mandatory CTest name, empty result document, failed stage, missing real native bridge or mismatched baseline fails acceptance.

The runner requires 17 named native CTest cases. This includes `cryptocore_swapnet_identity_high`, `cryptocore_modelnet_process` and `cryptocore_modelnet_approved_runtime`; an ordinary runtime test cannot substitute for these distinct gates. The approved ModelNet fixture reads `BTX_TEST_FIPS_MODULE`, `BTX_TEST_FIPS_CONFIG`, `BTX_TEST_LIBCRYPTO`, `BTX_TEST_LIBSSL`, `BTX_TEST_FIXTURE_PARENT` and `BTX_TEST_SERVICE_UID`. These must identify the genuine reviewed provider/configuration/libraries, a trusted fixture parent and a nonzero independent service UID available in the isolated test environment. Missing prerequisites produce an explicit skip, which fails strict acceptance. Supplying fixture paths does not itself qualify the module or application: the native fixture still enforces provider, build, service and credential verification.

## Result meanings

`PASS_SOFTWARE_INTEGRATION` means the runner completed its software scope without a failed or skipped test. It does not mean production cryptographic validation, HSM qualification, an approved operating environment, government-system approval or historical-mainnet replay.

`PASS_WITH_ENVIRONMENT_GATES` means executed tests passed but identified environmental skips or a missing archive-provenance record remain. The report and logs list those gates. It is useful for controlled integration, and must not be represented as all release gates passing.

`--strict` changes any skip or missing provenance gate into `FAIL_ENVIRONMENT_GATES` and a nonzero exit code. Actual failures remain `FAIL` regardless of strict mode. Every report explicitly states that production, hardware and historical-mainnet qualification are not established by this runner.

## CI and separate operating-system identities

The supplied `.github/workflows/cryptocore-integration.yml` follows the repository's existing checkout/upload action conventions and runs manually on a reviewed, isolated self-hosted Linux runner labeled `btx-cryptocore`. Configure repository variables naming the existing CMake, CTest and Python executables and the reviewed CMake initial-cache file. The workflow never guesses an unpinned OpenSSL, Python package, HSM driver or system package installation.

The Linux runner must support named AF_UNIX sockets and the isolated privileges needed by `cryptocore_policy_socket_tests` to exercise two actual service UIDs. It must also provide the root-owned release-path environment used by deployment tests. A restricted generic runner correctly fails strict acceptance until those capabilities are supplied. Do not disable ownership, peer-credential or source checks to make the workflow green. The workflow is intentionally manual and should run reviewed code in an ephemeral environment; no untrusted pull-request code runs automatically with those privileges.

## Public platform builds

`BTX_WITH_CRYPTOCORE` stays `ON` by default. The public provider (`Mode::PublicTest`) is active in-process on Linux x86_64, Linux x86_64 CUDA 13 (the same sources), macOS arm64, and Windows. Ordinary wallet encryption stays derivation method 0. Method 2 is available on those platforms. Approved mode and the private gateway still require an explicit manifest or config. A missing private config does not stop monetary validation. `production_qualified` stays false. `automatic_spend_atoms` stays `"0"`. Consensus is unchanged.

`BTX_CRYPTOCORE_PLATFORM_SERVICES` defaults `ON` on Linux, Darwin, and Windows. The configure-time fatal error for non-Linux is gone. Approved executable binding remains Linux-only and returns unqualified on the other systems; public startup does not call it. A Windows or macOS job is a public-provider build, and approved executable binding stays the Linux check. An explicit `-DBTX_WITH_CRYPTOCORE=OFF` build remains the compatibility check that monetary validation does not require the library.

For each shipped platform, configure and build its ordinary daemon, CLI, and wallet targets, run the existing platform-supported node tests, and run `feature_cryptocore_optional.py` where the functional framework is available. That test checks monetary-node availability when the private config is missing. Linux acceptance is a separate recorded result from the macOS and Windows jobs.
