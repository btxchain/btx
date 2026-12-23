# Build, dependency and platform contract

## CryptoCore public provider is active in-process

`BTX_WITH_CRYPTOCORE` stays `ON` by default. The public provider
(`Mode::PublicTest`) is active in-process on Linux x86_64, Linux x86_64 CUDA 13
(the same sources), macOS arm64, and Windows. An ordinary node still validates
and spends with the cryptographic paths already in consensus. Consensus is
unchanged. Compiling CryptoCore does not start the private gateway, does not
set `-walletcryptocoremanifest`, and does not require a miner or token holder
to install a validated provider, a hardware token, or institutional credentials.

Ordinary wallet encryption stays derivation method 0. Method 2 is available on
those platforms. Approved mode and the private gateway still require an
explicit manifest or config. A missing private config does not stop monetary
validation. `production_qualified` stays false. `automatic_spend_atoms` stays
`"0"`.

OpenSSL 3.5 or newer is required because the CryptoCore library requires it.
`BTX_CRYPTOCORE_PLATFORM_SERVICES` defaults `ON` on Linux, Darwin, and Windows.
The configure-time fatal error for non-Linux is gone. Approved executable binding captures the running process on Linux, macOS, and Windows. Public startup does not call it. The private gateway is not a peer and it does not
sign blocks.

An explicit `-DBTX_WITH_CRYPTOCORE=OFF` build remains the compatibility check:

```bash
cmake -S . -B build-public -DBTX_WITH_CRYPTOCORE=OFF
cmake --build build-public --parallel 4
```

CryptoCore off also turns ComputeNet off, because ComputeNet needs it. It does
not imply turning off the wallet, ModelNet, or other features. A monetary-only
tree (`-DWITH_MODELNET=OFF`) leaves CryptoCore out unless it is set to `ON`. Earlier Linux runs with CryptoCore off passed isolated daemon
RPC start/query/stop checks and rejected an explicit approved-service request
without fallback. That remains the evidence for the off configuration. A
default-on build must still reject a protected request whose config is missing,
and monetary validation must continue. Windows and macOS builds remain separate
recorded platform gates.

## Complete Linux integration build

The new provider interface requires C++20 and OpenSSL 3.5 APIs. The selected
validated provider image is pinned separately to its exact version and integrity
configuration. The surrounding OpenSSL libraries, compiler and operating
environment must be recorded in each qualified release; a compatible newer
library is not implicitly qualified by this source package.

Configure the complete native application binding explicitly:

```bash
cmake -S . -B build-integration \
  -DCMAKE_BUILD_TYPE=Release \
  -DBUILD_DAEMON=ON -DBUILD_CLI=ON -DBUILD_WALLET_TOOL=ON \
  -DENABLE_WALLET=ON -DWITH_SQLITE=ON \
  -DWITH_MODELNET=ON -DWITH_ZMQ=ON \
  -DBTX_WITH_CRYPTOCORE=ON \
  -DBTX_CRYPTOCORE_PLATFORM_SERVICES=ON \
  -DBTX_CRYPTOCORE_TESTS=ON
cmake --build build-integration --parallel 4
```

Keep the branch's normal `BUILD_TESTS`, GUI and accelerator settings for the
release campaign. The package's focused acceptance does not require every GUI
or hardware accelerator to exist on its development host. The recorded full
daemon builds used Release, GUI off and the dedicated CryptoCore tests; the
complete pre-existing release unit/functional and production accelerator matrix
remains the integrating branch's own release gate.

`BTX_CRYPTOCORE_PLATFORM_SERVICES` defaults `ON` on Linux, Darwin, and Windows,
so the tool and gateway build with CryptoCore on those systems, including the
Linux x86_64 CUDA 13 build of the same sources. The explicit cache value in the
Linux integration configure above matches that default. Approved executable binding captures the running process on Linux, macOS, and Windows. Public startup does not call it. Approved mode still requires an explicit manifest.

Expected outputs include `btxd`, `btx-cli`, `btx-wallet`, `btx-modeld`,
`btx-modelnet-crypto`, `btx-cryptocore-tool`, `btx-cryptocore-gateway` and the
dedicated CTest executables. The daemon does not automatically start or enable
protected endpoints merely because their code was compiled.

## Standalone provider development

The primitive and service library can also consume UniValue and libbitcoinpqc
from the pinned full checkout:

```bash
cmake -S src/cryptocore -B build-cryptocore \
  -DBTX_SOURCE_ROOT="$PWD" -DBTX_CRYPTOCORE_TESTS=ON \
  -DCMAKE_BUILD_TYPE=Release
cmake --build build-cryptocore --parallel 4
ctest --test-dir build-cryptocore --output-on-failure
```

This is a component gate. It does not replace the complete daemon, native wallet,
ModelNet or funded custody tests. Qualified dynamic-library layout and root-owned
fixture instructions are in `build-binding-test-and-bootstrap.md`.

## Repeatable whole-integration acceptance

Create an independent pristine checkout at the exact pinned commit and configure
it with matching normal dependency and network options, including ZeroMQ. The
candidate must include all protected-service targets and tests. Then run:

```bash
python3 /absolute/package/tools/run_acceptance.py \
  --repo /absolute/btx-integration \
  --build /absolute/build-integration \
  --baseline-source /absolute/btx-baseline \
  --baseline-build /absolute/build-baseline \
  --cmake /absolute/cmake --ctest /absolute/ctest \
  --jobs 4 --report /absolute/evidence/integration.json
```

For a source archive without Git metadata, supply the package's
`--baseline-source-manifest /absolute/package/evidence/baseline-source.json`.
It verifies every pinned baseline file and legitimate source symlink. A branch
name or matching executable filename is insufficient provenance.

The runner builds both trees, requires every named native test, executes Python
against the actual bridge, runs the entire SwapNet Python suite and invokes five
native functional tests: wallet protection, funded custody, BCP/SLH activation
height, optional-service outage and mixed-version strict toy ExactReplay/reindex. It binds executable
hashes, logs commands and results, rejects missing test registration and applies
finite timeouts. `--strict` makes every environment skip fail the acceptance gate.

The manual `.github/workflows/cryptocore-integration.yml` uses a preprovisioned
isolated Linux runner and the same strict command. It has no pull-request trigger
that runs untrusted changes under privileged service accounts. Configure genuine
provider/library fixtures and a distinct test service UID for the approved
ModelNet gate. Do not place real custody keys on that runner.

## Tested dependency provenance

`evidence/dependencies.json` and its download provenance identify the actual
development libraries and tools used for this package. They are evidence, not a
replacement for the repository's pinned release dependency procedure. No provider
binary, copied shared library, compiler, private key or full baseline archive is
redistributed in the ZIP. Reproduce and qualify the final application build in
the team's controlled environment, then retain its SBOM and signed manifest.
