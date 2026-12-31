# Node guide

Moved from [README.md](../README.md).

## Building from Source

### Requirements

- **C++ compiler**: GCC 11.1+ or Clang 16.0+
- **CMake**: 3.22+
- **Boost**: 1.73.0+
- **libevent**: 2.1.8+
- **Python**: 3.11+ with development headers and the `cryptography` module.
  Configure needs it because SwapNet is built into `btxd`
  ([cmake/SwapNet.cmake](../cmake/SwapNet.cmake)); functional tests use it too.

Optional: SQLite 3.7.17+ (descriptor wallets), Qt 5.11+/6.2+ (GUI).
ZeroMQ 4.0+ is required by the default shipped-node configuration.
The tested macOS recipe below uses the versioned Boost 1.85 Homebrew formula;
do not let an existing build directory mix it with another Boost header tree.

The source-build baseline is Ubuntu 22.04 LTS (glibc 2.35) with GCC 11.1+.
The prebuilt Linux archives do **not** share that floor: the
`*-x86_64-linux-gnu*.tar.gz` assets published for v0.34.8-rc1 are linked
against `GLIBC_2.38` and `GLIBCXX_3.4.32`, so they load on Ubuntu 24.04 and
Debian 13 but not on Ubuntu 22.04 or Debian 12. The `GLIBCXX_*` / `CXXABI_*`
libstdc++ nodes are a separate requirement from the libc node, and `ldd`
showing no missing `.so` names covers neither. Build from source on the older
LTS, or see [doc/linux-release-builds.md](linux-release-builds.md) and
[doc/btx-download-and-go.md](btx-download-and-go.md).

Published archives are **v0.34.20**. `v0.34.19` is the previous shipped
release. The v0.34.20 page has the Linux x86-64 CPU archive, a CUDA 13
archive, and an Apple Silicon archive. The published CUDA 13 archive is
a Blackwell-class build. The CUDA 13 recipe lists `sm_100`, `sm_103`,
`sm_110`, `sm_120`, and `sm_121`. An RTX 20-series card (`sm_75`) starts
and falls back to CPU. Ampere and Ada have no matching image in that
archive. `gpu_qualified` stays false. The archives include ZeroMQ.
`SHA256SUMS` is unsigned. `automatic_spend_atoms` stays `"0"`. Consensus
is unchanged. The published 0.35.0rc1 Linux archive is a historical set,
separate from those 0.34.8 assets. In the rc1 report, `btxd` still loads
at `GLIBC_2.38`, while `btx-qt` and the bundled GnuTLS need
`GLIBC_2.43`. That `btxd` imports OpenSSL 3.2 from the archive's `lib/`
directory. Point only that process at `lib/`.

### Linux (Ubuntu/Debian)

The commands below are the supported source-build path on Ubuntu 22.04/Debian
12; they do not make the prebuilt archives load there.
Ubuntu 22.04 ships Python 3.10, which configure rejects. Install Python 3.11
or newer with its headers and `cryptography`, and pass
`-DPython3_EXECUTABLE=/path/to/python3.11` to `cmake`.

`python3-zmq` is the Python test helper. The C++ library for `-DWITH_ZMQ=ON`
(the CMake default) is `libzmq3-dev`.

```bash
sudo apt-get update
sudo apt-get install -y build-essential cmake pkg-config \
  libboost-dev libevent-dev libsqlite3-dev \
  libzmq3-dev libssl-dev python3 python3-dev python3-cryptography python3-zmq

cmake -B build -DBUILD_GUI=OFF -DWITH_MODELNET=OFF
cmake --build build -j$(nproc)
```

`WITH_MODELNET=ON` (the CMake default) needs OpenSSL **3.5+** with
**ML-KEM-768** and **ML-DSA-44**. Ubuntu 22.04 and 24.04 apt ship OpenSSL
**3.0.x** (`libssl-dev`); that cannot host the helper, and Homebrew
`openssl@3` is not a Linux prefix. Either build OpenSSL 3.5 into a prefix
and pass `-DOPENSSL_ROOT_DIR=/path/to/openssl-3.5` together with
`-DOPENSSL_SSL_LIBRARY=.../libssl.so` and
`-DOPENSSL_CRYPTO_LIBRARY=.../libcrypto.so` so CMake does not mix 3.5
headers with the distro 3.0 libs, or keep `-DWITH_MODELNET=OFF` for a
monetary-only tree. See [doc/build-unix.md](build-unix.md).

### macOS

Apple Silicon builds that validate or mine with Metal require full Xcode and
the separately downloadable Metal toolchain. The Command Line Tools alone are
not sufficient. Configure also needs Python 3.11 or newer with `cryptography`; see
[Python for CMake configuration](build-osx.md#python-for-cmake-configuration).

```bash
sudo xcode-select --switch /Applications/Xcode.app/Contents/Developer
xcodebuild -downloadComponent MetalToolchain
xcrun -f metal

brew install cmake ninja pkgconf boost@1.85 libevent zeromq libomp openssl@3

cmake -S . -B build-btx -G Ninja \
  -DCMAKE_BUILD_TYPE=Release \
  -DCMAKE_PREFIX_PATH=/opt/homebrew \
  -DBoost_INCLUDE_DIR="$(brew --prefix boost@1.85)/include" \
  -DWITH_ZMQ=ON \
  -DBTX_ENABLE_METAL=ON \
  -DBUILD_GUI=OFF
cmake --build build-btx --target btxd btx-cli -j2

./build-btx/bin/btxd -daemon -server
./build-btx/bin/btx-cli getsetupstatus
```

See the [macOS build guide](build-osx.md) for GUI/model-network targets,
status checks, and troubleshooting.

### Convenience Script

```bash
scripts/build_btx.sh build-btx
```

### Windows 11 Quickstart

Use the BTX Windows wrapper for a native Windows 11 build:

```powershell
powershell -ExecutionPolicy Bypass -File .\contrib\devtools\build-btx-windows.ps1 `
  -InstallDependencies
```

That wrapper bootstraps a short-path standalone `vcpkg`, builds a
wallet-enabled headless node, and runs a regtest smoke test. See
[doc/btx-windows-11-compile-handbook.md](btx-windows-11-compile-handbook.md)
for the step-by-step handbook and
[doc/build-windows-msvc.md](build-windows-msvc.md) for the full Windows
build walkthrough.

For native CLI release assembly without Guix, see
`scripts/release/cut_local_release.py` together with
[doc/btx-github-release-automation.md](btx-github-release-automation.md).
For the prepackaged Linux CPU/CUDA release matrix, supported GPU hardware, and
target-host driver requirements, see
[doc/linux-release-builds.md](linux-release-builds.md).

If you only need the generic precompiled Windows x64 CLI archive from this
branch, use the files in `contrib/prebuilt/windows/`.

### Build Options

| Option | Default | Description |
|---|---|---|
| `BUILD_DAEMON` | ON | Build `btxd` |
| `BUILD_CLI` | ON | Build `btx-cli` |
| `BUILD_GUI` | OFF | Build `btx-qt` (default off). Linux: `qt6-base-dev qt6-tools-dev` and `-DWITH_QT_VERSION=6`. |
| `BUILD_WALLET_TOOL` | auto | Build `btx-wallet` |
| `BUILD_TESTS` | ON | Build unit test suite |
| `BUILD_BENCH` | OFF | Build benchmark binary |
| `ENABLE_WALLET` | ON | Enable wallet support |
| `WITH_SQLITE` | auto | SQLite wallet backend |
| `WITH_MODELNET` | ON | Native Model Network (`btx-modeld`, `btx-modelcheck`, `btx-open`). Needs OpenSSL 3.5+ with ML-KEM-768 / ML-DSA-44 for the helper. Monetary-only: `-DWITH_MODELNET=OFF`, which also leaves out CryptoCore and ComputeNet. |

### Platform-Specific Guides

- [Linux/Unix](build-unix.md)
- [macOS](build-osx.md)
- [Windows (MinGW)](build-windows.md)
- [Windows (MSVC)](build-windows-msvc.md)
- [Windows 11 Step-by-Step Handbook](btx-windows-11-compile-handbook.md)
- [FreeBSD](build-freebsd.md)

---

## Running a Node

### Fast-Start Validating Nodes

BTX releases are designed to support a fast-start validating-node workflow for
binary users: install a precompiled archive, load the latest matching rollback
snapshot, and begin using wallet, mining, and service RPCs before a full
historical sync finishes.

Fast-start support in the current tree:

- `main`: supported; compiled assumeutxo heights through **228000**
  (`01049090…`, since 0.34.12; 219000 `dc51220b…` is still compiled). Load
  `https://github.com/btxchain/btx/releases/download/assumeutxo-228000/assumeutxo-228000.dat`
  with `loadtxoutset` on a fresh chainstate. Do **not** load
  assumeutxo-199300 (`ff80e629…`) or assumeutxo-199299 (`f12a27d0…`);
  those bases are on the withdrawn 0.34.1 branch and 0.34.5 rejects them.
  A node that already loaded one of those pins must resync from an empty
  datadir.
- `regtest`: supported for default-consensus development and CI flows
- `testnet`, `testnet4`, and `signet`: snapshot tooling exists, but there are no compiled assumeutxo entries yet, so fast-start bootstrap is not currently supported there

For the current stable and prerelease archives, follow the
[manual download and checksum steps](btx-download-and-go.md#download-and-verify-the-archive)
and the [fresh-chainstate snapshot steps](btx-download-and-go.md#1-fast-sync-with-assumeutxo).
The signed [one-shot installer](btx-download-and-go.md#signed-final-releases-btx-agent-setuppy)
requires a release that publishes its manifest, detached checksum signature and
the matching snapshot manifest for bootstrap.

On a signed release with those assets, use `--preset miner` for a pruned,
mining-oriented setup, or `--preset service` for an RPC-oriented node that is
ready to issue `easy` / `normal` / `hard` / `idle` MatMul service challenges
through `listmatmulservicechallengeprofiles`,
`getmatmulservicechallengeplan`, and
`issuematmulservicechallengeprofile`. The planner and profile RPCs now return
`issue_defaults` / `profile_issue_defaults` so agents can round-trip directly
into `getmatmulservicechallenge` or `issuematmulservicechallengeprofile`
without re-deriving difficulty math by hand. Service operators can also watch
`getdifficultyhealth.service_challenge_registry` for shared-registry health,
run `solvematmulservicechallenge` with explicit `time_budget_ms` /
`solver_threads` limits for background clients, and use the stateless final
flag on `verifymatmulserviceproof` / `verifymatmulserviceproofs` when they need
pure verification without local registry lookups. In `--json` mode, the
installer now keeps bootstrap progress on stderr and returns a machine-readable
summary that includes the installed `btxd` / `btx-cli` paths, the generated
fast-start config, and miner-preset handoff commands for
`contrib/mining/start-live-mining.sh`. For private GitHub releases, export one
of `BTX_GITHUB_TOKEN`, `GITHUB_TOKEN`, or `GH_TOKEN` first so the installer can
authenticate the release-asset downloads.

For the full operator flow, see
[doc/btx-download-and-go.md](btx-download-and-go.md),
[doc/assumeutxo.md](assumeutxo.md), and
[contrib/faststart/README.md](../contrib/faststart/README.md).

### Starting the Daemon

```bash
# Foreground
./build/bin/btxd

# Background daemon
./build/bin/btxd -daemon

# Testnet
./build/bin/btxd -testnet -daemon

# Regtest (local testing)
./build/bin/btxd -regtest -daemon
```

### Configuration

Create `~/.btx/btx.conf`:

```ini
server=1
listen=1
port=19335

rpcuser=btxrpc
rpcpassword=your_secure_password
rpcport=19334

dbcache=4096
maxmempool=300

# Fast node (recommended):
prune=4096
# Archival node:
# prune=0

# Bootstrap peers
retainshieldedcommitmentindex=1
dnsseed=1
fixedseeds=1
addnode=node.btx.dev:19335
addnode=node.btxchain.org:19335
addnode=node.btx.tools:19335
```

Or generate a profile automatically:

```bash
# Fast node (recommended default)
./contrib/devtools/gen-btx-node-conf.sh fast > ~/.btx/btx.conf

# Archival node
./contrib/devtools/gen-btx-node-conf.sh archival > ~/.btx/btx.conf
```

The baseline config keeps `retainshieldedcommitmentindex=1` so shielded
wallets and assumeutxo-backed nodes restart without rebuilding the commitment
lookup index from historical shielded data. Set it to `0` only if you
intentionally want the slower externalized-retention posture.

### Checking Status

```bash
btx-cli getblockchaininfo     # Chain state, sync progress
btx-cli getpeerinfo           # Connected peers
btx-cli getmininginfo         # Mining parameters
btx-cli getmempoolinfo        # Memory pool status
```

### Data Directory

| OS | Default Path |
|---|---|
| Linux | `~/.btx/` |
| macOS | `~/Library/Application Support/BTX/` |
| Windows | `%APPDATA%\BTX\` |

---

## Wallet Operations

### Creating a Wallet

```bash
# Create a new descriptor wallet
btx-cli createwallet "mywallet"
```

Descriptor wallets are required. Default address type is `p2mr`
(`btx1z...`).

For the separately deployed browser wallet, public gateway, and detached
document-signing security boundary, see
[doc/browser-wallet-backend.md](browser-wallet-backend.md). Node JSON-RPC
must remain private; browser code never receives RPC credentials.

### Receiving and Sending

```bash
# Get a new receiving address
btx-cli -rpcwallet=mywallet getnewaddress
# Returns: btx1z...

# Check balance
btx-cli -rpcwallet=mywallet getbalance

# Send BTX
btx-cli -rpcwallet=mywallet sendtoaddress "btx1z..." 1.5

# Shielded balance
btx-cli -rpcwallet=mywallet z_gettotalbalance

# Send to shielded address
btx-cli -rpcwallet=mywallet z_sendmany '[{"address":"btxs1...","amount":1.0}]'
```

### 0.34.19 send, fee, and PSBT

Inside the existing ML-DSA mempool window (disable height minus 960 blocks), a
default send signs the SLH-DSA leaf. Outside the window the default stays
ML-DSA. No shipped network sets a disable height. An explicit preferred
algorithm is kept.

`bumpfee` counts sigops on an external input. Shielded relay fee size includes
transparent-input sigops.

`createpsbt` refuses `p2mr_leaf`. Wallet and descriptor RPCs still apply one.

`sweeptoself` creates one transaction. If more UTXOs remain, `inputs_remaining`
is not 0. Call it again with `minconf=1`. `getaddressinfo` reports an `mr()`
descriptor for a P2MR address when re-expanding that descriptor matches the
script. `analyzepsbt` sizes a signed P2MR input from its real witness.
After a P2MR multisig leaf has enough signatures, `analyzepsbt` names the
updater when the lock or template is still unmet. A P2MR input that lacks
only its signatures still names the signer.
`psbtbumpfee` can bump a P2MR multisig payment from a cosigner's wallet.

The node refuses a serialized block above 24,000,000 bytes.
`MAX_BLOCK_SERIALIZED_SIZE` and `MAX_BLOCK_WEIGHT` stay 24000000.
`automatic_spend_atoms` stays `"0"`.

### 0.34.20 startup and catch-up

Above block 244000 a fully validating node uses the bounded catch-up budget
again once it has verified progress and at least 8 headers lie ahead. Every
block is still fully replayed. A longer unverified header chain beside the
followed one does not turn this off.

`btxd` does not start when it cannot read `-modelstorage`,
`-modelstorageautocap`, `-modelfreespacereserve`, `-modeluploadlimit`,
`-modelseed`, `-miningmaxintensity`, `-governoridleseconds`, or
`-governorcooldownseconds`. The message names the option.

A mode set with `setresourcegovernormode` is kept in `settings.json` and takes
precedence over `btx.conf`. A relative `-modeldir` is taken from the network
data directory. Only one model helper uses a directory at a time. When the
helper fails, look for `model helper:` in `debug.log`.

### 0.34.20 coin selection and timelocks

Automatic coin selection leaves out a P2MR coin while the timelock of the
leaf the wallet would sign with is not met. `listunspent` shows
`spendable: false` for it until then. `getbalance` still counts it. An input
you select yourself is handled as before.

A coin on a descriptor of fixed pubkeys, such as `mr(K1)`, is selected when
the wallet holds every key in the script in other descriptors.

`adjust_timelocks` in `walletprocesspsbt` and `signrawtransactionwithwallet`,
and `send`, `sendall`, and `walletcreatefundedpsbt`, refuse to replace a lock
you set in the other unit (block height or time). For a PSBT from an older
version that carries an anti-fee-sniping height and needs a time leaf, create
the PSBT again with `locktime` 0.

`bumpfee`, `psbtbumpfee`, and the Qt fee bump keep the SLH-DSA leaf when every
own input of the original used it.

`htlc_presign` refuses a funding output that an unconfirmed transaction already
spends. Pass `allow_mempool_spent_funding` to presign a claim replacement.

### Backup

```bash
# Verify integrity before taking a production backup
btx-cli -rpcwallet=mywallet z_verifywalletintegrity

# Backup wallet file
btx-cli -rpcwallet=mywallet backupwallet "/path/to/backup.dat"

# Preferred: full encrypted bundle archive
btx-cli -rpcwallet=mywallet \
  -stdinwalletpassphrase \
  -stdinbundlepassphrase \
  backupwalletbundlearchive "/path/to/mywallet.bundle.btx"

# Restore from archive
btx-cli -stdinbundlepassphrase \
  restorewalletbundlearchive "restored" "/path/to/mywallet.bundle.btx"

# Restore a browser self-custody .btxwallet JSON bundle
btx-cli restorewalletbundle "webwallet" "/path/to/btx-wallet.btxwallet.json"

# Or import that browser bundle into an existing blank descriptor wallet
btx-cli -rpcwallet=webwallet importwalletbundle "/path/to/btx-wallet.btxwallet.json"

# Export a native descriptor wallet as a browser-compatible .btxwallet file
# This file contains plaintext PQ master seed material.
btx-cli -rpcwallet=mywallet exportwalletbundle "/path/to/mywallet.btxwallet.json"
```

### Wallet Encryption

```bash
btx-cli -rpcwallet=mywallet encryptwallet "your_passphrase"
btx-cli -rpcwallet=mywallet walletpassphrase "your_passphrase" 60
btx-cli -rpcwallet=mywallet walletlock
```

For BTX-native treasury, multisig, timelocked recovery, backup, restore, and
AI-safe operating guidance, see
[doc/btx-key-management-guide.md](btx-key-management-guide.md).

## Key Management

BTX's recommended operational model is:

- descriptor wallets only
- P2MR receive/change descriptors
- watch-only coordinators for planning and accounting
- isolated signer wallets or external signers for authorization
- bundle archive backups plus restore drills

Use these docs together:

- [doc/btx-key-management-guide.md](btx-key-management-guide.md)
- [doc/btx-pq-multisig-tutorial.md](btx-pq-multisig-tutorial.md)
- [doc/managing-wallets.md](managing-wallets.md)
- [doc/btx-shielded-pool-guide.md](btx-shielded-pool-guide.md)
- [doc/external-signer.md](external-signer.md)

---

## Shielded Transfer Builder

BTX includes a deterministic operator tool for multisig-to-shielded transfer
bundles at:

- `contrib/shielded_transfer_builder.py`

The builder exposes four explicit phases:

1. `plan`
2. `simulate`
3. `execute`
4. `release`

It is intended for large or operationally sensitive transfers where operators
want:

- a canonical JSON bundle containing the exact unsigned PSBT plan
- deterministic destination ordering and transaction ordering
- authoritative fee convergence through `z_fundpsbt`
- exact finalized mempool preflight before broadcast
- controlled input locking during review and execution

This flow is historical/pre-sunset only. After the v0.32 sunset, new shielded
credits are disabled by consensus; do not use `z_fundpsbt` or bridge ingress as
current production shielded ingress.

Example:

```bash
python3 contrib/shielded_transfer_builder.py plan \
  --datadir=/path/to/datadir \
  --chain=main \
  --rpcwallet=signer-1 \
  --signer-wallet=signer-1 \
  --signer-wallet=signer-2 \
  --signer-wallet=signer-3 \
  --destination=btxs1...=1000.00000000 \
  --destination=btxs1...=500.00000000 \
  --bundle=/tmp/transfer-bundle.json
```

The builder reports and consumes the following fee-analysis fields from the
daemon:

- `fee_authoritative`
- `required_mempool_fee`
- `estimated_vsize`
- `estimated_sigop_cost`

For the full operator workflow, lock behavior, auth/config lookup order, and
artifact model, see
[doc/shielded-transfer-builder.md](shielded-transfer-builder.md).

---

## Mining

### Overview

BTX uses MatMul PoW for mining. The built-in solver is available through RPC
for regtest/testnet mining. For production mainnet mining, use
`getblocktemplate` / `submitblock`.

### Regtest Mining (Testing)

```bash
./build/bin/btxd -regtest -daemon
./build/bin/btx-cli -regtest createwallet "miner"
ADDR=$(./build/bin/btx-cli -regtest -rpcwallet=miner getnewaddress)
./build/bin/btx-cli -regtest generatetoaddress 10 "$ADDR"
./build/bin/btx-cli -regtest -rpcwallet=miner getbalance
# -> 200.00000000 (10 blocks x 20 BTX)
```

### Attestor pin (optional; operator-chosen)

The recommended miner config is `-matmulvalidation=consensus` with **no**
`-matmultrustedpubkey`. This node ExactReplays; the network designates no
canonical attestors.

If you cannot ExactReplay, or you want `getmatmulattestedtip` telemetry,
`-matmulvalidation=trusted` / extra `-matmultrustedpubkey` lines are
**your** pin:

1. Join the published seeds (`dnsseed=1`, `addnode=node.btx.dev:19335`, …).
   Those hosts are peer introduction, not attestation authority.
2. Discover reachable attestors/archives via
   `MATMUL_ATTESTATION_ARCHIVE` / `MATMUL_TRUSTED_MIRROR`, then pin keys
   you independently trust (prefer M≥2). Fast-start writes no pin unless
   you pass `--matmul-validation=trusted` and `--matmul-trusted-pubkey`.
3. Confirm on **local** RPC: `getmatmultrustedstatus` shows the keys you
   configured. P2P does not push keys. Do not take signer pubs from a
   random remote RPC.

`contrib/faststart` `--preset miner` defaults to `matmulvalidation=consensus`.
`contrib/devtools/gen-btx-node-conf.sh` does the same.

### Production Mining (getblocktemplate)

```bash
./build/bin/btx-cli getblocktemplate '{"rules": ["segwit"]}'
```

The template includes MatMul-specific fields (`matmul_dim`, `seed_a`,
`seed_b`, `target`). External miners should:

1. Fetch the template via `getblocktemplate`
2. Generate matrices A, B from `seed_a`, `seed_b`
3. Iterate nonces, applying noise and computing the MatMul transcript
4. When the transcript hash meets the target, submit via `submitblock`

### Mining Best Practices

- Keep the node healthy and near tip before mining. `getmininginfo` exposes a
  `chain_guard` section that reports peer count, near-tip peers, freshness
  windows, mesh refresh settings, and a recommended action for operators.
- The chain guard stays conservative around recently active lagging peers, but
  it discounts long-idle stale peers so a few dead outbound connections do not
  pause otherwise healthy mining sessions.
- For normal operation, avoid `connect=`-only peer islands. Prefer normal peer
  discovery plus optional `addnode=` hints so the node can recover from stale
  peer sets on its own.
- If you use the bundled solo-mining helpers, keep enough automatic peer
  capacity available for discovery; the helper restart path now uses
  `-maxconnections=32` by default instead of a tiny connection budget.
- Back up the mining reward wallet together with its descriptors, not just the
  wallet database file.
- Prefer `btxd` / `btx-cli` in scripts and service files.
- If you intentionally drive local solo mining through `generatetoaddress`,
  use a health-aware supervisor instead of a blind shell loop so the miner can
  react to repeated RPC failures or prolonged `chain_guard` warnings.
- For actual idle-time mining, give that supervisor an explicit local idleness
  probe via `--should-mine-command='...'` so chain health alone is not treated
  as permission to keep mining while the machine is busy.

Portable helper scripts for that workflow live in
[`contrib/mining`](../contrib/mining):

```bash
# Start a supervised solo-mining loop
contrib/mining/start-live-mining.sh \
  --datadir="$HOME/.btx" \
  --wallet=miner \
  --should-mine-command='/usr/local/bin/btx-should-mine-now' \
  --address-file=/path/to/miner-address.txt

# Back up the mining wallet + descriptors
contrib/mining/backup-wallet.sh \
  --datadir="$HOME/.btx" \
  --wallet=miner
```

### Mining RPCs

| Command | Description |
|---|---|
| `getmininginfo` | Current mining state, difficulty, algorithm |
| `getmatmultrustedstatus` | Attestor pin (`trusted_signer_pubkeys`, `threshold`) and attested tip |
| `getmatmulattestedtip` | Highest-work block with quorum (GBT parent) |
| `getblocktemplate` | Block template for external mining |
| `submitblock` | Submit a solved block |
| `generatetoaddress` | Mine N blocks (regtest/testnet) |
| `getnetworkhashps` | Estimated network hash rate |

### Genesis Block Generator

```bash
./build/bin/btx-genesis --timestamp "BTX genesis" --max-tries 200000 --backend cpu
./build/bin/btx-genesis --timestamp "BTX genesis" --max-tries 200000 --backend metal
```

Backend selection: `BTX_MATMUL_BACKEND` (`cpu|metal|mlx|cuda`).

To run `btxd` with CUDA selected as the MatMul backend on a CUDA-enabled
build:

```bash
BTX_MATMUL_BACKEND=cuda ./build/bin/btxd \
  -datadir="$HOME/.btx" \
  -server=1
```

CUDA builds automatically detect all supported visible NVIDIA devices and use
them for host-prepared MatMul digest batches. For multi-GPU selection,
weighting, and per-device pool-slot tuning, see
[doc/btx-cuda-multi-device.md](btx-cuda-multi-device.md).

To verify that the local CUDA backend is compiled and runtime-ready:

```bash
./build/bin/btx-matmul-backend-info --backend cuda
```

v0.34.20 publishes a Linux CPU archive and a CUDA 13 archive. The
published CUDA 13 archive is a Blackwell-class build. The CUDA 13 recipe
lists `sm_100`, `sm_103`, `sm_110`, `sm_120`, and `sm_121`. An RTX
20-series card (`sm_75`) starts and falls back to CPU. Ampere and Ada
have no matching image in that archive. `gpu_qualified` stays false. See
[doc/linux-release-builds.md](linux-release-builds.md) for the archive
names, supported GPU targets, and NVIDIA driver requirements.

---

## Running Tests

### Unit Tests

```bash
ctest --test-dir build
./build/bin/test_btx --log_level=warning
./build/bin/test_btx --run_test=matmul_tests
```

### Functional Tests

```bash
build/test/functional/test_runner.py
build/test/functional/test_runner.py --jobs=4
build/test/functional/test_runner.py wallet_basic.py
```

### BTX-Specific Test Gates

```bash
# Consensus rules verification
scripts/test_btx_consensus.sh build-btx

# Full parallel gate (unit + functional + BTX scripts)
scripts/test_btx_parallel.sh build-btx

# Dual-node P2P connectivity check
scripts/m12_dual_node_p2p_readiness.sh --build-dir build-btx

# Single-node lifecycle smoke
scripts/m15_single_node_wallet_lifecycle.sh \
  --build-dir build-btx \
  --artifact /tmp/btx-m15-single-node.json \
  --node-label mac-host

# Full lifecycle matrix smoke
scripts/m15_full_lifecycle_matrix.sh \
  --build-dir build-btx \
  --centos-build-dir build-btx-centos \
  --artifact /tmp/btx-m15-matrix.json \
  --log-dir /tmp/btx-m15-matrix-logs
```

Typical pass markers:
`M15 single-node lifecycle checks passed (mac-host):`
`Overall status: pass`

### Full CI Matrix (Local)

```bash
scripts/ci/run_local_mac_matrix.sh all
```

For changes touching `src/libbitcoinpqc/**`, also run the local fuzz
smoke recipe before merge:

```bash
cd src/libbitcoinpqc/fuzz
make fuzz-smoke
```

---

## RPC Interface

BTX exposes a JSON-RPC interface compatible with Bitcoin Core. Connect using
`btx-cli` or any Bitcoin RPC client library.

| Category | Description |
|---|---|
| Blockchain | Block queries, chain state, UTXO info |
| Mining | Block templates, generation, submission |
| Wallet | Address management, sending, receiving, backup |
| Shielded | z_sendmany, z_getbalance, viewing keys, recovery/egress surfaces |
| Network | Peer management, banning, network info |
| Raw Transactions | Transaction creation, signing, decoding |

### ZeroMQ Notifications

```bash
btxd -zmqpubhashtx=tcp://127.0.0.1:28332 \
     -zmqpubhashblock=tcp://127.0.0.1:28332
```

---

## Network Configuration

### Networks

| Network | P2P Port | Chain ID | Purpose |
|---|---|---|---|
| Mainnet | 19335 | `main` | Production network |
| Testnet | 29335 | `test` | Public test network |
| Testnet4 | 48333 | `testnet4` | Updated test network |
| Signet | 38333 | `signet` | Custom-challenge test network |
| Regtest | 18444 | `regtest` | Local development and testing |

### DNS Seeds (Mainnet)

```
node.btx.tools
```

Current fixed public fallback peers compiled into `chainparamsseeds.h`:

```
146.190.179.86:19335
164.90.246.229:19335
```

### Custom Regtest / Devnet Identity

```bash
./build/bin/btxd -regtest \
  -regtestmsgstart=0a0b0c0d \
  -regtestport=19444 \
  -regtestgenesisntime=1700001234 \
  -regtestgenesisnonce=42 \
  -regtestgenesisbits=2070ffff \
  -regtestgenesisversion=4
```

All nodes in a devnet must use the same override tuple.
