# BTX Download-and-Go Guide

> **Downloads:** [v0.34.20](https://github.com/btxchain/btx/releases/tag/v0.34.20).
> [v0.34.19](https://github.com/btxchain/btx/releases/tag/v0.34.19) is the previous shipped release.
> [v0.34.17](https://github.com/btxchain/btx/releases/tag/v0.34.17) is a historical prerelease.
> Start with the [manual archive verification](#download-and-verify-the-archive).
> For a fresh mainnet chainstate, use the compiled
> [assumeutxo-228000](https://github.com/btxchain/btx/releases/tag/assumeutxo-228000)
> snapshot with `loadtxoutset`. A node with a usable chainstate can continue
> after upgrading without loading a snapshot.

> **Historical notes:** v0.34.9 was the shipping line described by the
> [0.34.9 release notes](release-notes/release-notes-0.34.9.md).
> [v0.34.8-rc4](https://github.com/btxchain/btx/releases/tag/v0.34.8-rc4) and
> [v0.34.9-dev.pr198.2](https://github.com/btxchain/btx/releases/tag/v0.34.9-dev.pr198.2)
> are historical prereleases and are not recut. See the
> [0.34.5 convergence notes](release-notes/release-notes-0.34.5.md).
> Epoch A began at height 185000.
> [assumeutxo-219000](https://github.com/btxchain/btx/releases/tag/assumeutxo-219000)
> remains a compiled pin (closed-shielded section loadable since
> `18cc8bd6` / [#129](https://github.com/btxchain/btx/issues/129)).
> The 199299 and 199300 snapshots are withdrawn
> ([#127](https://github.com/btxchain/btx/issues/127)). Datadirs that used them
> need a resync from empty. For this workflow, use `loadtxoutset` on a fresh
> chainstate.

This guide is the shortest path from a precompiled BTX binary to:

- wallet balance access
- shielded-wallet usage
- self-custody mining setup
- MatMul service-RPC usage for anti-spam, rate limiting, and admission control

Throughout this guide, the intended operator surface is a
fast-start validating node: a normal validating BTX node that boots from a
published rollback snapshot instead of waiting for a full historical sync
before becoming useful.

Optional Native Model Network acquire (`btx-modeld`, `btx://` URIs) is **not**
required to run a validating node, is **not** a remote inference endpoint, and
does not replace IBD or MatMul admission RPCs. After acquire, this tree can
`loadmodel` / `generatemodel` locally when the replica matches this host
([modelnet/generate.md](modelnet/generate.md)). CUDA smoke is not generate.
See [modelnet/README.md](modelnet/README.md).

For a detailed from-scratch mining-node procedure using generic `/var/btx/`
paths, see [BTX Mining Node Snapshot Runbook](btx-mining-node-snapshot-runbook.md).

## 1. Fast-sync with Assumeutxo

### Download and verify the archive

The published download is v0.34.20.

The release page offers the Linux x86-64 CPU archive, a CUDA 13 archive, and
an Apple Silicon archive. The uploads omit Qt and Windows binaries. Atlas
remains a source candidate. The published v0.34.20 CUDA 13 archive is a
Blackwell-class build. The CUDA 13 recipe lists `sm_100`, `sm_103`, `sm_110`,
`sm_120`, and `sm_121`. CUDA 13 requires a compatible NVIDIA driver on the
host. An RTX 20-series card (`sm_75`) starts and falls back to CPU. That
fallback is expected. Ampere and Ada have no matching image in that published
archive. The runtime probe rejecting compute capability below 8.0 is a
separate check from the fatbin image list. `gpu_qualified` stays false.
The Linux archives require GLIBC 2.38, GLIBCXX 3.4.32 and CXXABI 1.3.15.
Ubuntu 22.04 is below that glibc floor. Review the compatibility notes on
the release page for the exact asset. The CUDA binary does not embed the
commit. The archives include ZeroMQ. `SHA256SUMS` is unsigned.
v0.34.20 does not publish a `snapshot_manifest`, so `--preset miner`
stops. Extract the archive and use the scripts in `contrib/mining/`.
`automatic_spend_atoms` stays `"0"`. Consensus is unchanged.

Run the example in a fresh download directory to keep archive contents separate.
It selects the CPU archive. For a CUDA 13 archive, set `archive_variant=-cuda13`.

```bash
(
  set -eu
  release_tag=v0.34.20
  archive_variant=""
  asset="btx-${release_tag#v}-x86_64-linux-gnu${archive_variant}.tar.gz"
  release_url="https://github.com/btxchain/btx/releases/download/$release_tag"
  curl -fsSLO "$release_url/$asset"
  curl -fsSLO "$release_url/SHA256SUMS"
  awk -v asset="$asset" '$2 == asset { print; found = 1 } END { if (!found) exit 1 }' \
    SHA256SUMS > "$asset.sha256"
  sha256sum -c "$asset.sha256"
  tar -xzf "$asset"
)
```

`SHA256SUMS` is unsigned. A matching checksum checks that the
file matches GitHub's published bytes. It does not authenticate a signer.
The v0.34.20 upload includes `btx-release-manifest.json` with no detached
checksum signature. Use the manual steps.
Run the shipped `bin/btxd` and `bin/btx-cli` from the extracted directory.
The following examples assume that directory’s `bin/` is on your path.

Historical archive note: the v0.34.8 CUDA 12 build targeted Blackwell
(sm_100a / sm_120 / sm_120a SASS, sm_120 PTX), and was not for Ampere, Ada,
or Hopper. The v0.34.8-rc4, v0.34.8-rc2, and v0.34.8-rc1 tags are historical.

### Signed final releases: `btx-agent-setup.py`

When a GitHub release publishes `btx-release-manifest.json` and a detached
`SHA256SUMS.asc` verifiable with your trusted release key, and advertises a
matching snapshot manifest, the unattended flow is:

```bash
export GH_TOKEN="$(<github.key)"  # only needed for private GitHub releases

python3 contrib/faststart/btx-agent-setup.py \
  --repo btxchain/btx \
  --release-tag vX.Y.Z \
  --preset miner \
  --datadir="$HOME/.btx"
```

Pass the signed final tag, not an rc tag, unless that rc tag actually lists
those two assets.

Add `--start-mining` when the same command should also provision the mining
wallet/address and start the bundled live-mining supervisor after the verified
fast-start bootstrap succeeds:

```bash
python3 contrib/faststart/btx-agent-setup.py \
  --repo btxchain/btx \
  --release-tag vX.Y.Z \
  --preset miner \
  --datadir="$HOME/.btx" \
  --start-mining
```

The handoff remains fail-closed: an installer or supervisor error makes the
one-shot command fail. The supervisor starts only after validated blocks catch
up to known headers and initial block download ends, avoiding stale work during
post-snapshot catch-up. Apple Silicon keeps the supervisor's strict Metal
backend and zero-fallback defaults unless explicitly changed with an approved
backend control. Paths are made absolute before the supervisor detaches, and
credential, payout, help/foreground, and unknown pass-through options are
rejected. Omit `--start-mining` when an external service manager should consume
the generated command arrays instead.

That one command installs the correct platform archive from the published
`btx-release-manifest.json`, verifies the manifest/archive/snapshot-manifest
against `SHA256SUMS` and `SHA256SUMS.asc` for remote releases, downloads the
matching snapshot manifest, and invokes the fast-start bootstrap wrapper. The
installer keeps its temporary download cache in a sibling
`<install-dir>-agent-setup-cache` directory unless you override `--cache-dir`.
It applies only to tags that actually publish those files. Linux **signed
final** bundles may include CPU-only, CUDA 12, and CUDA 13 x86_64 archives;
see [Linux Release Build Variants](linux-release-builds.md) for the supported
GPU hardware and target-host NVIDIA driver requirements. A historical
published `linux-x86_64-cuda12` archive is Blackwell-only (`sm_100a` /
`sm_120` / `sm_120a`); do not pass `--platform linux-x86_64-cuda12` for
Ampere, Ada, Hopper, or RTX 4090. v0.34.20 publishes a CUDA 13 archive
and does not publish a CUDA 12 archive. That published CUDA 13 archive is
a Blackwell-class build. The CUDA 13 recipe lists `sm_100`, `sm_103`,
`sm_110`, `sm_120`, and `sm_121`. Ampere and Ada have no matching image
in that published archive. `--platform linux-x86_64-cuda13` selects that
fatbin. v0.34.8 did not publish `cuda13`.
For private GitHub releases, set `BTX_GITHUB_TOKEN`, `GITHUB_TOKEN`, or
`GH_TOKEN` before running the installer so it can authenticate the manifest and
archive fetches through the GitHub release asset API. The same token env vars
are also honored by `contrib/faststart/btx-faststart.py` when a snapshot
manifest or snapshot URL points at a private GitHub release asset.

If an agent needs the installed binary paths or the generated fast-start config
for follow-on automation, add `--json`. The installer now keeps bootstrap
progress on stderr and prints a clean JSON summary on stdout:

```bash
SETUP_JSON="$(python3 contrib/faststart/btx-agent-setup.py \
  --repo btxchain/btx \
  --release-tag vX.Y.Z \
  --preset miner \
  --datadir="$HOME/.btx" \
  --json)"

BTX_CLI="$(printf '%s' "$SETUP_JSON" | jq -r '.btx_cli')"
BTXD="$(printf '%s' "$SETUP_JSON" | jq -r '.btxd')"
FASTSTART_CONF="$(printf '%s' "$SETUP_JSON" | jq -r '.faststart_conf')"
```

When `--preset miner` is used, that summary also includes
`start_live_mining_command`, `stop_live_mining_command`, and
`mining_results_dir` so an unattended installer can immediately hand off to the
local mining supervisor without guessing paths.

### Historical Linux userspace notes (v0.34.8-rc1)

The published `*-x86_64-linux-gnu*.tar.gz` archives for v0.34.8-rc1 are linked
against **GLIBC_2.38** and **GLIBCXX_3.4.32**. They load on Ubuntu 24.04
(glibc 2.39) and Debian 13. They do **not** load on Debian 12 (2.36) or
Ubuntu 22.04 (2.35). `ldd` reporting no missing `.so` names is not enough:
libc and libstdc++ are present on those LTS hosts, the version nodes are not,
and libc plus libstdc++ are two separate version-node sets to check. In the
published archive, issue 169 reports `btx-cli` at `GLIBC_2.34` rather than
`2.38`, so the `btx-cli` libc floor differs from `btxd`'s.

Source builds from this tree still target the Ubuntu 22.04 / GCC 11.1+
baseline. The version-node check is in the `bin/btxd` / `bin/btx-modeld`
wrapper that `scripts/release/package_release_archive.py` generates for
archives cut from this tree: it compares `objdump -T` (or `readelf -V`)
GLIBC/GLIBCXX symbols against `getconf GNU_LIBC_VERSION` and the host
`libstdc++.so.6`, then exits 127 naming the required version. The wrapper in
the **already-published** v0.34.8-rc1 archive predates that check and only
runs the `ldd` soname preflight, so on 22.04 it execs `libexec/btxd.real` and
the raw loader error (`version 'GLIBC_2.38' not found`) is what you see. Its
apt hint also prints the Ubuntu 24.04 package spelling (`libevent-2.1-7t64`);
on 22.04 the libevent names have no `t64` suffix (`libevent-2.1-7`).

That RC did not ship a glibc-2.35 tarball. Building from source on the LTS
host is the supported path. An unprivileged workaround proven on Debian 12
(no rebuild, no root), using Debian 13 `libc6` / `libstdc++6` / `libgcc-s1`
extracted into a private prefix:

```bash
# Example debs that have been shown to work: libc6 2.41-12+deb13u4,
# libstdc++6 14.2.0-19, libgcc-s1 14.2.0-19. Do not apt-install trixie
# packages onto a bookworm or jammy system.
mkdir -p "$HOME/btxglibc"
dpkg-deb -x libc6_*.deb "$HOME/btxglibc"
dpkg-deb -x libstdc++6_*.deb "$HOME/btxglibc"
dpkg-deb -x libgcc-s1_*.deb "$HOME/btxglibc"
export BTX_GLIBC_PREFIX="$HOME/btxglibc"
./bin/btxd --version
./bin/btx-modeld --version
```

That is a lab/agent sideload, not "download and go". `bin/btxd` honors
`BTX_GLIBC_PREFIX` by exec'ing that prefix's `ld-linux-x86-64.so.2` with
`--library-path`.

### Load the current mainnet snapshot manually

1. Use an archive verified above and a fresh mainnet chainstate.
2. Download and verify the published 228000 snapshot. This snapshot release
   supplies the data file directly. The digest below is from its release page.
3. Keep the verified file's absolute path for `loadtxoutset`.
4. Use the compiled base block `0104909051a017c9045faf7382627e89c5b83c4bbd3c1270706d5d2ef2ab0c87`.

```bash
(
  set -eu
  curl -fsSLO https://github.com/btxchain/btx/releases/download/assumeutxo-228000/assumeutxo-228000.dat
  printf '%s  %s\n' \
    45392da4550a66ccd4ed949cc0e47cb2197dbf2fd238f79367c921adf8508890 \
    assumeutxo-228000.dat | sha256sum -c -
)
```

5. Create a miner-oriented `btx.conf` under the datadir:

```ini
server=1
listen=1
rpcbind=127.0.0.1
rpcallowip=127.0.0.1

# Keep peer discovery on and use DNS-only bootstrap hints.
dnsseed=1
fixedseeds=1
addnode=node.btx.dev:19335
addnode=node.btxchain.org:19335
addnode=node.btx.tools:19335

# Miner fast-start posture.
prune=4096
blockfilterindex=1
coinstatsindex=1
retainshieldedcommitmentindex=1
miningminoutboundpeers=2
miningminsyncedoutboundpeers=1
miningmaxheaderlag=8
```

6. Start the daemon.
7. Wait until the snapshot base is known in the local header chain:

```bash
btx-cli getblockheader 0104909051a017c9045faf7382627e89c5b83c4bbd3c1270706d5d2ef2ab0c87 false
```

The full snapshot base block does not need to be downloaded before loading the
snapshot. If the header is not found yet, keep `btxd` connected to peers and
retry after header sync advances.

8. Load the snapshot:

```bash
btx-cli -rpcclienttimeout=0 loadtxoutset /absolute/path/to/assumeutxo-228000.dat
```

9. Monitor background validation:

```bash
btx-cli getchainstates
```

Once the snapshot chainstate is active, wallet and mining RPCs become usable
without waiting for a full historical sync.
Mining-chain guard now reports IBD, peer, and tip-risk warnings without
blocking `getblocktemplate`. Keep DNS seed and fixed seed discovery enabled,
use DNS names rather than hard-coded peer IP addresses in any `addnode=` hints,
and monitor `getmininginfo.chain_guard` while miners keep requesting work.
When checking readiness manually, pass a BIP 9 template-request object:

```bash
btx-cli getblocktemplate '{"rules":["segwit"]}'
```

For releases that publish the required signed manifest assets, the scripts
under `contrib/faststart/` can install and bootstrap from that bundle.
The wrapper tolerates the case where a reachable peer advances the active
chainstate past the snapshot before `loadtxoutset` runs, and it mirrors
daemon-side RPC connection overrides such as `-rpcport` into its own bootstrap
RPC calls.

BTX snapshot files generated from current releases also include the shielded
state appendix needed for restart-safe snapshot operation. That means a pruned
or assumeutxo-synced node can stop and start again without needing a full
historical shielded-block replay before wallet/service RPCs become usable.

## 2. Wallet access

Transparent and combined balances:

```bash
btx-cli getbalances
btx-cli z_gettotalbalance
```

Historical/pre-sunset transparent-to-shielded compatibility flows:

```bash
btx-cli -rpcwallet=mywallet z_planshieldfunds 25.0 "btxs1..."
btx-cli -rpcwallet=mywallet z_shieldfunds 25.0 "btxs1..."
```

Do not use these as current production ingress after the v0.32 sunset: new
shielded credits are disabled by consensus. See
[btx-shielded-sweep-best-practices.md](btx-shielded-sweep-best-practices.md)
for historical chunking, fees, and stuck-transaction recovery.

## 3. Self-custody mining and useful-work APIs

Pay With Compute is separate from mining. It quotes access in Profile-1
compute units and never spends the wallet. See
[pay-with-compute.md](pay-with-compute.md).

For idle-time solo mining after a `--preset miner` install, hand the installed
binary paths and generated config directly into the helper scripts instead of
assuming `btxd` / `btx-cli` are already on `PATH`:

```bash
contrib/mining/start-live-mining.sh \
  --datadir="$HOME/.btx" \
  --conf="$FASTSTART_CONF" \
  --chain=main \
  --cli="$BTX_CLI" \
  --daemon="$BTXD" \
  --wallet=miner \
  --should-mine-command='/usr/local/bin/btx-should-mine-now'
```

If you omit `--address` / `--address-file`, the helper now loads or creates the
named wallet, writes a payout address under `$HOME/.btx/mining-ops/`, and then
starts the supervised mining loop. Auto-provisioned wallets are added to the
node's load-on-startup list so the supervisor can restart the daemon without
losing the mining wallet, and the launcher now reports an error if the
background loop dies during its initial startup verification. Stop it with:

```bash
contrib/mining/stop-live-mining.sh --results-dir="$HOME/.btx/mining-ops"
```

All three mining helper scripts now support `--help`, which is especially
useful for agentic installers and service managers that need to discover the
available flags dynamically.

Current challenge and service profile:

```bash
btx-cli getmatmulchallenge
btx-cli getmatmulchallengeprofile 1 0.25 0.75 2 35
btx-cli listmatmulservicechallengeprofiles 0.25 0.75 0.25 6 1 adaptive_window 24 4 35
btx-cli getmatmulservicechallengeprofile balanced 0.25 0.75 0.25 6 1 adaptive_window 24 4 35
btx-cli getmatmulservicechallengeplan solves_per_hour 600 0.25 0.75 adaptive_window 24 0.25 6 4 35
```

Profile-based application challenge / verification flow:

```bash
btx-cli issuematmulservicechallengeprofile \
  rate_limit \
  "signup:/v1/messages" \
  "user:alice@example.com" \
  normal \
  300 \
  0.25 \
  0.75 \
  0.25 \
  6 \
  1 \
  adaptive_window \
  24 \
  4 \
  35
btx-cli solvematmulservicechallenge '{...}' 250000
btx-cli redeemmatmulserviceproof '{...}'
```

Raw target-based application challenge / verification flow:

```bash
btx-cli getmatmulservicechallenge \
  rate_limit \
  "signup:/v1/messages" \
  "user:alice@example.com" \
  1.0 \
  300 \
  0.25 \
  0.75 \
  adaptive_window \
  24 \
  0.5 \
  3.0 \
  4 \
  35
btx-cli solvematmulservicechallenge '{...}' 250000 1500 2
btx-cli verifymatmulserviceproof '{...}'
btx-cli redeemmatmulserviceproof '{...}'
```

Batch verification / redemption:

```bash
btx-cli verifymatmulserviceproofs '[{...},{...}]'
btx-cli redeemmatmulserviceproofs '[{...},{...}]'
```

These RPCs are intended for:

- comment / signup anti-spam
- API rate limiting
- abuse-priced access to AI or compute services
- low-latency challenge issuance with cheap verification
- operator-facing capacity planning through the profile response's
  `operator_capacity` estimates
- inverse challenge planning through `getmatmulservicechallengeplan`, which
  returns both a direct issuance plan and the closest built-in profile matches

Operational note:
- issued service challenges are tracked in a persistent file-backed registry
- `redeemmatmulserviceproof` is still the correct anti-replay path for real
  admission control, and issued challenges survive normal daemon restarts
- a single-node setup uses the default per-datadir registry automatically
- a multi-node service tier can share redemption state by pointing every node
  at the same `-matmulservicechallengefile=/shared/path/...` value
- `getdifficultyhealth.service_challenge_registry` reports the registry's
  current `status`, `healthy` flag, `path`, entry count, and any
  `quarantine_path` / `error` details after a load or persist failure
- unreadable or unsupported registry files are quarantined on load so a bad
  shared state file is preserved for inspection instead of being silently reused
- `listmatmulservicechallengeprofiles` returns the built-in `easy`, `normal`,
  `hard`, and `idle` service tiers together with average-node solve-time and
  throughput estimates for the current chain, plus operator-capacity guidance
  for idle-time and service-gateway planning
- `getmatmulservicechallengeplan` is the easiest operator-facing inverse
  planner when you know the solve cadence you need instead of the raw
  solve-time target you want to issue
- `solver_parallelism` and `solver_duty_cycle_pct` let agents ask “what can a
  4-worker gateway at 35% duty cycle sustain?” without inventing their own
  difficulty math
- `issuematmulservicechallengeprofile` is the quickest operator path when you
  want network-relative difficulty without hand-picking a raw target
- both the profile and planner RPCs now return `issue_defaults` /
  `profile_issue_defaults`, which are intended to be consumed directly by
  agentic clients rather than copied into hand-maintained config
- `difficulty_policy=adaptive_window` lets issuers anchor service difficulty to
  recent chain timing, while `min_solve_time_s` / `max_solve_time_s` clamp the
  user-visible solve target into an acceptable UX envelope
- `solvematmulservicechallenge` is useful for local automation, smoke tests,
  and agent-controlled clients that want the node to solve a challenge directly
- local solvers can now pass `time_budget_ms` and `solver_threads` to keep
  challenge work inside an idle-time or background-execution budget
- `verifymatmulserviceproof` and `verifymatmulserviceproofs` accept an optional
  final boolean, `include_local_registry_status`; set it to `false` for
  stateless high-volume verification when you do not need local
  issued/redeemed/redeemable flags
- service challenges use the encoding profile selected at their anchored
  proof height. ENC-S8, ENC-BMX4C, and Phase-A ENC-BMX4C-LT challenges use
  their matching sketch implementation. Issuance, solving, and verification
  fail closed while ENC-RC, ENC-RC-COUPLED, or LT seal-as-PoW is selected:
  those regimes do not have the cheap carried-sketch proof this application
  RPC promises, and the RPC must not silently substitute BMX4C work or launch
  an unbudgeted ExactReplay

## 4. What release maintainers need to publish

To keep this workflow usable for binary users, every release should ship:

- the BTX archives for every supported platform
- the Linux x86_64 CPU-only, CUDA 12, and CUDA 13 archives
- the matching `snapshot.dat`
- a compact `snapshot.manifest.json` that records `snapshot_file_version`
- `btx-release-manifest.json` with `platform_assets` entries for the supported
  Linux CPU, Linux CUDA, macOS, and Windows archives
- `SHA256SUMS` and `SHA256SUMS.asc` covering both release assets
- updated `m_assumeutxo_data` in `src/kernel/chainparams.cpp`
- a release build that has passed the BTX assumeutxo functional coverage
- the snapshot SHA256 in the manifest and/or release notes

v0.34.20 is the shipped release. It published the Linux CPU archive, the
CUDA 13 archive, and the Apple Silicon archive, plus unsigned `SHA256SUMS`
and `btx-release-manifest.json`. It did not publish a CUDA 12 archive, a
`snapshot_manifest`, or `SHA256SUMS.asc`. A fresh mainnet chainstate uses
the compiled assumeutxo-228000 snapshot with `loadtxoutset`.

`contrib/faststart/btx-agent-setup.py` relies on the release manifest to select
the correct archive automatically, so the bundle contract matters just as much
as the snapshot itself. Prerelease / rc tags that omit
`btx-release-manifest.json` or `SHA256SUMS.asc` are unpack-the-tarball, not
agent-setup.

The release-generation helper is:

```bash
python3 contrib/devtools/generate_assumeutxo.py --help
```
