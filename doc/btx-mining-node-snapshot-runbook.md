# BTX Mining Node Snapshot Runbook

v0.34.19 is the shipped release. `v0.34.18` is the previous shipped
release. This runbook sets up a new mainnet mining node. It assumes
`btxd` and `btx-cli` already exist, either from a local build or a
pre-packaged release archive.

v0.34.19 publishes a Linux CPU archive, a CUDA 13 archive, and an Apple
Silicon archive. The published CUDA 13 archive is a Blackwell-class
build. The CUDA 13 recipe lists `sm_100`, `sm_103`, `sm_110`, `sm_120`,
and `sm_121`. An RTX 20-series card (`sm_75`) starts and falls back to
CPU. Ampere and Ada have no matching image in that published archive.
`gpu_qualified` stays false. The archives include ZeroMQ. `SHA256SUMS`
is unsigned. v0.34.19 does not publish a `snapshot_manifest`. For a
fresh mainnet chainstate, use the
compiled [assumeutxo-228000](https://github.com/btxchain/btx/releases/tag/assumeutxo-228000)
snapshot with `loadtxoutset`, as in
[btx-download-and-go.md](btx-download-and-go.md). The signed snapshot
bundle steps below apply to a release that actually publishes that
bundle.

The examples keep node data under `/var/btx/`:

- `/var/btx/data/`: node datadir
- `/var/btx/snapshots/<release>/`: downloaded snapshot bundle
- `/var/btx/logs/`: operator logs

## 1. Preflight

Commands below assume a Linux host with `jq`, `sha256sum`, and `lsof`
available. Install those through the host package manager before starting.

Create a dedicated user and directories:

```bash
sudo useradd --system --home /var/btx --shell /usr/sbin/nologin btx || true
sudo install -d -o btx -g btx -m 0750 /var/btx/data
sudo install -d -o btx -g btx -m 0750 /var/btx/logs
sudo install -d -o btx -g btx -m 0750 /var/btx/snapshots
```

Choose one of the following layouts. Use absolute paths that the `btx` user
can read and traverse. Keep these settings in the shell used for this runbook.

**Linux release archive.** Keep the extracted package together. Its launchers
in `bin/` use the neighboring `libexec/` and `lib/` directories. Set the
package root to the directory containing those directories:

```bash
BTX_ROOT=/opt/btx-0.34.19
BTX_BIN_DIR="$BTX_ROOT/bin"
BTX_MINING_DIR="$BTX_ROOT/contrib/mining"
```

**Local build.** Set the binary directory to the build output and the helper
directory to the matching source checkout:

```bash
BTX_BIN_DIR=/path/to/build/bin
BTX_MINING_DIR=/path/to/btx/contrib/mining
```

Check both executables as the service user. The optional third command prints help for the
live-mining helper used in section 8:

```bash
sudo -u btx "$BTX_BIN_DIR/btxd" -version
sudo -u btx "$BTX_BIN_DIR/btx-cli" -version
sudo -u btx "$BTX_MINING_DIR/start-live-mining.sh" --help
```

Stop any old process using the target datadir before continuing:

```bash
sudo -u btx "$BTX_BIN_DIR/btx-cli" -datadir=/var/btx/data stop || true
pgrep -af 'btxd.*-datadir=/var/btx/data' || true
lsof +D /var/btx/data | head
```

Do not run two daemons against the same datadir. If LevelDB reports a database
lock, find and stop the owning process instead of deleting lock files while a
daemon is running.

## 2. Stage And Verify The Snapshot

For v0.34.19, download and verify the published 228000 snapshot. Keep
the verified file's absolute path for `loadtxoutset`. The compiled base
block is
`0104909051a017c9045faf7382627e89c5b83c4bbd3c1270706d5d2ef2ab0c87`.

```bash
(
  set -eu
  curl -fsSLO https://github.com/btxchain/btx/releases/download/assumeutxo-228000/assumeutxo-228000.dat
  printf '%s  %s\n' \
    45392da4550a66ccd4ed949cc0e47cb2197dbf2fd238f79367c921adf8508890 \
    assumeutxo-228000.dat | sha256sum -c -
)
```

For a release that publishes a snapshot bundle, place that bundle under a
release-specific directory:

```bash
export SNAPSHOT_DIR=/var/btx/snapshots/vX.Y.Z
sudo install -d -o btx -g btx -m 0750 "$SNAPSHOT_DIR"
```

Use the newest snapshot bundle published for the release you are installing.
Operators do not need to select a snapshot file version manually; the manifest
records it for troubleshooting and `loadtxoutset` reads the snapshot file
directly.

The directory should contain:

- `snapshot.dat`
- `snapshot.manifest.json`
- `SHA256SUMS`
- `SHA256SUMS.asc`

Verify the release checksums and the manifest hash:

```bash
cd "$SNAPSHOT_DIR"
grep 'snapshot.dat$' SHA256SUMS | sha256sum -c -

EXPECTED_SHA="$(jq -r '.snapshot_sha256 // .sha256' snapshot.manifest.json)"
ACTUAL_SHA="$(sha256sum snapshot.dat | awk '{print $1}')"
test "$EXPECTED_SHA" = "$ACTUAL_SHA"

SNAPSHOT_HEIGHT="$(jq -r .height snapshot.manifest.json)"
SNAPSHOT_BLOCKHASH="$(jq -r .blockhash snapshot.manifest.json)"
SNAPSHOT_FILE_VERSION="$(jq -r '.snapshot_file_version // "unknown"' snapshot.manifest.json)"
printf 'snapshot height=%s file_version=%s blockhash=%s\n' \
    "$SNAPSHOT_HEIGHT" "$SNAPSHOT_FILE_VERSION" "$SNAPSHOT_BLOCKHASH"
```

Also verify `SHA256SUMS.asc` using the release signing key for a release
that publishes that signature. v0.34.19 `SHA256SUMS` is unsigned. The
checksum artifacts are the integrity source of truth; the JSON manifest
is the machine-readable receipt used by fast-start tooling when a release
publishes one.

## 3. Configure The Mining Node

Create `/var/btx/data/btx.conf`:

```ini
server=1
listen=1
rpcbind=127.0.0.1
rpcallowip=127.0.0.1

# Keep peer discovery enabled and use DNS-only bootstrap hints.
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

Use all three DNS bootstrap names rather than hard-coded peer IP addresses.
Peer IPs can change or become unavailable, while DNS bootstrap names can be
updated without requiring local config changes. The three names are intended to
resolve to distinct public bootstrap/archive nodes so honest miners can find
each other quickly.

Avoid `connect=`-only production mining topologies. Normal peer discovery plus
DNS bootstrap hints gives the node better peer diversity and lowers stale block
risk.

## 4. Start The Daemon

Start `btxd` and wait for RPC readiness:

```bash
sudo -u btx "$BTX_BIN_DIR/btxd" -datadir=/var/btx/data -daemonwait
sudo -u btx "$BTX_BIN_DIR/btx-cli" -datadir=/var/btx/data getblockchaininfo
```

The local block tip may still be near genesis. That is expected on a fresh
node. The snapshot can load once the snapshot base header is known; the full
base block does not need to be downloaded first.

## 5. Wait For The Snapshot Base Header

Poll the header chain for the snapshot base block hash. Use non-verbose
`getblockheader ... false`; the full block does not need to be on disk.
For v0.34.19 that hash is the compiled 228000 base
`0104909051a017c9045faf7382627e89c5b83c4bbd3c1270706d5d2ef2ab0c87`.
For a release that publishes `snapshot.manifest.json`, read the hash from
that manifest.

```bash
# v0.34.19 compiled 228000 base:
SNAPSHOT_BLOCKHASH=0104909051a017c9045faf7382627e89c5b83c4bbd3c1270706d5d2ef2ab0c87
# A release that publishes a snapshot manifest:
# SNAPSHOT_BLOCKHASH="$(jq -r .blockhash "$SNAPSHOT_DIR/snapshot.manifest.json")"

until sudo -u btx "$BTX_BIN_DIR/btx-cli" \
    -datadir=/var/btx/data \
    getblockheader "$SNAPSHOT_BLOCKHASH" false >/dev/null 2>&1
do
    sudo -u btx "$BTX_BIN_DIR/btx-cli" -datadir=/var/btx/data getblockchaininfo \
        | jq '{blocks, headers, initialblockdownload}'
    sleep 5
done
```

If this does not advance, check outbound connectivity and DNS resolution for
the configured bootstrap name. Do not treat a low local block height as a
snapshot failure when headers are still syncing.

## 6. Load The Snapshot

Run `loadtxoutset` with an unlimited CLI timeout. For v0.34.19, pass the
verified `assumeutxo-228000.dat` path. For a release that publishes a
snapshot bundle, pass `"$SNAPSHOT_DIR/snapshot.dat"`:

```bash
# v0.34.19:
sudo -u btx "$BTX_BIN_DIR/btx-cli" \
    -datadir=/var/btx/data \
    -rpcclienttimeout=0 \
    loadtxoutset /absolute/path/to/assumeutxo-228000.dat \
    | tee /var/btx/logs/loadtxoutset.json
# A release that publishes a snapshot bundle:
# loadtxoutset "$SNAPSHOT_DIR/snapshot.dat"
```

Expected output includes:

- `coins_loaded`
- `tip_hash` equal to the snapshot base block hash
- `base_height` equal to the snapshot height
- `shielded_retention_profile`

After success, inspect the active chainstates:

```bash
sudo -u btx "$BTX_BIN_DIR/btx-cli" -datadir=/var/btx/data getchainstates
sudo -u btx "$BTX_BIN_DIR/btx-cli" -datadir=/var/btx/data getblockchaininfo
```

The snapshot chainstate should be active at or beyond the snapshot base height,
and background validation should continue from genesis until it validates the
snapshot base.

## 7. Verify Restart Safety

Before handing the node to mining automation, confirm the datadir can restart
from the snapshot state:

```bash
sudo -u btx "$BTX_BIN_DIR/btx-cli" -datadir=/var/btx/data stop

until ! pgrep -af 'btxd.*-datadir=/var/btx/data' >/dev/null; do
    sleep 1
done

sudo -u btx "$BTX_BIN_DIR/btxd" -datadir=/var/btx/data -daemonwait
sudo -u btx "$BTX_BIN_DIR/btx-cli" -datadir=/var/btx/data getblockchaininfo
```

The daemon should reopen the snapshot chainstate and continue syncing without
requiring historical pre-snapshot block files.

## 8. Mining Readiness

Check mining state:

```bash
sudo -u btx "$BTX_BIN_DIR/btx-cli" -datadir=/var/btx/data getmininginfo
```

The chain guard may report:

- `reason=initial_block_download`
- insufficient outbound peers
- no near-tip synced outbound peers

Those states are expected while the node catches up from the snapshot height to
the current tip. They are warnings and recovery triggers, not stop signals:
keep miners requesting work while the node catches up.

If using the bundled live-mining helper, point it at the same datadir, config,
and binaries. Use the paths selected in preflight:

```bash
sudo -u btx "$BTX_MINING_DIR/start-live-mining.sh" \
    --datadir=/var/btx/data \
    --conf=/var/btx/data/btx.conf \
    --chain=main \
    --cli="$BTX_BIN_DIR/btx-cli" \
    --daemon="$BTX_BIN_DIR/btxd" \
    --wallet=miner
```

If you mine through another supervisor or pool integration, use
`getmininginfo` and `getblocktemplate` as readiness gates. `getblocktemplate`
requires a BIP 9 template-request object; on mainnet, call it with the `segwit`
rule:

```bash
sudo -u btx "$BTX_BIN_DIR/btx-cli" \
    -datadir=/var/btx/data \
    getblocktemplate '{"rules":["segwit"]}'
```

On current nodes, `chain_guard.should_pause_mining` is retained only for
compatibility and should remain `false`. Use `chain_guard.healthy`, `reason`,
and `recommended_action` to drive peer remediation and alerts without taking
hashrate offline.

## 9. Cleanup

After `loadtxoutset` succeeds and restart has been verified, the snapshot file
is no longer needed by the node:

```bash
sudo rm -f "$SNAPSHOT_DIR/snapshot.dat"
```

Keep the manifest, checksum files, and `loadtxoutset.json` for auditability.

## Troubleshooting

`Unable to load UTXO snapshot: The base block header ... must appear in the headers chain`

The node has not seen the snapshot base header yet. Keep the daemon running,
verify peer connectivity, and rerun the non-verbose `getblockheader` poll.

`Assumeutxo height in snapshot metadata not recognized`

The binary does not contain compiled assumeutxo metadata for that snapshot
height/block hash. Use the matching release binary or rebuild from source that
contains the snapshot entry in `src/kernel/chainparams.cpp`.

`Unable to load UTXO snapshot: could not load BTX shielded snapshot section`

Use a current binary and a current BTX snapshot. Post-recovery-exit pruned
nodes need a restart-safe shielded appendix that includes recovery-exit
commitments, currently snapshot version 8 or newer. A UTXO-only snapshot or an
older shielded appendix can only be repaired by replaying historical blocks,
which `prune=600` nodes usually no longer have. In that case, use a current
snapshot asset, a non-pruned datadir, or redownload/reindex from peers.

Database lock errors

Another process is using the datadir. Stop it cleanly with `btx-cli stop`, then
check `pgrep` and `lsof`. Do not start a second daemon against the same datadir.

Mining guard remains unhealthy after the snapshot loads

This is normally expected until the node catches up and has enough useful
outbound peers. Keep miners running, then check `getmininginfo.chain_guard`,
`getpeerinfo`, `getblockchaininfo.blocks`, and `getblockchaininfo.headers` to
confirm the warnings clear.
