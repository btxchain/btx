# BTX Fast-Start Validating Nodes

v0.34.20 is the shipped release. `v0.34.19` is the previous shipped release.
Published archives are **v0.34.20**. Fast-start changes sync mechanics, not
consensus activation or verification authority. Use
[Download-and-Go](../../doc/btx-download-and-go.md) for the current downloads
and their manual installation steps. Historical `v0.34.8-rc4` and
`v0.34.9-dev.pr198*` remain on GitHub and are not recut.
Epoch A (height 185000) is live, and since 0.34.12 the highest compiled
assumeutxo pin is height **228000** (219000 is still compiled). A near-tip
claimed block
still requires Profile 1 ExactReplay even when historical state was bootstrapped
from a snapshot; checkpoint/assumeutxo trust must be disclosed rather than
described as replay of all history. Profile 2 is reserved for a later
proof-authoritative epoch. Shipping notes:
[`doc/release-notes-0.34.20.md`](../../doc/release-notes-0.34.20.md).
Previous shipped notes stay in
[`doc/release-notes-0.34.19.md`](../../doc/release-notes-0.34.19.md).
Historical 0.34.9 notes stay in
[`doc/release-notes/release-notes-0.34.9.md`](../../doc/release-notes/release-notes-0.34.9.md).
See
[`doc/btx-matmul-v4.7-transition-roadmap.md`](../../doc/btx-matmul-v4.7-transition-roadmap.md).

This directory contains the first-run bootstrap wrapper for operators who want
to:

1. fetch the latest matching snapshot for a chain,
2. load it with `loadtxoutset`,
3. keep an eye on background validation with `getchainstates`.

The scripts are intentionally small and composable. They do not try to invent a
canonical snapshot distribution system for BTX. Instead, they support either:

- a direct `--snapshot-url` plus `--snapshot-sha256`, or
- a JSON manifest that maps each chain name to the published snapshot metadata, or
- the compact per-release `snapshot.manifest.json` emitted by
  `contrib/devtools/generate_assumeutxo.py`.

For manual installs, use a snapshot that matches a pin compiled into the
binary. Signed one-shot installs use the snapshot manifest advertised by the
release manifest. The compact manifest records `snapshot_file_version`
for troubleshooting; the wrapper and `loadtxoutset` read the snapshot file
directly and do not require operators to choose a snapshot format manually.

Entry points

- `btx-agent-setup.py` installs the right published binary archive for the
  current platform from a GitHub release bundle and can immediately hand off to
  the fast-start bootstrap flow.
- `miner-faststart.sh` starts the bootstrap flow with the miner-oriented preset.
- `service-faststart.sh` starts the bootstrap flow with the service-oriented preset.
- `btx-faststart.py` is the shared orchestrator and can be called directly.

Current support matrix

- `main`: supported with compiled assumeutxo metadata and published release snapshots
- `regtest`: supported for default-consensus dev/test flows
- `testnet`, `testnet4`, `signet`: unsupported for fast-start until `src/kernel/chainparams.cpp` gains real assumeutxo entries for those chains

For a detailed from-scratch mining-node procedure using generic `/var/btx/`
paths, see [BTX Mining Node Snapshot Runbook](../../doc/btx-mining-node-snapshot-runbook.md).

Presets

- `miner` keeps the node in a compact, mining-friendly state:
  `prune=4096`, `blockfilterindex=1`,
  `retainshieldedcommitmentindex=1`, and conservative outbound-peer floors for
  mining.
- `service` keeps the node in a service-oriented state:
  `prune=0`, `txindex=1`, `blockfilterindex=1`, and
  `retainshieldedcommitmentindex=1`.

BTX now treats retained shielded commitment indexing as the normal
operator-facing posture because it keeps restart and snapshot recovery fast for
wallet, mining, and service users. The fast-start presets still write
`retainshieldedcommitmentindex=1` explicitly so the generated config remains
clear and portable; use `retainshieldedcommitmentindex=0` only if you
intentionally want the slower externalized path.

The recommended miner fast-start config shape is:

```ini
server=1
listen=1
rpcbind=127.0.0.1
rpcallowip=127.0.0.1
dnsseed=1
fixedseeds=1
addnode=node.btx.dev:19335
addnode=node.btxchain.org:19335
addnode=node.btx.tools:19335
prune=4096
blockfilterindex=1
# keep shielded commitment index on disk (faster restart; default).
retainshieldedcommitmentindex=1
# chain guard reports mining risk and self-heals peers; it does not stop work.
miningchainguard=1
miningminoutboundpeers=0
miningminsyncedoutboundpeers=0
miningmaxheaderlag=8
# Default: this node ExactReplays. No attestor pin.
# The network designates no canonical ExactReplay attestors.
matmulvalidation=consensus
```

DNS/`addnode` is peer introduction, not attestation authority. After the
daemon is up, `getmatmultrustedstatus` on this default shows
`configured=false`. That is expected. There is no shipped attestor set.

Trusted-mirror is an explicit opt-in for machines that cannot ExactReplay.
Pass `--matmul-validation=trusted` and repeat `--matmul-trusted-pubkey`
for attestors you independently trust and can reach (prefer M≥2). Discover
reachable attestors/archives via the `MATMUL_ATTESTATION_ARCHIVE` /
`MATMUL_TRUSTED_MIRROR` service flags. Confirm on **local** RPC that
`trusted_signer_pubkeys` matches the keys you listed. Do not scrape signer
pubs from a random remote RPC. Do not load a signer WIF on a miner.

```bash
contrib/faststart/miner-faststart.sh \
  --datadir="$HOME/.btx" \
  --chain=main \
  --matmul-validation=trusted \
  --matmul-trusted-pubkey=<compressed-secp256k1-you-trust> \
  --matmul-trusted-pubkey=<second-independent-attestor> \
  --matmul-trusted-threshold=2
```

Use DNS names rather than hard-coded peer IP addresses in configs and runbooks.
Peer IPs can change or disappear; DNS bootstrap names can be updated without
requiring every miner to edit local config. Use all three public bootstrap DNS
names so honest miners converge on the same peer fabric quickly. Avoid
`connect=`-only production mining topologies because they bypass normal peer
diversity and can increase stale block risk. Mining-chain guard keeps honest
miners working through fork-risk warnings, IBD, network-disabled, no-tip, and
local-behind-peer-median states. Those states are reported through mining RPCs
and trigger peer recovery where possible instead of turning unattended miners
off.

For horizontally scaled service gateways, add
`--matmul-service-challenge-file=/shared/path/matmul_service_challenges.dat`
so every issuer/redeemer node points at the same shared challenge registry.

The wrapper writes its generated config and downloaded snapshot under
`<datadir>/faststart/`, so the workflow is isolated from an operator's existing
`btx.conf`.

By default `btx-agent-setup.py` keeps its download cache in a sibling
`<install-dir>-agent-setup-cache` directory so the extracted install tree stays
clean. Pass `--cache-dir` if you want that cache somewhere else.

Published release bundles should also include `btx-release-manifest.json`.
That manifest advertises `platform_assets`, which map the release archives for
Linux/macOS/Windows to stable platform ids such as `linux-x86_64` and
`macos-arm64`. Linux CUDA release archives use the explicit ids
`linux-x86_64-cuda12` and `linux-x86_64-cuda13`; see
[`doc/linux-release-builds.md`](../../doc/linux-release-builds.md) for the
hardware and driver matrix. `btx-agent-setup.py` consumes that manifest so
binary users can install the right archive without hard-coding filenames. For
remote release URLs, the installer now treats `SHA256SUMS` as the source of
truth for the manifest, archive, and snapshot-manifest hashes, and it verifies
`SHA256SUMS.asc` when the release advertises one. Use
`--allow-unsigned-release` only for intentionally unsigned test bundles.
If the GitHub repository or release is private, export `BTX_GITHUB_TOKEN`,
`GITHUB_TOKEN`, or `GH_TOKEN` before running the installer so it can
authenticate the manifest and archive downloads through the GitHub release
asset API. `btx-faststart.py` honors the same env vars for private snapshot
manifest and snapshot asset URLs.
The canonical platform archives also now include the helper scripts in this
directory, the mining helpers under `contrib/mining/`, and
`doc/btx-download-and-go.md`, so a direct archive extraction still gives the
operator the documented fast-start entry points without needing a second repo
checkout.
Release bundles may also publish signer-qualified Guix attestation assets under
the manifest's `attestation_assets` list. The installer ignores those
provenance files, but they are part of the intended operator-facing release
contract for reproducible major-architecture builds.

One-shot install + bootstrap for a signed release

Use these examples only with a tag that publishes a release manifest,
signed checksums and a matching snapshot manifest. Set `SIGNED_RELEASE_TAG`
to that tag. For the current unsigned uploads, follow
[the manual steps](../../doc/btx-download-and-go.md#download-and-verify-the-archive).

```bash
python3 contrib/faststart/btx-agent-setup.py \
  --repo btxchain/btx \
  --release-tag "${SIGNED_RELEASE_TAG:?set a signed release tag}" \
  --preset service \
  --datadir="$HOME/.btx-service"
```

The `v0.34.8` example and its prereleases `v0.34.8-rc4`, `v0.34.8-rc2`, and
`v0.34.8-rc1` are historical.

For a self-custody miner, installation, verified snapshot bootstrap, wallet
provisioning, and live-mining supervisor startup can be handed off in one
command:

```bash
python3 contrib/faststart/btx-agent-setup.py \
  --repo btxchain/btx \
  --release-tag "${SIGNED_RELEASE_TAG:?set a signed release tag}" \
  --preset miner \
  --datadir="$HOME/.btx" \
  --start-mining
```

`--start-mining` is accepted only with `--preset=miner`. It starts the bundled
`contrib/mining/start-live-mining.sh` after fast-start succeeds, so the same
wallet provisioning, backend enforcement, peer recovery, PID files, and logs
used by the standalone helper remain authoritative. Use
`--mining-wallet=NAME`, `--mining-results-dir=PATH`, or repeated approved
`--mining-arg=VALUE` options for operator overrides. Values beginning with
`--` must use the `--mining-arg=--option=value` form. The allowlist covers RPC
port, peer, sleep/idle-gate, node PID-file, and mining-backend controls. Treat
an idle-gate command as trusted local code. Core handoff arguments, payout
addresses, credentials, foreground/help modes, and unknown options are rejected.
Filesystem paths are normalized before detaching so the generated start and
stop commands remain consistent across working directories.

The installer rejects `--start-mining` together with `--no-start-daemon` or
`--follow`: the supervisor requires the daemon, and a followed bootstrap does
not return to perform the mining handoff. After bootstrap returns, the installer
also waits until block validation has caught up to known headers and the daemon
has left initial block download; a timeout fails closed before the supervisor
starts. In `--json` mode, bootstrap and supervisor output stay on stderr while
the final summary reports `"mining_sync_ready": true`,
`"mining_started": true`, and the exact start/stop command arrays.

That flow:

1. downloads `btx-release-manifest.json`,
2. verifies the manifest against `SHA256SUMS` and `SHA256SUMS.asc` for remote releases,
3. selects the matching binary archive for the current platform,
4. verifies the archive and `snapshot.manifest.json`,
5. extracts `btxd` / `btx-cli` plus the bundled helper scripts/docs,
6. runs `btx-faststart.py` with the chosen preset.

## Operator notes (0.34.19)

FastStart refuses a Unix archive whose `btxd` or `btx-cli` launcher is not
executable, before replacing the install.

With `BTX_AUTO_RESTART=0`, an upgrade does not stop a node that is already
serving the release current points at. A failed cold start restores the
previous launcher and does not start a node the operator had left stopped.

FastStart drops `Authorization` when a redirect changes scheme, host, or port,
or when the next URL is not https. `btx-agent-setup.py` does the same, and it
refuses a download that has no SHA-256.

The published download is v0.34.20.

Machine-readable install summary

`btx-agent-setup.py --json` now keeps bootstrap chatter on stderr and prints a
clean JSON summary to stdout. That makes it safe for agentic installers to
capture the installed binary paths and the generated fast-start config before
handing off to mining or service automation:

```bash
SETUP_JSON="$(python3 contrib/faststart/btx-agent-setup.py \
  --repo btxchain/btx \
  --release-tag "${SIGNED_RELEASE_TAG:?set a signed release tag}" \
  --preset miner \
  --datadir="$HOME/.btx" \
  --json)"

BTX_CLI="$(printf '%s' "$SETUP_JSON" | jq -r '.btx_cli')"
BTXD="$(printf '%s' "$SETUP_JSON" | jq -r '.btxd')"
FASTSTART_CONF="$(printf '%s' "$SETUP_JSON" | jq -r '.faststart_conf')"

contrib/mining/start-live-mining.sh \
  --datadir="$HOME/.btx" \
  --conf="$FASTSTART_CONF" \
  --chain=main \
  --cli="$BTX_CLI" \
  --daemon="$BTXD" \
  --wallet=miner \
  --should-mine-command='/usr/local/bin/btx-should-mine-now'
```

When `--preset miner` is used, the JSON summary also includes
`start_live_mining_command` and `stop_live_mining_command` arrays for direct
handoff into unattended mining supervisors.

Manifest shape

The preferred per-release manifest emitted by
`contrib/devtools/generate_assumeutxo.py` includes the snapshot height, base
block hash, file version, and checksum:

```json
{
  "chain": "main",
  "height": 123456,
  "blockhash": "...",
  "snapshot_file_version": 7,
  "snapshot_sha256": "...",
  "asset_url": "https://.../snapshot.dat"
}
```

The wrapper also accepts a chain-mapped manifest:

```json
{
  "main": {
    "url": "https://.../main-snapshot.dat",
    "sha256": "..."
  },
  "regtest": {
    "url": "https://.../regtest-snapshot.dat",
    "sha256": "..."
  }
}
```

You can keep a local copy as `contrib/faststart/snapshot-manifest.json`, or
pass `--snapshot-manifest=/path/to/manifest.json` or
`--snapshot-url=https://...` directly. If those URLs point at a private GitHub
release, `btx-faststart.py` also honors `BTX_GITHUB_TOKEN`, `GITHUB_TOKEN`, or
`GH_TOKEN` for the manifest and snapshot asset downloads.

A manifest entry by itself is not enough for public test chains. `loadtxoutset`
will still reject snapshots for `testnet`, `testnet4`, or `signet` until the
corresponding serialized hash and block metadata are compiled into
`src/kernel/chainparams.cpp`.

Example

```bash
contrib/faststart/miner-faststart.sh \
  --datadir="$HOME/.btx" \
  --chain=main \
  --snapshot-manifest="$HOME/btx-snapshot-manifest.json"
```

The wrapper reports bootstrap completion when `getchainstates` shows one
chainstate with `validated: true`. It exits immediately on completion unless
`--follow` is set, in which case it keeps reporting changes. The snapshot
base hash can remain visible until the next restart. Mining
readiness also requires catching up to known headers and leaving initial block
download. If the active chain has already superseded the snapshot when loading
it, the wrapper continues with that chainstate.

Once the snapshot is loaded, ending the wrapper (for example with Ctrl-C) leaves
the node running. If the bootstrap fails or is interrupted before that, the
wrapper stops a node that it started itself, and says whether the node accepted
the stop.

Daemon-side RPC connection overrides such as `--daemon-arg=-rpcport=...` are
also mirrored into the wrapper's internal `btx-cli` calls automatically.
The snapshot base block must be known in the local header chain before
`loadtxoutset` can activate it; the wrapper waits for headers using the
manifest block hash and does not require the full base block to be downloaded.

Service-gateway example with a shared redeem registry:

```bash
contrib/faststart/service-faststart.sh \
  --datadir="$HOME/.btx-service-a" \
  --chain=main \
  --snapshot-manifest="$HOME/btx-snapshot-manifest.json" \
  --matmul-service-challenge-file=/srv/btx-shared/matmul_service_challenges.dat
```

Adaptive service-challenge example:

```bash
btx-cli listmatmulservicechallengeprofiles 0.25 0.75 0.25 6 1 adaptive_window 24 4 35
btx-cli getmatmulservicechallengeprofile balanced 0.25 0.75 0.25 6 1 adaptive_window 24 4 35
btx-cli getmatmulservicechallengeplan solves_per_hour 600 0.25 0.75 adaptive_window 24 0.25 6 4 35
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
```

Real admission control should still use `redeemmatmulserviceproof`; the local
`solvematmulservicechallenge` RPC is mainly for integration testing and
agent-controlled clients. The profile-based issuance path is the recommended
operator default because it maps directly onto the built-in `easy`, `normal`,
`hard`, and `idle` tiers, returns average-node pacing estimates, and now
includes operator-capacity guidance for planning how much challenge volume a
node can sustain during idle-time or service-gateway workloads.
`getmatmulservicechallengeplan` adds the inverse planner for “I need N
solves/hour with this worker budget”; it returns the direct issuance defaults
plus the closest built-in profile matches for the current network state.

For agentic clients that do solve locally, `solvematmulservicechallenge` now
accepts optional `time_budget_ms` and `solver_threads` arguments so a client
can cap how long or how wide the local solver runs in the background.
High-volume verification services can keep proof checking stateless by passing
`false` as the final argument to `verifymatmulserviceproof` or
`verifymatmulserviceproofs`, which skips the local/shared issued-challenge
registry lookup and omits the local issuance/redeem fields from the result.

Service challenges follow the encoding profile at their anchored proof height.
The RPC supports the carried-sketch ENC-S8, ENC-BMX4C, and Phase-A
ENC-BMX4C-LT profiles. It fails closed for ENC-RC, ENC-RC-COUPLED, and LT
seal-as-PoW rather than silently accepting a different workload or starting an
unbudgeted ExactReplay. Operators at those profiles should use a separate
admission mechanism until a budgeted, cheaply verifiable service-proof format
is defined.

Operators can watch `getdifficultyhealth` for
`service_challenge_registry.status`, `healthy`, `path`, and `quarantine_path`.
If a shared registry file is unreadable or on an unsupported version, the node
now quarantines that file instead of silently reusing it.

For the miner preset, `contrib/mining/start-live-mining.sh` now understands the
fast-start-generated `--conf`, `--chain`, and custom `--rpcport` settings, and
it auto-provisions the named mining wallet plus an address file when you do not
pass `--address` / `--address-file`. The mining helpers now also support
`--help`, which is useful when an installed binary bundle is being driven by an
agent instead of a hand-maintained shell profile. Auto-provisioned mining
wallets are added to the node's load-on-startup list so supervised daemon
restarts keep mining working, and the launcher now fails early if the
background loop dies before its initial startup check completes.
