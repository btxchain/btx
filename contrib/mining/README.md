Mining Operator Helpers
-----------------------

These helpers follow the active chain parameters. The MatMul v4.7 branch
stages Epoch A on mainnet at one release-selected block height `H_A`. Epoch A uses Profile 1 with
ExactReplay authority and optional shadow proofs. Epochs B/C introduce
mandatory and then authoritative Profile 1 proofs, and Epoch D separately
selects Profile 2. Do not configure Profile 2 as an interim ExactReplay
default. See
[the transition roadmap](../../doc/btx-matmul-v4.7-transition-roadmap.md).

This directory contains optional operator tooling for local solo-mining
workflows. These scripts are not required for `getblocktemplate` / external
miner setups, but they provide a safer starting point than ad-hoc shell loops
when driving `generatetoaddress` directly against a BTX node.

If you are standing up a service-admission or agent-gating node, start with
`contrib/faststart/README.md` and `doc/btx-download-and-go.md` instead of the
helpers in this directory. Those docs cover the profile-based challenge catalog
and the `issuematmulservicechallengeprofile` issuance path.

The v0.34.19 Linux x86-64 CPU archive includes these four shell helpers:
- `start-live-mining.sh`: starts the health-aware local mining supervisor in the background after preflighting `jq`, and now auto-creates / loads the mining wallet plus address file when you do not pass `--address` or `--address-file`. Use `--foreground` when a service manager such as launchd, systemd, or tmux should supervise the loop process directly.
- `live-mining-loop.sh`: continuously mines to a configured address while logging `getmininginfo.chain_guard` warnings and using those warnings to refresh peers instead of stopping nonce production. The optional local idleness gate can still be used when the operator explicitly wants workstation-idle mining only.
- `stop-live-mining.sh`: stops the supervisor and any lingering `generatetoaddress` worker.
- `backup-wallet.sh`: creates a wallet bundle with `backupwalletbundle` by default. Use `--format=legacy` for the raw `backupwallet`, descriptor and metadata exports.

Two additional helpers are available from the matching source checkout:
- [`live-mining-loop.py`](live-mining-loop.py): a leaner RPC-keepalive variant of `live-mining-loop.sh`. A single long-running Python process holds one HTTP connection to the JSON-RPC endpoint instead of forking `btx-cli` once per iteration. Use this when the per-spawn cost of the shell loop is the dominant operational concern — for example, on macOS hosts where every fork triggers `syspolicyd` and `XprotectService` malware checks, which at one-second cadence can keep those system services warm continuously and induce thermal throttling. It does not include the supervisor's chain-guard reaction, peer remediation, or daemon restart logic, so it expects a separately-monitored healthy node.
- [`test-live-mining-loop-health.sh`](test-live-mining-loop-health.sh): deterministic self-test for the supervisor restart path.

Best practices:
- Keep unattended miners asking for work whenever the local node can build valid templates. Watch `getmininginfo.chain_guard` and `getmininginfo.fork_health` for warnings, but do not turn peer disagreement or fork pressure into an automatic mining stop.
- On Apple Silicon mining hosts, the supervisor now defaults to the strict
  optimized Metal posture: `BTX_MATMUL_BACKEND=metal`,
  `BTX_MATMUL_REQUIRE_BACKEND=metal`, `BTX_MATMUL_GPU_INPUTS=1`,
  `--daemonize=0`, and `--max-backend-fallbacks=0`. The loop fails closed if
  `getmininginfo.backend_runtime.active_backend` is not `metal` or if Metal
  records any digest or nonce-seed pre-hash GPU-to-CPU fallback. Override those
  defaults only for controlled benchmarking or a host-specific workaround.
- Avoid `connect=`-only islands for normal operation; prefer normal peer discovery plus optional `addnode=` hints.
- Keep the mining reward wallet backed up with descriptors, not just the SQLite wallet file.
- Prefer `btxd` / `btx-cli` in automation and service files.
- For production-scale mining, use `getblocktemplate` / `submitblock` and external workers. The scripts here are mainly for solo mining and operator automation.
- For a first-run install of the v0.34.19 release, extract the release
  CPU archive and follow the shell supervisor quick start below. `--preset miner` stops on
  that release: the preset requires `snapshot_manifest`, and v0.34.19 does
  not publish one. The published v0.34.19 CUDA 13 archive is a
  Blackwell-class build. The CUDA 13 recipe lists `sm_100`, `sm_103`,
  `sm_110`, `sm_120`, and `sm_121`. An RTX 20-series card (`sm_75`)
  starts and falls back to CPU. Ampere and Ada have no matching image
  in that published archive. `gpu_qualified` stays false. The archives
  include ZeroMQ. `SHA256SUMS` is unsigned. `v0.34.18` is the previous
  shipped release. See
  [doc/linux-release-builds.md](../../doc/linux-release-builds.md).
- For idle-time mining on workstations, use the supervisor scripts so the
  node can opportunistically mine while the GPU
  or host is otherwise unused, then stop cleanly when you need the machine
  back.
- Set `--should-mine-command='...'` or `BTX_MINING_SHOULD_MINE_COMMAND` only
  for workstation-idle mining. That operator-provided probe exits `0` when the
  machine is idle enough to mine; unlike chain-guard warnings, a non-zero probe
  result intentionally suppresses local mining because the operator asked for
  that local-resource policy.
- The supervisor now scopes forced restarts to its own node PID file instead of
  matching `btxd` globally, so multiple local nodes can coexist without one
  mining loop killing the others.
- `stop-live-mining.sh` now only stops the supervised loop PID recorded in the
  results directory, so shutting down one helper instance does not kill
  unrelated `btxd` or `btx-cli generatetoaddress` processes on the same host.
  If a crash or reboot left the PID file behind and its PID now belongs to
  another process, `stop-live-mining.sh` leaves that process alone and
  `start-live-mining.sh` starts a new supervisor.
- When a process supervisor starts mining at boot or login, run
  `start-live-mining.sh --foreground` from a stable `WorkingDirectory` and let
  the supervisor restart that process. Detached mode is intended for interactive
  starts; it records its child PID and forces that child to start from
  `--launch-cwd` or the results directory so it does not inherit an unusable
  working directory from a stale terminal, mount, or macOS privacy boundary.
- `live-mining-loop.sh` keeps mining through chain-guard warnings, including
  IBD, local-behind-peer-median, local-ahead observations, insufficient
  near-tip quorum, disabled networking, or deferred reorg candidates. Peer
  disagreement and fork pressure are logged and may trigger peer refreshes; the
  supervisor only restarts for real RPC/node stalls, not for guard warnings.
- Daemon-only mining nodes also get peer recovery now. When
  `getblocktemplate`, MatMul challenge, or the background mining watcher sees
  an unhealthy chain guard, `btxd` periodically enrolls
  the built-in public mesh (`node.btx.dev`, `node.btxchain.org`,
  `node.btx.tools`) in the runtime addnode set in addition to requesting extra
  automatic outbound and block-relay peers. Use
  `-miningchainguarddefaultmesh=0` only for controlled deployments with an
  explicit peer policy, or adjust
  `-miningchainguardmeshrefreshseconds` to change the default 60-second
  throttle. With `-connect`, `-maxconnections=0` or an `-onlynet` that
  excludes IPv4 and IPv6, the default is 0 unless `-miningpeermesh` is set.
- Reorg hysteresis is still the first line of defense against long-lived
  competing branches. The default emergency profile protects every active-chain
  rewrite (`reorghysteresisdepth=0`) and requires the candidate branch to exceed
  the old tip by the configured extra-work margin
  (`reorghysteresisworkmargin=2`) before automatic activation. Setting
  `reorghysteresisworkmargin=0` disables that extra-work requirement and should
  only be used for controlled recovery. Valid competing headers are not treated
  as malicious by themselves, because banning every peer that has seen a
  work-bearing fork can partition honest nodes. The supervisor instead refreshes
  toward the public mesh and away from stale/unreachable peers while the daemon
  discourages peers that deliver full blocks failing high-confidence
  shielded/recovery consensus checks.
- For service-gateway or agentic challenge workloads, use the fast-start
  service preset and inspect the profile's `operator_capacity` estimates when
  deciding whether one node, a shared registry, or a wider deployment is the
  right fit for the expected challenge volume. `getmatmulservicechallengeplan`
  is the quickest inverse planner when you know the target solves/hour or
  mean-seconds-between-solves you want to sustain.
- When a mining host also serves admission-control traffic, monitor
  `getdifficultyhealth.service_challenge_registry` so registry corruption or a
  shared-file lock problem is visible immediately instead of surfacing only as
  redeem failures.
- If your node was started from a generated fast-start config or a non-default
  RPC port, pass `--conf=...`, `--chain=...`, and `--rpcport=...` to the
  helpers so the supervisor talks to the same daemon instance that
  `btx-agent-setup.py` bootstrapped.

Quick start:

For the v0.34.19 Linux CPU archive, install `jq` and start your node normally.
Once it is synced and answering RPC, run the following from the extracted
archive root, using the same datadir as your node. This starts mining and can
create or load the `miner` wallet and generate its payout address.

```bash
contrib/mining/start-live-mining.sh \
  --cli="$PWD/bin/btx-cli" --daemon="$PWD/bin/btxd" \
  --datadir="$HOME/.btx" --wallet=miner
```

The v0.34.19 release does not publish `snapshot_manifest`, so the
`--preset miner` examples below apply to other releases supplying one.

For a release that does publish `snapshot_manifest`, the verified install,
AssumeUTXO bootstrap, mining-wallet provisioning, and supervisor handoff is one
command:

```bash
python3 contrib/faststart/btx-agent-setup.py \
  --repo btxchain/btx \
  --release-tag v0.34.8 \
  --preset miner \
  --datadir="$HOME/.btx" \
  --start-mining
```

The command returns only after the fast-start bootstrap succeeds and
block validation catches up to known headers, then waits for
`start-live-mining.sh` to pass its initial startup check. This prevents mining
against a tip that is still moving during post-snapshot catch-up. It does not
duplicate the supervisor: repeated runs keep the existing PID-file idempotency.
Pass approved supervisor options with repeated `--mining-arg=VALUE` arguments;
credentials, payout overrides, process-mode changes, and unknown options are
rejected by the installer.

For scripts that need to inspect or modify the generated handoff instead, omit
`--start-mining` and consume the JSON command arrays:

```bash
SETUP_JSON="$(python3 contrib/faststart/btx-agent-setup.py \
  --repo btxchain/btx \
  --release-tag v0.34.8 \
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

If you omit `--address` / `--address-file`, `start-live-mining.sh` now loads or
creates the named wallet, writes a fresh payout address into
`$DATADIR/mining-ops/<wallet>-mining-address.txt`, and starts the supervised
loop with that address automatically. Auto-provisioned wallets are now added to
the node's load-on-startup list so the supervised loop can restart `btxd`
without losing the mining wallet, and `start-live-mining.sh` now fails fast if
the background loop dies during its initial startup check. In `--json` mode,
the installer keeps its progress on stderr so the command substitution above
receives only the JSON summary. The summary also includes
`start_live_mining_command` / `stop_live_mining_command` arrays when
`--preset miner` is used.

The supervisor actively re-seeds peer discovery when
`getmininginfo.chain_guard.reason=insufficient_peer_consensus` or the healthy
peer mix drops too low. By default it uses the public BTX bootstrap mesh
`node.btx.dev:19335,node.btxchain.org:19335,node.btx.tools:19335`. Override that
with `BTX_MINING_BOOTSTRAP_PEERS` (or the legacy
`BTX_MINING_BOOTSTRAP_ADDNODES`) or the `--bootstrap-peers=` option. Set
`BTX_MINING_USE_DEFAULT_BOOTSTRAP_PEERS=0` or pass
`--no-default-bootstrap-peers` only for controlled lab deployments. The loop
will issue `disconnectnode` calls for obviously stale manual peers followed by
`addnode ... onetry` refreshes after repeated weak-peer observations while
continuing to mine if templates remain available. If the node still does not
make tip progress for `BTX_MINING_SYNC_STALL_RESTART_SECS`, the supervisor
escalates to a daemon restart so startup recovery can rebuild local state
instead of sitting on a stuck process. Once the node has been healthy, the loop
caches its last healthy outbound peers in
`$RESULTS_DIR/live-peer-cache.txt`, ranks public/full-relay low-latency peers
ahead of private/manual ones, and retries those first during later
peer-consensus recovery. Healthy runs also re-top-off the peer set when the
public/full-relay mix drops too low, so a temporary private/manual peer island
does not quietly become the miner's steady-state topology.

Stale manual mesh peers are cooled off automatically instead of being retried
forever. The shell supervisor records temporary disables in
`$RESULTS_DIR/disabled-peer-mesh.txt`; tune the cooldown with
`BTX_MINING_PEER_MESH_DISABLE_SECS` or set
`BTX_MINING_PEER_MESH_DISABLED_FILE` to share state across supervisor
instances. Daemon-side runtime controls are also available for pool and fleet
automation:

```bash
btx-cli getminingpeermesh
btx-cli addminingpeermeshnode node.btx.tools:19335 true true
btx-cli removeminingpeermeshnode node.btx.tools:19335 true
btx-cli refreshminingpeermesh true true
```

These RPCs manage the current process' runtime mesh. Use `addnode=` in
`btx.conf` or the supervisor's `--bootstrap-peers=` option for restart-persistent
operator policy.

For a first-run bootstrap on releases with a snapshot manifest, see
[`contrib/faststart`](../faststart). Those entry points fetch the matching
snapshot, run `loadtxoutset`, and watch `getchainstates` until the bootstrap
chainstate clears. Miner/service presets write `matmulvalidation=consensus`:
the node ExactReplays, and no attestor set is shipped or pinned.
Trusted-mirror is an opt-in: pass `--matmul-validation=trusted` with the
`--matmul-trusted-pubkey` keys you chose. Only then, on mainnet, does the
script check `getmatmultrustedstatus` after RPC is ready, against those
keys. P2P seeds do not advertise a key set. See
[`contrib/faststart/README.md`](../faststart/README.md).

Stop:

```bash
contrib/mining/stop-live-mining.sh --results-dir="$HOME/.btx/mining-ops"
```

Use `--help` with `start-live-mining.sh`, `live-mining-loop.sh` or
`stop-live-mining.sh` to list supervisor options.
