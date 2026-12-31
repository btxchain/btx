# How to test and use model hosting in this tree (0.34.20)

This is the operator/researcher guide for **using** and **proving** the
Native Model Network in this tree. This source tree is **0.34.20**. The
shipped release is **v0.34.20**. `v0.34.19` is the previous shipped release.
Packaged `planning/acceptance-matrix.csv`
is the production bar (PASS only where this tree has a Boost test or e2e
script). Re-run the scripts; do not treat a capabilities bit as PASS.
0.34.9 includes GitHub issue #163 in full: the 0.34.8 scheduling seal
`77343da8` (retained tip-child gets the one RC job; cap stays 1) plus the
assumeutxo-background persist so a followed historical hole below the
attestation epoch is not HEADER_ONLY-waiting for a GETMMATTEST that will
never be sent. The first-run verbs below (`showmodel`,
`unhostmodel`, `exportmodellink`, `btx-model show` / `unhost` / `link`)
are not part of 0.34.7.

**Fail-fast:** every script below exits on the first error. Do not wait
minutes after a `FAIL` / `retrieve failed` line.

## What you get

A BTX node already has compute. `btx-modeld` gives it **models**; `btxd`
gives it **money**. They are two processes. Strict PQ1 or the helper
fail-closes. If the helper dies, monetary BTX stays up.

Defaults for a packaged install (`-modelnet=1`, `-modelstorage=auto`):

| Knob | Default | Meaning |
|---|---|---|
| helper | `btxd` starts `btx-modeld` | `-modelnet=0` / `-nomodelnet` disables. `-modelhelper=` missing does not spawn a substitute. |
| `-modelbind` | `0.0.0.0:29447` when `btxd` owns the helper; `off` when `btxd` does not listen (`-listen=0`, also set by `-connect` and `-proxy`) | Participant listen. `NODE_MODEL_HOST` stays off until proven reachability. An explicit `-modelbind` always wins. |
| `-networkactive` | `1` | `0`, or `setnetworkactive false` later, also stops the helper: no connection to or from peers until the network is on again. |
| `-modelseed` | `auto` | Demand-seed: an intentional `importmodel` / `getmodel` is retained and re-advertised inside quota |
| `-modelseedupondownload` | B0 **alias** of seed off/auto | **Not** a second opt-in gate |
| preserve-rare | off | Unsolicited fetch of under-replicated models stays explicit (`-modelpreserverare`) |
| peer follow | on | Follow FREE catalogs of `-modelpeer` / PEX contacts into spare quota (`-modelfollowpeers=0` disables) |
| automatic spend | 0 | `FREE_ONLY` never becomes paid because a timer expired |
| resource governor | `AUTO` | Spare GPU/network/disk only. See [resource-governor/README.md](../resource-governor/README.md). `-automining` does not enable mining by itself. A `governor-permit.json` whose `upload_bps` is not an integer is unreadable. The host socket is closed. |

`seedmodel` is only for `-modelseed=manual`.

## First-run doctor

Before you import, ask whether this node can host. Combined human
walkthrough: [first-run.md](first-run.md). Agent recipes:
[agent-recipes.md](agent-recipes.md).

```bash
btx-cli getsetupstatus
btx-cli checkmodelsetup
contrib/modelnet/btx-model doctor
```

`checkmodelsetup` reports `identity_ready`, `quota`, `pq1`, `ready_to_host`,
`watch_dir`, `remaining_bytes`, `one_liner`, and `next_actions`. First helper
start writes `identities.json` automatically (not a wallet key). On that
start, a `catalog.json`, `watches.json`, `channels.json`,
`safety_advisories.json`, or `bounty-store.json` field of the wrong type is
kept. The helper starts. Catalog, watch, and channel saves are refused until
the file is repaired. Safety keeps the other reports and refuses to save over
the damaged file. A restored `bounty-store.json` reloads chain facts before
the next change is saved.
`getsetupstatus` adds chain/mining `getmininginfo.first_run` (ExactReplay
readiness: `ready_to_mine`, `ibd`, `blocks`, `peer_count`, `headers`,
`verificationprogress`, `one_liner`, `recommended_action`, `next_actions`)
when `btxd` is up. `hostmodel` is the alias of `importmodel` (pin + signed
search card + demand-seed). `btx-model host foo.btx` is **getmodel FREE_ONLY**
(retrieves the share); it does not hash the card as weights. RPC `hostmodel` of
a share_card still reports `reason=share_card` / `imported=false` and nests a
FREE_ONLY retrieve. Ollama-style: `showmodel`, `setmodelalias` /
`unhostmodel`, `exportmodellink` (`.btx` magnet analog). Watch folder:
`-modelwatch=<dir>` then `scanmodelwatch` (a dropped `.btx` is opened **and**
FREE_ONLY `getmodel` starts; quota applies to the model, not the card bytes;
the card is not hashed as weights). Content-list and keep-state reads never fetch or infer:
`getmodelmanifest` (per-file `path`/`role`/`size`/`sha384`, the aria2 metalink
analog), `qualifymodel` (static structure check of a local path, the
force-recheck analog), and `listmodels` filtered by `pinned`/`seeded`
(`ipfs pin ls` analog). `exportmodelpath` returns the verified local store root
and source path (`btx-model path NAME`; `hf download --local-dir` analog).
MaterializeCheckout hardlinks from `source_path` when the original files still
match SHA-384, so checkout does not always double disk.
`searchmodels` already accepts catalog filters (`format`, `quantization`,
`family`, `architecture`, `min_size_bytes` / `max_size_bytes`,
`min_provider_count`, …); `btx-model search --format gguf --fits --sort size_asc`
names them on the CLI. `--fits` is this node's remaining **storage** quota, not
a RAM/VRAM or inference claim.

Filesystem `-modelwatch` / `scanmodelwatch` is a **drop folder**, not a
publisher watch. 0.34.8-dev `cloud` / `follow` / `events` / `profile` on
`contrib/modelnet/btx-model` **fail closed** if the helper lacks the method.
They are not CSV PASS. See [storage-backends.md](storage-backends.md),
[watches.md](watches.md). Dual door: [HUMANS.md](../../HUMANS.md) vs
[AGENTS.md](../../AGENTS.md) (`--json`).

## Search, feed, and funding (GUI + RPC)

The Models page default is **Latest** (`getmodelfeed` NETWORK NEWEST), not
a local-only file manager. Tabs: Latest, Nearly Funded, Available, Rare,
Just Released, Local, Releases.

```bash
btx-cli searchmodels '{"text":"coding agent","scope":"NETWORK"}'
btx-cli getmodelfeed '{"scope":"NETWORK","mode":"NEARLY_FUNDED"}'
btx-cli getmodeleconomyentry '<model_id>'
# Fund Release in the GUI calls preparefundmodelrelease (unsigned). Wallet signs.
```

Creator path: `importmodel` (default pin + signed search card) →
`publishmodelsearchrecord` only if you need to edit metadata →
`createmodelrelease` (SHA-256 only) → campaign appears in network search/feed
→ fund → claim reveals secret → public model.

See [model-economy.md](model-economy.md) and [feed.md](feed.md).

## Build (one compile tree)

```bash
df -h /   # stop if <20G free
cmake -B build-gcc13 -DCMAKE_BUILD_TYPE=Release -DBUILD_GUI=OFF -DBUILD_BENCH=OFF
cmake --build build-gcc13 --target btx-modeld btx-modelcheck btx-open test_btx
# never a second -j$(nproc) on this host
# GUI (same tree, not a second Debug tree):
#   apt install qt6-base-dev qt6-tools-dev librsvg2-bin libqrencode-dev
#   cmake -B build-gcc13 -DBUILD_GUI=ON -DWITH_QT_VERSION=6
#   cmake --build build-gcc13 --target btx-qt test_btx-qt
```

OpenSSL **3.5+** with ML-KEM-768 and ML-DSA-44 is required for PQ1. On hosts
with system OpenSSL 3.0, use the [Linux build instructions](../build-unix.md#optional-native-model-network-with_modelnet)
to configure this build tree with a private OpenSSL prefix. When launching
the source-built helper from the checkout, set `BTX_MODELD_BIN` to
`"$PWD/build-gcc13/bin/btx-modeld"` and `BTX_OPENSSL_PREFIX` to the same
prefix before running `contrib/modelnet/run-modeld.sh`. For a bundle, use
the launcher next to the bundled helper.

## In-tree test suite (fail-fast)

| What | Command | Proves |
|---|---|---|
| Library (254 `modelnet_*` cases) | `build-gcc13/bin/test_btx --run_test=modelnet_*` | Spec rows: URI, PQ, STORE, FREE, DISC, ISO, SCRIPT leaves, demand-seed default, grant headers, grant expiry |
| Reference codecs | `python3 -m unittest -v test_v11` in `contrib/modelnet/reference` | URI/record vectors |
| Full local process suite | `contrib/modelnet/e2e-all.sh` or `e2e-parallel-a.sh` + `e2e-parallel-b.sh` | Two-helper PQ1, local helper, resolve 8/4, NAT resume, peer-follow, preserve-rare, two-source, first-run, DISC-05 failover, §12.3 bench, OpenSSL 3.5.8 second-process, TLS 512, GUI URI source, DOC, optional Chrome |
| Concurrent two-host wave | `contrib/modelnet/e2e-parallel-hosts.sh` | Isolated CUDA worker + two-host regtest + Chrome + production PID watch |
| Cross-host inspect | `contrib/modelnet/e2e-cross-host-inspect.sh` | granite bytes match (13888336427) + production PIDs + GPU still holds ExactReplay |
| Isolated CUDA worker | `contrib/modelnet/cuda-isolated-e2e.sh` | Tiny kernel on a dedicated CUDA workstation only; never the live attestor GPU |
| Granite FIT vs ExactReplay | `contrib/modelnet/e2e-cuda-granite-fit.sh` | Isolated worker: 13.8 GiB would FIT; live ExactReplay reserve is not starved. `CUDA_FIT_RESERVE_MIB` below 4096 is an operator override (§10) |
| One-node regtest + helper | `python3 test/functional/feature_modelnet_helper.py --configfile=build-gcc13/test/config.ini --timeout-factor=1` | `btxd -regtest` + unix helper; import demand-seeds; EXPLICIT_PAID journals a quote (automatic spend 0) |
| Bounty create → find → on-chain complete | `python3 test/functional/feature_modelnet_bounty_lifecycle.py --descriptors --configfile=build-gcc13/test/config.ini --timeout-factor=1` | Owned helper, unix-only bind. Publish, `searchbounties`, mature-coinbase fund of two-leaf CLTV+refund or staged `htlc_sha256`, mine to locktime, `preparebountyaward` / `preparebountyrefund` / `preparebountyclaim`. No auto-spend. |
| HTLC (0.34.6 reuse / WRC) | **Direct file**, disk tmpdir (do **not** use `test_runner.py` cache or tmpfs `/tmp`): `mkdir -p build-gcc13/tmp-func/atomicswap && python3 test/functional/wallet_htlc_atomicswap.py --descriptors --configfile=build-gcc13/test/config.ini --tmpdir=build-gcc13/tmp-func/atomicswap --timeout-factor=1`. Same pattern: `wallet_modelnet_funding.py` | SCRIPT-03/09/11 claim mined + preimage on-chain; wrong preimage refused; refund signed before locktime is non-final and mempool-rejected until height. |
| Two-host isolated regtest | `contrib/modelnet/e2e-regtest-two-host.sh` | Second-process `btxd -regtest` + `btx-modeld` on `REGTEST_MODELD_PORT` (default **29449**, never 29448); production PIDs untouched |
| Three-host isolated regtest | `contrib/modelnet/e2e-regtest-three-host.sh` | Linux pair first; then a third isolated `btx-modeld` (`THIRD_HOST`). Disk/missing-binary/`SKIP` keeps the two-host PASS |
| Two WAN seeders | `contrib/modelnet/e2e-two-wan.sh` | STORE-01: fetcher next to two seeders (same OpenSSL); resume `local` |
| Two-node WAN (tiny / granite) | `BTX_WAN_E2E=1 SEEDER=host:port contrib/modelnet/e2e-two-node-demand.sh` | Real PQ1 upload/download. Fetcher **must not** pass `-modelseed=auto` or `seedmodel` |
| Introducer death | `contrib/modelnet/e2e-disc-failure.sh` | DISC-04 no official names; DISC-05 same job fails over after introducer RST (helper ignores SIGPIPE) |
| §12.3 bench | `contrib/modelnet/e2e-bench-12-3.sh` | Writes `e2e-scratch/bench-12-3/bench.json` |
| Hashed evidence | `contrib/modelnet/e2e-production-evidence.sh` | SHA-256 of binaries + bench JSON. Does not flip the CSV |

Do **not** run granite into `/tmp` (tmpfs). Do **not** `getmodel` granite on
the live attestor helper.

### Fail-fast rule

- `getmodeljob` status `failed` → print the error and **exit** (no remaining timeout).
  Unix `getmodel` is async: it returns `status=running` and a `job_id`.
  Poll `getmodeljob`. Whole-file retrieve progress counts streamed bytes, so
  `getmodeljob` does not stay at 0 percent, and a helper restart can show the
  bytes already written. A restored retrieve job reports `running` once its
  worker starts. The whole-file shortcut stays until one piece has arrived.
  `getmodel` must not return `status=local` while
  `incomplete=true` (a 1.07 GiB partial was a false PASS).
  While `status=running`, `last_err` containing `tls io` or `unexpected eof`
  is resume: PQ1 recycles the connection every
  `PQ1_MAX_REQUESTS_PER_CONN=32`. That is not a FAIL. The same holds for
  `timeout` and `connect failed`. Do not treat `last_err` / `peer_retries`
  alone as terminal. `bytes_committed` may move across those retries.
  Granite attach (`granite_attach_poll.py --stall-secs`, default **180**):
  frozen `bytes_committed` with `inflight>0` is **STALL**; `inflight=0` at
  a shard boundary is digest verify (keep waiting). Poll the newest
  `status=running` job (`created_ms`, then `job_id`), never a stale failed
  `jobs[0]`.
- Prefer loopback or LAN to the seeder. Scenario 2's operator seeder is
  `127.0.0.1:29447`. A dedicated granite seeder already bound on `29448`
  is reached at `127.0.0.1:29448` on the same host. Hairpin through a
  public hostname is not the retrieve test.
- Helper process gone or log `unknown argument` / `fail-closed` → **exit** (do not wait for the socket).
- Handshake/grant errors surface as `hello failed`, `missing FreeGrant`,
  or `piece HTTP 403`. The same piece GET retry is idempotent. The per-nonce
  FreeGrant use cap is 65536 (a cap of 256 rejected granite shard1's 1175
  pieces). HTTP 403 `expired`, replay, or grant use cap means mint a fresh
  grant (the client refreshes the 600s FreeGrant on `expired`).
- Production `btxd.real` PIDs are checked before and after two- and three-host scripts.

## Benchmarks (re-run, do not guess)

Loopback 32 MiB two-helper (`e2e-bench-12-3.sh`), observed:

| Field | Value |
|---|---|
| payload_bytes | 33554507 |
| elapsed_s | ≈ 1.185 |
| first_useful_byte_s | ≈ 0.413 |
| verified_throughput_mib_s | ≈ 27.0 |
| free_completion_share | 1.0 |
| independent_contacts | 1 |

WAN granite (13 888 336 427 bytes) on a dedicated seeder/fetcher pair has
completed at **BYTES_VERIFIED** / `seeded=true`. A prior full retrieve was
≈ 6562 s (≈ 2.1 MB/s). Re-run `e2e-two-node-demand.sh` on a fresh-buyer
datadir for a new number; do not `getmodel` on the live attestor helper.

OpenSSL **3.5.8** is proven as a **second-process** wrap via
`relink-openssl-358.sh` + `e2e-openssl-358.sh` (`LD_LIBRARY_PATH`, wrapped
`btx-modeld` / `btxd` under `build-gcc13/openssl358-second`, hostile
`OPENSSL_CONF` still reports MLKEM768). Relinking production `btxd.real` is
forbidden; do not swap a running signer binary.

## User scenarios (use)

### 1. Researcher, zero wallet (no chain)

```bash
build-gcc13/bin/btx-modelcheck /path/to/model.safetensors
build-gcc13/bin/btx-modeld \
  -modeldir=./modelnet-data \
  -modelstorage=80GiB \
  -modelbind=127.0.0.1:29447 \
  -modelhost
```

Unix RPC is **one JSON line**:

```json
{"jsonrpc":"1.0","id":1,"method":"importmodel","params":["/path/to/dir",{"pin":true}]}
{"jsonrpc":"1.0","id":1,"method":"listmodels","params":[]}
{"jsonrpc":"1.0","id":1,"method":"getmodelnetworkinfo","params":[]}
```

Expect `propagation.demand_propagation=true`, `peer_follow_propagation=true`, and `seed_upon_download_opt_in=false`.
Import `seeded=true` without `seedmodel`.

Point a **local** runtime at `exportmodelpath`. Checkout hardlinks from
`source_path` when SHA-384 still matches. `loadmodel` with
`BTX_MODEL_CUDA_LOADER` may keep tensors resident on a GPU; it still does
not start a network inference server (`inference=false`,
`remote_inference=false`). `generatemodel` runs a local adapter for
host-compatible GGUF or allowlisted SafeTensors only. On helper start, a
`catalog.json` or `watches.json` field of the wrong type is kept. The helper
starts, and a later save of that damaged file is refused.

### 2. Second helper downloads free

```json
{"jsonrpc":"1.0","id":1,"method":"addmodelnode","params":["127.0.0.1:29447"]}
{"jsonrpc":"1.0","id":1,"method":"getmodel","params":["btx://<91-char-token>","FREE_ONLY"]}
```

Operator `addmodelnode` of `127.0.0.1:29447` is the intended loopback
seeder. PEX refuses loopback. `IsForbiddenOutboundDialAddr(loop)` stays
true. `RetrieveFreeFromPeer` sets `allow_loopback` only for an
operator-added `127.0.0.1` or `::1`. When `29447` is already taken, bind
the isolated helper at `127.0.0.1:29449`. `automatic_spend_atoms` stays 0.
Do not `getmodel` granite into `~/.btx` or a production helper.

`importmodel` of the real `ibm-granite/granite-4.0-h-tiny` fixture
demand-seeds without `seedmodel`. Expect `family=granite`,
`STRUCTURE_VERIFIED`, and 193 tensors on shard1. Granite-4.0-h-tiny is
SafeTensors hybrid MoE/Mamba; `execution_profile` stays **0** (unqualified).
Do not claim dense-decoder-v1. llama.cpp cannot open this checkout without
GGUF conversion. Optional `BTX_MODEL_INFER_CMD` is an operator generate
hook, not a fake PASS. `generatemodel` is the host-profile generate RPC
(`BTX_MODEL_GENERATE` / `BTX_LLAMA_CLI`); granite hybrid is allowlisted
SafeTensors, not GGUF. That observation is not a usefulness or safety claim.

Unix `getmodel` is async: `status=running` plus `job_id`. Poll
`getmodeljob`. `contrib/modelnet/granite_host_roundtrip.py` does this and
requires 3322 pieces and 13888336427 bytes on disk. `exportmodelpath`
rebuilds the original files from those pieces into
`checkout/<artifact>/` (`path` / `usable_runtime_root`) and hardlinks from
`source_path` when SHA-384 still matches. SHA-384 in the
RPC is still the manifest; the checkout files are re-hashed on write.
`getmodel` accepts a `.btx` share file or a `btx://` URI.
`btx-model host foo.btx` is the same FREE_ONLY retrieve (not a weights
import). RPC `hostmodel` of a share_card reports `reason=share_card` /
`imported=false` and nests that retrieve.
`loadmodel` inventories SafeTensors and, when `BTX_MODEL_CUDA_LOADER`
points at `contrib/modelnet/cuda_safetensors_load` (built with nvcc), keeps
tensors resident (`--hold --smoke`): `device_loaded=true`,
`runtime_started=true`, `weights_resident=true`, `smoke_passed=true` from a
CUDA kernel on loaded bytes. It still does not start a network inference
server (`inference=false`, `remote_inference=false`). `unloadmodel`
SIGTERMs the loader child only (never production `btxd`).
`generatemodel` is local one-shot text generate when the replica matches
this host profile: GGUF plus `BTX_LLAMA_CLI`, an allowlisted
SafeTensors `architectures[]` plus `BTX_MODEL_GENERATE` (typically
`contrib/modelnet/generate_local.py`), or EXL3 plus `BTX_EXL3_CLI`.
Unknown architectures, pickle
`.pt`/`.pkl`/`.so`, and missing adapters fail closed
(`INCOMPATIBLE_HOST_PROFILE` / `NOT_RUN`). CUDA `--hold --smoke` is not
generate; `getmodelhostprofile` reports `cuda_smoke_is_not_generate`.
`execution_profile` stays **0**. `inference` / `remote_inference` /
`network_server` stay false. `automatic_spend_atoms` stays 0.
`contrib/modelnet/granite_user_scenarios.py` is the .btx + URI + checkout
(+ optional CUDA) path. `contrib/modelnet/two_helper_retrieve.py` and
`e2e-local-helper.sh` are TinySafeTensors / 10-byte stub smokes.

### 3. Two or three machines (isolated, not production)

SSH aliases and paths are env-only (`SEEDER_HOST`, `FETCHER_HOST`,
`THIRD_HOST`). Do not bind the granite seeder port (`29448`); isolated
helpers use `REGTEST_MODELD_PORT` (default `29449`). Coordinator expands
overrides, then `ssh`. `$HOME` in `FETCHER_*` / `THIRD_DIR` defaults is
the **remote** home.

| Env | Default |
|---|---|
| `SEEDER_DIR` | `/opt/btx-0347-rc/regtest-e2e` |
| `SEEDER_BTXD` / `SEEDER_CLI` | `/opt/btx-node/bin/btxd` and `btx-cli` |
| `SEEDER_MODELD` | `/opt/btx-0347-rc/bin/btx-modeld` |
| `SEEDER_LD_LIBRARY_PATH` | `/opt/btx-0347-rc/lib` |
| `FETCHER_DIR` | `$HOME/.local/opt/btx-0.34.7-rc-regtest` (remote fetcher) |
| `FETCHER_BTXD` / `FETCHER_CLI` | `$HOME/.local/opt/btx-0.34.7-b094c6ba420f/bin/btxd` and `btx-cli` |
| `FETCHER_MODELD` | `$HOME/.local/opt/btx-0.34.7-rc-modeld/bin/btx-modeld` |
| `FETCHER_LD_LIBRARY_PATH` | `$HOME/.local/opt/btx-0.34.7-rc-modeld/lib` |
| `THIRD_DIR` | `$HOME/.local/opt/btx-0.34.7-rc-regtest` (remote third) |
| `THIRD_BTXD` / `THIRD_MODELD` | Darwin-safe `build-metal/bin/{btxd,btx-modeld}` (override; never copy a Linux ELF) |

```bash
SEEDER_HOST=... FETCHER_HOST=... \
  SEEDER_PROD_PIDS=... FETCHER_PROD_PIDS=... \
  contrib/modelnet/e2e-regtest-two-host.sh

SEEDER_HOST=... FETCHER_HOST=... THIRD_HOST=... \
  SEEDER_PROD_PIDS=... FETCHER_PROD_PIDS=... \
  contrib/modelnet/e2e-regtest-three-host.sh
```

Starts **new** `btxd -regtest` datadirs and **new** helpers. Production
`btxd.real` stays up. Fetcher/third command lines have no `-modelseed=auto`.
`THIRD_PROD_PIDS` may be empty. If the third host cannot run (disk under
20G, missing binary, Linux ELF on Darwin), the script prints
`E2E_REGTEST_THREE SKIP` and leaves the Linux pair `E2E_REGTEST_TWO PASS`.

### 4. Large model (granite-scale)

FreeGrant TTL is **600s** (spec cap). The client **refreshes** the grant when
a piece GET returns HTTP 403 `expired`. Resume is automatic: present
`.piece` files are skipped.

```bash
BTX_MODELD_DIRNAME=e2e-granite BTX_WAN_E2E=1 \
  SEEDER=203.0.113.10:29448 URI=btx://… \
  contrib/modelnet/e2e-two-node-demand.sh
```

Use a dedicated seeder port. Never the live attestor datadir.

### 5. Manual seed only

```bash
btx-modeld -modelstorage=80GiB -modelseed=manual …
# then seedmodel / unseedmodel
```

### 6. Preserve-rare (unsolicited)

```bash
btx-modeld -modelstorage=80GiB -modelpreserverare …
```

One preservation job at a time. Not the default. Do not set this on a
signer/attestor.

### 7. Paid / HTLC (optional money)

`EXPLICIT_PAID` journals a prepaid quote (automatic spend 0) and names
`preparemodelfunding`. Helper `preparemodelfunding` / `signmodelfunding` /
`submitmodelfunding` freeze an exact `htlc_sha256` round. Helper sign is
`complete=false` without spending keys. Helper submit journals; `btxd`
broadcasts. `buildmodelhtlcclaim` / `buildmodelhtlcrefund` build unsigned
0.34.6 SHA-256 templates. HASH160 `htlc_tx` is recovery-only.

### 8. Models URI / GUI

`btx://` is a **model resource**, never a payment. `PaymentServer` emits
`receivedModelResource` **before** `parseBitcoinURI` / `DecodeDestination`.
The Models page shows the URI (`showOpenedUri`); it does not auto-`getmodel`.
Linux: `contrib/modelnet/e2e-os-handler.sh` (`btx-open`, `x-scheme-handler/btx`).

```bash
contrib/modelnet/e2e-gui-uri.sh
```

`btx-qt` needs Qt 6 headers in the **same** `build-gcc13` tree
(`-DBUILD_GUI=ON -DWITH_QT_VERSION=6`). Offscreen: `QT_QPA_PLATFORM=offscreen`.

### 9. Browser bridge (public DNS 42/43; never native PQ)

PQ-only deployments **omit** the bridge. Native `btx-modeld` never speaks
classical HTTPS. Native helper stays **PQ1**.

The 42/43 DNS split is implemented (`DnsSplit42_43`): an 85-char token
becomes `{left}.{right}.{zone}` so each label is under the 63-char DNS limit.
Public WebPKI is a live system-trust handshake, not a local-CA-only kit.

```bash
contrib/modelnet/e2e-webpki-tls.sh           # wildcard depth + system WebPKI TLS
contrib/modelnet/e2e-public-webpki-kit.sh    # live getent/dig 42/43 + WebPKI TLS
contrib/modelnet/e2e-bridge-optional.sh       # Chrome CSP / loopback (optional)
```

Defaults: `PUBLIC_WEBPKI_HOST=example.com` and `PUBLIC_BRIDGE_HOST=example.com`
(IANA documented test host with public DNS and HTTPS). Override
`PUBLIC_BRIDGE_HOST` to the operator zone that publishes
`{left}.{right}.${PUBLIC_BRIDGE_HOST}`. If that split name resolves, the kit
connects with SNI using the system trust store. The kit still writes a CSR
layout for operators who will put a real name on a public CA; that file is
not the proof. Native `btx-modeld` never terminates this TLS edge.

### 10. CUDA qualification (optional, isolated)

Static `btx-modelcheck` never launches kernels. No `btxd` or `btx-modeld`
option turns runtime qualification on (both refuse `-modelruntimecheck`).
In library and test code, `QualifyRuntime` posix_spawns `BTX_CUDA_QUAL_WORKER` or PATH
`cuda_qual_worker` with `--gpu=N` and optional `--allow-shared-gpu` from
`BTX_ALLOW_SHARED_GPU`. `btxd` never `cudaSetDevice` for model qualification.

```bash
# dedicated CUDA workstation. Tiny kernel. Do not set BTX_LIVE_ATTESTOR=1.
# May use --allow-shared-gpu. Production ExactReplay stays on the GPU.
# Never SIGKILL btxd.real. Do not name operator hostnames in public trees.
CUDA_HOST=<cuda-workstation> contrib/modelnet/cuda-isolated-e2e.sh
# GPU-02: missing --gpu / gpu=99 / gpu=0 without --allow-shared-gpu all fail
# GPU-01/03/04/05/06: kernel, isolation, 8s alarm, crash isolation, backend hash
```

The node result remains `NOT_RUN_CUDA_ISOLATION`.
`capabilities.cuda_qualification=true` because the isolated worker exists;
a live `GPU-01 RUNTIME_OBSERVED` is the e2e above. See
`planning/acceptance-matrix.csv`.

ISO-05 FIT (`e2e-cuda-granite-fit.sh`, or the worker's `--granite-bytes`)
refuses unless model MiB + reserve MiB <= total MiB - 3382. The 3382 MiB
is the observed ExactReplay footprint, a fixed figure, not a reading of
the running validator. The reserve defaults to 4096 MiB, and the default
does not change. An operator who accepts less headroom on a shared card
sets it explicitly:

```bash
CUDA_HOST=<cuda-workstation> GRANITE_BYTES=<model bytes> CUDA_FIT_RESERVE_MIB=<MiB> \
  contrib/modelnet/e2e-cuda-granite-fit.sh
```

A value below 4096 is an override. The worker then prints
`ISO-05 OVERRIDE_FIT` and `CUDA_GRANITE_FIT OVERRIDE_PASS`, never
`CUDA_GRANITE_FIT PASS`, and the script ends in
`E2E_CUDA_GRANITE_FIT OVERRIDE_PASS`. That result is the operator's call
for that host, not release qualification. `e2e-parallel-prod.sh` refuses
to start while `CUDA_FIT_RESERVE_MIB` is set. A value that is not a decimal
count fails before any CUDA call: the script stops before SSH, the worker
exits 2.

`ensurebtxcapability` remains the lab CPU fixture unless the request names
a complete catalog replica and a non-CPU runtime (`safetensors-cuda` /
CUDA backend + `BTX_MODEL_CUDA_LOADER`). Report `payload_source` honestly.
`LoadTrustedRuntime` CUDA is `LIVE_RUNTIME_NOT_RUN` unless
`BTX_MODEL_CUDA_LOADER` is set and the payload/checkout is SafeTensors.
JIT-RUN-02 still fail-closes without that env.

### 11. Recovery

See [recovery.md](recovery.md). Helper crash: restart `btx-modeld` on the
same `-modeldir`; committed pieces remain. Monetary node is independent.

## Isolation (do not violate)

- Do not `systemctl --user stop` production `btxd` on the live attestor.
- Do not `SIGKILL` production `btxd`. `unloadmodel` SIGTERMs the helper-spawned CUDA loader child only.
- Do not `getmodel` granite into `~/.btx`.
- Do not name operator hostnames or seeder IPs in **public** trees.
- One `-j$(nproc)` compile. `/tmp` is RAM.

## Spec map

Normative text is the v1.1 root addendum, then B0. In-tree tests live under
`src/test/modelnet_*.cpp`. Process proofs are `contrib/modelnet/e2e-*.sh`
and `test/functional/feature_modelnet_helper.py`. This HOWTO is how you
**run** them, not a rewrite of B0.
