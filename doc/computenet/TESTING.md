# Native test and evidence guide

## Evidence levels

The package preserves command, exit status, raw output, actual source/binary hashes and environment facts where recorded. The 146-row acceptance matrix uses `PASS`, `FAIL`, `BLOCKED` and `NOT_RUN`. A PASS applies to the stated requirement and test scope, not to a broader unexecuted capability. A documentation file can close a documentation row; it cannot close a physical execution, isolation, performance or payment row.

Tests using CryptoCore PublicTest perform real provider-backed cryptography. They do not establish Approved deployment, FIPS validation, independent hardware qualification or institutional authorization. In-process encrypted endpoints exercise real encode/encrypt/decrypt/journal/worker logic on one host. They are not two physical hosts. Unit HTTP fixtures validate SDK behavior and are not native purchase evidence.

## Recorded native integration

| Receipt in the package | Executed scope |
|---|---|
| `evidence/integrated_full_build_final.json` and `.log` | Complete Linux Release `btxd`, `btx-cli`, `btx-computed` and `btx-computenet-tool` build/link with CryptoCore and ComputeNet ON |
| `evidence/integrated_full_build_release.json` and `.log` | Final native source rebuilt through the same full integration targets; exact four executable hashes and source commit recorded |
| `evidence/computenet_off_full_build.json`, `native_node_compiled_off.json`, `native_compiled_off_compatibility.json` | Fresh complete CryptoCore-ON/ComputeNet-OFF daemon/CLI build, actual regtest RPC/CLI smoke and clean shutdown; all 744 baseline method names matched, with no ComputeNet methods. Full legacy semantic-suite parity remains separate. |
| `evidence/native_node_disabled.json`, `native_node_unavailable.json` | Actual fresh regtest daemon/RPC runs with runtime ComputeNet disabled and with deliberately unavailable configuration; monetary RPC remained usable and shutdown was clean |
| `evidence/native_rpc_compatibility.json` | Actual native method registry: 744 baseline methods preserved, 19 ComputeNet additions, zero removals; old behavior still needs its legacy regression suites |
| `evidence/native_peer_nodes.json` and `.log` | Two full native daemons, independent ephemeral vaults, mutual fresh signed/encrypted channel proofs over localhost BTX P2P, zero durable mailbox writes for the ephemeral proof, unchanged height zero, no hosting/spend |
| `evidence/native_peer_nodes_wallet_disabled_release.json` and `.log` | Final-build repeat of the native TCP authentication/read-only discovery campaign with wallets disabled and wallet RPCs absent: 33 checks passed, exact daemon hash matched to the release build |
| `evidence/computenet_native_tests_final.json` and `.log` | Ten native component suites, including actual fixed CPU execution, requester/provider encrypted lifecycle, durable acceptance, replay/recovery, ModelNet verifier and adversarial boundaries |

The two-daemon TCP runs exercise real network sockets and full-node dispatch, but do not execute a hosted workload over TCP. The native encrypted lifecycle harness does execute hosted CPU work and explicit acceptance, but relays frames inside its test process. These are complementary receipts, both on one physical host. They do not close the physical-two-host or complete hosted-work-over-daemon-TCP gates.

## Reproduction

Run from the complete source root, after the actual dependencies are installed:

```sh
python contrib/computenet/generate_contracts.py
python -m unittest discover -s contrib/computenet/tests -v
python contrib/computenet/audit_source.py --out /absolute/evidence/source-audit
cmake -S src/computenet -B build/computenet-component -DBTX_COMPUTENET_TESTS=ON
cmake --build build/computenet-component --parallel 2
ctest --test-dir build/computenet-component --output-on-failure -R computenet
git diff --check
```

The whole-node build/test receipts are separately required. Run the legacy PWC, compute-economy, ModelNet and SwapNet tests identified in the source audit against both the exact baseline and candidate where possible. The legacy Python SwapNet suite command is `python -m pytest -q contrib/swapnet/tests`. Native whole-node tests and functional regtest require the compiled daemon/test framework; Python application tests alone do not substitute for them.

## Native coverage map

| Test source | What it actually exercises |
|---|---|
| `src/computenet/tests/core_tests.cpp` | Canonical encoding/crypto, role/genesis/recipient, policy/quote/mandate/capacity, cumulative usage, acceptance, replay/restart and financial boundary |
| `src/computenet/tests/private_transport_tests.cpp` | Real ML-KEM-1024/ML-DSA-87 private messages, exact bindings, enrolled keys, durable-before-ack, retries, restart and local authority guard |
| `src/computenet/tests/transport_tests.cpp` | Shared-service isolation and catalog bytes, in-process native transport, public-route hijack prevention, public/economic storage separation |
| `src/computenet/tests/remote_flow_tests.cpp` | Same-host native requester/provider services, fresh channel proofs, actual fixed CPU worker, result/usage, physical stop, explicit acceptance and mailbox restart |
| `src/computenet/tests/service_tests.cpp` | Native service policy/admission, actual CPU worker, receipt production, accepted obligation and restart fencing |
| `src/computenet/tests/mailbox_tests.cpp` | Durable requester evidence/outbox, exact retry, scoped records and rejection of ephemeral ChannelHello storage |
| `src/computenet/tests/modelnet_bridge_tests.cpp` | Native model/artifact/manifest versus independently checked exported bytes and safe descriptors; no model execution |
| `src/computenet/tests/codec_fuzz.cpp` | Bounded decoder mutation smoke and sanitizer/fuzzer entry point |
| `src/computenet/worker/tests/controller_tests.cpp` | Fresh exec, real fixed CPU output, zero-before-start, resource/cancel/parent-death/physical-stop/restart behavior |
| `src/computenet/worker/tests/sandbox_tests.cpp` | Actual prohibited Linux system-call attempts under the installed profile |
| `contrib/computenet/tests/test_sdk.py` | HTTP/client bounds, exact schemas, credentials, no retry/wallet dispatch and verified-result response handling using labeled fixtures |
| `contrib/computenet/tests/test_contracts.py` | Native field/RPC/error drift and SDK method parity |
| `contrib/computenet/tests/test_adapter.py` | Optional external application's cumulative 35/65 bookkeeping only |
| `contrib/computenet/qualify_peer_nodes.py` | Two actual native daemons over localhost BTX P2P/RPC, independent vaults, fresh channel authentication, optional wallet-disabled discovery and clean shutdown |
| `contrib/computenet/qualify_hosted_purchase.py` | One hosting regtest daemon with the pinned worker: owner policy and offer, a purchase through `examples/buyer.py` to an accepted unsettled obligation, exact replays, requester scope, clean restart, and a buyer cancel of a running job; Linux only |

The final CTest inventory and receipts are authoritative for added service/mailbox and same-host encrypted endpoint tests. Test counts may increase during integration; use the final raw logs and acceptance summary rather than an earlier narrative count. Existing initial failures are retained alongside the corrected final runs, including the worker stop-race regression, to make the repair trace reviewable.

The development environment permitted anonymous inherited Unix socketpairs and sealed memory execution, so the worker's physical CPU tests could run. A separately attempted filesystem Unix broker socket failed with `EPERM`; its baseline test remains blocked in that environment. Do not generalize that single limitation to every IPC test or silently count the blocked broker as passed.

## Release gates still need their own evidence

Read [IMPLEMENTATION_GAPS.md](IMPLEMENTATION_GAPS.md) before planning qualification. Encrypted full-history reconciliation, a usable buyer coordinator, broader owner enrollment, generic model/image execution, pause/epoch recovery, history compaction and native payout require software work. Passing a refusal or fixed-profile test does not implement the wider capability. The current component suite does exercise the final connection-lifetime regression: an injected clock advance beyond the original three-minute timeout cannot silently invalidate a live ComputeNet peer, while original ModelNet expiry remains unchanged.

Qualify two distinct physical hosts and at least two independent providers plus a requester; real network loss/delay/reconnect and mixed-version behavior; provider/requester interruption at every state; one-hour active-meter accuracy; before/after monetary-node latency, throughput and resource use under compute load; Approved CryptoCore installation and named-service provisioning; actual Linux GPU device isolation if supported; macOS/Windows compile and fail-closed/qualified isolation; and funded native payment with independent owner signer and real confirmation/reorg recovery.

General OCI/microVM isolation and private model/customer workloads are outside the fixed CPU profile. Record them as BLOCKED or NOT_RUN until real implementation and target evidence exist. A return code 77 is a skip/refusal, never PASS. A supported output digest, internal obligation or provider receipt is not a funding/confirmation receipt.

## Package verification

The release coordinator must test the patch on a clean recorded-base checkout, build/test the clean application where the host permits, extract the final archive, and validate every payload hash. The package provides changed-file source overlay and patches; reconstruct the full source tree using the exact upstream base. A component build and ten-suite CTest run from freshly applied source proves that component reproducibility gate; it must not be reported as a second complete whole-daemon build from the archive. Source-register, dependency, command and binary inventories must refer to the final payload. Preserve the original input specification and original errors/skips. Archive publication or remote merge requires separate user authorization and is not performed by these tests.

The executed clean-package proof is in `evidence/clean_application.json`. The extracted candidate patch applied to base `92c2a3dee5506cc10908a860c32967eec6884a00` and produced exactly the candidate integration tree. A fresh component configuration and build took approximately 25.6 seconds; all ten native suites then passed in approximately 17.8 seconds, with zero failures and skips. The applied source was committed locally and the reverse helper restored the exact base tree without touching runtime/financial state. This is a fresh component rebuild; the independently recorded baseline/ON/OFF whole-daemon builds remain separate evidence.

`evidence/package_preflight.json` records clean extraction, all payload hashes and ZIP CRC, byte-identical repacking, and verification of 15,553 full-source hashes and 43 binary hashes for that candidate. The tested native source tree is `533e5f9854aee58ad6c279d577d215f21d20bf2b`. Final acceptance/report changes alter the archive bytes, so the delivered external verification must bind the refreshed ZIP, final manifest, exact applied source tree and repack, while confirming that native source tree is unchanged. An internal provisional ZIP checksum must not be presented as the delivered ZIP checksum.

The package helpers also passed 21 isolated synthetic security tests covering changed/missing payloads, unsafe paths, symlink/FIFO refusal before reads, duplicate metadata, inherited Git selectors, read-only temporary-index preflight, dirty-checkout refusal, verified patch snapshots and exact committed reversal. These helper tests complement the actual BTX clean-application proof. Reproduce them from the full source checkout with an output path outside the package:

```sh
python contrib/computenet/package_tools/tests/test_package_tools.py --receipt /absolute/evidence/package-helper-tests.json
```

The evidence is `evidence/package_tools_hardened_review.json`. Exact tool hashes are included in that receipt. In an extracted archive, use `tools/verify_package.py`, `tools/apply_changeset.py`, `tools/rollback_changeset.py` and `tools/repack.py` as documented in the release report. The apply and reverse helpers are read-only unless `--apply` is explicitly supplied.
