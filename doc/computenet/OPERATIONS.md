# Build, hosting, drain and recovery

## Start with the recorded source and a separate state directory

Build this release-0.34.19 tree. ComputeNet is already in the source. The public CryptoCore provider is the default. Approved CryptoCore is not the default and stays on an explicit manifest. Native ComputeNet requires the existing CryptoCore dependency stack, including a compatible OpenSSL 3.5-or-later build with the required PQ algorithms. The exact Approved provider and operating environment remain separate deployment requirements described under `doc/cryptocore`.

From the source root:

```sh
cmake -S . -B build/computenet -DBTX_WITH_CRYPTOCORE=ON -DWITH_COMPUTENET=ON -DBUILD_TESTING=ON
cmake --build build/computenet --parallel 2
ctest --test-dir build/computenet --output-on-failure -R computenet
```

Use the target operating system's reviewed BTX build instructions for dependency locations and target-specific options. The package receipts record the actual commands used here. A generic command example is not evidence that it ran on your host. For component work, `cmake -S src/computenet -B build/computenet-component` configures the isolated native component targets using the actual CryptoCore and selected ModelNet sources. It does not replace whole-node compatibility testing.

The build installs `btx-computed` and `btx-computenet-tool`. Record the final executable SHA-256 after linking; any rebuild can change that digest. Protect the installed worker from writes by untrusted jobs and pin that exact digest in node configuration. Worker executable path verification, sealing and execution must use the same selected bytes; a caller-supplied image tag or shell command is never accepted.

## Identity, CryptoCore and trust configuration

Use the existing CryptoCore release/build binding and protected vault provisioning workflow. Read `doc/cryptocore/operations.md`, `release-and-build-binding.md` and `evidence-migration.md`. Do not manufacture qualification claims to make a test manifest start in Approved mode. A cryptographic self-test or provider version string is not a replacement for independently issued named-service qualification.

Provision dedicated keys through the existing native vault API:

| Key | Algorithm and purpose | Required allowed context |
|---|---|---|
| Local ComputeNet identity | ML-DSA-87, `IDENTITY` | `BTX/ComputeNet/Record/v1`; also `BTX/CryptoCore/PrivateMessage/v1` when private transport is enabled |
| Local private transport recipient | ML-KEM-1024, `TRANSPORT` | `BTX/ComputeNet/Private/v1` |
| Owner mandate authority | A separately controlled ML-DSA-87 identity | ComputeNet record signing; its derived identity must match the provider's configured owner trust anchor |

A wallet key, imported legacy identity or unrelated ModelNet signing key is not automatically suitable. Identity IDs are CryptoCore SHA-256 of canonical ML-DSA-87 public DER. Keep the owner/requester and provider custody responsibilities explicit. The current provider trust configuration pins an owner identity; broader multi-owner authority enrollment must be implemented and reviewed before relying on it.

The protected existing CryptoCore manifest gains a `computenet` object with `key_ref`, `identity`, `owner_identity` and optional `transport`. The transport object contains `kem_key_ref` and `enrollments`. Every enrollment contains exactly `identity`, `signing_public_der_hex`, `kem_public_der_hex`, `not_before_ms`, `expires_ms` and `revision`. There are at most 128 peers. Revisions advance monotonically; roster replacement/revocation must retain an independently protected current authority checkpoint through backups. Public gossip never writes this enrollment roster. The current node loads this roster at startup: apply a reviewed manifest/enrollment change through a drained restart unless a separately reviewed live-update path has been added. Private operations independently recheck current local vault retirement, key/context pins and qualification through the boundary guard.

Approved use requires `computenet_sign`, `computenet_verify` and, when selected, `computenet_private_message` in the independently qualified service scope. The manifest and key provenance remain subject to CryptoCore's protected path, role, ownership and release-policy rules. The public CryptoCore provider is the default. Approved CryptoCore is not the default. A ComputeNet `PUBLIC_TEST` identity is regtest-only. Development receipts state their selected mode and stay unlabeled as Approved.

Allowlists, operator-name bindings, and the off-chain unit price persist in the datadir book at `commercial/book.txt`. An empty allowlist still admits. When that file cannot be used, nobody is admitted, the allowlist queries return `storage_available: false`, and changes and exports fail until the file is repaired or moved and the node restarted. Export and import store reputation as evidence and do not change local Observe counters. A non-BTX unit requires that SwapNet operator on the local allowlist. The native meter stays BTX atoms. `automatic_spend_atoms` stays `"0"`.

## Runtime switches

| Option | Effect |
|---|---|
| `-computenet=0` | Default; native ComputeNet control and worker are not started |
| `-computenet=1` | Request the control/discovery service with a qualified local manifest |
| `-computenetmanifest=/absolute/path` | Protected existing CryptoCore manifest with ComputeNet identity settings |
| `-computenethost=0` | Default; disallow hosting regardless of a persisted policy |
| `-computenethost=1` | Permit a separately enabled owner hosting policy |
| `-computenetworker=/absolute/path/btx-computed` | Installed allowlisted worker executable |
| `-computenetworkersha256=<64 lowercase hex>` | Independently recorded exact binary digest |
| `-computenetowner=<rpcuser>` | Repeatable authenticated local owner username; never inferred from IP or request JSON |
| `-computenetprincipal=<rpcuser>:<identity>` | Repeatable requester identity binding for scoped reads/mutations |

Existing node RPC authentication still applies. Do not expose an administrative RPC cookie to a compute worker or remote provider. Give application processes their own reviewed principal scope. The SDK's finite method allowlist is a client safeguard, not a server-side replacement for native authentication.

`getcomputenetstatus` and `getcomputenetcapabilities` expose disabled/unavailable states and do not launch work. A failed ComputeNet startup is recorded as a service error and does not enable a crypto fallback or stop monetary validation. `private_workloads_qualified`, `gpu_qualified`, `settlement_qualified` and `wallet_authority_present` remain false. `physical_two_host_qualified` is false. Funded settlement is false. `automatic_spend_atoms` stays `"0"`. `paycomputenetobligation` binds one accepted obligation and does not spend.

`btx-computed --meter-window` accepts a decimal millisecond count from 1 through 3600000. The CUDA host hour run printed `active_ms` 3600000, `ACTIVE_LIMIT_REACHED`, and `charge_atoms` 3600000. `ACTIVE_LIMIT` stays a fault. The pinned CUDA isolation profile `linux-exec-sealed-cuda-matmul-v1` does not complete the kernel. The unsandboxed kernel proof is not that profile. `gpu_qualified` stays false.

The packaged native regtest receipts exercise both the disabled and unavailable-manifest paths on the complete daemon. `contrib/computenet/qualify_peer_nodes.py` reproduces a separate two-daemon localhost authentication/discovery check using ephemeral PublicTest vaults and fresh datadirs. Its wallet-disabled variant confirms read-only discovery without wallet RPCs. These are diagnostic gates; they do not provision an Approved production identity, authorize hosting or transfer funds. Use the helper's `--help` for exact binary paths and receipt options, and retain the resulting JSON/log alongside the binary hashes.

## First public CPU admission

1. Build and run the native suite in explicit regtest/PublicTest qualification first. Run `btx-computed --capabilities`, and use `btx-computed --self-test --cryptocore-public-test` only for that diagnostic. Direct `--worker-child` invocation must refuse without its private inherited token/socket.
2. Install and pin the exact worker binary; provision the protected manifest and peer public keys. Enable the service and the local hosting startup switch on a dedicated test datadir. Keep wallet authority separate.
3. As the configured owner, submit all seven fields to `setcomputenetpolicy`. Select a small positive slot count, exact atom rate, region and time ceiling. The default policy has hosting disabled and capacity zero.
4. Publish an offer only after the sandbox check and a completed isolated CPU run with nonzero `active_ms`. Advertised slots stay within measured CPU affinity. Independently inspect the offer signature and exact resource profile, and obtain an immutable quote. For remote discovery, the requester sends a signed `quote_request` through its encrypted outbox; the provider's quote binds that request ID.
5. Obtain an exact owner mandate and requester reservation. Confirm the durable lease ACK. The lease carries the buyer identity as `requester_identity`. Preserve record, quote, lease and attempt IDs.
6. Submit a signed public fixed-engine job. Check the actual READY receipt and its artifact/profile/policy/meter bindings. The requester signs an exact `start` referencing that READY; preparing a job by itself does not authorize the clock.
7. Inspect cumulative usage and result evidence. Sign `acceptance` only for the exact verified receipt and authorized cumulative amount. Inspect obligations separately from any later settlement integration.
8. Confirm the worker's physical stop and final signed meter. A state label such as DRAINING or a receipt without local reaping evidence does not free capacity.

The buyer coordinator is `contrib/computenet/examples/buyer.py`. It journals one pinned `btx-cpu-matmul-v1` purchase and does not spend. On the remote route the peer id names one connection of the local node. After a new connection, run `buyer.py reconnect --peer <new id>` and repeat the interrupted command; the original signed bytes are sent again. The example consumer in `contrib/computenet/examples/consumer.py` inspects status, catalogs, scoped leases/receipts and settlement, and can submit an already approved canonical record. It never acquires a mandate or starts a job on its own. Driving that buyer across two full daemon TCP endpoints, including loss and restart, is still open.

## Owner drain and ordinary stop

Read the current owner policy. Resubmit its exact capacity, per-requester limit, maximum time, price and region with `draining: true`; keep existing resource terms unchanged while leases are occupied. The service harvests the final admitted usage, fences new admissions, marks affected work and asks the native controller to drain. The policy is durable before successful return.

Poll lease and status views until physical termination is confirmed and held/active/draining counts reconcile. Record receipts and obligations. Then stop `btxd` normally. The service joins its monitor, stops and reaps its children, attempts final evidence harvest and closes its ledger. Do not interrupt a normal shutdown to force capacity free. If shutdown or persistence fails, use recovery procedure rather than treating an empty process list as a signed receipt.

## Recovery and backup

The node stores ComputeNet state below its network-specific datadir, under `computenet/v1`. Keep the economic journal, requester mailbox, worker journal and protected enrollment authority state as one versioned recovery set. Preserve CryptoCore vault backups under its existing distinct custody policy; do not place private keys into this public source package. Exact configured paths remain visible in the node setup source and status/evidence receipts.

Before a clean backup, drain, prove physical stop, stop the service and snapshot the entire state set with owner-only permissions. Record file hashes, genesis, provider/owner identities, policy revision, owner revocation epoch and last receipt/high-water IDs. Preserve an independently retained current enrollment/revocation checkpoint so restoring a stale backup cannot silently restore revoked authority.

After a crash, start with hosting disabled and inspect `RECOVERY_REQUIRED`, all unclosed leases, worker journal and actual child/process state. Never delete journals, reset epochs, restore only the charged total, or invent a final stop. Signed pause and resume keep one hold. Paused wall time is not a charge. An owner epoch applies to an interrupted attempt that never started and was never billed, and that attempt can take a new attempt id on the same unpaid hold. A started hold stays fenced until it is reaped. Wall time does not free that hold. An audited recovery tool must correlate exact lease and attempt, confirm physical teardown, and preserve owed liabilities before the local trusted-stop observation can close a started attempt. No general force-close RPC is supplied. `paycomputenetobligation` does not spend.

Malformed/truncated journal, file ownership mismatch, symlink, rollback or uncertain fsync is a refusal, not a signal to recreate an empty ledger. A refused write keeps the earlier records. ComputeNet no longer copies every retained ledger record for each new record. Preserve the failing files and raw errors for investigation. Stopping or rolling back code does not erase an accepted obligation. See [MIGRATION.md](MIGRATION.md) for executable rollback and state preservation.
