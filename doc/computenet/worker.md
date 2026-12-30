# ComputeNet native CPU worker

v0.34.19 is the shipped release. ComputeNet is already in this tree. `gpu_qualified` stays false.

## Implemented boundary

`btx-computed` is a separate native process for the installed
`btx-cpu-matmul-v1` engine. The current engine performs deterministic unsigned
64-bit matrix multiplication on public synthetic input. It exercises real CPU
work, readiness, durable cumulative metering, cancellation, and physical cleanup.
It cannot execute a shell, a caller-supplied binary, a container image, model
custom operations, or arbitrary code. GPU jobs, ModelNet inference/training
inputs, and confidential payloads explicitly refuse admission.

The worker uses the existing CryptoCore `Provider` for parent-side executable,
input, output, and journal hashes and for random one-use launch tokens. There is
no alternative hashing/signature backend. Enabling CryptoCore in the next BTX
release does not enable ComputeNet hosting or wallet spending. Hosting remains
an explicit owner policy, its default slot count is zero, and worker code has no
wallet interface.

The worker component was compiled and exercised on Linux x86_64. Its separate
native tests exercise a real child process, kernel syscall restrictions,
concurrent slot admission, cancellation, resource-governor revocation, restart,
and supervisor death. These results do not qualify a GPU, ModelNet workload,
second physical host, approved/FIPS deployment, confidential execution, payment
rail, or another operating system. The complete package's qualification file
records those independent gates.

## Operator commands

| Command | Effect |
| --- | --- |
| `btx-computed --capabilities` | Read-only supported-profile and safe-default report. It never starts hosting. |
| `btx-computed --self-test --cryptocore-public-test` | Explicit local synthetic diagnostic using CryptoCore public-test mode. Runs a pinned sandboxed child, preserves its private diagnostic journal, and emits a JSON result. |
| `btx-computed --worker-child` | Internal process role. Refuses when the inherited authenticated channel and sealed token are absent. It is not a public task-submission interface. |

The diagnostic reports its exact binary hash, real measured CPU milliseconds,
fixed result digest, completed iterations, physical-stop result, and evidence
directory. `PUBLIC_TEST` never means an approved module or a FIPS-qualified
deployment. The bare `--self-test` form is rejected to keep that choice explicit.

Production jobs enter through the daemon's typed ComputeNet control plane. Do
not expose the internal child role as a network listener or wrap it in an
arbitrary-command HTTP/RPC bridge. For a new host, perform the local diagnostic
and the current release's operator qualification before treating a profile as
qualified. A constructor that merely verifies a binary pin is not a sandbox
self-test.

## Native interface

The interface is `src/computenet/worker/controller.h` in namespace
`computenet::worker`.

| Operation | Result and authority |
| --- | --- |
| `WorkerController(provider, options, gate)` | Verifies the private state directory, exclusive ownership lock, exact network/provider store identity, allowed CPU set, and pinned binary. Requires the existing CryptoCore provider to outlive the controller. |
| `Qualify()` | Explicit local owner check before advertising. Performs a fresh token-authenticated sealed exec, requires sandbox READY, sends CANCEL without GO, and returns the actual READY/physical-stop event IDs with zero active usage. |
| `AbortUnstarted(request)` | Local reconciliation when an upstream signed job was admitted but worker launch was refused. Under the exclusive store lock, proves absence of process/history and fsyncs a distinct NO_START tombstone. Returns no physical-stop assertion, meter epoch, usage, or result. |
| `Prepare(request)` | Validates exact policy, immutable IDs, executable and input digests, owner limits and local governor. Starts a fresh process and waits at most five seconds for durable sandbox readiness. Does not authorize execution or billing. |
| `AuthorizeStart(job_id)` | Separate action after the daemon has durably admitted and signed the READY/start transition. Only the existing READY job can start. |
| `Cancel(job_id)` | Requests cancellation and returns DRAINING until the monitor has actual exit evidence. Does not report an immediate refund or physical stop. |
| `Get(job_id)` / `List()` | Local bounded-history snapshots, including cumulative usage and independent physical-stop status. |
| `Events(job_id, after_sequence, limit)` | Ordered, durable, hash-bound events, with a maximum page size of 256. The caller feeds these into the signed native receipt/acceptance ledger. |
| `Drain()` | Prevents new jobs while retaining already admitted work and history. |
| `Shutdown()` | Cancels active work, escalates to physical kill when needed, and requires wait/reap before releasing slots. If cessation cannot be established, retains a recovery fence. |
| `RecoveryRequired()` | Indicates incomplete or damaged state that must be reconciled before further admission. |

The mandatory `AdmissionGate` must call the actual local resource-governor
decision. It is checked at admission, start, and during execution. It must be
thread safe, must not call back into the worker controller, and should not take
the service mutex: the service itself calls the controller. A missing gate or a
throwing gate refuses execution. An owner wishing to stop optional computation
can revoke this grant; the monitor stops the child and preserves already
observed usage.

The worker does not verify a spend mandate on its own. The daemon verifies the
mandate, quote, lease and requested job before issuing the private launch. This
separation is deliberate: the child has no wallet authority or keys. A signed
worker receipt remains separate from customer acceptance and settlement.

`Qualify()` reserves one local slot briefly and observes the actual process and
kernel setup. Its random, domain-separated local qualification bindings are
never signed as a quote, economic lease, usage receipt or result. Each call uses
a fresh process and epoch; replaying a stored terminal job is not accepted as a
new qualification. No GO command or matrix execution occurs. The owner
diagnostic command separately exercises the real CPU algorithm. A READY-only
qualification proves the sandbox can be installed and stopped on that host; it
does not measure engine performance or create billable customer work.

## Immutable identifiers and exact input hashing

Every request and durable event binds network genesis, job, lease, attempt,
quote, provider, profile, policy, artifact and input. All identity/digest fields
are canonical lowercase 32-byte hex strings, except the installed profile name
`btx-cpu-matmul-v1`.

`artifact_digest` and `worker_binary_sha256` both identify the exact installed
worker binary in this first profile. `input_digest` separately identifies the
matrix workload. They are not interchangeable. No file SHA is accepted as a
ModelNet resource identity; jobs requiring ModelNet input are refused until a
qualified adapter verifies that separate native identity.

`InputDigest(provider, workload)` hashes this exact byte sequence with
CryptoCore SHA-256:

1. Four-byte big-endian byte length, then UTF-8 `BTX/ComputeNet/CPUInput/v1`.
2. Four-byte big-endian byte length, then UTF-8 `btx-cpu-matmul-v1`.
3. Eight-byte big-endian unsigned seed.
4. Four-byte big-endian unsigned matrix dimension.
5. Eight-byte big-endian unsigned iteration count.

The supported dimension is 16 through 64. Iterations are 1 through 1,000,000.
All matrix arithmetic is unsigned modulo 2^64, with an explicit deterministic
input generator and no floating-point differences across CPUs. The four
unsigned result words are encoded as 32 bytes in big-endian order and hashed by
the parent CryptoCore provider. The engine's internal arithmetic checksums are
not themselves cryptographic proofs of computation.

Independent vector:

| Field | Value |
| --- | --- |
| Seed | `305419896` (`0x12345678`) |
| Dimension | `16` |
| Iterations | `7` |
| Result bytes | `39bf3f3437708420a357d09f407347f7840a0320114973790000000000000007` |
| Result SHA-256 | `170d6f7b5fb02d8b2e38ad7cf02591b39b73f054b399198e3e07fa946f8807bf` |

The independent Python oracle in the worker test directory recomputes this
fixture; it is not an alternate worker implementation or evidence of sandbox
execution.

## Process, descriptor and secret isolation

The parent opens the installed worker through `O_NOFOLLOW`, checks regular-file
ownership/mode and an upper size bound, copies it into a sealed executable
`memfd`, and checks the sealed bytes against the owner's exact CryptoCore
SHA-256 pin. The child executes that sealed image with `execveat`; no executable
path is re-resolved after verification. There is no unsealed executable fallback.

The intermediate fork executes only the descriptor setup and fresh exec. It
does not run the workload. The fresh exec discards the parent's address space,
including wallet or provider-key memory. Only these descriptors survive exec:

| Descriptor | Purpose and lifetime |
| --- | --- |
| 0, 1, 2 | Initially `/dev/null`; closed before readiness. |
| 3 | One private, connected `AF_UNIX/SOCK_SEQPACKET` socketpair endpoint. It never listens on a pathname or network address. |
| 4 | Sealed random 32-byte token plus short monotonic deadline; read, erased and closed before readiness. |

The executable descriptor closes at exec. Every other inherited descriptor is
closed through `close_range`. Wallet cookies, secret file handles, parent IPC
channels, SSH agents and unrelated host descriptors therefore do not survive.
The worker environment is exactly `LANG=C` and `LC_ALL=C`; the child independently
rejects any additional environment entry.

The child verifies the socket's peer UID and parent PID, its sequence-packet
type, token file size and seals, token equality and expiry. Tokens never appear
in arguments, environment, logs, stored requests or events. The channel accepts
an exact bounded launch record and only two subsequent one-byte commands: GO
and CANCEL. It cannot select a wallet RPC or any arbitrary method name.

## Kernel-enforced limits

The `linux-exec-sealed-seccomp-cpu-v1` profile requires all setup operations to
succeed before READY. Failure returns `SANDBOX_UNAVAILABLE`; no workload begins.

| Control | Enforcement |
| --- | --- |
| CPU allocation | Each held job receives one CPU from the parent's permitted affinity set; a controller cannot allocate its same slot twice. |
| CPU duration | Parent authorization ceiling, real process CPU-time meter, `RLIMIT_CPU`, and independent monotonic wall watchdog. |
| Memory | `RLIMIT_AS`, bounded preallocation, and no memory-growth syscalls after confinement. |
| Process count | `RLIMIT_NPROC=0`; fork/clone/exec and namespace changes denied after confinement. |
| File and disk access | No open/stat/directory syscalls; no host paths or mounted job filesystem; file-size limit zero. The only output is a fixed 32-byte result over the private channel. |
| Network egress | No socket/connect/bind calls. Only send/receive on existing descriptor 3 is allowed. |
| Descriptor scope | Read/write/send/receive syscalls check descriptor 3 in the seccomp program; duplication and other-descriptor access refuse. |
| Host process access | ptrace, process signalling, identity changes and memory-access syscalls are absent from the allowlist. |
| Privilege and dumps | `PR_SET_NO_NEW_PRIVS`, `PR_SET_DUMPABLE=0`, zero core-dump limit, no setuid/setgid executable. |
| Lifetime | Private process group, parent-death SIGKILL, continuous monitoring, cancellation escalation and actual `wait4` reaping. |
| Monetary priority | Lower process priority and a continuously checked local resource-governor grant; remote input cannot increase local limits. |

The final allowlist permits only the private channel operations, poll, monotonic
and process CPU clocks, signal return, restart of an interrupted syscall and
process exit. Unknown calls return EPERM. The x86 x32 ABI and an unexpected
architecture are rejected. This profile does not claim a general VM/container
security boundary, confidential hardware execution, or resistance to a
malicious host administrator. It accepts one preinstalled bounded native
algorithm, not attacker-supplied instructions.

The parent retains an exclusive lock per worker state directory. The daemon's
resource governor must coordinate ComputeNet with mining, ModelNet and any
other local consumers; creating additional independently configured worker
stores is not a means of manufacturing extra physical capacity.

## Meter, stop and durable recovery

For this profile, billable `active_ms` is the worker's **process CPU time** from
the start of the job, read from the process CPU clock. Two caps apply. The total
never exceeds the request ceiling, and no report grows by more than the
monotonic wall time since the previous report. The second cap prevents coarse or
virtualized CPU-accounting ticks from claiming more than one core's available
time inside any receipt interval. Readiness, queueing, preparation and sleeps
are excluded. The monotonic wall window is recorded separately. A quote using
this profile must retain those meter semantics; it must not describe the same
number as a GPU-hour or arbitrary wall reservation.

On systems whose process CPU clock advances in coarse ticks, the report cap can
hold back up to about one tick. A later report catches up; the final one can stay
that much below the CPU used. The raw final CPU-accounting observation is
retained for audit; the provider does not charge the difference or infer an
unobserved interval. Qualification and pricing review should measure this
behavior on the deployment kernel before commercial use of this profile.

The child emits cumulative nanosecond observations at a configured finite
interval of 10–1,000 ms and on completion. The parent rounds cumulative CPU time
down to milliseconds once and persists each accepted event before making it
available. The monetary ledger applies its quote-frozen cumulative price rule.
Worker heartbeats do not independently round or initiate payments.

Cancellation establishes a parent-side monotonic cutoff. Samples ending after
that cutoff are not accepted as additional usage. Samples already measured and
ending before it can still be processed. A lost final sample can therefore
understate the last interval; the implementation never estimates extra billable
time after a crash. Active milliseconds remain bounded by the request ceiling.
Physical cessation occurs only after `wait4` confirms the exact child has exited
and the process's kernel CPU accounting is reconciled. Receiving EXIT_NOTICE,
closing the socket, sending CANCEL, or successfully calling `kill` alone is not
a STOP receipt.

The STOP event retains raw `process_cpu_us` from `wait4` user-plus-system CPU
accounting. This includes process/setup overhead and is separate audit evidence;
it never replaces the conservatively bounded active-work meter or authorizes a
financial delta.

An admission failure before any child exists has different evidence:
`AbortUnstarted(request)` writes a durable `NO_START` tombstone with the complete
immutable binding, zero active milliseconds, no epoch, and
`physical_stop_confirmed=false`. Its snapshot has `State::NOT_STARTED` and
`execution_never_started=true`. An exact retry returns the same tombstone;
`Prepare` can never reuse that job ID to launch work. A real socketpair or fork
failure before child creation records the same distinct terminal fact.

This operation refuses any existing process history, including a process that
reached READY and was subsequently cancelled. Unknown request/event files, a
partial write, a recovery fence, or stopped supervision also prevent an absence
claim. The service may release a never-executed ledger hold only after admitting
this trusted local fact through its separate nonexecution transition. Network
messages cannot supply it. A tombstone consumes bounded retained history but
does not occupy a CPU slot. It does not imply a process was killed or reaped.

The private store consists of an owner-only directory, `.worker.meta`, an
exclusive lock, and immutable per-job request plus append-only event files.
Each event includes a strict sequence, previous event hash, exact binding,
meter epoch and cumulative usage. Writes are fsynced; new file entries are
directory-fsynced. Event bytes are hashed with CryptoCore. They are local
evidence, not independently authenticated economic receipts until the native
service signs and admits them.

On terminal restart, the exact prior result, meter highwater and epoch are
restored and a repeated request returns that prior outcome without execution.
An incomplete session fences new admission with `RECOVERY_REQUIRED`. No new
epoch, billing continuation, refund, capacity release or synthetic STOP is
created automatically. A torn event tail, changed digest, mismatched network,
symlink, hard link or unsafe permissions also refuse recovery. Preserve the
original files for reconciliation; deleting them to get a new identity is not
the supported recovery procedure.

The state and retained-job limits are explicit (`maximum_state_bytes`, default
128 MiB; `maximum_history_jobs`, default 1,024). Exhaustion stops further work.
The component never silently rotates away financial or process evidence.
Upstream receipts remain the durable economic authority and should be backed up
alongside this local worker evidence.

## Extending the runtime

An additional workload must be an independently reviewed, compiled allowlist
entry with a new profile identifier and exact binary pin. Keep the same typed
controller boundary and event invariants. Add bounded input validation, a
deterministic output encoding, independent vectors, a runtime-specific sandbox,
actual governor reservations and fault/stop tests before accepting it. Do not
reinterpret a model URI, artifact hash or received string as an executable path.

ModelNet support additionally requires verifying native resource identity,
manifest, exported file digests and rights immediately before launch. GPU
support requires actual device/VRAM partitioning, host-driver threat analysis,
limits across all consumers, and demonstrated physical kernel/context cleanup.
Private payload support needs separately qualified confidentiality and retention
controls. Containers alone, a provider signature, or a zero-retention promise
do not supply that qualification.

macOS and Windows currently return `SANDBOX_UNAVAILABLE` for execution. They
must gain a separately audited platform implementation and actual builds and
isolation evidence before publishing those profiles. There is no portable
unsandboxed fallback.

## Reproducing component tests

Use the repository's configured native CMake build and run:

```sh
ctest --test-dir build-computenet --output-on-failure -R 'computenet_worker'
build-computenet/btx-computed --self-test --cryptocore-public-test
```

For a nested full BTX build, use the configured target paths reported by CMake.
The worker component targets are `computenet_worker_tests` (pass the absolute
`btx-computed` path) and `computenet_worker_sandbox_tests`.

The controller suite covers wire truncation, safe defaults, exact pins,
identity/policy substitution, unsupported profiles, resource ceilings, real
execution, independent arithmetic vectors, atomic capacity races, cancellation,
governor revocation, hard active-time ceiling, replay after restart, path attacks,
exclusive ownership, corrupted/torn journals, draining, actual supervisor death,
and durable nonexecution after refusal. The nonexecution tests include real
descriptor exhaustion before socketpair creation, exact tombstone replay after
restart, refusing to overwrite actual child history, and fencing unknown files.
The syscall suite checks kernel refusal of file opens, internet sockets,
execution, process creation, memory growth, foreign descriptors, descriptor
duplication, signalling and identity changes, while the private channel remains
usable.

The first adversarial run detected an actual close/cancel race:
`SOCK_SEQPACKET` can return ECONNRESET after a normal child exit with a concurrent
unread CANCEL. The receiver now treats this as channel closure, then independently
requires wait/reap. The package retains the failing run and the repeated passing
runs, rather than erasing the discovery from the verification record.
