# Installation, migration and operations

## Source and build

Verify the ZIP checksum, complete package manifest, source preimages and protected
baseline files before applying. Use an isolated integration branch/worktree at
the pinned PR commit. Build both the ordinary public configuration and explicitly
enabled Linux integration. `build-and-platforms.md` and `COORDINATION.md` contain
the finite build/test sequence. None of the package's source scripts pushes,
merges, starts a production service or transfers funds.

## Trusted installation and updates

Follow `release-and-build-binding.md`. Establish the initial independently
authenticated bootstrap, stage an immutable versioned payload, prepare its
complete candidate policy, sign the versioned policy projection and files,
accept the monotonic release, then attach independently issued per-service
qualification. Only the claim's own digest is excluded from that policy
projection. An unsigned configuration change cannot reuse old qualification.

Install the authentic exact provider and integrity file according to its
security policy. CryptoCore accepts a single flattened integrity section with
checks enabled and rejects uncontrolled includes/environment selection. Root
ownership, nonsymlink paths and no group/world writes apply. Do not copy a test
provider, test key or synthetic qualification record into production. Neither
the provider binary nor real credentials is distributed in this package.

`provision_manifest.py` attaches an already issued matching record after checking
its module, environment, accepted build/policy, scope and time. It cannot issue
qualification. Example configurations deliberately cannot enable protected
operation: their hashes, qualification fields and enrolled identities must be
replaced through authenticated provisioning, not by toggling a success flag.

## Process and key separation

Install the sysusers/tmpfiles definitions for the distinct policy/gateway
accounts and restricted group. Render actual UIDs/GID using
`render_service_accounts.py`, with an explicit independently authorized local
operator account. The socket directory belongs to the policy UID; the gateway
checks that owner, group, inode and connected-process credentials. Private key
and database directories remain inaccessible to the other service.

The enrollment authority checkpoint is retained separately from the service's
restorable private state. Use a distinct UID for each approved consumer and its
authority. The ModelNet helper inherits its configured node/service UID; create
its private state/identity/catalog directories for that actual account, and grant
only restricted read access to the authenticated public authority records.

Use separate organization-root, transport, financial identity, treasury,
receipt, release, customer and agent authorization keys. Generate new private
keys and KEKs through qualified services, preserve approved import evidence,
and never treat re-encryption as proof of the original generation event.
Retirement tombstones prevent local key-reference reuse; backup/media handling
and institutional recovery remain explicit operations.

## Custody and authority parity

Provision genuinely distinct builder/verifier daemons with different pinned
stable IDs, process IDs and loopback endpoints. Both selected wallets must
disable private keys. Configure only the exact wallet-scoped RPC method set in
`custody-deployment-and-revocation.md`; broad cookie/admin access is rejected.
The custody coordinator verifies every prevout, amount, destination, change,
fee, digest and returned signature, then asks both nodes for matching finalization
and mempool results. It never automatically broadcasts.

CLI, SDK and remote gateway call the same typed dispatcher and finite policy
engine. Enroll root-signed credentials, current revocations, scoped grants and
independent approvals. A TLS key is not treasury authority. Do not expose native
wallet RPC to the public network or grant the gateway a treasury private key.

## Enrolled communications

The absence of an institutional profile preserves public PQ1 and public SwapNet
behavior. Explicit profiles require authenticated CA/enrollment, exact logical
peer scope, current revocation, exporter/network binding and their named
qualification. Tickets, resumption and early data remain disabled. No classical
or public fallback is permitted for an explicitly protected endpoint.

ModelNet selection is `-modelcryptomanifest`; use the native CSR/secret utility,
approved enrollment publication and exact artifact flow described in
`modelnet-integration.md`. Public and enrolled ALPNs are separate. Approved
failure stops the model helper's protected operation without changing monetary
validation.

Private SwapNet routing and application identity are detailed in
`swapnet-private-integration.md`. `-swapnetprivaterequired` defaults off. Configure
the native private endpoint/router and signing identity before selecting it.
Current SwapNet exchanges use two different assets: strict native-only policy
therefore rejects their foreign legs; it does not invent a native-to-native
exchange. Explicit permitted compatibility routes retain their external quantum
classification, and the high profile rejects that downgrade.

Upgrade preflight identifies existing obligations and requires the documented
authorized recovery/migration path before enabling new private financial work.
Keep the durable operation ID across reconnects and key rotation. Offline
recovery leaves network/new commitments disabled; it does not silently resend
financial data through the public queue. Direct private sessions do not claim
operator-blind intermediate relay routing. The separate BTXPM1 envelope supports
recipient encryption/replay controls where an explicitly integrated relay uses it.

## Enrollment changes and restore

Publish from the same authenticated organizational credentials and revocations
used by policy. Snapshot epochs and hashes are persisted, and native consumers
compare them with an independently retained authority checkpoint. Every accepted
request/frame rechecks authorization. Old sessions cannot continue after the
relevant revocation or epoch change.

An authorized peer rotation must preserve logical identity and scope and obey
credential-version rules. Same-version key substitution and ambiguous matches
fail. Where the ModelNet manifest pins the prior key/version, update that
administrator policy through its authenticated release procedure before
reconnection. Restore tests must preserve the separate authority anchor; restoring
all trusted anchors together is outside filesystem-only rollback protection.

## Storage and wallet conversion

New enrolled ModelNet releases use native BTXENC3; public BTXENC2 remains
compatible. Native conversion authenticates the old artifact, writes a new
exclusive ciphertext destination and preserves the original. Legacy key origin
remains visible; conversion does not permit an unqualified secret for new
approved release use.

`btx-wallet migrateprotection` converts an offline native wallet into a new
BTXAUTH2-protected database and independently reloads/unlocks it before publication.
It preserves exact key/seed bytes and the original database. Supply passwords
through bounded private file descriptors; exact binary mode supports NUL/CR/LF.
Do not replace deterministic derivation or move coins as a side effect.

The generic BTXCCAE1 container has authenticated historical readers, correct
versioned KWP labeling, private ciphertext snapshots, journaled replacement and
crash recovery. Backup retirement remains an explicit destructive operator step
after independent recovery verification. Read `evidence-migration.md` and
`wallet-protection.md` before fleet conversion.

## Evidence, outages and final release

Retain signed receipt chains/batches, current policy state and independently
witnessed checkpoints. A self-declared timestamp does not prove pre-revocation
existence. Historical receipt inspection preserves provenance without making an
archived signature eligible for a new financial action.

An outage must not create new authority or erase an obligation. `recover-status`
can inspect a stored custody copy without initializing crypto and labels it
unverified until independent checks are available. Reconcile stable transaction
and operation IDs before deciding what a timeout means.

Run the target Linux process/UID gates, selected physical HSM tests, applicable
laboratory review, production load campaign and the branch's full history/platform
acceptance on the final immutable build. Keep explicit failures and skips with
the release evidence; they cannot be replaced by a provider-loaded boolean.
