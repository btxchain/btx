# Custody, service identities and durable enrollment

This supplement closes findings A03, A05 and A06 without changing consensus,
native key derivation, transaction serialization, issuance or mining. The runtime
code lives in the source overlay. The configuration examples contain public
placeholders, not credentials or fabricated qualification records.

## Distinct operating-system roles

The policy service runs as `btx-policy`; the network gateway runs as
`btx-gateway`. The restricted `btx-crypto` group permits socket connection and
reading public enrollment documents. It does not grant access to policy
databases, RPC credentials, vault keys or gateway private keys.

| Path | Owner and access | Purpose |
|---|---|---|
| `/run/btx-cryptocore-policy` | policy UID, restricted group, 0750 | Policy socket directory |
| `policy.sock` | policy UID, restricted group, 0660 | Typed policy IPC |
| `/var/lib/btx-cryptocore-policy` | policy UID, 0700 | Private databases, signer configuration and node credentials |
| `/var/lib/btx-cryptocore-gateway` | gateway UID, 0700 | Gateway keys and local enrollment high-water state |
| `/var/lib/btx-cryptocore-authority/snapshots` | policy UID, restricted group, 0750 | Public authenticated-enrollment projections |
| `/var/lib/btx-cryptocore-authority/checkpoints` | policy UID, restricted group, 0750 | Independently retained authoritative checkpoints |

Install the supplied sysusers and tmpfiles definitions through the normal
deployment process. `render_service_accounts.py` reads the actual allocated
UIDs/GID and binds the manifests to them. It requires an explicit local operator
UID, checks that the account is distinct and belongs to the restricted group,
and writes new files only. It does not install keys, start services, certify a
deployment, or overwrite a live manifest.

The native gateway walks socket ancestors with `openat` and `O_NOFOLLOW`. It
accepts only root, its own UID and the explicitly configured policy UID as
ancestor owners. The final directory must belong to the policy UID/GID. The
socket must be a socket with matching UID/GID and no world permissions. Its
inode, ownership and permissions are checked again after connecting. Connected
process credentials must independently match the policy UID and primary GID.
A socket inode chowned to the expected user by a different running process does
not pass that check.

Python IPC uses the same restricted group and permits recovery of a crashed
server's stale socket only after a failed connection probe and an unchanged,
policy-owned socket inode. A live server, symlink or foreign-owned file is never
removed by startup.

## One enrolled identity authority

`TrustStore.publish_transport()` derives native TLS enrollment from the same
root-signed `NETWORK` credentials and signed revocation lists used by the policy
engine. It rechecks those signatures; there is no separately editable gateway
identity database. A credential's subject becomes the node identity, and its
authorized role, endpoint and application become the corresponding transport
fields. Its `tls_spki_sha384` is the exact peer key pin.

`enroll` and `revocations` automatically publish configured organizations.
`publish-enrollment` explicitly refreshes all configured projections. Validity
timestamps are rounded inward when converting signed milliseconds into native
seconds. Credential rotation uses a stable key ID and a greater credential
epoch; a revoked key cannot be reinstated with the same key material.

The snapshot has the existing versioned shape:

```json
{"version":1,"organization":"organization-1","epoch":2,"expires_at":1800000100,"entries":[]}
```

The entries contain the complete transport enrollment objects defined by the
schema. Empty entries intentionally authorize no peer. Any changed snapshot
advances a persistent epoch, including credential rotation without a revocation
serial change.

The policy dispatcher revalidates a gateway's authenticated peer against current
signed credentials and revocations before dispatching every request. Revoking a
credential therefore blocks new commitments even if a gateway has not yet
refreshed its snapshot or a TLS connection is still alive.

## Restart and restore protection

Every native strict endpoint consumes the shared `EnrollmentCheckpoint` helper.
It checks both a private local high-water record and an independently retained
authority checkpoint before installing a snapshot. The authority record must
match the exact organization, epoch and SHA-384 digest of canonical snapshot
JSON. Its wire format is deliberately small and independent of JSON parsers:

```text
BTXCE1
organization-1
2
<96 lowercase hexadecimal SHA-384 characters>
```

The final newline is required. The record is public metadata. Approved services
require the configured authority UID to differ from their own UID. The authority
file and all ancestors must be trusted, nonwritable by group/others and free of
symlinks. State updates use process locking, private temporary inodes, atomic
replacement and file/directory fsync. Corrupted state is an error, not a reset.

A restored old snapshot fails against the persisted high-water state. Restoring
the gateway's state too still fails against the independent authority checkpoint.
Deleting local state does not enable first-use trust: bootstrap requires the
current exact authority checkpoint. Same-epoch equivocation remains rejected
after restart. A missing checkpoint stops admission.

The policy publisher also retains export history. An older restored authority
database cannot overwrite a newer checkpoint. A crash after committing a newer
database, but before publishing the checkpoint, can complete safely only when
the database retains the exact prior checkpoint in its history. Readers require
a matching snapshot/checkpoint pair, so interrupted publication fails closed.

**The authority checkpoint belongs in an independent backup and rollback domain.**
Deployments must retain it separately from gateway and policy-database restores,
for example on a separately managed persistent volume. An administrator able to
roll back every independent record and every trusted deployment manifest can
defeat filesystem-based rollback protection. Hardware monotonic counters or an
independent remote witness are separate deployment controls; this package does
not invent evidence that those controls exist.

On a newer snapshot, the gateway's future sessions use the current epoch.
Previously established channels retain their original epoch and fail their next
authorization check. Financial operation identifiers reside in the policy
journal and survive reconnection; a transport connection is never the operation
identity.

## Two actual custody nodes

Each `LocalNode` has an explicit loopback port, wallet and expected nonzero
32-byte node identity. Command-line `-rpcconnect=127.0.0.1` and `-rpcport` override
configuration-file alternatives. Credential-bearing RPC configuration must be
private to its owner.

Provision a unique random lowercase hexadecimal `custodynodeid` for each node.
The new inspection-only `getcustodyidentity` RPC returns that stable identity,
a random per-process instance ID, the active network, the authenticated RPC
account's wallet restriction and its effective RPC allowlist. Two different
configuration filenames pointing at the same daemon no longer establish
independence.

Before preparing or signing, the coordinator requires distinct endpoint tuples,
distinct pinned node IDs and distinct process-instance IDs. It calls
`getwalletinfo` on both selected wallets and requires `private_keys_enabled` to
be exactly false. The account must be restricted to that exact wallet and to
this exact method set:

```text
decoderawtransaction
finalizeexternalsign
getblockhash
getcustodyidentity
getexchangereadiness
getsigningdigests
gettxout
getwalletinfo
testmempoolaccept
```

Create accounts with the existing wallet-scoped `rpcauth` syntax and
`rpcwhitelist`; keep their passwords in private files, never arguments. Broader
cookie or administrator RPC access fails the custody preflight. Wallet creation,
deposit-pool installation and unsigned package construction are separate
operator setup/build actions; the signing coordinator is not given those RPCs.

Both nodes still independently inspect the canonical digests, raw transaction,
unspent inputs, native signatures and mempool acceptability. Returned evidence
records the node identities involved. `sendrawtransaction` is absent from the
coordinator allowlist. A successfully signed result does not broadcast itself.

## Executable acceptance

`cryptocore_enrollment_state_tests` covers restart, rollback, deletion, same-epoch
equivocation, authority mismatches, symlinks, permissions, malformed records and
concurrent updates. Python tests cover signed-authority projection, rotation,
revocation, publication interruption, restored database rejection, current
credential checks, exact endpoint overrides and least-privilege RPC.

`cryptocore_gateway_tests` runs the gateway's session code over mutual PQ TLS with
a local policy stand-in. It covers rotation, renewal, delayed activation,
revocation and rejected snapshots, each on the first connection after the change
and without a restart.

`cryptocore_policy_socket_tests` uses real separate UIDs and restricted-group
sockets on an isolated privileged Linux runner. When the named service accounts
exist it uses them; otherwise it uses isolated numeric test identities. It also
tests a process whose socket ownership is forged to match the expected account.
It returns 77 when the host cannot provide the required UID/socket facilities;
such a result is a recorded skip, not a pass.

`test/functional/feature_cryptocore_custody.py` executes the complete funded P2MR
workflow using the production coordinator, real CryptoCore ML-DSA signatures,
two actual watch-only custody nodes and a separate regtest miner. It proves no
automatic broadcast, exact-repeat idempotency, rejects a same-daemon alias, then
explicitly broadcasts only on the isolated regtest network and confirms the
transaction. PUBLIC_TEST runs establish software integration and native
signature compatibility. An approved run requires a genuine preprovisioned
approved manifest and passes `--cryptocore-approved`; the test never issues its
own qualification claim.

## Gateway key rotation

Publish the new signed credential under the same enrolled organizational scope with a strictly higher credential version, then publish its current snapshot/checkpoint pair. The gateway accepts the new SPKI only after authenticating that publication against the durable independent checkpoint. It reads the current publication on every connection, after TLS has verified the peer certificate and before it checks the enrollment, so a new key works on its first connection without a restart. A same-version key substitution, lower version, ambiguous matching scope, expired credential or revoked credential fails closed. Existing channels retain their original enrollment and cannot continue after the trust-store epoch changes. A future-dated credential remains unavailable until its authenticated activation time; it can become active without inventing another snapshot epoch. Client request and response boundaries refresh the same authority, including after a delayed stdin read.
