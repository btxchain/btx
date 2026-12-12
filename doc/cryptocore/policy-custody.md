# BTX CryptoCore identity, policy and external custody

## Implementation boundary

The Python package in `overlay/contrib/cryptocore/btx_cryptocore/` is a working
off-chain service. It delegates cryptographic operations to the native CryptoCore
executable through bounded anonymous pipes. It contains no production Python
cryptographic implementation and no conventional TLS fallback. The shipped
interfaces are closed enrollment, finite authorization, two-person approval,
atomic reservations, BCP/1 coordination, local IPC, a native-PQ remote SDK, and
the CLI using the same policy engine.

This service does not modify transaction serialization, monetary validation,
mining, block production, chain parameters, peer scoring or fork choice. It
constructs signatures for existing native spends and asks existing validation
code to verify them. Its custody state is never a consensus input.

The integration source is PR #990 commit
`6baa4fdd1493fcebb4b835882c20a92fc576871f`. Relevant contracts are the
[BCP/1 specification](https://github.com/btxchain/btx/blob/6baa4fdd1493fcebb4b835882c20a92fc576871f/doc/integrations/bcp1.md),
[external-signing specification](https://github.com/btxchain/btx/blob/6baa4fdd1493fcebb4b835882c20a92fc576871f/doc/integrations/external-sign.md),
[actual package encoder and verifier](https://github.com/btxchain/btx/blob/6baa4fdd1493fcebb4b835882c20a92fc576871f/src/wallet/bcp1_package.cpp),
and [native signature implementation](https://github.com/btxchain/btx/blob/6baa4fdd1493fcebb4b835882c20a92fc576871f/src/pqkey.cpp).

## Source map

| Module | Responsibility |
|---|---|
| `identity.py` | Authenticated root enrollment, purpose separation, epochs, monotonic revocations, exporter-bound session proofs |
| `policy.py` | Route classification, finite signed grants, approvals, durable atomic budget and replay ledger |
| `custody.py` | Actual BTXPSBT adapter, independent node verification, signer invocation, signature attachment and mempool simulation |
| `ipc.py` | Bounded framed Unix service, UID authentication and method ACLs |
| `client.py` | Local SDK, native gateway SDK and native-channel admission adapter |
| `cli.py` | Service, offline enrollment/revocation and CLI using the SDK |
| `backend.py` | Shared native cryptographic bridge, supplied with the storage/evidence components |
| `canonical.py` | Shared BTXCCJ1 bounded canonical JSON |

## Identity and enrollment

An organization root is configured out of band. The root signature covers the
full credential body using `BTX/CryptoCore/Credential/v1\0 || BTXCCJ1(body)`.
The body includes organization, key ID, subject, algorithm, raw public key,
purpose, roles, permitted endpoints, applications, credential epoch and validity
interval. A network key also carries its enrolled TLS SPKI SHA-384 pin.

The allowed purposes are `NETWORK`, `AUTHORIZATION`, `APPROVAL`, `TREASURY`,
`RECEIPT`, `RELEASE` and `RECOVERY`. One credential has one purpose. A network
credential is never accepted as a treasury or approval credential. Rotation
requires a root-signed document with a greater credential epoch. A same-epoch
replacement, unsigned pin change, cross-organization rebind or unknown root is
rejected.

Revocation snapshots use a separate signed domain, a strictly increasing serial
and at most seven days of validity. A newer snapshot cannot remove prior
revocations. Every authorization and new signing action requires fresh revocation
state. Missing or stale state blocks new commitments. Reading an already stored
signed operation remains possible when its issuer or provider is unavailable.

The canonical signature envelope is:

```json
{
  "body": {"version": 1},
  "signer_key_id": "organization-root-1",
  "algorithm": "ML-DSA-87",
  "signature_b64": "..."
}
```

The body above shows only framing. Required fields and exact structures are in
`schemas/credential.schema.json`, `revocation.schema.json`,
`session-binding.schema.json`, `authorization.schema.json` and
`approval.schema.json`. Unknown fields are rejected in signed policy documents.
Floats, duplicate JSON keys, invalid UTF-8, surrogate characters and excessive
depth or size are rejected by BTXCCJ1.

## Native sessions and the gateway

`RemoteClient` invokes `btx-cryptocore-gateway client --manifest ABSOLUTE_PATH`.
It accepts only an approved provider configuration and one of
`BTX-PQ1-FIPS-V1` or `BTX-PQ1-HIGH-V1`. The native gateway performs TLS and
certificate checks and forwards only the fixed typed service methods. A
per-endpoint gateway process has one operating-system UID and one actor mapping.
Use separate gateway identities and UIDs for separate remote actors. A remote
request cannot set or change its actor.

The gateway adds trusted transport evidence at its local IPC boundary:
organization, node, service, endpoint, application, negotiated profile, SPKI,
credential and revocation versions, 48-byte TLS exporter, provider approval and
TLS qualification identifier. The policy dispatcher accepts this field only
from a UID explicitly configured as a gateway and checks its pinned expected
organization, node, service and application. Ordinary local UIDs reject it.
The remote wire format does not admit caller-supplied transport evidence.

For native embeddings, `PrivateSession` additionally implements the signed
application admission exchange. The native transport object supplies negotiated
parameters and the exporter; untrusted JSON or HTTP headers cannot supply those
values. The adapter allows only the exact TLS 1.3 pure-PQ profile, no resumption,
early data or tickets. Both peers exchange network-purpose signatures over the
same exporter before application data. The proof binds organization, node,
endpoint, application, role, credential epoch and profile. Session expiry is
short, and every application frame rechecks revocation and credential epoch.

The high transport profile uses ML-KEM-1024 and ML-DSA-87. Existing BTX native
coins continue to use their existing authorization algorithms. The adapter
does not relabel a native ML-DSA-44 coin as a stronger native spending profile.

## Finite authorization and replay handling

An authorization is signed by an `AUTHORIZATION` credential with `AUTHORIZE`
role. It binds an actor, network genesis hash, profile, finite validity,
permitted actions, destination allowlist, terms allowlist, route allowlist,
specific permitted treasury key IDs, permitted approvers, per-operation amount,
lifetime principal budget, lifetime fee budget, outstanding exposure budget and
concurrent reservation limit. Amounts are canonical decimal strings in atoms.
The service parses and calculates them using integers; no financial decision
uses floating point.

Every preparation has an operation ID and caller-scoped idempotency key. The
service derives the financial summary from verified transaction bytes. SQLite
`BEGIN IMMEDIATE`, a unique actor/idempotency index, full synchronous commits,
and the budget query/reservation in one transaction prevent concurrent
over-reservation. An exact retry returns the original operation. Reusing the
idempotency key for different bytes is rejected.

The state machine is:

| State | Permitted transition | Financial treatment |
|---|---|---|
| `RESERVED` | Approve or cancel | Principal and fees reserved |
| `APPROVED` | Sign or cancel | Reservations retained; approvals revalidated at signing |
| `SIGNING` | Signed or unknown | Durable before private-key operation; cannot cancel |
| `SIGNED` | Retrieve existing result | Exact signed transaction retained; cannot cancel or re-sign |
| `UNKNOWN` | Operator reconciliation of the same operation | Exposure retained; no automatic retry or refund |
| `CANCELLED` | Terminal | Budget released because no signing began |

Two distinct approver subjects are required by default. Repeating a signature
or using multiple keys belonging to one subject does not meet the threshold.
Approvals bind the exact prepared-request SHA-384, operation, authorization,
actor, expiry and current credential epoch. Approval and treasury credentials
are checked again immediately before new signatures.

Signed and uncertain operations continue to consume the finite grant's
outstanding exposure and reservation count. This implementation deliberately
does not infer settlement or release exposure from an untrusted receipt. A new
grant for a new accounting period is an explicit owner authorization. Export
the existing audit and chain observations when closing a grant. Principal and
fee totals cannot be reset by cancelling an already signed operation.

SQLite provides process concurrency, ordinary crash recovery and durable replay
tracking. It does not by itself stop an administrator from restoring a historical
database snapshot. Protect policy, trust and evidence backups together, compare
the evidence ledger with an independently retained signed checkpoint, and freeze
new signing on a mismatch. Retain uncertain operation IDs through recovery.
An independently administered witness or hardware monotonic state is the
deployment boundary for resistance to administrative snapshot rollback.

## BCP/1 implementation details

`CustodyService` uses the shipped encoder's `unsigned_tx`, `inputs[].pubkey`,
`inputs[].algo`, `inputs[].digest` and top-level `change` fields. It does not
rely on the older illustrative `pubkeys[]` or output `role` fields. The primary
and independent verifier are separate watch-only node processes with separate
configurations; approved service startup requires the second verifier.

Before signing, the coordinator performs these checks:

1. Both nodes report the pinned genesis hash.
2. Both recompute the canonical package through `getsigningdigests`; their
   canonical packages agree exactly.
3. Both decode the raw unsigned transaction and agree on the result.
4. Both independently observe every prevout with `gettxout`; amounts and
   locking scripts agree with the package and each other.
5. Inputs and outputs are the existing transparent witness-v2 P2MR form.
   Duplicate prevouts, unavailable prevouts, negative fees and shielded
   transactions are rejected for this custody profile.
6. The configured owned-change script allowlist determines change. Every other
   output is a withdrawal and must be in the grant's destination allowlist.
   The declared human-readable output roles cannot override this check.
7. Every input's public key maps to a configured key ID and the grant explicitly
   permits that key ID. The resolved credential's key bytes and algorithm must
   match before the private-key operation.
8. The input signature digest is the exact existing 32-byte BTX value.
   `uint256::GetHex()` is reversed display order: the service signs
   `bytes.fromhex(input_digest)[::-1]`, without hashing it again or appending a
   new domain string. The signature context is empty.
9. CryptoCore verifies the returned signature. Both nodes independently attach
   and verify all signatures through `finalizeexternalsign`, agree on raw bytes
   and transaction ID, and accept the transaction in `testmempoolaccept`.

The completed response contains signed transaction bytes and `broadcast:false`.
There is no `sendrawtransaction` method in the IPC service or node allowlist.
The existing coordinator can submit the returned transaction through its
separately authorized broadcast step. Witness signatures do not change the
native transaction ID; they can change the witness transaction ID.

ML-DSA-44 is enabled by default for native signing. Standardized
SLH-DSA-SHAKE-128s is available only when explicitly enabled and both nodes
advertise the package's `cryptocore_bcp1_slh_fips205` capability. The local BCP/1
verification changeset preserves historical verification and accepts current
FIPS-205 pure signatures in the package verifier; on-chain consensus rules
remain untouched and current-tip mempool acceptance is still required.

The native backend's key reference is opaque. A software reference resolves in
the isolated key service. A hardware reference must use the separately
implemented and qualified provider/HSM adapter. A URI, an HSM vendor name or a
successful software test never establishes hardware or PQ approved-service
qualification.

## Local IPC and process segregation

IPC uses a four-byte network-order length and at most eight MiB of canonical
JSON. Unix peer credentials determine the actor and allowed methods; the JSON
body does not. Private directories, socket ownership, symlink rejection,
bounded workers, I/O deadlines and bounded frame allocation apply. Group access
is explicit: the socket directory must have the configured group and no public
permissions, and the socket receives mode 0660. The default is owner-only 0600.

Keep the service's database directories private, mode 0700. Configuration and
executable paths are absolute, trusted and non-symlinked. The primary node and
verifier use literal loopback RPC through exact wallet-scoped `rpcauth` and
`rpcwhitelist` accounts. The production coordinator rejects broad cookie/admin
credentials, identical endpoints, identical stable identities and identical
daemon process identities. Both wallets must report private keys disabled.
Neither is reachable through an unrestricted remote passthrough. Identity,
approval, release, network and treasury keys belong in separate module stores
or processes with corresponding operating-system access controls.

## Commands and SDK

Use `config/custody-service.example.json` as the complete configuration shape.
Replace the explicitly invalid public-key placeholders with the real enrolled
keys, configure the two independent watch-only nodes, import the approved
owned-change scripts and assign actual service UIDs. The example cannot start
with placeholder credentials.

```bash
export PYTHONPATH=/opt/btx/contrib/cryptocore
python3 -m btx_cryptocore.cli enroll --config /etc/btx/custody-service.json < credential.json
python3 -m btx_cryptocore.cli revocations --config /etc/btx/custody-service.json < revocations.json
python3 -m btx_cryptocore.cli serve --config /etc/btx/custody-service.json
python3 -m btx_cryptocore.cli health --socket /run/btx-cryptocore-policy/policy.sock --server-uid ACTUAL_POLICY_UID
python3 -m btx_cryptocore.cli authorize --socket /run/btx-cryptocore-policy/policy.sock --server-uid ACTUAL_POLICY_UID < authorization.json
python3 -m btx_cryptocore.cli prepare --socket /run/btx-cryptocore-policy/policy.sock --server-uid ACTUAL_POLICY_UID < prepare-request.json
python3 -m btx_cryptocore.cli approve --socket /run/btx-cryptocore-policy/policy.sock --server-uid ACTUAL_POLICY_UID < approval-one.json
python3 -m btx_cryptocore.cli approve --socket /run/btx-cryptocore-policy/policy.sock --server-uid ACTUAL_POLICY_UID < approval-two.json
python3 -m btx_cryptocore.cli sign --socket /run/btx-cryptocore-policy/policy.sock --server-uid ACTUAL_POLICY_UID operation-1
```

Remote callers use the same methods and signed objects:

```bash
printf '{}\n' | python3 -m btx_cryptocore.cli remote-call \
  --executable /opt/btx/bin/btx-cryptocore-gateway \
  --manifest /etc/btx/cryptocore/gateway-client.json health
```

```python
from btx_cryptocore.client import RemoteClient

client = RemoteClient(
    "/opt/btx/bin/btx-cryptocore-gateway",
    "/etc/btx/cryptocore/gateway-client.json",
)
result = client.prepare(prepared_request)
client.approve(first_signed_approval)
client.approve(second_signed_approval)
signed = client.sign(result["operation_id"])
```

Sign credential, grant, revocation and approval bodies using the corresponding
purpose-separated key and domain constant in `identity.py` or `policy.py`.
The canonical body bytes and domain are inputs to `NativeBackend.sign`; store
the returned bytes as base64 in the signature envelope. Secret keys never travel
on command-line arguments or in the policy documents.

## Validation evidence and qualification

The unit tests exercise unknown identity, pin changes, epoch rollback,
revocation rollback, stale revocations, purpose separation, exporter replay,
classical channel downgrade, expiry, route rejection, integer amount parsing,
parallel budget races, replay conflicts, distinct approvals, revoked approvals
and treasury keys, signing uncertainty, BCP digest byte order, forged prevouts,
independent-verifier disagreement, mempool rejection, explicit SLH qualification,
UID/method ACLs, frame bounds and gateway transport-assertion injection.

The unit fixtures are explicitly test-only and do not represent validated PQ
cryptography or actual blockchain execution. Native primitive/TLS tests and
baseline integration tests are recorded in the package-wide verification report.
The local execution host prohibited creating an AF_UNIX listener, so that
specific listener integration test reports an explicit skip. Framing socketpair
tests and dispatcher security tests execute locally. Rerun the listener test in
the deployment operating environment before enabling remote custody traffic.

Every approved native service response must include current module evidence.
The shipped CLI has no switch to silently substitute the test backend. Hardware
qualification, operating-environment qualification and the exact pure-PQ TLS
approved-service determination remain explicit deployment records. These
records qualify the defined service configuration; they do not change public
BTX's independently executable consensus validation.

### Canonical public-key encoding and quorum

Enrollment roots, operational credentials and release authorities accept only
raw public-key encodings: 1,312 bytes for ML-DSA-44, 2,592 bytes for ML-DSA-87,
and 32 bytes for SLH-DSA-SHAKE-128s. Use the native key-generation result's
`public_key_raw_b64` field. DER SubjectPublicKeyInfo is accepted by the generic
verification service but is rejected for these identity and quorum records.
This prevents alternate encodings of one private key from being enrolled as
two independent approving identities. Release threshold verification also
rejects distinct authority IDs that share the same raw public-key material.

### Provider outage: read-only recovery

`btx-cryptocore recover-status --database /private/path/policy.sqlite
--actor-id actor1 operation1` reads an existing operation without loading a
provider or accepting new authority. It is a local operator command protected
by owner-only database and directory permissions, not a remote IPC method.
It preserves every reservation and exposes an already stored signed result
for independent verification and controlled recovery. The output is marked
`UNVERIFIED_STORED_COPY`; the operator must verify the transaction, retained
approval/evidence and independent checkpoint before relaying an existing
signed transaction. It never signs, broadcasts, cancels, releases exposure,
or converts an uncertain outcome into a retryable operation. New signatures
remain unavailable until the qualified provider and credentials recover.
