# SwapNet native private integration

## Application binding

The existing embedded `swapnet::Runtime` now owns an optional native `PrivateRouter`.
Its ordinary `Transport` continues to carry public discovery. A configured private
router feeds authenticated private peers into the same `Engine::Peer` lifecycle,
feeds received frames into `Engine::Message`, and takes the engine's response
callbacks through the corresponding private endpoint. The private listener is
not the custody JSON gateway and does not expose wallet RPC methods.

The financial envelope body, `swap_id`, sequence, and economic contents retain
their existing semantics. Public messages retain their native signature format.
Private financial messages select the explicitly versioned `BTX-SWAPNET-SIG1`
profile below. The existing journal is still the source of operation identity,
financial reservations, completion, acknowledgments, and retry state. Transport
queue acceptance never means settlement or proof of delivery.

### Configuration

Normal public operation is unchanged: both new private switches default off.
For an enrolled private service, build with `BTX_WITH_CRYPTOCORE=ON` and Linux
platform services enabled, then provide:

```ini
swapnet=1
swapnetprivaterequired=1
swapnetprivateconfig=/etc/btx-cryptocore/swapnet-routing.json
```

The routing document follows `swapnet-private-routing.schema.json`. Each endpoint
points to a provider manifest with a `swapnet` object following
`swapnet-private-endpoint.schema.json`. Set `service` to `swapnet` and
`application` to `BTX-SWAPNET-V1` in the peer enrollment. Both parties provision
matching local and remote native financial identities. Synthetic peer identifiers
are stable local route slots in `[2^52, 2^52 + 65535]`; they are not monetary peer
identities and never enter AddrMan, BanMan, chain validation or mining.

One side of each pair selects `listen`, the other `connect`. Endpoints use literal
IPv4 addresses and explicit ports. This implementation does not perform DNS,
endpoint discovery, certificate TOFU, classical fallback, session resumption,
0-RTT, or automatic public financial relay. Use separate listener ports for
separately enrolled peers; a listener is pinned to its one expected peer.

Use an existing native wallet identity, and record it in the authenticated routing
manifest. If a journal already has a different identity, startup rejects the
mismatch. No recovery seed, native address, transaction signature format,
transaction encoding or coin is changed. Public discovery still uses the original
wallet message signer. Private financial messages use an independently generated
and enrolled CryptoCore identity key, selected by an opaque vault reference.
Entering an address in a manifest neither creates its treasury key nor grants
spending authority.

### Approval and identity

Every approved endpoint requires the exact provider configuration, exact accepted
application build, named `swapnet_tls` service qualification, separately qualified
pure-PQ TLS construction, certificate/key provenance, trust roots and current
organization enrollment. The high profile is separately selected; existing PQ1
parameter meanings remain unchanged. `PUBLIC_TEST` endpoints are accepted only
when the local native chain parameters select regtest.

After mutual PQ TLS succeeds, both sides authenticate an application greeting
containing the protocol, network genesis, both financial identities, the explicit
private signature profile identifier and TLS exporter. No engine message is released first. Every financial send and receive
checks the native envelope's sender and recipient against these enrolled
identities. Both the native router and Python application enforce the rule.

### Qualified financial signatures

The routing manifest's `identity_manifest` names a provider manifest with a
`swapnet_identity` section conforming to `swapnet-private-identity.schema.json`.
The native `PrivateIdentity` service is invoked by the actual embedded
`NativeIdentity.sign` and `NativeIdentity.verify` callbacks for financial
messages. It is not a separate demonstration signer.

The private signature string is:

```
BTXCCSIG1:<ML-DSA-44|ML-DSA-87>:<96-character SHA-384 public DER fingerprint>:<canonical base64 signature>
```

The signed bytes are five UTF-8 strings, each followed by one NUL byte: the
`BTX/SWAPNET/PRIVATE-SIGNATURE/1` domain, exact network genesis, financial
identity, enrolled public-key fingerprint, and original financial signing
message. ML-DSA uses that same fixed domain as its context. The accepted original
messages are a recognized domain plus a colon and 64 lowercase hex characters:

- `BTX/SWAPNET/ENVELOPE/2`
- `BTX/SWAPNET/PUBLIC-RFQ/1`
- `BTX/SWAPNET/QUOTE/1`
- `BTX/SWAPNET/AGREEMENT/1`
- `BTX/SWAPNET/SETTLEMENT-RECEIPT/1`

The private signer cannot sign a raw treasury digest or a public advertisement.
Both live signing and verification check current enrollment and named approved
services `swapnet_identity_sign` and `swapnet_identity_verify`. High endpoints
require ML-DSA-87 for the local signer and every live counterparty identity.
Archived weaker keys may remain only for explicitly classified evidence review.
The authoritative native monetary verifier and public message signatures do not
change. Existing financial canonical identifiers retain their SHA-256 message
semantics, and native coins retain their original monetary algorithm. Selecting
the stronger transport/identity profile does not claim that the complete chain
or surrounding application protocol satisfies CNSA 2.0. The qualified service
boundary covers the selected provider operations; application construction of
existing IDs must be considered separately in deployment qualification.

Provision a fresh provider-generated key using the existing native `key_create`
operation, purpose `IDENTITY`, and the base64 encoding of the fixed context above
in `allowed_contexts_b64`. Keep its returned opaque `key_ref` in the manifest;
retain private material inside the qualified vault. The selected vault key must
match the enrolled DER public key, approved origin and exact purpose. Treasury,
release, transport and other-purpose vault entries are rejected by this signer.
A legacy imported key does not inherit qualification from this configuration.

For every current or archived verification key, install the original authenticated
enrollment snapshot as an immutable `enrollment_proof_file` and pin the SHA-384
of its canonical JSON in `enrollment_proof_sha384`. The proof must contain the
exact nonrevoked credential and original enrollment epoch. It is distinct from
the current `enrollment_snapshot` and independent authority checkpoint, which
continue advancing. The original proof must never replace the current checkpoint.
The administrator provisions `archive_only:true` for retained retired keys; these
can verify historical evidence but cannot authorize any live message. Enroll the
financial protocol role as `swapnet-signature`, application `BTX-SWAPNET-SIG1`,
and bind `node` to the exact financial identity and SPKI hash to its DER key.
The shared credential authority exports this as a separate signed `NETWORK`
credential: that purpose denotes a scoped protocol identity, and the
`tls_spki_sha384` field is the exact public-key pin. This role is application
signing rather than TLS endpoint use. Keep its credential/key ID distinct from
the TLS credential/key and all treasury keys. The projection and revocation
checkpoint come from the same authenticated organizational authority.

### Settlement-route policy

Confidential delivery and settlement authorization are separately reported.
`settlement_policy` defaults to `{"mode":"NATIVE_ONLY","allowed_assets":[]}`.
Only the exact native `btx:<network-genesis>:0:native` asset is then permitted for
new financial commitments. This policy does not invent a new native transfer
protocol: the existing two-asset SwapNet exchange requires different assets,
so its foreign-chain exchanges are deliberately rejected under this policy.
Public SwapNet keeps its existing routes.

An operator may explicitly select `COMPATIBILITY` and enumerate complete
BTC/LTC/EVM asset identifiers in `allowed_assets`. These routes report
`QUANTUM_VULNERABLE_EXTERNAL`; qualifying the channel does not qualify their
classical settlement signatures. There is no wildcard chain or symbol matching.
The high profile rejects compatibility mode. The application enforces the same
route policy when requesting a quote, making a quote, enabling a market and
creating a bilateral financial commitment. Existing recovery drivers are retained
so route restrictions cannot remove original refund or claim authority.

`getswaprouteinfo` and native health reports distinguish transport assurance,
settlement policy, each allowed asset's classification, and whether complete PQ
settlement is required. No browser, bank or unsupported external rail is accepted
by these native SwapNet route identifiers.

### Confidentiality boundary

`swcap`, `swrfq`, `swquote`, `swterms`, `swreceipt` and `sworeq` use private routes.
The application cannot select a public route for them while private mode is
selected. Addressed messages go directly to the enrolled recipient. Only an
explicit RFQ may fan out to the configured enrolled counterparties. Financial
application relaying is rejected, and the unsigned routing hop field is forced
to zero without changing the signed financial body.

Public advertisements, public offers and directory/reference records remain
explicitly public discovery data. Operators must not put confidential terms in
records they deliberately publish. This implementation's financial path has no
intermediate application relay; network intermediaries see encrypted TLS traffic.
It does not claim a separate unqualified relay product has acquired end-to-end
protection merely because a reusable encrypted-envelope primitive exists.

## Reconnect, revocation and recovery

Private endpoints have bounded queues and connection retries. A channel failure
clears its ephemeral frames and never invokes the ordinary financial peer queue.
The persistent application outbox retries according to the existing journal and
signed acknowledgment protocol. A new connection has a fresh TLS exporter but
keeps the original financial operation identity.

Each endpoint consults the authenticated enrollment snapshot and a durable
`EnrollmentCheckpoint`. The checkpoint compares both the local high-water state
and the independently administered authority checkpoint. The latter is maintained
outside the service's rollback domain. Restore tests cover an older snapshot plus
an older authority file while retaining local high-water state, and an older
local service backup while retaining the current authority checkpoint. Restoring
all independent authority state together is outside that software-only guarantee.

Enrollment reload supports authenticated credential version/epoch advances. An
old session closes on rotation and reconnects using the current enrollment. An
unchanged credential version cannot substitute a different public key. Revoked,
expired, absent or ambiguous credentials are rejected. Queued inbound frames are
revalidated immediately before application dispatch.

A private provider/enrollment startup failure closes the private service, while
monetary `btxd` validation remains available. `getswapnetworkinfo` and
`getswapvalidationinfo` report `PRIVATE_SERVICE_UNAVAILABLE`; they never report
successful protection. No SwapNet runtime is published in this degraded state.

For a deliberate local recovery operation during a cryptographic-service outage:

```ini
swapnet=1
swapnetmode=recovery
swapnetprivaterequired=1
swapnetprivaterecoveryoffline=1
swapnetprivateconfig=/etc/btx-cryptocore/swapnet-routing.json
```

This explicit mode reads only the administrator's existing identity/routing scope,
opens no private provider or endpoint, locks out new trades, rejects every
financial public-queue message, and runs the original authorized local recovery
worker. Existing native-chain observations and authorized refund/claim paths
retain their existing checks. Financial messages remain pending until an
appropriately authorized private service is restored. The flag does not authorize
spending, broaden a mandate, restore a revoked peer or create an unqualified TLS
connection. `private_recovery_offline` is exposed by the application status RPCs.

### Existing journals and historical evidence

Private activation performs a read-only preflight over all active financial
journal entries. An old native or unqualified financial signature, or a route
excluded by the new policy, produces `PRIVATE_MIGRATION_REQUIRED`. The monetary
node continues running with private service unavailable. It does not start a
partially upgraded financial dispatcher. Explicit offline recovery reports the
affected swap IDs, original stages, signature classification and route condition
through `private_migration` in status RPCs. It preserves original terms, grants,
transaction references, reservations and operation identifiers.

Finish an existing obligation under its original authorized profile, or use the
explicit offline recovery worker with its existing local chain checks. Moving an
ongoing negotiation to a different signature/settlement policy requires a separately
authenticated bilateral agreement; this package never automatically re-signs old
terms or treats old consent as approval of new terms. A historical terminal session
can reopen after a reorg. The emission guard detects that state as well: its local
recovery authority remains, but the application will not automatically wrap old
terms in new qualified financial signatures.

Receipt review uses a separate `verify_evidence` API, never the execution verifier.
It can verify original native signatures with the classification
`HISTORICAL_NATIVE_UNQUALIFIED`, and it can verify private signatures using an
administrator-pinned archived enrollment proof even after credential expiry or
revocation. It reports the algorithm, key fingerprint, original credential version,
enrollment epoch/proof hash, validity interval, current-status result and approved
verification-service result. It does not infer a trusted signing time, original
signing-service qualification, past organizational authorization or new financial
authority. Independent chain observations remain separate receipt checks. If the
necessary archived key or provider is unavailable, evidence review reports that
verification is unavailable and does not fall back to an unrelated verifier.

The configuration examples are schema-valid provisioning templates. Their zero
hashes, placeholder public bytes and expired credentials intentionally cannot
start a qualified endpoint. Replace them with independently authenticated operator
materials; do not treat the examples as qualification records.

## Verification

- `cryptocore_swapnet_private_tests` exercises real mutual PQ TLS over TCP,
  native routing/response queues, direct identity enforcement, network binding,
  disconnect, fresh reconnect, exact operation preservation and live revocation.
  It supports public test, approved standard and approved high profiles.
- `cryptocore_swapnet_private_config_tests` exercises the actual production
  manifest loader, real TLS dispatch, rotation, persistent restart rollback
  rejection and explicit offline recovery metadata. Test mode is regtest-only.
- `cryptocore_swapnet_identity_tests` verifies actual ML-DSA-44/87 private
  financial signing, opaque key binding, all five domains, network/identity
  substitution, current revocation, archived evidence and proof tampering.
- `test_receipt_historical_evidence.py` checks the actual receipt review caller
  and confirms that historical acceptance cannot authorize a live commitment.
- `test_private_integration.py` executes the production application, coordinator
  and durable journal through a full negotiation, settlement, disconnection,
  restart, duplicate commitment and recovery. Its financial ledgers are explicitly
  test doubles; it does not replace funded native-chain regtest acceptance.
- `feature_cryptocore_optional.py` is a whole-daemon functional test showing that
  an unavailable optional private service does not gate monetary chain RPCs or
  silently activate public financial routing.

No test fixture claims laboratory validation, a production-qualified deployment,
physical HSM qualification or historical mainnet replay.
