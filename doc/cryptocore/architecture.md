# Cumulative CryptoCore integration architecture

## Scope and result

This source tree is 0.34.20. The shipped release is v0.34.19.
This package extends BTX 0.34.18 at PR #990 commit
`6baa4fdd1493fcebb4b835882c20a92fc576871f`. It includes the original CryptoCore
services and the production bindings and corrections from package 2. The
cumulative overlay is the implementation to integrate; the ordered changesets
provide the review history. The package does not require a separate copy of the
first ZIP.

CryptoCore provides common cryptographic operations, explicit profiles, key
provenance checks and per-service qualification. ModelNet, private SwapNet,
external custody, encrypted storage and native wallet protection now invoke
those services through their actual application paths. Public monetary
verification remains an independent, deterministic native service.

There are three distinct acceptance decisions:

1. **Source integration:** the interfaces, runtime bindings, schemas, changesets
   and finite tests are present and reviewable against the pinned baseline.
2. **Release acceptance:** the target builds, full application tests, independent
   consensus comparison, operating-system facilities and required platform jobs
   must pass for the actual integrated commit.
3. **Deployment qualification:** the exact provider, application, libraries,
   operating environment, services, credentials and any physical signer must
   have the necessary independent qualification records.

A component test does not perform the second or third decision by implication.
The final package audit and verification report identify executed tests and
outstanding gates. A blocked or skipped test remains outstanding.

## Monetary boundary

No CryptoCore provider, credential authority, remote signer or commercial
service becomes a condition of block validity. The public native verifier
continues to evaluate existing transactions and historical signatures using the
original consensus semantics. Changes to local custody preparation and package
completeness do not change transaction serialization, sighash construction,
accepted native signature encodings or consensus activation heights.

The integration preserves existing balances, addresses, deterministic recovery
seeds, token issuance, mining rewards, mining computation and public chain
participation. It introduces no redenomination, token conversion or mandatory
miner upgrade. Historical SLH behavior and current standardized signature
semantics remain distinct. Native interoperability tests must continue to prove
agreement for valid and invalid vectors at the applicable historical boundaries.

The BCP/1 path illustrates the separation. Watch-only nodes construct and inspect
the original transaction. A qualified signer produces the original native
signature bytes. Independent native verifiers check those bytes and the exact
transaction. Broadcast remains a separate, explicitly authorized action. A
signer outage makes that optional signing service unavailable; it does not make
existing blocks invalid.

Source-scope preservation is necessary but is not proof of runtime equivalence.
The release gate includes pristine/candidate mixed-version operation, invalid
block decisions, chain-tip and UTXO comparison, restart and replay. The supplied
isolated regtest campaign does not replace historical-mainnet ExactReplay or the
branch's production accelerator acceptance campaigns.

## Shared cryptographic service boundary

The native provider API supports capability discovery, random generation, key
generation/import, ML-KEM, ML-DSA and SLH-DSA operations, AES protection/wrapping,
hashing, message authentication and derivation. External signing uses a separate
qualified adapter contract. Application policy chooses a named versioned profile
and the applicable service; callers do not select an arbitrary fallback when
an approved operation fails.

| Layer | Responsibility | Boundary |
|---|---|---|
| Native monetary verifier | Existing block, transaction and historical verification | Independently executable; does not consult deployment qualification |
| Application services | Model exchange, private negotiation, custody policy, evidence and migration | Construct and authorize operations; do not acquire module validation themselves |
| CryptoCore policy/interface | Provider selection, profile checks, provenance, service scope and failure handling | Open integration layer surrounding the selected implementation |
| Selected provider or external signer | Cryptographic primitives and protected key operations | Exact implementation, configuration and service indicators must be qualified |
| Deployment authority | Accepted release, build, policy, enrollment and qualification records | Independently provisioned trust; no automatic first-use qualification |

Approved software initialization uses an isolated OpenSSL library context,
explicit trusted provider/integrity paths, approved property selection and
required self-tests. TLS contexts use that selected library context. The
validated provider version and surrounding libcrypto/libssl versions are pinned
separately. Module integrity, approved-service indicators and key provenance
remain checks on individual operations, rather than a boolean inferred from
successful library loading.

A failed self-test or unavailable approved operation fails closed. Public mode
continues to exist as an explicit independent configuration. An endpoint that
was explicitly configured for approved operation cannot silently change into
public or test mode. `PUBLIC_TEST` fixtures are reported as such and cannot
satisfy approved deployment evidence.

The containing BTX application is not the cryptographic module. Existing public
network protection, native software-wallet generation/signing, canonical
application hashes, publisher metadata signatures and historical decoders are
not automatically brought inside the approved boundary by linking CryptoCore.
Qualification records name the services actually covered. Historical imports
retain their recorded origin; reencrypting a key does not qualify its original
entropy or generation event.

## Profiles and protocol compatibility

| Selection | Intended operation | Important limit |
|---|---|---|
| Public BTX/PQ1 | Existing decentralized networking and native behavior | Existing public formats and parameter meanings remain stable |
| `BTX-PQ1-FIPS-V1` | Enrolled TLS 1.3 with ML-KEM-768, ML-DSA-44, AES-256-GCM and SHA-384 TLS derivation | Requires exact provider and separate construction/deployment qualification |
| `BTX-PQ1-HIGH-V1` | Separately versioned stronger ML-KEM-1024/ML-DSA-87 channel | Does not strengthen existing native coins or establish complete-system CNSA compliance |
| `BTX-SWAPNET-SIG1` | Enrolled private financial application signatures | Distinct from public native message signatures and monetary witnesses |
| `PUBLIC_TEST` | Explicit finite integration fixtures using actual cryptographic algorithms | No approved-provider, deployment or hardware claim |

Strict profiles prohibit classical negotiation fallback, 0-RTT, resumption and
implicit first-use enrollment. The stronger profile is selected explicitly; it
does not redefine public PQ1. ModelNet's enrolled runtime currently selects the
standard enrolled profile while retaining the existing public profile when no
manifest is selected. Private SwapNet supports the standard and stronger
profiles with corresponding live identity-key requirements.

Existing financial canonical IDs retain their SHA-256 semantics. Native coins
retain their original authorization parameters. A stronger TLS or application
signature therefore represents a particular service improvement, not a claim
that every surrounding hash, on-chain construction or external settlement leg
meets a stronger national-security suite.

## ModelNet production binding

`-modelcryptomanifest` is forwarded by the owned-helper supervisor and is also
accepted directly by `btx-modeld`. Runtime selection occurs before default
`Pq1Context` construction or worker startup. Every normal caller then uses the
selected provider and authentication contract. Explicit selection failure
terminates the model helper's protected service without creating a public
fallback or stopping monetary chain verification.

Enrolled sessions validate the certificate chain, exact SPKI pin, organization,
node, service, application, endpoint, version and current revocation epoch. A
network/profile/application-bound exporter proof is exchanged before releasing
ModelNet HTTP. Every application read/write and streamed artifact read rechecks
authorization. Enrolled sessions cannot enter the public raw-splice path.
Public discovery and peer following retain their existing behavior only in the
public configuration.

Native release writers/readers select `BTXENC3` in the enrolled mode. This is a
versioned AES-256-GCM envelope with provider-generated salt/key material and
nonce, authenticated header and bounded authenticated reads. Existing `BTXENC2`
semantics remain available to the public/historical paths. The native migration
tool authenticates the source and new result, writes a new ciphertext file,
retains the source, and records the historical decoder and original secret's
assurance classification. It does not rewrite an existing campaign or silently
change its identifier. See [ModelNet integration](modelnet-integration.md).

## Private SwapNet production binding

The optional native `PrivateRouter` feeds the existing Runtime/Engine dispatcher,
peer lifecycle and response callback. It uses stable private peer identifiers,
strict mutual PQ TLS and a greeting binding network, both financial identities,
profile and TLS exporter. Financial packets go directly to enrolled
counterparties. Both the native router and application enforce sender/recipient
scope and prohibit financial application relaying or public fallback.

Public advertisements, directory records and deliberately published offers
remain public. Confidential material must not be put into those public records.
The separate `BTXPM1` primitive remains a reusable recipient-encrypted envelope
contract; it is not represented as an already integrated blind-relay negotiation
service. The implemented private financial route has no intermediate
application relay.

The actual `NativeIdentity` callbacks select `PrivateIdentity` for the five
recognized financial signing domains. The provider verifies opaque vault key
purpose, exact enrolled public key, origin, current credential state and named
service scope. Private signatures carry the explicit `BTXCCSIG1` marker. Public
native message formats and the authoritative monetary verifier are unchanged.
High private endpoints require ML-DSA-87 live financial identities.

The durable journal remains the authority for operation IDs, reservations,
commitments, acknowledgments and retries. Channel reconnection does not create
a new financial operation. Read-only startup preflight detects active historical
signatures or routes excluded by the new policy before private listeners start.
Normal private activation then fails closed; explicit offline recovery retains
original grants and local-chain checks while preventing new trades and financial
network traffic. Historical terms are never automatically discarded or re-signed.
A historical terminal session reopened by reorg receives the same protection.

**The settlement policy defaults to the exact native BTX asset.** The existing
SwapNet exchange requires two different assets, so its foreign-chain exchanges
are rejected under that default. This package does not invent a native-to-native
transfer protocol. Explicit `COMPATIBILITY` policy can permit listed complete
BTC/LTC/EVM asset identifiers; these remain classified
`QUANTUM_VULNERABLE_EXTERNAL`. High mode rejects compatibility. Existing recovery
drivers are retained so a newly restrictive policy cannot erase an original
refund or claim obligation. Public SwapNet retains its existing route behavior.
See [private integration](swapnet-private-integration.md).

## Custody, identity and service separation

Institutional custody uses two actual independent watch-only node processes,
not merely two configuration filenames. The coordinator checks exact endpoints,
pinned persistent node IDs, per-process IDs, wallet private-key absence and
narrow wallet-scoped RPC permissions. Both nodes inspect the transaction,
previous outputs, amounts, canonical digests, returned signatures and mempool
acceptability. Durable operation identity prevents a second effect on retry.
The coordinator's allowlist does not include broadcast.

The native policy gateway and Python policy service run under separate
unprivileged users. A restricted group permits the typed Unix socket and public
enrollment documents, without granting access to vaults or policy databases.
Socket ancestors, final inode, permissions and connected process credentials are
checked against explicitly configured identities. Running both services as root
is not a substitute for this contract.

The shared credential authority projects its root-signed protocol credentials
and revocations into native enrollment snapshots. `EnrollmentCheckpoint` binds
organization, epoch and exact snapshot hash to both local durable state and an
independently retained authority checkpoint. Restart cannot erase the high-water
mark. Restoring an old service backup remains blocked by the independent record.
The policy dispatcher also checks current credentials before new commitments.
An administrator rolling back every trust anchor and independent record is
outside the filesystem rollback guarantee.

Physical signers use the OSSL_STORE/device qualification interface with exact
algorithm, service, key-origin and independent signature checks. Adapter tests
and a software signer do not qualify a physical HSM's PQ service. See
[custody and deployment](custody-deployment-and-revocation.md).

## Native wallet and generic storage migration

Ordinary wallet encryption stays derivation method 0. Method 2 is available on
Linux x86_64, Linux x86_64 CUDA 13 (the same sources), macOS arm64, and Windows.
The native wallet profile `BTXAUTH2` uses AES-256-GCM to protect existing
secret bytes with purpose/identity binding, and derivation method 2 selects the
PBKDF2-HMAC-SHA512 protection parameters. An explicit approved selection
cannot fall back to the old cipher after an authentication failure.

`btx-wallet migrateprotection` operates on an offline source and a fresh
exclusive destination. It authenticates known encrypted records, verifies
legacy key/public-key correspondence, preserves exact seeds and nonsecret
records, reopens the result through the real native wallet loader, and publishes
only an authenticated destination. Ambiguous, unsupported or unauthenticated
legacy records are refused without changing the source. Existing deterministic
key derivation and addresses are preserved. This is wallet protection and
migration; it does not make the existing software wallet's native signing or
old key-generation history an approved custody service. See
[wallet protection](wallet-protection.md).

The generic encrypted container retains authenticated versioned conversion,
per-file keys, bounded chunks, final authentication and crash-safe replacement.
Its current format names AES-256-KWP correctly. Its historical reader preserves
the first package's actual KWP behavior and historical KW label; no old bytes
are silently reinterpreted. Explicit migration retains provenance and recovery
copies. Plaintext staging, unconditional source deletion and automatic backup
retirement are not part of integration.

## Evidence, release and deployment binding

Portable evidence provides signed records, durable sequencing, batches/inclusion
proofs and renewal. Receipt review uses a separate historical verifier. Retired
private identity keys can verify integrity only when their original enrollment
proof is independently pinned. The result reports historical provenance and
current-status limitations; it does not create a trusted signing timestamp,
retroactive original-service qualification or new financial authority. See
[historical receipt verification](historical-receipt-verification.md).

Version-2 qualification binds the exact executing ELF application, actual mapped
libcrypto/libssl objects, module/configuration, accepted release, operating
environment and individual services. The running objects must satisfy the
trusted-file and distinct-object requirements. Replacing a surrounding
executable or library cannot inherit the previous build's qualification.

New release envelopes bind `BTXCC-PROVIDER-POLICY-1`: a domain-separated SHA-384
of canonical provider policy excluding only its top-level qualification-record
hash. All other fields remain bound. This resolves the circular dependency
between acceptance and qualification without allowing mutable endpoint, key or
origin policy. Historical version-1 evidence retains its original digest rules.
Threshold release authorities, exact payload inventory and monotonic acceptance
remain required.

Launch uses a signed fixed entrypoint and verifies the final opened executable
descriptor before executing that inode. Python services use an accepted ELF
interpreter in isolated mode with reviewed application code. Immutable versioned
payloads and separately authenticated bootstrap/qualification records are
operational prerequisites. The candidate cannot qualify itself. See
[release and build binding](release-and-build-binding.md).

## Build and acceptance boundary

`BTX_WITH_CRYPTOCORE` stays `ON` by default. The public provider
(`Mode::PublicTest`) is active in-process on Linux x86_64, Linux x86_64 CUDA 13
(the same sources), macOS arm64, and Windows. Ordinary wallet encryption stays
derivation method 0. Method 2 is available on those platforms. Approved mode
and the private gateway still require an explicit manifest or config. A missing
private config does not stop monetary validation. `production_qualified` stays
false. `automatic_spend_atoms` stays `"0"`. Consensus is unchanged.

`BTX_CRYPTOCORE_PLATFORM_SERVICES` defaults `ON` on Linux, Darwin, and Windows.
The configure-time fatal error for non-Linux is gone. Approved executable binding captures the running process on Linux, macOS, and Windows. Public startup does not call it. An explicit `-DBTX_WITH_CRYPTOCORE=OFF` build remains
the compatibility check. Linux, macOS, and Windows build jobs remain separate
recorded gates.

The current execution host did not complete the required two-helper ModelNet
process test because the helper's named AF_UNIX socket creation was prohibited.
The real separate-UID policy-socket gate also requires a supported privileged
isolated runner. Those tests are supplied, but their blocked executions remain
unexecuted acceptance gates. Physical HSM qualification, a real approved
deployment ceremony, historical-mainnet replay and production accelerator
qualification were not performed by this package's software fixtures.

Use the finite [whole-integration acceptance runner](whole-integration-acceptance.md)
and the [requirements matrix](requirements.md). Preserve these explicit gates
in the integration PR and final release decision; do not replace them with a
blanket completion or whole-product FIPS claim.
