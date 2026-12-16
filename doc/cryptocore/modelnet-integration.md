# ModelNet runtime and native artifact protection

## Delivered behavior

`-modelcryptomanifest=/absolute/path/provider-modelnet.json` is a production
helper option. `btxd` forwards it through the owned-helper supervisor, and
`btx-modeld` also accepts it directly. `RunModelDaemon` selects the runtime before
constructing any `Pq1Context` or starting workers. Every subsequently constructed
default `Pq1Context`, including retrieve, search, transfer and background helper
callers, uses that same selected context.

An absent option keeps the public PQ1 transport and installs the in-process public CryptoCore provider. New release artifacts use that provider (BTXENC3). Existing BTXENC2 artifacts still open. Approved enrollment still requires the manifest.
An explicit selection that fails validation latches failure and exits the model
helper. It cannot create a public fallback context. This failure does not change
block validity or make the monetary process depend on an approved provider.

`BTX_WITH_CRYPTOCORE` stays `ON` by default. The public provider
(`Mode::PublicTest`) is active in-process on Linux x86_64, Linux x86_64 CUDA 13
(the same sources), macOS arm64, and Windows. Ordinary wallet encryption stays
derivation method 0. Method 2 is available on those platforms. Approved mode
and the private gateway still require an explicit manifest or config. A missing
private config does not stop monetary validation. `production_qualified` stays
false. `automatic_spend_atoms` stays `"0"`. Consensus is unchanged.
`BTX_CRYPTOCORE_PLATFORM_SERVICES` defaults `ON` on Linux, Darwin, and Windows.
The configure-time fatal error for non-Linux is gone. Approved executable
binding remains Linux-only and returns unqualified on the other systems; public
startup does not call it. The approved ModelNet profile still requires
`-modelcryptomanifest`. An absent manifest keeps the existing public PQ1
transport. An explicit `-DBTX_WITH_CRYPTOCORE=OFF` build remains the
compatibility check.

## Transport binding

The selected approved profile is `BTX-PQ1-FIPS-V1`: TLS 1.3, pure ML-KEM-768,
ML-DSA-44, AES-256-GCM and the SHA-384 TLS suite. It retains the parameter-set
meaning of public PQ1; the enrolled endpoint uses an explicit private ALPN and
its own authentication contract. The stronger CryptoCore profile remains a
separately versioned protocol and is not substituted for ModelNet PQ1.

The implementation uses the common `TlsContext` with the isolated provider,
trusted root chain and provider-bound private-key decoder. It never invokes the
public self-signed identity generator for an enrolled context. The new native
`btx-modelnet-crypto csr` command generates a transport key and enrollment CSR
inside the selected provider. It emits a private key file, CSR and provenance
record, and refuses an existing output directory. The CSR is an enrollment
request, not an organizational credential. The organizational authority must
approve the identity, sign its certificate, and export the approved enrollment
snapshot.

Before ModelNet HTTP is released, both endpoints verify the PQ certificate
chain, exact enrolled public-key digest, organization, node, `MODELNET` service,
`BTX-MODELNET` application, endpoint, credential version and revocation epoch.
Outbound callers bind the actual dialed endpoint. The manifest therefore names
literal `host:port` identities matching the helper's resolved endpoint (for
example, `192.0.2.10:29447`). A proxy-name route uses its configured proxy endpoint
identity. No TOFU write creates or updates institutional trust.

A native `BTXMB1` exporter proof is exchanged after TLS and before application
HTTP. The exporter commits to the configured genesis hash, service, application
and versioned profile. Different network/profile configuration is rejected even
when the certificate would otherwise validate. Failed binding is terminal for
that SSL session.

Every native application read/write rechecks the enrollment checkpoint and
qualification. The streamed-file reader also uses this authorization gate.
Approved sessions cannot enter the raw TCP splice path. Public peer following,
LAN discovery and relay service are disabled for the explicitly enrolled helper;
its allowlisted peers remain available. The public deployment continues its
existing decentralized discovery behavior.

`getmodelcryptoinfo` and `getmodelnetworkinfo` report the selected cryptographic
profile, enrollment requirement, approved-provider selection, new release
format and legacy-conversion policy. These fields do not assert that every
ModelNet computation or the entire BTX binary is a validated cryptographic module.

## Shared revocation and qualification

The runtime consumes the same organizational transport snapshot schema as the
native gateway. `EnrollmentCheckpoint` checks both a durable service-private
high-water record and a separately administered authority checkpoint. The
latter must be owned by a different UID for an approved service. Restoring an
old snapshot after revocation fails on restart even if an old service-local
checkpoint is restored. The independent authority record must be outside that
service's backup/rollback domain. Protection against an administrator rolling
back all independent records is not claimed.

The native runtime requires the exact application's accepted release/build
binding and individual `modelnet_tls` / `modelnet_storage` qualification entries.
TLS additionally pins the certificate, trust roots, module, library, operating
environment, provenance reference, construction qualification and validity
interval. `PUBLIC_TEST` is explicit fixture mode and cannot report an approved
provider. It never satisfies an approved configuration.

New or rotated peer keys require authenticated manifest/enrollment publication.
A higher snapshot epoch closes old sessions. Reconnecting selects the new
current epoch while retaining the configured logical identity, pinned key and
credential version. Key rotation also requires the authenticated expected-peer
configuration to be updated; it is not inferred from whichever certificate
answers first.

## Native encrypted artifact format

The existing `BTXENC2` bytes and deterministic release-secret semantics remain
unchanged. New enrolled-profile release writers use `BTXENC3`:

| Offset | Size | Meaning |
|---|---:|---|
| 0 | 8 | ASCII `BTXENC3` followed by zero |
| 8 | 32 | Fresh provider-generated salt |
| 40 | 8 | Plaintext length, unsigned big-endian |
| 48 | 12 | GCM nonce generated inside the provider |
| 60 | Variable | AES-256-GCM ciphertext |
| End − 16 | 16 | GCM tag |

The first 48 bytes are authenticated as AAD. The per-artifact key is
`HKDF-SHA384(secret32, salt32, "BTX/ModelReleaseCipher/v3", 32)`. Every object gets
its own random salt/key and provider-generated nonce. The entire envelope is
bounded by the existing 64 MiB release-read ceiling; the largest v3 plaintext
is consequently 64 MiB minus 76 bytes. Readers authenticate before releasing
plaintext. Unknown encrypted versions and malformed headers do not become
plaintext objects.

Approved native release writes and reads require an authenticated
`qualified_release_secrets` entry matching the SHA-384 fingerprint of the
32-byte secret. The entry records generation qualification, provenance and
expiry. This does not alter the public release hashlock, wallet seed derivation,
addresses, P2MR spending rules or historical signature semantics.

Use `btx-modelnet-crypto secret` to generate a new secret and private provenance
record. The authority reviews and enrolls that provenance before the secret is
used by an approved release. Generating a CSR or secret does not grant its own
organizational authority. Publish the updated administrator-owned manifest and
restart the helper before using a newly enrolled secret; the active manifest is
immutable for the process lifetime. Existing native publisher/search metadata
signatures remain separately inventoried and are not covered by the named
transport and storage qualification entries.

## Provisioning and conversion commands

The manifest below is an authenticated administrator-owned provider manifest;
example files deliberately have no usable qualification records or keys.
Directories are absolute, symlink-free and owned according to the deployment
contract. The model service's checkpoint leaf is mode 0700. Private material is
mode 0600. The enrollment authority is a distinct service account.

```bash
btx-modelnet-crypto csr \
  --manifest /etc/btx-cryptocore/modelnet-provisioning.json \
  --output-directory /var/lib/btx-modelnet/identity \
  --organization organization-example --node model-node

btx-modelnet-crypto secret \
  --manifest /etc/btx-cryptocore/modelnet-provisioning.json \
  --destination /var/lib/btx-modelnet/release-secret

btx-modeld -pwcchain=main \
  -modelcryptomanifest=/etc/btx-cryptocore/provider-modelnet.json \
  -modeldir=/var/lib/btx-modelnet/catalog \
  -modelbind=192.0.2.20:29447 -modelpeer=192.0.2.10:29447
```

Provisioning requires `modelnet_identity` for CSR generation and
`modelnet_storage` for new release-secret generation in its executable's build
qualification. The running helper requires `modelnet_tls` and
`modelnet_storage` for the corresponding services. Production permission to
operate is established by the actual signed release acceptance and deployment
qualification records, not by changing a boolean in the sample configuration.

Migration is explicit and creates a new ciphertext artifact:

```bash
btx-modelnet-crypto migrate \
  --manifest /etc/btx-cryptocore/modelnet-migration.json \
  --source /var/lib/btx-modelnet/migration/original.btxenc \
  --source-sha384 EXPECTED_SOURCE_SHA384 \
  --secret-file /var/lib/btx-modelnet/migration/release-secret \
  --destination /var/lib/btx-modelnet/migration/converted.btxenc
```

The utility requires `modelnet_storage_migration` qualification for its own
build. It checks the source digest, authenticates the historical cipher, creates
and authenticates the new envelope, writes only ciphertext through exclusive
0600 files, and fsyncs the result and parent. It never overwrites the source or an
existing destination. The receipt marks the historical decoder as outside the
approved boundary and preserves the imported secret's unqualified provenance;
conversion does not turn an unqualified generation event into approved key
origin. The old artifact remains available for historical recovery. Import the
new ciphertext through the existing model import path and use it for a new
release only after its secret provenance is qualified. Existing campaigns and
artifact identifiers are not silently rewritten.

After an interrupted conversion, an incomplete destination fails AEAD
verification and is never accepted as a completed artifact. Preserve the source
and retry with a fresh destination after inspecting the failed output. No
plaintext staging file is created by this conversion utility. Plaintext release
publication remains an explicit existing application operation.

## Acceptance coverage

`cryptocore_modelnet_runtime_tests` calls the actual runtime selection,
`Pq1Context`, `SslHandshake`, `SslWriteAll`, `SslReadHttp`, release writer/reader,
and utility executables. It exercises public compatibility, exact enrolled
HTTP artifact exchange, endpoint and network mismatch, valid-but-unenrolled PQ
certificates, live revocation, restart rollback, authenticated legacy conversion,
wrong secrets, modified headers/tags, exclusive outputs and identity generation.
The component fixture is explicitly `PUBLIC_TEST`; execution is evidence of the
binding and rejection behavior, not a deployment qualification. The approved
provider, approved TLS construction, build binding and operating environment
must additionally satisfy the package's release acceptance suite on the target
installation.

The separate `cryptocore_modelnet_process` CTest starts two real helpers, obtains
one explicitly seeded artifact across the enrolled transport, creates a native
AES-GCM release and authenticates its unlock. It performs no wallet operation or
transaction broadcast. A host that prohibits AF_UNIX socket creation reports
exit 77 before starting that test. The release acceptance coordinator treats
this skipped required process gate as outstanding; it does not turn it into a
production pass.

`cryptocore_modelnet_approved_runtime` is a separate target-environment gate for
the combined approved ModelNet wrapper. Its native fixture creates real PQ
certificates and expressly synthetic v2 build, provider-policy and TLS records,
then drops to a distinct nonroot service UID. Root retains ownership of the
enrollment authority, module, accepted release and qualification records. The
child invokes the actual default ModelNet context, enrolled exporter exchange,
HTTP artifact transport and native approved storage functions. It also checks
that the service UID cannot modify the authority checkpoint and cannot inherit
a different qualified service.

Run it with `contrib/cryptocore/qualification/run_modelnet_approved_binding.py`
and the `cryptocore_modelnet_approved_runtime_tests` binary. Supply exact module,
integrity configuration and library copies plus a dedicated root-owned fixture
parent traversable by the service UID. The runner's options are `--module`,
`--integrity-config`, `--libcrypto`, `--libssl`, `--fixture-parent` and
`--service-uid`. CTest accepts the corresponding `BTX_TEST_FIPS_MODULE`,
`BTX_TEST_FIPS_CONFIG`, `BTX_TEST_LIBCRYPTO`, `BTX_TEST_LIBSSL`,
`BTX_TEST_FIXTURE_PARENT` and `BTX_TEST_SERVICE_UID` environment inputs.
Missing fixtures or a host without independently mapped UIDs produce explicit
exit 77 and leave the required release gate outstanding. The test never
substitutes one account for both authority and service.
