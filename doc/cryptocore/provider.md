# BTX CryptoCore provider service

## Implementation boundary

The C++20 service lives in `src/cryptocore/provider.cpp` and exports
`include/btx/cryptocore/provider.hpp` and `types.hpp`. It is independently buildable
against OpenSSL 3.5.9. The application wrapper selects, constrains and records
cryptographic operations. The OpenSSL FIPS provider remains the cryptographic
module boundary; the wrapper and the complete BTX product do not acquire a module
certificate from this integration.

There are two explicit modes. `Approved` is the default and requires every
installation binding. `PublicTest` uses actual default-provider cryptography and
always reports an unapproved context. Startup failures never change the mode or
load a substitute implementation. Existing BTX consensus validation is outside
this service and retains its historical implementation and encoding rules.

## Approved initialization

`Config` requires the absolute module path, a flattened `fipsmodule.cnf`, the
SHA-256 digest of each file, provider version `3.5.9`, an exact operating-environment
fingerprint and a deployment-qualification record identifier. Deployment tooling
must authenticate that record using its separately enrolled release/qualification
root. The identifier in `Config` is a binding to that evidence, not a substitute
for checking it. The operating-system string is `uname.sysname|uname.release|uname.machine`.

The module and configuration files and every parent directory must be root owned,
with no group or other write permission. Every component is opened with
`openat`/`O_NOFOLLOW`; symlinks, relative paths and path normalization changes are
rejected. The file bytes are read through the checked descriptors, bounded and
hashed. This package implements that loader for POSIX. An approved configuration
on Windows fails explicitly until an equivalent ACL-qualified loader is supplied.

The installation configuration must contain a single `[fips_sect]`. Includes,
environment substitutions, continuations, duplicate keys, other sections,
unrecognized directives and disabled security checks are rejected. The service
constructs a controlled in-memory configuration with only `fips` and `base`, an
absolute pinned module path, all security checks enabled and `fips=yes` default
properties. It uses `NCONF_new_ex` with a private `OSSL_LIB_CTX` and does not use
ambient OpenSSL configuration discovery. The installation-status shortcut is
omitted so module initialization runs its required tests. The exact module MAC
from the installation configuration is preserved.

A typical installation ceremony, **using the exact module build and operating
environment permitted by its security policy**, runs:

```sh
openssl fipsinstall -pedantic -self_test_onload \
  -module /opt/btx/crypto/modules/fips.so \
  -out /opt/btx/crypto/fipsmodule.cnf
```

The operator pins the resulting module/configuration digests in the authenticated
release manifest. CryptoCore does not regenerate the installation MAC on startup.
A changed module or configuration requires a new authorized installation record.

The provider name, exact provider version and runtime status are checked. Both
initialization tests and an explicit `OSSL_PROVIDER_self_test` must pass. A failed
self-test permanently latches that instance into a failure state. Repeating a
self-test cannot clear the latch. A new, fully qualified initialization is required.
The original public node can continue deterministic historical block verification.

## Implemented operations

| Service | Implemented profile |
|---|---|
| Random bytes | Private DRBG in the selected library context; 256-bit strength request |
| Signatures | Pure ML-DSA-44, ML-DSA-87 and SLH-DSA-SHAKE-128s |
| KEM | ML-KEM-768 and ML-KEM-1024; exact ciphertext lengths; 32-byte shared secret |
| AEAD | AES-256-GCM; internal 96-bit IV generation; 128-bit tag |
| Key wrapping | AES-256-WRAP-PAD |
| Hash | SHA-256, SHA-384, SHA-512 |
| MAC | HMAC with the same SHA-2 choices; minimum 14-byte key policy |
| General KDF | HKDF-SHA-384 or HKDF-SHA-512; RFC 5869 output bounds |
| Password KDF | PBKDF2-HMAC-SHA-512; salt at least 16 bytes; configurable 210,000–10,000,000 iterations |
| Key formats | Exact DER SPKI/private key and algorithm-native raw import/export |
| Key lifecycle | Move-only handles, context ownership, explicit destruction, generation/import origin classification |

The PBKDF2 password length floor is an application policy. Length is not a claim
about password entropy. Deployment password policy and compromise protection
remain part of custody operations. Symmetric keys must be generated or imported
through the separately qualified lifecycle; a byte buffer does not prove origin.

Each fetched cryptographic implementation is checked against the selected provider.
In approved mode the completed operation must expose a gettable `fips-indicator`
and return exactly `1`. Absence is failure. This includes RNG, key generation,
signatures, KEM, digest, MAC, KDF and cipher services. An additional
`OSSL_INDICATOR_set_callback` rejects provider-reported nonapproved operations
inside the library context, including callers such as libssl. That callback is
supplementary: some test-parameter combinations expose their status only through
the operation getter, so the explicit getter checks remain mandatory. The
module's own synchronous self-test KATs receive a thread-local exemption for their
internal test inputs; application operations on other threads retain the rejecting
callback. This exemption cannot be enabled through the public API. Invalid signatures return
`false` when the provider executed an approved verification and found a mismatch;
an unavailable or unapproved verification service raises `CryptoError`.

### AES-GCM IV handling

`seal(key, plaintext, aad)` does not accept a caller-supplied IV. The cipher is
initialized with a null IV and generates it internally. After encryption,
CryptoCore retrieves the actual IV and requires `iv-generated == 1`, plus the
approved service indicator. `open` accepts the stored IV only for decryption.

This detail is necessary for the target module's approved AES-GCM encryption
service. Generating an IV elsewhere and passing it to encryption is not used here.
The storage layer must cap invocations per DEK, generate a fresh DEK for each
object, bind object identity/version/chunk position into AAD and persist each
returned IV. It must never assume a caller-selected counter is an approved IV.

### Signature semantics and consensus

The provider performs the standard pure-signature message/context encoding.
Callers pass the original message and a context of at most 255 bytes. They must
not prepend the standard encoding themselves. The service does not expose test
entropy, the internal `mu` interface or a switch to disable standard encoding.

Existing historical SLH-DSA/SPHINCS+ verification remains in the original BTX
verifier. Replacing the historical verifier with the provider would alter
acceptance semantics. The new backend is used for newly qualified signatures and
external custody only after differential verification of the exact existing
message/digest and wire encoding.

### Imports and private material

Imported private keys must carry `ImportedUnqualified` or `ImportedApproved`;
imports cannot claim they were generated in the current module. Approved-mode
signing and decapsulation refuse an unqualified origin. Private encoding/export
is permitted for authenticated migration and origin-record fingerprinting; it
does not change the key's origin or allow signing. `ImportedApproved` is a decision
by the trusted key-lifecycle policy based on an authenticated import record; it
must never be taken from an untrusted request field. Public verification keys do
not acquire a generation assertion simply by being imported.

DER decoding must consume all input, match the declared algorithm and pass key
checks. Encrypted DER that would require an interactive passphrase is rejected;
the authenticated migration boundary supplies already decrypted private material.
Context ownership prevents reusing a key handle through a different
provider instance. The key keeps its provider state alive. Private exports and
shared secrets use move-only cleansing buffers. Secure swap/core-dump policy and
OS process isolation are deployment controls; cleansing memory alone does not
provide hardware-backed custody.

## Verification contracts

Current execution records, executable hashes and explicit skips are in
`evidence/verification.json` and `AUDIT.md`. The counts below describe the
primitive suites retained from the first package; use the current report for
the source build actually integrated. Native application qualification now also
requires the version-2 build, accepted-release, provider-policy, named-service
and key-provenance bindings described in `release-and-build-binding.md`.

`provider_tests.cpp` executes actual default-provider cryptography: signature
round trips for all three signature algorithms, both KEM parameter sets, corrupt
signatures, malformed and trailing DER, wrong algorithms and domains, public-key
misuse, destroyed/cross-context keys, GCM tampering, internal IV freshness,
AES-wrap integrity, KDF limits, password-policy rejection, environment poisoning,
concurrent operations and failure latching. The final audit also checked
private-export refusal for public keys and rejection of a real encrypted DER
fixture without an interactive password prompt. The observed run passed 100 checks.

`provider_approved_tests.cpp` was executed against a locally built official
OpenSSL `openssl-3.5.9` source tag with its actual FIPS provider, installation MAC
and strict configuration. It passed 30 service/behavior checks, including private
encoding of quarantined imports with continued refusal of unqualified signing. A separate actual
self-test corruption case passed two failure-latch checks. These runs exercised
real provider approval indicators; they are not a qualified operating-environment
assessment or a new certificate.

`tests/run_approved_provider_matrix.py` exercised ten cases, including modified
module bytes with a fresh outer digest but the original integrity MAC, modified
configuration, disabled checks, injected includes/environment variables/additional
provider sections, duplicate fields and a corrupted on-demand self-test. All
negative cases refused the operation. The test fixtures used an isolated Linux
user namespace to test root-ownership rules without weakening production code.
No filesystem permission bypass or test-only provider mode is compiled into the
approved path.

## Primary references

- [OpenSSL FIPS module usage and service indicators](https://docs.openssl.org/3.5/man7/fips_module/)
- [OpenSSL FIPS provider self tests and version compatibility](https://docs.openssl.org/3.5/man7/OSSL_PROVIDER-FIPS/)
- [ML-DSA signature semantics and indicators](https://docs.openssl.org/3.5/man7/EVP_SIGNATURE-ML-DSA/)
- [SLH-DSA signature semantics and indicators](https://docs.openssl.org/3.5/man7/EVP_SIGNATURE-SLH-DSA/)
- [ML-KEM operation parameters](https://docs.openssl.org/3.5/man7/EVP_KEM-ML-KEM/)
- [AES approved mode and IV source](https://docs.openssl.org/3.5/man7/EVP_CIPHER-AES/)
- [Cipher context IV generation and indicators](https://docs.openssl.org/3.5/man3/EVP_EncryptInit/)
