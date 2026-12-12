# BTX CryptoCore external hardware signing adapter

## Implemented adapter

`hsm.hpp` and `hsm.cpp` implement an OpenSSL 3.5 provider/OSSL_STORE adapter for
hardware-resident PQ private keys. It loads a qualified external provider into a
separate library context, resolves one pinned PKCS#11 private object, signs through
that provider, requires an explicit approved-service indicator and independently
verifies every returned signature with the software CryptoCore verifier. It
contains no software-signing fallback for the hardware key.

The adapter is generic at the OpenSSL provider API boundary. A specific vendor
provider must implement the required PQ key type, pure-signature operation,
OSSL_STORE interface, runtime status and per-operation integer service indicator.
A provider that lacks one of those services is refused. Existing hardware FIPS
certification for classical algorithms does not enable PQ signing in this adapter.

A real HSM and vendor provider were not available in the execution environment.
The adapter compiled under C++20 with warnings treated as errors. Twenty-one
qualification/URI/PIN/input-policy checks passed. Actual device login, token
failover, hardware key generation, firmware attestation and PQ approved-service
execution require the selected vendor installation. This package does not invent
a hardware certificate or represent a software fixture as hardware execution.

## Qualification and enrollment

The application separately enrolls a qualification-authority public key. That key
is provided directly to `HsmProvider` through the approved software context.
It is not accepted from the same untrusted object as the qualification signature.
The authority signs the canonical bytes from `encode_hsm_qualification` under
`BTX/HsmQualification/v1`.

The signed record binds:

- Certificate identifier and the exact approved PQ signing service in the
  hardware/security-policy qualification dossier.
- OpenSSL bridge module absolute path, SHA-256, provider name and exact version.
- Optional PKCS#11 vendor-driver absolute path and independent SHA-256.
- Exact operating environment.
- PKCS#11 token, serial, object/ID and private-object type.
- Public-key SPKI SHA-384 and one exact PQ signature algorithm.
- Sorted, unique allowed signature contexts and maximum message length.
- The exact per-operation approved-indicator parameter.
- Not-before/expiry times and revocation epoch.

The record lifetime is at most 24 hours. The caller supplies its current
minimum accepted revocation epoch from an authenticated local snapshot. The
adapter checks expiry before and after signing, detects wall-clock rollback
relative to monotonic elapsed time, rejects a session inherited across `fork`
and exposes `revoke()` to stop new signing immediately. Higher-level identity
policy must call that operation when its authenticated revocation state changes.
A newly published epoch is not discovered through an unconfigured online service.

`fips=yes` is a selection property, not proof that an arbitrary provider or HSM
is qualified. The signed qualification record, exact local module identities,
public-key pin, runtime service indicator and independent verification are all
required. The qualification authority must verify the actual device certificate,
firmware, approved mode, generation ceremony and applicable PQ services before
issuing a record.

## URI and secret handling

Only `pkcs11:` URIs with bounded, allowlisted attributes are accepted. The URI
must pin a token, serial and exact private object. Query strings, `pin-value`,
`pin-source`, arbitrary module selectors, duplicate attributes and malformed
percent encodings are refused. The signed driver path is the only supported
optional provider module parameter. Qualification of the concrete vendor must
confirm that its environment cannot override that explicit configuration.

`seal_hsm_pin` encrypts the PIN using the software provider's internally generated
AES-256-GCM IV. Persist the returned `BTXPIN1` envelope in a 0600 file through the
local custody vault. AAD binds the bridge-module digest, exact key URI and public
key. Load those encrypted bytes and provide the PIN decryption key from the
qualified local key-encryption service. The constructor decrypts directly into a
cleansing buffer and supplies it through a custom OpenSSL UI callback. It never
prompts on a terminal or reads a PIN from argv, environment variables or URI data.

The PIN buffer and UI callback live for the HSM session to avoid a provider
retaining dangling callback state. They are destroyed with the signer. The token
private key remains inside the vendor provider/device; only its public DER is
exported. Do not use the native software-wallet export path for this key.

## Signing integration

Provision the key through the vendor's approved device ceremony, then enroll the
public key. The hardware signer is used at the existing external-signing boundary:

1. The watch-only node constructs and independently inspects the unsigned
   transaction and exact native authorization digest.
2. The common policy engine validates approvals, amount/destination/fee limits,
   network, expiry, authorization ID and replay reservation.
3. The external signer receives the exact authorized digest and context.
4. `HsmProvider::sign` invokes the exact configured PQ service, checks its
   indicator and verifies the result independently before returning it.
5. The native BTX verifier checks the returned signature with the unchanged
   consensus-compatible rules before assembly/submission.

Network identity, evidence, release-signing and treasury keys require separate
objects and distinct qualification records. The hardware adapter does not decide
whether a request is financially authorized; that decision remains in the common
transaction policy engine and is checked before dispatch. Hardware or provider
outage does not authorize a switch to software treasury keys. Recovery uses a
separately enrolled qualified recovery signer and the same obligation identity.

## Vendor acceptance execution

Run device-specific acceptance with the actual bridge, driver, HSM firmware and
approved mode recorded in the signed dossier. Required checks include valid PQ
signing, wrong token/object/public-key pin, expired/revoked qualification, wrong
algorithm/context, provider/firmware outage, absent/zero service indicator,
incorrect signature, device-authentication failure and restart/failover. Confirm
that PKCS#11 module/environment precedence cannot replace the pinned driver.
Measure throughput and latency with this exact approved service enabled.

Primary API references:

- [OSSL_STORE_open_ex](https://docs.openssl.org/3.5/man3/OSSL_STORE_open/)
- [Explicit provider loading](https://docs.openssl.org/3.5/man3/OSSL_PROVIDER/)
- [Custom OpenSSL UI method](https://docs.openssl.org/3.5/man3/UI_create_method/)


## Native tool integration

The native tool dispatch uses `src/hsm_bridge.hpp`. The local manifest's
`external_signers` object maps a previously enrolled key reference to these exact
fields:

| Field | Meaning |
|---|---|
| `qualification_file` | Root-owned JSON matching `hsm-qualification.schema.json` |
| `authority_key_file` | Independently enrolled root-owned DER SPKI file |
| `authority_algorithm` | Exact authority PQ signature algorithm |
| `authority_key_sha384` | Pinned lowercase hexadecimal SPKI digest |
| `pin_envelope_file` | Local 0600 `BTXPIN1` encrypted file |
| `pin_kek_ref` | Existing manifest KEK reference, never a raw secret |
| `minimum_revocation_epoch` | Current authenticated minimum accepted epoch |
| `purpose` | One of the common custody/identity/evidence/release key purposes |

For `sign`, the bridge checks the configured external-signing map before opening
the software vault. An external reference never falls through to software
signing. The normal request still contains only `key_ref`, `algorithm`,
`message_b64` and `context_b64`; it cannot choose a provider, URI, token or PIN.
The result includes `signature_b64` and a separate `signer_evidence` object with
the hardware qualification/certificate/service binding. The response's software
provider evidence continues to identify the independent verifier. The device
certificate must not be relabeled as the software-provider certificate.

The bridge parser/dispatch tests passed sixteen checks covering malformed and
noncanonical base64, duplicate and unexpected JSON fields, reference selection,
missing qualification data and refusal of an unapproved software verifier.
