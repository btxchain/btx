# Cryptographic inventory and trust boundaries

The machine inventory records every matching source line and the SHA-256 of every
file scanned beneath `src`, `contrib`, `cmake` and `depends` in the delivered
integration source. The separate baseline/protected-source inventories pin the
original PR and its unchanged source bytes.
Its rules and file extensions are embedded in the JSON. It is a reproducible source
reference inventory, not an assertion that every matched comment executes or that
unmatched dynamically loaded code is harmless. The reviewed service inventory
below assigns the actual trust and assurance meaning. Re-run the inventory on the
integrated checkout and include final linked-library and vendor-module inventories
in release qualification.

| Service / boundary | Algorithms and implementation | Key owner and lifecycle | Assurance / migration decision |
|---|---|---|---|
| Native transparent ownership | Native ML-DSA-44, SLH-DSA-SHAKE-128s and historical SPHINCS rules in `pqkey.cpp`/libbitcoinpqc | Public wallets; existing deterministic derivation and on-chain key encodings | Leave verification/consensus unchanged. New qualified signing keys use exact native semantics. |
| Monetary hashing, proof/mining/issuance | Existing SHA-2, proof and deterministic mining implementations | Public validating/mining node | Byte-preserved. No identity, provider, commercial-service or wall-clock dependency added. |
| Public v2 peer transport | secp256k1 ElligatorSwift classical exchange, optional ML-KEM-768 hybrid mixing, ChaCha-based packet protection | Ephemeral peer-session keys | PQ hybrid availability is not mandatory approved service. Existing v2pqonly policy remains available. Corrected classical component descriptions. |
| Public and enrolled ModelNet | Public PQ1 unchanged; explicit enrolled profile selects native CryptoCore runtime before helper workers | Public pins remain decentralized; enrolled roots, role/endpoint/application and current credentials are authority controlled | Production runtime, CSR/key generation, exporter binding, revocation checkpoints and native artifact paths are connected. See modelnet-integration.md. |
| Public and private SwapNet | Public native envelopes unchanged; explicit private router uses enrolled TLS plus versioned native CryptoCore financial signatures | Separate financial identity and native wallet keys; current scope/epoch binding | Production dispatcher and reconnect paths are connected. Private-required fails closed, with explicit migration/recovery controls. |
| Foreign-chain settlement | Existing Bitcoin/Litecoin/EVM conventional secp256k1 authorities | External-chain wallet/custodian | Strict private policy rejects unqualified external routes; public compatibility is preserved. |
| Historical shielded/proof features | Existing lattice constructions, encrypted notes and custom proofs | Historical native wallets and recovery paths | Not automatically standardized/validated. Preserve height-dependent rules and current sunset/recovery policy; no new private commercial route enabled. |
| Native wallet at rest | Existing public protection retained; new selected BTXAUTH2 uses PBKDF2-HMAC-SHA512 and AES256GCM | Native copy migration retains exact seeds/private keys and legacy generation provenance | Real native database converter, compatible selected reader, password rotation and failed-unlock relocking. New storage does not qualify old key generation. |
| ModelNet artifacts | Public BTXENC2 retained; new enrolled BTXENC3 uses provider HKDF-SHA384/AES256GCM | Qualified secret origin required for new approved release use | Native compatible readers and explicit source-preserving conversion. Generic archived objects may separately use BTXCCAE1; the two formats are not substituted. |
| CryptoCore software services | Exact OpenSSL FIPS3.5.9 provider; ML-KEM768/1024, ML-DSA44/87, SLH-SHAKE128s, AES256GCM, AES wrap, SHA2/HMAC/HKDF/PBKDF2, provider RNG | Purpose-scoped encrypted vault; independent role KEKs and qualifications | fips=yes, trusted module/config, indicators, self-tests, imported-origin controls, no fallback. CryptoCore itself is outside module boundary. |
| Enrolled native private transport | Pure ML-KEM768/MLDSA44 or pure ML-KEM1024/MLDSA87; TLS1.3 AES256GCM/SHA384 | Enrolled organization/gateway keys and root certificates | Mutual trust, exact SPKI/application/role mapping, revocation and exporter evidence; separate TLS-construction qualification record. |
| Blind relay envelope | Recipient ML-KEM, HKDF-SHA384, AES256GCM, complete-envelope ML-DSA signature | Sender identity, recipient KEM key; fresh per-message secret | Relays receive ciphertext. Fixed bindings, freshness, persistent replay consumption and financial idempotency required. |
| Private storage and software custody | Fresh AES data keys, wrapped KEKs, approved DRBG, pure PQ signing | Independent policy/signing service OS identities, not network-facing btxd | Metadata-authenticated vault, finite signer allowlists, classified imports, tombstone retirement and explicit backup policy. |
| External HSM signing | Vendor OSSL_STORE provider with actual qualified PQ service and approved indicator | Nonexportable token key plus separately protected token authentication | Signed device/service dossier, provider/driver/object/public-key pins, independent software verification. No vendor certificate inferred from an algorithm name. |
| Evidence and releases | Canonical raw PQ authority keys, SHA384 chain/Merkle/content constructions, threshold signatures | Separate receipt/release roots; external historical witnesses | Versioned portable formats, historical verification, renewal, replay/rollback checks, exact build/configuration binding. |
| Browser/HTTPS/OAuth/bank compatibility | Depends on external application/system path | External identity provider/browser/bank | Explicitly outside strict native path unless separately qualified. No browser TLS or OAuth token silently counted as PQ authority. |
| Local RPC/IPC | Explicit loopback endpoints and exact wallet-scoped RPC accounts; Unix UID/GID and inode checks | Distinct policy/gateway accounts and independent watch-only node identities | Broad cookie/admin access fails custody preflight. Same financial policy for CLI, SDK and private gateway. |

## Qualification inventory fields

For each deployed service retain: profile/version, key role and origin, module
certificate and exact module digest, library build/version, integrity configuration
digest, OS/hardware environment, application build, service indicator result,
qualification authority and validity, revocation epoch, imported-key origin,
backup/retirement policy and external trust dependencies. HSM fields additionally
include driver and token firmware, slot/object identity and actual approved PQ
service reference. The supplied schemas make these distinctions explicit.

The native process reports actual cryptographic provider evidence. Hardware signer
evidence is a separate record. Standard algorithm conformance, module validation,
whole-product assurance and financial-system authorization are distinct facts;
none is substituted for the others in the new service interfaces.
