# Cryptographic standards and deployment facts

Verified against primary sources on 2026-12-08. This document records the external facts used to choose implementation controls. Repository integration, provider conformance, deployment qualification, and laboratory certification remain distinct evidence categories.

## Module identity

NIST CMVP lists certificate **5586**, OpenSSL FIPS Provider, as **Active** at overall FIPS 140-3 Level 1. Its initial validation date is 2026-11-13 and its stated sunset date is 2031-11-12. The entry includes ML-KEM, ML-DSA and SLH-DSA services. It conditions coverage on approved operation and does not assure the strength of externally supplied sensitive parameters. An application must retain its own key-origin and operational evidence.

Primary source: [NIST certificate 5586](https://csrc.nist.gov/projects/cryptographic-module-validation-program/certificate/5586).

## Security-policy controls that materially affect code

The security policy identifies module version **3.5.9** and a boundary containing the provider library and integrity configuration. Approved operation requires the appropriate approved-service indicator after each applicable operation. The policy's AES-GCM rules prohibit externally supplied encryption IVs for the approved profile; native internal IV generation is therefore mandatory for storage. The application preserves a fresh data key per file, bounded records, authenticated record indices and a final seal. The exact pure-ML-KEM TLS construction and operating environment require deployment evidence separate from successful component tests.

Primary source: [OpenSSL FIPS Provider security policy, document version 1.3](https://csrc.nist.gov/CSRC/media/projects/cryptographic-module-validation-program/documents/security-policies/140sp5586.pdf), sections 2.1, 2.7 and 4.3. Refer to the complete policy for operational obligations; the package does not reproduce or modify that document.

## Provider selection and operation evidence

OpenSSL documents `fips=yes` property selection and approved-service indicators. Algorithm availability or provider loading alone does not establish that a particular operation is approved. The code binds cryptographic operations to an isolated library context, rejects missing indicators for required approved services, and latches operational failure. It does not inherit the process's default context or accept environmental provider configuration.

Primary sources: [OpenSSL FIPS provider](https://docs.openssl.org/3.5/man7/OSSL_PROVIDER-FIPS/), [OpenSSL FIPS module usage](https://docs.openssl.org/3.5/man7/fips_module/), [OpenSSL ML-KEM service](https://docs.openssl.org/3.5/man7/EVP_KEM-ML-KEM/), [OpenSSL AES services](https://docs.openssl.org/3.5/man7/EVP_CIPHER-AES/).

## Algorithm standards

FIPS 203 specifies ML-KEM, FIPS 204 specifies ML-DSA and FIPS 205 specifies SLH-DSA. NIST published these three standards on 2024-08-13. Algorithm standardization and a module's FIPS 140-3 validation are separate facts. The public monetary verifier retains historical encoding and verification behavior; the addition of a standardized service does not rewrite historical signatures.

Primary sources: [FIPS 203](https://csrc.nist.gov/pubs/fips/203/final), [FIPS 204](https://csrc.nist.gov/pubs/fips/204/final), [NIST standards announcement](https://www.nist.gov/news-events/news/2024/08/announcing-approval-three-federal-information-processing-standards-fips).

## Key establishment

SP 800-227 is NIST's final recommendation for key-encapsulation mechanisms, published 2025-09-18. It addresses the safe use of KEMs in protocols. Peer identity binding, transcript binding, contextual key derivation, replay handling and application authorization remain protocol duties; a successful encapsulation call does not perform them automatically.

Primary source: [NIST SP 800-227](https://csrc.nist.gov/pubs/sp/800/227/final).

## Stronger profile

NSA's CNSA 2.0 FAQ identifies ML-KEM-1024, ML-DSA-87, AES-256, and SHA-384 or SHA-512 for its general-purpose suite. The stronger optional BTX profile uses those parameter choices. Existing ML-DSA-44 native coin authorization is unaffected. Parameter matching does not confer product certification or authorization for a particular national-security deployment.

Primary source: [NSA CNSA 2.0 and quantum computing FAQ](https://www.nsa.gov/Portals/75/documents/CNSA%20Suite%20documents%2009-2026/CSI_CNSA_2.0_FAQ_.pdf).

## Provider and library versions

OpenSSL's validation announcement distinguishes the validated provider version from patch updates to the surrounding library and describes a module rebranding route. The release manifest consequently pins the provider image and integrity configuration independently of the application and library. The package does not create a new CMVP certificate or assign an integrating product the upstream module's certificate.

Primary source: [OpenSSL Corporation validation announcement](https://www.openssl-corporation.org/blog/fips-provider-3-5-9-validated-post-quantum-included.html).
