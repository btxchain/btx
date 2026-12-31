# Dependency and license provenance

v0.34.20 is the shipped release. ComputeNet is already in this tree. The original package recorded complete BTX source at `92c2a3dee5506cc10908a860c32967eec6884a00` as its historical base. New ComputeNet source follows BTX's MIT license in root `COPYING`; individual files carry that notice. Existing source and dependency notices remain in their original paths.

| Dependency | Use and provenance |
|---|---|
| Existing BTX CryptoCore | Signing, verification, SHA-2, RNG, encrypted messages, vault and qualified service policy; reused from `src/cryptocore` |
| Existing OpenSSL dependency | Provider/PQ/AES/hash primitives selected by CryptoCore; exact version/build configuration in receipts and existing CryptoCore provider documentation |
| Existing UniValue | Native JSON transport views and strict local RPC parsing; no JSON signing authority |
| Existing ModelNet code | Optional native URI/manifest/file-digest verifier; identity alone grants no execution |
| C++ standard library and threads | Existing BTX compiler/toolchain; exact compiler/CMake evidence supplied |
| Linux process/descriptor/memfd/seccomp interfaces | Fixed sealed public CPU profile; no new downloaded OCI image or embedded proprietary executable |
| Python standard library | Generic SDK, examples and contract/source/acceptance tooling; no third-party production SDK dependency |
| Existing test dependencies, including pytest | Test-only original BTX suites; actual versions/commands belong in build evidence |

The source archive does not provide production private keys, RPC credentials, real deployment manifests, proprietary Seicurity code, a qualified provider binary or independently issued hardware/deployment certificates. Local cryptographic tests use real provider operations in explicit PublicTest mode. Compatible versions and successful tests do not replace the specific provider, operating-environment, accepted-release and named-service evidence required for Approved deployment.

The final package source/dependency/command/binary register records the concrete build inputs. System development packages are build prerequisites, not implicitly vendored runtime payloads. A target that selects different dependencies must rebuild, record them and rerun its compatibility/qualification gates. Existing dependency licenses and deployment requirements remain applicable.
