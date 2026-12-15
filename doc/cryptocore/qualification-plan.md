# Cryptographic qualification dossier and release gates

The package implements the source integration and executable acceptance gates.
The final evidence distinguishes actual software tests, explicitly synthetic
qualification fixtures, host-blocked tests and external operating/hardware
qualification. A source generator cannot issue the latter records.

## Exact qualified object

The qualified deployment binds the application ELF, actually loaded libcrypto
and libssl, exact provider and integrity file, operating environment, accepted
release counter/digest, provider-policy projection, named services and key
provenance. TLS and hardware signing have additional construction/device
records. The records are independently authenticated and provisioned through
the trusted initial-installation and subsequent signed-update procedure in
`release-and-build-binding.md`.

| Dossier item | Required evidence |
|---|---|
| Source and build | Pinned baseline/integrated commit, complete changes, dependency origins, reproducible inputs, final SBOM and signed payload |
| Module | Authentic validated provider, exact digest and integrity configuration; supported installation and environment correspondence |
| Application/library identity | Actual mapped objects, role/inode separation, SHA-384 hashes and accepted release binding |
| Service | Algorithm/parameter, approved indicator, allowed inputs, key provenance, purpose and expiry/revocation |
| Pure-PQ TLS | Exact group/signature/cipher/ALPN, roots/enrollment/exporter, key origin and module-policy/laboratory construction review |
| Custody | Independent watch-only identities and scopes, policy/approval evidence, exact native signature verification and explicit broadcast boundary |
| Hardware | Real vendor/model/firmware/driver/object, approved PQ service, certificate and returned indication; independent verification |
| Persistence | Independent enrollment/receipt/release anchors, restore tests, custody uncertainty reconciliation and authenticated migration recovery |
| Platforms | Normal public Windows/macOS/Linux release builds; qualified institutional Linux environment and real separate accounts |
| Monetary preservation | Protected source, exact signature vectors, funded regtest, mixed-node testing and branch-required mainnet/history/accelerator campaigns |
| Performance | Measured production workload with approved cryptography, actual custody device, quotas, persistence, contention and failure recovery |
| Independent review | Design/code review, laboratory findings and closure tied to the exact release |

## Required negative cases

Missing/modified module, old integrity MAC, modified configuration, disabled
checks, failed self-test, nonapproved service, wrong environment or build,
unqualified key import, classical TLS, wrong organizational role/endpoint,
same-version key substitution, revoked credential restored after restart,
replayed financial authorization, duplicate node identity, broad RPC credentials,
external-rail downgrade, modified storage, interrupted conversion, rolled-back
release and unsigned entrypoint must reject. The protected operation cannot
fall back to a public provider, another signing key or a public financial queue.

The actual-provider fixture matrices exercise real cryptography with explicitly
synthetic installation records. They test whether enforcement works; they do
not establish that a laboratory reviewed those records or the chosen environment.
The generic HSM adapter is operational code, but its policy/bridge tests cannot
qualify a physical device that was never supplied.

## Host-blocked execution gates

The development host denies named AF_UNIX listeners and cannot map the distinct
authority/service identities needed by the strict approved ModelNet fixture.
The complete process, separate-user policy-socket and approved ModelNet runtime
tests are implemented and registered. They return explicit skip 77 when their
observed prerequisites are absent. The strict release runner treats that as an
outstanding gate, not successful qualification. Run them on the isolated target
Linux qualification host; do not remove production UID/inode/path checks to make
a constrained development host pass.

## Validation and procurement scope

One route incorporates an existing validated module in its permitted
configuration and accurately documents the services using it. A separate
optional route seeks a product-branded module certificate through the responsible
vendor and accredited laboratory. Neither changes decentralized block validity.

The containing application does not inherit the upstream module's certificate.
Stronger transport/application parameter sets do not strengthen existing native
coin authorization, convert every SHA-256 application identifier, qualify a
foreign chain or establish complete CNSA conformance. Management-system, hosted
service, government-cloud and financial-sector assurance have independent scopes
and issuing processes.
