# CryptoCore primitive benchmark

`src/cryptocore/tests/benchmark.cpp` is a finite native executable that calls the actual `Provider` API. It produces a JSON report identifying the selected provider, version, OpenSSL library, module and integrity-configuration hashes, operating-environment string, self-test result, operation counts, and elapsed times.

The benchmark executes the same strict provider selection and operation checks as the library. It does not replace cryptography with fixtures. Its keys and plaintext are generated or constructed for the benchmark and are not treasury data.

## Build and run

Build the standalone project as described in the package README, then build target `cryptocore_benchmark`:

```sh
cmake --build build/cryptocore --target cryptocore_benchmark -j 4
./build/cryptocore/cryptocore_benchmark > public-benchmark.json
```

The no-argument run explicitly reports `PUBLIC_TEST`. To exercise the actual FIPS provider, supply its trusted installation paths and the expected SHA-256 hashes from the authenticated installation manifest:

```sh
./build/cryptocore/cryptocore_benchmark \
  /opt/btx/openssl/lib/ossl-modules/fips.so \
  /etc/btx/cryptocore/fipsmodule.cnf \
  "$EXPECTED_MODULE_SHA256" \
  "$EXPECTED_CONFIG_SHA256" > approved-benchmark.json
```

All strict path ownership, integrity configuration, module identity, approved-operation selection, initialization self-tests, and runtime failure checks remain active. A failure exits nonzero and emits no successful JSON report. The benchmark supplies the explicit test identifier `TEST_ONLY_BENCHMARK`; this identifier does not establish a qualified deployment.

## Workload

| Operation | Work per measurement |
|---|---|
| ML-DSA-44 and ML-DSA-87 key generation | One key for each parameter set |
| ML-DSA-44 and ML-DSA-87 signing and verification | Five operations each, 1,024-byte messages, explicit benchmark context |
| SLH-DSA-SHAKE-128s key generation | One key |
| SLH-DSA-SHAKE-128s signing and verification | Five operations each, 1,024-byte messages, explicit benchmark context |
| ML-KEM-768 and ML-KEM-1024 key generation | One key for each parameter set |
| ML-KEM-768 and ML-KEM-1024 encapsulation and decapsulation | Ten operations each |
| AES-256-GCM encryption and decryption | Ten operations each, 1 MiB payload, authenticated context, provider-generated encryption IVs |

Signing, KEM, and AES-GCM workloads include untimed warm-up and correctness checks. Timings include the complete public CryptoCore API call, its internal approval checks, and ordinary temporary-object management. No private-key export occurs. Key generation is measured separately. Provider initialization is also reported separately and includes its initialization checks.

The report contains 17 measurement rows. Signing payload throughput describes message bytes processed; it is not financial transaction throughput. A one-key measurement is a single observation and is particularly sensitive to initialization and scheduling noise.

## Recorded execution

The current `evidence/current-approved-benchmark.json` and raw log record an execution against an actual locally built OpenSSL FIPS Provider 3.5.9. That run successfully completed all 17 measurements in `APPROVED` mode with initialization self-tests and approved property selection enabled. The record binds the current executable, source, provider, configuration and observed linked-library hashes. The test harness used an isolated user namespace to satisfy root-ownership checks on the controlled test installation.

This execution measures a small, single-threaded workload on the available development host. CPU affinity, host contention, power management, and production hardware were not controlled. The result is reproducible functional and timing evidence, not a capacity promise or an operational-environment qualification.

Every report therefore includes:

```json
{
  "deployment_qualified": false,
  "production_load_test": false,
  "tls_measured": false
}
```

The separate transport suite exercises persistent mutually authenticated PQ TLS framing in both standard and high parameter profiles, but it does not turn the primitive benchmark into a TLS throughput measurement.

## Production performance acceptance

Run the production workload on each authorized deployment configuration, with the exact module, TLS construction, key custody system, revocation source, policy database, evidence persistence, and concurrency limits enabled. Record throughput and latency distributions for connection establishment, persistent-session requests, signing batches, migration, revocation, and recovery after a dependency outage. Include saturation and bounded-rejection behavior, not merely successful average requests. HSM and remote-signer latency must be measured on their actual approved services.

Retain the raw report together with the authenticated release and deployment manifest. Benchmark reports use ordinary JSON numbers, including fractions; they are not BTXCCJ1 canonical financial evidence documents. To attest a raw report, sign its cryptographic digest and filename inside a canonical evidence envelope rather than treating floating-point timing fields as canonical financial data.
