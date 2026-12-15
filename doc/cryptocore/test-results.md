# Executed software integration and remaining gates

The authoritative machine reports are `evidence/verification.json`,
`evidence/full-integration-acceptance.json` and their linked logs. They bind
actual executable and source identities. The baseline is the complete pinned
PR #990 archive, independently verified through 15,161 file entries including
144 legitimate relative source links. Archive provenance is explicitly recorded;
it is not represented as a local Git object proof.

## Actual execution

| Gate | Result and scope |
|---|---|
| Pristine and integrated full native builds | Complete daemon and required CLI/wallet/model/service targets built with recorded dependencies; baseline/candidate ZMQ enabled |
| Public optional configurations | CryptoCore-off Linux builds with ModelNet off and on; actual empty-regtest start/query/stop; public helper executes, has no approved-runtime dependency and rejects an explicit approved request |
| Required native CTest inventory | 17 registered suites; 14 passed, 3 explicit environment skips |
| CryptoCore Python in ordinary identity | 125 tests: 117 passed, 8 explicit skips |
| CryptoCore Python in isolated root namespace | Same 125 tests: 124 passed; only named Unix socket listener remained blocked |
| Complete SwapNet Python | 929 passed, 1 SQLite log-hook environment skip; actual private native identity tests run separately |
| Native wallet copy migration | Actual daemon/tool conversion, exact unusual password bytes, source/address/descriptor preservation, signing, rotation, corruption and relocking passed |
| Funded custody | Three real daemons, independent watch-only/scoped accounts, actual native PQ signing, idempotency, no automatic broadcast, explicit regtest broadcast and confirmation passed |
| BCP/SLH activation height | Same transaction/digest in historical/current modes, exact package reconstruction, opposite mempool decisions across height 110, rollback, corrupt-signature rejection and explicit confirmation passed |
| Optional-service outage | Protected financial service unavailable without public fallback; monetary process and restart remain operational |
| Mixed baseline/candidate consensus | Strict toy Profile-1 regtest ExactReplay, identical chain/UTXO states, invalid-block decisions, reciprocal mining, reorganization and full reindex passed |
| Actual approved-provider service operations | 30 checks passed against the exact locally built OpenSSL 3.5.9 provider |
| Actual provider failure matrix | 10 cases passed, including modified module/configuration and actual forced self-test failure with latched refusal |
| Actual approved standard/high TLS | 34 checks passed for each parameter profile |
| Actual approved/native signature interoperability | 28 checks passed; original historical/current native semantics retained |
| Actual approved benchmark | 17 primitive measurement rows; no production workload or service-throughput claim |
| Native ModelNet application/storage tests | 122 production-entrypoint checks in explicit PUBLIC_TEST; 10 additional native artifact checks with the actual approved provider |
| Build/policy/service qualification enforcement | 34 actual-provider negative/positive cases with explicitly synthetic qualification records |
| Key lifecycle/qualification v2 | 19 actual-provider enforcement cases with synthetic records |
| Native restart/rotation checkpoint | 34 checks, including current credential rotation without same-version pin substitution |
| Schemas/examples | 41 schemas and every configuration JSON validated; mirrored source and package contracts agree |

The ordinary Python run's seven ownership-dependent skips were subsequently
executed successfully in the isolated root namespace. Do not count those as
unresolved merely because the first report preserves their initial skip status.
The named-socket test remained blocked in both identities. The full runner parses
actual JUnit/unittest skip records; it does not repeat CTest's headline percentage
as if skipped cases passed.

## Required target-environment gates

The three native skips are:

* `cryptocore_policy_socket`: actual separate UID/GID and named Unix socket.
* `cryptocore_modelnet_process`: two real model helpers requiring named Unix RPC.
* `cryptocore_modelnet_approved_runtime`: actual approved wrapper with independent
  root authority and nonroot service identities plus exact provider/library fixtures.

All three are implemented and registered. Observed `EPERM`/missing distinct UID
capabilities produce exit 77 before a false success or a fabricated qualification.
The strict release runner rejects any such remaining skip. Run them on an
appropriately isolated Linux executor. The SQLite log-hook diagnostic likewise
requires a loadable `_sqlite3` extension for that pre-existing SwapNet test.

Actual Windows/macOS release builds, full pre-existing branch tests, historical
mainnet replay, production matrix/accelerator campaigns, physical HSM execution,
production load and independent laboratory/deployment qualification remain
separate target gates. The executed toy regtest and software HSM policies do
not stand in for them.

## Development findings and corrections

The actual integrations exposed and corrected missing watch-only BCP metadata,
native algorithm-label translation, a failed-unlock key-retention case, legacy
KWP labeling, mutable-stream release risk, a release/provider/claim hash cycle,
mapped-build ambiguity, final-descriptor replacement, and authorized gateway
credential rotation. Each has corresponding code and regression coverage.

An initial whole-run preflight stopped because Python ZeroMQ was absent. The
actual test dependency was installed and its provenance retained before rerun.
The initial public daemon launch also exposed mismatched libevent runtime
objects; its matching recorded library set resolved the loader error. Failed
attempts are preserved as development evidence and are not presented as passes.

All funded transactions occurred on owned isolated regtest processes. No public
network spend, remote push/merge, service deployment, real private key or issued
production qualification is part of this package.
