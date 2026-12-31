# Baseline comparison, migration and rollback

v0.34.19 is the shipped release. `v0.34.18` is the previous shipped release.
ComputeNet is already in this tree. Build this checkout. Do not apply a
changeset onto `92c2a3dee5506cc10908a860c32967eec6884a00`. Consensus is
unchanged. `automatic_spend_atoms` stays `"0"`.

## Base and merge policy

The original ComputeNet package recorded the complete `btxchain/btx` tree at `92c2a3dee5506cc10908a860c32967eec6884a00` as its base. That recorded base is historical. This 0.34.20 tree already contains the ComputeNet work. Existing source anchors and relevant original Git blobs are recorded by `contrib/computenet/audit_source.py`. The packaged patch and final payload manifest remain the byte-level record of that original package.

The original package contained a complete changed-file `source-overlay/`, the cumulative binary-safe `changeset.patch`, ordered commit patches and a Git bundle with the recorded base as a prerequisite. Those package files are historical. This 0.34.20 checkout is already a complete tree. Do not start from the recorded base overlay, and do not apply that changeset onto this shipped tree.

The original package notes asked a newer branch to compare the recorded baseline and reconcile source ownership, including `src/shared_p2p/core.h`, node startup/shutdown, message dispatch, resource governor, CryptoCore identity/protected policy, RPC registration/conversion and all changed CMake targets. Those notes are historical. This tree already contains the ComputeNet work.

The legacy PWC and ModelNet compute-economy interfaces remain separate. Source auditing enumerates their names and historical signature domains, and the original tests remain in their original paths. ComputeNet stores new state in its own network/provider namespace. It does not rewrite existing ModelNet/SwapNet catalogs, wallet databases, signed records, consensus, issuance or mempool rules. Whole-node regression and performance testing remain required to validate that integration behavior in the final target build.

## Build configuration change

`BTX_WITH_CRYPTOCORE` defaults to ON in this 0.34.20 release. `WITH_COMPUTENET` also defaults to ON and requires CryptoCore; there is no alternative cryptographic backend. To produce an explicit legacy optional-services build, set both OFF. To test this release's CryptoCore while excluding ComputeNet, keep CryptoCore ON and set `WITH_COMPUTENET=OFF`.

This is a build-time dependency change. It does not enable runtime compute, permit a worker, change wallet keys, migrate a wallet, approve a new crypto deployment or auto-spend. Packaging must include the CryptoCore runtime/deployment requirements appropriate to the target platform. macOS/Windows fail-closed behavior and build compatibility need target-platform execution evidence; a Linux compile alone cannot close those gates.

## State and identity migration

There is no automatic migration of old `compute` offers into new leases, no reinterpretation of old signed bytes and no automatic issuance of mandates. Provision a new dedicated ComputeNet identity and independent owner trust anchor, then an explicit enrolled private roster if needed. Keep old subsystem state and authorities available for their existing obligations.

The native ComputeNet v1 on-disk format is a new development format; this 0.34.19 tree refined it while implementing typed QuoteRequest correlation and public result bytes. Do not copy intermediate test journals into a final deployment. Once a deployed version has real obligations, a field/format change requires an explicit version/migration reader and preserved old evidence, never silently resetting or re-signing historical bytes.

Persisted policy revisions, sender sequences, lease attempts, accepted receipt high-water, owner revocation epoch, mailbox records and physical-stop observations form one recovery history. Restore them consistently with the current protected enrollment authority. Copying only a balance or only the newest receipt can recreate old authority or lose an unsettled obligation. Separate current revocation/checkpoint storage is necessary to detect restoration of a stale trusted state set.

## Review and rollout sequence

1. Read this document, the original specification, acceptance matrix and raw failed/skipped receipts. Those receipts keep the version they measured.
2. Build this 0.34.20 checkout. Do not apply the original package patch onto this tree.
3. Run source audit and inspect each old/new anchor. Regenerate contracts and run the drift tests. Build both ON and OFF configurations and the baseline comparison appropriate to your branch.
4. Run native tests, old PWC/ModelNet/SwapNet suites and regtest under explicit isolated test identities. Keep failure logs. Check that `-computenet=0` starts without a worker and `-computenethost=0` cannot be overridden by a remote record.
5. Qualify independent physical providers/requester, one-hour metering, restart/cancel/churn and monetary-node performance before offering public hosted work. GPU, private-data, general-model runtime and native settlement stay disabled until their own gates pass.
6. Provision the immutable installed binaries and authentic CryptoCore deployment state. Start the new code with compute/hosting disabled, inspect status and preserved legacy behavior, then enable only the reviewed scope through explicit owner policy.

No step merges a remote branch, publishes a service or transfers funds as a side effect of building this tree.

## Rollback procedure

Drain current hosting with unchanged occupied terms, request physical termination, collect final receipts and reconcile all active/held/draining capacity. Back up the complete versioned ComputeNet state and protected authority checkpoints. Stop the node cleanly. If recovery is uncertain, retain the state and disable new commitments while investigating; do not erase the evidence to make an older binary start.

The original packaged rollback helper reversed source changes against that package candidate and checked patch preimages. That helper is historical. On this 0.34.20 tree, keep `-computenet=0` if hosting must stay off, and retain the service state directory without opening it with an incompatible old reader. No wallet or legacy state conversion is required by ComputeNet, so there is no reason to rewrite existing signed records or restore an old wallet backup as part of source rollback.

Code rollback does not revoke customer contracts or extinguish accepted liabilities. Preserve payer/beneficiary/receipt/acceptance and stop evidence for reconciliation. Do not broadcast compensating transfers automatically. If new service code has created real obligations, a compatible read-only reconciliation tool or retained audited new-version environment is required until they are resolved.

## Merge recommendation

v0.34.19 already contains this ComputeNet work. Keep unsupported execution and payment capabilities visibly refused. `production_qualified` stays false. The provided Cursor prompts prioritize completion and verification on the existing BTX architecture, with current source and receipts as the authority.

New code follows BTX's MIT license in `COPYING`. CryptoCore/OpenSSL, existing vendored dependencies and any future sandbox/device runtimes retain their own licenses and qualification obligations. This package supplies no proprietary Seicurity source, no private provider keys, no production manifests and no independently issued provider/deployment certificate. The build receipts and manifest record the dependency versions actually used for the local tests.
