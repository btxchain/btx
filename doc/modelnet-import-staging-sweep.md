# Import staging sweep

PR 1443 on `release-0.34.19`. This page is the staging sweep only. It is independent of publication consistency (PR 1442) and of the store quota-word lock (PR 1445). The sweep does not change a demand-seed bit, and it does not delete a completed artifact or the plaintext of a release that holds that plaintext back.

`ImportPath` stages pieces under `store/artifacts/<staging id>` and renames that directory to the artifact id when the import commits. If the import fails in-process, the staging directory is removed before `ImportPath` returns. If the helper is killed while staging, the directory remains. `RecoverImportJournal` does not cover it: the journal is written only after staging completes.

The running import holds an empty marker, `import-staging/<staging id>`, next to the store. `RemoveLeftoverImportStaging` runs once at helper start, immediately after `RecoverImportJournal` in `RunModelDaemon`. It is not called from the `ModelCatalog` constructor. `btx-capabilityd` only constructs a catalog and does not sweep.

The sweep removes a leftover staging directory only when its marker is a regular file, the marker is not held by this process or another process, the directory is not a link, and the id is not a catalog model id, artifact id, or an active transfer. A completed artifact has no such leftover, and an id the catalog names is left in place, marker included. An unreadable `catalog.json` deletes nothing. The sweep does not rewrite `catalog.json`.

A second start finds nothing left to remove.

## Verify on Linux

`helper_start_sweeps_abandoned_import_staging` in `src/test/modelnet_safety_tests.cpp` plants an abandoned staging directory and its marker, opens a catalog the way capabilityd does (the staging is still there), then runs the helper-start sequence. The abandoned staging is removed. The completed artifact, an unmarked artifact directory, and the demand-seed bit are kept. The second call removes nothing.

## Checksums

`sha256sum` of the catalog files this change edits:

```
2f1f418340ebaee26355130f31c63a81fc41f198a9d9fd7bf7345577b316158a  src/modelnet/catalog.cpp
1ca285cc1dd651e283dca90fbc9ed9380a37991b2a42956ab2a9d95883a57947  src/modelnet/catalog.h
```

The helper start call is in `RunModelDaemon` in `src/modelnet/helper.cpp`, beside `RecoverImportJournal`. That file also contains the publication change; its checksum is on the publication page.
