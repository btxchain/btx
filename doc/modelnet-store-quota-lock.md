# Model store quota-word lock

PR 1445 on `release-0.34.19`. This change is the quota-word lock only. Catalog publication consistency (PR 1442) and the import-staging sweep (PR 1443) are separate work and are not part of this page.

`ModelStore::SetQuotaBytes()` writes `m_quota.max_bytes` under `m_mu`. `QuotaBytes()` now takes that same mutex (`std::lock_guard<std::mutex>` on `m_mu`), copies the word, and releases the lock before it returns. The function does not call out while the lock is held, so a callback cannot re-enter the store under it.

Callers on other threads, including the first quota check in `ImportPath`, read this word while `SetQuotaBytes()` can run. The lock covers that read. The value of the quota is the same word as before. A zero quota and a request that does not fit are still refused on the existing paths. Plaintext access and release publication are unchanged. The byte-count critical section inside put, delete, reserve, and recount stays as it already was.

This tree has no separate ThreadSanitizer harness for the store. `quota_read_while_the_quota_changes` is the lock regression: a writer alternates `SetQuotaBytes` between two values that differ in the high half, and a reader accepts only those two values. `concurrent_puts_stay_within_the_quota` is the overlapping-put regression: sixteen puts into a five-piece quota admit five pieces, refuse the rest with `disk quota`, and leave `UsedBytes()` equal to the files on disk. The other overlapping store cases in the same file cover one piece stored once, recount beside puts, one piece deleted once, and removal beside puts. They do not replace the existing store tests.

## Checksums

```
e49d2217dea124bc95141281b23a9e00e1995ab2e222ef8bc498d5a912772e45  src/modelnet/store.cpp
5b4d4102eb113134a1bd556490dc3f928eb92313ed026e0ca08dd6660b0cfaa0  src/modelnet/store.h
d066f8b543f1ed0f72812d9d45f76ffae600a1719f6da8ea3be5ba171439e09c  src/test/modelnet_gap_store_tests.cpp
```
