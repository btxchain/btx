# SwapNet bounded retention and source fairness

## Status and source basis

This implementation is based on PR #990 at
`7bb07f2c99bdb4e1dd5dc125343bb1c4ab9ce06a` (`release-0.34.18`).
It is an integration candidate. The evidence below concerns isolated Python
application and production SQLite tests, with Ed25519 or HMAC test identities.
It is not evidence of native P2MR verification, an embedded-host rebuild,
funded-chain qualification, mainnet operation, or deployment.

The principal upstream sources were:

- [PR #1392](https://github.com/btxchain/btx/pull/1392), head
  `424735fe840261a563eabfc7e7d891548f5f4547`: expired directory/reference rows.
- [PR #1299](https://github.com/btxchain/btx/pull/1299): source shares and eviction
  in the provider catalog, including its published limitations.
- [PR #1316](https://github.com/btxchain/btx/pull/1316): disconnected peer-group
  cache entries. Its fix and expanded tests are already in the selected base;
  no duplicate application of that patch is necessary.
- [PR #990](https://github.com/btxchain/btx/pull/990): the actual source base,
  rather than the state implied by whether an upstream pull request is open.

The provider tests beginning with the twelve upstream cases are adapted from
repch1c's #1299 contribution. Additional cases and the directory implementation
are independently developed here. The original #1392 report is correct: the
base has no deletion path for `sn_directory_rows`, and startup materializes
the entire historical table before checking envelope lifetimes.

## What is changed

### Directory and reference persistence

Both `swdir` and `swref` now use the same retention policy:

1. Accepting a signed envelope records a high sequence watermark through at
   least **admission time plus 600 seconds**. The watermark never shortens an
   existing later horizon.
2. The signed envelope retains its original `expires_at`. Discovery, contact
   display, pair voting and relay never extend that advertised lifetime.
3. `sn_directory_rows.expires` stores the **replay horizon**, which can be
   later than the signed envelope's expiry.
4. Disk cleanup begins only when the stored replay horizon is **strictly less
   than now minus 600 seconds**. This retains the extra conservative grace
   used by the #1392 proposal.
5. Cleanup removes at most **256 rows per book per transaction call**. It runs
   at application startup, on each market tick, and for the corresponding book
   on an accepted update. Accepted updates therefore pay down old backlog even
   when normal ticks are delayed.
6. The index on `(book, expires, rkey)` supports bounded candidate selection.
   Startup selects only still-relevant replay metadata, with a limit of
   `MAX_WATERMARKS + 1`, and refuses an oversized live restore instead of
   silently dropping replay barriers. One envelope is decoded at a time;
   signature blobs are not accumulated for the whole historical table.

A row's removal cannot authorize an old live envelope: the replay horizon is
long enough that every earlier, already-issued envelope has expired before
that horizon ends. The extra disk grace is additional conservatism, not the
mechanism on which that proof depends.

This is stronger than deleting at signed expiry plus 600 seconds without
changing memory state. The old memory watermark expired with the *newest*
record, which is not necessarily the longest-lived record. A concrete
counterexample is sequence 1 with a 600-second lifetime followed by sequence 2
with a one-second lifetime. After sequence 2 expires and the book prunes, the
base admits sequence 1 again while it is still valid. The revised horizon
prevents that rollback in memory and after restart.

The existing 8,192-watermark bound remains per book. A fresh identity is
refused when this bound is occupied by still-relevant watermarks. Existing
identities can submit higher sequences without consuming a new watermark
slot, including an evicted reference whose record key is a tuple and whose
watermark key is a canonical string. That tuple/string distinction previously
caused otherwise valid reference updates to fail at watermark capacity.

### Upgrade migration

Old databases use `sn_directory_rows.expires` for signed expiry, not the new
replay horizon. Simply filtering them with `expires > now` would lose an
already-expired newer revision needed to reject an older still-live envelope.

The first load of each book now performs an explicit, transactional migration:

- `directory_retention_format` and `reference_retention_format` are recorded
  as version `2` in `sn_settings`.
- Candidate legacy rows have old expiry greater than `now - 600`.
- Their stored expiry is advanced once by 600 seconds.
- Legacy watermark blobs are converted in the same transaction. An integer
  legacy watermark receives one bounded 600-second migration lifetime.
- Candidate metadata and the union with legacy blob keys must fit the
  8,192-watermark bound. The migration refuses a partial conversion.
- Converted horizons and the format marker commit atomically. Restarts cannot
  keep renewing those horizons.

Restoration still verifies any envelope to be made discoverable. An expired
signed envelope is reduced to its necessary watermark; it is never restored
as a live contact or rate vote. Legacy blobs are removed after their state has
been transferred to rows, so their old integer form cannot renew on each boot.

The upgrade tests construct the actual old layout: sequence 2, signed expiry
`t+1`, no retention marker, and an earlier sequence 1 envelope valid until
`t+600`. Upgrading at `t+2` preserves sequence 2's tombstone through
`t+601` and rejects sequence 1 on repeated restarts.

Creating the new index must examine an old table once. Its initial creation
is not a constant-time migration, and the tests do not establish a maximum
wall-clock time for a multi-gigabyte production database. The runtime cleanup
batches and subsequent indexed restore are bounded. A large historical
backlog drains over successive calls rather than disappearing in one
unbounded deletion transaction.

### Source transfers and local records

A source quota must also be checked when a higher signed revision changes
the source holding an existing identity. Previously `make_room` returned
immediately for an existing record. With a two-record source cap, two records
from source A and two from B could all end up charged to B after revisions
arrived through B.

The directory and reference books now check the destination source's share
before replacing a row. A denied move leaves the old record and watermark
intact. Same-source revisions remain admissible at the share limit. Once
capacity becomes available, a valid higher revision can move to the new
source, and restart retains that attribution. A relayed signed revision of an
already-local record preserves its local reservation; the network cannot
demote the owner's pinned entry. Promotion into a local reservation also
checks the local capacity.

This changes cache accounting only. It does not change a signature, identity,
wire schema, endpoint validation rule, contact dial policy, executable quote,
agreement, wallet spend, or consensus rule.

### Relay and disconnected-peer state

The old `_flush_directory_relays` can add as many as sixteen cooldown keys in
one flush but removes only one key when over its stated 4,096 limit. Repeated
batches therefore defeat that limit. The corrected code removes all excess
keys in a deterministic order and drops cooldown entries after their
30-second usefulness window. An updated record is still delayed until its
existing cooldown ends; expiry cleanup does not grant an early repeat relay.

Per-peer directory pull counters are removed on disconnect. The existing
#1316 group-cache cleanup is retained. Disconnecting a peer does not remove a
stable source's verification budget, persistent source accounting or replay
watermark.

## Provider catalog follow-up to #1299

The provider catalog is another independently demonstrated discovery
starvation case. Its original global capacity accepts the first 2,048 signed
identities and then refuses every new provider, including the node's own
first advertisement. Free provider identities make a per-identity limit
insufficient.

The integrated provider changes add:

- A persisted `provider_sources` table, with native peer-group attribution
  passed from `MarketApplication` through the base application.
- Remote live-record and watermark shares of 512 and 2,048 per source.
- Eviction of the earliest-expiring remote record in a most crowded source
  when global remote live capacity is full. Its replay watermark and source
  ownership survive eviction.
- A durable source assignment for higher revisions while their replay row
  survives. A new carrier cannot let the original source exceed its share.
- A finite owner reserve: at most 16 live local providers and 64 local replay
  rows, separate from the 2,048 remote providers and 8,192 remote replay rows.
- Authenticated local publication can promote an existing identity into
  that owner reserve. A remote source string spelling `local` is normalized
  to `unattributed`; no wire field grants local status.
- Existing identities can revise within a full reserve because quota counts
  exclude the identity being updated.
- Missing legacy source rows count as `unattributed`. Assigning a first
  source to a legacy active row must pass that source's quotas even though
  the provider key already exists.
- Expired replay/source rows are deleted together in indexed batches of 256,
  preserving the original maximum-lifetime grace. Live provider rows remain
  bounded and expired advertisements leave the active catalog.

The finite local reserve and the legacy accounting checks deliberately
strengthen the #1299 proposal. Its unbounded `local=True` exemption could
grow local state without limit. Its checks only for a new provider key or
new sequence row could also miss pressure when legacy rows were first
attributed.

The public-offer hunk from #1299 is **not** copied into this workstream.
The combined package separately evaluates the newer #1372 offer-source
policy. Directory cache ownership, provider replay ownership and public-offer
ownership must each follow the selected implementation's explicit rules;
they should not be overwritten by an older overlapping patch.

### Capacity and retention table

| State | Bound or retirement rule |
|---|---|
| Directory live records | 2,048; 512 per remote source; one local record |
| Reference live records | 2,048; 512 per remote source; eight local records; eight references per identity |
| Directory/reference replay state | 8,192 watermarks per book; live watermarks are never evicted for space |
| Directory signature admission budget | Existing shared 512 per minute, 128 per source per minute and burst limits remain |
| Directory/reference disk cleanup | 256 expired rows per book per call; replay horizon plus 600-second grace |
| Directory restore | At most 8,193 candidate metadata rows; over 8,192 fails closed |
| Pending directory relays | Existing 2,048 limit |
| Relay cooldowns | At most 4,096; useless after 30 seconds |
| Remote provider records | 2,048 global; 512 per source |
| Remote provider replay rows | 8,192 global; 2,048 per source |
| Local provider records/replay rows | Separate finite reserves of 16 and 64 |
| Provider replay cleanup | 256 expired replay rows per admission; matching source rows retire atomically |

Time-based retention bounds ongoing growth on a fresh database under the
existing admission budgets. A pre-existing disk backlog remains additional
state until incremental cleanup reaches it. SQLite can reuse deleted pages;
`DELETE` does not promise immediate reduction in the database file's byte
size. This code does not run automatic `VACUUM`, change financial-journal
retention, delete active swaps, or rewrite audit history.

Four independent provider source groups can still fill the remote replay
ceiling. At that point new remote identities fail closed until safe expiry,
while existing identities and the bounded owner reserve remain usable.
Dropping live anti-replay state to admit another Sybil would weaken safety.
The tests expressly preserve this tradeoff. This work does not claim a
complete solution to Sybil resistance, a signature-verification CPU budget
for every provider message, or an arbitrarily incorrect system clock.

## Validation

The targeted commands are:

```sh
PYTHONPATH=contrib/swapnet python3 -m pytest -q \
  contrib/swapnet/tests/test_directory_row_retention.py \
  contrib/swapnet/tests/test_directory_reference.py \
  contrib/swapnet/tests/test_peer_group_cache_bounds.py \
  contrib/swapnet/tests/test_market_pair_reference.py \
  contrib/swapnet/tests/test_market_application.py

PYTHONPATH=contrib/swapnet python3 -m pytest -q \
  contrib/swapnet/tests/test_provider_catalog_source_bounds.py \
  contrib/swapnet/tests/test_service.py \
  contrib/swapnet/tests/test_market_application.py
```

The directory selection passes **59 tests**, including 23 new retention,
migration, churn, replay, source-transfer, local-pin and restart cases.
The provider selection passes **42 tests**, including the twelve adapted
upstream cases and six additional bound/migration/restart cases.
These selections overlap in the market application tests; their counts
must not be added as if they were distinct cases.

Five selected directory regressions were also run against the unmodified
pinned base in an isolated source extraction. All five failed as expected:

- Directory historical-row growth.
- Reference historical-row growth.
- Directory rollback to an older long-lived sequence.
- Reference rollback to an older long-lived sequence.
- Batched relay growth beyond 4,096 keys.

The tests use production `Store`, `Journal`, `Application.on_message`,
`tick`, catalog and SQLite paths. Their fake identities and local fixtures
are explicitly test-only. Query-plan checks verify the retention indexes.
Tests cover exact grace boundaries, bounded backlog drainage, no historical
envelope decoding on restore, refuse-on-overflow restoration, local sequence
counter continuity, and preservation of stored financial operation bytes.
No chain funding or external network is needed for these cases.

The complete package's verification report records any broader suite and
native-build results separately. Rebuilding the native embedded Python
payload and checking the supported native environments remain necessary
integration gates.

## Merge recommendation

Integrate the audited implementation against the pinned #990 source as one
coherent change set. The #1392 retention fix is necessary, but its unbounded
single deletion and full-table startup read should not be the final
long-running-node behavior. Include the replay-horizon and migration
corrections together; applying the new restore predicate without migrating
legacy expiry semantics creates an upgrade replay gap.

Adopt the provider portion of #1299 with the finite local reserve and legacy
source-pressure corrections. Retain the existing #1316 fix and its durable
fairness tests. Do not apply #1299's older overlapping public-offer hunk over
the combined package's selected offer policy.

The merge decision remains conditional on the combined package's complete
test matrix and native-host integration checks. None of these local results
is a production-qualification declaration.
