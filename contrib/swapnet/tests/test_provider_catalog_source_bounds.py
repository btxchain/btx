"""A flood of signed provider records from one peer group cannot fill the
provider catalog or its watermarks for everyone else, and it cannot stop the
node's own advertisement.

Production SQLite store; HMAC test identities as in test_service.py.
"""
import pytest

from conftest import NOW, NET
from test_service import ad, verify
from swapnet.discovery import (Catalog, MAX_PROVIDERS, MAX_PROVIDERS_PER_SOURCE,
                               MAX_SEQUENCES_PER_SOURCE)
from swapnet.errors import SwapError
import test_public_offer_source_bounds as offers


def fill(catalog, sizes, now, ttl=600):
    for group, count in sizes.items():
        for n in range(count):
            assert catalog.ingest(ad(f'{group}-{n}', 1, now, ttl), now, source=group) == f'{group}-{n}'


def group_counts(store):
    return dict(store.db.execute(
        'SELECT s.source,count(*) FROM providers p JOIN provider_sources s ON s.identity=p.identity '
        'GROUP BY s.source').fetchall())


def test_one_group_keeps_to_its_catalog_share(store):
    c = Catalog(store, NET, verify)
    fill(c, {'flood': MAX_PROVIDERS_PER_SOURCE}, NOW)
    with pytest.raises(SwapError, match='SOURCE_LIMIT'):
        c.ingest(ad('flood-more', 1, NOW, 600), NOW, source='flood')
    assert c.ingest(ad('honest', 1, NOW, 600), NOW, source='other') == 'honest'


def test_a_full_catalog_drops_the_first_expiring_record_of_the_crowded_group(store):
    c = Catalog(store, NET, verify)
    fill(c, {'a': MAX_PROVIDERS_PER_SOURCE - 1, 'b': MAX_PROVIDERS_PER_SOURCE,
             'c': MAX_PROVIDERS_PER_SOURCE, 'd': MAX_PROVIDERS_PER_SOURCE}, NOW)
    assert c.ingest(ad('a-soon', 1, NOW, 100), NOW, source='a') == 'a-soon'
    assert store.db.execute('SELECT count(*) FROM providers').fetchone() == (MAX_PROVIDERS,)
    # The node's own first advertisement is admitted on top of a full catalog.
    assert c.ingest(ad('this-node', 1, NOW + 1, 600), NOW + 1, local=True) == 'this-node'
    assert c.ingest(ad('honest', 1, NOW + 1, 600), NOW + 1, source='e') == 'honest'
    assert store.db.execute("SELECT count(*) FROM providers WHERE identity='a-soon'").fetchone() == (0,)
    assert store.db.execute("SELECT count(*) FROM providers WHERE identity='this-node'").fetchone() == (1,)
    assert group_counts(store) == {'a': 511, 'b': 512, 'c': 512, 'd': 512, 'e': 1, 'local': 1}


def test_an_equal_largest_group_still_gets_a_place_as_in_the_directory(store):
    c = Catalog(store, NET, verify)
    fill(c, {'a': 409, 'b': 409, 'c': 409, 'd': 409, 'e': 412}, NOW)
    assert c.ingest(ad('e-more', 1, NOW + 1, 600), NOW + 1, source='e') == 'e-more'
    assert group_counts(store) == {'a': 409, 'b': 409, 'c': 409, 'd': 409, 'e': 412}


def test_one_group_with_short_records_keeps_to_its_watermark_share(store):
    c = Catalog(store, NET, verify)
    refused = 0
    for n in range(MAX_SEQUENCES_PER_SOURCE + 100):
        now = NOW + n // 8
        try:
            c.ingest(ad(f'short-{n}', 1, now, 1), now, source='flood')
        except SwapError as error:
            assert error.code == 'SOURCE_LIMIT'
            refused += 1
    assert refused == 100
    now = NOW + (MAX_SEQUENCES_PER_SOURCE + 100) // 8
    assert c.ingest(ad('honest', 1, now, 600), now, source='other') == 'honest'
    assert c.ingest(ad('this-node', 1, now, 600), now, local=True) == 'this-node'


def test_a_dropped_provider_returns_with_its_next_advertisement(store):
    c = Catalog(store, NET, verify)
    fill(c, {'a': 512, 'b': 512, 'c': 512, 'd': 512}, NOW)
    assert c.ingest(ad('honest', 1, NOW + 1, 600), NOW + 1, source='e') == 'honest'
    assert store.db.execute("SELECT identity FROM providers WHERE identity='a-0'").fetchone() is None
    with pytest.raises(SwapError, match='REPLAY'):
        c.ingest(ad('a-0', 1, NOW, 600), NOW + 2, source='f')
    assert c.ingest(ad('a-0', 2, NOW + 300, 600), NOW + 300, source='f') == 'a-0'
    # It still counts against the group that first delivered it.
    assert store.db.execute("SELECT source FROM provider_sources WHERE identity='a-0'").fetchone() == ('a',)


def test_a_second_group_cannot_carry_records_past_the_first_groups_share(store):
    c = Catalog(store, NET, verify)
    for n in range(MAX_SEQUENCES_PER_SOURCE):           # 256 per second, each lives one second
        c.ingest(ad(f'short-{n}', 1, NOW + n // 256, 1), NOW + n // 256, source='a')
    later = NOW + MAX_SEQUENCES_PER_SOURCE // 256 + 1
    admitted = 0
    for n in range(MAX_SEQUENCES_PER_SOURCE):
        try:
            c.ingest(ad(f'short-{n}', 2, later, 600), later, source='f')
            admitted += 1
        except SwapError as error:
            assert error.code == 'SOURCE_LIMIT'
    assert admitted == MAX_PROVIDERS_PER_SOURCE
    assert group_counts(store) == {'a': MAX_PROVIDERS_PER_SOURCE}


def test_the_own_identity_moves_to_the_local_share(store):
    c = Catalog(store, NET, verify)
    c.ingest(ad('this-node', 1, NOW, 600), NOW, source='a')
    c.ingest(ad('this-node', 2, NOW + 1, 600), NOW + 1, local=True)
    assert store.db.execute("SELECT source FROM provider_sources WHERE identity='this-node'").fetchone() == ('local',)
    fill(c, {'a': 512, 'b': 512, 'c': 512, 'd': 511}, NOW + 2)
    assert c.ingest(ad('honest', 1, NOW + 3, 600), NOW + 3, source='e') == 'honest'
    assert store.db.execute("SELECT count(*) FROM providers WHERE identity='this-node'").fetchone() == (1,)


def test_a_row_from_before_groups_gets_one_with_its_next_advertisement(store):
    c = Catalog(store, NET, verify)
    c.ingest(ad('old', 1, NOW, 600), NOW, source='a')
    store.db.execute('DELETE FROM provider_sources')            # as stored by an older build
    c.ingest(ad('old', 2, NOW + 300, 600), NOW + 300, source='b')
    assert store.db.execute("SELECT source FROM provider_sources WHERE identity='old'").fetchone() == ('b',)


def test_four_groups_together_still_reach_the_global_watermark_limit(store):
    # Watermarks are never dropped early; the per-group share stops one group,
    # not four. This documents the remaining limit.
    c = Catalog(store, NET, verify)
    for i, g in enumerate('abcd'):
        for n in range(MAX_SEQUENCES_PER_SOURCE):
            now = NOW + (i * MAX_SEQUENCES_PER_SOURCE + n) // 256
            c.ingest(ad(f'{g}-short-{n}', 1, now, 1), now, source=g)
    later = NOW + 4 * MAX_SEQUENCES_PER_SOURCE // 256 + 1
    with pytest.raises(SwapError, match='IDENTITY_LIMIT'):
        c.ingest(ad('honest', 1, later, 600), later, source='e')
    assert c.ingest(ad('this-node', 1, later, 600), later, local=True) == 'this-node'


def test_a_remote_peer_cannot_claim_the_local_share(store):
    c = Catalog(store, NET, verify)
    c.ingest(ad('pretender', 1, NOW, 600), NOW, source='local')
    assert store.db.execute("SELECT source FROM provider_sources WHERE identity='pretender'").fetchone() == ('unattributed',)


def test_group_rows_leave_with_their_watermark(store):
    c = Catalog(store, NET, verify)
    c.ingest(ad('gone', 1, NOW, 600), NOW, source='g')
    c.ingest(ad('later', 1, NOW + 1300, 600), NOW + 1300, source='h')
    assert store.db.execute('SELECT identity FROM provider_sources ORDER BY identity').fetchall() == [('later',)]


def test_forwarded_and_own_provider_records_carry_their_group():
    pair = offers.Groups()
    pair.setUp()
    try:
        maker, taker = pair.apps
        own = maker.store.db.execute("SELECT source FROM provider_sources WHERE identity='node0'").fetchone()
        remote = taker.store.db.execute("SELECT source FROM provider_sources WHERE identity='node0'").fetchone()
        assert own == ('local',) and remote == ('net-0',)
    finally:
        pair.tearDown()


def test_local_reserve_is_finite_for_live_records_and_rotating_keys(store, monkeypatch):
    import swapnet.discovery as discovery
    monkeypatch.setattr(discovery, 'MAX_PROVIDERS', 2)
    monkeypatch.setattr(discovery, 'MAX_PROVIDERS_PER_SOURCE', 2)
    monkeypatch.setattr(discovery, 'MAX_LOCAL_PROVIDERS', 2)
    monkeypatch.setattr(discovery, 'MAX_LOCAL_SEQUENCES', 3)
    c = Catalog(store, NET, verify)
    fill(c, {'remote': 2}, NOW)
    for name in ('local-0', 'local-1'):
        c.ingest(ad(name, 1, NOW, 1), NOW, local=True)
    with pytest.raises(SwapError, match='LOCAL_SOURCE_LIMIT'):
        c.ingest(ad('local-2', 1, NOW, 1), NOW, local=True)
    c.ingest(ad('local-2', 1, NOW+2, 1), NOW+2, local=True)
    with pytest.raises(SwapError, match='LOCAL_SOURCE_LIMIT'):
        c.ingest(ad('local-3', 1, NOW+4, 1), NOW+4, local=True)
    # Existing owner keys can revise at the watermark ceiling without taking
    # another slot; remote churn cannot evict the reserved local record.
    c.ingest(ad('local-0', 2, NOW+4), NOW+4, local=True)
    c.ingest(ad('new-remote', 1, NOW+4), NOW+4, source='other')
    assert group_counts(store)['local'] == 1
    assert store.db.execute('SELECT count(*) FROM peer_sequences').fetchone()[0] == 6
    assert store.db.execute('SELECT count(*) FROM providers').fetchone()[0] == 3
    with pytest.raises(SwapError, match='REPLAY'):
        c.ingest(ad('local-0', 1, NOW), NOW+4, source='other')


def test_legacy_live_rows_cannot_bypass_share_when_first_attributed(store, monkeypatch):
    import swapnet.discovery as discovery
    from swapnet.canonical import dumps
    monkeypatch.setattr(discovery, 'MAX_PROVIDERS_PER_SOURCE', 2)
    c = Catalog(store, NET, verify)
    # A pre-source-table database already holds these live records.
    with store.transaction() as db:
        for n in range(4):
            identity = f'legacy-{n}'
            db.execute('INSERT INTO peer_sequences VALUES(?,1)', (identity,))
            db.execute('INSERT INTO peer_sequence_expiry VALUES(?,?)', (identity, NOW+600))
            db.execute('INSERT INTO providers VALUES(?,?,?)', (identity, NOW+600, dumps(ad(identity, 1, NOW))))
    for n in range(2):
        c.ingest(ad(f'legacy-{n}', 2, NOW+1), NOW+1, source='new-source')
    with pytest.raises(SwapError, match='SOURCE_LIMIT'):
        c.ingest(ad('legacy-2', 2, NOW+1), NOW+1, source='new-source')
    assert store.db.execute("SELECT count(*) FROM provider_sources WHERE source='new-source'").fetchone()[0] == 2
    assert store.db.execute("SELECT sequence FROM peer_sequences WHERE identity='legacy-2'").fetchone()[0] == 1
    # A different first source still has its own fair share.
    c.ingest(ad('legacy-2', 2, NOW+1), NOW+1, source='another-source')


def test_unattributed_legacy_watermarks_count_toward_their_share(store, monkeypatch):
    import swapnet.discovery as discovery
    monkeypatch.setattr(discovery, 'MAX_SEQUENCES_PER_SOURCE', 3)
    c = Catalog(store, NET, verify)
    with store.transaction() as db:
        for n in range(3):
            identity = f'legacy-mark-{n}'
            db.execute('INSERT INTO peer_sequences VALUES(?,1)', (identity,))
            db.execute('INSERT INTO peer_sequence_expiry VALUES(?,?)', (identity, NOW+600))
    with pytest.raises(SwapError, match='SOURCE_LIMIT'):
        c.ingest(ad('unknown-source', 1, NOW), NOW)
    assert c.ingest(ad('new-source', 1, NOW), NOW, source='identified-group') == 'new-source'


def test_sequence_cleanup_is_batched_and_removes_matching_source_records(store):
    from swapnet.discovery import SEQUENCE_GC_BATCH
    c = Catalog(store, NET, verify)
    n = 3 * SEQUENCE_GC_BATCH + 7
    with store.transaction() as db:
        db.executemany('INSERT INTO peer_sequences VALUES(?,1)', [(f'old-{i}',) for i in range(n)])
        db.executemany('INSERT INTO peer_sequence_expiry VALUES(?,?)',
                       [(f'old-{i}', NOW-601) for i in range(n)])
        db.executemany('INSERT INTO provider_sources VALUES(?,?)', [(f'old-{i}', 'old-source') for i in range(n)])
    c.ingest(ad('live', 1, NOW), NOW, source='new-source')
    for table in ('peer_sequences', 'peer_sequence_expiry', 'provider_sources'):
        assert store.db.execute(f'SELECT count(*) FROM {table}').fetchone()[0] == n-SEQUENCE_GC_BATCH+1
    plan = ' '.join(row[3] for row in store.db.execute(
        'EXPLAIN QUERY PLAN SELECT identity FROM peer_sequence_expiry WHERE expires<? ORDER BY expires,identity LIMIT ?',
        (NOW, SEQUENCE_GC_BATCH)))
    assert 'provider_sequence_expiry' in plan
    for sequence in range(2, 5):
        c.ingest(ad('live', sequence, NOW), NOW, source='new-source')
    for table in ('peer_sequences', 'peer_sequence_expiry', 'provider_sources'):
        assert store.db.execute(f'SELECT identity FROM {table}').fetchall() == [('live',)]


def test_source_ownership_and_evicted_replay_barrier_survive_reopen(tmp_path, monkeypatch):
    import swapnet.discovery as discovery
    from swapnet.store import Store
    monkeypatch.setattr(discovery, 'MAX_PROVIDERS', 2)
    monkeypatch.setattr(discovery, 'MAX_PROVIDERS_PER_SOURCE', 2)
    store = Store(tmp_path/'state.sqlite')
    try:
        c = Catalog(store, NET, verify)
        c.ingest(ad('soon', 1, NOW, 100), NOW, source='a')
        c.ingest(ad('later', 1, NOW, 600), NOW, source='a')
        c.ingest(ad('newcomer', 1, NOW), NOW, source='b')
        assert store.db.execute("SELECT 1 FROM providers WHERE identity='soon'").fetchone() is None
    finally:
        store.close()
    store = Store(tmp_path/'state.sqlite')
    try:
        c = Catalog(store, NET, verify)
        with pytest.raises(SwapError, match='REPLAY'):
            c.ingest(ad('soon', 1, NOW, 100), NOW+1, source='c')
        c.ingest(ad('soon', 2, NOW+1), NOW+1, source='c')
        assert store.db.execute("SELECT source FROM provider_sources WHERE identity='soon'").fetchone() == ('a',)
        assert store.db.execute('SELECT count(*) FROM providers').fetchone()[0] == 2
    finally:
        store.close()


def test_remote_source_spelling_cannot_claim_an_owner_reserve(store, monkeypatch):
    import swapnet.discovery as discovery
    monkeypatch.setattr(discovery, 'MAX_PROVIDERS', 1)
    monkeypatch.setattr(discovery, 'MAX_SEQUENCES_PER_SOURCE', 4)
    c = Catalog(store, NET, verify)
    c.ingest(ad('local-owner', 1, NOW), NOW, local=True)
    for n in range(4):
        c.ingest(ad(f'remote-{n}', 1, NOW+n*2, 1), NOW+n*2, source='local')
    with pytest.raises(SwapError, match='SOURCE_LIMIT'):
        c.ingest(ad('remote-overflow', 1, NOW+8, 1), NOW+8, source='local')
    assert store.db.execute("SELECT identity FROM provider_sources WHERE source='local'").fetchall() == [('local-owner',)]
