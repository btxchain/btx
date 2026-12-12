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
