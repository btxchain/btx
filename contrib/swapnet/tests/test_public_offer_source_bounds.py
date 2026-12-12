"""A flood of public offers from one peer group cannot fill the catalog or the
replay ledger for everyone else, and it cannot stop the node's own offers.

Production SQLite store; Ed25519 test identities as in test_public_market.py.
"""
import secrets

import pytest

import test_market_application as market
import test_public_market as base
from swapnet.errors import SwapError
from swapnet.public_market import (MAX_IDENTITIES_PER_SOURCE, MAX_OFFERS, MAX_OFFERS_PER_SOURCE,
                                   MAX_PER_PROVIDER, signing_message)


def offer(ident, now, sequence, ttl):
    body = {'version': 1, 'network': base.NETWORK, 'provider': ident.address(),
            'offer_id': secrets.token_hex(32), 'sequence': sequence, 'issued_at': now,
            'expires_at': now + ttl, 'kind': 'indicative', 'sell_asset': base.BTX, 'buy_asset': base.BTC,
            'tiers': [{'sell_atoms': '100', 'buy_atoms': '200', 'maker_fee_atoms': '1',
                       'max_receive_network_fee_atoms': '2', 'slots': 1}], 'withdrawn': False}
    return {'body': body, 'signature': ident.sign(signing_message(body))}


@pytest.fixture
def book():
    test = base.MarketTest()
    test.setUp()
    try:
        yield test
    finally:
        test.tearDown()


def flood(test, source, identities, per_identity, now, ttl, prefix):
    accepted = 0
    for n in range(identities):
        ident = base.Identity(f'{prefix}{n}')
        for sequence in range(1, per_identity + 1):
            try:
                accepted += test.book.ingest(offer(ident, now, sequence, ttl), now, source=source)
            except SwapError as error:
                assert error.code == 'OFFER_SOURCE_LIMIT'
    return accepted


def test_one_source_with_short_offers_keeps_to_its_ledger_share(book):
    attacker = base.Identity('short-lived')
    refused = 0
    sequence = 0
    for second in range(2 * MAX_IDENTITIES_PER_SOURCE // MAX_PER_PROVIDER):
        now = base.NOW + second
        for _ in range(MAX_PER_PROVIDER):
            sequence += 1
            try:
                book.book.ingest(offer(attacker, now, sequence, 1), now, source='flood-group')
            except SwapError as error:
                assert error.code == 'OFFER_SOURCE_LIMIT'
                refused += 1
    now = base.NOW + 2 * MAX_IDENTITIES_PER_SOURCE // MAX_PER_PROVIDER
    rows = book.store.db.execute('SELECT count(*) FROM sn_public_sequences').fetchone()[0]
    assert rows == MAX_IDENTITIES_PER_SOURCE and refused == MAX_IDENTITIES_PER_SOURCE
    assert book.book.ingest(offer(base.Identity('honest'), now, 1, 300), now, source='other-group')
    assert book.book.publish(book.policy, ['100'], 'indicative', 1, 120, '1000', now)['body']['offer_id']


def test_one_source_keeps_to_its_catalog_share(book):
    accepted = flood(book, 'flood-group', MAX_OFFERS // MAX_PER_PROVIDER, MAX_PER_PROVIDER, base.NOW, 300, 'sybil')
    assert accepted == MAX_OFFERS_PER_SOURCE
    assert book.book.ingest(offer(base.Identity('honest'), base.NOW + 1, 1, 300), base.NOW + 1, source='other-group')


def test_full_catalog_evicts_from_the_most_crowded_source_not_local_offers(book):
    groups = MAX_OFFERS // MAX_OFFERS_PER_SOURCE
    for g in range(groups):
        assert flood(book, f'group{g}', MAX_OFFERS_PER_SOURCE // MAX_PER_PROVIDER, MAX_PER_PROVIDER,
                     base.NOW, 300, f'g{g}-') == MAX_OFFERS_PER_SOURCE
    db = book.store.db
    assert db.execute('SELECT count(*) FROM sn_public_offers').fetchone()[0] == MAX_OFFERS
    own = book.book.publish(book.policy, ['100'], 'indicative', 1, 120, '1000', base.NOW + 1)
    assert db.execute('SELECT local FROM sn_public_offers WHERE offer_id=?', (own['body']['offer_id'],)).fetchone() == (1,)
    honest = offer(base.Identity('honest'), base.NOW + 1, 1, 300)
    assert book.book.ingest(honest, base.NOW + 1, source='fresh-group')
    assert db.execute('SELECT count(*) FROM sn_public_offers WHERE offer_id=?', (honest['body']['offer_id'],)).fetchone() == (1,)
    assert db.execute('SELECT count(*) FROM sn_public_offers WHERE local=1').fetchone() == (1,)
    by_group = dict(db.execute('SELECT s.source,count(*) FROM sn_public_offers o JOIN sn_public_sources s '
                               'ON s.provider=o.provider AND s.offer_id=o.offer_id GROUP BY s.source').fetchall())
    assert sorted(by_group.values()) == [1, 1, MAX_OFFERS_PER_SOURCE - 1, MAX_OFFERS_PER_SOURCE,
                                         MAX_OFFERS_PER_SOURCE, MAX_OFFERS_PER_SOURCE]


def test_a_source_at_the_largest_share_is_refused_rather_than_evicting_its_peers(book):
    groups = MAX_OFFERS // MAX_OFFERS_PER_SOURCE
    for g in range(groups):
        flood(book, f'group{g}', MAX_OFFERS_PER_SOURCE // MAX_PER_PROVIDER, MAX_PER_PROVIDER, base.NOW, 300, f'g{g}-')
    with pytest.raises(SwapError, match='OFFER_SOURCE_LIMIT'):
        book.book.ingest(offer(base.Identity('more'), base.NOW + 1, 1, 300), base.NOW + 1, source='group0')


def test_revision_and_expiry_keep_the_source_row_in_step(book):
    ident = base.Identity('reviser')
    first = offer(ident, base.NOW, 1, 300)
    assert book.book.ingest(first, base.NOW, source='g')
    revised = {'body': dict(first['body'], sequence=2, withdrawn=True), 'signature': ''}
    revised['signature'] = ident.sign(signing_message(revised['body']))
    assert book.book.ingest(revised, base.NOW + 1, source='h')
    db = book.store.db
    assert db.execute('SELECT source FROM sn_public_sources').fetchall() == [('g',)]
    book.book.close_expired(base.NOW + 300 + 300 + 1)
    assert db.execute('SELECT count(*) FROM sn_public_sources').fetchone() == (0,)


def revise(ident, envelope, now, ttl):
    body = dict(envelope['body'], sequence=envelope['body']['sequence'] + 1000, issued_at=now,
                expires_at=now + ttl)
    return {'body': body, 'signature': ident.sign(signing_message(body))}


def short_offers(book, group, count, now, prefix):
    """count one-second offers from group, MAX_PER_PROVIDER per identity."""
    sent = []
    carriers = [base.Identity(f'{prefix}-{k}') for k in range(-(-count // MAX_PER_PROVIDER))]
    for n in range(count):
        ident = carriers[n // MAX_PER_PROVIDER]
        envelope = offer(ident, now, n % MAX_PER_PROVIDER + 1, 1)
        assert book.book.ingest(envelope, now, source=group)
        sent.append((ident, envelope))
    return sent


def send_revisions(book, sent, now, group):
    admitted = 0
    for ident, envelope in sent:
        try:
            admitted += book.book.ingest(revise(ident, envelope, now, 300), now, source=group)
        except SwapError as error:
            assert error.code in ('OFFER_SOURCE_LIMIT', 'PROVIDER_OFFER_LIMIT')
    return admitted


def test_a_second_group_cannot_carry_dropped_offers_past_its_own_share(book):
    # Group a leaves 2,048 replay rows from one-second offers. Group f then
    # sends a later revision of each; they come back under f's share only.
    sent = []
    for start in range(0, MAX_IDENTITIES_PER_SOURCE, 256):
        sent += short_offers(book, 'a', 256, base.NOW + start // 256, f'carrier{start}')
    later = base.NOW + MAX_IDENTITIES_PER_SOURCE // 256 + 1
    assert send_revisions(book, sent, later, 'f') == MAX_OFFERS_PER_SOURCE
    assert group_counts(book.store.db) == {'f': MAX_OFFERS_PER_SOURCE}


def test_a_full_first_group_does_not_block_revisions_from_another_group(book):
    # Group a first delivers 512 offers that drop out, then fills its share
    # again. Later revisions of the dropped offers from group f still count
    # against f, not against the group that delivered them first.
    sent = short_offers(book, 'a', MAX_OFFERS_PER_SOURCE, base.NOW, 'early')
    fill(book, {'a': MAX_OFFERS_PER_SOURCE}, base.NOW + 2)
    assert group_counts(book.store.db) == {'a': MAX_OFFERS_PER_SOURCE}
    assert send_revisions(book, sent, base.NOW + 3, 'f') == MAX_OFFERS_PER_SOURCE
    assert group_counts(book.store.db) == {'a': MAX_OFFERS_PER_SOURCE, 'f': MAX_OFFERS_PER_SOURCE}


def test_a_group_with_a_full_replay_share_still_revises_its_own_dropped_offers(book):
    # The replay rows stay with group a, so its later revisions need no room.
    sent = []
    for start in range(0, MAX_IDENTITIES_PER_SOURCE, 256):
        sent += short_offers(book, 'a', 256, base.NOW + start // 256, f'own{start}')
    later = base.NOW + MAX_IDENTITIES_PER_SOURCE // 256 + 1
    assert send_revisions(book, sent, later, 'a') == MAX_OFFERS_PER_SOURCE
    assert group_counts(book.store.db) == {'a': MAX_OFFERS_PER_SOURCE}


def test_two_groups_cannot_pass_replay_rows_between_them_past_a_share(book):
    # Group a fills its replay share with one-second offers, and group f sends
    # one-second revisions of them; then a fills its share again. Moving a
    # replay row to f needs room in f's replay share, as a new offer does.
    now = base.NOW
    for _ in range(3):
        sent = []
        for n in range(MAX_IDENTITIES_PER_SOURCE):
            if n % 256 == 0:
                now += 1
            ident = base.Identity(f'flood-{now}-{n}')
            envelope = offer(ident, now, 1, 1)
            try:
                if book.book.ingest(envelope, now, source='a'):
                    sent.append((ident, envelope))
            except SwapError as error:
                assert error.code == 'OFFER_SOURCE_LIMIT'
        for n, (ident, envelope) in enumerate(sent):
            if n % 256 == 0:
                now += 2
            try:
                book.book.ingest(revise(ident, envelope, now, 1), now, source='f')
            except SwapError as error:
                assert error.code == 'OFFER_SOURCE_LIMIT'
        now += 2
    shares = dict(book.store.db.execute(
        'SELECT s.source,count(*) FROM sn_public_sequences q JOIN sn_public_sources s '
        'ON s.provider=q.provider AND s.offer_id=q.offer_id GROUP BY s.source').fetchall())
    assert shares == {'a': MAX_IDENTITIES_PER_SOURCE, 'f': MAX_IDENTITIES_PER_SOURCE}
    assert book.book.ingest(offer(base.Identity('honest'), now, 1, 300), now, source='h')


def fill(book, sizes, now, ttl=300):
    """Fill the catalog with remote offers; sizes maps group -> count."""
    for group, count in sizes.items():
        for n in range(0, count, MAX_PER_PROVIDER):
            ident = base.Identity(f'{group}-{n}')
            for sequence in range(1, min(MAX_PER_PROVIDER, count - n) + 1):
                assert book.book.ingest(offer(ident, now, sequence, ttl), now, source=group)


def group_counts(db):
    return dict(db.execute('SELECT s.source,count(*) FROM sn_public_offers o JOIN sn_public_sources s '
                           'ON s.provider=o.provider AND s.offer_id=o.offer_id WHERE o.local=0 '
                           'GROUP BY s.source').fetchall())


def crowded_with_a_soon_offer(book):
    """Groups a..d at 512 each; group 'a' holds one offer that expires first."""
    fill(book, {'a': 511, 'b': 512, 'c': 512, 'd': 512}, base.NOW, ttl=300)
    soon = offer(base.Identity('soon'), base.NOW, 1, 100)
    assert book.book.ingest(soon, base.NOW, source='a')
    assert book.store.db.execute('SELECT count(*) FROM sn_public_offers').fetchone() == (MAX_OFFERS,)
    return soon


def present(db, envelope):
    return db.execute('SELECT count(*) FROM sn_public_offers WHERE offer_id=?',
                      (envelope['body']['offer_id'],)).fetchone() == (1,)


def test_eviction_takes_the_offer_that_expires_first_in_the_crowded_group(book):
    soon = crowded_with_a_soon_offer(book)
    assert book.book.ingest(offer(base.Identity('new'), base.NOW + 1, 1, 300), base.NOW + 1, source='e')
    db = book.store.db
    # a, b, c and d tie at 512; the first by name loses the offer that expires first.
    assert not present(db, soon)
    assert group_counts(db) == {'a': 511, 'b': 512, 'c': 512, 'd': 512, 'e': 1}


def test_an_equal_largest_group_still_gets_a_place_as_in_the_directory(book):
    fill(book, {'a': 409, 'b': 409, 'c': 409, 'd': 409, 'e': 412}, base.NOW)
    assert book.store.db.execute('SELECT count(*) FROM sn_public_offers').fetchone() == (MAX_OFFERS,)
    assert book.book.ingest(offer(base.Identity('e-more'), base.NOW + 1, 1, 300), base.NOW + 1, source='e')
    assert group_counts(book.store.db) == {'a': 409, 'b': 409, 'c': 409, 'd': 409, 'e': 412}


def test_a_dropped_offer_returns_through_another_peer_without_a_relay(book):
    soon = crowded_with_a_soon_offer(book)
    assert book.book.ingest(offer(base.Identity('new'), base.NOW + 1, 1, 300), base.NOW + 1, source='e')
    db = book.store.db
    assert not present(db, soon)
    # The same signed revision from another peer is admitted again under that
    # peer's share. ingest reports False, so swoffer does not relay it again.
    assert book.book.ingest(soon, base.NOW + 2, source='honest-peer') is False
    assert present(db, soon)
    assert db.execute('SELECT source FROM sn_public_sources WHERE offer_id=?',
                      (soon['body']['offer_id'],)).fetchone() == ('honest-peer',)
    assert db.execute('SELECT count(*) FROM sn_public_offers').fetchone() == (MAX_OFFERS,)
    # A second copy changes nothing.
    assert book.book.ingest(soon, base.NOW + 3, source='e') is False
    assert db.execute('SELECT source FROM sn_public_sources WHERE offer_id=?',
                      (soon['body']['offer_id'],)).fetchone() == ('honest-peer',)


def test_a_remote_peer_cannot_claim_the_local_share(book):
    remote = offer(base.Identity('pretender'), base.NOW, 1, 300)
    assert book.book.ingest(remote, base.NOW, source='local')
    db = book.store.db
    assert db.execute('SELECT local FROM sn_public_offers WHERE offer_id=?', (remote['body']['offer_id'],)).fetchone() == (0,)
    assert db.execute('SELECT source FROM sn_public_sources WHERE offer_id=?', (remote['body']['offer_id'],)).fetchone() == ('unattributed',)


def test_firm_publish_with_a_full_catalog(book):
    fill(book, {'a': 512, 'b': 512, 'c': 512, 'd': 512}, base.NOW)
    env = book.book.publish(book.policy, ['100'], 'firm', 1, 120, '1000', base.NOW + 1)
    assert book.store.db.execute('SELECT local FROM sn_public_offers WHERE offer_id=?', (env['body']['offer_id'],)).fetchone() == (1,)


class Groups(market.ApplicationTest):
    """Two native applications; the taker maps the maker's peer to a group."""

    __test__ = False

    def setUp(self):
        self.mapped = []
        original = market.Application

        def build(*args, **kwargs):
            kwargs.setdefault('peer_group', lambda peer: self.mapped.append(peer) or f'net-{peer}')
            return original(*args, **kwargs)

        market.Application = build
        try:
            super().setUp()
        finally:
            market.Application = original


def test_forwarded_and_paged_offers_are_counted_against_the_sending_peer_group():
    pair = Groups()
    pair.setUp()
    try:
        pair.offer()
        taker = pair.apps[1]
        rows = taker.store.db.execute('SELECT source FROM sn_public_sources').fetchall()
        assert rows == [('net-0',)]
        for table in ('sn_public_offers', 'sn_public_sequences', 'sn_public_sources'):
            taker.store.db.execute(f'DELETE FROM {table}')
        taker._schedule_offer_page(0)
        pair.pump()
        assert taker.store.db.execute('SELECT source FROM sn_public_sources').fetchall() == [('net-0',)]
        assert taker.store.db.execute('SELECT count(*) FROM sn_public_offers').fetchone() == (1,)
    finally:
        pair.tearDown()
