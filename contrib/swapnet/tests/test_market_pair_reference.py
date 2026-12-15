"""Read-only pair references from an ordinary local offer catalog."""

import pytest

from swapnet.authorization import Principal
from swapnet.canonical import dumps
from swapnet.directory import UNIT
from swapnet.market_application import Application
from swapnet.store import Store

from test_public_market import BTC, BTX, NETWORK, NOW, Identity


READER = Principal('operator', False)


@pytest.fixture
def market(tmp_path):
    app = Application(Store(tmp_path / 'state.sqlite'), NETWORK, Identity('observer'), None, {},
                      lambda *args: pytest.fail('Pair lookups must not send'), clock=lambda: NOW)
    try:
        yield app
    finally:
        app.close()


def add_offers(app, sell_asset, buy_asset, providers):
    rows = []
    for provider, count, rate in providers:
        for index in range(count):
            offer_id = f'{index:064x}'
            body = {
                'provider': provider, 'offer_id': offer_id, 'sell_asset': sell_asset,
                'buy_asset': buy_asset, 'withdrawn': False,
                'tiers': [{'sell_atoms': UNIT, 'buy_atoms': str(rate)}],
            }
            rows.append((provider, offer_id, 1, NOW + 90, dumps({'body': body})))
    # Seed the same stored catalog fields the read API consumes.
    with app.store.transaction() as db:
        db.executemany(
            'INSERT INTO sn_public_offers(provider,offer_id,sequence,expires,body) VALUES(?,?,?,?,?)',
            rows,
        )


def reference(app, **query):
    result = app.rpc(READER, 'getswappairreference', query)
    assert result['minimum_signatures'] == 3
    assert result['executable_quote'] is False
    assert result['spend_authority'] is False
    return result['pairs']


def expected_pair(sell_asset, buy_asset, signatures, rate):
    return {'sell_asset': sell_asset, 'buy_asset': buy_asset, 'signatures': signatures,
            'buy_atoms_per_coin': rate, 'sufficient': rate is not None}


def test_filtered_pair_reference_beyond_four_unrelated_pages(market):
    add_offers(market, BTX, BTC, [(f'a-maker-{i}', 32, 200) for i in range(4)])
    add_offers(market, BTC, BTX, [('z-maker-1', 1, 98), ('z-maker-2', 1, 100), ('z-maker-3', 1, 102)])

    query = {'sell_asset': BTC, 'buy_asset': BTX}
    assert len(market.rpc(READER, 'listswappublicoffers', query)['offers']) == 3
    assert reference(market) == [expected_pair(BTX, BTC, 4, '200')]
    assert reference(market, **query) == [expected_pair(BTC, BTX, 3, '100')]
    assert reference(market, sell_asset=BTC) == [expected_pair(BTC, BTX, 3, '100')]
    assert reference(market, buy_asset=BTX) == [expected_pair(BTC, BTX, 3, '100')]


def test_filtered_pair_reference_keeps_distinct_provider_and_directory_rules(market):
    add_offers(market, BTX, BTC, [('offer-maker-1', 3, 98), ('offer-maker-2', 1, 103)])
    query = {'sell_asset': BTX, 'buy_asset': BTC}
    assert reference(market, **query) == [expected_pair(BTX, BTC, 0, None)]

    market.reference_book.records['directory-maker', BTX, BTC] = {'rate': 105, 'expires_at': NOW + 60}
    market.reference_book.records['offer-maker-2', BTX, BTC] = {'rate': 101, 'expires_at': NOW + 60}
    assert reference(market, **query) == [expected_pair(BTX, BTC, 3, '101')]
    assert reference(market) == [expected_pair(BTX, BTC, 3, '101')]
    assert reference(market, sell_asset=BTC, buy_asset=BTX) == []


def test_token_sell_offer_does_not_vote(market):
    token = 'evm:' + 'ab' * 32 + ':1:0x' + '11' * 20
    add_offers(market, token, BTX, [('token-1', 1, 100), ('token-2', 1, 100), ('token-3', 1, 100)])
    assert reference(market, sell_asset=token, buy_asset=BTX) == []
    assert reference(market) == []


def test_restored_directory_row_does_not_dial(tmp_path):
    from swapnet.directory import directory_message
    identity = Identity('dir-keeper')
    noted = []
    endpoint = '8.8.8.8:8333'

    def open_app():
        return Application(
            Store(tmp_path / 'state.sqlite'), NETWORK, identity, None, {},
            lambda *args: pytest.fail('restore must not send'),
            clock=lambda: NOW,
            connect_peer=lambda value: pytest.fail('directory must not open a manual connection'),
            note_candidate=lambda value: noted.append(value),
        )

    app = open_app()
    try:
        body = {'version': 1, 'network': NETWORK, 'identity': identity.address(), 'sequence': 1,
                'issued_at': NOW, 'expires_at': NOW + 100, 'endpoint': endpoint, 'url': ''}
        envelope = {'body': body, 'signature': identity.sign(directory_message(body))}
        before = app._directory_snapshot(app.directory_book)
        assert app.directory_book.ingest(envelope, NETWORK, NOW, identity.verify, source='group-a')['endpoint'] == endpoint
        app._save_directory_delta('directory', app.directory_book, before)
        app._maybe_dial(endpoint)
        assert noted == [endpoint]
    finally:
        app.close()
    noted.clear()
    restored = open_app()
    try:
        assert noted == []
        assert restored.directory_book.records[identity.address()]['endpoint'] == endpoint
        assert restored.directory_book.records[identity.address()]['source'] == 'group-a'
        assert restored._reserve_publication_sequence('directory', identity.address()) == 2
    finally:
        restored.close()
    reopened = open_app()
    try:
        assert reopened._reserve_publication_sequence('directory', identity.address()) == 3
    finally:
        reopened.close()
