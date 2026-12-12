"""Readiness describes the same live offer catalog a taker can browse."""
import pytest

import test_market_application as setup
from swapnet.public_market import signing_message
from test_public_market import BTX, BTC, NOW, Identity


@pytest.fixture
def market_pair():
    fixture = setup.ApplicationTest()
    fixture.setUp()
    try:
        yield fixture
    finally:
        fixture.tearDown()


def add_offer(observer, template, identity, index, *, reverse=False, buy_asset=None, ttl=90, withdrawn=False):
    body = {**template, 'provider': identity.address(), 'offer_id': f'{index:064x}',
            'sequence': index + 1, 'issued_at': NOW, 'expires_at': NOW + ttl,
            'kind': 'indicative', 'withdrawn': withdrawn}
    if buy_asset is not None:
        body['buy_asset'] = buy_asset
    if reverse:
        body.update(sell_asset=BTC, buy_asset=BTX)
    env = {'body': body, 'signature': identity.sign(signing_message(body))}
    observer.public.ingest(env, NOW)


def test_readiness_includes_a_pair_beyond_first_page(market_pair):
    maker, observer = market_pair.apps
    owner = market_pair.owner
    assert observer.rpc(owner, 'getswapreadiness', {})['public_offer_count'] == 0
    published = maker.rpc(owner, 'publishswapoffer',
                          {'sell_asset': BTX, 'buy_asset': BTC, 'sizes': ['100']})
    template = published['offer']['body']
    identities = [Identity(name) for name in ('aa-provider', 'bb-provider', 'zz-provider')]
    for i in range(100):
        add_offer(observer, template, identities[i // 50], i)
    add_offer(observer, template, identities[2], 100, reverse=True)

    first = observer.rpc(owner, 'listswappublicoffers', {'limit': 100})
    last = observer.rpc(owner, 'listswappublicoffers', {'after': first['next_cursor'], 'limit': 100})
    assert len(first['offers']) == 100 and len(last['offers']) == 1 and last['next_cursor'] is None
    readiness = observer.rpc(owner, 'getswapreadiness', {})
    pairs = {(p['sell_asset'], p['buy_asset'], p['verifiers_ready']) for p in readiness['advertised_pairs']}
    assert (readiness['public_offer_count'], (BTC, BTX, True) in pairs) == (101, True)
    assert readiness['public_offer_count'] == len(first['offers']) + len(last['offers'])
    assert pairs == {(BTX, BTC, True), (BTC, BTX, True)}
    assert len(readiness['advertised_pairs']) == readiness['advertised_pair_count'] == 2
    assert readiness['advertised_pairs_truncated'] is False


def test_readiness_excludes_withdrawn_and_expired_offers(market_pair):
    maker, observer = market_pair.apps
    owner = market_pair.owner
    published = maker.rpc(owner, 'publishswapoffer',
                          {'sell_asset': BTX, 'buy_asset': BTC, 'sizes': ['100']})
    template = published['offer']['body']
    identity = Identity('aa-provider')
    add_offer(observer, template, identity, 0)
    add_offer(observer, template, identity, 1, reverse=True, withdrawn=True)
    add_offer(observer, template, identity, 2, reverse=True, ttl=10)
    market_pair.now += 10
    readiness = observer.rpc(owner, 'getswapreadiness', {})
    assert readiness['public_offer_count'] == 1
    assert readiness['advertised_pairs'] == [{'sell_asset': BTX, 'buy_asset': BTC, 'verifiers_ready': True}]


def test_more_than_one_hundred_distinct_pairs_reports_truncation(market_pair):
    maker, observer = market_pair.apps
    owner = market_pair.owner
    published = maker.rpc(owner, 'publishswapoffer',
                          {'sell_asset': BTX, 'buy_asset': BTC, 'sizes': ['100']})
    template = published['offer']['body']
    identities = [Identity('aa-provider'), Identity('bb-provider')]
    for i in range(101):
        asset = f'evm:{1:064x}:1:0x{i:040x}'
        add_offer(observer, template, identities[i // 51], i, buy_asset=asset)

    readiness = observer.rpc(owner, 'getswapreadiness', {})
    assert readiness['public_offer_count'] == 101
    assert readiness['advertised_pair_count'] == 101
    assert readiness['advertised_pairs_truncated'] is True
    assert len(readiness['advertised_pairs']) == 100
    assert all(p['verifiers_ready'] is False for p in readiness['advertised_pairs'])
    missing = f'evm:{1:064x}:1:0x{100:040x}'
    page = observer.rpc(owner, 'listswappublicoffers', {'buy_asset': missing})
    assert [entry['body']['buy_asset'] for entry in page['offers']] == [missing]
