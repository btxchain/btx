"""A market update affects new indicative quotes, while a firm tier retains its terms."""
import pytest

import test_market_application as market


@pytest.fixture
def market_pair():
    pair = market.ApplicationTest()
    pair.setUp()
    try:
        yield pair
    finally:
        pair.tearDown()


@pytest.mark.parametrize(('kind', 'gross', 'net'), [('firm', '200', '197'), ('indicative', '100', '97')])
def test_reprice_after_offer_publication(market_pair, kind, gross, net):
    pair = market_pair
    maker, taker = pair.apps
    offer = maker.rpc(pair.owner, 'publishswapoffer', {
        'sell_asset': market.BTX, 'buy_asset': market.BTC, 'sizes': ['50', '100'], 'kind': kind,
    })['offer']
    pair.pump()

    policy, = maker.rpc(pair.owner, 'listswapmarkets')['markets']
    maker.rpc(pair.owner, 'setswapmarket', {
        'market': {**policy['market'], 'numerator': '1'},
        'mandate_id': policy['mandate_id'], 'max_local_fee_atoms': policy['max_local_fee_atoms'],
        'refund_fee_atoms': policy['refund_fee_atoms'], 'claim_fee_atoms': policy['claim_fee_atoms'],
    })
    pair.pump()
    advertised, = taker.rpc(pair.owner, 'listswappublicoffers')['offers']
    assert advertised == offer
    tier = advertised['body']['tiers'][1]
    assert (tier['sell_atoms'], tier['buy_atoms']) == ('100', '200')

    request = taker.rpc(pair.owner, 'requestpublicswapquote', {
        'provider': advertised['body']['provider'], 'offer_id': advertised['body']['offer_id'], 'tier': 1,
    })
    pair.pump()
    quote, = taker.rpc(pair.owner, 'getswapquotes', {'request_id': request['request_id']})['quotes']
    assert (quote['sell_atoms'], quote['buy_atoms'], quote['minimum_receive_atoms']) == ('100', gross, net)

    preview = taker.rpc(pair.owner, 'previewswap', {'quote_id': quote['id'], 'max_local_fee_atoms': '10'})
    assert (preview['sell_atoms'], preview['net_receive_floor_atoms']) == ('100', net)
    assert preview['funds_reserved'] is False
    assert taker.store.db.execute('SELECT count(*) FROM mandates').fetchone()[0] == 0
    assert taker.store.db.execute('SELECT count(*) FROM reservations').fetchone()[0] == 0
