"""Native authenticated quote paths and real SQLite admission transactions.

Chain inventory is the existing deterministic fixture, not a funded swap.
"""
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from pathlib import Path
import pytest
from swapnet.authorization import Principal
from swapnet.canonical import digest, dumps
from swapnet.errors import SwapError
from swapnet.journal import Journal
from swapnet.maker_admission import MakerAdmissionPolicy, outstanding
from swapnet.market_application import Application
from swapnet.marketmaker import Maker, Market
from swapnet.store import Store
import test_market_application as wire
from test_marketmaker import setup
from test_service import signature, verify
from conftest import NET, NOW, BTX, BTC


def set_policy(store, market, **fields):
    policy = MakerAdmissionPolicy(**fields)
    with store.transaction() as db:
        db.execute('INSERT OR REPLACE INTO sn_maker_admission_policies VALUES(?,?,?)',
                   (market.sell_asset, market.buy_asset, dumps(policy.as_dict())))


def request(rfq, n, now=NOW):
    return {**rfq, 'nonce': format(n, '064x'), 'requester': format(n + 1, '064x'),
            'issued_at': now, 'expires_at': now + 120}


@pytest.fixture
def pair():
    fixture = wire.ApplicationTest()
    fixture.setUp()
    try:
        yield fixture
    finally:
        fixture.tearDown()


def native_policy(pair, **fields):
    return pair.apps[0].rpc(pair.owner, 'setswapmakerpolicy',
        {'sell_asset': wire.BTX, 'buy_asset': wire.BTC, 'policy': fields})


def native_request(pair, taker=None):
    taker = taker or pair.apps[1]
    rid = taker.rpc(pair.owner, 'requestswapquote',
                    {'sell_asset': wire.BTX, 'buy_asset': wire.BTC, 'sell_atoms': '100'})['request_id']
    pair.pump()
    return taker.rpc(pair.owner, 'getswapquotes', {'request_id': rid})


def test_one_authenticated_requester_cannot_rotate_rfq_hashes_to_take_inventory(pair):
    native_policy(pair, max_quotes_per_requester=2)
    assert native_request(pair)['quotes']
    assert native_request(pair)['quotes']
    refusal = native_request(pair)
    assert refusal['quotes'] == [] and refusal['declined']['code'] == 'REQUESTER_LIMIT'
    directory = Path(pair.tmp.name) / '2'
    directory.mkdir(mode=0o700)
    honest = Application(Store(directory / 'state.sqlite'), wire.NETWORK, wire.Identity('node2'), None,
        {wire.BTX: wire.Driver('btx'), wire.BTC: wire.Driver('btc')},
        lambda peer, command, raw: pair.messages.append((2, peer, command, raw)) or True,
        clock=lambda: pair.now)
    pair.apps.append(honest)
    honest.peer_connected(0)
    pair.apps[0].peer_connected(2)
    pair.pump()
    assert native_request(pair, honest)['quotes']
    assert pair.apps[0].store.db.execute('SELECT count(*) FROM maker_quotes').fetchone()[0] == 3


def test_firm_slot_refusal_returns_only_the_unquoted_slot(pair):
    native_policy(pair, max_quotes_per_requester=1)
    maker, taker = pair.apps
    offer = maker.rpc(pair.owner, 'publishswapoffer', {'sell_asset': wire.BTX, 'buy_asset': wire.BTC,
        'sizes': ['100'], 'kind': 'firm', 'slots': 3, 'ttl': 120})['offer']['body']
    pair.pump()
    results = []
    for _ in range(2):
        rid = taker.rpc(pair.owner, 'requestpublicswapquote',
            {'provider': offer['provider'], 'offer_id': offer['offer_id'], 'tier': 0})['request_id']
        pair.pump()
        results.append(taker.rpc(pair.owner, 'getswapquotes', {'request_id': rid}))
    assert results[0]['quotes'] and results[1]['declined']['code'] == 'REQUESTER_LIMIT'
    assert dict(maker.store.db.execute('SELECT state,count(*) FROM sn_public_slots GROUP BY state')) == {
        'available': 2, 'quoted': 1}


def test_floor_and_fee_aware_minimum_apply_to_native_rfq(pair):
    native_policy(pair, min_input_atoms='101')
    assert native_request(pair)['declined']['code'] == 'MARKET_MINIMUM'
    native_policy(pair, inventory_floor_atoms='700')
    assert native_request(pair)['quotes']
    assert native_request(pair)['declined']['code'] == 'INVENTORY_FLOOR'
    assert pair.apps[0].store.db.execute('SELECT count(*) FROM maker_quotes').fetchone()[0] == 1


def test_owner_policy_is_persistent_and_rejects_unimplemented_repricing(pair):
    with pytest.raises(SwapError, match='OWNER_REQUIRED'):
        pair.apps[0].rpc(Principal('peer', False), 'setswapmakerpolicy', {})
    native_policy(pair, max_quotes_per_requester=1)
    result = pair.apps[0].rpc(pair.owner, 'getswapmakerpolicies')
    assert result['policies'][0]['policy']['max_quotes_per_requester'] == 1
    assert result['automatic_spend_atoms'] == '0'
    with pytest.raises(SwapError, match='MAKER_POLICY'):
        native_policy(pair, spread_bps=100)


def test_atomic_concurrent_admission_and_idempotent_policy_tightening(store):
    maker, market, rfq = setup(store)
    market = replace(market, maker_fee_atoms='1', max_receive_network_fee_atoms='2')
    rfq = {**rfq, 'sell_atoms': '100'}
    set_policy(store, market, max_quotes_per_requester=2)
    def invoke(n):
        try:
            return maker.quote(request(rfq, n), market, NOW, requester_identity='same-signer')
        except SwapError as error:
            return error.code
    with ThreadPoolExecutor(max_workers=8) as pool:
        result = list(pool.map(invoke, range(12)))
    assert sum(not isinstance(x, str) for x in result) == 2
    assert result.count('REQUESTER_LIMIT') == 10
    with store.lock:
        raw = store.db.execute('SELECT rfq FROM maker_quotes ORDER BY rfq LIMIT 1').fetchone()[0]
    original = next(request(rfq, n) for n in range(12) if digest('BTX/SWAPNET/RFQ/1', request(rfq, n)) == raw)
    quoted = maker.quote(original, market, NOW, requester_identity='same-signer')
    set_policy(store, market, max_quotes_per_requester=1, inventory_floor_atoms='25000')
    assert maker.quote(original, market, NOW, requester_identity='same-signer').as_dict() == quoted.as_dict()
    with pytest.raises(SwapError, match='RFQ_BINDING'):
        maker.quote(original, market, NOW, requester_identity='different-signer')


def test_requester_count_survives_restart(tmp_path):
    path = tmp_path / 'private' / 'state.sqlite'
    store = Store(path)
    maker, market, rfq = setup(store)
    set_policy(store, market, max_quotes_per_requester=1)
    maker.quote(rfq, market, NOW, requester_identity='signer')
    store.close()
    reopened = Store(path)
    try:
        maker = Maker(reopened, NET, 'maker', signature, verify)
        with pytest.raises(SwapError, match='REQUESTER_LIMIT'):
            maker.quote(request(rfq, 2), market, NOW, requester_identity='signer')
    finally:
        reopened.close()


def test_active_relationship_counts_after_quote_expiry_without_double_counting(store):
    Journal(store)
    maker, market, rfq = setup(store)
    rfq = {**rfq, 'sell_atoms': '1000'}
    set_policy(store, market, max_quotes_per_requester=2)
    quote = maker.quote(rfq, market, NOW, requester_identity='signer').quote
    with store.transaction() as db:
        db.execute("INSERT INTO sn_negotiations VALUES(?,0,'owner','signer','funded',?)", ('a'*64, b'{}'))
        db.execute('INSERT INTO sn_claimed_quotes VALUES(?,?)', (quote.id, 'a'*64))
        assert outstanding(db, 'signer', NOW) == 1
    maker.set_verified_inventory(BTC, '25000', NOW+61)
    maker.quote(request(rfq, 2, NOW+61), market, NOW+61, requester_identity='signer')
    with pytest.raises(SwapError, match='REQUESTER_LIMIT'):
        maker.quote(request(rfq, 3, NOW+61), market, NOW+61, requester_identity='signer')
    with store.transaction() as db:
        db.execute("UPDATE sn_negotiations SET stage='complete'")
        assert outstanding(db, 'signer', NOW+61) == 1
    assert maker.quote(request(rfq, 3, NOW+61), market, NOW+61, requester_identity='signer')


def test_admission_history_is_bounded_under_churn(store):
    maker, market, rfq = setup(store)
    market = replace(market, expires_at=NOW+100000)
    for n in range(1000):
        now = NOW + n*61
        maker.set_verified_inventory(BTC, '25000', now)
        maker.quote(request(rfq, n, now), market, now, requester_identity='signer-'+str(n))
        assert store.db.execute('SELECT count(*) FROM sn_maker_requesters').fetchone()[0] == 1
    assert store.db.execute('SELECT count(*) FROM maker_quotes').fetchone()[0] == 1


@pytest.mark.parametrize('bad', [{'max_quotes_per_requester': True}, {'max_quotes_per_requester': 0},
    {'max_quotes_per_requester': 257}, {'inventory_floor_atoms': '-1'}, {'min_input_atoms': '0'},
    {'min_input_atoms': '01'}, {'target_inventory_atoms': '1'}])
def test_policy_rejects_invalid_limits(bad):
    with pytest.raises((SwapError, TypeError)):
        MakerAdmissionPolicy.parse(bad)
