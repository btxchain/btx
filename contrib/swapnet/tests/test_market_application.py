"""Real market Application + Store/Journal + signed messages, simulated chain
inventory only. No successful result here is labelled a funded-chain test.
"""
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import pytest
from swapnet.store import Store
from swapnet.market_application import Application
from swapnet.authorization import Principal
from swapnet.canonical import loads
from swapnet.policy import Mandate
from swapnet.errors import SwapError
from test_public_market import Identity,NETWORK,BTX,BTC,NOW

class Driver:
    def __init__(self,family):self.family=family
    def ready(self):return True
    def inventory(self):return 1000

class ApplicationTest(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.messages=[];self.now=NOW;self.apps=[];self.owner=Principal('owner',True,'wallet')
        self.taker_clock_offset = 0
        for n in range(2):
            directory=Path(self.tmp.name)/str(n);directory.mkdir(mode=0o700)
            store=Store(directory/'state.sqlite');identity=Identity('node'+str(n))
            def send(peer,command,raw,source=n):self.messages.append((source,peer,command,raw));return True
            app=Application(store,NETWORK,identity,None,{BTX:Driver('btx'),BTC:Driver('btc')},send,
                            clock=lambda peer=n:self.now + (self.taker_clock_offset if peer == 1 else 0))
            self.apps.append(app)
        maker=self.apps[0];maker.rpc(self.owner,'setswapmode',{'mode':'maker'})
        mandate=Mandate('owner',BTC,'1000','500','10',NOW+3600,'3'*64)
        maker.store.install_mandate(mandate,owner_authorized=True)
        maker.rpc(self.owner,'setswapmarket',{'market':{'sell_asset':BTX,'buy_asset':BTC,'numerator':'2','denominator':'1','maker_fee_atoms':'1','max_receive_network_fee_atoms':'2','max_input_atoms':'200','expires_at':NOW+3600},
            'mandate_id':mandate.id,'max_local_fee_atoms':'10','refund_fee_atoms':'5','claim_fee_atoms':'5'})
        self.apps[0].peer_connected(1);self.apps[1].peer_connected(0);self.pump()
    def tearDown(self):
        for app in self.apps:app.close()
        self.tmp.cleanup()
    def pump(self):
        for _ in range(100):
            for app in self.apps:app.tick()
            if not self.messages:return
            messages,self.messages=self.messages,[]
            for source,target,command,raw in messages:self.apps[target].on_message(source,command,raw)
        self.fail('Wire did not quiesce')
    def offer(self):
        r=self.apps[0].rpc(self.owner,'publishswapoffer',{'sell_asset':BTX,'buy_asset':BTC,'sizes':['100'],'kind':'firm','slots':1,'ttl':120});self.pump();return r['offer']
    def test_default_observation_discovers_real_signed_offers(self):
        offer=self.offer();result=self.apps[1].rpc(self.owner,'listswappublicoffers',{})
        self.assertEqual(result['offers'],[offer]);self.assertEqual(self.apps[1].rpc(self.owner,'getswapmode',{})['mode'],'taker')
        self.assertEqual(self.apps[1].store.db.execute('SELECT count(*) FROM reservations').fetchone()[0],0)
    def test_public_offer_becomes_one_requester_bound_quote(self):
        offer=self.offer()['body'];taker=self.apps[1]
        r=taker.rpc(self.owner,'requestpublicswapquote',{'provider':offer['provider'],'offer_id':offer['offer_id'],'tier':0});self.pump()
        quotes=taker.rpc(self.owner,'getswapquotes',{'request_id':r['request_id']})['quotes']
        self.assertEqual(len(quotes),1);self.assertEqual(quotes[0]['minimum_receive_atoms'],'197')
        self.assertEqual(self.apps[0].store.db.execute("SELECT count(*) FROM sn_public_slots WHERE state='quoted'").fetchone()[0],1)
    def test_preview_never_creates_a_mandate_or_reservation(self):
        offer=self.offer()['body'];taker=self.apps[1]
        r=taker.rpc(self.owner,'requestpublicswapquote',{'provider':offer['provider'],'offer_id':offer['offer_id'],'tier':0});self.pump()
        quote=taker.rpc(self.owner,'getswapquotes',{'request_id':r['request_id']})['quotes'][0]
        preview=taker.rpc(self.owner,'previewswap',{'quote_id':quote['id'],'max_local_fee_atoms':'10'})
        self.assertFalse(preview['funds_reserved']);self.assertEqual(taker.store.db.execute('SELECT count(*) FROM mandates').fetchone()[0],0)
        taker.rpc(self.owner,'setswapmode',{'mode':'observe'})
        with self.assertRaisesRegex(SwapError,'MODE_DISABLED'):taker.rpc(self.owner,'confirmswap',{'preview_id':preview['preview_id']})
        self.assertEqual(taker.store.db.execute('SELECT count(*) FROM reservations').fetchone()[0],0)
    def test_peer_cannot_invoke_owner_surface(self):
        reader=Principal('reader',False,'wallet')
        for method in ('publishswapoffer','connectswapinvite','confirmswap','setswapmode'):
            with self.assertRaisesRegex(SwapError,'OWNER_REQUIRED'):self.apps[1].rpc(reader,method,{})
    def test_network_payload_cannot_grant_rpc_authority(self):
        from swapnet.canonical import dumps
        with self.assertRaises(SwapError):self.apps[0].on_message(1,'swcap',dumps({'version':1,'network':NETWORK,'public_offers':1,'owner':True}).decode())
    def test_pausing_maker_stops_new_public_allocation(self):
        offer=self.offer()['body'];self.apps[0].rpc(self.owner,'setswapmode',{'mode':'observe'})
        r=self.apps[1].rpc(self.owner,'requestpublicswapquote',{'provider':offer['provider'],'offer_id':offer['offer_id'],'tier':0});self.pump()
        result=self.apps[1].rpc(self.owner,'getswapquotes',{'request_id':r['request_id']})
        self.assertEqual(result['quotes'],[]);self.assertEqual(result['declined']['code'],'MODE_DISABLED')
        self.assertTrue(self.apps[0].participation.info()['existing_obligations_recovery_enabled'])

@pytest.fixture
def clock_pair():
    pair = ApplicationTest()
    pair.setUp()
    try:
        yield pair
    finally:
        pair.tearDown()


def request_quote(pair, route):
    taker = pair.apps[1]
    if route == 'broadcast':
        return taker.rpc(pair.owner, 'requestswapquote', {
            'sell_asset': BTX, 'buy_asset': BTC, 'sell_atoms': '100',
        })
    offer = pair.offer()['body']
    return taker.rpc(pair.owner, 'requestpublicswapquote', {
        'provider': offer['provider'], 'offer_id': offer['offer_id'], 'tier': 0,
    })


def requested_quotes(pair, request):
    return pair.apps[1].rpc(pair.owner, 'getswapquotes', {'request_id': request['request_id']})['quotes']


def count_rows(app, table):
    return app.store.db.execute(f'SELECT count(*) FROM {table}').fetchone()[0]


@pytest.mark.parametrize('route,request_command', [('broadcast', 'swrfq'), ('public_offer', 'sworeq')])
@pytest.mark.parametrize('ahead', [0, 1, 2])
def test_quote_with_slight_taker_clock_skew_keeps_one_quote(clock_pair, route, request_command, ahead):
    pair = clock_pair
    maker, _ = pair.apps
    receive = maker.on_message
    requests = []
    refused = []

    def record_delivery(peer, command, raw):
        if command == request_command:
            requests.append((peer, command, raw))
        try:
            return receive(peer, command, raw)
        except SwapError as error:
            # Match the native host, which records a packet refusal and keeps running.
            refused_request = command == request_command and error.code in {'MESSAGE_EXPIRED', 'QUOTE_EXPIRED'}
            future_ack = (command == 'swreceipt' and error.code == 'MESSAGE_EXPIRED'
                          and loads(raw)['packet']['body']['kind'] == 'ack')
            if refused_request or future_ack:
                refused.append((command, error.code))
                return
            raise

    pair.taker_clock_offset = ahead
    with patch.object(maker, 'on_message', new=record_delivery):
        request = request_quote(pair, route)
        pair.pump()
        quotes = requested_quotes(pair, request)
        assert len(quotes) == 1, refused
        assert refused == ([('swreceipt', 'MESSAGE_EXPIRED')] if ahead else [])
        assert len(requests) == 1
        assert quotes[0]['issued_at'] == NOW
        assert quotes[0]['expires_at'] == NOW + 60

        receive(*requests[0])
        pair.now += 4
        pair.pump()
        assert requested_quotes(pair, request) == quotes
        assert count_rows(maker, 'maker_quotes') == 1
        if route == 'public_offer':
            assert maker.store.db.execute("SELECT count(*) FROM sn_public_slots WHERE state='quoted'").fetchone()[0] == 1
        assert all(count_rows(app, 'reservations') == 0 for app in pair.apps)


@pytest.mark.parametrize('route,command,error_code', [
    ('broadcast', 'swrfq', 'MESSAGE_EXPIRED'),
    ('public_offer', 'sworeq', 'QUOTE_EXPIRED'),
])
@pytest.mark.parametrize('condition', ['beyond_skew_limit', 'at_expiry'])
def test_quote_clock_tolerance_preserves_time_limits(clock_pair, route, command, error_code, condition):
    pair = clock_pair
    maker, taker = pair.apps
    if condition == 'beyond_skew_limit':
        pair.taker_clock_offset = 3
    request = request_quote(pair, route)
    taker.tick()
    [message] = [entry for entry in pair.messages if entry[2] == command]
    pair.messages.remove(message)
    source, _, _, raw = message
    if condition == 'at_expiry':
        pair.now = request['expires_at']
    if condition == 'at_expiry' and route == 'broadcast':
        # The signed envelope outlives an RFQ. Its embedded request must still expire.
        maker.on_message(source, command, raw)
        pair.pump()
        assert taker.rpc(pair.owner, 'getswapquotes', {'request_id': request['request_id']})['declined']['code'] == 'RFQ'
        assert count_rows(maker, 'maker_quotes') == 0
    else:
        with pytest.raises(SwapError, match=error_code):
            maker.on_message(source, command, raw)
    assert requested_quotes(pair, request) == []


def test_public_quote_retry_after_lost_reply_reuses_quote_and_slot(clock_pair):
    pair = clock_pair
    maker, taker = pair.apps
    send = maker.send
    send_request = taker.send
    replies = []
    request_sequences = []

    def drop_first_quote(peer, command, raw):
        if command == 'swquote':
            replies.append((peer, command, raw))
            if len(replies) == 1:
                return True
        return send(peer, command, raw)

    def record_request(peer, command, raw):
        if command == 'sworeq':
            request_sequences.append(loads(raw)['packet']['body']['sequence'])
        return send_request(peer, command, raw)

    with patch.object(maker, 'send', new=drop_first_quote), patch.object(taker, 'send', new=record_request):
        request = request_quote(pair, 'public_offer')
        pair.pump()
        assert requested_quotes(pair, request) == []
        assert len(replies) == 1
        pair.now += 4
        pair.pump()
        quotes = requested_quotes(pair, request)
        assert len(quotes) == 1
        assert len(request_sequences) == 2 and request_sequences[0] < request_sequences[1]
        assert count_rows(maker, 'maker_quotes') == 1
        assert maker.store.db.execute("SELECT count(*) FROM sn_public_slots WHERE state='quoted'").fetchone()[0] == 1
        _, command, raw = replies[0]
        taker.on_message(0, command, raw)
        assert requested_quotes(pair, request) == quotes


if __name__=='__main__':unittest.main()
