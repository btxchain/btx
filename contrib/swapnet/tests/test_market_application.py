"""Real market Application + Store/Journal + signed messages, simulated chain
inventory only. No successful result here is labelled a funded-chain test.
"""
from pathlib import Path
import tempfile
import unittest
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
        for n in range(2):
            directory=Path(self.tmp.name)/str(n);directory.mkdir(mode=0o700)
            store=Store(directory/'state.sqlite');identity=Identity('node'+str(n))
            def send(peer,command,raw,source=n):self.messages.append((source,peer,command,raw));return True
            app=Application(store,NETWORK,identity,None,{BTX:Driver('btx'),BTC:Driver('btc')},send,clock=lambda:self.now)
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


    def start_offer_paging(self, *, miss_reply=False, refuse_enqueue=False):
        maker, taker = self.apps
        maker.peer_disconnected(1)
        taker.peer_disconnected(0)
        for _ in range(9):
            maker.rpc(self.owner, 'publishswapoffer', {
                'sell_asset': BTX, 'buy_asset': BTC, 'sizes': ['100'],
                'kind': 'indicative', 'ttl': 240,
            })
        expected = maker.rpc(self.owner, 'listswappublicoffers', {})['offers']
        self.assertEqual(len(expected), 9)
        requests = []
        deferred = []
        maker_send, taker_send = maker.send, taker.send

        def capture_request(peer, command, raw):
            if command == 'swoget':
                request = loads(raw)
                requests.append((self.now, request))
                if refuse_enqueue and request['after'] and len(requests) == 2:
                    return False
            return taker_send(peer, command, raw)

        def deliver_reply(peer, command, raw):
            if command == 'swopage' and requests[-1][1]['after'] and miss_reply:
                deferred.append(raw)
                if len(deferred) == 1 or miss_reply == 'all':
                    return True
            return maker_send(peer, command, raw)

        maker.send = deliver_reply
        taker.send = capture_request
        maker.peer_connected(1)
        taker.peer_connected(0)
        self.pump()
        return expected, requests, deferred

    def advance_offer_clock(self, seconds):
        for _ in range(seconds):
            self.now += 1
            self.pump()

    def test_offer_paging_retries_the_same_cursor_before_full_refresh(self):
        expected, requests, deferred = self.start_offer_paging(miss_reply=True)
        self.assertEqual(len(self.apps[1].rpc(self.owner, 'listswappublicoffers', {})['offers']), 8)
        self.advance_offer_clock(52)
        actual = self.apps[1].rpc(self.owner, 'listswappublicoffers', {})['offers']
        self.assertEqual(len(actual), 9, 'Continuation must recover before the full refresh')
        self.assertEqual(actual, expected)
        first, continuation, retry = requests
        self.assertEqual(first[1]['after'], '')
        self.assertTrue(continuation[1]['after'])
        self.assertEqual(retry[1]['after'], continuation[1]['after'])
        self.assertNotEqual(retry[1]['token'], continuation[1]['token'])
        with self.assertRaisesRegex(SwapError, 'PAGE'):
            self.apps[1].on_message(0, 'swopage', deferred[0])
        self.assertEqual(self.apps[1].rpc(self.owner, 'listswappublicoffers', {})['offers'], expected)

    def test_offer_paging_spaces_healthy_pages(self):
        expected, requests, _ = self.start_offer_paging()
        self.assertEqual(len(requests), 1, 'Continuation must wait for a later tick')
        self.advance_offer_clock(20)
        self.assertEqual(self.apps[1].rpc(self.owner, 'listswappublicoffers', {})['offers'], expected)
        first, continuation = requests
        self.assertGreater(continuation[0], first[0])

    def test_offer_paging_recovers_after_a_local_queue_refusal(self):
        expected, requests, _ = self.start_offer_paging(refuse_enqueue=True)
        self.advance_offer_clock(29)
        self.assertEqual(len(self.apps[1].rpc(self.owner, 'listswappublicoffers', {})['offers']), 9)
        self.assertEqual(self.apps[1].rpc(self.owner, 'listswappublicoffers', {})['offers'], expected)
        first, refused, retry = requests
        self.assertEqual(refused[1]['after'], retry[1]['after'])
        self.assertGreater(retry[0], refused[0])

    def test_offer_paging_limits_retries_and_allows_periodic_refresh(self):
        _, requests, _ = self.start_offer_paging(miss_reply='all')
        self.advance_offer_clock(119)
        # A failed sweep has one initial page and at most three continuation
        # attempts. It must not loop while waiting for the normal refresh.
        self.assertEqual(len(requests), 4)
        cursor = requests[1][1]['after']
        self.assertTrue(cursor)
        self.assertTrue(all(request['after'] == cursor for _, request in requests[1:]))
        self.advance_offer_clock(62)
        self.assertTrue(any(request['after'] == '' for _, request in requests[4:]))

    def test_offer_paging_clears_pending_work_on_mode_change_or_disconnect(self):
        _, requests, _ = self.start_offer_paging(miss_reply='all')
        maker, taker = self.apps
        self.advance_offer_clock(12)
        taker.rpc(self.owner, 'setswapmode', {'mode': 'recovery'})
        count = len(requests)
        self.advance_offer_clock(35)
        self.assertEqual(len(requests), count)
        self.assertEqual(taker.offer_pages, {})
        taker.rpc(self.owner, 'setswapmode', {'mode': 'observe'})
        self.advance_offer_clock(16)
        self.assertGreater(len(requests), count)
        maker.peer_disconnected(1)
        taker.peer_disconnected(0)
        count = len(requests)
        self.advance_offer_clock(35)
        self.assertEqual(len(requests), count)
        self.assertEqual(taker.offer_pages, {})

if __name__=='__main__':unittest.main()
