"""Real market Application + Store/Journal + signed messages, simulated chain
inventory only. No successful result here is labelled a funded-chain test.
"""
from pathlib import Path
import sqlite3
import tempfile
import unittest
from unittest.mock import patch
from swapnet.store import Store
from swapnet.market_application import Application
from swapnet.authorization import Principal
from swapnet.canonical import digest, dumps, loads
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
    def test_maker_behind_many_peers_is_announced_and_asked(self):
        maker, hub = self.apps
        for peer in range(2,12):hub.peer_connected(peer)
        # The maker connects last, as peer 12, and announces itself afterwards.
        hub.peer_disconnected(0);hub.peer_connected(12);self.messages.clear()
        maker.advertise();ad=next(raw for _,_,command,raw in self.messages if command=='swprov')
        self.messages.clear();hub.on_message(12,'swprov',ad)
        self.assertEqual(sorted(target for _,target,command,_ in self.messages if command=='swprov'),list(range(2,12)))
        self.messages.clear()
        hub.rpc(self.owner,'requestswapquote',{'sell_asset':BTX,'buy_asset':BTC,'sell_atoms':'100'});hub.tick()
        asked=[target for _,target,command,_ in self.messages if command=='swrfq']
        self.assertEqual(len(asked),8);self.assertIn(12,asked)
        self.messages.clear()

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

    def test_directed_public_quote_request_survives_transient_queue_error(self):
        self._assert_public_quote_request_retry(directed=True)

    def test_relayed_public_quote_request_survives_transient_queue_error(self):
        self._assert_public_quote_request_retry(directed=False)

    def _assert_public_quote_request_retry(self, *, directed):
        maker, taker = self.apps
        offer = self.offer()['body']
        taker.alternatives[offer['provider']] = {0: self.now + 120} if directed else {}
        original_send = taker.send
        sent = []

        def flaky_send(peer, command, raw):
            if command == 'sworeq':
                sent.append(loads(raw)['packet']['body']['request_id'])
                if len(sent) == 1:
                    raise RuntimeError('Transport rejected')
            return original_send(peer, command, raw)

        taker.send = flaky_send
        request = taker.rpc(self.owner, 'requestpublicswapquote',
                            {'provider': offer['provider'], 'offer_id': offer['offer_id']})
        request_id = request['request_id']
        self.assertEqual(sent, [request_id])
        self.assertEqual(request['expires_at'], offer['expires_at'])
        self.assertFalse(request['spending_authority'])
        self.assertEqual(taker.store.db.execute('SELECT request_id, attempts FROM sn_public_requests').fetchall(),
                         [(request_id, 1)])
        self.now += 2
        self.pump()
        self.assertEqual(sent, [request_id])
        self.now += 1
        self.pump()
        quote, = taker.rpc(self.owner, 'getswapquotes', {'request_id': request_id})['quotes']
        self.assertEqual(quote['minimum_receive_atoms'], '197')
        self.now += 6
        self.pump()
        self.assertEqual(sent, [request_id, request_id])
        self.assertEqual(maker.store.db.execute(
            "SELECT count(*) FROM sn_public_slots WHERE state='quoted'").fetchone()[0], 1)
        self.assertEqual(taker.store.db.execute('SELECT count(*) FROM reservations').fetchone()[0], 0)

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

    def test_provider_withdrawal_removes_only_local_advertisement(self):
        maker, taker = self.apps
        local_advert = maker.journal.setting('own_advertisement')
        other_body = {**local_advert['body'], 'identity': taker.identity.address()}
        message = 'BTX/SWAPNET/PROVIDER/1:' + digest('BTX/SWAPNET/PROVIDER/1', other_body)
        other_advert = {'body': other_body, 'signature': taker.identity.sign(message)}
        maker.service.catalog.ingest(other_advert, self.now)
        self.assertEqual(maker.rpc(self.owner, 'listswapproviders')['providers'], [local_advert, other_advert])

        offer = self.offer()['body']
        request = taker.rpc(self.owner, 'requestpublicswapquote',
                            {'provider': offer['provider'], 'offer_id': offer['offer_id'], 'tier': 0})
        self.pump()
        quote, = taker.rpc(self.owner, 'getswapquotes', {'request_id': request['request_id']})['quotes']
        held = maker.store.db.execute('SELECT * FROM sn_public_slots WHERE quote_id=?', (quote['id'],)).fetchall()
        self.assertTrue(held)

        result = maker.rpc(self.owner, 'withdrawswapprovider')
        self.assertEqual(result, {'withdrawn': True, 'remote_expiry_seconds': 600})
        self.assertEqual(maker.markets(), [])
        self.assertIsNone(maker.journal.setting('own_advertisement'))
        local = maker.rpc(self.owner, 'listswapproviders')['providers']
        network_count = maker.rpc(self.owner, 'getswapnetworkinfo')['providers']
        with self.assertRaisesRegex(SwapError, 'REPLAY'):
            maker.service.catalog.ingest(local_advert, self.now)

        state_path = Path(self.tmp.name) / '0' / 'state.sqlite'
        maker.close()
        maker = self.apps[0] = Application(Store(state_path), NETWORK, maker.identity, None,
                                           maker.drivers, maker.send, clock=lambda: self.now)
        reopened = maker.rpc(self.owner, 'listswapproviders')['providers']
        self.assertEqual(maker.store.db.execute('SELECT * FROM sn_public_slots WHERE quote_id=?',
                                               (quote['id'],)).fetchall(), held)
        with self.assertRaisesRegex(SwapError, 'REPLAY'):
            maker.service.catalog.ingest(local_advert, self.now)

        self.messages.clear()
        maker.peer_connected(1)
        maker.on_message(1, 'swget', dumps({'after': '', 'limit': 8}).decode())
        replies = [loads(raw) for _, _, command, raw in self.messages if command == 'swprov']
        self.assertEqual(maker.rpc(self.owner, 'withdrawswapprovider'), result)
        repeated = maker.rpc(self.owner, 'listswapproviders')['providers']
        observations = {'local': local, 'reopened': reopened, 'peer reply': replies, 'repeated': repeated}
        for adverts in observations.values():
            self.assertIn(other_advert, adverts)
        identities = {stage: [env['body']['identity'] for env in adverts]
                      for stage, adverts in observations.items()}
        self.assertEqual(identities, dict.fromkeys(observations, [other_body['identity']]))
        self.assertEqual(network_count, 1)

    def test_provider_withdrawal_after_pausing_maker(self):
        maker = self.apps[0]
        maker.rpc(self.owner, 'setswapmode', {'mode': 'observe'})
        self.assertIsNone(maker.journal.setting('own_advertisement'))
        self.assertTrue(maker.rpc(self.owner, 'listswapproviders')['providers'])
        with patch.object(maker.identity, 'address', side_effect=AssertionError('wallet access')):
            self.assertTrue(maker.rpc(self.owner, 'withdrawswapprovider')['withdrawn'])
        self.assertEqual(maker.rpc(self.owner, 'listswapproviders')['providers'], [])

    def test_provider_withdrawal_save_failure_rolls_back(self):
        maker = self.apps[0]
        old_markets = maker.markets()
        old_advert = maker.journal.setting('own_advertisement')
        maker.store.db.execute('''CREATE TEMP TRIGGER fail_provider_save BEFORE INSERT ON sn_settings
            WHEN NEW.k='own_advertisement' BEGIN SELECT RAISE(ABORT, 'withdraw save failed'); END''')
        with self.assertRaisesRegex(sqlite3.IntegrityError, 'withdraw save failed'):
            maker.rpc(self.owner, 'withdrawswapprovider')
        self.assertEqual(maker.markets(), old_markets)
        self.assertEqual(maker.journal.setting('own_advertisement'), old_advert)
        self.assertEqual(maker.rpc(self.owner, 'listswapproviders')['providers'], [old_advert])
        maker.store.db.execute('DROP TRIGGER fail_provider_save')
        self.assertTrue(maker.rpc(self.owner, 'withdrawswapprovider')['withdrawn'])
        self.assertEqual(maker.rpc(self.owner, 'listswapproviders')['providers'], [])

    def test_firm_slot_verifier_refusal_releases_unquoted_capacity(self):
        maker, taker = self.apps
        offer = self.offer()['body']
        params = {'provider': offer['provider'], 'offer_id': offer['offer_id'], 'tier': 0}
        slot_query = 'SELECT slot_id,state,rfq_id,requester,quote_id FROM sn_public_slots WHERE offer_id=?'
        slot_params = (offer['offer_id'],)
        original, = maker.store.db.execute(slot_query, slot_params).fetchall()
        self.assertEqual(original[1:], ('available', None, None, None))

        with patch.object(maker.drivers[BTC], 'ready', side_effect=SwapError('CHAIN_SYNC', 'Verifier is syncing')):
            first = taker.rpc(self.owner, 'requestpublicswapquote', params)['request_id']
            self.pump()
        refused = taker.rpc(self.owner, 'getswapquotes', {'request_id': first})
        self.assertEqual(refused['quotes'], [])
        self.assertEqual(refused['declined']['code'], 'CHAIN_SYNC')
        self.assertEqual(maker.store.db.execute('SELECT count(*) FROM maker_quotes').fetchone()[0], 0)
        after_refusal, = maker.store.db.execute(slot_query, slot_params).fetchall()

        state_path = Path(self.tmp.name) / '0' / 'state.sqlite'
        maker.close()
        maker = self.apps[0] = Application(Store(state_path), NETWORK, maker.identity, None,
                                           maker.drivers, maker.send, clock=lambda: self.now)
        self.assertEqual(maker.store.db.execute(slot_query, slot_params).fetchall(), [after_refusal])
        maker.peer_connected(1)
        maker.on_message(1, 'swcap', dumps({'version': 1, 'network': NETWORK, 'public_offers': 1}).decode())
        self.messages.clear()  # The taker already has the offer; omit unrelated catch-up traffic.
        second = taker.rpc(self.owner, 'requestpublicswapquote', params)['request_id']
        self.assertNotEqual(second, first)
        _, _, command, raw = next(message for message in self.messages if message[2] == 'sworeq')
        self.pump()
        accepted = taker.rpc(self.owner, 'getswapquotes', {'request_id': second})
        self.assertNotIn('declined', accepted, f'After reopen: {accepted}, previous slot={after_refusal}')
        quote, = accepted['quotes']
        self.assertEqual(quote['minimum_receive_atoms'], '197')
        self.assertEqual(after_refusal, original)
        held, = maker.store.db.execute(slot_query, slot_params).fetchall()
        self.assertEqual((held[0], held[1], held[2], held[4]), (original[0], 'quoted', second, quote['id']))

        with patch.object(maker.drivers[BTC], 'ready', side_effect=SwapError('CHAIN_SYNC', 'Verifier is syncing')):
            maker.on_message(1, command, raw)
        self.assertEqual(maker.store.db.execute(slot_query, slot_params).fetchall(), [held])
        self.assertEqual(maker.store.db.execute('SELECT rfq FROM maker_quotes').fetchall(), [(second,)])
        self.assertEqual(maker.store.db.execute('SELECT count(*) FROM sn_operations').fetchone()[0], 0)

    def test_firm_slot_maker_refusal_releases_unquoted_capacity(self):
        maker, taker = self.apps
        offer = self.offer()['body']
        params = {'provider': offer['provider'], 'offer_id': offer['offer_id'], 'tier': 0}
        slot_query = 'SELECT slot_id,state,rfq_id,requester,quote_id FROM sn_public_slots WHERE offer_id=?'
        slot_params = (offer['offer_id'],)
        original, = maker.store.db.execute(slot_query, slot_params).fetchall()
        self.assertEqual(original[1:], ('available', None, None, None))

        # The verified balance drops below the slot after the offer is published.
        with patch.object(maker.drivers[BTC], 'inventory', return_value=10):
            first = taker.rpc(self.owner, 'requestpublicswapquote', params)['request_id']
            self.pump()
        refused = taker.rpc(self.owner, 'getswapquotes', {'request_id': first})
        self.assertEqual(refused['quotes'], [])
        self.assertEqual(refused['declined']['code'], 'INSUFFICIENT_LIQUIDITY')
        self.assertEqual(maker.store.db.execute('SELECT count(*) FROM maker_quotes').fetchone()[0], 0)
        self.assertEqual(maker.store.db.execute(slot_query, slot_params).fetchall(), [original])

        second = taker.rpc(self.owner, 'requestpublicswapquote', params)['request_id']
        self.pump()
        accepted = taker.rpc(self.owner, 'getswapquotes', {'request_id': second})
        self.assertNotIn('declined', accepted, accepted)
        quote, = accepted['quotes']
        held, = maker.store.db.execute(slot_query, slot_params).fetchall()
        self.assertEqual((held[0], held[1], held[2], held[4]), (original[0], 'quoted', second, quote['id']))

    def test_firm_slot_verifier_refusal_preserves_durable_unsigned_quote(self):
        maker, taker = self.apps
        offer = self.offer()['body']
        params = {'provider': offer['provider'], 'offer_id': offer['offer_id'], 'tier': 0}
        request = taker.rpc(self.owner, 'requestpublicswapquote', params)['request_id']
        _, _, command, raw = next(message for message in self.messages if message[2] == 'sworeq')
        self.messages.clear()
        with patch.object(maker.maker, 'sign', side_effect=RuntimeError('fixture signing interruption')):
            with self.assertRaisesRegex(RuntimeError, 'fixture signing interruption'):
                maker.on_message(1, command, raw)

        slot_query = 'SELECT slot_id,state,rfq_id,quote_id FROM sn_public_slots WHERE rfq_id=?'
        allocated, = maker.store.db.execute(slot_query, (request,)).fetchall()
        self.assertEqual(allocated[1:], ('allocating', request, None))
        quote_query = 'SELECT body,signature FROM maker_quotes WHERE rfq=?'
        unsigned, = maker.store.db.execute(quote_query, (request,)).fetchall()
        self.assertIsNone(unsigned[1])
        with patch.object(maker.drivers[BTC], 'ready', side_effect=SwapError('CHAIN_SYNC', 'Verifier is syncing')):
            maker.on_message(1, command, raw)
        self.assertEqual(maker.store.db.execute(slot_query, (request,)).fetchall(), [allocated])
        self.assertEqual(maker.store.db.execute(quote_query, (request,)).fetchall(), [unsigned])

        maker.on_message(1, command, raw)
        self.pump()
        recovered, = taker.rpc(self.owner, 'getswapquotes', {'request_id': request})['quotes']
        signed, = maker.store.db.execute(quote_query, (request,)).fetchall()
        self.assertEqual(signed[0], unsigned[0])
        self.assertIsNotNone(signed[1])
        self.assertEqual(maker.store.db.execute(slot_query, (request,)).fetchall(),
                         [(allocated[0], 'quoted', request, recovered['id'])])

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

    def test_revoked_mandate_rejection_releases_slot_inventory_and_requester_quota(self):
        maker, taker = self.apps
        offer = self.offer()['body']
        # Revoke the maker's mandate after publishing the 1-slot firm offer.
        mandates = maker.store.db.execute('SELECT id FROM mandates').fetchall()
        self.assertEqual(len(mandates), 1)
        maker.rpc(self.owner, 'revokeswapmandate', {'mandate_id': mandates[0][0]})

        req = taker.rpc(self.owner, 'requestpublicswapquote',
                        {'provider': offer['provider'], 'offer_id': offer['offer_id'], 'tier': 0})
        self.pump()
        result = taker.rpc(self.owner, 'getswapquotes', {'request_id': req['request_id']})
        self.assertEqual(result['quotes'], [])
        self.assertEqual(result['declined']['code'], 'MANDATE_EXPIRED')

        # Neither firm-offer capacity nor maker inventory/requester quota may remain held.
        self.assertEqual(maker.store.db.execute('SELECT count(*) FROM maker_quotes').fetchone()[0], 0)
        self.assertEqual(maker.store.db.execute('SELECT count(*) FROM sn_maker_requesters').fetchone()[0], 0)
        slot_row = maker.store.db.execute(
            'SELECT state, rfq_id, requester, quote_id FROM sn_public_slots WHERE offer_id=?',
            (offer['offer_id'],)).fetchone()
        self.assertEqual(slot_row, ('available', None, None, None))

    def test_legacy_rfq_mandate_rejection_releases_maker_inventory_and_quota(self):
        maker, taker = self.apps
        mandates = maker.store.db.execute('SELECT id FROM mandates').fetchall()
        maker.rpc(self.owner, 'revokeswapmandate', {'mandate_id': mandates[0][0]})
        req = taker.rpc(self.owner, 'requestswapquote',
                        {'sell_asset': BTX, 'buy_asset': BTC, 'sell_atoms': '100'})
        self.pump()
        result = taker.rpc(self.owner, 'getswapquotes', {'request_id': req['request_id']})
        self.assertEqual(result['quotes'], [])
        self.assertEqual(result['declined']['code'], 'MANDATE_EXPIRED')
        self.assertEqual(maker.store.db.execute('SELECT count(*) FROM maker_quotes').fetchone()[0], 0)
        self.assertEqual(maker.store.db.execute('SELECT count(*) FROM sn_maker_requesters').fetchone()[0], 0)

    def test_spent_mandate_budget_rejection_releases_public_slot_without_bricking_capacity(self):
        maker, taker = self.apps
        offer = self.offer()['body']
        # Consume 900 of the 1000-atom total mandate budget (leaving 100 < 199+10)
        # so maker.quote succeeds locally while _quote_within_mandate fails BUDGET_LIMIT.
        mandate_id = maker.store.db.execute('SELECT id FROM mandates').fetchone()[0]
        with maker.store.transaction() as db:
            db.execute("UPDATE mandates SET held='900' WHERE id=?", (mandate_id,))
        req = taker.rpc(self.owner, 'requestpublicswapquote',
                        {'provider': offer['provider'], 'offer_id': offer['offer_id'], 'tier': 0})
        self.pump()
        result = taker.rpc(self.owner, 'getswapquotes', {'request_id': req['request_id']})
        self.assertEqual(result['quotes'], [])
        self.assertEqual(result['declined']['code'], 'BUDGET_LIMIT')
        self.assertEqual(maker.store.db.execute('SELECT count(*) FROM maker_quotes').fetchone()[0], 0)
        self.assertEqual(maker.store.db.execute('SELECT count(*) FROM sn_maker_requesters').fetchone()[0], 0)
        slot_row = maker.store.db.execute(
            'SELECT state, rfq_id, requester, quote_id FROM sn_public_slots WHERE offer_id=?',
            (offer['offer_id'],)).fetchone()
        self.assertEqual(slot_row, ('available', None, None, None))

        # Once held budget frees up, the exact same 1-slot firm offer can be quoted cleanly.
        with maker.store.transaction() as db:
            db.execute("UPDATE mandates SET held='0' WHERE id=?", (mandate_id,))
        req2 = taker.rpc(self.owner, 'requestpublicswapquote',
                         {'provider': offer['provider'], 'offer_id': offer['offer_id'], 'tier': 0})
        self.pump()
        self.assertEqual(len(taker.rpc(self.owner, 'getswapquotes', {'request_id': req2['request_id']})['quotes']), 1)

    def _request_firm(self, offer):
        taker = self.apps[1]
        request = taker.rpc(self.owner, 'requestpublicswapquote',
                            {'provider': offer['provider'], 'offer_id': offer['offer_id'], 'tier': 0})
        self.pump()
        return taker.rpc(self.owner, 'getswapquotes', {'request_id': request['request_id']})

    def test_firm_slot_is_not_charged_twice_against_the_mandate(self):
        maker = self.apps[0]
        # Two slots hold 2 * (399 + 10) of the 1000-atom mandate. Counting a
        # requested slot once more as a new quote would exceed it.
        offer = maker.rpc(self.owner, 'publishswapoffer',
                          {'sell_asset': BTX, 'buy_asset': BTC, 'sizes': ['200'], 'kind': 'firm',
                           'slots': 2, 'ttl': 120})['offer']['body']
        self.pump()
        for _ in range(2):
            result = self._request_firm(offer)
            self.assertNotIn('declined', result)
            self.assertEqual(len(result['quotes']), 1)
        self.assertEqual(self._request_firm(offer)['declined']['code'], 'OFFER_CAPACITY')
        self.assertEqual(maker.store.db.execute(
            'SELECT state,count(*) FROM sn_public_slots GROUP BY state').fetchall(), [('quoted', 2)])

    def test_refused_firm_quote_returns_the_slot_for_the_whole_offer_lifetime(self):
        maker = self.apps[0]
        offer = self.offer()['body']
        with maker.store.transaction() as db:
            db.execute("UPDATE mandates SET held='900'")
        self.assertEqual(self._request_firm(offer)['declined']['code'], 'BUDGET_LIMIT')
        self.assertEqual(maker.store.db.execute(
            'SELECT state,quote_id,nonce,expires FROM sn_public_slots').fetchall(),
            [('available', None, None, offer['expires_at'])])

    def test_repeated_firm_request_keeps_the_quote_that_was_already_sent(self):
        maker, taker = self.apps
        offer = self.offer()['body']
        requests = []
        receive = maker._receive_public_request
        def record(body):
            requests.append(body)
            receive(body)
        with patch.object(maker, '_receive_public_request', record):
            quote, = self._request_firm(offer)['quotes']
        with maker.store.transaction() as db:
            db.execute('UPDATE mandates SET revoked=1')
        receive(requests[0])
        self.assertEqual(maker.store.db.execute(
            'SELECT state,quote_id FROM sn_public_slots').fetchall(), [('quoted', quote['id'])])
        self.assertEqual(maker.store.db.execute('SELECT count(*) FROM maker_quotes').fetchone()[0], 1)

if __name__=='__main__':unittest.main()
