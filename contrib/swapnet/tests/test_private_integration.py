"""Private transport application integration; financial ledgers are test doubles.

Native TLS/endpoint authentication is exercised by swapnet_private_tests.cpp.
This suite executes the production application, journals and coordinator.
"""
from dataclasses import asdict
import pytest
from swapnet.application import Application, NativeIdentity
from swapnet.market_application import Application as MarketApplication
from swapnet.authorization import Principal
from swapnet.canonical import loads, dumps
from swapnet.errors import SwapError
from swapnet.policy import Mandate, SafetyPolicy
from swapnet.private_transport import PrivateRoutingPolicy, PRIVATE_PEER_BASE, FINANCIAL_COMMANDS
from swapnet.store import Store
from swapnet.vault import ForeignKeyVault
from test_execution_v2 import Identity, Ledger, Driver, Time, NETWORK, A, B

class PrivateFixtureIdentity(Identity):
    # Explicit protocol-level test double. Real ML-DSA signatures are tested by
    # the native private identity service, not claimed for this ledger fixture.
    def sign(self, message):
        value = super().sign(message)
        return 'BTXCCSIG1:LEDGER_FIXTURE:' + value if NativeIdentity.private_financial_message(message) else value
    def verify(self, address, signature, message):
        if NativeIdentity.private_financial_message(message):
            if not signature.startswith('BTXCCSIG1:LEDGER_FIXTURE:'):
                return False
            signature = signature[len('BTXCCSIG1:LEDGER_FIXTURE:'):]
        return super().verify(address, signature, message)


PEER = PRIVATE_PEER_BASE + 1
PUBLIC = 7


def config(name):
    return {'required': True, 'local_identity': name,
            'peers': {str(PEER): 'bob' if name == 'alice' else 'alice'},
            'settlement_policy':{'mode':'COMPATIBILITY','allowed_assets':[B]},'high_assurance':False}


@pytest.fixture
def private_apps(tmp_path):
    clock = Time()
    ledgers = {A: Ledger(A, clock), B: Ledger(B, clock)}
    nodes, wire, public_financial, delivered = {}, [], [], []
    identities = {name: PrivateFixtureIdentity(name) for name in ('alice', 'bob')}

    def create(name):
        folder = tmp_path / name
        folder.mkdir(mode=0o700, exist_ok=True)
        store = Store(folder / 'state.sqlite')
        vault = ForeignKeyVault(folder / 'foreign-vault.json', b'1' * 32)
        def send(peer, command, raw):
            if peer == PUBLIC and command in FINANCIAL_COMMANDS:
                public_financial.append((name, command, raw))
            wire.append((name, peer, command, raw))
            return True
        app = Application(store, NETWORK, identities[name], vault,
                          {asset: Driver(ledger, name) for asset, ledger in ledgers.items()},
                          send, clock=clock, private_transport=config(name),
                          policy=SafetyPolicy(btx_confirmations=2, btc_confirmations=2,
                                              settlement_margin_seconds=10, reveal_margin_seconds=10))
        nodes[name] = app
        app.peer_connected(PEER)
        app.peer_connected(PUBLIC)
        return app

    for name in ('alice', 'bob'):
        create(name)

    def deliver():
        count = 0
        while wire:
            sender, peer, command, raw = wire.pop(0)
            if peer == PUBLIC:
                assert command not in FINANCIAL_COMMANDS
                continue
            recipient = 'bob' if sender == 'alice' else 'alice'
            if PEER not in nodes[recipient].peers:
                continue
            delivered.append((sender, command, raw))
            nodes[recipient].on_message(PEER, command, raw)
            count += 1
            assert count < 256

    def step():
        deliver()
        for app in nodes.values():
            app.tick()
        deliver()
        for ledger in ledgers.values():
            ledger.mine()
        clock.n += 1

    yield nodes, clock, ledgers, wire, public_financial, delivered, create, deliver, step
    for app in nodes.values():
        app.close()


def test_private_financial_lifecycle_restart_replay_and_recovery(private_apps):
    nodes, clock, ledgers, wire, leaked, delivered, create, deliver, step = private_apps
    mandates = {}
    for name, asset in [('alice', A), ('bob', B)]:
        mandate = Mandate(name, asset, '10000000', '100000', '1000', clock() + 10000, '66' * 32)
        mandates[name] = nodes[name].rpc(Principal(name, True), 'createswapmandate',
                                       {'mandate': asdict(mandate)})['mandate_id']
    market = {'sell_asset': A, 'buy_asset': B, 'numerator': '2', 'denominator': '1',
              'maker_fee_atoms': '10', 'max_receive_network_fee_atoms': '100',
              'max_input_atoms': '100000', 'expires_at': clock() + 10000}
    nodes['bob'].rpc(Principal('bob', True), 'setswapmarket',
                     {'market': market, 'mandate_id': mandates['bob'],
                      'max_local_fee_atoms': '500', 'refund_fee_atoms': '100', 'claim_fee_atoms': '100'})
    deliver()
    request = nodes['alice'].rpc(Principal('alice'), 'requestswapquote',
                                 {'sell_asset': A, 'buy_asset': B, 'sell_atoms': '10000'})
    for _ in range(4):
        step()
    quotes = nodes['alice'].rpc(Principal('alice'), 'getswapquotes',
                                {'request_id': request['request_id']})['quotes']
    assert quotes
    sid = nodes['alice'].rpc(Principal('alice'), 'acceptswapquote',
                             {'quote_id': quotes[0]['id'], 'mandate_id': mandates['alice'],
                              'max_local_fee_atoms': '500', 'refund_fee_atoms': '100'})['swap_id']
    for _ in range(4):
        step()
    # The application sees channel loss; no financially meaningful message may
    # use the simultaneously connected public peer. Durable obligations survive.
    nodes['alice'].peer_disconnected(PEER)
    nodes['bob'].peer_disconnected(PEER)
    for _ in range(3):
        step()
    nodes['alice'].close()
    create('alice')
    nodes['bob'].peer_connected(PEER)
    for _ in range(40):
        step()
    for name, app in nodes.items():
        assert app.rpc(Principal(name), 'getswap', {'swap_id': sid})['stage'] == 'complete'
    assert len(ledgers[A].records) == len(ledgers[B].records) == 1
    # A replayed commitment is still the same durable operation after restart.
    for sender, command, raw in delivered:
        if command == 'swterms':
            recipient = 'bob' if sender == 'alice' else 'alice'
            nodes[recipient].on_message(PEER, command, raw)
    for _ in range(3):
        step()
    assert len(ledgers[A].records) == len(ledgers[B].records) == 1
    assert not leaked
    assert nodes['alice'].rpc(Principal('alice'), 'getswaprouteinfo')['private_transport']['financial_public_fallback'] is False


def test_authenticated_private_sender_is_required_before_financial_dispatch(private_apps):
    nodes, clock, ledgers, wire, leaked, delivered, create, deliver, step = private_apps
    deliver()
    nodes['alice'].rpc(Principal('alice'), 'requestswapquote',
                       {'sell_asset': A, 'buy_asset': B, 'sell_atoms': '10000'})
    nodes['alice'].tick()
    _, _, command, raw = next(row for row in wire if row[2] == 'swrfq')
    with pytest.raises(SwapError, match='PRIVATE_REQUIRED'):
        nodes['bob'].on_message(PUBLIC, command, raw)
    value = loads(raw)
    value['packet']['body']['sender'] = 'unapproved'
    with pytest.raises(SwapError, match='PRIVATE_SCOPE'):
        nodes['bob'].on_message(PEER, command, dumps(value))
    value = loads(raw)
    value['packet']['body']['recipient'] = 'intermediary'
    with pytest.raises(SwapError, match='PRIVATE_SCOPE'):
        nodes['bob'].on_message(PEER, command, dumps(value))
    value = loads(raw)
    value['hops'] = 4
    with pytest.raises(SwapError, match='PRIVATE_SCOPE'):
        nodes['bob'].on_message(PEER, command, dumps(value))
    assert not ledgers[A].records and not ledgers[B].records and not leaked


def test_market_override_and_public_request_cannot_bypass_private_routing(tmp_path):
    store = Store(tmp_path / 'state.sqlite')
    clock = Time()
    sent = []
    app = MarketApplication(store, NETWORK, PrivateFixtureIdentity('alice'),
                            ForeignKeyVault(tmp_path / 'foreign.json', b'1' * 32), {},
                            lambda peer, command, raw: (sent.append((peer, command, raw)) or True),
                            clock=clock, private_transport=config('alice'), startup_mode='observe')
    try:
        app.peer_connected(PEER)
        app.peer_connected(PUBLIC)
        app.market_peers = {PEER, PUBLIC}
        app.alternatives['bob'] = {PUBLIC: clock() + 100}
        packet = {'body': {'network': NETWORK, 'sender': 'alice', 'recipient': 'bob'}, 'signature': 'BTXCCSIG1:LEDGER_FIXTURE:fixture'}
        sent.clear()
        assert app._route('bob', 'sworeq', packet)
        assert [peer for peer, _, _ in sent] == [PEER]
        assert loads(sent[0][2])['hops'] == 0
        assert not app._route('unenrolled', 'sworeq', packet)
        # Public market subclass handles sworeq before base Application; its
        # ingress boundary must run before that handler too.
        with pytest.raises(SwapError, match='PRIVATE_REQUIRED'):
            app.on_message(PUBLIC, 'sworeq', dumps({'packet': packet, 'hops': 0}))
    finally:
        app.close()


def test_private_config_rejects_ambiguous_identity_and_public_ids():
    for invalid in ({'required': False, 'local_identity': 'alice', 'peers': {str(PEER): 'bob'}},
                    {'required': True, 'local_identity': 'alice', 'peers': {'7': 'bob'}},
                    {'required': True, 'local_identity': 'alice', 'peers': {str(PEER): 'alice'}},
                    {'required': True, 'local_identity': 'alice', 'peers': {str(PEER): 'bob', str(PEER+1): 'bob'}}):
        with pytest.raises(SwapError):
            PrivateRoutingPolicy(NETWORK, invalid)


def test_embedded_offline_recovery_is_explicit_locked_and_observable(tmp_path, monkeypatch):
    import json
    from swapnet.embedded import Host
    monkeypatch.setattr(Host, 'auto_bitcoin', lambda self: None)
    calls = []
    def forbidden(*args):
        calls.append(args)
        raise AssertionError('No native wallet/network operation is authorized by recovery startup')
    cfg = {'network': NETWORK, 'datadir': str(tmp_path), 'chain': 'regtest',
           'market_startup_mode': 'recovery', 'private_transport': config('alice'),
           'private_recovery_offline': True}
    host = Host(json.dumps(cfg), forbidden, forbidden)
    try:
        health = json.loads(host.rpc('owner', True, '', 'getswaphealth', '{}'))['result']
        assert health['private_recovery_offline'] is True
        assert health['private_transport']['financial_public_fallback'] is False
        assert health['private_transport']['connected_counterparties'] == 0
        mode = json.loads(host.rpc('owner', True, '', 'getswapmode', '{}'))['result']
        assert mode['startup_recovery_lock'] is True
        changed = json.loads(host.rpc('owner', True, '', 'setswapmode', '{"mode":"maker"}'))
        assert changed['error']['code'] == 'MODE_LOCKED'
        new_trade = json.loads(host.rpc('owner', True, '', 'acceptswapquote',
                                        '{"quote_id":"unknown","mandate_id":"unknown","max_local_fee_atoms":"1"}'))
        assert new_trade['error']['code'] == 'MODE_DISABLED'
        assert calls == []
    finally:
        host.close()


def test_native_identity_uses_qualified_private_callbacks_and_rejects_downgrade():
    class Journal:
        def setting(self, name):
            return 'alice' if name == 'identity' else None
    calls = []
    def core(method, *args):
        calls.append((method, args))
        if method == '_swapnet_private_sign':
            return 'BTXCCSIG1:EXPLICIT_TEST_CALLBACK'
        if method == '_swapnet_private_verify':
            return args[1] == 'BTXCCSIG1:EXPLICIT_TEST_CALLBACK'
        if method == 'verifymessage':
            return args[1] == 'native-public-signature'
        raise AssertionError(method)
    def wallet(method, *args):
        calls.append((method, args))
        assert method == 'signmessage'
        return 'native-public-signature'
    identity = NativeIdentity(NETWORK, Journal(), core, wallet, private=True)
    for domain in ('ENVELOPE/2', 'PUBLIC-RFQ/1', 'QUOTE/1', 'AGREEMENT/1', 'SETTLEMENT-RECEIPT/1'):
        message = 'BTX/SWAPNET/' + domain + ':' + 'ab' * 32
        signature = identity.sign(message)
        assert signature.startswith('BTXCCSIG1:')
        assert identity.verify('alice', signature, message)
        count = len(calls)
        assert not identity.verify('alice', 'native-public-signature', message)
        assert len(calls) == count  # No legacy verifier fallback at all.
    public = 'BTX/SWAPNET/PROVIDER/1:' + 'ab' * 32
    assert identity.sign(public) == 'native-public-signature'
    assert identity.verify('alice', 'native-public-signature', public)
    offline = NativeIdentity(NETWORK, Journal(), core, wallet, private=True, offline_recovery=True)
    assert offline.verify('alice', 'native-public-signature', 'BTX/SWAPNET/AGREEMENT/1:' + 'ab' * 32)
    with pytest.raises(SwapError, match='PRIVATE_SIGNER_UNAVAILABLE'):
        offline.sign('BTX/SWAPNET/AGREEMENT/1:' + 'ab' * 32)


def test_private_wire_rejects_legacy_financial_signature(private_apps):
    nodes, clock, ledgers, wire, leaked, delivered, create, deliver, step = private_apps
    deliver()
    nodes['alice'].rpc(Principal('alice'), 'requestswapquote',
                       {'sell_asset': A, 'buy_asset': B, 'sell_atoms': '10000'})
    nodes['alice'].tick()
    _, _, command, raw = next(row for row in wire if row[2] == 'swrfq')
    value = loads(raw)
    value['packet']['signature'] = 'ordinary-native-wallet-signature'
    with pytest.raises(SwapError, match='PRIVATE_SIGNATURE'):
        nodes['bob'].on_message(PEER, command, dumps(value))
    assert not ledgers[A].records and not ledgers[B].records


def test_private_activation_reports_legacy_obligations_and_offline_preserves_terms(tmp_path, monkeypatch):
    import json
    from swapnet.embedded import Host
    from swapnet.journal import Journal, local_dump
    monkeypatch.setattr(Host, 'auto_bitcoin', lambda self: None)
    directory=tmp_path/'swapnet';directory.mkdir(mode=0o700)
    store=Store(directory/'state.sqlite');journal=Journal(store)
    sid='bc'*32
    state={'principal':'alice','peer':'bob','stage':'committed','agreement_id':'ca'*32,
           'quote':{'quote':{'sell_asset':A,'buy_asset':B},'signature':'historical-native-quote'},
           'signatures':{'initiator':'historical-native-a','responder':'historical-native-b'},
           'secret_exposed':False,'funding_prepared':True,'funding_broadcast':True}
    journal.save(sid,state);before=local_dump(journal.load(sid)[1]);store.close()
    calls=[]
    def forbidden(*args):
        calls.append(args)
        raise AssertionError('Preflight and offline recovery startup do not authorize native calls')
    cfg={'network':NETWORK,'datadir':str(tmp_path),'chain':'regtest',
         'market_startup_mode':'recovery','private_transport':config('alice')}
    with pytest.raises(SwapError,match='PRIVATE_MIGRATION_REQUIRED'):
        Host(json.dumps(cfg),forbidden,forbidden)
    cfg['private_recovery_offline']=True
    host=Host(json.dumps(cfg),forbidden,forbidden)
    try:
        health=json.loads(host.rpc('owner',True,'','getswaphealth','{}'))['result']
        report=health['private_migration']
        assert report['status']=='MIGRATION_RECOVERY_REQUIRED'
        assert report['new_private_commitments_permitted'] is False
        assert report['active_obligations_requiring_review']==1
        assert report['obligations'][0]['swap_id']==sid
        assert report['obligations'][0]['signature_profile']=='HISTORICAL_NATIVE_OR_UNQUALIFIED'
        assert report['obligations'][0]['route_restricted'] is False
        assert local_dump(host.journal.load(sid)[1])==before
        assert report['automatic_resigning'] is report['historical_terms_modified'] is False
        assert calls==[]
    finally:
        host.close()


def test_strict_routes_default_native_only_and_high_profile_rejects_compatibility(tmp_path):
    strict=config('alice');strict.pop('settlement_policy');strict.pop('high_assurance')
    clock=Time();foreign=Driver(Ledger(B,clock),'alice')
    app=Application(Store(tmp_path/'strict.sqlite'),NETWORK,PrivateFixtureIdentity('alice'),
                    ForeignKeyVault(tmp_path/'foreign.json',b'1'*32),{B:foreign},
                    lambda *args:True,clock=clock,private_transport=strict)
    try:
        with pytest.raises(SwapError,match='PRIVATE_SETTLEMENT_ROUTE'):
            app.rpc(Principal('alice'),'requestswapquote',{'sell_asset':A,'buy_asset':B,'sell_atoms':'10000'})
        with pytest.raises(SwapError,match='PRIVATE_SETTLEMENT_ROUTE'):
            app.coordinator.check_finality(A,B)
        # Existing recovery drivers remain accessible; route checks guard new
        # commitments and never become a condition of original refund authority.
        assert app.coordinator._driver(B) is foreign
        info=app.rpc(Principal('alice'),'getswaprouteinfo')['private_transport']
        assert info['settlement_policy']=='NATIVE_ONLY'
        assert info['complete_pq_settlement_required'] is True
        assert info['settlement_routes']==[{'asset':A,'assurance':'NATIVE_PQ_AUTHORIZATION',
                                           'permitted_for_new_commitment':True}]
    finally:app.close()
    compatibility=PrivateRoutingPolicy(NETWORK,config('alice'))
    assert {row['asset']:row['assurance'] for row in compatibility.require_settlement(A,B)}[B]=='QUANTUM_VULNERABLE_EXTERNAL'
    other='btc:'+'33'*32+':0:native'
    with pytest.raises(SwapError,match='PRIVATE_SETTLEMENT_ROUTE'):
        compatibility.require_settlement(A,other)
    high=config('alice');high['high_assurance']=True
    with pytest.raises(SwapError,match='PRIVATE_ROUTE_POLICY'):
        PrivateRoutingPolicy(NETWORK,high)


def test_restricted_existing_route_has_identifiable_recovery_and_terminal_history_is_retained(tmp_path):
    from swapnet.journal import Journal,local_dump
    store=Store(tmp_path/'state.sqlite');journal=Journal(store)
    try:
        sid='cd'*32
        state={'principal':'alice','peer':'bob','stage':'committed',
               'quote':{'quote':{'sell_asset':A,'buy_asset':B},'signature':'BTXCCSIG1:fixture'},
               'signatures':{'initiator':'BTXCCSIG1:a','responder':'BTXCCSIG1:b'}}
        revision=journal.save(sid,state)
        strict=config('alice');strict.pop('settlement_policy')
        policy=PrivateRoutingPolicy(NETWORK,strict)
        before=local_dump(journal.load(sid)[1]);report=policy.migration_preflight(journal)
        assert report['obligations'][0]['route_restricted'] is True
        assert report['obligations'][0]['signature_profile']=='BTX-SWAPNET-SIG1'
        assert local_dump(journal.load(sid)[1])==before
        state['stage']='complete';journal.save(sid,state,revision)
        assert policy.migration_preflight(journal)['status']=='READY'
        assert journal.load(sid)[1]==state
    finally:store.close()


def test_historical_terminal_reorg_does_not_automatically_resign_terms(tmp_path):
    app=Application(Store(tmp_path/'state.sqlite'),NETWORK,PrivateFixtureIdentity('alice'),
                    ForeignKeyVault(tmp_path/'foreign.json',b'1'*32),{},lambda *args:True,
                    clock=Time(),private_transport=config('alice'))
    try:
        sid='ef'*32
        state={'principal':'alice','peer':'bob','stage':'complete',
               'quote':{'quote':{'sell_asset':A,'buy_asset':B},'signature':'old-native-quote'},
               'signatures':{'initiator':'old-native-a','responder':'old-native-b'}}
        rev=app.journal.save(sid,state)
        assert app.private_transport.migration_preflight(app.journal)['status']=='READY'
        state['stage']='committed';app.journal.save(sid,state,rev)
        assert app.emit('bob','funded',sid,{'original_agreement':'unchanged'}) is None
        assert app.journal.pending_outbox_count()==0
        assert app.journal.load(sid)[1]==state
        assert app.last_tick_error=='PRIVATE_MIGRATION_REQUIRED'
    finally:app.close()
