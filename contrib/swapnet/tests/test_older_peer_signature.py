"""A 0.34.19 node must stay readable for a 0.34.18 peer in their common swap.

A 0.34.18 node has no _swapnet_public_verify. It rejects every BTXCCPUB1
signature, so it would never learn that the other leg is funded. The ledger is
simulated; Application, Coordinator, Journal and NativeIdentity are the real ones.
"""
from dataclasses import asdict

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from swapnet.application import NativeIdentity
from swapnet.authorization import Principal
from swapnet.canonical import digest
from swapnet.errors import SwapError
from swapnet.journal import Journal
from swapnet.market_application import Application
from swapnet.policy import Mandate, SafetyPolicy
from swapnet.quote import Quote
from swapnet.store import Store
from swapnet.vault import ForeignKeyVault
from test_execution_v2 import A, B, NETWORK, Driver, Ledger, Time

PEERS = {'alice': 1, 'bob': 2}
NAMES = {number: name for name, number in PEERS.items()}
PUBLIC = 'BTXCCPUB1:'


class Node:
    def __init__(self, net, name):
        self.net, self.name, self.key, self.rejected = net, name, Ed25519PrivateKey.generate(), []
        self.owner = Principal(name, True)
        self.open(False)

    def open(self, current):
        """current is False for a node that behaves like 0.34.18."""
        self.current = current
        folder = self.net.path / self.name
        folder.mkdir(mode=0o700, exist_ok=True)
        store = Store(folder / 'state.db')
        self.app = Application(
            store, NETWORK, NativeIdentity(NETWORK, Journal(store), self.rpc, self.wallet, cryptocore_active=current),
            ForeignKeyVault(folder / 'vault.json', b'0123456789abcdef' * 2),
            {A: Driver(self.net.a, self.name), B: Driver(self.net.b, self.name)}, self.send, clock=self.net.time,
            policy=SafetyPolicy(btx_confirmations=2, btc_confirmations=2, settlement_margin_seconds=10,
                                reveal_margin_seconds=10, terminal_recheck_seconds=0), cryptocore_active=current)

    def upgrade(self):
        self.app.close()
        self.open(True)
        self.net.connect()

    def wallet(self, method, *args):
        if method == 'getnewaddress':
            return self.name
        prefix = {'signmessage': 'wallet:', '_swapnet_public_sign': PUBLIC}[method]
        assert self.current or prefix != PUBLIC
        return prefix + self.key.sign(args[1].encode()).hex()

    def rpc(self, method, address, signature, message):
        prefix = {'verifymessage': 'wallet:', '_swapnet_public_verify': PUBLIC}[method]
        if (prefix == PUBLIC and not self.current) or not signature.startswith(prefix):
            raise SwapError('RPC', 'Malformed signature or unknown method')
        self.net.nodes[address].key.public_key().verify(bytes.fromhex(signature[len(prefix):]), message.encode())
        return True

    def send(self, peer, command, raw):
        self.net.wire.append((PEERS[self.name], NAMES[peer], command, raw))
        return True

    def stage(self):
        return self.app.journal.load(self.net.sid)[1]['stage']


class Net:
    def __init__(self, path):
        self.path, self.time, self.wire, self.nodes = path, Time(), [], {}
        self.a, self.b = Ledger(A, self.time), Ledger(B, self.time)
        for name in PEERS:
            self.nodes[name] = Node(self, name)
        self.connect()

    def connect(self):
        for name, node in self.nodes.items():
            for other, number in PEERS.items():
                if other != name:
                    node.app.peer_disconnected(number)
                    node.app.peer_connected(number)

    def pump(self):
        for _ in range(60):
            if not self.wire:
                return
            messages, self.wire = self.wire, []
            for source, target, command, raw in messages:
                node = self.nodes[target]
                try:
                    node.app.on_message(source, command, raw)
                except SwapError as error:
                    node.rejected.append((command, error.code))
        raise AssertionError('Wire did not quiesce')

    def step(self):
        for node in self.nodes.values():
            node.app.tick()
        self.pump()
        self.a.mine()
        self.b.mine()
        self.time.n += 5

    def request(self):
        return {'network': NETWORK, 'requester': digest('BTX/SWAPNET/REQUESTER/2', {'identity': 'alice', 'nonce': '44' * 32}),
                'sell_asset': A, 'buy_asset': B, 'sell_atoms': '10000', 'nonce': '44' * 32,
                'issued_at': self.time(), 'expires_at': self.time() + 120}

    def market(self):
        bob = self.nodes['bob']
        bob.app.rpc(bob.owner, 'setswapmode', {'mode': 'maker'})
        bob.app.rpc(bob.owner, 'setswapmarket', {
            'market': {'sell_asset': A, 'buy_asset': B, 'numerator': '2', 'denominator': '1', 'maker_fee_atoms': '10',
                       'max_receive_network_fee_atoms': '100', 'max_input_atoms': '100000', 'expires_at': self.time() + 10000},
            'mandate_id': self.mandate(bob, B), 'max_local_fee_atoms': '500', 'refund_fee_atoms': '100', 'claim_fee_atoms': '100'})

    def mandate(self, node, asset):
        mandate = Mandate(node.name, asset, '10000000', '100000', '1000', self.time() + 100000, '33' * 32)
        return node.app.authority.install(node.owner, asdict(mandate))

    def start(self):
        alice, bob = self.nodes['alice'], self.nodes['bob']
        self.market()
        rfq = self.request()
        quote = Quote(NETWORK, 'bob', rfq['requester'], '55' * 32, 1, A, B, '10000', '20000', '10', '100',
                      self.time(), self.time() + 120)
        envelope = {'quote': asdict(quote), 'signature': bob.app.identity.sign(quote.signing_message)}
        self.sid = alice.app.coordinator.start(Principal('alice'), envelope, rfq, self.mandate(alice, A), '500', '100')['swap_id']
        self.pump()


@pytest.fixture
def net(tmp_path):
    n = Net(tmp_path)
    yield n
    for node in n.nodes.values():
        node.app.close()


@pytest.mark.parametrize('steps', range(9))
@pytest.mark.parametrize('upgraded', [['alice'], ['bob'], ['alice', 'bob']])
def test_swap_completes_when_a_side_is_upgraded(net, upgraded, steps):
    net.start()
    for _ in range(steps):
        net.step()
    for name in upgraded:
        net.nodes[name].upgrade()
    for _ in range(40):
        net.step()
    assert {name: node.stage() for name, node in net.nodes.items()} == {'alice': 'complete', 'bob': 'complete'}
    assert [r['state'] for ledger in (net.a, net.b) for r in ledger.records.values()] == ['claimed', 'claimed']
    for node in net.nodes.values():
        assert not [r for r in node.rejected if r[0] in ('swterms', 'swreceipt')]


def test_upgraded_taker_starts_a_swap_with_an_older_maker(net):
    net.nodes['alice'].upgrade()
    net.start()
    for _ in range(40):
        net.step()
    assert {name: node.stage() for name, node in net.nodes.items()} == {'alice': 'complete', 'bob': 'complete'}


@pytest.mark.parametrize('taker_current', [False, True])
def test_quote_uses_the_format_of_the_request(net, taker_current):
    alice, bob = net.nodes['alice'], net.nodes['bob']
    bob.upgrade()
    if taker_current:
        alice.upgrade()
    net.market()
    net.pump()
    seen = []
    rfq = net.request()
    request_id = digest('BTX/SWAPNET/RFQ/1', rfq)
    with alice.app.store.transaction() as db:
        db.execute('INSERT INTO rfqs VALUES(?,?,?,?)', (request_id, rfq['expires_at'], 'alice', '{}'))
    alice.app.emit('bob', 'rfq', request_id, {'request_id': request_id, 'rfq': rfq})
    alice.app.service.ingest_quote = lambda quote, request_id: seen.append(quote['signature'])
    for _ in range(3):
        net.step()
    assert {signature.startswith(PUBLIC) for signature in seen} == {taker_current}
    assert not [r for r in alice.rejected if r[0] == 'swquote']


@pytest.mark.parametrize('upgraded', ['alice', 'bob'])
def test_offer_from_before_the_upgrade_gets_a_quote(net, upgraded):
    alice, bob = net.nodes['alice'], net.nodes['bob']
    net.market()
    net.step()
    bob.app.rpc(bob.owner, 'publishswapoffer', {'sell_asset': A, 'buy_asset': B, 'sizes': ['10000'], 'kind': 'firm',
                                                'slots': 1, 'ttl': 120})
    net.step()
    net.nodes[upgraded].upgrade()
    net.pump()
    offer = alice.app.rpc(alice.owner, 'listswappublicoffers', {})['offers'][0]['body']
    request = alice.app.rpc(alice.owner, 'requestpublicswapquote', {'provider': 'bob', 'offer_id': offer['offer_id']})
    for _ in range(3):
        net.step()
    assert len(alice.app.rpc(alice.owner, 'getswapquotes', {'request_id': request['request_id']})['quotes']) == 1
    assert not [r for r in alice.rejected + bob.rejected if r[0] in ('sworeq', 'swquote')]


def test_current_peers_keep_the_public_signature(net):
    for name in PEERS:
        net.nodes[name].upgrade()
    net.start()
    for _ in range(40):
        net.step()
    assert net.nodes['alice'].stage() == net.nodes['bob'].stage() == 'complete'
    session = net.nodes['alice'].app.journal.load(net.sid)[1]
    assert all(signature.startswith(PUBLIC) for signature in session['signatures'].values())
