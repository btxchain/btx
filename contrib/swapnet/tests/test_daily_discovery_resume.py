"""Discovery on an existing pair of connections after an operator unpauses."""
from pathlib import Path
import tempfile
import unittest

from swapnet.authorization import Principal
from swapnet.errors import SwapError
from swapnet.market_application import Application
from swapnet.policy import Mandate
from swapnet.store import Store
from test_market_application import Driver
from test_public_market import BTC, BTX, Identity, NETWORK, NOW


class DiscoveryResumeTest(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.owner = Principal('owner', True, 'wallet')
        self.apps = []
        self.messages = []
        self.commands = []
        self.now = NOW

    def add_node(self, startup_mode=None):
        index = len(self.apps)
        store = Store(Path(self.temp.name) / f'node-{index}.sqlite')
        def send(peer, command, raw):
            self.commands.append(command)
            self.messages.append((index, peer, command, raw))
            return True
        app = Application(store, NETWORK, Identity(f'node{index}'), None,
                          {BTX: Driver('btx'), BTC: Driver('btc')}, send,
                          clock=lambda: self.now, startup_mode=startup_mode)
        self.apps.append(app)
        self.addCleanup(app.close)
        return app

    def pump(self):
        for _ in range(24):
            for app in self.apps:
                app.tick()
            if not self.messages:
                return
            queued, self.messages = self.messages, []
            for source, target, command, raw in queued:
                self.apps[target].on_message(source, command, raw)
        self.fail('discovery messages did not settle')

    def set_mode(self, app, mode):
        return app.rpc(self.owner, 'setswapmode', {'mode': mode})

    def assert_discovery_resumes(self, taker_first):
        maker, taker = self.add_node(), self.add_node()
        self.set_mode(maker, 'maker')
        mandate = Mandate('owner', BTC, '1000', '500', '10', NOW+3600, '3'*64)
        maker.store.install_mandate(mandate, owner_authorized=True)
        maker.rpc(self.owner, 'setswapmarket', {
            'market': {'sell_asset': BTX, 'buy_asset': BTC, 'numerator': '2',
                       'denominator': '1', 'maker_fee_atoms': '1',
                       'max_receive_network_fee_atoms': '2', 'max_input_atoms': '200',
                       'expires_at': NOW+3600},
            'mandate_id': mandate.id, 'max_local_fee_atoms': '10',
            'refund_fee_atoms': '5', 'claim_fee_atoms': '5'})
        original = maker.rpc(self.owner, 'publishswapoffer', {
            'sell_asset': BTX, 'buy_asset': BTC, 'sizes': ['100'],
            'kind': 'indicative', 'slots': 1, 'ttl': 300})['offer']

        self.set_mode(maker, 'recovery')
        self.set_mode(taker, 'recovery')
        maker.peer_connected(1)
        taker.peer_connected(0)
        self.pump()
        self.assertEqual(taker.rpc(self.owner, 'listswappublicoffers', {})['offers'], [])
        self.assertNotIn('swcap', self.commands)
        first, second = ((taker, 'taker'), (maker, 'maker'))
        if not taker_first:
            first, second = second, first
        self.set_mode(*first)
        self.pump()
        self.set_mode(*second)
        self.pump()
        self.now += 61
        self.pump()
        self.assertEqual(maker.peers, {1})
        self.assertEqual(taker.peers, {0})
        for app in self.apps:
            self.assertEqual(app.store.db.execute('SELECT count(*) FROM reservations').fetchone()[0], 0)
            self.assertEqual(app.store.db.execute('SELECT count(*) FROM sn_operations').fetchone()[0], 0)
        self.assertFalse({'sworeq', 'swrfq', 'swterms'} & set(self.commands))
        self.assertEqual(taker.rpc(self.owner, 'listswappublicoffers', {})['offers'], [original])
        before = list(self.commands)
        self.set_mode(taker, 'taker')
        self.assertEqual(self.commands, before)

        # The same peers have now exchanged capabilities. A second pause/resume
        # announces once per peer and settles without a capability echo loop.
        self.set_mode(maker, 'recovery')
        self.set_mode(taker, 'recovery')
        initial_caps = self.commands.count('swcap')
        self.set_mode(*first)
        self.pump()
        self.set_mode(*second)
        self.pump()
        self.now += 61
        self.pump()
        self.assertEqual(self.commands.count('swcap') - initial_caps, 2)
        self.assertEqual(taker.rpc(self.owner, 'listswappublicoffers', {})['offers'], [original])

    def test_taker_resumes_first(self):
        self.assert_discovery_resumes(taker_first=True)

    def test_maker_resumes_first(self):
        self.assert_discovery_resumes(taker_first=False)

    def test_startup_recovery_remains_locked(self):
        node = self.add_node(startup_mode='recovery')
        node.peer_connected(1)
        with self.assertRaisesRegex(SwapError, 'MODE_LOCKED'):
            self.set_mode(node, 'taker')
        self.assertEqual(node.rpc(self.owner, 'getswapmode', {})['mode'], 'recovery')
        self.assertEqual(self.messages, [])


if __name__ == '__main__':
    unittest.main()
