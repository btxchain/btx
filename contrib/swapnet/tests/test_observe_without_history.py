"""A failed wallet-history read must not turn an unspent lock into "absent".

With the bound wallet unloaded and no txindex, `_read_tx` cannot find the
funding transaction, but the lock is still in the UTXO set. `observe()` must
read it from there, the same way it does after a successful history read.
Run with unittest or pytest; no daemon required.
"""
import unittest
from decimal import Decimal
from types import SimpleNamespace as NS
from swapnet.drivers import UTXODriver
from swapnet.errors import SwapError
from swapnet.machine import Session, decide
from swapnet.policy import ChainClock, SafetyPolicy

TXID = 'ab' * 32
SCRIPT = '5120' + '11' * 32
NOW = 1_800_000_000
TERMS = NS(lock_commitment=SCRIPT, amount_atoms='150000000')


def driver(coin, *, coin_error=None):
    d = UTXODriver.__new__(UTXODriver)
    d.now = lambda: NOW
    d.clock = lambda: ChainClock('btx', 500, NOW - 60, NOW, 45, 180)
    d.verify_terms = lambda terms: None

    def unloaded(txid):
        raise SwapError('CHAIN_RPC', 'No such mempool transaction')
    d._read_tx = unloaded

    def rpc(method, *args):
        if method == 'gettxout':
            if coin_error:
                raise SwapError(coin_error, 'Unavailable')
            return coin
        if method == 'getbestblockhash':
            return 'tip'
        raise AssertionError(method)
    d.rpc = rpc
    return d


def coin(script=SCRIPT, value='1.5', confirmations=25):
    return {'bestblock': 'tip', 'confirmations': confirmations,
            'scriptPubKey': {'hex': script}, 'value': Decimal(value), 'coinbase': False}


class ObserveWithoutHistoryTests(unittest.TestCase):
    def observe(self, d):
        return d.observe(TERMS, {'txid': TXID, 'vout': 0}).observation

    def test_unspent_lock_is_present_without_history(self):
        obs = self.observe(driver(coin()))
        self.assertTrue(obs.present and obs.exact_terms and obs.canonical)
        self.assertFalse(obs.conflicting or obs.claimed or obs.refunded)
        self.assertEqual(obs.confirmations, 25)

    def test_settled_lock_lets_the_responder_claim(self):
        a = self.observe(driver(coin()))
        policy = SafetyPolicy()
        self.assertTrue(a.settled('btx', policy, NOW))
        s = Session('cd' * 32, 'responder', secret_exposed=True, funding_broadcast=True)
        b = self.observe(driver(None))
        clock = ChainClock('btx', 500, NOW - 60, NOW, 45, 180)
        long = NS(domain='height', value=10_000)
        short = NS(domain='height', value=9_000)
        self.assertEqual(decide(s, a, b, clock, clock, long, short, policy, NOW), 'claim_long_leg')

    def test_wrong_output_is_present_but_not_exact(self):
        obs = self.observe(driver(coin(script='5120' + '22' * 32)))
        self.assertTrue(obs.present)
        self.assertFalse(obs.exact_terms)
        self.assertTrue(obs.conflicting)

    def test_missing_coin_stays_absent(self):
        self.assertFalse(self.observe(driver(None)).present)

    def test_utxo_read_failure_stays_absent(self):
        self.assertFalse(self.observe(driver(coin(), coin_error='RPC_UNAVAILABLE')).present)


if __name__ == '__main__':
    unittest.main()
