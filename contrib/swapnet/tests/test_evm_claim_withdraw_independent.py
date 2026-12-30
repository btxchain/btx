"""Finalized incoming EVM claim credits must be withdrawn independently of the
counterparty leg's settlement (including when the local BTX leg refunds).
Run with unittest or pytest; no daemon required.
"""
import unittest
from dataclasses import asdict
from types import SimpleNamespace
from swapnet.coordinator import Coordinator
from swapnet.drivers import Report
from swapnet.machine import LegObservation
from swapnet.policy import ChainClock, SafetyPolicy as Policy
from swapnet.terms import Agreement, LegTerms


ETH_ASSET = 'evm:' + '11' * 32 + ':1:native'
BTX_ASSET = 'btx:' + '00' * 32 + ':0:native'


def _agreement():
    btx = LegTerms(
        asset=BTX_ASSET,
        amount_atoms='100000',
        hashlock='11' * 32,
        lock_domain='height',
        lock_value=500,
        lock_commitment='22' * 32,
        claim_key='33' * 32,
        refund_key='44' * 32,
        payout='btx1qclaim',
        refund_payout='btx1qrefund',
        max_claim_fee_atoms='10000',
        max_refund_fee_atoms='10000',
    )
    eth = LegTerms(
        asset=ETH_ASSET,
        amount_atoms='1000000000000000000',
        hashlock='11' * 32,
        lock_domain='timestamp',
        lock_value=1_800_000_000,
        lock_commitment='55' * 32,
        claim_key='0x' + '11' * 20,
        refund_key='0x' + '22' * 20,
        payout='0x' + '11' * 20,
        refund_payout='0x' + '22' * 20,
        max_claim_fee_atoms='10000000000000000',
        max_refund_fee_atoms='10000000000000000',
    )
    return Agreement(
        network='aa' * 32,
        quote_id='bb' * 32,
        initiator='init',
        responder='resp',
        nonce='cc' * 32,
        long_leg=btx,
        short_leg=eth,
    )


class EvmClaimIndependentWithdrawTests(unittest.TestCase):
    def _make_coord(self, *, own_refunded, withdraw_complete):
        agr = _agreement()
        state = {
            'agreement': asdict(agr),
            'role': 'initiator',
            'stage': 'claim_broadcast',
            'grant_id': 'grant-1',
            'secret_exposed': True,
            'funding_prepared': True,
            'funding_broadcast': True,
            'recovery_ready': True,
            'refs': {'a': {'txid': 'cc' * 32, 'vout': 0}, 'b': {'txid': 'dd' * 32, 'lock_id': 'ee' * 32}},
            'keys': {'claim': {'public': agr.short_leg.payout}, 'refund': {'public': agr.long_leg.refund_payout}},
            'peer': 'peer-1',
        }
        saved = []
        terminal = []
        withdraw_calls = []

        class EvmDriverStub:
            family = 'evm'

            def ensure_withdrawal(self, sid, leg, key, *, refund):
                withdraw_calls.append((sid, leg.asset, refund))
                return withdraw_complete

        class BtxDriverStub:
            family = 'btx'

        coord = Coordinator.__new__(Coordinator)
        coord.policy = Policy()
        coord.now = lambda: 1_700_000_000
        coord.authority = SimpleNamespace(terminal=lambda gid: terminal.append(gid))
        coord.journal = SimpleNamespace(load=lambda sid: (1, state), setting=lambda k, d=None: d)
        coord._save = lambda sid, s, rev: (saved.append(dict(s)), rev + 1)[1]
        coord._require_effect = lambda sid, s: None
        coord._record_preimage = lambda sid, s, rev, a, ra, rb: rev
        coord._close_unfunded_short_if_expired = lambda sid, s, rev, a, rb: False
        coord.emit = lambda *a: None
        coord._driver = lambda asset: EvmDriverStub() if asset == agr.short_leg.asset else BtxDriverStub()

        obs_a = LegObservation(
            present=True,
            exact_terms=True,
            canonical=True,
            confirmations=20,
            refunded=own_refunded,
            observed_at=1_700_000_000,
        )
        obs_b = LegObservation(
            present=True,
            exact_terms=True,
            canonical=True,
            confirmations=1,
            finalized=True,
            claimed=True,
            observed_at=1_700_000_000,
        )
        ra = Report(obs_a, ChainClock('btx', height=400, timestamp=1_700_000_000, observed_at=1_700_000_000, fastest_block_seconds=60, slowest_block_seconds=600))
        rb = Report(obs_b, ChainClock('evm', height=100, timestamp=1_700_000_000, observed_at=1_700_000_000, fastest_block_seconds=12, slowest_block_seconds=24))
        coord._observe = lambda drv, terms, ref, required=True: ra if terms.asset == agr.long_leg.asset else rb
        return coord, state, withdraw_calls, terminal

    def test_refunded_btx_leg_still_withdraws_claimed_eth_before_terminal(self):
        sid = 'ab' * 32
        coord, state, withdraw_calls, terminal = self._make_coord(own_refunded=True, withdraw_complete=False)
        coord.tick_one(sid)
        self.assertEqual(withdraw_calls, [(sid, ETH_ASSET, False)])
        self.assertEqual(state['stage'], 'withdrawing')
        self.assertIs(state['withdrawing_refund'], False)
        self.assertEqual(terminal, [])

        # Once the ETH withdrawal finalizes, the swap closes cleanly.
        coord2, state2, withdraw_calls2, terminal2 = self._make_coord(own_refunded=True, withdraw_complete=True)
        coord2.tick_one(sid)
        self.assertEqual(withdraw_calls2, [(sid, ETH_ASSET, False)])
        self.assertEqual(state2['stage'], 'refunded')
        self.assertEqual(terminal2, ['grant-1'])

    def test_finalized_eth_claim_withdraws_while_waiting_for_counterparty_btx_claim(self):
        sid = 'cd' * 32
        coord, state, withdraw_calls, terminal = self._make_coord(own_refunded=False, withdraw_complete=False)
        coord.tick_one(sid)
        self.assertEqual(withdraw_calls, [(sid, ETH_ASSET, False)])
        self.assertEqual(terminal, [])


if __name__ == '__main__':
    unittest.main(verbosity=2)
