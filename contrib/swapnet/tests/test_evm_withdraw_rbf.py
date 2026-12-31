"""Bounded RBF replacement of stuck EVM withdraw transactions.
Run with unittest or pytest; no daemon required.
"""
import unittest
from dataclasses import asdict
from types import SimpleNamespace
from swapnet.drivers import Prepared
from swapnet.errors import SwapError
from swapnet.fee_bump import bump
from swapnet.terms import Agreement, LegTerms


def _agreement():
    btx = LegTerms(
        asset='btx:' + '00' * 32 + ':0:native',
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
        asset='evm:' + '11' * 32 + ':1:native',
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


class EvmWithdrawRbfTests(unittest.TestCase):
    def _fixture(self, *, stage='withdrawing', last_action='complete', old_fee='1000000000000000'):
        agr = _agreement()
        eth_asset = agr.short_leg.asset
        state = {
            'agreement': asdict(agr),
            'role': 'initiator',
            'stage': stage,
            'last_action': last_action,
            'refs': {'a': {'txid': 'cc' * 32, 'vout': 0}, 'b': {'txid': 'dd' * 32, 'lock_id': 'ee' * 32}},
            'keys': {'claim': {'public': agr.short_leg.payout}, 'refund': {'public': agr.long_leg.refund_payout}},
            'updated_at': 100,
        }
        ops = [{
            'id': 'op-1',
            'asset': eth_asset,
            'kind': 'withdraw',
            'txid': '0x' + '01' * 32,
            'raw': '0x02aa',
            'state': 'broadcast',
            'metadata': {
                'sender': agr.short_leg.payout,
                'to': '0x' + '99' * 20,
                'value': '0',
                'nonce': 7,
                'gas': 100000,
                'max_fee_per_gas': '10000000000',
                'priority_fee_per_gas': '1000000000',
                'data': 'deadbeef',
                'fee_atoms': old_fee,
            },
        }]
        broadcasts = []

        class Journal:
            def operations(self, sid, private=False):
                return list(ops)

            def prepare(self, sid, asset, kind, txid, raw, metadata):
                oid = f'op-{len(ops) + 1}'
                ops.append({'id': oid, 'asset': asset, 'kind': kind, 'txid': txid, 'raw': raw, 'state': 'prepared', 'metadata': metadata})
                return oid

            def save(self, sid, s, rev):
                pass

            def checkpoint(self):
                pass

            def broadcast(self, oid, driver):
                broadcasts.append(oid)
                for o in ops:
                    if o['id'] == oid:
                        o['state'] = 'broadcast'

        class EvmDriverStub:
            family = 'evm'

            def replace(self, old, new_cap):
                m = old['metadata']
                return Prepared(
                    '0x' + '02' * 32,
                    '0x02bb',
                    m.get('reference', {}),
                    str(new_cap),
                    {**m, 'max_fee_per_gas': '20000000000', 'priority_fee_per_gas': '2000000000', 'replacement_of': old['txid']},
                )

        driver = EvmDriverStub()
        coord = SimpleNamespace(
            journal=Journal(),
            now=lambda: 200,
            _owned=lambda ctx, sid: (1, state),
            _require_effect=lambda sid, s: None,
            _own=lambda s, a: ('a', a.long_leg, 'b', a.short_leg),
            _driver=lambda asset: driver if asset == eth_asset else SimpleNamespace(family='btx'),
        )
        return coord, ops, broadcasts

    def test_withdraw_rbf_replaces_same_nonce_within_half_cap(self):
        coord, ops, broadcasts = self._fixture()
        res = bump(coord, {}, 'sid1', 'withdraw', '4000000000000000')
        self.assertEqual(res['kind'], 'withdraw')
        self.assertEqual(res['txid'], '0x' + '02' * 32)
        self.assertEqual(res['replacement_of'], '0x' + '01' * 32)
        self.assertEqual(len(ops), 2)
        self.assertEqual(ops[-1]['metadata']['nonce'], 7)
        self.assertEqual(broadcasts, ['op-2'])

    def test_withdraw_rbf_rejects_exceeding_withdrawal_gas_reserve(self):
        coord, _, _ = self._fixture()
        # max_claim_fee_atoms is 10^16, so withdrawal reserve cap is 5 * 10^15.
        with self.assertRaises(SwapError) as cm:
            bump(coord, {}, 'sid1', 'withdraw', '5000000000000001')
        self.assertEqual(cm.exception.code, 'FEE_CAP')

    def test_withdraw_rbf_rejects_non_withdrawing_stage(self):
        coord, _, _ = self._fixture(stage='complete')
        with self.assertRaises(SwapError) as cm:
            bump(coord, {}, 'sid1', 'withdraw', '4000000000000000')
        self.assertEqual(cm.exception.code, 'WITHDRAW_SCOPE')

    def test_refunded_btx_leg_bumps_the_incoming_eth_claim_withdraw(self):
        coord, ops, broadcasts = self._fixture(last_action='refunded')
        _, state = coord._owned({}, 'sid1')
        state['withdrawing_refund'] = False
        res = bump(coord, {}, 'sid1', 'withdraw', '4000000000000000')
        self.assertEqual(res['kind'], 'withdraw')
        self.assertEqual(ops[-1]['asset'], _agreement().short_leg.asset)
        self.assertEqual(broadcasts, ['op-2'])

    def test_withdraw_rbf_replaces_early_incoming_evm_withdraw_in_claim_broadcast(self):
        coord, ops, broadcasts = self._fixture(stage='claim_broadcast', last_action=None)
        res = bump(coord, {}, 'sid1', 'withdraw', '4000000000000000')
        self.assertEqual(res['kind'], 'withdraw')
        self.assertEqual(res['txid'], '0x' + '02' * 32)
        self.assertEqual(res['replacement_of'], '0x' + '01' * 32)
        self.assertEqual(len(ops), 2)
        self.assertEqual(ops[-1]['asset'], _agreement().short_leg.asset)
        self.assertEqual(ops[-1]['metadata']['nonce'], 7)
        self.assertEqual(broadcasts, ['op-2'])

    def test_withdraw_rbf_rejects_active_stage_without_withdraw_op(self):
        coord, ops, _ = self._fixture(stage='claim_broadcast', last_action=None)
        ops.clear()
        with self.assertRaises(SwapError) as cm:
            bump(coord, {}, 'sid1', 'withdraw', '4000000000000000')
        self.assertEqual(cm.exception.code, 'WITHDRAW_SCOPE')

    def test_withdraw_rbf_rejects_all_terminal_stages(self):
        for stage in ('complete', 'refunded', 'cancelled', 'rejected'):
            with self.subTest(stage=stage):
                coord, _, _ = self._fixture(stage=stage)
                with self.assertRaises(SwapError) as cm:
                    bump(coord, {}, 'sid1', 'withdraw', '4000000000000000')
                self.assertEqual(cm.exception.code, 'WITHDRAW_SCOPE')


if __name__ == '__main__':
    unittest.main(verbosity=2)
