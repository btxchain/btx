"""Regression tests for SwapNet bumpswapfee EVM claim fallback path.

Covers:
1. Enforcing the EVM withdrawal gas reserve (new <= cap // 2).
2. Enforcing the caller-requested ceiling on driver.finish_claim output (fee_atoms <= min(new, cap // 2)).
3. Reusing/linking or RBF-replacing an existing unlinked journal 'claim' op instead of signing a duplicate.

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


class EvmClaimFallbackFeeBumpTests(unittest.TestCase):
    def _fixture(self, *, existing_ops=None, finish_fee='2500000000000000', claim_template=None):
        agr = _agreement()
        eth_asset = agr.short_leg.asset
        state = {
            'agreement': asdict(agr),
            'role': 'initiator',
            'stage': 'secret_exposed',
            'secret_exposed': True,
            'claim_op': None,
            'refs': {
                'a': {'txid': 'cc' * 32, 'vout': 0},
                'b': {'txid': 'dd' * 32, 'lock_id': 'ee' * 32},
            },
            'keys': {
                'claim': {'public': agr.short_leg.payout, 'handle': 'k-claim'},
                'refund': {'public': agr.long_leg.refund_payout, 'handle': 'k-refund'},
            },
            'updated_at': 100,
        }
        if claim_template is not None:
            state['claim_template'] = claim_template

        ops = list(existing_ops or [])
        broadcasts = []
        saves = []
        checkpoints = []
        calls = []

        class Journal:
            def operations(self, sid, private=False):
                return list(ops)

            def operation(self, oid):
                for op in ops:
                    if op['id'] == oid:
                        return op
                raise SwapError('NOT_FOUND', 'Prepared transaction missing')

            def prepare(self, sid, asset, kind, txid, raw, metadata):
                calls.append(('journal.prepare', txid, metadata.get('fee_atoms')))
                oid = f'op-{len(ops) + 1}'
                ops.append({
                    'id': oid,
                    'asset': asset,
                    'kind': kind,
                    'txid': txid,
                    'raw': raw,
                    'state': 'prepared',
                    'metadata': metadata,
                })
                return oid

            def save(self, sid, s, rev):
                saves.append((sid, rev, s.get('claim_op')))

            def checkpoint(self):
                checkpoints.append(True)

            def broadcast(self, oid, driver):
                broadcasts.append(oid)
                for op in ops:
                    if op['id'] == oid:
                        op['state'] = 'broadcast'

        class EvmDriverStub:
            family = 'evm'

            def observe(self, leg, ref):
                calls.append(('driver.observe', leg.asset))
                return SimpleNamespace(
                    observation=SimpleNamespace(conflicting=False, claimed=False, refunded=False, confirmations=0),
                    clock=SimpleNamespace(height=10, timestamp=1_700_000_000),
                )

            def prepare_claim_template(self, sid, leg, ref, key):
                calls.append(('driver.prepare_claim_template', sid))
                return {
                    'family': 'evm',
                    'swap_id': sid,
                    'lock_id': ref['lock_id'],
                    'key_handle': key['handle'],
                    'beneficiary': leg.payout,
                    'fee_atoms': leg.max_claim_fee_atoms,
                }

            def finish_claim(self, leg, ref, template, secret):
                calls.append(('driver.finish_claim', finish_fee))
                return Prepared(
                    '0x' + 'aa' * 32,
                    '0x02aa',
                    ref,
                    finish_fee,
                    {
                        'sender': leg.payout,
                        'to': '0x' + '99' * 20,
                        'value': '0',
                        'nonce': 7,
                        'gas': 100000,
                        'max_fee_per_gas': '25000000000',
                        'priority_fee_per_gas': '1000000000',
                        'data': 'deadbeef',
                        'key_handle': 'k-claim',
                    },
                )

            def replace(self, old, new_cap):
                calls.append(('driver.replace', old['id'], str(new_cap)))
                m = old['metadata']
                return Prepared(
                    '0x' + 'bb' * 32,
                    '0x02bb',
                    m.get('reference', {}),
                    str(new_cap),
                    {
                        **m,
                        'max_fee_per_gas': '40000000000',
                        'priority_fee_per_gas': '2000000000',
                        'replacement_of': old['txid'],
                    },
                )

        driver = EvmDriverStub()
        vault = SimpleNamespace(secret=lambda sid, hl: b'\x22' * 32)
        coord = SimpleNamespace(
            journal=Journal(),
            vault=vault,
            now=lambda: 200,
            _owned=lambda ctx, sid: (1, state),
            _require_effect=lambda sid, s: None,
            _own=lambda s, a: ('a', a.long_leg, 'b', a.short_leg),
            _driver=lambda asset: driver if asset == eth_asset else SimpleNamespace(family='btx'),
        )
        return coord, state, ops, broadcasts, saves, calls, eth_asset

    def _unlinked_claim_op(self, eth_asset, *, state='prepared', fee_atoms='2000000000000000'):
        return {
            'id': 'op-existing',
            'asset': eth_asset,
            'kind': 'claim',
            'txid': '0x' + '01' * 32,
            'raw': '0x0201',
            'state': state,
            'metadata': {
                'sender': '0x' + '11' * 20,
                'to': '0x' + '99' * 20,
                'value': '0',
                'nonce': 7,
                'gas': 100000,
                'max_fee_per_gas': '20000000000',
                'priority_fee_per_gas': '1000000000',
                'data': 'deadbeef',
                'key_handle': 'k-claim',
                'reference': {'txid': 'dd' * 32, 'lock_id': 'ee' * 32},
                'fee_atoms': fee_atoms,
            },
        }

    def test_rejects_new_fee_exceeding_withdrawal_gas_reserve(self):
        # max_claim_fee_atoms = 10^16, so withdrawal gas reserve requires new <= 5 * 10^15.
        for requested in ('5000000000000001', '10000000000000000'):
            with self.subTest(requested=requested):
                coord, state, ops, broadcasts, saves, calls, _ = self._fixture()
                with self.assertRaises(SwapError) as cm:
                    bump(coord, {}, 'sid1', 'claim', requested)
                self.assertEqual(cm.exception.code, 'FEE_CAP')
                self.assertIn('withdrawal gas reserve', str(cm.exception))
                self.assertEqual(calls, [])
                self.assertEqual(ops, [])
                self.assertEqual(broadcasts, [])
                self.assertEqual(saves, [])
                self.assertIsNone(state['claim_op'])

    def test_rejects_finish_claim_fee_exceeding_requested_ceiling(self):
        # Caller caps fee at 2 * 10^15 (within cap // 2 = 5 * 10^15), but finish_claim builds 3 * 10^15.
        coord, state, ops, broadcasts, saves, calls, _ = self._fixture(finish_fee='3000000000000000')
        with self.assertRaises(SwapError) as cm:
            bump(coord, {}, 'sid1', 'claim', '2000000000000000')
        self.assertEqual(cm.exception.code, 'FEE_CAP')
        self.assertEqual(ops, [])
        self.assertEqual(broadcasts, [])
        self.assertEqual(saves, [])
        self.assertIsNone(state['claim_op'])
        self.assertFalse(any(c[0] == 'journal.prepare' for c in calls))

    def test_accepts_fresh_claim_within_requested_ceiling_and_reserve(self):
        coord, state, ops, broadcasts, saves, calls, _ = self._fixture(finish_fee='2500000000000000')
        res = bump(coord, {}, 'sid1', 'claim', '3000000000000000')
        self.assertEqual(res['kind'], 'claim')
        self.assertEqual(res['txid'], '0x' + 'aa' * 32)
        self.assertIsNone(res['replacement_of'])
        self.assertEqual(res['fee_atoms'], '2500000000000000')
        self.assertEqual(len(ops), 1)
        self.assertEqual(state['claim_op'], ops[0]['id'])
        self.assertEqual(broadcasts, [ops[0]['id']])
        self.assertEqual(len(saves), 1)

    def test_reuses_and_links_unlinked_prepared_claim_op_without_duplicating(self):
        eth_asset = _agreement().short_leg.asset
        existing = self._unlinked_claim_op(eth_asset, state='prepared', fee_atoms='2000000000000000')
        coord, state, ops, broadcasts, saves, calls, _ = self._fixture(existing_ops=[existing])
        res = bump(coord, {}, 'sid1', 'claim', '2000000000000000')
        self.assertEqual(res['txid'], existing['txid'])
        self.assertIsNone(res['replacement_of'])
        self.assertEqual(res['fee_atoms'], '2000000000000000')
        self.assertEqual(state['claim_op'], 'op-existing')
        self.assertEqual(len(ops), 1)
        self.assertEqual(broadcasts, ['op-existing'])
        self.assertEqual(len(saves), 1)
        self.assertFalse(any(c[0] in {'driver.prepare_claim_template', 'driver.finish_claim', 'driver.replace', 'journal.prepare'} for c in calls))

    def test_replaces_unlinked_claim_op_via_rbf_when_new_fee_exceeds_old_fee(self):
        eth_asset = _agreement().short_leg.asset
        existing = self._unlinked_claim_op(eth_asset, state='prepared', fee_atoms='2000000000000000')
        coord, state, ops, broadcasts, saves, calls, _ = self._fixture(existing_ops=[existing])
        res = bump(coord, {}, 'sid1', 'claim', '4000000000000000')
        self.assertEqual(res['txid'], '0x' + 'bb' * 32)
        self.assertEqual(res['replacement_of'], existing['txid'])
        self.assertEqual(res['fee_atoms'], '4000000000000000')
        self.assertEqual(len(ops), 2)
        self.assertEqual(ops[-1]['metadata']['nonce'], 7)
        self.assertEqual(state['claim_op'], ops[-1]['id'])
        self.assertEqual(broadcasts, [ops[-1]['id']])
        self.assertFalse(any(c[0] in {'driver.prepare_claim_template', 'driver.finish_claim'} for c in calls))
        self.assertIn(('driver.replace', 'op-existing', '4000000000000000'), calls)

    def test_rejects_unlinked_claim_op_when_requested_fee_below_existing(self):
        eth_asset = _agreement().short_leg.asset
        existing = self._unlinked_claim_op(eth_asset, state='prepared', fee_atoms='3000000000000000')
        coord, state, ops, broadcasts, saves, calls, _ = self._fixture(existing_ops=[existing])
        with self.assertRaises(SwapError) as cm:
            bump(coord, {}, 'sid1', 'claim', '2000000000000000')
        self.assertEqual(cm.exception.code, 'FEE_CAP')
        self.assertEqual(len(ops), 1)
        self.assertEqual(broadcasts, [])
        self.assertEqual(saves, [])
        self.assertIsNone(state['claim_op'])
        self.assertFalse(any(c[0] in {'driver.prepare_claim_template', 'driver.finish_claim', 'driver.replace', 'journal.prepare'} for c in calls))

    def test_rejects_unlinked_broadcast_claim_op_at_same_fee(self):
        eth_asset = _agreement().short_leg.asset
        existing = self._unlinked_claim_op(eth_asset, state='broadcast', fee_atoms='2000000000000000')
        coord, state, ops, broadcasts, saves, calls, _ = self._fixture(existing_ops=[existing])
        with self.assertRaises(SwapError) as cm:
            bump(coord, {}, 'sid1', 'claim', '2000000000000000')
        self.assertEqual(cm.exception.code, 'FEE_CAP')
        self.assertEqual(len(ops), 1)
        self.assertEqual(broadcasts, [])
        self.assertEqual(saves, [])
        self.assertIsNone(state['claim_op'])
        self.assertFalse(any(c[0] in {'driver.prepare_claim_template', 'driver.finish_claim', 'driver.replace', 'journal.prepare'} for c in calls))


if __name__ == '__main__':
    unittest.main(verbosity=2)
