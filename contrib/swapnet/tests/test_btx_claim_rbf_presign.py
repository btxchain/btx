"""BTX HTLC claim RBF replacement and post-exposure late claim presigning.
Run with unittest or pytest; no daemon required.
"""
import unittest
from types import SimpleNamespace
from swapnet.assets import Asset
from swapnet.drivers import UTXODriver
from swapnet.errors import SwapError
from swapnet.terms import LegTerms

REF = {'txid': 'ab' * 32, 'vout': 0}


def _btx_driver(wallet_calls):
    d = UTXODriver.__new__(UTXODriver)
    d.confirmations = 2
    d.asset = Asset.parse('btx:' + '00' * 32 + ':0:native')
    d.watch_terms = lambda terms, key: {'script': '00'}
    d._policy = lambda: None
    d.now = lambda: 1000
    d._single_psbt = lambda terms, ref, payout, fee: 'psbt-base64'
    d.observe = lambda terms, ref: SimpleNamespace(
        observation=SimpleNamespace(
            present=True,
            exact_terms=True,
            refunded=False,
            conflicting=False,
            settled=lambda fam, pol, now: True,
            claimed=False,
            confirmations=2,
        )
    )

    def wallet(method, *args):
        wallet_calls.append((method, args))
        return {'psbt': 'signed-psbt', 'complete': False}

    d.wallet = wallet
    return d


class BtxClaimRbfPresignTests(unittest.TestCase):
    def _terms(self):
        return LegTerms(
            asset='btx:' + '00' * 32 + ':0:native',
            amount_atoms='100000',
            hashlock='11' * 32,
            lock_domain='height',
            lock_value=500,
            lock_commitment='22' * 32,
            claim_key='33' * 32,
            refund_key='44' * 32,
            payout='btx1qtest',
            refund_payout='btx1qrefund',
            max_claim_fee_atoms='10000',
            max_refund_fee_atoms='10000',
        )

    def test_replacing_passes_mempool_spent_flag_without_a_first_late_reveal(self):
        calls = []
        d = _btx_driver(calls)
        res = d.prepare_claim_template('sid1', self._terms(), REF, {}, fee_atoms='5000', replacing=True)
        self.assertEqual(res['psbt'], 'signed-psbt')
        self.assertEqual(len(calls), 1)
        method, args = calls[0]
        self.assertEqual(method, 'walletprocesspsbt')
        opts = args[1]
        self.assertTrue(opts['htlc_presign'])
        self.assertTrue(opts['allow_mempool_spent_funding'])
        self.assertNotIn('allow_late_claim', opts)
        self.assertEqual(opts['min_confirmations'], 2)

    def test_replacing_allows_late_claim_only_after_the_preimage_is_visible(self):
        calls = []
        d = _btx_driver(calls)
        d.observe = lambda terms, ref: SimpleNamespace(
            observation=SimpleNamespace(
                present=True,
                exact_terms=True,
                refunded=False,
                conflicting=False,
                claimed=True,
                confirmations=0,
                settled=lambda fam, pol, now: True,
            )
        )
        d.prepare_claim_template('sid1', self._terms(), REF, {}, fee_atoms='5000', replacing=True)
        opts = calls[-1][1][1]
        self.assertTrue(opts['allow_mempool_spent_funding'])
        self.assertTrue(opts['allow_late_claim'])

    def test_initial_presign_does_not_bypass_guards_unless_late_allowed(self):
        calls = []
        d = _btx_driver(calls)
        d.prepare_claim_template('sid2', self._terms(), REF, {}, fee_atoms='5000')
        opts_initial = calls[-1][1][1]
        self.assertNotIn('allow_mempool_spent_funding', opts_initial)
        self.assertNotIn('allow_late_claim', opts_initial)

        d.prepare_claim_template('sid2', self._terms(), REF, {}, fee_atoms='5000', allow_late_claim=True)
        opts_late = calls[-1][1][1]
        self.assertNotIn('allow_mempool_spent_funding', opts_late)
        self.assertTrue(opts_late['allow_late_claim'])

    def test_replacing_after_eviction_allows_late_claim_when_caller_says_secret_is_public(self):
        calls = []
        d = _btx_driver(calls)
        d.prepare_claim_template('sid1', self._terms(), REF, {}, fee_atoms='5000', replacing=True, allow_late_claim=True)
        opts = calls[-1][1][1]
        self.assertTrue(opts['allow_mempool_spent_funding'])
        self.assertTrue(opts['allow_late_claim'])

    def test_replacing_refuses_a_confirmed_refund(self):
        calls = []
        d = _btx_driver(calls)
        d.observe = lambda terms, ref: SimpleNamespace(
            observation=SimpleNamespace(
                present=True,
                exact_terms=True,
                refunded=True,
                conflicting=False,
                claimed=False,
                confirmations=1,
                settled=lambda fam, pol, now: True,
            )
        )
        with self.assertRaises(SwapError) as raised:
            d.prepare_claim_template('sid1', self._terms(), REF, {}, fee_atoms='5000', replacing=True)
        self.assertEqual(raised.exception.code, 'FUNDING_UNVERIFIED')


if __name__ == '__main__':
    unittest.main(verbosity=2)
