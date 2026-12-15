"""An EVM funder keeps the refund allowance back, so max_local_fee_atoms equal to
refund_fee_atoms can never fund: the trade committed and every funding attempt then
failed with FEE_CAP until the grant expired. The budget is now refused where the fees
are set. The simulated BTX or BTC driver below carries the EVM driver's check to stand
in for an EVM funding asset.
"""
from pathlib import Path
import unittest

from swapnet.errors import SwapError
from swapnet.evm_driver import EVMDriver
from swapnet.vault import ForeignKeyVault
import test_market_application as market_fixture
from test_public_market import BTX, BTC
from test_execution_v2 import Driver as ExecutionDriver, Ledger


def evm_funding(driver):
    driver.check_funding_budget = lambda budget, refund: EVMDriver.check_funding_budget(driver, budget, refund)


class EvmFundingBudgetTest(unittest.TestCase):
    setUp = market_fixture.ApplicationTest.setUp
    tearDown = market_fixture.ApplicationTest.tearDown
    pump = market_fixture.ApplicationTest.pump
    offer = market_fixture.ApplicationTest.offer

    def execution(self):
        """Give both nodes chain drivers that can run the whole proposal."""
        ledgers = {a: Ledger(a, lambda: self.now) for a in (BTX, BTC)}
        for n, app in enumerate(self.apps):
            drivers = {a: ExecutionDriver(ledger, 'node%d' % n) for a, ledger in ledgers.items()}
            vault = ForeignKeyVault(Path(self.tmp.name) / str(n) / 'foreign-vault.json', b'x' * 32)
            app.drivers = drivers; app.vault = vault
            app.coordinator.drivers = drivers; app.coordinator.vault = vault
        return self.apps[0], self.apps[1]

    def quote(self):
        offer = self.offer()['body']
        request = self.apps[1].rpc(self.owner, 'requestpublicswapquote',
                                   {'provider': offer['provider'], 'offer_id': offer['offer_id'], 'tier': 0})
        self.pump()
        return self.apps[1].rpc(self.owner, 'getswapquotes', {'request_id': request['request_id']})['quotes'][0]

    def count(self, app, table):
        return app.store.db.execute('SELECT count(*) FROM ' + table).fetchone()[0]

    def refused(self, fn):
        with self.assertRaises(SwapError) as e:
            fn()
        self.assertEqual(e.exception.code, 'FEE_CAP')

    def test_the_evm_budget_must_exceed_the_refund_allowance(self):
        self.refused(lambda: EVMDriver.check_funding_budget(None, '10', '10'))
        self.refused(lambda: EVMDriver.check_funding_budget(None, '9', '10'))
        EVMDriver.check_funding_budget(None, '11', '10')

    def test_taker_preview_refuses_before_anything_is_stored(self):
        quote = self.quote(); taker = self.apps[1]
        evm_funding(taker.coordinator.drivers[BTX])
        equal = {'quote_id': quote['id'], 'max_local_fee_atoms': '10', 'refund_fee_atoms': '10'}
        self.refused(lambda: taker.rpc(self.owner, 'previewswap', dict(equal)))
        self.assertEqual(self.count(taker, 'sn_trade_previews'), 0)
        preview = taker.rpc(self.owner, 'previewswap',
                            {'quote_id': quote['id'], 'max_local_fee_atoms': '10', 'refund_fee_atoms': '5'})
        self.assertIn('preview_id', preview)

    def test_taker_accept_reserves_nothing(self):
        maker, taker = self.execution()
        quote = self.quote()
        mandate_id = taker.rpc(self.owner, 'createswapmandate', {'mandate': {
            'principal': 'owner', 'asset': BTX, 'max_total_atoms': '200', 'max_trade_atoms': '100',
            'max_fee_atoms': '10', 'expires_at': self.now + 600, 'nonce': '4' * 64}})['mandate_id']
        evm_funding(taker.coordinator.drivers[BTX])
        self.refused(lambda: taker.rpc(self.owner, 'acceptswapquote', {
            'quote_id': quote['id'], 'mandate_id': mandate_id,
            'max_local_fee_atoms': '10', 'refund_fee_atoms': '10', 'claim_fee_atoms': '2'}))
        self.assertEqual(self.count(taker, 'sn_negotiations'), 0)
        self.assertEqual(self.count(taker, 'reservations'), 0)

    def market_entry(self, maker, refund):
        policy = maker.markets()[0]
        return {'market': policy['market'], 'mandate_id': policy['mandate_id'],
                'max_local_fee_atoms': '10', 'refund_fee_atoms': refund, 'claim_fee_atoms': '5'}

    def test_maker_markets_are_refused_and_left_unchanged(self):
        maker = self.apps[0]
        evm_funding(maker.coordinator.drivers[BTC])
        before = maker.markets()
        self.refused(lambda: maker.rpc(self.owner, 'setswapmarket', self.market_entry(maker, '10')))
        self.refused(lambda: maker.rpc(self.owner, 'setswapmarkets', {'markets': [self.market_entry(maker, '10')]}))
        self.assertEqual(maker.markets(), before)
        maker.rpc(self.owner, 'setswapmarket', self.market_entry(maker, '9'))
        self.assertEqual(maker.markets()[0]['refund_fee_atoms'], '9')

    def test_maker_declines_a_proposal_under_a_policy_saved_earlier(self):
        maker, taker = self.execution()
        saved = maker.markets()
        saved[0]['refund_fee_atoms'] = saved[0]['max_local_fee_atoms']
        maker.journal.set_setting('markets', saved)  # as stored before this check
        quote = self.quote()  # the public offer keeps this policy
        mandate_id = taker.rpc(self.owner, 'createswapmandate', {'mandate': {
            'principal': 'owner', 'asset': BTX, 'max_total_atoms': '200', 'max_trade_atoms': '100',
            'max_fee_atoms': '10', 'expires_at': self.now + 600, 'nonce': '5' * 64}})['mandate_id']
        evm_funding(maker.coordinator.drivers[BTC])
        started = taker.rpc(self.owner, 'acceptswapquote', {
            'quote_id': quote['id'], 'mandate_id': mandate_id,
            'max_local_fee_atoms': '10', 'refund_fee_atoms': '5', 'claim_fee_atoms': '2'})
        self.pump()
        swap = taker.rpc(self.owner, 'getswap', {'swap_id': started['swap_id']})
        self.assertEqual(swap['stage'], 'rejected')
        self.assertEqual(self.count(maker, 'sn_negotiations'), 0)
        self.assertEqual(maker.store.db.execute("SELECT count(*) FROM reservations WHERE state='held'").fetchone()[0], 0)


if __name__ == '__main__':
    unittest.main()
