"""BTC/LTC HTLC claim replacement while an unconfirmed claim is in the mempool.
No daemon required.
"""
from decimal import Decimal
from pathlib import Path
import os

import pytest

from swapnet.assets import Asset
from swapnet.bitcoin import Transaction, htlc_script, p2wsh
from swapnet.canonical import hashlock
from swapnet.drivers import UTXODriver
from swapnet.errors import SwapError
from swapnet.journal import Journal
from swapnet.store import Store
from swapnet.terms import LegTerms
from swapnet.vault import ForeignKeyVault

SECRET = bytes.fromhex('42' * 32)
REF = {'txid': 'ab' * 32, 'vout': 0}
NOW = 1_900_000_000
PAYOUT_SPK = '0014' + '11' * 20


def _family_setup(tmp_path, family):
    genesis = ('22' if family == 'btc' else '33') * 32
    hrp = 'bcrt' if family == 'btc' else 'rltc'
    asset = f'{family}:{genesis}:0:native'
    folder = Path(tmp_path) / family
    folder.mkdir(mode=0o700)
    os.chmod(folder, 0o700)
    vault = ForeignKeyVault(folder / 'vault.json', b'0123456789abcdef0123456789abcdef')
    claim_kid = vault.create_key(family, genesis, 'claim')
    refund_kid = vault.create_key(family, genesis, 'refund')
    claim_pub = vault.public_key(claim_kid, family=family, genesis=genesis, role='claim')
    refund_pub = vault.public_key(refund_kid, family=family, genesis=genesis, role='refund')
    script = htlc_script(hashlock(SECRET), claim_pub, refund_pub, 500)
    spk = p2wsh(script).hex()
    terms = LegTerms(
        asset=asset, amount_atoms='100000', hashlock=hashlock(SECRET),
        claim_key=claim_pub.hex(), refund_key=refund_pub.hex(),
        payout=f'{hrp}1qclaim', refund_payout=f'{hrp}1qrefund',
        lock_domain='height', lock_value=500, lock_commitment=spk,
        max_claim_fee_atoms='10000', max_refund_fee_atoms='10000',
    )
    store = Store(folder / 'state.sqlite')
    journal = Journal(store)
    chain = {'spend': 'claim', 'spend_conf': 0, 'height': 200}

    def rpc(method, *args):
        if method == 'getblockchaininfo':
            return {'initialblockdownload': False, 'blocks': chain['height'], 'headers': chain['height'],
                    'mediantime': NOW, 'bestblockhash': 'ef' * 32}
        if method == 'getblockcount':
            return chain['height']
        if method == 'getbestblockhash':
            return 'ef' * 32
        if method == 'getblockheader':
            return {'height': 100, 'time': NOW, 'mediantime': NOW, 'confirmations': 100}
        if method == 'getblockhash':
            return genesis
        if method == 'validateaddress':
            return {'isvalid': True, 'scriptPubKey': PAYOUT_SPK}
        if method == 'getdescriptorinfo':
            return {'checksum': 'abcd1234'}
        if method == 'gettxout':
            if chain['spend']:
                return None
            return {'value': Decimal('0.00100000'), 'confirmations': 6, 'scriptPubKey': {'hex': spk},
                    'bestblock': 'ef' * 32, 'coinbase': False}
        if method == 'getrawtransaction':
            txid = args[0]
            if txid == REF['txid']:
                return {'txid': txid, 'blockhash': 'bb' * 32, 'confirmations': 6,
                        'vout': [{'n': 0, 'scriptPubKey': {'hex': spk}, 'value': Decimal('0.00100000')}]}
            locktime = 500 if chain['spend'] == 'refund' else 0
            witness = (['00' * 71, SECRET.hex(), '01', script.hex()] if chain['spend'] == 'claim'
                       else ['00' * 71, '', script.hex()])
            spent = {'txid': txid, 'confirmations': chain['spend_conf'], 'locktime': locktime,
                     'vin': [{'txid': REF['txid'], 'vout': 0, 'txinwitness': witness}],
                     'vout': [{'scriptPubKey': {'hex': PAYOUT_SPK}, 'value': Decimal('0.00099000')}]}
            if chain['spend_conf']:
                spent['blockhash'] = 'cc' * 32
            return spent
        if method == 'gettxspendingprevout':
            if chain['spend']:
                return [{'txid': REF['txid'], 'vout': 0, 'spendingtxid': 'cd' * 32}]
            return [{}]
        if method == 'decoderawtransaction':
            tx = Transaction.decode(bytes.fromhex(args[0]))
            return {
                'txid': tx.txid,
                'locktime': tx.locktime,
                'vin': [{'txid': tx.inputs[0].txid, 'vout': tx.inputs[0].vout, 'sequence': tx.inputs[0].sequence}],
                'vout': [{'value': Decimal(tx.outputs[0].atoms) / Decimal(10**8),
                          'scriptPubKey': {'hex': tx.outputs[0].script.hex()}}],
            }
        if method == 'getmempoolentry':
            raise SwapError('CHAIN_RPC', 'not in mempool')
        raise AssertionError(method)

    def wallet(method, *args):
        if method == 'getwalletinfo':
            return {'descriptors': True}
        if method == 'importdescriptors':
            return [{'success': True}]
        if method == 'importmulti':
            return [{'success': True}]
        if method == 'gettransaction':
            raise SwapError('CHAIN_RPC', 'no wallet tx')
        raise AssertionError('wallet ' + method)

    driver = UTXODriver(asset, rpc, wallet, wallet, journal, vault, network='regtest', hrp=hrp,
                        fee_rate=2, confirmations=2, clock=lambda: NOW)
    key = {'public': claim_pub.hex(), 'handle': claim_kid, 'payout': terms.payout, 'role': 'claim'}
    return store, driver, terms, key, chain


@pytest.mark.parametrize('family', ['btc', 'ltc'])
def test_unconfirmed_claim_can_be_replaced_within_the_signed_cap(tmp_path, family):
    store, driver, terms, key, chain = _family_setup(tmp_path, family)
    try:
        assert driver.initial_spend_fee(terms.max_claim_fee_atoms) == 440
        with pytest.raises(SwapError, match='FUNDING_UNVERIFIED'):
            driver.prepare_claim_template('sid', terms, REF, key, '440')
        template = driver.prepare_claim_template('sid', terms, REF, key, '2000', replacing=True)
        prepared = driver.finish_claim(terms, REF, template, SECRET)
        assert prepared.fee_atoms == '2000'
        with pytest.raises(SwapError, match='FEE_CAP'):
            driver.prepare_claim_template('sid', terms, REF, key, '10001', replacing=True)
        chain['height'] = 500
        late = driver.prepare_claim_template('sid', terms, REF, key, '3000', replacing=True, allow_late_claim=True)
        assert late['fee_atoms'] == '3000'
    finally:
        store.close()


@pytest.mark.parametrize('family', ['btc', 'ltc'])
def test_confirmed_refund_cannot_be_replaced_by_a_claim(tmp_path, family):
    store, driver, terms, key, chain = _family_setup(tmp_path, family)
    try:
        chain['spend'] = 'refund'
        chain['spend_conf'] = 1
        chain['height'] = 500
        with pytest.raises(SwapError, match='FUNDING_UNVERIFIED'):
            driver.prepare_claim_template('sid', terms, REF, key, '3000', replacing=True, allow_late_claim=True)
    finally:
        store.close()


@pytest.mark.parametrize('family', ['btc', 'ltc'])
def test_unconfirmed_refund_can_still_lose_to_a_late_claim_replacement(tmp_path, family):
    store, driver, terms, key, chain = _family_setup(tmp_path, family)
    try:
        chain['spend'] = 'refund'
        chain['spend_conf'] = 0
        chain['height'] = 500
        template = driver.prepare_claim_template('sid', terms, REF, key, '4000', replacing=True, allow_late_claim=True)
        prepared = driver.finish_claim(terms, REF, template, SECRET)
        assert prepared.fee_atoms == '4000'
        with pytest.raises(SwapError, match='FUNDING_UNVERIFIED'):
            driver.prepare_claim_template('sid', terms, REF, key, '4000')
    finally:
        store.close()
