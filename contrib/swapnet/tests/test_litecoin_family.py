"""Litecoin as a Bitcoin-script foreign chain.

Litecoin Core 0.21 has SegWit v0, OP_SHA256 and CLTV, so the P2WSH HTLC and BIP143
signing are the same as for Bitcoin. Its wallet is older: no descriptor wallets, and
walletcreatefundedpsbt rejects include_unsafe and minconf. The Bitcoin path must not
change.
"""
from decimal import Decimal
from unittest.mock import Mock

import pytest
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from swapnet.adapters import BitcoinAdapter, confirmed_inputs, create_funded_psbt
from swapnet.assets import Asset
from swapnet.bitcoin import htlc_script, p2wsh
from swapnet.canonical import hashlock
from swapnet.drivers import UTXODriver
from swapnet.errors import SwapError
from swapnet.policy import ChainClock, SafetyPolicy
from swapnet.terms import LegTerms
from swapnet.vault import ForeignKeyVault
from conftest import NET

GENESIS = '53' * 32
LTC = Asset('ltc', GENESIS).id
SECRET = bytes.fromhex('11' * 32)
LTC_HELP = 'walletcreatefundedpsbt inputs outputs locktime options bip32derivs add_inputs fee_rate lockUnspents replaceable'


def keys():
    k1 = ec.derive_private_key(1, ec.SECP256K1()); k2 = ec.derive_private_key(2, ec.SECP256K1())
    return tuple(k.public_key().public_bytes(Encoding.X962, PublicFormat.CompressedPoint) for k in (k1, k2))


def test_asset_clock_and_policy_know_litecoin():
    assert Asset.parse(LTC).family == 'ltc'
    with pytest.raises(SwapError, match='ASSET_KIND'):
        Asset('ltc', GENESIS, 1)
    ChainClock('ltc', 10, 1, 1, 75, 300)
    assert SafetyPolicy().confirmations('ltc') == 12
    assert SafetyPolicy().confirmations('btc') == 6


def test_litecoin_keys_are_bound_to_their_chain(tmp_path):
    vault = ForeignKeyVault(tmp_path / 'vault', b'test-strong-passphrase-1234')
    kid = vault.create_key('ltc', GENESIS, 'claim')
    assert len(vault.public_key(kid, family='ltc', genesis=GENESIS, role='claim')) == 33
    with pytest.raises(SwapError, match='SIGNER_SCOPE'):
        vault.key(kid, family='btc', genesis=GENESIS, role='claim')


def test_litecoin_contract_uses_its_own_address_prefix():
    p1, p2 = keys()
    adapter = BitcoinAdapter(Mock(), Mock(), GENESIS, 'rltc', 'ltc')
    c = adapter.contract(hashlock(SECRET), p1, p2, 500)
    assert c['address'].startswith('rltc1q')
    assert c['script_pubkey'] == p2wsh(htlc_script(hashlock(SECRET), p1, p2, 500)).hex()


def test_old_wallet_gets_only_known_options_and_confirmed_inputs():
    calls = []
    def wallet(method, *args):
        calls.append((method, args))
        if method == 'help': return LTC_HELP
        if method == 'listunspent':
            assert args == (12, 9999999)
            return [
                {'txid': 'aa' * 32, 'vout': 0, 'amount': Decimal('0.5'), 'confirmations': 30, 'spendable': True, 'safe': True},
                {'txid': 'bb' * 32, 'vout': 1, 'amount': Decimal('2.0'), 'confirmations': 12, 'spendable': True, 'safe': True},
                {'txid': 'cc' * 32, 'vout': 0, 'amount': Decimal('9.0'), 'confirmations': 3, 'spendable': True, 'safe': True},
                {'txid': 'dd' * 32, 'vout': 2, 'amount': Decimal('7.0'), 'confirmations': 40, 'spendable': False, 'safe': True},
            ]
        if method == 'walletcreatefundedpsbt':
            return {'psbt': 'cHNidA', 'fee': '0.00001000'}
        raise AssertionError(method)
    options = {'lockUnspents': False, 'replaceable': False, 'include_unsafe': False, 'fee_rate': 2, 'minconf': 12}
    create_funded_psbt(wallet, [], [{'rltc1qhtlc': '1.00000000'}], 0, options, True, request_v0=True, legacy_options=True)
    (_, args), = [c for c in calls if c[0] == 'walletcreatefundedpsbt']
    inputs, outputs, locktime, sent, bip32 = args
    # The largest coin with enough confirmations covers the output; the 3-conf and unspendable coins are never used.
    assert inputs == [{'txid': 'bb' * 32, 'vout': 1}]
    assert sent == {'lockUnspents': False, 'replaceable': False, 'fee_rate': 2, 'add_inputs': False}
    assert options['minconf'] == 12 and 'include_unsafe' in options  # caller's dict is untouched


def test_old_wallet_without_enough_confirmed_coins_fails_closed():
    def wallet(method, *args):
        if method == 'help': return LTC_HELP
        if method == 'listunspent':
            return [{'txid': 'aa' * 32, 'vout': 0, 'amount': Decimal('0.5'), 'confirmations': 30, 'spendable': True, 'safe': True}]
        raise AssertionError(method)
    with pytest.raises(SwapError, match='INSUFFICIENT_CONFIRMED'):
        create_funded_psbt(wallet, [], [{'rltc1qhtlc': '1.00000000'}], 0,
                           {'include_unsafe': False, 'fee_rate': 2, 'minconf': 12}, True, request_v0=True, legacy_options=True)
    with pytest.raises(SwapError, match='INSUFFICIENT_CONFIRMED'):
        confirmed_inputs(lambda *a: [], [{'x': '0.00000001'}], 1, 1)


def test_bitcoin_options_are_unchanged():
    seen = {}
    def wallet(method, *args):
        if method == 'help': return 'walletcreatefundedpsbt inputs outputs locktime options bip32derivs'
        if method == 'walletcreatefundedpsbt':
            seen['args'] = args; return {'psbt': 'cHNidA', 'fee': '0.00001000'}
        raise AssertionError(method)
    options = {'lockUnspents': False, 'replaceable': False, 'include_unsafe': False, 'fee_rate': 2, 'minconf': 6}
    create_funded_psbt(wallet, [], [{'bcrt1qhtlc': '1.00000000'}], 0, options, True, request_v0=True)
    assert seen['args'] == ([], [{'bcrt1qhtlc': '1.00000000'}], 0, options, True)


def litecoin_terms():
    p1, p2 = keys()
    spk = p2wsh(htlc_script(hashlock(SECRET), p1, p2, 500)).hex()
    return LegTerms(LTC, '10000', hashlock(SECRET), p1.hex(), p2.hex(), 'rltc1payout', 'rltc1refund', 'height', 500, spk, '50', '50')


def chain(method, *args):
    if method == 'validateaddress': return {'isvalid': True}
    if method == 'getdescriptorinfo': return {'checksum': 'abcd1234'}
    raise AssertionError(method)


@pytest.mark.parametrize('descriptors,expected', [(False, 'importmulti'), (True, 'importdescriptors')])
def test_litecoin_watch_import_follows_the_watch_wallet(descriptors, expected):
    imported = []
    def watch(method, *args):
        if method == 'getwalletinfo': return {'descriptors': descriptors, 'private_keys_enabled': False}
        imported.append((method, args)); return [{'success': True}]
    driver = UTXODriver(LTC, chain, Mock(), watch, None, None, network=NET, hrp='rltc')
    c = driver.watch_terms(litecoin_terms())
    (method, args), = imported
    assert method == expected
    if method == 'importmulti':
        assert args == ([{'scriptPubKey': {'address': c['address']}, 'timestamp': 'now', 'watchonly': True}], {'rescan': False})


def test_litecoin_clock_plans_with_its_spacing():
    def rpc(method, *args):
        if method == 'getblockhash': return GENESIS
        if method == 'getblockchaininfo': return {'initialblockdownload': False}
        if method == 'getblockcount': return 100
        if method == 'getbestblockhash': return 'ee' * 32
        if method == 'getblockheader': return {'time': 1_800_000_000, 'mediantime': 1_800_000_000}
        raise AssertionError(method)
    driver = UTXODriver(LTC, rpc, Mock(), Mock(), None, None, network=NET, hrp='rltc', clock=lambda: 1_800_000_010)
    clock = driver.clock()
    assert (clock.family, clock.fastest_block_seconds, clock.slowest_block_seconds) == ('ltc', 75, 300)
    assert driver.confirmations == 12


def test_change_owner_check_reads_an_address_list():
    from swapnet.drivers import _single_address
    assert _single_address({'address': 'bcrt1qa'}) == 'bcrt1qa'
    assert _single_address({'addresses': ['rltc1qb']}) == 'rltc1qb'
    assert _single_address({'addresses': ['a', 'b']}) is None
    assert _single_address({}) is None
