"""New BTX locks use SLH-DSA. An ML-DSA lock that is already open still parses."""
from types import SimpleNamespace

import pytest

from swapnet.adapters import BTXAdapter, btx_lock_key, require_new_btx_lock
from swapnet.drivers import UTXODriver
from swapnet.errors import SwapError
from conftest import BTX, BTC, NET

SLH_A = 'pk_slh(' + 'ab' * 32 + ')'
SLH_B = 'pk_slh(' + 'cd' * 32 + ')'
ML_A = '11' * 1312
ML_B = '22' * 1312


def rpc(method, *args):
    if method == 'getdescriptorinfo':
        raw = args[0]
        assert 'htlc_sha256' in raw and 'refund' in raw
        return {'checksum': 'aaaaaaaa'}
    if method == 'deriveaddresses':
        return ['btx1qlock']
    if method == 'validateaddress':
        return {'isvalid': True, 'scriptPubKey': '51'}
    raise AssertionError(method)


def test_a_secp_key_is_still_refused():
    adapter = BTXAdapter(rpc, lambda *a: None, NET)
    with pytest.raises(SwapError) as caught:
        adapter.descriptor('c' * 64, '02' + 'a' * 64, '03' + 'b' * 64, 1000)
    assert caught.value.code == 'BTX_PQ_KEY'


def test_an_open_ml_dsa_lock_still_parses():
    adapter = BTXAdapter(rpc, lambda *a: None, NET)
    built = adapter.descriptor('c' * 64, ML_A, ML_B, 1000)
    assert ML_A in built['descriptor'] and ML_B in built['descriptor']
    assert 'pk_slh(' not in built['descriptor']
    assert btx_lock_key(ML_A) == 'ml-dsa-44'


def test_a_new_lock_uses_pk_slh_on_both_branches():
    adapter = BTXAdapter(rpc, lambda *a: None, NET)
    built = adapter.descriptor('c' * 64, SLH_A, SLH_B, 1000)
    assert f'htlc_sha256({"c" * 64},{SLH_A})' in built['descriptor']
    assert f'refund(1000,{SLH_B})' in built['descriptor']
    with pytest.raises(SwapError) as mixed:
        adapter.descriptor('c' * 64, SLH_A, ML_B, 1000)
    assert mixed.value.code == 'BTX_PQ_KEY'
    with pytest.raises(SwapError):
        adapter.descriptor('c' * 64, 'ab' * 32, SLH_B, 1000)


def test_a_new_wallet_key_is_the_slh_expression():
    calls = []

    def wallet(method, *args):
        calls.append((method, args))
        if method == 'getnewaddress':
            return 'btx1qpayout' if args[0] == 'swapnet-payout' else 'btx1qkey'
        if method == 'exportpqkey':
            assert args == ('btx1qkey', 'slh-dsa-shake-128s')
            return {'key': SLH_A, 'pubkey': 'ab' * 32}
        raise AssertionError(method)

    driver = UTXODriver(BTX, rpc, wallet, wallet, None, None, network=NET)
    key = driver.new_key('claim')
    assert key['public'] == SLH_A
    assert calls[1][0] == 'exportpqkey'


def test_an_slh_spend_is_priced_at_10000_vbytes_and_an_ml_dsa_spend_is_not():
    driver = UTXODriver(BTX, rpc, lambda *a: None, lambda *a: None, None, None, network=NET)
    slh = SimpleNamespace(claim_key=SLH_A, refund_key=SLH_B)
    assert driver.initial_spend_fee('20000', slh) == 20000
    with pytest.raises(SwapError) as low:
        driver.initial_spend_fee('19999', slh)
    assert low.value.code == 'FEE_CAP'
    ml = SimpleNamespace(claim_key=ML_A, refund_key=ML_B)
    assert driver.initial_spend_fee('20000', ml) == 9000
    assert driver.initial_spend_fee('1000', ml) == 1000


def test_a_new_agreement_refuses_an_ml_dsa_btx_key_and_keeps_other_chains():
    with pytest.raises(SwapError) as caught:
        require_new_btx_lock(BTX, ML_A)
    assert caught.value.code == 'BTX_PQ_KEY'
    require_new_btx_lock(BTX, SLH_A, SLH_B)
    require_new_btx_lock(BTC, ML_A)
    with pytest.raises(SwapError):
        require_new_btx_lock(BTX, SLH_A, ML_B)
