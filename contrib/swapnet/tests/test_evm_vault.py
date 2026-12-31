from dataclasses import replace
from cryptography.hazmat.primitives.asymmetric import ec
import pytest
from swapnet.evm import *
from swapnet.vault import ForeignKeyVault
from swapnet.errors import SwapError

def test_keccak_known_vectors():
    assert keccak256(b'').hex()=='c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470'
    assert keccak256(b'abc').hex()=='4e03657aea45a94fc7d47ba826c8d667c0d1e6e33a64a036ec44f58fa12d6c45'
@pytest.mark.parametrize('value',[b'',b'cat',b'x'*80,[],[b'cat',b'dog'],[[],[b'a']]])
def test_rlp(value):assert decode_rlp(rlp(value))==value
@pytest.mark.parametrize('raw',[b'\x81\x00',b'\xb8\x01x',b'\xc1',b'\x80\x80'])
def test_bad_rlp(raw):
    with pytest.raises(SwapError):decode_rlp(raw)
def test_ethereum_key_one_known_address():
    assert address_from_key(ec.derive_private_key(1,ec.SECP256K1()))=='0x7e5f4552091a69125d5dfcb7b8c2659029395bdf'
def test_type2_signing_exact_plan():
    key=ec.derive_private_key(1,ec.SECP256K1());addr=address_from_key(key)
    tx=Eip1559Transaction(1,0,1000000000,2000000000,21000,bytes.fromhex('12'*20),100,b'')
    raw=tx.sign(key,addr);assert tx.validate_signed(raw,addr)=='0x'+keccak256(raw).hex()
    with pytest.raises(SwapError):replace(tx,value=101).validate_signed(raw,addr)
    with pytest.raises(SwapError):replace(tx,chain_id=2).validate_signed(raw,addr)
def test_vault_independence_and_encryption(tmp_path):
    path=tmp_path/'vault.json';v=ForeignKeyVault(path,b'test-only-strong-passphrase')
    a=v.create_key('btc','a'*64,'claim');b=v.create_key('evm','b'*64,'claim')
    assert v.entries[a]['scalar']!=v.entries[b]['scalar']
    assert v.entries[a]['scalar'].encode() not in path.read_bytes()
    w=ForeignKeyVault(path,b'test-only-strong-passphrase');assert w.public_key(a,family='btc',genesis='a'*64,role='claim')
    with pytest.raises(SwapError):w.key(a,family='evm',genesis='b'*64,role='claim')
    with pytest.raises(SwapError):w.create_key('btx','a'*64,'claim')
    with pytest.raises(SwapError):ForeignKeyVault(path,b'incorrect-test-passphrase')
def test_new_key_stops_under_the_load_ceiling(tmp_path):
    path=tmp_path/'vault.json'
    v=ForeignKeyVault(path,b'test-only-strong-passphrase')
    v.entries['pad']={'blob':'x'*(8*1024*1024)}
    with pytest.raises(SwapError) as caught:
        v.create_key('btc','c'*64,'claim')
    assert caught.value.code=='VAULT_LIMIT'
    assert set(v.entries)=={'pad'}
def test_load_refuses_only_past_sixteen_mib(tmp_path):
    path=tmp_path/'big.json'
    path.write_bytes(b'x'*(1_000_001))
    path.chmod(0o600)
    with pytest.raises(SwapError) as caught:
        ForeignKeyVault(path,b'test-only-strong-passphrase')
    assert caught.value.code!='VAULT_LIMIT'
    path.write_bytes(b'x'*(16*1024*1024+1))
    path.chmod(0o600)
    with pytest.raises(SwapError) as caught:
        ForeignKeyVault(path,b'test-only-strong-passphrase')
    assert caught.value.code=='VAULT_LIMIT'


def test_evm_adapter_observe_marks_mismatched_present_swap_conflicting():
    genesis = '11' * 32
    contract = '0x' + '99' * 20
    runtime = b'\x60\x00'
    runtime_hash = keccak256(runtime).hex()
    swap_id = '22' * 32
    expected = {
        'hashlock': '33' * 32,
        'token': '0x' + '00' * 20,
        'refund_to': '0x' + '44' * 20,
        'claim_to': '0x' + '55' * 20,
        'amount': 10**18,
        'refund_at': 1_800_000_000,
    }
    current = {}

    def encode_swap(hashlock_hex, token, refund_to, claim_to, amount, refund_at, state):
        return '0x' + (
            bytes.fromhex(hashlock_hex)
            + abi_word(address_bytes(token))
            + abi_word(address_bytes(refund_to))
            + abi_word(address_bytes(claim_to))
            + abi_word(amount)
            + abi_word(refund_at)
            + abi_word(state)
        ).hex()

    def rpc(method, *args):
        if method == 'eth_chainId':
            return '0x1'
        if method == 'eth_syncing':
            return False
        if method == 'eth_getBlockByNumber':
            if args[0] == '0x0':
                return {'number': '0x0', 'hash': '0x' + genesis}
            return {'number': '0x10', 'hash': '0x' + 'aa' * 32}
        if method == 'eth_getCode':
            return '0x' + runtime.hex()
        if method == 'eth_call':
            return current['result']
        raise AssertionError(method)

    adapter = EVMAdapter(rpc, genesis, 1, contract, runtime_hash)

    # Present swap with mismatched amount must be flagged as conflicting.
    current['result'] = encode_swap(
        expected['hashlock'], expected['token'], expected['refund_to'],
        expected['claim_to'], expected['amount'] - 1, expected['refund_at'], 1,
    )
    obs_conflict = adapter.observe(swap_id, expected, 1000)
    assert obs_conflict.present is True
    assert obs_conflict.exact_terms is False
    assert obs_conflict.conflicting is True

    # Present swap with exact terms must not be conflicting.
    current['result'] = encode_swap(
        expected['hashlock'], expected['token'], expected['refund_to'],
        expected['claim_to'], expected['amount'], expected['refund_at'], 1,
    )
    obs_exact = adapter.observe(swap_id, expected, 1001)
    assert obs_exact.present is True
    assert obs_exact.exact_terms is True
    assert obs_exact.conflicting is False

    # Absent swap (state == 0) must not be conflicting.
    current['result'] = encode_swap(
        '00' * 32, '0x' + '00' * 20, '0x' + '00' * 20, '0x' + '00' * 20, 0, 0, 0,
    )
    obs_empty = adapter.observe(swap_id, expected, 1002)
    assert obs_empty.present is False
    assert obs_empty.exact_terms is False
    assert obs_empty.conflicting is False

