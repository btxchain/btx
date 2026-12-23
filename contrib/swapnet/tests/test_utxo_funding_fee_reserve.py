"""UTXODriver.prepare_funding must reserve the initial refund fee before locking UTXOs.

Production Coordinator, Journal, Store, Authority, and UTXODriver with deterministic
RPC/wallet doubles (no native daemon).
"""
from dataclasses import asdict
from decimal import Decimal
import pytest
from swapnet.authorization import Authority, Principal
from swapnet.canonical import digest
from swapnet.coordinator import Coordinator
from swapnet.drivers import UTXODriver
from swapnet.errors import SwapError
from swapnet.journal import Journal
from swapnet.policy import Mandate, SafetyPolicy
from swapnet.quote import Quote
from swapnet.store import Store
from swapnet.vault import ForeignKeyVault
from test_execution_v2 import A, B, Driver, Identity, Ledger, NETWORK, Time


COIN = {'txid': 'aa' * 32, 'vout': 0}
FUND_TXID = 'cc' * 32
REFUND_TXID = 'dd' * 32
CHANGE_SPK = '0014' + '22' * 20
CHANGE_ADDR = 'btxrt1qchange'


def build_btx_utxo_driver(journal, vault, fee_atoms, time, *, fee_rate=2):
    locked = set()
    lock_calls = []
    state = {'htlc_spk': None, 'amount': None, 'lock_value': None}

    def rpc(method, *args):
        if method == 'getblockhash':
            return NETWORK
        if method == 'getblockchaininfo':
            return {'initialblockdownload': False, 'blocks': 100, 'headers': 100, 'mediantime': time()}
        if method == 'getblockcount':
            return 100
        if method == 'getbestblockhash':
            return 'ef' * 32
        if method == 'getblockheader':
            return {'height': 100, 'time': time(), 'mediantime': time()}
        if method == 'gettxout':
            assert args[:2] == (COIN['txid'], COIN['vout'])
            return {'value': Decimal('0.01000000'), 'confirmations': 10, 'coinbase': False}
        if method == 'decodepsbt':
            amt = Decimal(state['amount']) / Decimal(10**8)
            change = Decimal('0.01000000') - amt - Decimal(fee_atoms) / Decimal(10**8)
            return {'tx': {
                'txid': FUND_TXID,
                'vin': [COIN],
                'vout': [
                    {'value': amt, 'scriptPubKey': {'hex': state['htlc_spk']}},
                    {'value': change, 'scriptPubKey': {'hex': CHANGE_SPK, 'address': CHANGE_ADDR}},
                ],
            }}
        if method == 'decoderawtransaction':
            raw = args[0]
            if raw == 'deadbeef':
                return {'txid': FUND_TXID}
            if raw == 'feedface':
                amt = Decimal(state['amount']) / Decimal(10**8)
                refund_fee = Decimal(min(5000, fee_rate * 4500)) / Decimal(10**8)
                return {
                    'txid': REFUND_TXID,
                    'locktime': state['lock_value'],
                    'vin': [{'txid': FUND_TXID, 'vout': 0, 'sequence': 0xfffffffd}],
                    'vout': [{'value': amt - refund_fee, 'scriptPubKey': {'hex': '5120' + '33' * 32}}],
                }
            raise AssertionError(raw)
        if method == 'finalizepsbt':
            return {'complete': True, 'hex': 'feedface'}
        if method == 'validateaddress':
            return {'isvalid': True, 'scriptPubKey': '5120' + '33' * 32}
        if method == 'getdescriptorinfo':
            return {'descriptor': args[0] + '#abcd1234', 'checksum': 'abcd1234'}
        if method == 'getrawmempool':
            return []
        if method == 'createpsbt':
            import base64
            return base64.b64encode(b'psbt\xff\x01\x00\x01\x00\x00\x00\x00').decode()
        if method == 'scantxoutset':
            return {'success': True, 'unspents': []}
        raise AssertionError(f'unexpected rpc {method}')

    def wallet(method, *args):
        if method == 'getwalletinfo':
            return {}
        if method == 'getaddressinfo':
            return {'ismine': args[0] == CHANGE_ADDR, 'iswatchonly': False, 'scriptPubKey': CHANGE_SPK}
        if method == 'walletcreatefundedpsbt':
            return {'psbt': 'cHNidA==', 'fee': Decimal(fee_atoms) / Decimal(10**8)}
        if method == 'lockunspent':
            lock_calls.append(args)
            keys = {(c['txid'], c['vout']) for c in args[1]}
            if args[0]:
                locked.difference_update(keys)
            else:
                locked.update(keys)
            return True
        if method == 'createpsbt':
            return 'cmVmdW5k'
        if method == 'walletprocesspsbt':
            return {'psbt': 'cmVmdW5k', 'complete': True}
        if method == 'listunspent':
            return []
        if method == 'listtransactions':
            return []
        raise AssertionError(f'unexpected wallet {method}')

    d = UTXODriver(A, rpc, wallet, wallet, journal, vault, network=NETWORK, clock=time, fee_rate=fee_rate, confirmations=2)
    d.ready = lambda: True
    d.inventory = lambda: 10**12
    d.new_key = lambda role: {
        'public': 'aa' * 32, 'handle': 'h-' + role,
        'payout': 'btxrt1qrefunddest', 'role': role,
    }
    d.commitment = lambda h, c, r, t: '5120' + digest('TEST/HTLC', {'h': h, 'c': c, 'r': r, 't': t})[:64]

    def watch_terms(terms, local_key=None):
        state['htlc_spk'] = terms.lock_commitment
        state['amount'] = terms.amount_atoms
        state['lock_value'] = terms.lock_value
        return {'address': 'btxrt1qhtlc', 'script_pubkey': terms.lock_commitment}

    d.watch_terms = watch_terms
    d.verify_terms = watch_terms
    d.adapter.sign_funding = lambda psbt, approved_plan, is_owned_change: 'deadbeef'
    d.observe = lambda t, ref: Driver(Ledger(A, time), 'alice').observe(t, ref)
    return d, locked, lock_calls


def setup_committed_swap(tmp_path, funding_fee_atoms, *, max_local_fee='10000', refund_fee='5000'):
    time = Time()
    b_ledger = Ledger(B, time)
    identities = {n: Identity(n) for n in ('alice', 'bob')}
    queue = []

    def make_node(name, a_driver):
        folder = tmp_path / name
        folder.mkdir(mode=0o700, exist_ok=True)
        store = Store(folder / 'state.db')
        journal = Journal(store)
        auth = Authority(store, journal, time)
        vault = ForeignKeyVault(folder / 'vault.json', b'0123456789abcdef0123456789abcdef')
        coord = Coordinator(
            journal, auth, {A: a_driver, B: Driver(b_ledger, name)}, identities[name], vault,
            lambda peer, kind, sid, body: queue.append((name, peer, kind, sid, body)),
            clock=time,
            policy=SafetyPolicy(btx_confirmations=2, btc_confirmations=2, settlement_margin_seconds=10, reveal_margin_seconds=10),
        )
        return store, journal, auth, coord

    # Alice uses real UTXODriver on A; Bob uses in-memory Driver with matching commitment.
    folder_a = tmp_path / 'alice'
    folder_a.mkdir(mode=0o700, exist_ok=True)
    store_a = Store(folder_a / 'state.db')
    journal_a = Journal(store_a)
    auth_a = Authority(store_a, journal_a, time)
    vault_a = ForeignKeyVault(folder_a / 'vault.json', b'0123456789abcdef0123456789abcdef')
    utxo_a, locked, lock_calls = build_btx_utxo_driver(journal_a, vault_a, funding_fee_atoms, time)
    coord_a = Coordinator(
        journal_a, auth_a, {A: utxo_a, B: Driver(b_ledger, 'alice')}, identities['alice'], vault_a,
        lambda peer, kind, sid, body: queue.append(('alice', peer, kind, sid, body)),
        clock=time,
        policy=SafetyPolicy(btx_confirmations=2, btc_confirmations=2, settlement_margin_seconds=10, reveal_margin_seconds=10),
    )

    bob_a = Driver(Ledger(A, time), 'bob')
    bob_a.commitment = utxo_a.commitment
    bob_a.verify_terms = lambda t: {'script_pubkey': t.lock_commitment}
    utxo_a.clock = bob_a.clock
    store_b, journal_b, auth_b, coord_b = make_node('bob', bob_a)

    ai = auth_a.install(Principal('alice', True), asdict(Mandate('alice', A, '10000000', '1000000', '10000', time() + 100000, '33' * 32)))
    bi = auth_b.install(Principal('bob', True), asdict(Mandate('bob', B, '10000000', '1000000', '10000', time() + 100000, '33' * 32)))
    rfq = {
        'network': NETWORK,
        'requester': digest('BTX/SWAPNET/REQUESTER/2', {'identity': 'alice', 'nonce': '44' * 32}),
        'sell_asset': A, 'buy_asset': B, 'sell_atoms': '100000', 'nonce': '44' * 32,
        'issued_at': time(), 'expires_at': time() + 120,
    }
    q = Quote(NETWORK, 'bob', rfq['requester'], '55' * 32, 1, A, B, '100000', '200000', '10', '100', time(), time() + 120)
    env = {'quote': asdict(q), 'signature': identities['bob'].sign(q.signing_message)}
    market = {
        'principal': 'bob', 'wallet': '', 'mandate_id': bi,
        'max_local_fee_atoms': '500', 'refund_fee_atoms': '100', 'claim_fee_atoms': '100',
        'market': {'sell_asset': A, 'buy_asset': B, 'numerator': '2', 'denominator': '1',
                   'maker_fee_atoms': '10', 'max_receive_network_fee_atoms': '100',
                   'max_input_atoms': '1000000', 'expires_at': time() + 10000},
    }
    sid = coord_a.start(Principal('alice'), env, rfq, ai, max_local_fee, refund_fee)['swap_id']
    coords = {'alice': coord_a, 'bob': coord_b}
    while queue:
        sender, peer, kind, msid, body = queue.pop(0)
        c = coords[peer]
        if kind == 'proposal':
            c.receive_proposal(sender, msid, body, market)
        elif kind == 'agreement':
            c.receive_agreement(sender, msid, body)
        elif kind == 'commit':
            c.receive_commit(sender, msid, body)
    assert journal_a.load(sid)[1]['stage'] == 'committed'
    return store_a, store_b, journal_a, coord_a, sid, locked, lock_calls, time


def test_combined_fee_over_cap_leaves_no_locks_and_allows_cancel(tmp_path):
    # Funding fee 5500 <= max_local_fee 10000, but 5500 + refund_fee 5000 = 10500 > 10000.
    store_a, store_b, journal_a, coord_a, sid, locked, lock_calls, time = setup_committed_swap(
        tmp_path, funding_fee_atoms=5500, max_local_fee='10000', refund_fee='5000'
    )
    try:
        with pytest.raises(SwapError, match='FEE_CAP'):
            coord_a.tick_one(sid)
        assert locked == set()
        assert lock_calls == []
        assert store_a.db.execute('SELECT count(*) FROM coinlocks').fetchone()[0] == 0
        assert journal_a.operations(sid) == []

        # Swap is not wedged: owner cancel cleanly closes it and releases held mandate budget.
        coord_a.cancel(Principal('alice'), sid)
        assert journal_a.load(sid)[1]['stage'] == 'cancelled'
        assert store_a.db.execute('SELECT held FROM mandates').fetchone()[0] == '0'
    finally:
        store_a.close()
        store_b.close()


def test_combined_fee_over_cap_allows_grant_expiry_closeout(tmp_path):
    store_a, store_b, journal_a, coord_a, sid, locked, lock_calls, time = setup_committed_swap(
        tmp_path, funding_fee_atoms=5500, max_local_fee='10000', refund_fee='5000'
    )
    try:
        with pytest.raises(SwapError, match='FEE_CAP'):
            coord_a.tick_one(sid)
        assert locked == set() and not lock_calls
        # Advance clock past the funding grant expiry; tick_one closes the unfunded swap.
        time.n += 100_000
        coord_a.tick_one(sid)
        assert journal_a.load(sid)[1]['stage'] == 'cancelled'
        assert store_a.db.execute('SELECT held FROM mandates').fetchone()[0] == '0'
    finally:
        store_a.close()
        store_b.close()


def test_combined_fee_at_exact_cap_succeeds_control(tmp_path):
    # Control: funding fee 5000 + refund fee 5000 == 10000 prepares cleanly.
    store_a, store_b, journal_a, coord_a, sid, locked, lock_calls, time = setup_committed_swap(
        tmp_path, funding_fee_atoms=5000, max_local_fee='10000', refund_fee='5000'
    )
    try:
        coord_a.tick_one(sid)
        state = journal_a.load(sid)[1]
        assert state['funding_prepared'] is True
        assert state['recovery_ready'] is True
        assert locked == {(COIN['txid'], COIN['vout'])}
        assert len(journal_a.operations(sid)) == 2
    finally:
        store_a.close()
        store_b.close()
