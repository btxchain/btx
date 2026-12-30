"""Receipt, claim-log, replay-cache, and short-leg funding guards. No daemon."""
from decimal import Decimal
from types import SimpleNamespace

import pytest

from swapnet.assets import Asset
from swapnet.coordinator import Coordinator
from swapnet.deployment_attestation import verify_deployment
from swapnet.drivers import Report, UTXODriver
from swapnet.errors import SwapError
from swapnet.evm import keccak256
from swapnet.evm_driver import CLAIM_LOG_RANGE, EVMDriver
from swapnet.journal import Journal
from swapnet.machine import LegObservation
from swapnet.policy import ChainClock, SafetyPolicy

NOW = 1_800_000_000
SCRIPT = '51'
REF = {'txid': 'ab' * 32, 'vout': 0}
TERMS = SimpleNamespace(lock_commitment=SCRIPT, amount_atoms='10000', hashlock='cd' * 32)
FUNDING = {'vout': [{'scriptPubKey': {'hex': SCRIPT}, 'value': Decimal('0.00010000')}],
           'confirmations': 1}


def utxo():
    driver = UTXODriver.__new__(UTXODriver)
    driver.asset = Asset.parse('btc:' + '11' * 32 + ':0:native')
    driver.now = lambda: NOW
    driver.clock = lambda: ChainClock('btc', 200, NOW, NOW, 300, 900)
    driver.verify_terms = lambda terms: None
    driver._read_tx = lambda txid: FUNDING
    return driver


def test_a_missing_coin_is_not_a_funding_receipt():
    driver = utxo()
    calls = []

    def rpc(method, *args):
        calls.append(method)
        if method == 'gettxout':
            return None
        raise AssertionError(method)

    driver.rpc = rpc
    report = driver.observe_receipt(TERMS, REF)
    assert report.observation.present is False
    assert report.observation.conflicting is True
    assert 'getblock' not in calls
    assert 'getrawtransaction' not in calls


def test_a_live_coin_does_not_scan_blocks():
    driver = utxo()
    calls = []

    def rpc(method, *args):
        calls.append(method)
        if method == 'gettxout':
            return {'scriptPubKey': {'hex': SCRIPT}, 'value': Decimal('0.00010000'),
                    'bestblock': 'tip', 'confirmations': 6}
        if method == 'getbestblockhash':
            return 'tip'
        raise AssertionError(method)

    driver.rpc = rpc
    report = driver.observe_receipt(TERMS, REF)
    assert report.observation.present and report.observation.exact_terms
    assert report.observation.conflicting is False
    assert 'getblock' not in calls


def test_spend_lookup_reads_one_block_without_a_per_tx_rpc():
    driver = utxo()
    saved = {}

    class Book:
        def setting(self, key, default=None):
            return saved.get(key, default if default is not None else {})

        def set_setting(self, key, value):
            saved[key] = value

    driver.journal = Book()

    def miss(*args):
        raise SwapError('CHAIN_RPC', 'miss')

    driver.wallet = driver.watch = miss
    heights = []
    blocks = []

    def rpc(method, *args):
        if method == 'gettxspendingprevout':
            raise SwapError('CHAIN_RPC', 'none')
        if method == 'getblockcount':
            return 200
        if method == 'getblockhash':
            heights.append(args[0])
            return 'bb' * 32
        if method == 'getblockheader':
            return {'confirmations': 1}
        if method == 'getblock':
            blocks.append(args)
            assert args[1] == 2
            return {'tx': [{'txid': 'cc' * 32, 'vin': [{'txid': '00' * 32, 'vout': 0}]},
                           {'txid': 'dd' * 32, 'vin': [{'txid': 'ee' * 32, 'vout': 1}]}]}
        raise AssertionError(method)

    driver.rpc = rpc
    assert driver._spending(REF, None, 100) is None
    assert driver._spending(REF, None, 100) is None
    assert blocks == [('bb' * 32, 2), ('bb' * 32, 2)]
    # listsinceblock is anchored on the parent of the funding block, so each
    # lookup asks for height 99 before the walk itself reads 100 and then 101.
    assert heights == [99, 100, 99, 101]
    assert 100 + 63 not in heights


def test_claimed_logs_stay_inside_a_node_block_range():
    driver = EVMDriver.__new__(EVMDriver)
    driver.contract = '0x' + '11' * 20

    def logs_for(tip, funding):
        seen = {}

        def rpc(method, *args):
            if method == 'eth_getBlockByNumber':
                return {'number': hex(tip), 'hash': '0x' + 'ab' * 32}
            if method == 'eth_getLogs':
                seen['query'] = args[0]
                return []
            raise AssertionError(method)

        driver.rpc = rpc
        assert driver._claimed_logs('cd' * 32, hex(funding)) == []
        query = seen['query']
        start, end = int(query['fromBlock'], 16), int(query['toBlock'], 16)
        assert end == tip and 0 < end - start + 1 <= CLAIM_LOG_RANGE
        return start

    assert logs_for(50_000, 0x10) == 50_000 - CLAIM_LOG_RANGE + 1
    assert logs_for(50_000, 49_900) == 49_900


def test_directed_replay_cache_is_bounded_per_sender(store):
    journal = Journal(store)
    now = NOW
    for sender in ('flood-a', 'flood-b'):
        for n in range(40):
            mid = f'{sender[-1]}{n:063x}'
            assert journal.seen(mid, now + 10, now, sender=sender, broadcast=False) is False
        count = store.db.execute(
            'SELECT count(*) FROM sn_inbox_directed WHERE sender=?', (sender,)).fetchone()[0]
        assert count == 32
    assert journal.seen('ab' * 32, now + 10, now, sender='counterparty', broadcast=False) is False
    assert store.db.execute(
        'SELECT count(*) FROM sn_inbox_directed WHERE sender=?', ('counterparty',)).fetchone()[0] == 1
    total = store.db.execute('SELECT count(*) FROM sn_inbox').fetchone()[0]
    assert total == 65


def _coordinator(long_driver, short_driver, long_asset, short_asset):
    coordinator = Coordinator.__new__(Coordinator)
    coordinator.policy = SafetyPolicy()
    coordinator.now = lambda: NOW
    coordinator.drivers = {long_asset: long_driver, short_asset: short_driver}
    return coordinator


def test_responder_refuses_a_short_leg_the_initiator_cannot_claim():
    long_asset = 'btx:' + '11' * 32 + ':0:native'
    short_asset = 'btc:' + '22' * 32 + ':0:native'
    long_driver = SimpleNamespace(family='btx', clock=lambda: ChainClock('btx', 1000, NOW, NOW, 60, 120))
    short_driver = SimpleNamespace(family='btc', clock=lambda: ChainClock('btc', 1000, NOW, NOW, 300, 900))
    coordinator = _coordinator(long_driver, short_driver, long_asset, short_asset)
    agreement = SimpleNamespace(
        long_leg=SimpleNamespace(asset=long_asset, lock_domain='height', lock_value=1150),
        short_leg=SimpleNamespace(asset=short_asset, lock_domain='height', lock_value=1002))
    with pytest.raises(SwapError, match='LATE_REVEAL'):
        coordinator._before_short_funding({'role': 'responder', 'refs': {}}, agreement)


def test_responder_refuses_a_short_leg_inside_finality_lag():
    long_asset = 'btx:' + '11' * 32 + ':0:native'
    short_asset = 'evm:' + '22' * 32 + ':1:native'
    long_clock = ChainClock('btx', 1000, NOW, NOW, 60, 120)
    short_clock = ChainClock('evm', 5000, NOW, NOW, 12, 12)
    report = Report(LegObservation(True, True, True, 20, observed_at=NOW), long_clock)
    long_driver = SimpleNamespace(family='btx', clock=lambda: long_clock, observe=lambda *args: report)
    short_driver = SimpleNamespace(family='evm', clock=lambda: short_clock, finality_lag=lambda: 20_000)
    coordinator = _coordinator(long_driver, short_driver, long_asset, short_asset)
    agreement = SimpleNamespace(
        long_leg=SimpleNamespace(asset=long_asset, lock_domain='height', lock_value=1454),
        short_leg=SimpleNamespace(asset=short_asset, lock_domain='timestamp', lock_value=NOW + 20_000))
    with pytest.raises(SwapError, match='LATE_REVEAL'):
        coordinator._before_short_funding(
            {'role': 'responder', 'refs': {'a': REF}}, agreement)


def test_responder_does_not_fund_on_an_unsettled_receipt():
    long_asset = 'btx:' + '11' * 32 + ':0:native'
    short_asset = 'btc:' + '22' * 32 + ':0:native'
    long_clock = ChainClock('btx', 1000, NOW, NOW, 60, 120)
    short_clock = ChainClock('btc', 1000, NOW, NOW, 300, 900)
    empty = Report(LegObservation(observed_at=NOW), long_clock)
    long_driver = SimpleNamespace(family='btx', clock=lambda: long_clock, observe_receipt=lambda *args: empty)
    short_driver = SimpleNamespace(family='btc', clock=lambda: short_clock)
    coordinator = _coordinator(long_driver, short_driver, long_asset, short_asset)
    agreement = SimpleNamespace(
        long_leg=SimpleNamespace(asset=long_asset, lock_domain='height', lock_value=1420),
        short_leg=SimpleNamespace(asset=short_asset, lock_domain='height', lock_value=1020))
    with pytest.raises(SwapError, match='FUNDING_UNVERIFIED'):
        coordinator._before_short_funding(
            {'role': 'responder', 'refs': {'a': REF}}, agreement)
    # The same deadlines and a settled unspent lock are allowed through.
    live = Report(LegObservation(True, True, True, 20, observed_at=NOW), long_clock)
    long_driver.observe_receipt = lambda *args: live
    coordinator._before_short_funding({'role': 'responder', 'refs': {'a': REF}}, agreement)


def test_initial_storage_must_be_empty_and_is_noted():
    contract = '0x' + '23' * 20
    txid = '0x' + 'ab' * 32
    block = '0x' + '45' * 32
    init = b'\x60\x00'
    stored = {'word': '0x' + '00' * 32}

    def rpc(method, *params):
        if method == 'eth_getTransactionByHash':
            return {'hash': txid, 'blockHash': block, 'to': None, 'input': '0x' + init.hex()}
        if method == 'eth_getTransactionReceipt':
            return {'transactionHash': txid, 'status': '0x1', 'blockNumber': '0x1',
                    'blockHash': block, 'contractAddress': contract}
        if method == 'eth_getStorageAt':
            assert params == (contract, '0x2', '0x1')
            return stored['word']
        if method == 'eth_getBlockByNumber':
            return {'number': '0x1', 'hash': block}
        raise AssertionError(method)

    manifest = {'kind': 'create', 'transaction_id': txid, 'creation_hash': keccak256(init).hex()}
    noted = verify_deployment(rpc, contract, manifest)
    assert noted['initial_storage'] == {'0x2': '0x' + '00' * 32}
    stored['word'] = '0x1'
    with pytest.raises(SwapError, match='DEPLOYMENT_STORAGE'):
        verify_deployment(rpc, contract, manifest)
