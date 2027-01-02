"""Responder local refund and unfunded expiry must not block when counterparty node is offline."""
from contextlib import contextmanager
from dataclasses import replace
import json
import threading
from http.server import ThreadingHTTPServer, BaseHTTPRequestHandler

import pytest
from swapnet.authorization import Principal
from swapnet.errors import SwapError
from swapnet.rpcclient import LocalRPC
from test_execution_v2 import Pair, A, B
from test_refused_connection_recovery import refused_client


@contextmanager
def responder_funded_pair(path):
    path.mkdir(mode=0o700)
    p = Pair(path)
    try:
        p.start()
        p.deliver()
        # Tick alice (prepare + fund A), deliver funded receipt, advance A confirmations.
        p.nodes['alice'][3].tick_one(p.sid)
        p.nodes['alice'][3].tick_one(p.sid)
        p.deliver()
        p.a.mine(2)
        p.deliver()
        # Tick bob (prepare + fund B).
        p.nodes['bob'][3].tick_one(p.sid)
        p.nodes['bob'][3].tick_one(p.sid)
        p.deliver()
        p.b.mine(2)
        s = p.state('bob')
        assert s['stage'] == 'funded' and s['recovery_ready']
        assert s['funding_broadcast'] and not s['secret_exposed'] and s['refs'].get('b')
        p.b.height = s['agreement']['short_leg']['lock_value']
        yield p
    finally:
        for name in p.nodes:
            p.close(name)


def wire_offline_a(p, client):
    c = p.nodes['bob'][3]
    foreign = c.drivers[A]
    clock, observe = foreign.clock, foreign.observe

    def checked_clock():
        client('getblockcount')
        return clock()

    def checked_observe(*args):
        client('getblockcount')
        return observe(*args)

    foreign.clock, foreign.observe = checked_clock, checked_observe
    return c


@pytest.mark.parametrize('missing_cookie', [False, True])
def test_responder_mature_refund_recovers_when_counterparty_offline(tmp_path, missing_cookie):
    with responder_funded_pair(tmp_path / 'pair') as p, refused_client(tmp_path, missing_cookie) as client:
        c = wire_offline_a(p, client)
        c.tick()
        assert p.state('bob')['stage'] == 'refund_broadcast'
        assert p.state('bob')['last_action'] == 'refund_local_leg'
        p.restart('bob')
        c = wire_offline_a(p, client)
        c.tick()
        assert p.state('bob')['stage'] == 'refund_broadcast'
        retry = c._retry.get(p.sid)
        if retry:
            p.time.n = max(p.time.n, retry[1])
        p.b.mine(2)
        c.tick()
        assert p.state('bob')['stage'] == 'refunded'
        assert not p.state('bob')['secret_exposed']
        assert len(p.b.records) == 1
        refund = next(o for o in p.nodes['bob'][1].operations(p.sid, private=True) if o['kind'] == 'refund')
        assert p.b.transactions[refund['txid']] == refund['raw']


def test_responder_unfunded_short_lock_closes_when_counterparty_offline(tmp_path):
    path = tmp_path / 'unfunded'
    path.mkdir(mode=0o700)
    p = Pair(path)
    try:
        p.start()
        p.deliver()
        s = p.state('bob')
        assert s['stage'] == 'committed' and not s['refs'].get('a')
        p.b.height = s['agreement']['short_leg']['lock_value']
        with refused_client(tmp_path) as client:
            c = wire_offline_a(p, client)
            c.tick()
            assert p.state('bob')['stage'] == 'cancelled'
            assert p.state('bob')['last_action'] == 'short_lock_passed_unfunded'
    finally:
        for name in p.nodes:
            p.close(name)


def test_responder_actual_http_error_on_counterparty_does_not_authorize_refund(tmp_path):
    class Response(BaseHTTPRequestHandler):
        def do_POST(self):
            self.rfile.read(int(self.headers['Content-Length']))
            body = json.dumps({'id': 'swapnet', 'result': None, 'error': {'code': -1, 'message': 'Refused'}}).encode()
            self.send_response(500)
            self.send_header('Content-Length', str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *args):
            pass

    server = ThreadingHTTPServer(('127.0.0.1', 0), Response)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    client = LocalRPC('http://127.0.0.1:' + str(server.server_port), timeout=1)
    try:
        with responder_funded_pair(tmp_path / 'pair') as p:
            c = wire_offline_a(p, client)
            c.tick()
            assert p.state('bob')['stage'] == 'funded'
            assert p.state('bob')['last_error']['code'] == 'CHAIN_RPC'
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)


@pytest.mark.parametrize('guard', ['immature', 'secret', 'unconfirmed', 'noncanonical', 'claimed'])
def test_responder_offline_refund_preserves_safety_fences(tmp_path, guard):
    with responder_funded_pair(tmp_path / 'pair') as p, refused_client(tmp_path) as client:
        c = wire_offline_a(p, client)
        rev, s = c.journal.load(p.sid)
        if guard == 'immature':
            p.b.height -= 1
        elif guard == 'secret':
            s['secret_exposed'] = True
            c._save(p.sid, s, rev)
        elif guard in {'unconfirmed', 'noncanonical', 'claimed'}:
            local = c.drivers[B]
            observe = local.observe

            def changed(*args):
                report = observe(*args)
                fields = {
                    'unconfirmed': {'confirmations': 0},
                    'noncanonical': {'canonical': False},
                    'claimed': {'claimed': True},
                }
                return replace(report, observation=replace(report.observation, **fields[guard]))

            local.observe = changed
        c.tick()
        assert p.state('bob')['stage'] == 'funded'
        assert p.state('bob')['last_error'] is not None


def test_responder_generic_unavailable_does_not_authorize_refund(tmp_path):
    with responder_funded_pair(tmp_path / 'pair') as p:
        c = p.nodes['bob'][3]

        def generic_error(*args):
            raise SwapError('RPC_UNAVAILABLE', 'Local chain client connection refused')

        c.drivers[A].clock = generic_error
        c.drivers[A].observe = generic_error
        c.tick()
        assert p.state('bob')['stage'] == 'funded'
        assert len(p.b.records) == 1


def test_responder_records_revealed_preimage_even_when_counterparty_offline(tmp_path):
    with responder_funded_pair(tmp_path / 'pair') as p, refused_client(tmp_path) as client:
        # Reset B height before expiry so Alice claims B and reveals the preimage.
        p.b.height = 104
        p.nodes['alice'][3].tick_one(p.sid)
        p.deliver()
        p.b.mine(2)
        assert p.state('alice')['stage'] == 'claim_broadcast'
        c = wire_offline_a(p, client)
        p.b.height = p.state('bob')['agreement']['short_leg']['lock_value']
        c.tick()
        s = p.state('bob')
        assert s['secret_exposed'] is True
        assert s['stage'] == 'secret_exposed'
        assert s['last_error']['code'] == 'RPC_UNAVAILABLE'
        assert ('secret_' + p.sid) in c.vault.entries


# --- EVM short-leg offline refund recovery tests ---

ETH_GENESIS = '22' * 32
ETH_ASSET = f'evm:{ETH_GENESIS}:1:native'
ETH_CONTRACT = '0x' + '55' * 20
ETH_CODE = b'\x60\x00\x60\x00'


class MockEVMRPC:
    """Minimal stateful EVM JSON-RPC mock for real EVMDriver refund recovery tests."""

    def __init__(self, clock):
        self.clock = clock
        self.block_number = 100
        self.block_hash = '0x' + 'ab' * 32
        self.txs = {}
        self.receipts = {}
        self.broadcasts = []
        self.nonces = {}
        self.swap_view = '0x' + '00' * 224
        self.credit_atoms = 0

    def set_swap(self, terms, state):
        from swapnet.evm import abi_word, address_bytes
        zero = '0x' + '00' * 20
        raw = (
            bytes.fromhex(terms.hashlock)
            + abi_word(address_bytes(zero))
            + abi_word(address_bytes(terms.refund_key))
            + abi_word(address_bytes(terms.claim_key))
            + abi_word(int(terms.amount_atoms))
            + abi_word(terms.lock_value)
            + abi_word(state)
        )
        self.swap_view = '0x' + raw.hex()

    def record_funding_receipt(self, txid, lock_id_hex, terms):
        from swapnet.evm import keccak256
        locked_topic = '0x' + keccak256(b'Locked(bytes32,bytes32,address,address,address,uint256,uint64)').hex()
        self.receipts[txid] = {
            'transactionHash': txid,
            'status': '0x1',
            'blockNumber': hex(self.block_number),
            'blockHash': self.block_hash,
            'logs': [{
                'address': ETH_CONTRACT,
                'topics': [
                    locked_topic,
                    '0x' + lock_id_hex,
                    '0x' + terms.refund_key[2:].rjust(64, '0'),
                    '0x' + terms.claim_key[2:].rjust(64, '0'),
                ],
                'transactionHash': txid,
                'removed': False,
            }],
        }
        self.nonces[terms.refund_key] = self.nonces.get(terms.refund_key, 0) + 1

    def record_success_receipt(self, txid):
        self.receipts[txid] = {
            'transactionHash': txid,
            'status': '0x1',
            'blockNumber': hex(self.block_number),
            'blockHash': self.block_hash,
            'logs': [],
        }

    def __call__(self, method, *args):
        from swapnet.evm import keccak256
        if method == 'eth_chainId':
            return '0x1'
        if method == 'eth_syncing':
            return False
        if method == 'eth_getCode':
            return '0x' + ETH_CODE.hex()
        if method == 'eth_getBlockByNumber':
            if args[0] == '0x0':
                return {'hash': '0x' + ETH_GENESIS, 'number': '0x0', 'timestamp': '0x0'}
            return {
                'hash': self.block_hash,
                'number': hex(self.block_number),
                'timestamp': hex(self.clock()),
                'baseFeePerGas': '0x1',
            }
        if method == 'eth_maxPriorityFeePerGas':
            return '0x1'
        if method == 'eth_estimateGas':
            return '0x5208'
        if method == 'eth_getBalance':
            return hex(10**18)
        if method == 'eth_getTransactionCount':
            return hex(self.nonces.get(args[0], 0))
        if method == 'eth_sendRawTransaction':
            raw = bytes.fromhex(args[0].removeprefix('0x'))
            txid = '0x' + keccak256(raw).hex()
            self.broadcasts.append(txid)
            self.txs[txid] = {'hash': txid, 'raw': args[0]}
            return txid
        if method == 'eth_getTransactionByHash':
            return self.txs.get(args[0])
        if method == 'eth_getTransactionReceipt':
            return self.receipts.get(args[0])
        if method == 'eth_call':
            data = args[0]['data'].removeprefix('0x')
            if data.startswith(keccak256(b'credits(address,address)')[:4].hex()):
                return hex(self.credit_atoms)
            return self.swap_view
        if method == 'eth_getLogs':
            return []
        raise AssertionError(f'Unexpected EVM RPC method: {method}')


class EvmShortPair:
    """Initiator sells BTX (A); responder (Bob) sells native ETH via real EVMDriver."""

    def __init__(self, path):
        from swapnet.evm import keccak256
        from test_execution_v2 import Identity, Ledger, Time
        self.path = path
        self.time = Time()
        self.a = Ledger(A, self.time)
        self.evm_rpc = MockEVMRPC(self.time)
        self.runtime_hash = keccak256(ETH_CODE).hex()
        self.queue = []
        self.nodes = {}
        self.identities = {name: Identity(name) for name in ('alice', 'bob')}
        for name in self.identities:
            self.open(name)

    def open(self, name):
        from swapnet.authorization import Authority
        from swapnet.coordinator import Coordinator
        from swapnet.evm_driver import EVMDriver
        from swapnet.journal import Journal
        from swapnet.policy import SafetyPolicy
        from swapnet.store import Store
        from swapnet.vault import ForeignKeyVault
        from test_execution_v2 import Driver
        folder = self.path / name
        folder.mkdir(mode=0o700, exist_ok=True)
        store = Store(folder / 'state.db')
        journal = Journal(store)
        authority = Authority(store, journal, self.time)
        vault = ForeignKeyVault(folder / 'vault.json', b'0123456789abcdef0123456789abcdef')
        evm = EVMDriver(ETH_ASSET, self.evm_rpc, journal, vault, ETH_CONTRACT, self.runtime_hash, clock=self.time)
        coordinator = Coordinator(
            journal,
            authority,
            {A: Driver(self.a, name), ETH_ASSET: evm},
            self.identities[name],
            vault,
            lambda peer, kind, sid, body: self.queue.append((name, peer, kind, sid, body)),
            clock=self.time,
            policy=SafetyPolicy(btx_confirmations=2, btc_confirmations=2, settlement_margin_seconds=10, reveal_margin_seconds=10),
        )
        self.nodes[name] = (store, journal, authority, coordinator)

    def close(self, name=None):
        names = [name] if name else list(self.nodes)
        for n in names:
            self.nodes[n][0].close()

    def restart(self, name):
        self.close(name)
        self.open(name)

    def mandate(self, name, asset):
        from dataclasses import asdict
        from swapnet.policy import Mandate
        m = Mandate(name, asset, '1000000000000', '100000000000', '100000000', self.time() + 100000, '33' * 32)
        return self.nodes[name][2].install(Principal(name, True), asdict(m))

    def start(self):
        from dataclasses import asdict
        from swapnet.canonical import digest
        from swapnet.quote import Quote
        from test_execution_v2 import NETWORK
        alice_mandate = self.mandate('alice', A)
        bob_mandate = self.mandate('bob', ETH_ASSET)
        requester = digest('BTX/SWAPNET/REQUESTER/2', {'identity': 'alice', 'nonce': '44' * 32})
        rfq = {
            'network': NETWORK, 'requester': requester, 'sell_asset': A, 'buy_asset': ETH_ASSET,
            'sell_atoms': '10000', 'nonce': '44' * 32, 'issued_at': self.time(), 'expires_at': self.time() + 120,
        }
        quote = Quote(
            NETWORK, 'bob', requester, '55' * 32, 1, A, ETH_ASSET,
            '10000', '20000000', '10', '200000', self.time(), self.time() + 120,
        )
        envelope = {'quote': asdict(quote), 'signature': self.identities['bob'].sign(quote.signing_message)}
        self.market = {
            'principal': 'bob', 'wallet': '', 'mandate_id': bob_mandate,
            'max_local_fee_atoms': '2000000', 'refund_fee_atoms': '500000', 'claim_fee_atoms': '100',
            'market': {
                'sell_asset': A, 'buy_asset': ETH_ASSET, 'numerator': '2000', 'denominator': '1', 'maker_fee_atoms': '10',
                'max_receive_network_fee_atoms': '500000', 'max_input_atoms': '100000', 'expires_at': self.time() + 10000,
            },
        }
        self.sid = self.nodes['alice'][3].start(Principal('alice'), envelope, rfq, alice_mandate, '500', '100')['swap_id']
        return self.sid

    def deliver(self):
        count = 0
        while self.queue:
            sender, peer, kind, sid, body = self.queue.pop(0)
            coordinator = self.nodes[peer][3]
            if kind == 'proposal':
                coordinator.receive_proposal(sender, sid, body, self.market)
            elif kind == 'agreement':
                coordinator.receive_agreement(sender, sid, body)
            elif kind == 'commit':
                coordinator.receive_commit(sender, sid, body)
            elif kind == 'funded':
                coordinator.receive_reference(sender, sid, body)
            elif kind == 'cancel':
                coordinator.receive_cancel(sender, sid, body)
            count += 1
            assert count < 100

    def state(self, name):
        return self.nodes[name][1].load(self.sid)[1]


@contextmanager
def responder_evm_funded_pair(path):
    from swapnet.terms import Agreement
    path.mkdir(mode=0o700)
    p = EvmShortPair(path)
    try:
        p.start()
        p.deliver()
        # Alice prepares and broadcasts BTX long leg A, mines 2 confirmations.
        p.nodes['alice'][3].tick_one(p.sid)
        p.nodes['alice'][3].tick_one(p.sid)
        p.deliver()
        p.a.mine(2)
        p.deliver()
        # Bob prepares and broadcasts EVM short leg B.
        p.nodes['bob'][3].tick_one(p.sid)
        p.nodes['bob'][3].tick_one(p.sid)
        s = p.state('bob')
        assert s['stage'] == 'funded' and s['recovery_ready']
        assert s['funding_broadcast'] and not s['secret_exposed']
        assert s['refs'].get('b') and s.get('evm_refund_plan')
        # Mark EVM funding tx mined & finalized in Locked state (1) before delivering receipt.
        short = Agreement.parse(s['agreement']).short_leg
        p.evm_rpc.set_swap(short, 1)
        p.evm_rpc.record_funding_receipt(s['refs']['b']['txid'], s['refs']['b']['lock_id'], short)
        p.deliver()
        # Advance clock past Bob's EVM short-leg refund deadline.
        p.time.n = short.lock_value
        yield p
    finally:
        p.close()


def _rewrite_op_metadata(store, op_id, mutate):
    row = store.db.execute('SELECT metadata FROM sn_operations WHERE id=?', (op_id,)).fetchone()
    assert row is not None
    meta = json.loads(row[0])
    mutate(meta)
    store.db.execute('UPDATE sn_operations SET metadata=? WHERE id=?', (json.dumps(meta), op_id))
    store.db.commit()


def test_responder_evm_offline_refund_materializes_reference_and_retries(tmp_path):
    from swapnet.terms import Agreement
    with responder_evm_funded_pair(tmp_path / 'evm_pair') as p, refused_client(tmp_path) as client:
        c = wire_offline_a(p, client)
        # Tick 1: materialize EVM refund and broadcast while counterparty BTX node is offline.
        c.tick_one(p.sid)
        s = p.state('bob')
        assert s['stage'] == 'refund_broadcast'
        assert s['last_action'] == 'refund_local_leg'
        assert s['last_error'] is None
        refund_op = next(o for o in p.nodes['bob'][1].operations(p.sid, private=True) if o['kind'] == 'refund')
        assert refund_op['metadata']['reference'] == s['refs']['b']

        # Tick 2: subsequent offline tick while refund tx is still in mempool must not raise RECOVERY_CONFLICT.
        c.tick_one(p.sid)
        assert p.state('bob')['stage'] == 'refund_broadcast'

        # Tick 3: restart and simulate dropped tx -> offline retry re-broadcasts without RECOVERY_CONFLICT.
        p.restart('bob')
        c = wire_offline_a(p, client)
        broadcasts_before = len(p.evm_rpc.broadcasts)
        p.evm_rpc.txs.pop(refund_op['txid'], None)
        c.tick_one(p.sid)
        assert p.state('bob')['stage'] == 'refund_broadcast'
        assert len(p.evm_rpc.broadcasts) == broadcasts_before + 1

        # Tick 4 & 5: refund finalizes on chain -> withdrawal -> refunded.
        short = Agreement.parse(p.state('bob')['agreement']).short_leg
        p.evm_rpc.set_swap(short, 3)
        p.evm_rpc.nonces[short.refund_key] = p.evm_rpc.nonces.get(short.refund_key, 0) + 1
        p.evm_rpc.credit_atoms = int(short.amount_atoms)
        c.tick_one(p.sid)
        assert p.state('bob')['stage'] == 'withdrawing'
        withdraw_op = next(o for o in p.nodes['bob'][1].operations(p.sid, private=True) if o['kind'] == 'withdraw')
        p.evm_rpc.record_success_receipt(withdraw_op['txid'])
        c.tick_one(p.sid)
        assert p.state('bob')['stage'] == 'refunded'


def test_responder_evm_offline_refund_accepts_legacy_empty_reference(tmp_path):
    with responder_evm_funded_pair(tmp_path / 'evm_legacy') as p, refused_client(tmp_path) as client:
        c = wire_offline_a(p, client)
        c.tick_one(p.sid)
        s = p.state('bob')
        assert s['stage'] == 'refund_broadcast'
        refund_id = s['refund_op']
        refund_op = next(o for o in p.nodes['bob'][1].operations(p.sid, private=True) if o['id'] == refund_id)

        # Simulate a legacy already-persisted EVM refund op with reference == {} and mixed-case contract address.
        _rewrite_op_metadata(
            p.nodes['bob'][0],
            refund_id,
            lambda m: m.update(reference={}, to='0x' + ETH_CONTRACT[2:].upper()),
        )

        # Tick 2 (in mempool): accepted without RECOVERY_CONFLICT.
        c.tick_one(p.sid)
        assert p.state('bob')['stage'] == 'refund_broadcast'

        # Tick 3 (dropped from mempool -> rebroadcast): accepted and rebroadcast without RECOVERY_CONFLICT.
        broadcasts_before = len(p.evm_rpc.broadcasts)
        p.evm_rpc.txs.pop(refund_op['txid'], None)
        c.tick_one(p.sid)
        assert p.state('bob')['stage'] == 'refund_broadcast'
        assert len(p.evm_rpc.broadcasts) == broadcasts_before + 1


@pytest.mark.parametrize('tamper', ['to', 'data', 'nonempty_ref'])
def test_responder_evm_offline_refund_rejects_tampered_legacy_op(tmp_path, tamper):
    from swapnet.evm import calldata
    with responder_evm_funded_pair(tmp_path / f'evm_tamper_{tamper}') as p, refused_client(tmp_path) as client:
        c = wire_offline_a(p, client)
        c.tick_one(p.sid)
        refund_id = p.state('bob')['refund_op']

        if tamper == 'to':
            _rewrite_op_metadata(p.nodes['bob'][0], refund_id, lambda m: m.update(reference={}, to='0x' + '99' * 20))
        elif tamper == 'data':
            bad_data = calldata('refund(bytes32)', bytes.fromhex('ff' * 32)).hex()
            _rewrite_op_metadata(p.nodes['bob'][0], refund_id, lambda m: m.update(reference={}, data=bad_data))
        elif tamper == 'nonempty_ref':
            bad_ref = {'txid': '0x' + '11' * 32, 'lock_id': 'ff' * 32, 'salt': '00' * 32}
            _rewrite_op_metadata(p.nodes['bob'][0], refund_id, lambda m: m.update(reference=bad_ref))

        with pytest.raises(SwapError) as exc:
            c.tick_one(p.sid)
        assert exc.value.code == 'RECOVERY_CONFLICT'

