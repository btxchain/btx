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

