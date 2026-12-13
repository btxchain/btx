"""Expired directory and reference rows must leave the database.

The in-memory directory and reference books are bounded and drop a record at
its expiry. Every admitted peer envelope is also written to sn_directory_rows,
and before this fix nothing deleted those rows, so a peer could add one row
per fresh identity for the life of the database, and every start read all of
them back.
"""
import pytest

from swapnet.canonical import dumps
from swapnet.directory import MAX_TTL, directory_message
from swapnet.errors import SwapError
from swapnet.market_application import Application
from swapnet.store import Store

from test_public_market import NETWORK, NOW, Identity

PEER = 7


def _open(tmp_path, clock):
    return Application(Store(tmp_path / 'state.sqlite'), NETWORK, Identity('observer'), None, {},
                       lambda *args: True, clock=lambda: clock[0],
                       peer_group=lambda peer: f'net-{peer}')


def _envelope(identity, now, ttl):
    body = {'version': 1, 'network': NETWORK, 'identity': identity.address(), 'sequence': 1,
            'issued_at': now, 'expires_at': now + ttl, 'endpoint': 'node.example:8333', 'url': ''}
    return {'body': body, 'signature': identity.sign(directory_message(body))}


def _send(app, envelope):
    app.on_message(PEER, 'swdir', dumps({'version': 1, 'envelopes': [envelope]}).decode())


def _rows(app):
    with app.store.lock:
        return app.store.db.execute("SELECT count(*) FROM sn_directory_rows WHERE book='directory'").fetchone()[0]


def test_expired_peer_directory_rows_are_deleted(tmp_path):
    clock = [NOW]
    app = _open(tmp_path, clock)
    try:
        app.peer_connected(PEER)
        senders = [Identity(f'short-lived-{index}') for index in range(40)]
        old = []
        for identity in senders:
            clock[0] += 1
            envelope = _envelope(identity, clock[0], 1)
            _send(app, envelope)
            old.append(envelope)
        assert _rows(app) == 40
        assert len(app.directory_book.records) <= 1

        clock[0] += MAX_TTL + 2
        keeper = Identity('still-live')
        _send(app, _envelope(keeper, clock[0], MAX_TTL))
        app.tick()
        # Only the live row is left; it is the one a restart restores.
        assert _rows(app) == 1
        assert keeper.address() in app.directory_book.records
        # Deleting a row cannot readmit its envelope: it is past its lifetime.
        with pytest.raises(SwapError, match='DIRECTORY_TTL'):
            _send(app, old[0])
        assert _rows(app) == 1
    finally:
        app.close()

    restored = _open(tmp_path, clock)
    try:
        assert _rows(restored) == 1
        assert list(restored.directory_book.records) == [keeper.address()]
    finally:
        restored.close()


def test_a_row_is_kept_for_one_lifetime_after_expiry(tmp_path):
    clock = [NOW]
    app = _open(tmp_path, clock)
    try:
        app.peer_connected(PEER)
        clock[0] += 1
        _send(app, _envelope(Identity('recent'), clock[0], 1))
        clock[0] += MAX_TTL
        app.tick()
        assert _rows(app) == 1
        clock[0] += 2
        app.tick()
        assert _rows(app) == 0
    finally:
        app.close()
