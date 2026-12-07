"""Ordinary signed catalog exchange over a controlled local send callback."""

import pytest

from swapnet.canonical import digest, dumps, loads
from swapnet.market_application import Application
from swapnet.store import Store
from test_public_market import BTC, BTX, NETWORK, NOW, Identity


@pytest.fixture
def catalog(tmp_path):
    tmp_path.chmod(0o700)
    store = Store(tmp_path / 'state.sqlite')
    now = [NOW]
    app = Application(store, NETWORK, Identity('relay'), None, {},
                      lambda *_: True, clock=lambda: now[0])
    app.peer_connected(1)
    for name in ('alpha', 'bravo', 'charlie'):
        identity = Identity(name)
        body = {'version': 1, 'network': NETWORK, 'identity': name, 'sequence': 1,
                'issued_at': NOW, 'expires_at': NOW + 580,
                'pairs': [{'sell': BTX, 'buy': BTC}], 'settlement': ['sha256-htlc-v1']}
        message = 'BTX/SWAPNET/PROVIDER/1:' + digest('BTX/SWAPNET/PROVIDER/1', body)
        app.service.catalog.ingest({'body': body, 'signature': identity.sign(message)}, NOW)
    try:
        yield app, now
    finally:
        app.close()


def request(app, after='', limit=2):
    app.on_message(1, 'swget', dumps({'after': after, 'limit': limit}).decode())


def test_catalog_reply_retries_the_unsent_provider_in_order(catalog):
    app, now = catalog
    attempts = []
    accepted = []

    def send(peer, command, raw):
        assert (peer, command) == (1, 'swprov')
        envelope = loads(raw)
        name = envelope['body']['identity']
        attempts.append(name)
        if len(attempts) == 1:
            return False
        accepted.append(name)
        return True

    app.send = send
    request(app, after='alpha')
    app.tick()
    assert attempts == ['bravo']
    assert accepted == []

    # A second tick without elapsed time neither retries nor passes the cursor.
    app.tick()
    assert attempts == ['bravo']

    now[0] += 5
    app.tick()
    assert attempts == ['bravo', 'bravo']
    assert accepted == ['bravo']

    now[0] += 5
    app.tick()
    assert accepted == ['bravo', 'charlie']
    now[0] += 5
    app.tick()
    assert attempts == ['bravo', 'bravo', 'charlie']


def test_catalog_reply_preserves_request_limit_and_clears_on_close(catalog):
    app, now = catalog
    accepted = []

    def send(peer, command, raw):
        if command == 'swprov':
            accepted.append(loads(raw)['body']['identity'])
        return True

    app.send = send
    request(app, limit=1)
    app.tick()
    now[0] += 5
    app.tick()
    assert accepted == ['alpha']

    request(app, after='alpha')
    app.peer_disconnected(1)
    now[0] += 5
    app.tick()
    assert accepted == ['alpha']
    app.peer_connected(1)
    request(app, after='alpha')
    app.tick()
    assert accepted == ['alpha', 'bravo']
