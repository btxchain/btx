"""Signed provider catalog discovery over two ordinary application peers."""

from collections import deque

import pytest

from swapnet.canonical import digest, loads
from swapnet.market_application import Application
from swapnet.store import Store
from test_public_market import BTC, BTX, NETWORK, NOW, Identity


@pytest.fixture
def network(tmp_path):
    out = deque()
    apps = {}
    now = [NOW]
    seen = []
    omitted = []
    legacy = set()

    def send(source, target, command, raw):
        seen.append((source, target, command, loads(raw)))
        if command == 'swpcat' and (source in legacy or target in legacy):
            return True
        if (omitted and source == 1 and command == 'swpcat' and
                seen[-1][3]['kind'] == 'page' and seen[-1][3]['after'] == omitted[0]):
            omitted.pop()
            return True
        out.append((source, target, command, raw))
        return True

    for peer in (0, 1, 2):
        datadir = tmp_path / str(peer)
        datadir.mkdir(mode=0o700)
        apps[peer] = Application(
            Store(datadir / 'state.sqlite'), NETWORK, Identity(f'node-{peer}'), None, {},
            lambda target, command, raw, peer=peer: send(peer, target, command, raw),
            clock=lambda: now[0], directory_bootstrap=False,
        )

    def seed(count):
        names = []
        for i in range(count):
            name = f'provider-{i:03}'
            identity = Identity(name)
            body = {'version': 1, 'network': NETWORK, 'identity': name, 'sequence': 1,
                    'issued_at': NOW, 'expires_at': NOW + 550,
                    'pairs': [{'sell': BTX, 'buy': BTC}], 'settlement': ['sha256-htlc-v1']}
            message = 'BTX/SWAPNET/PROVIDER/1:' + digest('BTX/SWAPNET/PROVIDER/1', body)
            apps[1].service.catalog.ingest({'body': body, 'signature': identity.sign(message)}, NOW)
            names.append(name)
        return names

    def step(seconds):
        for _ in range(seconds):
            for app in apps.values():
                app.tick()
            while out:
                source, target, command, raw = out.popleft()
                apps[target].on_message(source, command, raw)
            now[0] += 1

    try:
        yield apps, seed, step, seen, omitted, legacy
    finally:
        for app in apps.values():
            app.close()


def read(app):
    return [row['body']['identity'] for row in
            app.service.catalog.search(app.now(), limit=80)['providers']]


@pytest.mark.parametrize('count', [2, 16, 36])
def test_provider_catalog_converges(network, count):
    apps, seed, step, seen, _, _ = network
    expected = seed(count)
    for peer in (0, 1):
        apps[peer].peer_connected(1 - peer)
    step(80)
    observed = read(apps[0])
    assert observed == expected, (len(observed), len(expected), sorted(set(expected)-set(observed)))
    assert not [f for f in seen if f[2] == 'swget']


def test_same_provider_page_is_retried_after_a_temporarily_missing_reply(network):
    apps, seed, step, seen, omitted, _ = network
    expected = seed(36)
    omitted.append('provider-007')
    for peer in (0, 1):
        apps[peer].peer_connected(1 - peer)
    step(85)
    assert not omitted
    assert read(apps[0]) == expected
    requests = [body for source, _, command, body in seen
                if source == 0 and command == 'swpcat' and body['kind'] == 'get']
    assert [msg['after'] for msg in requests] == ['', 'provider-007', 'provider-007',
                                                  'provider-015', 'provider-023', 'provider-031']
    assert len({msg['token'] for msg in requests}) == len(requests)


@pytest.mark.parametrize('legacy_peer', [0, 1])
def test_provider_discovery_with_an_older_peer(network, legacy_peer):
    apps, seed, step, seen, _, legacy = network
    expected = seed(2)
    legacy.add(legacy_peer)
    apps[1-legacy_peer].peer_connected(legacy_peer)
    # An old peer always issues the legacy request directly at admission.
    apps[legacy_peer].peers.add(1-legacy_peer)
    apps[legacy_peer].send(1-legacy_peer, 'swget', '{"after":"","limit":32}')
    step(10)
    assert read(apps[0]) == expected
    assert sum(command == 'swget' for _, _, command, _ in seen) == 2
    assert not [f for f in seen if f[2] == 'swpcat' and f[3]['kind'] == 'get']


def test_older_observer_already_connected_learns_newly_paged_adverts(network):
    apps, seed, step, _, _, legacy = network
    legacy.add(2)
    apps[0].peer_connected(2)
    apps[2].peers.add(0)
    apps[2].send(0, 'swget', '{"after":"","limit":32}')
    step(10)
    assert read(apps[2]) == []
    expected = seed(2)

    apps[0].peer_connected(1)
    apps[1].peer_connected(0)
    step(20)
    assert read(apps[0]) == expected
    assert read(apps[2]) == expected


def test_current_cached_provider_relearns_route_on_catch_up(network):
    apps, seed, step, _, _, _ = network
    expected = seed(2)
    now = apps[0].now()
    for record in apps[1].service.catalog.search(now)['providers']:
        apps[0].service.catalog.ingest(record, now)
    assert apps[0].routes == {}

    apps[0].peer_connected(1)
    apps[1].peer_connected(0)
    step(20)
    assert read(apps[0]) == expected
    assert {name: route[0] for name, route in apps[0].routes.items()} == {
        name: 1 for name in expected
    }


def test_initial_page_exhaustion_keeps_legacy_discovery(network):
    apps, seed, step, seen, omitted, _ = network
    expected = seed(2)
    omitted.extend([''] * 3)
    apps[0].peer_connected(1)
    apps[1].peer_connected(0)
    step(60)
    assert not omitted
    assert read(apps[0]) == expected
    assert sum(source == 0 and command == 'swget' for source, _, command, _ in seen) == 1
