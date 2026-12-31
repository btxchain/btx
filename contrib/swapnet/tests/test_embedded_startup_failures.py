"""Exercise the embedded Python startup policy with disposable state."""
import errno
import json
import os
from pathlib import Path
from types import SimpleNamespace

import pytest

from swapnet import embedded, rpcclient
from swapnet.errors import RPCConnectionRefused, RPCTransportTimeout, SwapError
from swapnet.journal import Journal
from swapnet.store import Store


NETWORK = '11' * 32
BITCOIN_GENESIS = '22' * 32
BTC = 'btc:' + BITCOIN_GENESIS + ':0:native'
RPC_URL = 'http://127.0.0.1:18443'


@pytest.fixture
def bitcoin_rpc(monkeypatch):
    calls = []
    wallets = ['funding wallet']
    fault = None

    class BitcoinRPC:
        def __init__(self, url=RPC_URL, *, cookie_path=None, timeout=10):
            self.url, self.cookie_path, self.timeout = url, cookie_path, timeout

        def __call__(self, method, *params):
            calls.append((self.url, method, params))
            if (method, params) == ('getblockchaininfo', ()):
                if fault:
                    raise fault()
                return {'chain': 'regtest', 'initialblockdownload': False}
            if (method, params) == ('getblockhash', (0,)):
                return BITCOIN_GENESIS
            if (method, params) == ('listwallets', ()):
                return wallets
            if method == 'getwalletinfo' and not params:
                return {'descriptors': True, 'private_keys_enabled': not self.url.endswith('/wallet/watch')}
            pytest.fail(f'Unexpected Bitcoin RPC during startup: {method}')

    def set_fault(error):
        nonlocal fault
        fault = error

    monkeypatch.setattr(embedded, 'LocalRPC', BitcoinRPC)
    return BitcoinRPC, calls, set_fault, wallets


def open_host(path):
    def unexpected(*args):
        pytest.fail(f'Unexpected native callback during startup: {args}')
    return embedded.Host(json.dumps({
        'network': NETWORK, 'datadir': str(path), 'chain': 'regtest',
    }), unexpected, unexpected)


def test_explicit_bitcoin_outage_keeps_saved_policy_and_no_fallback(tmp_path, monkeypatch, bitcoin_rpc):
    directory = tmp_path / 'swapnet'
    directory.mkdir(mode=0o700)
    store = Store(directory / 'state.sqlite')
    policy = {'asset': BTC, 'rpc_url': RPC_URL, 'wallet': 'funding wallet'}
    Journal(store).set_setting('asset_policies', {BTC: policy})
    store.close()

    _, calls, set_fault, wallets = bitcoin_rpc
    wallets.append('other')
    set_fault(RPCConnectionRefused)

    def unexpected_discovery(*args):
        pytest.fail('Explicit Bitcoin binding must not fall back to discovery')

    monkeypatch.setattr(embedded, 'discover_bitcoin', unexpected_discovery)
    host = open_host(tmp_path)
    try:
        assert host.startup_errors == {BTC: 'RPC_UNAVAILABLE'}
        assert BTC not in host.drivers
        assert calls == [(RPC_URL, 'getblockchaininfo', ())]
        assert host.journal.setting('asset_policies', {}) == {BTC: policy}
    finally:
        host.close()

    set_fault(None)
    host = open_host(tmp_path)
    try:
        assert host.startup_errors == {}
        assert host.drivers[BTC].wallet.url == RPC_URL + '/wallet/funding%20wallet'
        assert host.journal.setting('asset_policies', {}) == {BTC: policy}
    finally:
        host.close()


def test_discovery_timeout_is_reported_and_clears_on_restart(tmp_path, monkeypatch, bitcoin_rpc):
    factory, calls, set_fault, _ = bitcoin_rpc
    set_fault(RPCTransportTimeout)
    monkeypatch.setattr(embedded, 'discover_bitcoin', lambda *args: factory())
    host = open_host(tmp_path)
    try:
        assert host.startup_errors == {'bitcoin_auto': 'RPC_UNAVAILABLE'}
        assert calls == [(RPC_URL, 'getblockchaininfo', ())]
        assert len(host.drivers) == 1
    finally:
        host.close()

    set_fault(None)
    host = open_host(tmp_path)
    try:
        assert host.startup_errors == {}
        assert host.drivers[BTC].wallet.url == RPC_URL + '/wallet/funding%20wallet'
    finally:
        host.close()


@pytest.mark.parametrize('platform', ['linux', 'win32'])
def test_unreadable_default_cookie_is_absent_not_a_startup_failure(tmp_path, monkeypatch, platform):
    # A service account that cannot search its home (systemd ProtectHome=) gets
    # EACCES from the default cookie probe. No Bitcoin policy is saved.
    home = tmp_path / 'home'
    roaming = tmp_path / 'roaming' / 'Bitcoin'
    local = tmp_path / 'local' / 'Bitcoin'
    monkeypatch.setenv('APPDATA', str(roaming.parent))
    monkeypatch.setenv('LOCALAPPDATA', str(local.parent))
    denied = []
    is_file, exists = Path.is_file, Path.exists

    def deny(path):
        denied.append(path)
        raise PermissionError(errno.EACCES, os.strerror(errno.EACCES), str(path))

    def unexpected(*args, **kwargs):
        pytest.fail('An unreadable cookie must not open a Bitcoin RPC client')

    monkeypatch.setattr(Path, 'is_file', lambda self, *a, **k: deny(self) if self.name == '.cookie' else is_file(self, *a, **k))
    monkeypatch.setattr(Path, 'exists', lambda self, *a, **k: deny(self) if self == roaming else exists(self, *a, **k))
    monkeypatch.setattr(Path, 'home', classmethod(lambda cls: home))
    monkeypatch.setattr(rpcclient, 'LocalRPC', unexpected)
    monkeypatch.setattr(embedded, 'LocalRPC', unexpected)
    monkeypatch.setattr(embedded, 'sys', SimpleNamespace(platform=platform))
    host = open_host(tmp_path)
    try:
        assert host.startup_errors == {}
        assert len(host.drivers) == 1
        if platform == 'win32':
            assert denied == [roaming, local / 'regtest' / '.cookie']
        else:
            assert denied == [home / '.bitcoin' / 'regtest' / '.cookie']
    finally:
        host.close()


def test_unresolvable_home_skips_discovery(tmp_path, monkeypatch):
    def no_home(cls):
        raise RuntimeError('Could not determine home directory.')

    monkeypatch.setattr(Path, 'home', classmethod(no_home))
    monkeypatch.setattr(embedded, 'discover_bitcoin', lambda *args: pytest.fail('Discovery needs a home directory'))
    host = open_host(tmp_path)
    try:
        assert host.startup_errors == {}
        assert len(host.drivers) == 1
    finally:
        host.close()


def test_bad_wrapping_key_fails_startup_without_replacing_it(tmp_path, monkeypatch):
    monkeypatch.setattr(embedded, 'discover_bitcoin', lambda *args: None)
    host = open_host(tmp_path)
    host.close()
    key = tmp_path / 'swapnet' / 'vault.key'
    original = key.read_bytes()
    key.write_bytes(b'wrong length')
    with pytest.raises(SwapError) as raised:
        open_host(tmp_path)
    assert raised.value.code == 'VAULT_FORMAT'
    assert key.read_bytes() == b'wrong length'
    key.write_bytes(original)
    host = open_host(tmp_path)
    try:
        assert host.startup_errors == {}
        assert key.read_bytes() == original
    finally:
        host.close()


def test_explicit_bitcoin_setup_resolves_only_its_startup_warning(tmp_path, monkeypatch, bitcoin_rpc):
    from swapnet import market_setup

    factory, _, _, wallets = bitcoin_rpc
    wallets.append('watch')
    monkeypatch.setattr(embedded, 'discover_bitcoin', lambda *args: factory())
    monkeypatch.setattr(market_setup, 'LocalRPC', factory)

    # A separate saved EVM policy cannot load and must keep its diagnostic.
    other = 'evm:' + '33' * 32 + ':31337:native'
    directory = tmp_path / 'swapnet'
    directory.mkdir(mode=0o700)
    store = Store(directory / 'state.sqlite')
    Journal(store).set_setting('asset_policies', {other: {'asset': other, 'rpc_url': RPC_URL}})
    store.close()

    def rpc(host, method, **params):
        return json.loads(host.rpc('owner:cookie', True, '', method, json.dumps(params)))

    def status(host):
        monkeypatch.setattr(host, 'native', lambda method: [] if method == 'listwallets' else pytest.fail(method))
        return rpc(host, 'getswapwalletinfo')['result']['startup_errors']

    policy = {'wallet': 'funding wallet', 'watch_wallet': 'watch', 'rpc_url': RPC_URL, 'cookie_path': 'fixture'}
    host = open_host(tmp_path)
    try:
        initial = {'bitcoin_auto': 'WALLET_SELECTION', other: 'ASSET_POLICY'}
        assert status(host) == initial
        refused = rpc(host, 'setupswapbitcoin', policy=dict(policy, wallet='missing'))
        assert refused['error']['code'] == 'WALLET_SELECTION'
        assert status(host) == initial
        assert BTC not in host.journal.setting('asset_policies')
        assert rpc(host, 'setupswapbitcoin', policy=policy) == {'result': {'asset': BTC, 'ready': True}}
        assert status(host) == {other: 'ASSET_POLICY'}
    finally:
        host.close()

    host = open_host(tmp_path)
    try:
        assert status(host) == {other: 'ASSET_POLICY'}
        assert host.journal.setting('asset_policies')[BTC] == dict(policy, asset=BTC)
        assert host.drivers[BTC].wallet.url.endswith('/wallet/funding%20wallet')
        assert host.drivers[BTC].watch.url.endswith('/wallet/watch')
    finally:
        host.close()


def _quiet_tick(host):
    # Only the startup retry is under test: no native wallet, no market tick.
    host.relock = lambda: None
    host.app.tick = lambda: None
    host._reattach_next = 0.0
    host.tick()


def test_saved_bitcoin_policy_reattaches_when_core_comes_back(tmp_path, monkeypatch, bitcoin_rpc):
    directory = tmp_path / 'swapnet'
    directory.mkdir(mode=0o700)
    store = Store(directory / 'state.sqlite')
    policy = {'asset': BTC, 'rpc_url': RPC_URL, 'wallet': 'funding wallet'}
    Journal(store).set_setting('asset_policies', {BTC: policy})
    store.close()
    _, calls, set_fault, _ = bitcoin_rpc
    set_fault(RPCConnectionRefused)
    monkeypatch.setattr(embedded, 'discover_bitcoin', lambda *args: pytest.fail('no discovery with a saved policy'))
    host = open_host(tmp_path)
    try:
        assert BTC not in host.drivers
        _quiet_tick(host)
        assert host.startup_errors == {BTC: 'RPC_UNAVAILABLE'} and BTC not in host.drivers
        set_fault(None)
        _quiet_tick(host)
        assert host.startup_errors == {}
        assert host.drivers[BTC].wallet.url == RPC_URL + '/wallet/funding%20wallet'
        assert host.app.coordinator.drivers[BTC] is host.drivers[BTC]
        assert BTC in host._relock_pending
        assert host.journal.setting('asset_policies', {}) == {BTC: policy}
    finally:
        host.close()


def test_discovered_bitcoin_reattaches_when_core_comes_back(tmp_path, monkeypatch, bitcoin_rpc):
    factory, calls, set_fault, _ = bitcoin_rpc
    set_fault(RPCTransportTimeout)
    monkeypatch.setattr(embedded, 'discover_bitcoin', lambda *args: factory())
    host = open_host(tmp_path)
    try:
        assert host.startup_errors == {'bitcoin_auto': 'RPC_UNAVAILABLE'}
        set_fault(None)
        _quiet_tick(host)
        assert host.startup_errors == {}
        assert host.drivers[BTC].wallet.url == RPC_URL + '/wallet/funding%20wallet'
        assert BTC in host._relock_pending
    finally:
        host.close()


def test_reattach_is_rate_limited(tmp_path, monkeypatch, bitcoin_rpc):
    factory, calls, set_fault, _ = bitcoin_rpc
    set_fault(RPCTransportTimeout)
    monkeypatch.setattr(embedded, 'discover_bitcoin', lambda *args: factory())
    host = open_host(tmp_path)
    try:
        _quiet_tick(host)
        before = len(calls)
        host.tick()
        host.tick()
        assert len(calls) == before
    finally:
        host.close()


def test_startup_failure_closes_store(tmp_path, monkeypatch):
    import sqlite3

    monkeypatch.setattr(embedded, 'discover_bitcoin', lambda *args: None)
    host = open_host(tmp_path)
    host.close()

    key = tmp_path / 'swapnet' / 'vault.key'
    key.write_bytes(b'wrong length')

    opened = []

    class TrackingStore(Store):
        def __init__(self, path):
            super().__init__(path)
            self.closed_count = 0
            opened.append(self)

        def close(self):
            self.closed_count += 1
            super().close()

    monkeypatch.setattr(embedded, 'Store', TrackingStore)
    with pytest.raises(SwapError) as raised:
        open_host(tmp_path)
    assert raised.value.code == 'VAULT_FORMAT'
    assert len(opened) == 1
    assert opened[0].closed_count == 1
    with pytest.raises(sqlite3.ProgrammingError):
        opened[0].db.execute('SELECT 1')
