"""Check default Bitcoin Core discovery with disposable profile paths."""
import json
from pathlib import Path
from types import SimpleNamespace

import pytest

from swapnet import embedded, rpcclient


@pytest.fixture
def profile(tmp_path, monkeypatch):
    home = tmp_path / "home"
    roaming = tmp_path / "redirected roaming"
    local = tmp_path / "redirected local"
    monkeypatch.setenv("APPDATA", str(roaming))
    monkeypatch.setenv("LOCALAPPDATA", str(local))
    return home, roaming, local


def placeholder(directory):
    directory.mkdir(parents=True, exist_ok=True)
    (directory / ".cookie").touch()


def test_embedded_startup_discovers_fresh_windows_core(profile, tmp_path, monkeypatch):
    home, _, local = profile
    datadir = local / "Bitcoin" / "regtest"
    placeholder(datadir)
    genesis = "22" * 32
    calls = []

    class BitcoinRPC:
        def __init__(self, url, *, cookie_path=None, timeout=10):
            self.url, self.cookie_path, self.timeout = url, cookie_path, timeout
            assert cookie_path == datadir / ".cookie"

        def __call__(self, method, *args):
            calls.append((method, args))
            if method == "getblockchaininfo":
                return {"chain": "regtest"}
            if method == "getblockhash" and args == (0,):
                return genesis
            if method == "listwallets":
                return ["regtest wallet"]
            pytest.fail(f"Unexpected Bitcoin RPC {method}")

    def unexpected(*args):
        pytest.fail(f"Unexpected BTX callback {args}")

    monkeypatch.setattr(rpcclient, "LocalRPC", BitcoinRPC)
    monkeypatch.setattr(embedded, "LocalRPC", BitcoinRPC)
    monkeypatch.setattr(embedded, "sys", SimpleNamespace(platform="win32"))
    monkeypatch.setattr(Path, "home", classmethod(lambda cls: home))
    host = embedded.Host(json.dumps({
        "network": "11" * 32, "datadir": str(tmp_path / "node"), "chain": "regtest",
    }), unexpected, unexpected)
    try:
        driver = host.drivers.get(f"btc:{genesis}:0:native")
        assert driver is not None, "Embedded startup did not bind the default Bitcoin Core installation"
        assert driver.wallet.url == "http://127.0.0.1:18443/wallet/regtest%20wallet"
        assert calls == [
            ("getblockchaininfo", ()), ("getblockhash", (0,)), ("listwallets", ()),
        ]
    finally:
        host.close()


@pytest.mark.parametrize("legacy_has_cookie", [True, False])
def test_roaming_directory_takes_precedence(profile, legacy_has_cookie, monkeypatch):
    home, roaming, local = profile
    legacy = roaming / "Bitcoin"
    legacy.mkdir(parents=True)
    monkeypatch.setattr(rpcclient, "LocalRPC", lambda url, *, cookie_path: (url, cookie_path))
    placeholder(local / "Bitcoin")
    if legacy_has_cookie:
        placeholder(legacy)
    result = rpcclient.discover_bitcoin(home, platform="win32")
    expected = ("http://127.0.0.1:8332", legacy / ".cookie") if legacy_has_cookie else None
    assert result == expected


@pytest.mark.parametrize("network,port", [("main", 8332), ("regtest", 18443),
                                          ("signet", 38332), ("testnet4", 48332)])
def test_fresh_profile_keeps_chain_suffix_and_port(profile, network, port, monkeypatch):
    home, _, local = profile
    base = local / "Bitcoin"
    datadir = base if network == "main" else base / network
    monkeypatch.setattr(rpcclient, "LocalRPC", lambda url, *, cookie_path: (url, cookie_path))
    assert rpcclient.discover_bitcoin(home, network, "win32") is None
    placeholder(datadir)
    assert rpcclient.discover_bitcoin(home, network, "win32") == (
        f"http://127.0.0.1:{port}", datadir / ".cookie",
    )


@pytest.mark.parametrize("platform,relative", [
    ("win32", "AppData/Local/Bitcoin"), ("darwin", "Library/Application Support/Bitcoin"),
    ("linux", ".bitcoin"),
])
def test_platform_defaults_without_windows_profile_variables(profile, platform, relative, monkeypatch):
    home, _, _ = profile
    monkeypatch.delenv("APPDATA")
    monkeypatch.delenv("LOCALAPPDATA")
    assert rpcclient.bitcoin_cookie_candidates(home, platform=platform) == [
        home / relative / ".cookie",
    ]


def test_legacy_default_without_profile_variables(profile, monkeypatch):
    home, _, _ = profile
    monkeypatch.delenv("APPDATA")
    monkeypatch.delenv("LOCALAPPDATA")
    legacy = home / "AppData/Roaming/Bitcoin"
    placeholder(legacy)
    assert rpcclient.bitcoin_cookie_candidates(home, platform="win32") == [legacy / ".cookie"]
