"""Bounded production SQLite retention and directory replay regressions.

These tests use test_public_market's Ed25519 identities and production Python
application paths. They do not exercise btxd's embedded Python/P2MR bridge.
"""
from contextlib import contextmanager

import pytest

import swapnet.directory as directory
import swapnet.market_application as market_module
from swapnet.canonical import dumps
from swapnet.directory import MAX_TTL, directory_message, reference_message
from swapnet.errors import SwapError
from swapnet.market_application import Application
from swapnet.store import Store
from test_public_market import BTC, BTX, NETWORK, NOW, Identity

BOOKS = (("directory", "swdir"), ("reference", "swref"))
GC_BATCH = getattr(market_module, "DIRECTORY_GC_BATCH", 256)


@contextmanager
def opened(tmp_path, clock, **kwargs):
    identity = kwargs.pop("identity", None) or Identity("observer")
    app = Application(Store(tmp_path / "state.sqlite"), NETWORK, identity, None, {},
                      kwargs.pop("send", lambda *args: True), clock=lambda: clock[0],
                      peer_group=lambda peer: f"net-{peer}", **kwargs)
    try:
        yield app
    finally:
        app.close()


def envelope(book, identity, now, ttl=600, sequence=1):
    body = {"version": 1, "network": NETWORK, "identity": identity.address(),
            "sequence": sequence, "issued_at": now, "expires_at": now + ttl}
    if book == "directory":
        body.update(endpoint="node.example:8333", url="")
        message = directory_message
    else:
        body.update(sell_asset=BTX, buy_asset=BTC, sell_atoms="100000000", buy_atoms="100")
        message = reference_message
    return {"body": body, "signature": identity.sign(message(body))}


def send(app, command, env, peer=7):
    if peer not in app.peers:
        app.peer_connected(peer)
    app.on_message(peer, command, dumps({"version": 1, "envelopes": [env]}).decode())


def count(app, book):
    return app.store.db.execute("SELECT count(*) FROM sn_directory_rows WHERE book=?", (book,)).fetchone()[0]


def memory_book(app, book):
    return app.directory_book if book == "directory" else app.reference_book


def rkey(book, identity):
    return identity if book == "directory" else identity + "\n" + BTX + "\n" + BTC


def record_key(book, identity):
    return identity if book == "directory" else (identity, BTX, BTC)


@pytest.mark.parametrize("book,command", BOOKS)
def test_network_churn_reclaims_rows_and_restores_only_live_contacts(tmp_path, book, command):
    clock = [NOW]
    old = None
    with opened(tmp_path, clock) as app:
        for minute in range(25):
            clock[0] = NOW + minute * 60
            for offset in range(2):
                item = envelope(book, Identity(f"churn-{minute}-{offset}"), clock[0], ttl=1)
                send(app, command, item)
                old = old or item
            app.tick()
            # 600 seconds of replay horizon plus 600 seconds of GC grace.
            assert count(app, book) <= 42
            assert len(memory_book(app, book).records) <= 2
        clock[0] += 2 * MAX_TTL + 1
        keeper = envelope(book, Identity("keeper"), clock[0])
        send(app, command, keeper)
        app.tick()
        assert count(app, book) == 1
        with pytest.raises(SwapError, match="DIRECTORY_TTL"):
            send(app, command, old)
    sent = []
    noted = []
    with opened(tmp_path, clock, send=lambda *args: sent.append(args),
                note_candidate=noted.append) as restored:
        rows = memory_book(restored, book).records
        assert list(rows) == [record_key(book, "keeper")]
        assert rows[record_key(book, "keeper")]["envelope"] == keeper
        assert rows[record_key(book, "keeper")]["source"] == "net-7"
        assert count(restored, book) == 1
        assert sent == noted == []


@pytest.mark.parametrize("book,command", BOOKS)
def test_replay_horizon_and_extra_gc_grace_have_strict_boundaries(tmp_path, book, command):
    clock = [NOW]
    with opened(tmp_path, clock) as app:
        send(app, command, envelope(book, Identity("short"), NOW, ttl=1))
        clock[0] = NOW + 2
        app.tick()
        assert not memory_book(app, book).records
        assert memory_book(app, book).watermarks[rkey(book, "short")]["expires_at"] == NOW + MAX_TTL
        clock[0] = NOW + 2 * MAX_TTL
        app.tick()
        assert count(app, book) == 1
        clock[0] += 1
        app.tick()
        assert count(app, book) == 0


@pytest.mark.parametrize("book,command", BOOKS)
def test_shorter_new_lifetime_never_reopens_older_sequence_even_after_restart(tmp_path, book, command):
    clock = [NOW]
    identity = Identity("changing")
    old = envelope(book, identity, NOW, ttl=MAX_TTL)
    newest = envelope(book, identity, NOW, ttl=1, sequence=2)
    with opened(tmp_path, clock) as app:
        send(app, command, old)
        send(app, command, newest)
        clock[0] += 2
        app.tick()
        memory_book(app, book).live(clock[0])
        send(app, command, old)
        assert not memory_book(app, book).records
        assert memory_book(app, book).watermarks[rkey(book, "changing")]["sequence"] == 2
    for later in (NOW + 3, NOW + MAX_TTL - 1):
        clock[0] = later
        with opened(tmp_path, clock) as restored:
            mark = memory_book(restored, book).watermarks[rkey(book, "changing")]
            assert mark == {"sequence": 2, "expires_at": NOW + MAX_TTL, "source": "net-7"}
            send(restored, command, old)
            assert not memory_book(restored, book).records
            # Expired bytes are stripped, but their live replay watermark stays.
            row = restored.store.db.execute(
                "SELECT envelope,sequence,expires FROM sn_directory_rows WHERE book=?",
                (book,)).fetchone()
            assert row == (None, 2, NOW + MAX_TTL)
    clock[0] = NOW + 2 * MAX_TTL + 1
    with opened(tmp_path, clock) as restored:
        assert not memory_book(restored, book).watermarks
        assert count(restored, book) == 0


@pytest.mark.parametrize("book,command", BOOKS)
def test_upgrade_keeps_an_expired_legacy_revision_until_older_envelopes_die(tmp_path, book, command):
    clock = [NOW]
    identity = Identity("legacy-shorter")
    old = envelope(book, identity, NOW, ttl=MAX_TTL)
    newest = envelope(book, identity, NOW, ttl=1, sequence=2)
    with opened(tmp_path, clock) as app:
        # Exact pre-upgrade layout: no retention marker, expires is the
        # SIGNED expiry, and the higher sequence overwrote the earlier row.
        with app.store.transaction() as db:
            db.execute("DELETE FROM sn_settings WHERE k=?", (book+"_retention_format",))
            db.execute("INSERT INTO sn_directory_rows VALUES(?,?,?,?,0,?,?,?)",
                       (book, rkey(book, identity.address()), dumps(newest), "net-7", 2, NOW+1, ""))
    for now in (NOW+2, NOW+100, NOW+MAX_TTL-1):
        clock[0] = now
        with opened(tmp_path, clock) as app:
            send(app, command, old)
            assert not memory_book(app, book).records
            assert memory_book(app, book).watermarks[rkey(book, identity.address())] == {
                "sequence": 2, "expires_at": NOW+1+MAX_TTL, "source": "net-7"}
            assert app.journal.setting(book+"_retention_format") == 2
            assert app.store.db.execute(
                "SELECT envelope,sequence,expires FROM sn_directory_rows WHERE book=?", (book,)).fetchone() == (
                    None, 2, NOW+1+MAX_TTL)


@pytest.mark.parametrize("book,command", BOOKS)
def test_full_watermark_cache_refuses_new_keys_and_allows_existing_key_updates(tmp_path, monkeypatch, book, command):
    monkeypatch.setattr(directory, "MAX_DIRECTORY", 2)
    monkeypatch.setattr(directory, "MAX_REFERENCES", 2)
    monkeypatch.setattr(directory, "MAX_WATERMARKS", 4)
    monkeypatch.setattr(market_module, "DIRECTORY_MAX_WATERMARKS", 4)
    clock = [NOW]
    identities = [Identity(f"bounded-{n}") for n in range(5)]
    with opened(tmp_path, clock) as app:
        for n, identity in enumerate(identities[:4]):
            send(app, command, envelope(book, identity, NOW), peer=100+n)
        cache = memory_book(app, book)
        assert len(cache.records) == 2
        assert len(cache.watermarks) == 4
        before = dict(cache.watermarks)
        with pytest.raises(SwapError, match="FULL"):
            send(app, command, envelope(book, identities[4], NOW), peer=104)
        assert cache.watermarks == before
        evicted = next(identity for identity in identities[:4]
                       if record_key(book, identity.address()) not in cache.records)
        old = envelope(book, evicted, NOW)
        send(app, command, envelope(book, evicted, NOW, ttl=1, sequence=2), peer=110)
        assert len(cache.watermarks) == 4
        assert cache.watermarks[rkey(book, evicted.address())]["sequence"] == 2
    clock[0] += 2
    with opened(tmp_path, clock) as restored:
        cache = memory_book(restored, book)
        assert len(cache.watermarks) == 4
        send(restored, command, old)
        assert record_key(book, evicted.address()) not in cache.records
        with pytest.raises(SwapError, match="FULL"):
            send(restored, command, envelope(book, identities[4], clock[0]), peer=104)
        assert count(restored, book) == 4


def test_startup_and_tick_gc_are_indexed_bounded_and_skip_historical_envelopes(tmp_path, monkeypatch):
    clock = [NOW]
    n = GC_BATCH * 3 + 7
    with opened(tmp_path, clock) as app:
        with app.store.transaction() as db:
            for book, _ in BOOKS:
                db.executemany(
                    "INSERT INTO sn_directory_rows VALUES(?,?,?, ?,0,1,?,?)",
                    [(book, f"old-{i}", b"not even json", "legacy", NOW-MAX_TTL-1, "") for i in range(n)])
            # Simulate the pre-upgrade table, which has no expiry index.
            db.execute("DROP INDEX sn_directory_rows_expiry")
    decoded = []
    original = market_module.loads
    def tracked(raw):
        decoded.append(raw)
        return original(raw)
    monkeypatch.setattr(market_module, "loads", tracked)
    with opened(tmp_path, clock) as app:
        assert decoded == []
        for book, _ in BOOKS:
            assert count(app, book) == n - GC_BATCH
        plan = " ".join(row[3] for row in app.store.db.execute(
            "EXPLAIN QUERY PLAN SELECT rowid FROM sn_directory_rows "
            "WHERE book=? AND expires<? ORDER BY expires,rkey LIMIT ?",
            ("directory", NOW, GC_BATCH)))
        assert "sn_directory_rows_expiry" in plan
        assert "SCAN sn_directory_rows" not in plan
        app.tick()
        for book, _ in BOOKS:
            assert count(app, book) == n - 2 * GC_BATCH
        # Admissions pay down backlog even when no tick follows.
        for book, command in BOOKS:
            send(app, command, envelope(book, Identity(f"live-{book}"), NOW))
            assert count(app, book) == 8
        app.tick()
        for book, _ in BOOKS:
            assert count(app, book) == 1


@pytest.mark.parametrize("book,_", BOOKS)
def test_oversized_live_restore_fails_closed_instead_of_dropping_replay_rows(tmp_path, monkeypatch, book, _):
    clock = [NOW]
    monkeypatch.setattr(market_module, "DIRECTORY_MAX_WATERMARKS", 4)
    with opened(tmp_path, clock) as app:
        with app.store.transaction() as db:
            db.executemany("INSERT INTO sn_directory_rows VALUES(?,?,NULL,?,0,1,?,?)",
                           [(book, rkey(book, f"over-{n}"), "source", NOW+600, "") for n in range(5)])
    store = Store(tmp_path / "state.sqlite")
    try:
        with pytest.raises(SwapError, match="DIRECTORY_RESTORE_FULL"):
            Application(store, NETWORK, Identity("observer"), None, {}, lambda *args: True,
                        clock=lambda: clock[0])
        assert store.db.execute("SELECT count(*) FROM sn_directory_rows").fetchone()[0] == 5
    finally:
        store.close()


@pytest.mark.parametrize("book,_", BOOKS)
def test_legacy_integer_watermark_migrates_once_without_restart_renewal(tmp_path, book, _):
    clock = [NOW]
    key = rkey(book, "legacy")
    setting = f"{book}_watermarks"
    with opened(tmp_path, clock) as app:
        app.journal.set_setting(setting, {key: 9})
    for now in (NOW, NOW + 100, NOW + 599):
        clock[0] = now
        with opened(tmp_path, clock) as app:
            assert app.journal.setting(setting) is None
            assert memory_book(app, book).watermarks[key] == {
                "sequence": 9, "expires_at": NOW + MAX_TTL, "source": "unattributed"}
    clock[0] = NOW + MAX_TTL
    with opened(tmp_path, clock) as app:
        assert key not in memory_book(app, book).watermarks


def test_cleanup_keeps_local_publication_sequences_and_financial_operations(tmp_path):
    clock = [NOW]
    identity = Identity("own")
    with opened(tmp_path, clock, identity=identity, directory_endpoint="node.example:8333") as app:
        app._sign_directory()
        app._sign_reference(BTX, BTC, "100")
        assert app._reserve_publication_sequence("directory", "own") == 2
        with app.store.transaction() as db:
            db.execute("INSERT INTO sn_operations VALUES(?,?,?,?,?,?,?,?)",
                       ("op", "swap", BTC, "claim", "txid", "private-raw", "prepared", b"{}"))
        before = app.store.db.execute("SELECT * FROM sn_operations").fetchall()
        clock[0] += 2 * MAX_TTL + 1
        app._close_expired_directory_rows(clock[0])
        assert app.store.db.execute("SELECT * FROM sn_operations").fetchall() == before
        assert app.store.db.execute("SELECT count(*) FROM sn_directory_rows").fetchone()[0] == 0
    with opened(tmp_path, clock, identity=identity) as app:
        assert app._reserve_publication_sequence("directory", "own") == 3
        assert app._reserve_publication_sequence("reference", rkey("reference", "own")) == 2
        assert app.store.db.execute("SELECT * FROM sn_operations").fetchall() == before


def test_relay_churn_obeys_cap_after_batch_and_releases_expired_cooldowns(tmp_path):
    clock = [NOW]
    with opened(tmp_path, clock) as app:
        # Seed a formerly full cooldown table; a flush can add 16 keys, not one.
        app._directory_relay_at = {("swdir", f"held-{n}"): NOW for n in range(4096)}
        for batch in range(100):
            for command in ("swdir", "swref"):
                for n in range(8):
                    key = (command, f"fresh-{batch}-{n}")
                    app._directory_pending[key] = ({"batch": batch, "n": n}, NOW+600, NOW)
            app._flush_directory_relays()
            assert len(app._directory_relay_at) <= 4096
            assert not app._directory_pending
        clock[0] += 30
        app._flush_directory_relays()
        assert app._directory_relay_at == {}


def test_relay_cooldown_still_delays_a_new_revision(tmp_path):
    clock = [NOW]
    with opened(tmp_path, clock) as app:
        slot = ("swdir", "same")
        app._queue_directory_relay(*slot, {"sequence": 1}, NOW+600)
        app._flush_directory_relays()
        app._queue_directory_relay(*slot, {"sequence": 2}, NOW+600)
        assert app._directory_pending[slot][2] == NOW+30
        clock[0] += 29
        app._flush_directory_relays()
        assert slot in app._directory_pending
        clock[0] += 1
        app._flush_directory_relays()
        assert slot not in app._directory_pending
        assert app._directory_relay_at[slot] == NOW+30


def test_disconnect_releases_pull_counters_without_erasing_source_budget(tmp_path):
    clock = [NOW]
    with opened(tmp_path, clock) as app:
        for peer in range(1000, 1300):
            app.peer_connected(peer)
            assert app._directory_pull_ok(peer, "swdget")
            assert app._directory_pull_ok(peer, "swrget")
            app._verify_budget.charge("stable-group", clock[0])
            app.peer_disconnected(peer)
            assert (peer, "swdget") not in app._directory_pulls
            assert (peer, "swrget") not in app._directory_pulls
            # Reconnect cleanup does not reset the stable source's rate limit.
            assert app._verify_budget.sources["stable-group"]
            clock[0] += 2
        assert app._directory_pulls == {}


@pytest.mark.parametrize("book,command", BOOKS)
def test_revisions_cannot_move_records_into_a_full_source_share(tmp_path, monkeypatch, book, command):
    monkeypatch.setattr(directory, "MAX_PER_SOURCE", 2)
    clock = [NOW]
    identities = {group: [Identity(f"{group}-{n}") for n in range(2)] for group in ("a", "b")}
    with opened(tmp_path, clock) as app:
        for group, peer, ttl in (("a", 100, 600), ("b", 200, 1)):
            for identity in identities[group]:
                send(app, command, envelope(book, identity, NOW, ttl=ttl), peer=peer)
        mover = identities["a"][0]
        key = record_key(book, mover.address())
        watermark_key = rkey(book, mover.address())
        cache = memory_book(app, book)
        original = dict(cache.records[key])
        mark = dict(cache.watermarks[watermark_key])
        rejected = envelope(book, mover, NOW, sequence=2)
        with pytest.raises(SwapError, match="FULL"):
            send(app, command, rejected, peer=200)
        assert cache.records[key] == original
        assert cache.watermarks[watermark_key] == mark
        # Same-source revisions still fit, including a full source.
        send(app, command, rejected, peer=100)
        clock[0] += 2
        app.tick()
        newest = envelope(book, mover, clock[0], sequence=3)
        send(app, command, newest, peer=200)
        assert cache.records[key]["source"] == "net-200"
    with opened(tmp_path, clock) as restored:
        send(restored, command, rejected, peer=100)
        cache = memory_book(restored, book)
        assert cache.records[key]["source"] == "net-200"
        assert cache.records[key]["sequence"] == 3
        assert cache.watermarks[watermark_key]["sequence"] == 3


@pytest.mark.parametrize("book,command", BOOKS)
def test_relayed_owner_revision_keeps_its_local_reservation(tmp_path, book, command):
    clock = [NOW]
    owner = Identity("pinned-owner")
    with opened(tmp_path, clock, identity=owner, directory_endpoint="node.example:8333") as app:
        if book == "directory":
            app._sign_directory()
        else:
            app._sign_reference(BTX, BTC, "100")
        send(app, command, envelope(book, owner, NOW, sequence=2))
        row = memory_book(app, book).records[record_key(book, owner.address())]
        assert row["local"] is True
        assert row["source"] == "local"
        assert memory_book(app, book).watermarks[rkey(book, owner.address())]["source"] == "local"
