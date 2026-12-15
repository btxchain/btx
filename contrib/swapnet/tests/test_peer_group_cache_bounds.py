"""The per-peer source-group cache must not outlive the peer.

Native peer ids are NodeIds, which never repeat. MarketApplication caches the
group of every peer that sends a directory page or a public offer, and before
this fix kept the row after the peer disconnected, so every new connection
added one row for the life of the process.
"""
from test_public_offer_source_bounds import Groups
from swapnet.errors import SwapError


def _observe_group(app, peer):
    """Exercise incoming-page admission, including source attribution."""
    try:
        app.on_message(peer, 'swdir', '{"version":1,"envelopes":[{}]}')
    except SwapError:
        pass


def test_disconnected_peers_leave_no_cached_group():
    pair = Groups()
    pair.setUp()
    try:
        taker = pair.apps[1]
        before = len(taker._peer_groups)
        for peer in range(1000, 1300):
            taker.peer_connected(peer)
            try:
                taker.on_message(peer, 'swdir', '{"version":1,"envelopes":[{}]}')
            except SwapError:
                pass
            assert peer in taker._peer_groups
            taker.peer_disconnected(peer)
        assert len(taker._peer_groups) == before
        assert not any(peer in taker._peer_groups for peer in range(1000, 1300))
    finally:
        pair.tearDown()


def test_disconnect_preserves_live_peer_attribution_and_rejects_late_frames():
    pair = Groups()
    pair.setUp()
    try:
        taker = pair.apps[1]
        for peer in (9001, 9002):
            taker.peer_connected(peer)
            _observe_group(taker, peer)
        live_group = taker._peer_groups[9002]
        taker.peer_disconnected(9001)
        taker.peer_disconnected(9001)  # duplicate teardown remains harmless
        _observe_group(taker, 9001)  # a queued frame cannot resurrect a row
        assert 9001 not in taker._peer_groups
        assert taker._peer_groups[9002] == live_group
        assert 9002 in taker.peers
    finally:
        pair.tearDown()


def test_disconnect_does_not_erase_persisted_source_fairness_or_replay_state():
    pair = Groups()
    pair.setUp()
    try:
        pair.offer()
        taker = pair.apps[1]
        before = {
            table: taker.store.db.execute(f'SELECT * FROM {table}').fetchall()
            for table in ('sn_public_sources', 'sn_public_sequences', 'sn_public_offers')
        }
        assert before['sn_public_sources']
        assert 0 in taker._peer_groups
        taker.peer_disconnected(0)
        assert 0 not in taker._peer_groups
        for table, rows in before.items():
            assert taker.store.db.execute(f'SELECT * FROM {table}').fetchall() == rows
    finally:
        pair.tearDown()
