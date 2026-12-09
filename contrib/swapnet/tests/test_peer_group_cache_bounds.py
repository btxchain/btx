"""The per-peer source-group cache must not outlive the peer.

Native peer ids are NodeIds, which never repeat. MarketApplication caches the
group of every peer that sends a directory page or a public offer, and before
this fix kept the row after the peer disconnected, so every new connection
added one row for the life of the process.
"""
from test_public_offer_source_bounds import Groups
from swapnet.errors import SwapError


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
