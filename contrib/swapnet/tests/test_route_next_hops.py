"""A directed packet keeps its live local next hop when the shared core is wired in."""
import pytest
import test_market_application as market
from swapnet.errors import SwapError

RECIPIENT = 'f' * 64
LOCAL_HOP = 5
OTHER_PEERS = (6, 7, 8, 9, 10, 11, 12, 13, 14)


@pytest.fixture
def node():
    case = market.ApplicationTest()
    case.setUp()
    try:
        app = case.apps[0]
        app.peers.update({LOCAL_HOP, *OTHER_PEERS})
        app.alternatives[RECIPIENT] = {LOCAL_HOP: case.now + 600}
        sent = []
        app.send = lambda peer, command, raw: sent.append(peer) or True
        yield app, sent
    finally:
        case.tearDown()


def shared_routes(routes=None, error=None):
    def core(operation, body):
        assert operation == 'routes' and body == {'identity': RECIPIENT}
        if error:
            raise error
        return {'routes': routes}
    return core


@pytest.mark.parametrize('core', [
    shared_routes([]),                    # nothing learned there (its four slots were full)
    shared_routes(['99', '98']),          # only hops whose peers are gone
    shared_routes(error=SwapError('NATIVE_RPC', 'Shared core unavailable')),
], ids=['empty', 'stale', 'error'])
def test_live_local_hop_is_used_first(node, core):
    app, sent = node
    app.shared_core = core
    assert app._route(RECIPIENT, 'swmsg', {'id': 'p1'}) is True
    assert sent == [LOCAL_HOP]


def test_live_shared_hop_is_the_next_candidate(node):
    app, sent = node
    app.shared_core = shared_routes(['99', str(OTHER_PEERS[0]), str(LOCAL_HOP)])
    app._route(RECIPIENT, 'swmsg', {'id': 'p2'})
    app._route(RECIPIENT, 'swmsg', {'id': 'p2'})
    assert sent == [LOCAL_HOP, OTHER_PEERS[0]]


def test_without_any_live_hop_the_bounded_search_still_runs(node):
    app, sent = node
    app.alternatives.pop(RECIPIENT)
    app.shared_core = shared_routes(['99'])
    assert app._route(RECIPIENT, 'swmsg', {'id': 'p3'}) is True
    assert len(sent) == 8 and LOCAL_HOP in sent
