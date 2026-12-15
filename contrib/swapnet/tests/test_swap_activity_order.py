"""Activity should reveal in-progress swaps before its history page fills."""
from unittest.mock import Mock

import pytest

from swapnet.authorization import Principal
from swapnet.market_application import Application
from swapnet.store import Store


@pytest.fixture
def app(tmp_path):
    identity = Mock()
    market = Application(Store(tmp_path / 'state.sqlite'), '11' * 32, identity,
                         None, {}, lambda *args: pytest.fail('Activity reads never dispatch'),
                         clock=lambda: 1_800_000_000)
    try:
        yield market
    finally:
        market.close()


def record(app, number, stage):
    swap_id = f'{number:064x}'
    app.journal.save(swap_id, {'stage': stage, 'principal': 'activity', 'peer': 'fixture'})
    return swap_id


def listed_ids(app, owner, limit):
    result = app.rpc(owner, 'listswaps', {'limit': limit})
    return [swap['swap_id'] for swap in result['swaps']]


def test_active_swap_is_visible_among_full_activity_history(app):
    owner = Principal('activity', True)
    terminal = [record(app, number, 'complete') for number in range(100)]
    active_later = record(app, 201, 'funded')
    active_earlier = record(app, 200, 'committed')

    result = listed_ids(app, owner, 100)
    print(f'Activity count={len(result)}, active in returned results={sum(s in result for s in (active_earlier, active_later))}')
    assert len(result) == 100
    exact = app.rpc(owner, 'getswap', {'swap_id': active_later})
    assert exact['swap_id'] == active_later and exact['stage'] == 'funded'
    assert result == [active_earlier, active_later] + terminal[:98]
    assert listed_ids(app, owner, 1) == [active_earlier]


def test_terminal_only_history_keeps_stable_order(app):
    owner = Principal('activity', True)
    late = record(app, 3, 'refunded')
    early = record(app, 1, 'cancelled')
    middle = record(app, 2, 'rejected')

    assert listed_ids(app, owner, 3) == [early, middle, late]
    assert listed_ids(app, owner, 2) == [early, middle]
