"""An owner-enabled standing indicative offer stays listed while its policy
allows it, is replaced at a bounded rate, and stops on withdrawal, policy or
mandate end, or renew_until.

Real market Application, Store/Journal and signed messages, simulated chain
inventory (the fixture of test_market_application.py). Time advances in one
second steps so that a renewal in every tick would show.
"""
from pathlib import Path

import pytest

import test_market_application as market
from swapnet.authorization import Principal
from swapnet.errors import SwapError
from swapnet.market_application import Application
from swapnet.public_market import STANDING_LEAD_SECONDS, STANDING_RETRY_SECONDS
from swapnet.store import Store


@pytest.fixture
def pair():
    p = market.ApplicationTest()
    p.setUp()
    try:
        yield p
    finally:
        p.tearDown()


def publish(pair, **extra):
    request = {'sell_asset': market.BTX, 'buy_asset': market.BTC, 'sizes': ['100'],
               'kind': 'indicative', 'slots': 1, 'ttl': 300, **extra}
    result = pair.apps[0].rpc(pair.owner, 'publishswapoffer', request)
    pair.pump()
    return result


def own_rows(pair):
    return pair.apps[0].store.db.execute(
        "SELECT offer_id,expires FROM sn_public_offers WHERE provider='node0'").fetchall()


def signed_ids(pair):
    return {row[0] for row in own_rows(pair)}


def live(pair, app=1):
    return [o for o in pair.apps[app].rpc(pair.owner, 'listswappublicoffers', {})['offers']
            if o['body']['provider'] == 'node0']


def standing(pair):
    return pair.apps[0].rpc(pair.owner, 'getswapmakercapacity', {})['standing_offers']


def run(pair, seconds, *, watch=None, latest=None):
    """Advance one second per tick and collect every offer id the maker signs.
    latest, a list, receives the latest expiry seen on any own offer."""
    seen = set(signed_ids(pair))
    for _ in range(seconds):
        pair.now += 1
        pair.pump()
        rows = own_rows(pair)
        seen |= {row[0] for row in rows}
        if latest is not None and rows:
            latest.append(max(row[1] for row in rows))
        if watch:
            watch()
    return seen


def test_a_standing_offer_stays_listed_at_a_bounded_rate_without_chain_reads(pair, monkeypatch):
    publish(pair, renew_until=market.NOW + 1800)
    maker = pair.apps[0]
    reads = []
    monkeypatch.setattr(maker.coordinator, 'check_finality', lambda *a: reads.append('finality'))
    for driver in maker.drivers.values():
        monkeypatch.setattr(driver, 'inventory', lambda: reads.append('inventory') or 1000)
        monkeypatch.setattr(driver, 'ready', lambda: reads.append('ready') or True)

    def watch():
        assert live(pair), f'no live offer at +{pair.now - market.NOW} s'
        assert len(own_rows(pair)) <= 3

    seen = run(pair, 1500, watch=watch)
    assert reads == []
    # One new offer about every ttl - lead seconds, never one per tick.
    assert 6 <= len(seen) <= 1500 // (300 - STANDING_LEAD_SECONDS) + 2
    entry, = standing(pair)
    assert entry['state'] == 'active' and entry['last_reason'] is None


def test_renewal_ends_before_renew_until_without_a_burst(pair):
    publish(pair, renew_until=market.NOW + 1000)
    latest = []
    seen = run(pair, 1400, latest=latest)
    assert len(seen) <= 1000 // (300 - STANDING_LEAD_SECONDS) + 2
    assert max(latest) <= market.NOW + 1000
    entry, = standing(pair)
    assert entry['state'] == 'stopped' and entry['last_reason'] == 'RENEW_UNTIL_REACHED'
    assert live(pair) == []


def test_a_shortened_policy_ends_the_renewal_without_a_burst(pair):
    publish(pair, renew_until=market.NOW + 1800)
    policy, = pair.apps[0].rpc(pair.owner, 'listswapmarkets')['markets']
    pair.apps[0].rpc(pair.owner, 'setswapmarket', {
        'market': {**policy['market'], 'expires_at': market.NOW + 500}, 'mandate_id': policy['mandate_id'],
        'max_local_fee_atoms': policy['max_local_fee_atoms'], 'refund_fee_atoms': policy['refund_fee_atoms'],
        'claim_fee_atoms': policy['claim_fee_atoms']})
    latest = []
    seen = run(pair, 900, latest=latest)
    assert len(seen) <= 3
    assert max(latest) <= market.NOW + 500
    entry, = standing(pair)
    assert entry['state'] == 'stopped' and entry['last_reason'] == 'MARKET_ENDING'


def renewed_once(pair):
    publish(pair, renew_until=market.NOW + 1800)
    first = standing(pair)[0]['offer_id']
    run(pair, 300 - STANDING_LEAD_SECONDS + 1)
    entry, = standing(pair)
    assert entry['offer_id'] != first
    return first, entry['offer_id']


@pytest.mark.parametrize('which', ['current', 'previous'])
def test_withdrawing_either_standing_offer_ends_renewal_and_withdraws_both(pair, which):
    previous, current = renewed_once(pair)
    target = current if which == 'current' else previous
    result = pair.apps[0].rpc(pair.owner, 'withdrawswapoffer', {'offer_id': target})
    pair.pump()
    assert result['standing_offers_withdrawn'] == [previous if which == 'current' else current]
    assert live(pair, app=0) == [] and live(pair) == []
    before = signed_ids(pair)
    assert run(pair, 900) == before
    entry, = standing(pair)
    assert entry['state'] == 'stopped' and entry['last_reason'] == 'WITHDRAWN'


def test_removing_the_policy_ends_the_renewal(pair):
    publish(pair, renew_until=market.NOW + 1800)
    run(pair, 400)
    policy, = pair.apps[0].rpc(pair.owner, 'listswapmarkets')['markets']
    pair.apps[0].rpc(pair.owner, 'setswapmarket', {
        'market': policy['market'], 'mandate_id': policy['mandate_id'],
        'max_local_fee_atoms': policy['max_local_fee_atoms'], 'refund_fee_atoms': policy['refund_fee_atoms'],
        'claim_fee_atoms': policy['claim_fee_atoms'], 'enabled': False})
    before = signed_ids(pair)
    assert run(pair, 900) == before
    entry, = standing(pair)
    assert entry['state'] == 'stopped' and entry['last_reason'] == 'MARKET_MISSING'


def test_a_revoked_mandate_ends_the_renewal(pair):
    publish(pair, renew_until=market.NOW + 1800)
    run(pair, 400)
    policy, = pair.apps[0].rpc(pair.owner, 'listswapmarkets')['markets']
    pair.apps[0].rpc(pair.owner, 'revokeswapmandate', {'mandate_id': policy['mandate_id']})
    before = signed_ids(pair)
    assert run(pair, 900) == before
    entry, = standing(pair)
    assert entry['state'] == 'stopped' and entry['last_reason'] == 'MANDATE_UNAVAILABLE'


@pytest.mark.parametrize('mode', ['taker', 'recovery'])
def test_renewal_waits_outside_maker_mode(pair, mode):
    publish(pair, renew_until=market.NOW + 1800)
    pair.apps[0].rpc(pair.owner, 'setswapmode', {'mode': mode})
    before = signed_ids(pair)
    assert run(pair, 600) == before
    entry, = standing(pair)
    assert entry['state'] == 'active'
    pair.apps[0].rpc(pair.owner, 'setswapmode', {'mode': 'maker'})
    assert len(run(pair, 120)) > len(before)


def test_a_signing_failure_is_reported_and_retried(pair, monkeypatch):
    publish(pair, renew_until=market.NOW + 1800)
    maker = pair.apps[0]
    original = maker.identity.sign
    calls = {'n': 0}

    def flaky(message):
        calls['n'] += 1
        if calls['n'] == 1:
            raise SwapError('SIGNER_UNAVAILABLE', 'wallet locked')
        return original(message)

    monkeypatch.setattr(maker.identity, 'sign', flaky)
    run(pair, 300 - STANDING_LEAD_SECONDS + 1)
    entry, = standing(pair)
    assert entry['state'] == 'active' and entry['last_reason'] == 'SIGNER_UNAVAILABLE'
    run(pair, STANDING_RETRY_SECONDS + 1)
    entry, = standing(pair)
    assert entry['last_reason'] is None and live(pair)


def test_an_unexpected_error_does_not_stop_the_rest_of_the_tick(pair, monkeypatch):
    publish(pair, renew_until=market.NOW + 1800)
    maker = pair.apps[0]
    run(pair, 300 - STANDING_LEAD_SECONDS - 1)
    assert standing(pair)[0]['last_reason'] is None
    monkeypatch.setattr(maker.public, 'publish', lambda *a, **k: 1 / 0)
    later = []
    original = maker._send_public_requests
    monkeypatch.setattr(maker, '_send_public_requests', lambda: later.append(1) or original())
    pair.now += 1
    maker.tick()                                   # the tick in which the entry falls due
    entry, = standing(pair)
    assert entry['last_reason'] == 'RENEW_FAILED' and later == [1]
    assert maker.last_tick_error == {'code': 'RENEW_FAILED', 'message': 'ZeroDivisionError'}


def reopen(pair):
    maker = pair.apps[0]
    path = Path(pair.tmp.name) / '0' / 'state.sqlite'
    maker.close()

    def send(peer, command, raw):
        pair.messages.append((0, peer, command, raw))
        return True

    reopened = Application(Store(path), market.NETWORK, maker.identity, None,
                           {market.BTX: market.Driver('btx'), market.BTC: market.Driver('btc')},
                           send, clock=lambda: pair.now)
    pair.apps[0] = reopened
    # A restart drops the connection on both sides; both see a new one.
    pair.apps[1].peer_disconnected(0)
    pair.apps[1].peer_connected(0)
    reopened.peer_connected(1)


def host_run(pair, seconds):
    """Like run(), but drop a rejected peer frame as the native host does
    (embedded.py on_message): after a restart the taker replays the maker's
    older provider record, which the maker refuses."""
    seen = set(signed_ids(pair))
    for _ in range(seconds):
        pair.now += 1
        for _ in range(100):
            for app in pair.apps:
                app.tick()
            if not pair.messages:
                break
            messages, pair.messages = pair.messages, []
            for source, target, command, raw in messages:
                try:
                    pair.apps[target].on_message(source, command, raw)
                except SwapError:
                    pass
        seen |= signed_ids(pair)
    return seen


def test_renewal_continues_after_a_restart(pair):
    publish(pair, renew_until=market.NOW + 1800)
    reopen(pair)
    seen = host_run(pair, 600)
    assert len(seen) >= 3 and live(pair)
    assert standing(pair)[0]['state'] == 'active'


def test_withdrawal_by_pruned_previous_offer_retires_live_successor(pair):
    previous = publish(pair, renew_until=market.NOW + 1800)['offer']['body']['offer_id']
    # The old offer lives for 300 seconds and its row for another 300.
    pair.now += 601
    reopen(pair)
    host_run(pair, 1)
    maker, taker = pair.apps
    entry, = standing(pair)
    current = entry['offer_id']
    assert current != previous and previous not in signed_ids(pair)
    assert entry['state'] == 'active'
    assert all([offer['body']['offer_id'] for offer in live(pair, app)] == [current]
               for app in (0, 1))

    with pytest.raises(SwapError, match='OFFER_MISSING'):
        maker.rpc(pair.owner, 'withdrawswapoffer', {'offer_id': 'f' * 64})
    assert standing(pair)[0]['state'] == 'active'
    assert len(live(pair, app=0)) == len(live(pair)) == 1

    try:
        result = maker.rpc(pair.owner, 'withdrawswapoffer', {'offer_id': previous})
    except SwapError as error:
        pytest.fail(f'{error.code}: maker offers {len(live(pair, app=0))}; '
                    f'taker offers {len(live(pair))}')
    assert result['standing_offers_withdrawn'] == [current]
    assert result['withdrawal']['body']['offer_id'] == current
    assert result['withdrawal']['body']['withdrawn'] is True
    assert result['requester_bound_commitments_preserved'] is True
    host_run(pair, 1)
    assert live(pair, app=0) == [] and live(pair) == []
    with pytest.raises(SwapError, match='OFFER_EXPIRED'):
        taker.public.get(maker.identity.address(), current, pair.now)

    reopen(pair)
    host_run(pair, 1)
    retry = pair.apps[0].rpc(pair.owner, 'withdrawswapoffer', {'offer_id': previous})
    assert retry['withdrawal']['body']['offer_id'] == current
    assert host_run(pair, 600) <= {current}
    assert standing(pair)[0]['state'] == 'stopped'
    assert live(pair, app=0) == [] and live(pair) == []


def test_a_node_down_past_renew_until_does_not_resume(pair):
    publish(pair, renew_until=market.NOW + 600)
    before = signed_ids(pair)
    pair.now += 900
    reopen(pair)
    assert host_run(pair, 300) == before
    entry, = standing(pair)
    assert entry['state'] == 'stopped' and entry['last_reason'] == 'RENEW_UNTIL_REACHED'


def test_a_new_standing_request_for_the_pair_replaces_the_entry_and_keeps_the_old_offer_tied(pair):
    first = publish(pair, renew_until=market.NOW + 1800)['offer']['body']['offer_id']
    second = publish(pair, renew_until=market.NOW + 900)['offer']['body']['offer_id']
    entry, = standing(pair)
    assert entry['offer_id'] == second and entry['renew_until'] == market.NOW + 900
    result = pair.apps[0].rpc(pair.owner, 'withdrawswapoffer', {'offer_id': second})
    pair.pump()
    assert result['standing_offers_withdrawn'] == [first]
    assert live(pair, app=0) == [] and live(pair) == []


def test_a_repeated_withdrawal_after_a_crash_still_withdraws_the_other_offer(pair):
    previous, current = renewed_once(pair)
    # A crash after the entry was stopped but before any withdrawal was written.
    pair.apps[0].public.stop_standing_offer(current, 'WITHDRAWN')
    assert len(live(pair, app=0)) == 2
    result = pair.apps[0].rpc(pair.owner, 'withdrawswapoffer', {'offer_id': current})
    pair.pump()
    assert result['standing_offers_withdrawn'] == [previous]
    assert live(pair, app=0) == [] and live(pair) == []


def test_ttl_defaults_to_the_standing_lifetime_only_with_renew_until(pair):
    maker = pair.apps[0]
    plain = maker.rpc(pair.owner, 'publishswapoffer', {'sell_asset': market.BTX, 'buy_asset': market.BTC, 'sizes': ['100']})
    standing_offer = maker.rpc(pair.owner, 'publishswapoffer', {
        'sell_asset': market.BTX, 'buy_asset': market.BTC, 'sizes': ['100'], 'renew_until': market.NOW + 900})
    assert plain['offer']['body']['expires_at'] == market.NOW + 120
    assert standing_offer['offer']['body']['expires_at'] == market.NOW + 300


def test_a_renewed_offer_follows_the_policy_installed_at_that_moment(pair):
    publish(pair, renew_until=market.NOW + 1800)
    policy, = pair.apps[0].rpc(pair.owner, 'listswapmarkets')['markets']
    pair.apps[0].rpc(pair.owner, 'setswapmarket', {
        'market': {**policy['market'], 'numerator': '3'}, 'mandate_id': policy['mandate_id'],
        'max_local_fee_atoms': policy['max_local_fee_atoms'], 'refund_fee_atoms': policy['refund_fee_atoms'],
        'claim_fee_atoms': policy['claim_fee_atoms']})
    run(pair, 300 - STANDING_LEAD_SECONDS + 1)
    current = standing(pair)[0]['offer_id']
    offer, = [o for o in live(pair) if o['body']['offer_id'] == current]
    assert offer['body']['tiers'][0]['buy_atoms'] == '300'


def test_only_the_owner_can_make_an_offer_stand(pair):
    with pytest.raises(SwapError, match='OWNER_REQUIRED'):
        pair.apps[0].rpc(Principal('reader', False, 'wallet'), 'publishswapoffer', {
            'sell_asset': market.BTX, 'buy_asset': market.BTC, 'sizes': ['100'],
            'renew_until': market.NOW + 600, 'ttl': 300})
    assert standing(pair) == []


@pytest.mark.parametrize(('extra', 'code'), [
    ({'kind': 'firm', 'renew_until': market.NOW + 600}, 'RENEW_KIND'),
    ({'ttl': 120, 'renew_until': market.NOW + 600}, 'RENEW_TTL'),
    ({'ttl': 240, 'renew_until': market.NOW + 600}, 'RENEW_TTL'),
    ({'ttl': 301, 'renew_until': market.NOW + 600}, 'RENEW_TTL'),
    ({'renew_until': market.NOW + 299}, 'INTEGER_RANGE'),
    ({'renew_until': market.NOW + 86400 + 1}, 'INTEGER_RANGE'),
    ({'renew_until': market.NOW + 3600 + 1}, 'INTEGER_RANGE'),
    ({'offer_id': '7' * 64, 'renew_until': market.NOW + 600}, 'RENEW_OFFER_ID'),
])
def test_invalid_standing_requests_are_refused_before_publication(pair, extra, code):
    with pytest.raises(SwapError) as error:
        publish(pair, **extra)
    assert error.value.code == code
    assert standing(pair) == []
    assert live(pair) == [] and live(pair, app=0) == []


def test_renewal_link_write_failure_leaves_no_untracked_offer_after_restart(pair):
    original = publish(pair, renew_until=market.NOW + 1800)['offer']['body']['offer_id']
    maker = pair.apps[0]
    # Abort just the standing link change. The failure hold can still be saved.
    maker.store.db.execute("""
        CREATE TEMP TRIGGER refuse_renewal BEFORE UPDATE OF offer_id ON sn_public_standing
        BEGIN SELECT RAISE(ABORT, 'test standing-link write failure'); END
    """)
    pair.now += 300 - STANDING_LEAD_SECONDS
    pair.pump()
    failed, = standing(pair)
    assert failed['offer_id'] == original and failed['last_reason'] == 'RENEW_FAILED'
    reopen(pair)  # A new database connection drops the temporary fault.
    reopened_ids = signed_ids(pair)
    host_run(pair, STANDING_RETRY_SECONDS)
    renewed, = standing(pair)
    successor = renewed['offer_id']
    assert successor != original and renewed['last_reason'] is None
    pair.apps[0].rpc(pair.owner, 'withdrawswapoffer', {'offer_id': original})
    host_run(pair, 1)
    observed = {
        'untracked_after_restart': len(reopened_ids - {original}),
        'local_live_after_withdrawal': len(live(pair, app=0)),
        'remote_live_after_withdrawal': len(live(pair)),
    }
    assert observed == dict.fromkeys(observed, 0)
    assert standing(pair)[0]['state'] == 'stopped'
