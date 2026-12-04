from unittest import TestCase
from unittest.mock import Mock, patch

from swapnet import client
from swapnet.errors import SwapError


class Clock:
    def __init__(self):
        self.now = 0
        self.sleeps = []

    def monotonic(self):
        return self.now

    def sleep(self, seconds):
        self.sleeps.append(seconds)
        self.now += seconds


class ClientPollDeadlines(TestCase):
    def setUp(self):
        self.clock = Clock()
        timer = patch.object(client, 'time', self.clock)
        timer.start()
        self.addCleanup(timer.stop)
        self.rpc = Mock()
        self.sdk = client.SwapNetClient(self.rpc)

    def test_wait_remaining_budget(self):
        self.assert_pending_timeout('wait', 0.125, [0.125])

    def test_quote_remaining_budget(self):
        self.assert_pending_timeout('quote', 0.125, [0.125])

    def test_wait_no_sleep_after_slow_poll(self):
        self.assert_pending_timeout('wait', 0.5, [])

    def test_quote_no_sleep_after_slow_poll(self):
        self.assert_pending_timeout('quote', 0.5, [])

    def assert_pending_timeout(self, method, rpc_duration, expected_sleeps):
        def pending(command, params):
            if command == 'requestswapquote':
                return {'request_id': 'request'}
            self.clock.now += rpc_duration
            return {'stage': 'pending'} if command == 'getswap' else {'quotes': []}

        self.rpc.side_effect = pending
        if method == 'wait':
            with self.assertRaises(SwapError) as error:
                self.sdk.wait('a' * 64, timeout=0.25, poll_seconds=2)
            self.assertEqual(error.exception.code, 'POLL_TIMEOUT')
        else:
            self.assertEqual(self.sdk.quote('btc', 'btx', '100', timeout=0.25), [])
        self.assertEqual(self.clock.sleeps, expected_sleeps)
        self.assertEqual(self.rpc.call_count, 1 if method == 'wait' else 2)

    def test_wait_normal_interval_and_terminal_result(self):
        self.rpc.side_effect = [{'stage': 'pending'}, {'stage': 'refunded'}]
        self.assertEqual(self.sdk.wait('a' * 64, timeout=5, poll_seconds=2), {'stage': 'refunded'})
        self.assertEqual(self.clock.sleeps, [2])

    def test_quote_normal_interval_and_sorted_results(self):
        low = {'minimum_receive_atoms': '9'}
        high = {'minimum_receive_atoms': '10'}
        self.rpc.side_effect = [{'request_id': 'request'}, {'quotes': []}, {'quotes': [low, high]}]
        self.assertEqual(self.sdk.quote('btc', 'btx', '100', timeout=5), [high, low])
        self.assertEqual(self.clock.sleeps, [1])

    def test_ready_state_returns_without_delay(self):
        self.rpc.return_value = {'stage': 'complete'}
        self.assertEqual(self.sdk.wait('a' * 64, timeout=0.25), {'stage': 'complete'})
        self.assertEqual(self.clock.sleeps, [])
