"""Check the qualification runner's restart verdict with controlled participants."""
import hashlib
from pathlib import Path
import runpy
import sys
import tempfile
import unittest
from unittest.mock import Mock, patch

RUNNER = Path(__file__).resolve().parents[1] / 'qualification' / 'live_market.py'
with patch.object(sys, 'path', sys.path.copy()):
    Lab = runpy.run_path(str(RUNNER))['Lab']


class RestartQualificationTest(unittest.TestCase):
    def preflight(self, cases, restart):
        with tempfile.TemporaryDirectory() as tmp:
            binary = Path(tmp) / 'btxd'
            binary.write_bytes(b'fixture')
            cfg = {'a': {'url':'http://127.0.0.1:1','wallet':'a'},
                   'b': {'url':'http://127.0.0.1:2','wallet':'b'}, 'miners': {},
                   'candidate_build': {'btxd':str(binary), 'sha256':hashlib.sha256(b'fixture').hexdigest(),
                                       'source_manifest_sha256':'fixture','build_receipt':str(binary)},
                   'cases':cases, 'restart':restart}
            lab = Lab(cfg, Path(tmp))
            calls = []
            def reply(method, *args, **kwargs):
                calls.append(method)
                if method == 'getblockchaininfo':
                    return {'chain':'regtest'}
                return {'automatic_spend_atoms':'0'}
            for node in (lab.a, lab.b):
                node.call = Mock(side_effect=reply)
            try:
                lab.preflight()
            except (RuntimeError, ValueError) as error:
                return calls, str(error)
            return calls, ''

    def test_full_schedule_is_checked_before_maker_mode(self):
        switches = [{'name':'first'}, {'name':'later','scenario':'restart'}]
        good = {'a':[sys.executable], 'b':[sys.executable]}
        for cases, restart in ((switches, {'a':[sys.executable]}),
                               (switches, dict(good, b=['/no/such/fixture-btxd'])),
                               (switches, dict(good, a=[sys.executable, None])),
                               ([{'name':'first'}, {'name':'later','scenario':'typo'}], good)):
            with self.subTest(cases=cases, restart=restart):
                calls, error = self.preflight(cases, restart)
                self.assertNotIn('setswapmode', calls)
                self.assertTrue(error)
        calls, error = self.preflight(switches, good)
        self.assertEqual((calls.count('setswapmode'), error), (2, ''))

    def test_missing_duplicate_and_reserved_report_names_refuse_before_maker_mode(self):
        for later in ({}, {'name': '  '}, {'name': 'first'}, {'name': 'refund_matrix'}):
            with self.subTest(later=later):
                calls, error = self.preflight([{'name': 'first'}, later], {})
                self.assertNotIn('setswapmode', calls)
                self.assertIn('name', error)

    def exercise(self, states, exits):
        # The old process keeps answering getblockchaininfo throughout shutdown.
        lab = object.__new__(Lab)
        lab.a, lab.b = Mock(), Mock()
        nodes = (lab.a, lab.b)
        for i, node in enumerate(nodes):
            node.url.hostname = 'localhost'
            node.url.port = 10001 + i
            node.call.return_value = {'chain':'regtest'}
            node.market.side_effect = lambda method, args: ({
                'getswap':{'funding_broadcast':True,'stage':'complete'},
                'listswapoperations':{'operations':[{'kind':'fund'}]},'exportswapreceipt':{}
            }[method])
        lab.cfg = {'restart': {'a':['start-a'], 'b':['start-b']}}
        lab.start = Mock(return_value=(lab.a, lab.b, 'swap'))
        lab.record = Mock()
        seen = []
        def endpoint(address, **kwargs):
            value = next(states[address[1]])
            seen.append(value)
            if value == 'closed':
                raise ConnectionRefusedError()
            if value == 'unknown':
                raise TimeoutError('endpoint state unknown')
            from contextlib import nullcontext
            return nullcontext()
        def launch(argv, **kwargs):
            index = 0 if argv == ['start-a'] else 1
            seen.append('launch-' + str(index))
            return Mock(poll=Mock(return_value=exits[index]))
        def bounded(fn, timeout, step=None):
            for _ in range(3):
                value = fn()
                if value:
                    return value
            raise TimeoutError('bounded condition not reached')
        with patch('socket.create_connection', side_effect=endpoint), patch('subprocess.Popen', side_effect=launch), \
             patch('time.sleep'), patch.dict(Lab.run_case.__globals__, wait=bounded):
            try:
                result = lab.run_case({'name':'restart','scenario':'restart'})
            except (RuntimeError, TimeoutError) as error:
                return str(error), seen
        return result['status'], seen

    def test_slow_old_process_never_counts_as_restarted(self):
        result, events = self.exercise({port:iter(['up'] * 3) for port in (10001,10002)}, [None,None])
        self.assertEqual(result, 'bounded condition not reached')
        self.assertFalse(any(v.startswith('launch') for v in events))

    def test_new_process_and_daemonizing_launcher(self):
        for code in (None, 0):
            result, events = self.exercise({port:iter(['up','closed']) for port in (10001,10002)}, [code,code])
            self.assertEqual(result, 'PASS')
            self.assertEqual(events, ['up','closed','launch-0','up','closed','launch-1'])

    def test_failed_replacement_and_unknown_endpoint_state_refuse(self):
        for values, code, reason in ((['closed'], 7, 'exited with status 7'),
                                     (['unknown'] * 3, 0, 'endpoint state unknown')):
            result, _ = self.exercise({port:iter(values) for port in (10001,10002)}, [code,code])
            self.assertIn(reason, result)


if __name__ == '__main__':
    unittest.main()
