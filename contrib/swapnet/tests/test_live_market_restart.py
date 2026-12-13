"""Check the qualification runner's restart verdict with controlled participants."""
import hashlib
import json
import os
from pathlib import Path
import runpy
import sys
import tempfile
import unittest
from unittest.mock import Mock, patch

EXECUTABLE_NAME = 'btxd.exe' if os.name == 'nt' else 'btxd'

RUNNER = Path(__file__).resolve().parents[1] / 'qualification' / 'live_market.py'
with patch.object(sys, 'path', sys.path.copy()):
    Lab = runpy.run_path(str(RUNNER))['Lab']


class RestartQualificationTest(unittest.TestCase):
    def preflight(self, cases, restart):
        with tempfile.TemporaryDirectory() as tmp:
            binary = Path(tmp) / EXECUTABLE_NAME
            binary.write_bytes(b'fixture')
            binary.chmod(0o700)
            alias_dir = binary.parent / 'alias'
            alias_dir.mkdir()
            alias = alias_dir / binary.name
            try:
                alias.symlink_to(binary)
            except OSError:
                alias = binary
            stale = binary.with_name('older-' + binary.name)
            stale.write_bytes(b'older fixture')
            stale.chmod(0o700)
            executables = {'pinned': str(binary), 'alias': str(alias), 'stale': str(stale)}
            restart = {key: [executables.get(arg, arg) for arg in argv] for key, argv in restart.items()}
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
        good = {'a':['pinned'], 'b':['alias']}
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

    def test_stale_restart_executable_refuses_before_rpc_for_either_party(self):
        cases = [{'name': 'settle'}, {'name': 'restart', 'scenario': 'restart'}]
        for participant in ('a', 'b'):
            with self.subTest(participant=participant):
                commands = {'a': ['pinned'], 'b': ['pinned']}
                commands[participant] = ['stale']
                calls, error = self.preflight(cases, commands)
                print(f'stale restart {participant}: {len(calls)} RPC calls, error={error!r}')
                self.assertEqual((calls, error), ([], f'Restart executable for {participant} must match candidate btxd'))

    def test_missing_duplicate_and_reserved_report_names_refuse_before_maker_mode(self):
        for later in ({}, {'name': '  '}, {'name': 'first'}, {'name': 'refund_matrix'}):
            with self.subTest(later=later):
                calls, error = self.preflight([{'name': 'first'}, later], {})
                self.assertNotIn('setswapmode', calls)
                self.assertIn('name', error)

    def exercise(self, states, exits, *, replace_binary=False, replace_on_close=False, launch_from_alias=False):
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
                'listswapoperations':{'operations':[{'kind':'fund','id':'1'*64,'asset':'btx','txid':'a'*64}]},
                'exportswapreceipt':{},
            }[method])
        binary = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve() / EXECUTABLE_NAME
        binary.write_bytes(b'candidate fixture')
        binary.chmod(0o700)
        launch_path = binary
        if launch_from_alias:
            alias_dir = binary.parent / 'alias'
            alias_dir.mkdir()
            launch_path = alias_dir / binary.name
            try:
                launch_path.symlink_to(binary)
            except OSError:
                self.skipTest('creating a symlink needs additional permissions on this platform')
        lab.cfg = {'candidate_build': {'btxd': str(binary), 'sha256': hashlib.sha256(binary.read_bytes()).hexdigest()},
                   'restart': {'a': [str(launch_path), '-profile=a'], 'b': [str(launch_path), '-profile=b']}}
        if replace_binary:
            binary.write_bytes(b'newer fixture')
        lab.start = Mock(return_value=(lab.a, lab.b, 'swap'))
        lab.record = Mock()
        seen = []
        def endpoint(address, **kwargs):
            value = next(states[address[1]])
            seen.append(value)
            if value == 'closed':
                if replace_on_close:
                    binary.write_bytes(b'newer fixture after shutdown')
                raise ConnectionRefusedError()
            if value == 'unknown':
                raise TimeoutError('endpoint state unknown')
            from contextlib import nullcontext
            return nullcontext()
        def launch(argv, **kwargs):
            if launch_from_alias:
                seen.append('canonical launcher' if argv[0] == str(binary) else 'alias launcher')
            index = 0 if argv[1] == '-profile=a' else 1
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

    def test_replaced_candidate_refuses_before_stopping_a_node(self):
        result, events = self.exercise({port: iter(['closed']) for port in (10001, 10002)},
                                       [None, None], replace_binary=True)
        print(f'replaced candidate: result={result!r}, shutdown and launch events={events!r}')
        self.assertEqual((result, events), ('Candidate binary hash mismatch', []))

    def test_rechecks_candidate_after_shutdown_before_spawn(self):
        result, events = self.exercise({port: iter(['closed']) for port in (10001, 10002)},
                                       [None, None], replace_on_close=True)
        print(f'replacement during shutdown: result={result!r}, events={events!r}')
        self.assertEqual((result, events), ('Candidate binary hash mismatch', ['closed']))

    def test_alias_launch_uses_the_canonical_candidate_directory(self):
        result, events = self.exercise({port: iter(['closed']) for port in (10001, 10002)},
                                       [None, None], launch_from_alias=True)
        print(f'alias launch: result={result!r}, events={events!r}')
        self.assertEqual(result, 'PASS')
        self.assertEqual(events, ['closed', 'canonical launcher', 'launch-0',
                                  'closed', 'canonical launcher', 'launch-1'])

    def test_failed_replacement_and_unknown_endpoint_state_refuse(self):
        for values, code, reason in ((['closed'], 7, 'exited with status 7'),
                                     (['unknown'] * 3, 0, 'endpoint state unknown')):
            result, _ = self.exercise({port:iter(values) for port in (10001,10002)}, [code,code])
            self.assertIn(reason, result)


if __name__ == '__main__':
    unittest.main()


def test_pause_does_not_leak_into_the_next_qualification_case(tmp_path, monkeypatch):
    from swapnet.market_lifecycle import Participation

    main = Lab.run_case.__globals__['main']
    binary = tmp_path / 'btxd'
    binary.write_bytes(b'disposable fixture')
    config = tmp_path / 'lab.json'
    trace = []
    nodes = []

    class MemoryJournal:
        def __init__(self):
            self.settings = {}

        def setting(self, key, default=None):
            return self.settings.get(key, default)

        def set_setting(self, key, value):
            self.settings[key] = value

    class FixtureNode:
        def __init__(self, cfg):
            self.participation = Participation(MemoryJournal())
            nodes.append(self)

        def call(self, method, *args):
            assert method == 'getblockchaininfo'
            return {'chain': 'regtest'}

        def market(self, method, values=None):
            if method == 'setswapmode':
                return self.participation.set(values['mode'])
            if method == 'getswapnetworkinfo':
                return {'automatic_spend_atoms': '0'}
            if method == 'getswap':
                return {'funding_broadcast': True, 'stage': 'complete'}
            if method == 'listswapoperations':
                return {'operations': [{'kind': 'fund'}]}
            if method == 'exportswapreceipt':
                return {}
            raise AssertionError(method)

    def start(lab, case, public):
        trace.append((case['name'], lab.a.participation.mode, lab.b.participation.mode))
        if case['name'] == 'forced-failure':
            raise RuntimeError('fixture failure before trade')
        lab.a.participation.require_trade()
        lab.b.participation.require_make()
        return lab.a, lab.b, case['name']

    monkeypatch.setitem(main.__globals__, 'RPC', FixtureNode)
    monkeypatch.setattr(Lab, 'start', start)
    observed = []
    for index, names in enumerate((
        ['pause', 'settle'],
        ['settle', 'pause'],
        ['settle'],
        ['settle', 'forced-failure', 'later-restart', 'later-offer'],
    )):
        cfg = {'a': {}, 'b': {}, 'miners': {}, 'cases': [
            {'name': name, 'scenario': 'pause' if name == 'pause' else 'settle'} for name in names],
            'candidate_build': {'btxd': str(binary), 'sha256': hashlib.sha256(binary.read_bytes()).hexdigest(),
                                'source_manifest_sha256': 'fixture', 'build_receipt': str(binary)}}
        config.write_text(json.dumps(cfg))
        trace.clear()
        nodes.clear()
        output = tmp_path / f'output-{index}'
        monkeypatch.setattr(sys, 'argv', ['live_market.py', '--lab', str(config), '--output', str(output)])
        assert main() == 2
        report = json.loads((output / 'NATIVE_LIFECYCLE_REPORT.json').read_text())
        verdicts = [report['tests'].get(name, {}).get('status') for name in names]
        modes = [node.participation.mode for node in nodes]
        assert not report['complete']
        observed.append((list(trace), verdicts, modes))
    print('case starts, verdicts, and final modes:', observed)
    assert observed == [
        ([('pause', 'maker', 'maker'), ('settle', 'maker', 'maker')], ['PASS', 'PASS'], ['maker', 'maker']),
        ([('settle', 'maker', 'maker'), ('pause', 'maker', 'maker')], ['PASS', 'PASS'], ['recovery', 'recovery']),
        ([('settle', 'maker', 'maker')], ['PASS'], ['maker', 'maker']),
        ([('settle', 'maker', 'maker'), ('forced-failure', 'maker', 'maker')],
         ['PASS', 'FAIL', 'NOT_RUN', 'NOT_RUN'], ['maker', 'maker']),
    ]
    assert report['tests']['forced-failure']['error'] == 'fixture failure before trade'
    for name in ('later-restart', 'later-offer'):
        assert 'forced-failure' in report['tests'][name]['reason']
    for gate in ('refund_matrix', 'reorg_before_after_secret',
                 'exact_four_wallet_balance_reconciliation', 'cross_platform'):
        assert report['tests'][gate]['status'] == 'NOT_RUN'


def test_main_preserves_qualification_result_directories(tmp_path, monkeypatch, capsys):
    main = Lab.run_case.__globals__['main']
    config = tmp_path / 'lab.json'
    config.write_text(json.dumps({'a': {}, 'b': {}, 'miners': {}, 'cases': []}))
    calls = Mock()

    def fake_rpc(cfg):
        calls('create RPC')
        return Mock()

    def preflight(lab):
        calls('preflight')
        raise RuntimeError('fixture preflight failure')

    monkeypatch.setitem(main.__globals__, 'RPC', fake_rpc)
    monkeypatch.setattr(Lab, 'preflight', preflight)

    def run(output):
        monkeypatch.setattr(sys, 'argv', ['live_market.py', '--lab', str(config), '--output', str(output)])
        try:
            return main()
        except SystemExit as error:
            return error.code

    files = {
        'NATIVE_LIFECYCLE_REPORT.json': b'{"tests":{"original":{"status":"PASS"}}}\n',
        'events.json': b'[{"event":"original_settled"}]\n',
    }
    for index, names in enumerate((tuple(files), ('events.json',), ('NATIVE_LIFECYCLE_REPORT.json',),
                                   ('.qualification-in-progress',))):
        output = tmp_path / f'used-{index}'
        output.mkdir()
        original = {name: files.get(name, b'') for name in names}
        for name, contents in original.items():
            (output / name).write_bytes(contents)

        assert run(output) == 2
        captured = capsys.readouterr()
        actual = {path.name: path.read_bytes() for path in output.iterdir()}
        with capsys.disabled():
            print('existing files:', sorted(original), 'files after:', sorted(actual),
                  'original bytes retained:', actual == original, 'lab activity:', calls.call_count)
        assert actual == original
        calls.assert_not_called()
        assert 'fresh --output directory' in captured.err

    fresh = tmp_path / 'fresh'
    fresh.mkdir()
    notes = fresh / 'notes.txt'
    notes.write_text('keep this note')
    assert run(fresh) == 2
    report = json.loads((fresh / 'NATIVE_LIFECYCLE_REPORT.json').read_text())
    print('fresh result:', report['preflight'], 'lab activity:', calls.call_count)
    assert report['preflight'] == {'status': 'FAIL', 'error': 'fixture preflight failure'}
    assert report['complete'] is False
    assert report['production_authorized'] is False
    assert calls.call_count == 3
    assert sorted(path.name for path in fresh.iterdir()) == ['NATIVE_LIFECYCLE_REPORT.json', 'notes.txt']
    assert notes.read_text() == 'keep this note'
