"""The lab builder writes a lab.json the live market runner accepts, for every pair it offers.
No node is started here; qualification/lab.py up does that."""
import errno
import json
import os
import runpy
import socket
import subprocess
import sys
import threading
from contextlib import ExitStack, contextmanager, nullcontext
from decimal import Decimal
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch
from urllib.parse import urlsplit

import pytest

QUALIFICATION = Path(__file__).resolve().parents[1] / 'qualification'


def load(name):
    with patch.object(sys, 'path', sys.path.copy()):
        return runpy.run_path(str(QUALIFICATION / name))


LAB = load('lab.py')
RUNNER = load('live_market.py')
GENESIS = 'ab' * 32
BUILD = {'btxd': sys.executable, 'sha256': '00' * 32, 'source_manifest_sha256': '11' * 32, 'build_receipt': __file__}


@pytest.mark.parametrize('pair,selection', [
    ('btc', 'path-alias'), ('btc', 'explicit-core'), ('btc', 'missing-core'),
    ('ltc', 'path-alias'), ('eth', 'path-alias'), ('bsc', 'path-alias'),
])
def test_btc_lab_distinguishes_btx_alias_before_startup(tmp_path, monkeypatch, pair, selection):
    suffix = '.exe' if os.name == 'nt' else ''
    btxd = tmp_path / ('btxd' + suffix)
    btxd.touch(mode=0o755)
    alias = tmp_path / ('bitcoind' + suffix)
    if os.name == 'nt':
        os.link(btxd, alias)
    else:
        alias.symlink_to(btxd)
    monkeypatch.setenv('PATH', str(tmp_path))
    directory = tmp_path / 'lab'
    args = ['up', '--pair', pair, '--dir', str(directory), '--btxd', str(btxd)]
    if selection != 'path-alias':
        core = tmp_path / 'core' / ('bitcoind' + suffix)
        if selection == 'explicit-core':
            core.parent.mkdir()
            core.touch(mode=0o755)
        args.extend(['--bitcoind', str(core)])

    launches = []
    def record_launch(argv):
        if argv[1:] == ['-help']:
            return '  -modelnet\n'
        launches.append(argv)
        raise RuntimeError('reached first BTX launch')

    globals_ = LAB['up'].__globals__
    monkeypatch.setitem(globals_, 'require_available_ports', lambda _port_map: None)
    monkeypatch.setitem(globals_, 'run', record_launch)
    if pair == 'btc' and selection == 'path-alias':
        with pytest.raises(SystemExit, match='--bitcoind'):
            LAB['main'](args)
        assert not launches
        assert not directory.exists()
    else:
        with pytest.raises(RuntimeError, match='reached first BTX launch'):
            LAB['main'](args)
        assert len(launches) == 1
        assert launches[0][0] == str(btxd)
        assert '-modelnet=0' in launches[0]


def config(pair, tmp_path, base=30000, *, modelnet=True):
    family = LAB['PAIRS'][pair]['family']
    miners = {'btx': {'address': 'bx', 'wallet': 'w'}}
    if family != 'evm':
        miners[family] = {'address': 'fx', 'wallet': 'miner'}
    return LAB['lab_config'](pair, tmp_path, sys.executable, GENESIS, 'cd' * 32, miners, BUILD, base, modelnet=modelnet)


@pytest.mark.parametrize('option,enabled', [
    ('  -modelnet\n    Enable the Native Model Network\n', True),
    ('  -modelnetdir=<dir>\n  -swapnet\n', False),
])
def test_lab_uses_modelnet_flag_only_when_supported(tmp_path, monkeypatch, option, enabled):
    calls = []

    def help_output(argv):
        calls.append(argv)
        return option

    monkeypatch.setitem(LAB['supports_modelnet'].__globals__, 'run', help_output)
    has_modelnet = LAB['supports_modelnet'](sys.executable)
    assert has_modelnet is enabled
    assert calls == [[sys.executable, '-help']]
    start = LAB['btxd_argv'](sys.executable, tmp_path/'a', 30010, 30011, 30021, modelnet=has_modelnet)
    restart = config('btc', tmp_path, modelnet=has_modelnet)['restart']
    for argv in (start, *restart.values()):
        assert ('-modelnet=0' in argv) is enabled
        assert '-regtest' in argv
        assert '-bind=127.0.0.1' in argv
    assert '-wallet=w' in restart['a']
    assert '-wallet=w' in restart['b']


@pytest.fixture
def stop_fixture(tmp_path, monkeypatch):
    elapsed = 0
    stop_requests = []
    globals_ = LAB['main'].__globals__

    def sleep(seconds):
        nonlocal elapsed
        elapsed += seconds

    class FakeRPC:
        def __init__(self, config):
            self.cookie = Path(config['cookie'])

        def call(self, method):
            assert method == 'stop'
            node = self.cookie.parent.parent.name
            stop_requests.append(node)
            if node == 'b':
                raise RuntimeError('stop not acknowledged')
            self.cookie.unlink()

    monkeypatch.setitem(globals_, 'time', SimpleNamespace(monotonic=lambda: elapsed, sleep=sleep))
    monkeypatch.setattr(globals_['live_market'], 'RPC', FakeRPC)
    (tmp_path / 'pair.json').write_text('{"port_base": 30000}')

    def cookie_for(node):
        cookie = tmp_path / node / 'regtest' / '.cookie'
        cookie.parent.mkdir(parents=True)
        cookie.touch()
        return cookie

    return cookie_for, stop_requests


def test_down_reports_an_unconfirmed_node(tmp_path, stop_fixture, capsys):
    cookie_for, requests = stop_fixture
    completed = cookie_for('a')
    pending = cookie_for('b')
    exit_code = LAB['main'](['down', '--dir', str(tmp_path)])
    output = capsys.readouterr()

    assert requests == ['a', 'b']
    assert not completed.exists()
    assert pending.exists()
    assert (tmp_path / 'pair.json').is_file()
    assert exit_code == 1, output.out.strip()
    assert 'Lab stopped:' not in output.out
    assert 'Shutdown not confirmed for lab node(s): b' in output.err


def test_down_reports_completed_shutdown(tmp_path, stop_fixture, capsys):
    cookie_for, requests = stop_fixture
    cookie = cookie_for('a')
    assert not LAB['main'](['down', '--dir', str(tmp_path)])
    output = capsys.readouterr()

    assert requests == ['a']
    assert not cookie.exists()
    assert (tmp_path / 'pair.json').is_file()
    assert 'Lab stopped:' in output.out
    assert not output.err


@pytest.mark.parametrize('completes', [True, False])
def test_quiet_cleanup_preserves_setup_error(tmp_path, stop_fixture, monkeypatch, capsys, completes):
    globals_ = LAB['main'].__globals__
    monkeypatch.setitem(globals_, 'require_available_ports', lambda _port_map: None)
    lab = tmp_path / 'lab'
    cookie = lab / 'a' / 'regtest' / '.cookie'

    class FakeRPC:
        def __init__(self, config):
            assert Path(config['cookie']) == cookie

        def call(self, method):
            assert method == 'stop'
            if completes:
                cookie.unlink()

    def fail_after_start(args, directory, ports, *, modelnet):
        cookie.parent.mkdir(parents=True)
        cookie.touch()
        raise RuntimeError('fixture startup failed')

    monkeypatch.setitem(globals_, 'supports_modelnet', lambda _: False)
    monkeypatch.setitem(globals_, 'start_btx', fail_after_start)
    monkeypatch.setattr(globals_['live_market'], 'RPC', FakeRPC)
    with pytest.raises(RuntimeError, match='fixture startup failed'):
        LAB['main'](['up', '--pair', 'btc', '--dir', str(lab)])
    output = capsys.readouterr()
    assert not output.out
    assert cookie.exists() != completes
    if completes:
        assert not output.err
    else:
        assert 'Shutdown not confirmed for lab node(s): a' in output.err

@pytest.mark.parametrize('pair', ['btc', 'ltc', 'bsc', 'eth'])
def test_runner_accepts_the_lab_for_every_pair(pair, tmp_path):
    cfg = config(pair, tmp_path)
    RUNNER['Lab'](cfg, tmp_path).validate_case_plan()
    family = LAB['PAIRS'][pair]['family']
    assert set(cfg['miners']) == {'btx', family}
    assert [c['scenario'] for c in cfg['cases']] == ['settle', 'settle', 'restart', 'settle']
    assert cfg['cases'][3]['public'] is True
    for node in (cfg['a'], cfg['b'], *cfg['miners'].values()):
        assert node['url'].startswith('http://127.0.0.1:')


@pytest.mark.parametrize('pair', ['btc', 'ltc', 'bsc', 'eth'])
def test_both_directions_trade_half_a_coin_for_five_btx(pair, tmp_path):
    sell, buy = config(pair, tmp_path)['cases'][:2]
    coin = LAB['PAIRS'][pair]['coin']
    assert Decimal(sell['sell_atoms']) * Decimal(sell['numerator']) / Decimal(sell['denominator']) == 5 * 10**8
    assert Decimal(buy['sell_atoms']) * Decimal(buy['numerator']) / Decimal(buy['denominator']) == coin // 2


@pytest.mark.parametrize('pair', ['bsc', 'eth'])
def test_an_evm_funder_budget_exceeds_its_refund_cap(pair, tmp_path):
    sell, buy = config(pair, tmp_path)['cases'][:2]
    assert int(sell['taker_max_local_fee_atoms']) > int(sell['taker_refund_fee_atoms'])
    assert int(buy['maker_max_local_fee_atoms']) > int(buy['maker_refund_fee_atoms'])


def test_ports_are_distinct_and_follow_the_base(tmp_path):
    ports = LAB['ports'](40000)
    assert len(set(ports.values())) == 6 and min(ports.values()) == 40010 and max(ports.values()) == 40031
    cfg = config('btc', tmp_path, 40000)
    assert cfg['a']['url'].endswith(':40010') and cfg['miners']['btc']['url'].endswith(':40030')
    assert '-rpcport=40020' in cfg['restart']['b'] and '-wallet=w' in cfg['restart']['b']


@pytest.fixture
def refund_restart_fixture(tmp_path, monkeypatch):
    globals_ = LAB['main'].__globals__
    runner = globals_['live_market']
    cfg = config('btc', tmp_path)
    binary = str(Path(sys.executable).resolve())
    cfg['candidate_build'] = {**cfg['candidate_build'], 'btxd': binary, 'sha256': runner.sha(binary)}
    for command in cfg['restart'].values():
        command[0] = binary
    (tmp_path / 'lab.json').write_text(json.dumps(cfg), encoding='utf-8')
    state = SimpleNamespace(now=0, stop_at=None, close_after=5, launch_exit=0,
                            launches=[], responder_steps=[], restart_reads=0, starts=0)
    initiator = urlsplit(cfg['a']['url'])
    responder = urlsplit(cfg['b']['url'])
    address = (initiator.hostname, initiator.port)

    def sleep(seconds):
        state.now += seconds

    def connect(endpoint, *, timeout):
        assert endpoint == address and timeout == 1
        assert state.stop_at is not None
        if state.now < state.stop_at + state.close_after:
            return nullcontext()
        raise ConnectionRefusedError

    def launch(argv, **_kwargs):
        state.launches.append(argv)
        return SimpleNamespace(poll=lambda: state.launch_exit)

    class FixtureRPC:
        def __init__(self, config):
            self.cfg = config
            self.url = urlsplit(config['url'])

        def call(self, method, *_args):
            if method == 'stop':
                assert self.url == initiator and state.stop_at is None
                state.stop_at = state.now
                return 'stopping'
            if method == 'getblockchaininfo':
                if self.url == initiator and state.launches:
                    state.restart_reads += 1
                    if state.launch_exit:
                        raise ConnectionRefusedError
                return {'chain': 'regtest'}
            assert method == 'getblockcount'
            return 100

        def market(self, method, *_args):
            if method == 'getswapnetworkinfo':
                return {'automatic_spend_atoms': '0'}
            if method == 'setswapmode':
                return {'mode': 'maker'}
            assert method == 'getswap'
            if self.url == responder:
                stage = 'refunded' if state.responder_steps else 'funded'
            else:
                assert self.url == initiator and state.launches
                stage = 'refunded'
            return {'funding_broadcast': True, 'stage': stage, 'secret_exposed': False}

    def step(_lab):
        assert state.stop_at is not None
        state.responder_steps.append(state.now - state.stop_at)

    clock = SimpleNamespace(monotonic=lambda: state.now, time=lambda: state.now, sleep=sleep)
    monkeypatch.setitem(globals_, 'time', clock)
    monkeypatch.setattr(runner, 'time', clock)
    monkeypatch.setattr(runner, 'socket', SimpleNamespace(create_connection=connect))
    monkeypatch.setattr(globals_['subprocess'], 'Popen', launch)
    monkeypatch.setattr(runner, 'RPC', FixtureRPC)
    def start(lab, _case, _public):
        state.starts += 1
        return lab.a, lab.b, 'fixture-swap'

    monkeypatch.setattr(runner.Lab, 'start', start)
    monkeypatch.setattr(runner.Lab, 'step', step)
    return cfg, state


def test_refund_refuses_wrong_restart_executable_before_funding(tmp_path, refund_restart_fixture):
    cfg, state = refund_restart_fixture
    other = tmp_path / ('stale-btxd.exe' if sys.platform == 'win32' else 'stale-btxd')
    other.write_bytes(b'older fixture')
    other.chmod(0o700)
    cfg['restart']['a'][0] = str(other)
    (tmp_path / 'lab.json').write_text(json.dumps(cfg))
    caught = None
    try:
        LAB['main'](['refund', '--dir', str(tmp_path)])
    except ValueError as error:
        caught = str(error)
    print(f'refund mismatch: error={caught!r}, starts={state.starts}, stopped={state.stop_at is not None}, '
          f'launches={len(state.launches)}')
    assert (caught, state.starts, state.stop_at, state.launches) == (
        'Restart executable for a must match candidate btxd', 0, None, [],
    )


def test_refund_waits_for_initiator_rpc_listener_to_close(tmp_path, refund_restart_fixture):
    cfg, state = refund_restart_fixture
    assert LAB['main'](['refund', '--dir', str(tmp_path)]) == 0
    events = json.loads((tmp_path / 'refund' / 'events.json').read_text())
    stopped, = [event for event in events if event['event'] == 'a_stopped']
    assert stopped['time'] >= state.stop_at + state.close_after
    assert state.responder_steps and min(state.responder_steps) >= state.close_after
    assert state.launches == [cfg['restart']['a']] and state.restart_reads == 1
    report = json.loads((tmp_path / 'refund' / 'REFUND_REPORT.json').read_text())
    assert report == {'swap_id': 'fixture-swap', 'initiator': 'refunded', 'responder': 'refunded',
                      'secret_exposed': False, 'status': 'PASS'}


def test_refund_reports_failed_restart_launcher_before_waiting_on_rpc(tmp_path, refund_restart_fixture):
    cfg, state = refund_restart_fixture
    state.close_after = 0
    state.launch_exit = 7
    with pytest.raises(RuntimeError, match='Restart command for a exited with status 7'):
        LAB['main'](['refund', '--dir', str(tmp_path)])
    assert state.launches == [cfg['restart']['a']] and state.restart_reads == 0
    assert not (tmp_path / 'refund' / 'REFUND_REPORT.json').exists()


def test_refund_refuses_previous_result_before_contacting_the_lab(tmp_path, refund_restart_fixture):
    _, state = refund_restart_fixture
    state.launch_exit = 7
    out = tmp_path / 'refund'
    out.mkdir()
    report = out / 'REFUND_REPORT.json'
    earlier_pass = '{"swap_id":"previous-swap","status":"PASS"}\n'
    report.write_text(earlier_pass)

    try:
        with pytest.raises(SystemExit, match='Choose a fresh --output directory'):
            LAB['main'](['refund', '--dir', str(tmp_path)])
    finally:
        assert report.read_text() == earlier_pass
    assert state.stop_at is None and not state.launches
    assert not (out / 'events.json').exists()


def test_refund_writes_fresh_explicit_output(tmp_path, refund_restart_fixture):
    out = tmp_path / 'second refund'
    assert LAB['main'](['refund', '--dir', str(tmp_path), '--output', str(out)]) == 0
    assert json.loads((out / 'REFUND_REPORT.json').read_text())['status'] == 'PASS'
    assert (out / 'events.json').is_file()
    assert not (tmp_path / 'refund').exists()


@contextmanager
def occupied_lab_port(offset):
    in_use = (errno.EADDRINUSE, getattr(errno, 'WSAEADDRINUSE', errno.EADDRINUSE))
    for _ in range(16):
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
            listener.bind(('127.0.0.1', 0))
            listener.listen()
            occupied = listener.getsockname()[1]
            base = occupied - offset
            neighbors = set(LAB['ports'](base).values()) - {occupied}
            if min(neighbors) < 1 or max(neighbors) > 65535:
                continue
            try:
                with ExitStack() as sockets:
                    for port in sorted(neighbors):
                        probe = sockets.enter_context(socket.socket(socket.AF_INET, socket.SOCK_STREAM))
                        probe.bind(('127.0.0.1', port))
            except OSError as error:
                if error.errno not in in_use:
                    raise
                continue
            yield base, occupied
            return
    pytest.fail('Could not find an available loopback port group for the lab fixture')


@pytest.mark.parametrize('pair,offset,occupied_role', [
    ('eth', 30, 'x_rpc'),
    ('btc', 21, 'b_p2p'),
    ('bsc', 31, None),
    ('ltc', 31, None),
])
def test_lab_up_checks_only_ports_it_will_bind(pair, offset, occupied_role, tmp_path, monkeypatch):
    directory = tmp_path / 'lab'
    launches = []

    def record_launch(_args, destination, ports, **_startup_options):
        launches.append((destination, ports))
        raise RuntimeError('reached first BTX launch')

    globals_ = LAB['up'].__globals__
    monkeypatch.setitem(globals_, 'supports_modelnet', lambda _: False)
    monkeypatch.setitem(globals_, 'start_btx', record_launch)
    with occupied_lab_port(offset) as (base, occupied):
        args = ['up', '--pair', pair, '--dir', str(directory), '--port-base', str(base)]
        if occupied_role is None:
            with pytest.raises(RuntimeError, match='first BTX launch'):
                LAB['main'](args)
        else:
            with pytest.raises(SystemExit, match=rf'{occupied_role} .*127\.0\.0\.1:{occupied}.*--port-base'):
                LAB['main'](args)
            assert launches == []
            assert not directory.exists()

    if occupied_role is not None:
        with pytest.raises(RuntimeError, match='first BTX launch'):
            LAB['main'](args)
    assert launches == [(directory.resolve(), LAB['ports'](base))]
    assert json.loads((directory / 'pair.json').read_text())['port_base'] == base


@pytest.mark.skipif(sys.platform == 'win32', reason='a shell script is not an executable there')
def test_up_finds_a_bare_btxd_name_on_path(tmp_path, monkeypatch):
    def executable(path):
        path.parent.mkdir(parents=True)
        path.write_text('#!/bin/sh\n')
        path.chmod(0o755)
        return path
    on_path = executable(tmp_path / 'bin' / 'btxd')
    explicit = executable(tmp_path / 'own' / 'btxd')
    monkeypatch.setenv('PATH', str(on_path.parent) + ':' + str(Path('/usr/bin')))
    monkeypatch.chdir(tmp_path)
    seen = []
    monkeypatch.setitem(LAB['main'].__globals__, 'up', lambda args: seen.append(args.btxd) or 0)
    for name in ('btxd', './own/btxd'):
        assert LAB['main'](['up', '--pair', 'btc', '--dir', str(tmp_path / 'lab'), '--btxd', name]) == 0
    assert seen == [str(on_path.resolve()), str(explicit.resolve())]


@pytest.mark.parametrize('pair', ['eth', 'bsc'])
@pytest.mark.parametrize('outcome', ['success', 'reverted', 'missing-status', 'advanced-tip', 'unbalanced',
                                    'direct-transfer'])
def test_balance_report_accounts_for_receipt_status(pair, outcome, tmp_path, capsys):
    cfg = config(pair, tmp_path)
    (tmp_path / 'lab.json').write_text(json.dumps(cfg))
    a, b = '0x' + '11' * 20, '0x' + '22' * 20
    initial = 100 * LAB['PAIRS'][pair]['coin']
    amount = 50_000
    # RPC addresses may use mixed case. A genuine funding or withdrawal targets the HTLC.
    contract = LAB['CONTRACT']
    locked = {'hash': 'lock', 'from': a, 'to': '0x' + contract[2:].upper(), 'value': hex(amount)}
    withdrawal = {'hash': 'withdrawal', 'from': b, 'to': contract, 'value': '0x0'}
    receipts = {
        'lock': {'status': '0x1', 'gasUsed': '0x1', 'effectiveGasPrice': '0x2'},
        'withdrawal': {'status': '0x1', 'gasUsed': '0x1', 'effectiveGasPrice': '0x3'},
    }
    transactions = [locked, withdrawal]
    gas_a = 2
    if outcome in ('reverted', 'missing-status'):
        transactions.append({'hash': 'reverted-lock', 'from': a, 'to': b, 'value': hex(70_000)})
        receipts['reverted-lock'] = {'gasUsed': '0x1', 'effectiveGasPrice': '0x5'}
        if outcome == 'reverted':
            receipts['reverted-lock']['status'] = '0x0'
        gas_a += 5
    balances = {a: initial - amount - gas_a, b: initial + amount - 3,
                LAB['CONTRACT']: 0}
    if outcome == 'unbalanced':
        balances[b] -= 1
    if outcome == 'direct-transfer':
        transactions = [{**locked, 'hash': 'direct-transfer', 'to': b}]
        receipts = {'direct-transfer': receipts['lock']}
        balances[b] = initial + amount
    balance_blocks = []

    class ReceiptRPC:
        def __init__(self, node):
            self.node = node

        def call(self, method, params=None, wallet=None):
            if method == 'getswapwalletinfo':
                assert wallet == 'w'
                assert self.node in (cfg['a'], cfg['b'])
                address = a if self.node == cfg['a'] else b
                return {'foreign_accounts': [{'address': address, 'asset': cfg['cases'][0]['sell_asset']}]}
            assert self.node == cfg['miners']['evm']
            if method == 'eth_blockNumber':
                return '0x1'
            if method == 'eth_getBlockByNumber':
                return {'transactions': transactions if params[0] == '0x1' else []}
            if method == 'eth_getTransactionReceipt':
                return receipts[params[0]]
            if method == 'eth_getBalance':
                account, block = params
                balance_blocks.append(block)
                # A later block contains an unrelated incoming transfer. It is outside the receipt scan.
                later_transfer = 100 if outcome == 'advanced-tip' and block == 'latest' and account == b else 0
                return hex(balances[account] + later_transfer)
            pytest.fail(f'Unexpected lab RPC {method}')

    with patch.object(LAB['live_market'], 'RPC', ReceiptRPC):
        if outcome == 'missing-status':
            with pytest.raises(RuntimeError, match='receipt status'):
                LAB['main'](['balances', '--dir', str(tmp_path)])
            assert capsys.readouterr().out == ''
            return
        if outcome == 'direct-transfer':
            with pytest.raises(RuntimeError, match='Non-HTLC value transfer.*direct-transfer'):
                LAB['main'](['balances', '--dir', str(tmp_path)])
            assert capsys.readouterr().out == ''
            return
        exit_code = LAB['main'](['balances', '--dir', str(tmp_path)])

    report = json.loads(capsys.readouterr().out)
    assert exit_code == (1 if outcome == 'unbalanced' else 0), report
    assert report['value_conserved'] is (outcome != 'unbalanced')
    assert report['block_height'] == 1
    assert balance_blocks == ['0x1'] * 3
    assert report['contract_balance'] == 0
    assert report['a'] == {'locked': amount, 'gas': gas_a, 'received': 0}
    received = amount - 1 if outcome == 'unbalanced' else amount
    assert report['b'] == {'locked': 0, 'gas': 3, 'received': received}


@pytest.mark.skipif(os.name == 'nt', reason='POSIX record locks')
def test_stop_waits_until_the_datadir_lock_is_free(tmp_path):
    import fcntl
    market = load('live_market.py')
    net = tmp_path / 'regtest'
    net.mkdir()
    cookie = net / '.cookie'
    cookie.write_text('user:pass')
    lock = net / '.lock'
    lock.write_bytes(b'')
    # Record locks are per process. The holder has to be another process, as btxd is.
    holder = subprocess.Popen(
        [sys.executable, '-c',
         'import fcntl,os,sys;fd=os.open(sys.argv[1],os.O_RDWR);'
         'fcntl.lockf(fd,fcntl.LOCK_EX);os.write(1,b"1");sys.stdin.buffer.read(1);'
         'fcntl.lockf(fd,fcntl.LOCK_UN)',
         str(lock)],
        stdin=subprocess.PIPE, stdout=subprocess.PIPE)
    try:
        assert holder.stdout.read(1) == b'1'
        if sys.platform.startswith('linux'):
            # On Linux flock and record locks are independent. On macOS they are
            # not: flock fails while another process holds a record lock.
            other = os.open(lock, os.O_RDWR)
            try:
                fcntl.flock(other, fcntl.LOCK_EX | fcntl.LOCK_NB)
                fcntl.flock(other, fcntl.LOCK_UN)
            finally:
                os.close(other)
        probe = os.open(lock, os.O_RDWR)
        try:
            with pytest.raises(OSError):
                fcntl.lockf(probe, fcntl.LOCK_EX | fcntl.LOCK_NB)
        finally:
            os.close(probe)
        node = SimpleNamespace(
            url=urlsplit('http://127.0.0.1:9'),
            cfg={'cookie': str(cookie), 'url': 'http://127.0.0.1:9'},
            call=lambda method: None,
        )
        lab = market['Lab'].__new__(market['Lab'])
        finished = []

        def stop():
            lab.stop_node(node)
            finished.append(True)

        worker = threading.Thread(target=stop)
        worker.start()
        worker.join(0.4)
        assert worker.is_alive()
        holder.stdin.write(b'1')
        holder.stdin.flush()
        worker.join(5)
        assert finished == [True]
        assert not worker.is_alive()
    finally:
        if holder.poll() is None:
            holder.kill()
        holder.wait(timeout=5)
