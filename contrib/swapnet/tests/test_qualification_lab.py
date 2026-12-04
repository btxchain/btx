"""The lab builder writes a lab.json the live market runner accepts, for every pair it offers.
No node is started here; qualification/lab.py up does that."""
import os
import runpy
import sys
from decimal import Decimal
from pathlib import Path
from unittest.mock import patch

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
        launches.append(argv)
        raise RuntimeError('reached first BTX launch')

    monkeypatch.setitem(LAB['up'].__globals__, 'run', record_launch)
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


def config(pair, tmp_path, base=30000):
    family = LAB['PAIRS'][pair]['family']
    miners = {'btx': {'address': 'bx', 'wallet': 'w'}}
    if family != 'evm':
        miners[family] = {'address': 'fx', 'wallet': 'miner'}
    return LAB['lab_config'](pair, tmp_path, sys.executable, GENESIS, 'cd' * 32, miners, BUILD, base)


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
