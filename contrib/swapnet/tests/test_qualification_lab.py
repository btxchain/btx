"""The lab builder writes a lab.json the live market runner accepts, for every pair it offers.
No node is started here; qualification/lab.py up does that."""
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
