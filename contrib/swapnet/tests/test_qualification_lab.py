"""The lab builder writes a lab.json the live market runner accepts, for every pair it offers.
No node is started here; qualification/lab.py up does that."""
import json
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

@pytest.mark.parametrize('pair', ['eth', 'bsc'])
@pytest.mark.parametrize('outcome', ['success', 'reverted', 'missing-status'])
def test_balance_report_accounts_for_receipt_status(pair, outcome, tmp_path, capsys):
    cfg = config(pair, tmp_path)
    (tmp_path / 'lab.json').write_text(json.dumps(cfg))
    a, b = '0x' + '11' * 20, '0x' + '22' * 20
    initial = 100 * LAB['PAIRS'][pair]['coin']
    amount = 50_000
    locked = {'hash': 'lock', 'from': a, 'value': hex(amount)}
    withdrawal = {'hash': 'withdrawal', 'from': b, 'value': '0x0'}
    receipts = {
        'lock': {'status': '0x1', 'gasUsed': '0x1', 'effectiveGasPrice': '0x2'},
        'withdrawal': {'status': '0x1', 'gasUsed': '0x1', 'effectiveGasPrice': '0x3'},
    }
    transactions = [locked, withdrawal]
    gas_a = 2
    if outcome != 'success':
        transactions.append({'hash': 'reverted-lock', 'from': a, 'value': hex(70_000)})
        receipts['reverted-lock'] = {'gasUsed': '0x1', 'effectiveGasPrice': '0x5'}
        if outcome == 'reverted':
            receipts['reverted-lock']['status'] = '0x0'
        gas_a += 5
    balances = {a: initial - amount - gas_a, b: initial + amount - 3,
                LAB['CONTRACT']: 0}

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
                return hex(balances[params[0]])
            pytest.fail(f'Unexpected lab RPC {method}')

    with patch.object(LAB['live_market'], 'RPC', ReceiptRPC):
        if outcome == 'missing-status':
            with pytest.raises(RuntimeError, match='receipt status'):
                LAB['main'](['balances', '--dir', str(tmp_path)])
            assert capsys.readouterr().out == ''
            return
        assert LAB['main'](['balances', '--dir', str(tmp_path)]) == 0

    report = json.loads(capsys.readouterr().out)
    assert report['value_conserved'] is True
    assert report['contract_balance'] == 0
    assert report['a'] == {'locked': amount, 'gas': gas_a, 'received': 0}
    assert report['b'] == {'locked': 0, 'gas': 3, 'received': amount}
