"""The qualification runner moves every chain at the pace SwapNet plans for it.

One step stands for one BTX block (90 s). Bitcoin mines when that simulated time
crosses 600 s, Litecoin when it crosses 150 s; an EVM chain, planned by block
timestamp, moves its clock by 90 s.
"""
from pathlib import Path
import runpy
import sys
from unittest.mock import Mock, patch

RUNNER = Path(__file__).resolve().parents[1] / 'qualification' / 'live_market.py'


def lab(tmp_path):
    with patch.object(sys, 'path', sys.path.copy()):
        Lab = runpy.run_path(str(RUNNER))['Lab']
    cfg = {'a': {'url': 'http://127.0.0.1:1', 'wallet': 'a'}, 'b': {'url': 'http://127.0.0.1:2', 'wallet': 'b'},
           'miners': {'btx': {'url': 'http://127.0.0.1:3', 'address': 'bx', 'wallet': 'w'},
                      'btc': {'url': 'http://127.0.0.1:4', 'address': 'bc', 'wallet': 'm'},
                      'ltc': {'url': 'http://127.0.0.1:6', 'address': 'lt', 'wallet': 'n'},
                      'evm': {'url': 'http://127.0.0.1:5'}}}
    runner = Lab(cfg, tmp_path)
    for miner in runner.miners.values():
        miner.call = Mock(return_value=None)
    return runner


def test_each_chain_moves_at_its_planned_pace(tmp_path):
    runner = lab(tmp_path)
    for _ in range(20):  # 20 BTX blocks, 1800 s of planned time
        runner.step()
    btx = [c.args for c in runner.miners['btx'].call.call_args_list]
    btc = [c.args for c in runner.miners['btc'].call.call_args_list]
    ltc = [c.args for c in runner.miners['ltc'].call.call_args_list]
    evm = [c.args for c in runner.miners['evm'].call.call_args_list]
    assert btx == [('generatetoaddress', [1, 'bx'], 'w')] * 20
    assert btc == [('generatetoaddress', [1, 'bc'], 'm')] * 3
    assert ltc == [('generatetoaddress', [1, 'lt'], 'n')] * 12
    assert evm == [('evm_increaseTime', [90]), ('evm_mine', [])] * 20
