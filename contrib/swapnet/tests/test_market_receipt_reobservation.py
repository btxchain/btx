import json
import runpy
import subprocess
import sys
from dataclasses import replace
from pathlib import Path

import pytest
from jsonschema import Draft202012Validator

from swapnet.authorization import Principal
from swapnet.canonical import dumps
from swapnet.errors import SwapError
from swapnet.market_application import Application
from test_execution_v2 import A, B, NETWORK, pair


MARKET_CLI = Path(__file__).resolve().parents[1] / 'tools' / 'btx_market.py'


@pytest.fixture
def completed_receipt_app(pair):
    pair.start()
    for _ in range(18):
        pair.step()
    assert pair.state('alice')['stage'] == 'complete'
    store, _, _, coordinator = pair.nodes['alice']
    app = Application(store, NETWORK, coordinator.identity, coordinator.vault, coordinator.drivers,
                      lambda *args: True, clock=pair.time, policy=coordinator.policy)
    return app, coordinator


def test_reobserve_same_receipt_across_verifier_outage(pair, monkeypatch, completed_receipt_app):
    app, coordinator = completed_receipt_app
    owner = Principal('alice', True)
    receipt = app.rpc(owner, 'exportswapreceipt', {'swap_id': pair.sid})
    original = dumps(receipt)
    request = {'receipt': receipt}
    schema = Path(__file__).resolve().parents[1] / 'schemas' / 'rpc-verifyswapreceipt.schema.json'
    validator = Draft202012Validator(json.loads(schema.read_text(encoding='utf-8')))
    assert validator.is_valid(request), 'The signed receipt exported by the application must pass the request schema'
    assert not validator.is_valid({'receipt': original.decode('utf-8')})

    def verify():
        result = app.rpc(owner, 'verifyswapreceipt', request)
        assert dumps(receipt) == original
        assert result['receipt_signature_verified'] and result['bilateral_terms_verified']
        # The drivers observe the contract spends. They do not reconcile a wallet credit.
        assert result['wallet_delivery_verified'] is False
        return result

    def offline(*args):
        raise SwapError('RPC_UNAVAILABLE', 'fixture offline')

    healthy = verify()
    with monkeypatch.context() as control:
        control.setattr(coordinator.drivers[B], 'observe', offline)
        partial = verify()
    assert partial['legs']['a'] == healthy['legs']['a']
    assert partial['legs']['b']['error'] == 'RPC_UNAVAILABLE'
    assert partial['independently_claimed_htlcs'] is False
    recovered = verify()
    assert recovered == healthy

    driver = coordinator.drivers[A]
    observe = driver.observe
    for change in ({'claimed': False}, {'confirmations': 0}, {'canonical': False}):
        def incomplete(*args):
            report = observe(*args)
            return replace(report, observation=replace(report.observation, **change))
        with monkeypatch.context() as control:
            control.setattr(driver, 'observe', incomplete)
            assert verify()['independently_claimed_htlcs'] is False
    assert healthy['independently_claimed_htlcs'] is True


def invoke_market_cli(monkeypatch, capsys, *args):
    monkeypatch.setattr(sys, 'argv', [str(MARKET_CLI), '--cli', 'fixture-btx-cli', '--regtest', *args])
    with pytest.raises(SystemExit) as exit_status:
        runpy.run_path(str(MARKET_CLI), run_name='__main__')
    return exit_status.value.code, capsys.readouterr()


def test_cli_verifies_unchanged_export_file(tmp_path, monkeypatch, capsys, pair, completed_receipt_app):
    app, _ = completed_receipt_app
    owner = Principal('alice', True)
    calls = []

    def dispatch(command, *, input, **_kwargs):
        assert command[:-1] == ['fixture-btx-cli', '-regtest=1', '-stdin']
        method = command[-1]
        params = json.loads(input)
        calls.append((method, params))
        try:
            result = app.rpc(owner, method, params)
        except SwapError as error:
            return subprocess.CompletedProcess(command, 1, '', str(error))
        return subprocess.CompletedProcess(command, 0, json.dumps(result) + '\n', '')

    monkeypatch.setattr(subprocess, 'run', dispatch)
    request = tmp_path / 'export-request.json'
    request.write_text(json.dumps({'swap_id': pair.sid}), encoding='utf-8')
    exported = tmp_path / 'settlement receipt.json'
    status, output = invoke_market_cli(monkeypatch, capsys, 'receipt-export', '--request', str(request),
                                       '--output', str(exported))
    assert status == 0 and not output.err, output.err
    assert calls[-1] == ('exportswapreceipt', {'swap_id': pair.sid})
    original = exported.read_bytes()
    receipt = json.loads(original)
    assert receipt == app.rpc(owner, 'exportswapreceipt', {'swap_id': pair.sid})

    status, output = invoke_market_cli(monkeypatch, capsys, 'receipt-verify', '--request', str(exported))
    assert status == 1 and 'Unexpected or missing named field' in output.err, output.err
    assert calls[-1] == ('verifyswapreceipt', receipt)

    wrapped = tmp_path / 'verify-request.json'
    wrapped.write_text(json.dumps({'receipt': receipt}), encoding='utf-8')
    status, output = invoke_market_cli(monkeypatch, capsys, 'receipt-verify', '--request', str(wrapped))
    assert status == 0 and not output.err, output.err
    wrapped_verdict = json.loads(output.out)
    assert wrapped_verdict['receipt_signature_verified'] and wrapped_verdict['bilateral_terms_verified']
    assert not wrapped_verdict['wallet_delivery_verified']

    status, output = invoke_market_cli(monkeypatch, capsys, 'receipt-verify', '--receipt-file', str(exported))
    assert status == 0 and not output.err, output.err
    assert calls[-1] == ('verifyswapreceipt', {'receipt': receipt})
    assert json.loads(output.out) == wrapped_verdict
    assert exported.read_bytes() == original


def test_cli_receipt_file_refuses_invalid_inputs_before_rpc(tmp_path, monkeypatch, capsys):
    def unexpected_dispatch(*_args, **_kwargs):
        pytest.fail('invalid receipt file must not dispatch RPC')

    monkeypatch.setattr(subprocess, 'run', unexpected_dispatch)
    receipt = tmp_path / 'receipt.json'
    receipt.write_text('{}', encoding='utf-8')
    for args, diagnostic in (
        (('status', '--receipt-file', str(receipt)), 'requires receipt-verify'),
        (('receipt-verify', '--receipt-file', str(receipt), '--request', str(receipt)), 'not allowed with'),
    ):
        status, output = invoke_market_cli(monkeypatch, capsys, *args)
        assert status == 2 and diagnostic in output.err, output.err

    for value, diagnostic in ((b'[]', 'one JSON object'), (b' ' * 65537, 'exceeds 64 KiB')):
        receipt.write_bytes(value)
        status, output = invoke_market_cli(monkeypatch, capsys, 'receipt-verify', '--receipt-file', str(receipt))
        assert status == 2 and diagnostic in output.err, output.err


def test_verify_receipt_rejects_cross_network_quote_and_agreement(pair, completed_receipt_app):
    from swapnet import market_receipts
    app, coordinator = completed_receipt_app
    owner = Principal('alice', True)
    receipt = app.rpc(owner, 'exportswapreceipt', {'swap_id': pair.sid})

    # Re-wrap the legitimately signed quote + bilateral agreement from NETWORK
    # inside a receipt claiming a different target chain, re-signed by exporter.
    other_network = 'ee' * 32
    assert other_network != NETWORK
    forged_body = dict(receipt['body'], network=other_network)
    forged = dict(
        receipt,
        body=forged_body,
        signature=coordinator.identity.sign(market_receipts.message(forged_body)),
    )
    other_app = Application(
        app.store, other_network, coordinator.identity, coordinator.vault,
        coordinator.drivers, lambda *args: True, clock=pair.time, policy=coordinator.policy,
    )
    with pytest.raises(SwapError) as error:
        other_app.rpc(owner, 'verifyswapreceipt', {'receipt': forged})
    assert error.value.code == 'NETWORK'

