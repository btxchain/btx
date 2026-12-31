"""Empty runtime at the configured HTLC address is a missing deployment.

The pinned CREATE2 address is a recommendation. This release does not appoint a
deployer. A native ETH or BNB trade must fail with an operator-readable error
instead of treating empty code as an unrecognized runtime.
"""
from unittest.mock import Mock

import pytest

from swapnet.application import Application
from swapnet.deployment import CONTRACT, RUNTIME_HASH
from swapnet.errors import SwapError
from swapnet.evm import EVMAdapter, keccak256
from swapnet.evm_driver import EVMDriver

GENESIS = "11" * 32
ASSET = "evm:" + GENESIS + ":1:native"
FOREIGN = bytes.fromhex("6080604052") * 4
PRESENT = bytes.fromhex("608060405260005260206000f3")
PRESENT_HASH = keccak256(PRESENT).hex()


class Rpc:
    def __init__(self, code="0x"):
        self.code = code
        self.calls = []

    def __call__(self, method, *params):
        self.calls.append(method)
        if method == "eth_chainId":
            return "0x1"
        if method == "eth_getBlockByNumber":
            return {"hash": "0x" + GENESIS}
        if method == "eth_syncing":
            return False
        if method == "eth_getCode":
            return self.code
        raise AssertionError(method)


def adapter(rpc, runtime_hash=RUNTIME_HASH):
    return EVMAdapter(rpc, GENESIS, 1, CONTRACT, runtime_hash)


def test_empty_code_is_undeployed_not_unrecognized_runtime():
    rpc = Rpc("0x")
    with pytest.raises(SwapError) as error:
        adapter(rpc).check_chain()
    assert error.value.code == "CONTRACT_UNDEPLOYED"
    assert CONTRACT in error.value.message
    assert "no code on this chain" in error.value.message
    assert "does not appoint a deployer" in error.value.message
    assert "CONTRACT_CODE" not in str(error.value)


def test_foreign_runtime_stays_contract_code():
    rpc = Rpc("0x" + FOREIGN.hex())
    with pytest.raises(SwapError) as error:
        adapter(rpc).check_chain()
    assert error.value.code == "CONTRACT_CODE"
    assert keccak256(FOREIGN).hex() != RUNTIME_HASH


def test_listswapassets_reports_the_undeployed_operator_message():
    driver = EVMDriver(ASSET, Rpc("0x"), None, Mock(), CONTRACT, RUNTIME_HASH)
    app = Mock(drivers={ASSET: driver})
    row, = Application.rpc_listswapassets(app, None)["assets"]
    assert row["ready"] is False
    assert row["reason"] == "CONTRACT_UNDEPLOYED"
    assert "does not appoint a deployer" in row["message"]
    assert CONTRACT in row["message"]


def test_present_matching_runtime_is_not_undeployed():
    rpc = Rpc("0x" + PRESENT.hex())
    adapter(rpc, PRESENT_HASH).check_chain()
    assert PRESENT_HASH != RUNTIME_HASH
    assert keccak256(PRESENT).hex() == PRESENT_HASH


def test_listswapassets_present_runtime_is_not_reported_undeployed():
    driver = EVMDriver(ASSET, Rpc("0x" + PRESENT.hex()), None, Mock(), CONTRACT, PRESENT_HASH)
    driver._account = lambda: ("kid", b"\x01" * 32, "0x" + "11" * 20)
    app = Mock(drivers={ASSET: driver})
    row, = Application.rpc_listswapassets(app, None)["assets"]
    assert row["ready"] is True
    assert row["reason"] is None
    assert row.get("reason") != "CONTRACT_UNDEPLOYED"
    assert "message" not in row
