"""The EVM funding lookup reads Locked logs in CLAIM_LOG_RANGE windows.

A node that serves the claim scan, whose windows are CLAIM_LOG_RANGE blocks with
both ends included, must also serve the funding lookup. The windows walk back
from the tip without a gap and without reading a block twice.
"""
from swapnet.evm_driver import CLAIM_LOG_RANGE
from swapnet.funding_scan import find_funding_output
from test_funding_scan_and_capacity import (
    EVM_SID, FUNDING_TX, ScriptedEVM, encode_swap, evm_terms, expected_lock, locked_log)

TIP = 0x10000


class CappedEVM(ScriptedEVM):
    """Refuse a log range longer than the claim scan uses; return the log in its block."""

    def __init__(self, view, log, at):
        super().__init__(view, [log])
        self.at = at
        self.windows = []

    def rpc(self, method, *args):
        if method != "eth_getLogs":
            return super().rpc(method, *args)
        self.calls.append((method, args))
        start, end = int(args[0]["fromBlock"], 16), int(args[0]["toBlock"], 16)
        self.windows.append((start, end))
        if end - start + 1 > CLAIM_LOG_RANGE:
            raise RuntimeError("query exceeds max block range")
        return self.logs if start <= self.at <= end else []


def present(leg):
    return encode_swap(leg.hashlock, "0x" + "00" * 20, leg.refund_key, leg.claim_key, 10000, leg.lock_value, 1)


def test_funding_log_is_found_through_capped_windows():
    leg = evm_terms()
    expected = expected_lock(leg, FUNDING_TX)
    at = TIP - 3 * CLAIM_LOG_RANGE - 7
    driver = CappedEVM(present(leg), locked_log(leg, expected["lock_id"], FUNDING_TX), at)
    assert find_funding_output(driver, leg, EVM_SID) == expected
    assert driver.windows[0][1] == TIP
    assert all(end - start + 1 == CLAIM_LOG_RANGE for start, end in driver.windows)
    assert all(newer[0] == older[1] + 1 for newer, older in zip(driver.windows, driver.windows[1:]))


def test_log_on_a_window_edge_is_read_once():
    leg = evm_terms()
    expected = expected_lock(leg, FUNDING_TX)
    edge = TIP - CLAIM_LOG_RANGE
    driver = CappedEVM(present(leg), locked_log(leg, expected["lock_id"], FUNDING_TX), edge)
    assert find_funding_output(driver, leg, EVM_SID) == expected
    assert [start <= edge <= end for start, end in driver.windows].count(True) == 1


def test_a_short_chain_is_read_down_to_block_zero():
    leg = evm_terms()
    expected = expected_lock(leg, FUNDING_TX)
    tip = 2 * CLAIM_LOG_RANGE

    class ShortEVM(CappedEVM):
        def rpc(self, method, *args):
            if method == "eth_getBlockByNumber":
                self.calls.append((method, args))
                return {"number": hex(tip), "hash": "0x" + "ab" * 32}
            return super().rpc(method, *args)

    driver = ShortEVM(present(leg), locked_log(leg, expected["lock_id"], FUNDING_TX), 0)
    assert find_funding_output(driver, leg, EVM_SID) == expected
    assert driver.windows == [(CLAIM_LOG_RANGE + 1, tip), (1, CLAIM_LOG_RANGE), (0, 0)]
