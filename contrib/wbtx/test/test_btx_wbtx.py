"""Unit tests for btx_wbtx live-tip sync checks and import_watch result validation.

Run with: python3 -m unittest contrib/wbtx/test/test_btx_wbtx.py -v
"""
from __future__ import annotations

import pathlib
import sys
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))
import btx_wbtx  # noqa: E402


class BtxWbtxSafetyTests(unittest.TestCase):
    def _tip_rpc(self, info, height=1000, tip_time=1_800_000_000):
        def rpc(method, *args):
            if method == "getblockchaininfo":
                return info
            if method == "getblockcount":
                return height
            if method == "getblockhash":
                return "ab" * 32
            if method == "getblockheader":
                return {"time": tip_time}
            raise AssertionError(f"unexpected rpc: {method} {args}")
        return rpc

    def test_assert_timeout_ordering_at_tip_rejects_ibd(self):
        rpc = self._tip_rpc({"initialblockdownload": True, "blocks": 1000, "headers": 1000})
        with self.assertRaisesRegex(ValueError, "initial block download|IBD|synced"):
            btx_wbtx.assert_timeout_ordering_at_tip(
                rpc,
                btx_refund_height=1200,
                evm_timeout_unix=1_800_001_000,
                min_block_seconds=60,
                reorg_margin_blocks=10,
                now_unix=1_800_000_000,
            )

    def test_assert_timeout_ordering_at_tip_rejects_stale_headers_gap(self):
        rpc = self._tip_rpc({"initialblockdownload": False, "blocks": 1000, "headers": 1005})
        with self.assertRaisesRegex(ValueError, "behind headers|stale|synced"):
            btx_wbtx.assert_timeout_ordering_at_tip(
                rpc,
                btx_refund_height=1200,
                evm_timeout_unix=1_800_001_000,
                min_block_seconds=60,
                reorg_margin_blocks=10,
                now_unix=1_800_000_000,
            )

    def test_assert_timeout_ordering_at_tip_accepts_synced_tip(self):
        rpc = self._tip_rpc({"initialblockdownload": False, "blocks": 1000, "headers": 1002})
        out = btx_wbtx.assert_timeout_ordering_at_tip(
            rpc,
            btx_refund_height=1200,
            evm_timeout_unix=1_800_001_000,
            min_block_seconds=60,
            reorg_margin_blocks=10,
            now_unix=1_800_000_000,
        )
        self.assertEqual(out, 1_800_012_000)

    def test_import_watch_rejects_failed_or_malformed_result(self):
        for bad_res in [
            [{"success": False, "error": {"message": "invalid descriptor"}}],
            [],
            [{"warnings": ["no success flag"]}],
            None,
        ]:
            with self.subTest(bad_res=bad_res):
                with self.assertRaises(RuntimeError):
                    btx_wbtx.import_watch(lambda method, *args: bad_res, "mr(...)#00000000")

    def test_import_watch_accepts_success_and_forwards_timestamp(self):
        seen = []

        def rpc(method, *args):
            seen.append((method, args))
            return [{"success": True}]

        btx_wbtx.import_watch(rpc, "mr(...)#00000000")
        btx_wbtx.import_watch(rpc, "mr(...)#00000000", timestamp=1_700_000_000)
        self.assertEqual(
            seen,
            [
                ("importdescriptors", ([{"desc": "mr(...)#00000000", "timestamp": "now", "internal": False}],)),
                ("importdescriptors", ([{"desc": "mr(...)#00000000", "timestamp": 1_700_000_000, "internal": False}],)),
            ],
        )

    def _stock_node(self, preimage, depth):
        """A node without -txindex whose claim was confirmed `depth` blocks below the tip."""
        class RpcError(Exception):
            def __init__(self, code, message):
                super().__init__(message)
                self.error = {"code": code, "message": message}

        calls = []

        def rpc(method, *args):
            calls.append(method)
            if method == "getrawtransaction":
                if len(args) == 2:
                    raise RpcError(-5, "No such mempool transaction. Use -txindex or provide a block hash")
                self.assertEqual(args[2], f"block{depth}")
                return {"vin": [{"txinwitness": ["00", preimage.hex()]}]}
            if method == "getbestblockhash":
                return "block0"
            if method == "getblock":
                n = int(args[0][len("block"):])
                block = {"tx": ["claim"] if n == depth else ["other"]}
                if n < 20:
                    block["previousblockhash"] = f"block{n + 1}"
                return block
            raise AssertionError(f"unexpected rpc: {method} {args}")
        return rpc, calls, RpcError

    def test_extract_preimage_finds_confirmed_claim_without_txindex(self):
        preimage = b"\x42" * 32
        want = btx_wbtx.btx_sha256_hex(preimage)
        for depth in (0, 7, 20):
            with self.subTest(depth=depth):
                rpc, _, _ = self._stock_node(preimage, depth)
                self.assertEqual(btx_wbtx.extract_preimage(rpc, "claim", want), preimage)

    def test_extract_preimage_reports_unknown_claim(self):
        rpc, calls, RpcError = self._stock_node(b"\x42" * 32, 7)
        want = "00" * 32
        with self.assertRaises(RpcError):
            btx_wbtx.extract_preimage(rpc, "unknown", want)
        with self.assertRaises(RpcError):
            btx_wbtx.extract_preimage(rpc, "claim", want, max_blocks=7)
        self.assertEqual(calls.count("getblock"), 21 + 7)

    def test_extract_preimage_passes_other_errors_on(self):
        def rpc(method, *args):
            self.assertEqual(method, "getrawtransaction")
            raise ConnectionError("node is down")
        with self.assertRaises(ConnectionError):
            btx_wbtx.extract_preimage(rpc, "claim", "00" * 32)


if __name__ == "__main__":
    unittest.main(verbosity=2)
