"""Exercise the native qualification driver's choices using controlled node replies."""
import hashlib
import json
from pathlib import Path
import runpy
import sys
import tempfile
import unittest
from unittest.mock import Mock, patch

RUNNER = Path(__file__).resolve().parents[1] / "qualification" / "live_market.py"
with patch.object(sys, "path", sys.path.copy()):
    Lab = runpy.run_path(str(RUNNER))["Lab"]


class QualificationTest(unittest.TestCase):
    def observe_quote(self, include_target):
        lab = object.__new__(Lab)
        lab.maker = Mock()
        lab.record = Mock()
        lab.step = Mock()
        maker, taker = Mock(), Mock()
        target = {"signature": "fixture-signature", "body": {"provider": "maker-b", "offer_id": "4" * 64, "sequence": 2,
                           "sell_asset": "sell", "buy_asset": "buy", "withdrawn": False}}
        other = {"signature": "other", "body": dict(target["body"], provider="maker-a")}
        stale = {"signature": "old", "body": dict(target["body"], sequence=1)}
        maker.market.return_value = {"offer": target}
        requests = []

        def market(method, body):
            if method == "listswappublicoffers":
                if not body.get("after"):
                    return {"offers": [other, stale], "next_cursor": "page-one"}
                return {"offers": [target] if include_target else [], "next_cursor": None}
            if method == "requestpublicswapquote":
                requests.append(body)
                return {"request_id": "request"}
            if method == "getswapquotes":
                return {"quotes": [{"id": "quote"}]}
            self.fail(method)

        def bounded_poll(read, timeout, step):
            for _ in range(4):
                result = read()
                if result:
                    return result
                step()
            raise TimeoutError("intended offer unavailable")

        taker.market.side_effect = market
        case = {"sell_asset": "sell", "buy_asset": "buy", "sell_atoms": "100"}
        with patch.dict(Lab.quote.__globals__, wait=bounded_poll):
            try:
                quote = lab.quote(taker, maker, case, True)
            except TimeoutError:
                quote = None
        return requests, quote, lab.step.call_count

    def test_exact_published_offer_on_later_page(self):
        requests, quote, mining_steps = self.observe_quote(True)
        self.assertEqual(requests, [{"provider": "maker-b", "offer_id": "4" * 64, "tier": 0}])
        self.assertEqual(quote, {"id": "quote"})
        self.assertEqual(mining_steps, 0)

    def test_absent_published_offer_sends_no_request(self):
        requests, quote, _ = self.observe_quote(False)
        self.assertEqual(requests, [])
        self.assertIsNone(quote)

    def exercise_preflight(self, invalid=None):
        calls = []
        with tempfile.TemporaryDirectory() as temp:
            output = Path(temp)
            binary = output / "fixture.bin"
            binary.write_bytes(b"fixture")
            cfg = {"cases": [{"name": "settle"}], "candidate_build": {"btxd": str(binary), "sha256": hashlib.sha256(b"fixture").hexdigest(),
                                        "source_manifest_sha256": "fixture", "build_receipt": str(binary)},
                   "a": {"url": "http://localhost:1", "wallet": "a"},
                   "b": {"url": "http://localhost:2", "wallet": "b"},
                   "miners": {"evm": {"url": "http://localhost:3"}}}
            lab = Lab(cfg, output)

            def reply(name, method, params=None, wallet=None):
                calls.append((name, method))
                if method == "getblockchaininfo":
                    return {"chain": "main" if invalid == name else "regtest"}
                if method == "getswapnetworkinfo":
                    return {"automatic_spend_atoms": "0"}
                if method == "eth_chainId":
                    return "0x1" if invalid == name else "0x7a69"
                if method == "web3_clientVersion":
                    # Asked only for a chain other than 31337; a public client is refused.
                    return "Geth/v1.16.7-stable/linux-amd64/go1.24"
                if method == "setswapmode":
                    self.assertEqual(params, [{"mode": "maker"}])
                    return {"mode": "maker"}
                self.fail(method)

            for name, node in (("a", lab.a), ("b", lab.b), ("evm", lab.miners["evm"])):
                node.call = Mock(side_effect=lambda *args, name=name: reply(name, *args))
            if invalid:
                with self.assertRaisesRegex(RuntimeError, "non-regtest BTX|non-local EVM"):
                    lab.preflight()
            else:
                lab.preflight()
                self.assertEqual(json.loads((output / "events.json").read_text())[-1]["event"], "preflight_passed")
        return calls

    def test_rejected_participant_or_miner_preserves_modes(self):
        for invalid in ("b", "evm"):
            with self.subTest(invalid=invalid):
                calls = self.exercise_preflight(invalid)
                self.assertFalse(any(method == "setswapmode" for _, method in calls), calls)

    def test_healthy_preflight_validates_before_enabling_each_maker_once(self):
        calls = self.exercise_preflight()
        expected = [("a", "setswapmode"), ("b", "setswapmode")]
        self.assertEqual([c for c in calls if c[1] == "setswapmode"], expected)
        self.assertLess(calls.index(("evm", "eth_chainId")), calls.index(expected[0]), calls)


if __name__ == "__main__":
    unittest.main()
