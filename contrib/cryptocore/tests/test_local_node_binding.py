import json
import os
import sys
import tempfile
import unittest
from pathlib import Path

from btx_cryptocore.custody import LOCAL_METHODS, CustodyError, LocalNode


class LocalNodeBindingTests(unittest.TestCase):
    """Actual bounded subprocess/argv checks; the node response is a fixture."""
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="btx-node-binding-", dir=Path.home())
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.response = self.root / "response.json"
        self.identity = {"version": 1, "node_id": "1" * 64, "process_instance_id": "2" * 64,
                         "network": "regtest", "wallet_restriction": "watch", "rpc_methods": sorted(LOCAL_METHODS)}
        self.response.write_text(json.dumps(self.identity))
        self.script = self.root / "fixture-cli"
        self.script.write_text("#!" + sys.executable + "\nimport json,sys\n"
                               "assert '-rpcconnect=127.0.0.1' in sys.argv\n"
                               "assert '-rpcport=18443' in sys.argv\n"
                               "assert '-rpcwallet=watch' in sys.argv\n"
                               "assert sys.argv[-1]=='getcustodyidentity'\n"
                               "sys.stdin.read()\n"
                               "sys.stdout.write(open(" + repr(str(self.response)) + ").read())\n")
        self.script.chmod(0o700)
        self.config = self.root / "node.conf"
        self.config.write_text("rpcconnect=203.0.113.1\nrpcport=1\n")
        self.config.chmod(0o600)

    def node(self):
        return LocalNode(str(self.script), str(self.config), "watch", rpc_port=18443, expected_node_id="1" * 64)

    def test_explicit_endpoint_overrides_configuration_and_identity_is_pinned(self):
        node = self.node()
        self.assertEqual(node.endpoint_identity, ("127.0.0.1", 18443))
        self.assertEqual(node.custody_identity()["node_id"], "1" * 64)
        self.identity["node_id"] = "3" * 64
        self.response.write_text(json.dumps(self.identity))
        with self.assertRaisesRegex(CustodyError, "IDENTITY_MISMATCH"):
            node.custody_identity()

    def test_overprivileged_rpc_account_and_wrong_wallet_rejected(self):
        for change in ({"rpc_methods": sorted(LOCAL_METHODS) + ["sendrawtransaction"]},
                       {"rpc_methods": sorted(LOCAL_METHODS - {"getwalletinfo"})},
                       {"wallet_restriction": ""}, {"wallet_restriction": "different"}):
            with self.subTest(change=change):
                self.response.write_text(json.dumps({**self.identity, **change}))
                with self.assertRaisesRegex(CustodyError, "LEAST_PRIVILEGE"):
                    self.node().custody_identity()

    def test_node_credentials_cannot_be_readable_by_gateway_group(self):
        self.config.chmod(0o640)
        with self.assertRaisesRegex(CustodyError, "MUST_BE_PRIVATE"):
            self.node()

    def test_subprocess_allowlist_has_no_broadcast(self):
        with self.assertRaisesRegex(CustodyError, "NOT_ALLOWED"):
            self.node().call("sendrawtransaction", "deadbeef")


if __name__ == "__main__":
    unittest.main()
