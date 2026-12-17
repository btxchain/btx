# Copyright (c) 2026 The BTX developers. Distributed under the MIT license.
"""Detect contract drift against actual native registries, not proposed APIs."""
import hashlib
import json
from pathlib import Path
import re
import sys
import unittest

ROOT = Path(__file__).resolve().parents[3]
CONTRACTS = ROOT / "contrib/computenet/contracts/native/v1"
sys.path.insert(0, str(ROOT / "contrib/computenet/sdk"))
from computenet import Method


class ContractDriftTests(unittest.TestCase):
    def test_native_kinds_fields_and_examples_match(self):
        source = (ROOT / "src/computenet/protocol.cpp").read_text()
        fields = {name: re.findall(r'"([a-z_]+)"', body) for name, body in re.findall(r'\{Kind::(\w+),\s*\{([^}]*)\}\}', source)}
        names = dict(re.findall(r'K\((\w+),"([a-z_]+)"\)', source))
        catalog = json.loads((CONTRACTS / "record_catalog.json").read_text())
        self.assertEqual(catalog["source_sha256"], hashlib.sha256(source.encode()).hexdigest())
        self.assertEqual({r["kind"] for r in catalog["records"]}, set(names.values()))
        for record in catalog["records"]:
            native = next(key for key, value in names.items() if value == record["kind"])
            schema = json.loads((CONTRACTS / record["schema"]).read_text())
            example = json.loads((CONTRACTS / record["example"]).read_text())
            self.assertEqual(set(schema["required"]), set(fields[native]))
            self.assertEqual(set(schema["properties"]), set(fields[native]))
            self.assertEqual(set(example), set(fields[native]))
            self.assertFalse(schema["additionalProperties"])
            self.assertTrue(all(isinstance(value, str) for value in example.values()))
            self.assertNotIn("signature", example)

    def test_sdk_and_contract_rpc_methods_are_registered_native_methods(self):
        source = (ROOT / "src/rpc/computenet.cpp").read_text()
        actual = set(re.findall(r'^COMPUTENET_RPC\((\w+),', source, re.M))
        catalog = json.loads((CONTRACTS / "rpc_catalog.json").read_text())
        self.assertEqual(catalog["native_registration_sha256"], hashlib.sha256(source.encode()).hexdigest())
        self.assertEqual(actual, {method.value for method in Method})
        self.assertEqual(actual, {method["method"] for method in catalog["methods"]})
        self.assertFalse(any("wallet" in method or "sendto" in method for method in actual))
        for method in catalog["methods"]:
            schema = json.loads((CONTRACTS / method["request_schema"]).read_text())
            self.assertEqual(schema["type"], "object")
            self.assertFalse(schema["additionalProperties"])
            self.assertFalse(method["automatic_retry"])

    def test_error_catalog_is_native_enum(self):
        source = (ROOT / "src/computenet/protocol.cpp").read_text()
        actual = set(re.findall(r'E\(\w+,"([A-Z_]+)"\)', source))
        documented = json.loads((CONTRACTS / "errors.json").read_text())
        self.assertEqual(actual, {row["code"] for row in documented["errors"]})


if __name__ == "__main__":
    unittest.main()
