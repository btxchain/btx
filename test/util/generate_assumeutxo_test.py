#!/usr/bin/env python3
"""Unit coverage for contrib/devtools/generate_assumeutxo.py."""

from __future__ import annotations

import importlib.util
import os
import pathlib
import struct
import sys
import tempfile
import unittest
from unittest.mock import patch


ROOT = pathlib.Path(__file__).resolve().parents[2]
SCRIPT_PATH = ROOT / "contrib" / "devtools" / "generate_assumeutxo.py"


def load_module():
    spec = importlib.util.spec_from_file_location("generate_assumeutxo", SCRIPT_PATH)
    assert spec is not None
    assert spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


class GenerateAssumeutxoTest(unittest.TestCase):
    def setUp(self):
        self.module = load_module()

    def test_main_resolves_snapshot_path_before_dump(self):
        with tempfile.TemporaryDirectory() as temp:
            working_directory = pathlib.Path(temp).resolve()
            previous_directory = pathlib.Path.cwd()
            os.chdir(working_directory)
            try:
                output = working_directory / "stage" / "snapshot.dat"

                def dump(**kwargs):
                    self.assertEqual(kwargs["snapshot_path"], output)
                    self.assertTrue(output.parent.is_dir())
                    output.write_bytes(b"utxo\xff" + struct.pack("<H", 9))
                    return {
                        "base_height": 2,
                        "txoutset_hash": "11" * 32,
                        "nchaintx": 3,
                        "base_hash": "22" * 32,
                    }

                with patch.object(self.module, "run_dumptxoutset", side_effect=dump), patch("sys.stdout"):
                    self.assertEqual(
                        self.module.main(["--snapshot", "stage/snapshot.dat", "--snapshot-type", "latest"]),
                        0,
                    )
            finally:
                os.chdir(previous_directory)

    def test_dump_sends_path_as_a_named_argument(self):
        output = pathlib.Path("stage=regtest") / "snapshot.dat"
        for snapshot_type, rollback, mode in (
            ("latest", None, "type=latest"),
            ("rollback", "1", "rollback=1"),
        ):
            with self.subTest(snapshot_type=snapshot_type):
                with patch.object(self.module.subprocess, "check_output", return_value="{}") as run:
                    self.module.run_dumptxoutset("btx-cli", [], output, snapshot_type, rollback)
                run.assert_called_once_with(
                    ["btx-cli", "-rpcclienttimeout=0", "-named", "dumptxoutset", f"path={output}", mode],
                    text=True,
                )

    def test_build_chainparams_entry_formats_cpp_snippet(self):
        shielded_state_pin = "44" * 32
        metadata = self.module.AssumeutxoSnapshot(
            height=50000,
            txoutset_hash="0123456789abcdef" * 4,
            nchaintx=777,
            blockhash="abcdef0123456789" * 4,
            path="/tmp/utxo.dat",
            snapshot_sha256="f0" * 32,
            snapshot_version=9,
            shielded_state_pin=shielded_state_pin,
        )

        snippet = self.module.build_chainparams_entry(metadata, comment="mainnet snapshot")

        self.assertIn(".height = 50'000", snippet)
        self.assertIn(".hash_serialized = AssumeutxoHash{uint256{\"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\"}}", snippet)
        self.assertIn(".m_chain_tx_count = 777", snippet)
        self.assertIn(".blockhash = consteval_ctor(uint256{\"abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789\"})", snippet)
        self.assertIn(f".shielded_state_commitment = uint256{{\"{shielded_state_pin}\"}}", snippet)
        self.assertIn("// mainnet snapshot", snippet)

    def test_build_report_includes_release_asset_hint(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            snapshot_path = pathlib.Path(tmpdir) / "utxo.dat"
            snapshot_path.write_bytes(b"snapshot")
            shielded_state_pin = "44" * 32
            metadata = self.module.AssumeutxoSnapshot(
                height=50000,
                txoutset_hash="11" * 32,
                nchaintx=888,
                blockhash="22" * 32,
                path=str(snapshot_path),
                snapshot_sha256="33" * 32,
                snapshot_version=9,
                shielded_state_pin=shielded_state_pin,
            )

            report = self.module.build_report(
                metadata,
                chain="main",
                cli_path="/opt/btx/bin/btx-cli",
                rpc_args=["-rpcconnect=127.0.0.1", "-rpcport=19334"],
                snapshot_type="rollback",
                asset_url="https://node.btxchain.org/releases/utxo.dat",
            )

            self.assertEqual(report["chain"], "main")
            self.assertEqual(report["snapshot"]["height"], 50000)
            self.assertEqual(report["snapshot"]["sha256"], "33" * 32)
            self.assertEqual(report["snapshot"]["file_version"], 9)
            self.assertEqual(report["snapshot"]["shielded_state_pin"], shielded_state_pin)
            self.assertIn("m_assumeutxo_data", report["chainparams_snippet"])
            self.assertIn("snapshot v9", report["chainparams_snippet"])
            self.assertIn(".shielded_state_commitment", report["chainparams_snippet"])
            self.assertEqual(report["asset"]["url"], "https://node.btxchain.org/releases/utxo.dat")
            self.assertEqual(report["asset"]["sha256"], "33" * 32)
            self.assertEqual(report["release_asset_manifest"]["snapshot_file_version"], 9)
            self.assertEqual(report["release_asset_manifest"]["shielded_state_pin"], shielded_state_pin)

    def test_build_report_rejects_shielded_snapshot_before_v9(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            snapshot_path = pathlib.Path(tmpdir) / "utxo.dat"
            snapshot_path.write_bytes(b"snapshot")
            metadata = self.module.AssumeutxoSnapshot(
                height=50000,
                txoutset_hash="11" * 32,
                nchaintx=888,
                blockhash="22" * 32,
                path=str(snapshot_path),
                snapshot_sha256="33" * 32,
                snapshot_version=8,
                shielded_state_pin="44" * 32,
            )

            with self.assertRaisesRegex(ValueError, "unshield velocity state"):
                self.module.build_report(
                    metadata,
                    chain="main",
                    cli_path="/opt/btx/bin/btx-cli",
                    rpc_args=[],
                    snapshot_type="latest",
                    asset_url=None,
                )

    def test_parse_snapshot_metadata_preserves_rpc_shielded_state_pin(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            snapshot_path = pathlib.Path(tmpdir) / "utxo.dat"
            snapshot_path.write_bytes(b"utxo\xff" + struct.pack("<H", 8) + b"rest")
            shielded_state_pin = "44" * 32

            metadata = self.module.parse_snapshot_metadata(
                {
                    "base_height": 50000,
                    "txoutset_hash": "11" * 32,
                    "nchaintx": 888,
                    "base_hash": "22" * 32,
                    "shielded_state_pin": shielded_state_pin,
                },
                snapshot_path,
            )

            self.assertEqual(metadata.snapshot_version, 8)
            self.assertEqual(metadata.shielded_state_pin, shielded_state_pin)

    def test_read_snapshot_file_version_reads_header(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            snapshot_path = pathlib.Path(tmpdir) / "utxo.dat"
            snapshot_path.write_bytes(b"utxo\xff" + struct.pack("<H", 7) + b"rest")

            self.assertEqual(self.module.read_snapshot_file_version(snapshot_path), 7)

    def test_read_snapshot_file_version_rejects_invalid_magic(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            snapshot_path = pathlib.Path(tmpdir) / "utxo.dat"
            snapshot_path.write_bytes(b"bad!!" + struct.pack("<H", 7))

            with self.assertRaises(ValueError):
                self.module.read_snapshot_file_version(snapshot_path)


if __name__ == "__main__":
    unittest.main()
