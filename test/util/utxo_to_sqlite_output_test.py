#!/usr/bin/env python3
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://opensource.org/license/mit/.

"""Exercise the SQLite converter's output contract when it refuses a dump."""

import sqlite3
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path


CONVERTER = Path(__file__).resolve().parents[2] / "contrib/utxo-tools/utxo_to_sqlite.py"


def write_dump(path, version):
    # A version-2 regtest UTXO with one coin: output zero, height one,
    # non-coinbase, one atom, and a one-byte OP_TRUE script.
    metadata = (b"utxo\xff" + version.to_bytes(2, "little") +
                bytes.fromhex("fabfb5da") + bytes(32) + (1).to_bytes(8, "little"))
    path.write_bytes(metadata + bytes.fromhex("11" * 32 + "010002010751"))


def convert(source, destination):
    return subprocess.run([sys.executable, str(CONVERTER), str(source), str(destination)],
                          capture_output=True, text=True, check=False)


class ConverterOutputTest(unittest.TestCase):
    def test_unsupported_version_and_retry(self):
        with tempfile.TemporaryDirectory() as directory:
            source = Path(directory) / "input.dat"
            output = Path(directory) / "out.sqlite"
            write_dump(source, 9)
            refused = convert(source, output)
            self.assertEqual(refused.returncode, 1)
            self.assertIn("unknown UTXO dump version 9", refused.stdout)
            self.assertFalse(output.exists())

            write_dump(source, 2)
            accepted = convert(source, output)
            self.assertEqual(accepted.returncode, 0, accepted.stdout + accepted.stderr)
            con = sqlite3.connect(output)
            try:
                self.assertEqual(con.execute("SELECT * FROM utxos").fetchall(),
                                 [("11" * 32, 0, 1, 0, 1, "51")])
            finally:
                con.close()

    def test_existing_output_is_untouched(self):
        with tempfile.TemporaryDirectory() as directory:
            source = Path(directory) / "input.dat"
            output = Path(directory) / "out.sqlite"
            write_dump(source, 2)
            output.write_bytes(b"previous result")
            result = convert(source, output)
            self.assertEqual(result.returncode, 1)
            self.assertIn("already exists", result.stdout)
            self.assertEqual(output.read_bytes(), b"previous result")


if __name__ == "__main__":
    unittest.main()
