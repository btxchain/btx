#!/usr/bin/env python3
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://opensource.org/license/mit/.

"""Exercise transparent UTXO projection through the offline converter CLI."""

from contextlib import closing
import os
from pathlib import Path
import sqlite3
import subprocess
import sys
import tempfile
import unittest


CONVERTER = Path(__file__).resolve().parents[2] / "contrib/utxo-tools/utxo_to_sqlite.py"
TXID_BYTES = bytes(range(32))
TXID = TXID_BYTES[::-1].hex()
# Two outputs belonging to the same txid. Each has a one-byte script.
COINS = TXID_BYTES + bytes.fromhex("02 00 03 01 07 51 02 03 0b 07 52")
ROWS = [(TXID, 0, 1, 1, 1, "51"), (TXID, 2, 2, 1, 1, "52")]
MARKER = b"shld\xfe"


def header(version, count=2):
    return (b"utxo\xff" + version.to_bytes(2, "little") + bytes.fromhex("fabfb5da")
            + bytes(32) + count.to_bytes(8, "little"))


class TransparentProjectionTest(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.source = Path(self.temp.name) / "snapshot.dat"
        self.output = Path(self.temp.name) / "utxos.sqlite"

    def convert(self, *args):
        return subprocess.run(
            [sys.executable, str(CONVERTER), *args, str(self.source), str(self.output)],
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, timeout=15,
        )

    def assert_rows(self):
        self.assertTrue(self.output.is_file())
        with closing(sqlite3.connect(self.output)) as db:
            self.assertEqual(db.execute("SELECT * FROM utxos ORDER BY vout").fetchall(), ROWS)

    def test_v9_projection_and_existing_output(self):
        # The bytes beyond the section marker are intentionally opaque; the
        # converter promises only the two transparent rows, not a validated dump.
        self.source.write_bytes(header(9) + COINS + MARKER + b"opaque payload")
        result = self.convert("--transparent-only")
        self.assertEqual(result.returncode, 0, result.stdout)
        self.assert_rows()
        before = self.output.read_bytes()
        retry = self.convert("--transparent-only")
        self.assertEqual(retry.returncode, 1, retry.stdout)
        self.assertIn("already exists", retry.stdout)
        self.assertEqual(self.output.read_bytes(), before)

    def test_default_requires_legacy_snapshot(self):
        self.source.write_bytes(header(9) + COINS + MARKER)
        refused = self.convert()
        self.assertEqual(refused.returncode, 1, refused.stdout)
        self.assertIn("version", refused.stdout.lower())
        # The separate v2 comparison starts with a fresh destination.
        self.output = Path(self.temp.name) / "legacy.sqlite"
        self.source.write_bytes(header(2) + COINS)
        result = self.convert()
        self.assertEqual(result.returncode, 0, result.stdout)
        self.assert_rows()

    def test_refused_projection_leaves_no_database(self):
        cases = [
            (header(9) + COINS, "missing BTX shielded section"),
            (header(9) + COINS[:-1], "truncated UTXO"),
            (header(9, count=1) + COINS + MARKER, "coin group size"),
            (header(2) + COINS, "requires BTX dump version 9, got 2"),
            (header(10) + COINS + MARKER, "requires BTX dump version 9, got 10"),
        ]
        for data, diagnostic in cases:
            with self.subTest(diagnostic=diagnostic):
                self.source.write_bytes(data)
                result = self.convert("--transparent-only")
                self.assertEqual(result.returncode, 1, result.stdout)
                self.assertIn(diagnostic, result.stdout)
                self.assertFalse(self.output.exists())

    @unittest.skipUnless(hasattr(os, "mkfifo"), "requires a named pipe")
    def test_fifo_producer_finishes(self):
        data = Path(self.temp.name) / "producer.dat"
        data.write_bytes(header(9) + COINS + MARKER + bytes(2 * 1024 * 1024))
        os.mkfifo(self.source)
        # A reader that closes just past the marker can export the right rows
        # while causing the producer to fail on the rest of the snapshot.
        with subprocess.Popen(
            [sys.executable, "-c",
             "import shutil, sys\n"
             "with open(sys.argv[1], 'rb') as source, open(sys.argv[2], 'wb') as dest:\n"
             "    shutil.copyfileobj(source, dest)",
             str(data), str(self.source)],
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
        ) as writer:
            try:
                result = self.convert("--transparent-only")
                self.assertEqual(result.returncode, 0, result.stdout)
                log, _ = writer.communicate(timeout=15)
                self.assertEqual(writer.returncode, 0, log)
            finally:
                if writer.poll() is None:
                    writer.kill()
                    writer.communicate()
        self.assert_rows()


if __name__ == "__main__":
    unittest.main()
