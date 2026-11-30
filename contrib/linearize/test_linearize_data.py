# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Check bootstrap export completion using two synthetic block records."""

import hashlib
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import unittest


def record(nonce):
    header = bytes(76) + struct.pack("<I", nonce)
    payload = header + b"payload"
    digest = hashlib.sha256(hashlib.sha256(header).digest()).digest()[::-1].hex()
    return digest, bytes.fromhex("fabfb5da") + struct.pack("<I", len(payload)) + payload


class LinearizeDataTest(unittest.TestCase):
    def test_complete_and_incomplete_exports(self):
        first_hash, first = record(1)
        second_hash, second = record(2)
        cases = [
            ("complete", second + first, first_hash, True),
            ("missing tail", first, first_hash, False),
            ("truncated tail", first + second[:-1], first_hash, False),
            ("wrong genesis", first + second, "0" * 64, False),
        ]
        for name, source, genesis, complete in cases:
            with self.subTest(name=name), tempfile.TemporaryDirectory() as tmp:
                work = Path(tmp)
                (work / "blk00000.dat").write_bytes(source)
                (work / "hashes").write_text(f"{first_hash}\n{second_hash}\n", encoding="ascii")
                (work / "export.cfg").write_text(
                    f"genesis={genesis}\nnetmagic=fabfb5da\ninput=.\nhashlist=hashes\noutput_file=bootstrap.dat\n",
                    encoding="ascii",
                )
                script = Path(__file__).resolve().with_name("linearize-data.py")
                run = subprocess.run([sys.executable, script, "export.cfg"], cwd=work, capture_output=True, timeout=5)
                if complete:
                    self.assertEqual(run.returncode, 0, run.stderr)
                    self.assertEqual((work / "bootstrap.dat").read_bytes(), first + second)
                else:
                    self.assertNotEqual(run.returncode, 0)
                    self.assertTrue(run.stderr)


if __name__ == "__main__":
    unittest.main()
