# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Check bootstrap export completion using two synthetic block records."""

import calendar
import hashlib
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import unittest


def record(nonce, timestamp=0):
    header = bytes(68) + struct.pack("<III", timestamp, 0, nonce)
    payload = header + b"payload"
    digest = hashlib.sha256(hashlib.sha256(header).digest()).digest()[::-1].hex()
    return digest, bytes.fromhex("fabfb5da") + struct.pack("<I", len(payload)) + payload


class LinearizeDataTest(unittest.TestCase):
    def test_directory_export_refuses_to_mix_generations(self):
        with tempfile.TemporaryDirectory() as tmp:
            work = Path(tmp)
            destination = work / "export"
            destination.mkdir()
            notes = destination / "notes.txt"
            notes.write_text("keep these operator notes", encoding="ascii")
            blocks = [record(nonce) for nonce in range(1, 4)]
            (work / "blk00000.dat").write_bytes(b"".join(data for _, data in blocks))
            hashes = work / "hashes"
            hashes.write_text("".join(f"{digest}\n" for digest, _ in blocks), encoding="ascii")
            (work / "export.cfg").write_text(
                f"genesis={blocks[0][0]}\nnetmagic=fabfb5da\nblock_header_sz=80\n"
                f"input={work}\nhashlist=hashes\noutput={destination}\n"
                f"max_out_sz={len(blocks[0][1]) + len(blocks[1][1])}\n",
                encoding="ascii",
            )
            script = Path(__file__).resolve().with_name("linearize-data.py")
            command = [sys.executable, script, "export.cfg"]
            original = subprocess.run(command, cwd=work, capture_output=True, text=True, timeout=5)
            self.assertEqual(original.returncode, 0, original.stderr)
            self.assertIn("Done (3 blocks written)", original.stdout)
            first_file = destination / "blk00000.dat"
            tail_file = destination / "blk00001.dat"
            first_generation = {first_file: blocks[0][1] + blocks[1][1], tail_file: blocks[2][1]}
            self.assertEqual({path: path.read_bytes() for path in first_generation}, first_generation)

            hashes.write_text(f"{blocks[0][0]}\n", encoding="ascii")
            retry = subprocess.run(command, cwd=work, capture_output=True, text=True, timeout=5)
            after_retry = {path: path.read_bytes() for path in first_generation}
            print(f"Shorter export: exit={retry.returncode}, "
                  f"prior files preserved={after_retry == first_generation}, "
                  f"old tail remains={tail_file in after_retry}", flush=True)
            self.assertEqual(retry.returncode, 1, retry.stdout + retry.stderr)
            self.assertIn("already contains numbered block files", retry.stderr)
            self.assertNotIn("Done", retry.stdout)
            self.assertEqual(after_retry, first_generation)
            self.assertEqual(notes.read_text(encoding="ascii"), "keep these operator notes")

    def test_complete_and_incomplete_exports(self):
        first_hash, first = record(1)
        second_hash, second = record(2)
        incomplete = "Incomplete block data at height 1"
        cases = [
            ("complete", [first + second], first_hash, "", first + second),
            ("out of order", [second + first], first_hash, "", first + second),
            ("missing tail", [first], first_hash, "missing file", first),
            ("truncated tail", [first + second[:-1]], first_hash, incomplete, first),
            ("truncated cached block", [second[:-1], first], first_hash, incomplete, first),
            ("wrong genesis", [first + second], "0" * 64, "Genesis block not found in hashlist", None),
        ]
        for name, files, genesis, error, expected_output in cases:
            with self.subTest(name=name), tempfile.TemporaryDirectory() as tmp:
                work = Path(tmp)
                for index, source in enumerate(files):
                    (work / f"blk{index:05d}.dat").write_bytes(source)
                (work / "hashes").write_text(f"{first_hash}\n{second_hash}\n", encoding="ascii")
                (work / "export.cfg").write_text(
                    f"genesis={genesis}\nnetmagic=fabfb5da\nblock_header_sz=80\ninput={work}\nhashlist=hashes\noutput_file=bootstrap.dat\n",
                    encoding="ascii",
                )
                script = Path(__file__).resolve().with_name("linearize-data.py")
                run = subprocess.run([sys.executable, script, "export.cfg"], cwd=work, capture_output=True, text=True, timeout=5)
                self.assertEqual(run.returncode, 1 if error else 0, run.stderr)
                if error == "missing file":
                    self.assertTrue(run.stderr.startswith(f"Cannot open {work / 'blk00001.dat'} after 1 of 2 blocks: "), run.stderr)
                    self.assertEqual(len(run.stderr.splitlines()), 1, run.stderr)
                else:
                    self.assertEqual(run.stderr.strip(), error)
                self.assertNotIn("Traceback", run.stderr)
                output = work / "bootstrap.dat"
                if expected_output is None:
                    self.assertFalse(output.exists())
                else:
                    self.assertEqual(output.read_bytes(), expected_output)


    def test_monthly_split_preserves_single_file(self):
        january = calendar.timegm((2026, 1, 15, 12, 0, 0))
        february = calendar.timegm((2026, 2, 15, 12, 0, 0))
        first_hash, first = record(1, january)
        second_hash, second = record(2, february)
        cases = (
            ("plain single file", "output_file=bootstrap.dat\nmax_out_sz=110", False),
            ("monthly option with single file", "output_file=bootstrap.dat\nsplit_timestamp=1", False),
            ("monthly directory", "output=export\nsplit_timestamp=1", True),
            ("size-limited directory", "output=export\nmax_out_sz=110", True),
        )
        for name, output_options, directory_mode in cases:
            with self.subTest(name=name), tempfile.TemporaryDirectory() as tmp:
                work = Path(tmp)
                (work / "blk00000.dat").write_bytes(first + second)
                (work / "hashes").write_text(f"{first_hash}\n{second_hash}\n", encoding="ascii")
                (work / "export").mkdir()
                (work / "export.cfg").write_text(
                    f"genesis={first_hash}\nnetmagic=fabfb5da\nblock_header_sz=80\n"
                    f"input={work}\nhashlist=hashes\n{output_options}\n", encoding="ascii",
                )
                script = Path(__file__).resolve().with_name("linearize-data.py")
                run = subprocess.run(
                    [sys.executable, script, "export.cfg"],
                    cwd=work, capture_output=True, text=True, timeout=5,
                )
                self.assertEqual(run.returncode, 0, run.stderr)
                self.assertEqual(run.stdout.splitlines()[-1], "Done (2 blocks written)")
                self.assertEqual(run.stderr, "")
                if directory_mode:
                    files = sorted((work / "export").iterdir())
                    self.assertEqual([path.name for path in files], ["blk00000.dat", "blk00001.dat"])
                    expected = [first, second]
                else:
                    files = [work / "bootstrap.dat"]
                    expected = [first + second]
                actual = [path.read_bytes() for path in files]
                print(f"{name}: exit={run.returncode}; {run.stdout.splitlines()[-1]}; "
                      f"bytes={[len(data) for data in actual]}; "
                      f"january_present={any(first in data for data in actual)}; "
                      f"february_present={any(second in data for data in actual)}")
                self.assertEqual(actual, expected)


if __name__ == "__main__":
    unittest.main()
