# Distributed under the MIT software license, see the accompanying file LICENSE.
"""Exercise file and stream conversion through the ASMap command."""
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

TOOL = Path(__file__).with_name("asmap-tool.py")
TEXT = b"10.0.0.0/8 AS64512\n"


def convert(mode, *args, data=None):
    return subprocess.run([sys.executable, TOOL, mode, *args], input=data, capture_output=True, timeout=10)


class AsmapToolTest(unittest.TestCase):
    def test_conversion(self):
        encoded = convert("encode", data=TEXT)
        self.assertEqual(encoded.returncode, 0, encoded.stderr)
        self.assertTrue(encoded.stdout)
        decoded = convert("decode", data=encoded.stdout)
        self.assertEqual(decoded.returncode, 0, decoded.stderr)
        self.assertEqual(decoded.stdout, TEXT)
        with tempfile.TemporaryDirectory() as t:
            source, dest = Path(t) / "source", Path(t) / "destination"
            source.write_bytes(TEXT)
            self.assertEqual(convert("encode", source, dest).returncode, 0)
            self.assertEqual(dest.read_bytes(), encoded.stdout)
            self.assertEqual(convert("decode", dest, source).returncode, 0)
            self.assertEqual(source.read_bytes(), TEXT)

    def test_redirected_input_alias(self):
        with tempfile.TemporaryDirectory() as t:
            source = Path(t) / "map.txt"
            source.write_bytes(TEXT)
            with source.open("rb") as stream:
                result = subprocess.run([sys.executable, TOOL, "encode", "-", source], stdin=stream,
                                        capture_output=True, timeout=10)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn(b"same file", result.stderr)
            self.assertEqual(source.read_bytes(), TEXT)

    def test_file_aliases(self):
        for mode in ("encode", "decode"):
            for hardlink in (False, True):
                with self.subTest(mode=mode, hardlink=hardlink), tempfile.TemporaryDirectory() as t:
                    source = Path(t) / "source"
                    original = TEXT if mode == "encode" else convert("encode", data=TEXT).stdout
                    source.write_bytes(original)
                    dest = source
                    if hardlink:
                        dest = Path(t) / "second-name"
                        os.link(source, dest)
                    proc = convert(mode, source, dest)
                    self.assertEqual(source.read_bytes(), original)
                    self.assertNotEqual(proc.returncode, 0)
                    self.assertIn(b"same file", proc.stderr)


if __name__ == "__main__":
    unittest.main()
