"""The native build's source-freezing step must be locale independent."""

import os
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest


SWAPNET = Path(__file__).resolve().parents[1]


class GenerateEmbeddedTest(unittest.TestCase):
    def test_source_bundle_is_independent_of_python_utf8_mode(self):
        with TemporaryDirectory() as temporary:
            headers = []
            for utf8 in ("1", "0"):
                header = Path(temporary) / f"utf8-{utf8}.h"
                env = dict(os.environ, LC_ALL="C", PYTHONCOERCECLOCALE="0", PYTHONUTF8=utf8)
                command = [
                    sys.executable, str(SWAPNET / "generate_embedded.py"),
                    str(SWAPNET / "swapnet"), str(header),
                ]
                result = subprocess.run(command, env=env, capture_output=True, timeout=15)
                self.assertEqual(result.returncode, 0, result.stderr.decode("utf-8", errors="replace"))
                headers.append(header.read_bytes())
            self.assertIn(b"swapnet.evm_driver", headers[0])
            self.assertEqual(headers[1], headers[0])


if __name__ == "__main__":
    unittest.main()
