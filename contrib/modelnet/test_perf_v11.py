"""Verify the reported throughput is based on measured transfer bytes and time."""
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest


class ThroughputTest(unittest.TestCase):
    def test_elapsed_time_source(self):
        with tempfile.TemporaryDirectory() as directory:
            log = Path(directory) / "bench.log"
            def rate(*args):
                result = subprocess.check_output([sys.executable, str(Path(__file__).with_name("perf_v11.py")),
                                                  "--log", str(log), *args], text=True)
                return json.loads(result)["verified_throughput_bps"]
            for n in (1, 120):
                log.write_text("progress\n"*n)
                with self.subTest(lines=n):
                    self.assertEqual(1024.0, rate("--bytes","2048","--seconds","2"))
                    self.assertIsNone(rate("--bytes","2048"))
            log.write_text(json.dumps({"payload_bytes": 2048, "elapsed_s": 2}))
            self.assertEqual(1024.0, rate())
            self.assertEqual(512.0, rate("--seconds","4"))
            log.write_text('progress\nE2E_BENCH_12_3 PASS {"payload_bytes": 2048, "elapsed_s": 2}\n')
            self.assertEqual(1024.0, rate())
            for size, seconds in ((0,2), (2048,0), (True,2), (2048,-1)):
                log.write_text(json.dumps({"payload_bytes":size, "elapsed_s":seconds}))
                self.assertEqual(0.0 if size == 0 else None, rate())
            log.write_text(json.dumps({"payload_bytes":2048}))
            self.assertIsNone(rate())


if __name__ == "__main__":
    unittest.main()
