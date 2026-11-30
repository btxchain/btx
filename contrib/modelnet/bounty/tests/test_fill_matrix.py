"""Exercise the matrix writer with an isolated project layout and real log bytes."""
import csv
import hashlib
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest


class EvidenceMatrixTest(unittest.TestCase):
    def test_log_binding_and_rollback(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            suite = root / "contrib/modelnet/bounty/tests"
            suite.mkdir(parents=True)
            tool = suite / "fill-matrix-from-evidence.py"
            shutil.copyfile(Path(__file__).with_name(tool.name), tool)
            matrix = suite / "acceptance-matrix.csv"
            fields = "test_id status source_sha command environment evidence_path evidence_sha256 executed_at_utc reviewer notes".split()
            with matrix.open("w", newline="") as out:
                writer = csv.DictWriter(out, fieldnames=fields)
                writer.writeheader()
                for name in ("known", "other"):
                    writer.writerow({"test_id": name, "status": "NOT_RUN"})
            prior = matrix.read_bytes()
            log = root / "run.log"
            log.write_bytes(b"observed check\n")
            receipt = {"test_id": "known", "status": "PASS", "evidence_path": "run.log",
                       "evidence_sha256": hashlib.sha256(log.read_bytes()).hexdigest()}
            evidence = root / "evidence.json"
            def run(rows):
                evidence.write_text(json.dumps({"rows": rows}))
                return subprocess.run([sys.executable, str(tool), str(evidence)], capture_output=True, text=True)
            for change in ({"evidence_path":"missing.log"}, {"evidence_sha256":"0"*64}, {"evidence_sha256":""}):
                with self.subTest(change=change):
                    matrix.write_bytes(prior)
                    result = run([receipt, dict(receipt, test_id="other", **change)])
                    self.assertNotEqual(0, result.returncode)
                    self.assertNotIn("Traceback", result.stderr)
                    self.assertIn("other", result.stderr)
                    self.assertEqual(prior, matrix.read_bytes())
            matrix.write_bytes(prior)
            self.assertEqual(0, run([receipt]).returncode)
            with matrix.open() as infile:
                rows = list(csv.DictReader(infile))
            self.assertEqual(["PASS","NOT_RUN"], [r["status"] for r in rows])
            self.assertEqual(receipt["evidence_sha256"], rows[0]["evidence_sha256"])


if __name__ == "__main__":
    unittest.main()
