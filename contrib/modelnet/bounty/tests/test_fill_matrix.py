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

    def test_external_log_refusal_and_staged_retry(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory) / "checkout"
            suite = root / "contrib/modelnet/bounty/tests"
            suite.mkdir(parents=True)
            for name in ("build-evidence-from-e2e-all.py", "fill-matrix-from-evidence.py", "acceptance-matrix.csv"):
                shutil.copyfile(Path(__file__).with_name(name), suite / name)
            matrix = suite / "acceptance-matrix.csv"
            initial_matrix = matrix.read_bytes()
            episode = root / "episode.json"
            initial_episode = b'{"previous": true}\n'
            log_bytes = b"E2E_ALL PASS\n"

            def produce(log):
                return subprocess.run([sys.executable, str(suite / "build-evidence-from-e2e-all.py"),
                                       str(log), str(episode)], capture_output=True, text=True)

            def reconcile():
                return subprocess.run([sys.executable, str(suite / "fill-matrix-from-evidence.py"),
                                       str(episode)], capture_output=True, text=True)

            for dirname in ("logs", "checkout-sibling"):
                with self.subTest(external=dirname):
                    external = Path(directory) / dirname / "run.log"
                    external.parent.mkdir()
                    external.write_bytes(log_bytes)
                    episode.write_bytes(initial_episode)
                    refused = produce(external)
                    self.assertNotEqual(0, refused.returncode)
                    self.assertIn("Copy the log inside the checkout", refused.stderr)
                    self.assertEqual(initial_episode, episode.read_bytes())
                    self.assertEqual(initial_matrix, matrix.read_bytes())
                    self.assertEqual(log_bytes, external.read_bytes())

            staged = root / "logs" / "run.log"
            staged.parent.mkdir()
            shutil.copyfile(Path(directory) / "logs" / "run.log", staged)
            produced = produce(staged)
            self.assertEqual(0, produced.returncode, produced.stderr)
            rows = json.loads(episode.read_text())["rows"]
            self.assertTrue(rows)
            self.assertEqual({str(staged.relative_to(root))}, {r["evidence_path"] for r in rows})
            self.assertEqual({hashlib.sha256(log_bytes).hexdigest()}, {r["evidence_sha256"] for r in rows})
            accepted = reconcile()
            self.assertEqual(0, accepted.returncode, accepted.stderr)
            with matrix.open(newline="") as source:
                status = {r["test_id"]: r["status"] for r in csv.DictReader(source)}
            self.assertEqual("PASS", status["BOUNTY-RELEASE-008"])
            accepted_matrix = matrix.read_bytes()
            # A stale episode cannot advance the matrix after the log changes or moves.
            staged.write_bytes(b"other log\n")
            changed = reconcile()
            self.assertNotEqual(0, changed.returncode)
            self.assertIn("SHA-256 mismatch", changed.stderr)
            self.assertEqual(accepted_matrix, matrix.read_bytes())
            staged.unlink()
            missing = reconcile()
            self.assertNotEqual(0, missing.returncode)
            self.assertIn("cannot read evidence log", missing.stderr)
            self.assertEqual(accepted_matrix, matrix.read_bytes())


if __name__ == "__main__":
    unittest.main()
