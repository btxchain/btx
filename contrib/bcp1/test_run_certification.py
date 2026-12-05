# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Check the operator's final certification verdict with a substitute child."""
import ast
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest


def reporting_cases(source):
    functional = source.parents[1] / "test/functional/feature_bcp1.py"
    rows = next(
        ast.literal_eval(node.value) for node in ast.parse(functional.read_text(encoding="utf-8")).body
        if isinstance(node, ast.Assign) and isinstance(node.targets[0], ast.Name) and node.targets[0].id == "PASS_ROWS"
    )
    return [
        ("complete", rows, 0, 0, "PASSED", ""),
        ("missing", rows[:-1], 0, 1, "FAILED", f"missing PASS rows: {rows[-1]}"),
        ("skipped", (), 77, 77, "SKIPPED", ""),
        ("late error", rows, 5, 1, "FAILED", "feature_bcp1.py exited 5"),
    ]


def simulate(source, emitted, child_status, total):
    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory)
        scripts = root / "contrib/bcp1"
        scripts.mkdir(parents=True)
        shutil.copyfile(source / "run-certification.sh", scripts / "run-certification.sh")
        (scripts / "mock_signer.py").touch()
        config = root / "config.ini"
        config.touch()
        child = root / "test/functional/feature_bcp1.py"
        child.parent.mkdir(parents=True)
        transcript = ["PASS " + row for row in emitted]
        if len(emitted) == total:
            # The functional child also logs a count before teardown.
            transcript.append(f"TestFramework (INFO): {total}/{total} PASS")
        output = "\n".join(transcript)
        child.write_text(f"print({output!r})\nraise SystemExit({child_status})\n", encoding="utf-8")
        # Confine the wrapper's global /tmp cleanup to this fixture. The
        # temporary directory context removes all files when the case exits.
        bin_dir = root / "bin"
        bin_dir.mkdir()
        cleanup = bin_dir / "rm"
        cleanup.write_text("#!/bin/sh\nexit 0\n")
        cleanup.chmod(0o755)
        env = dict(os.environ, BCP1_CONFIGFILE=str(config), TMPDIR=str(root),
                   PATH=str(bin_dir) + os.pathsep + os.environ["PATH"])
        return subprocess.run(["bash", scripts / "run-certification.sh"], cwd=root,
                              env=env, capture_output=True, text=True, timeout=10)


class CertificationReportTest(unittest.TestCase):
    def test_final_verdict(self):
        source = Path(__file__).resolve().parent
        cases = reporting_cases(source)
        total = len(cases[0][1])
        for case, emitted, child_status, status, verdict, diagnostic in cases:
            with self.subTest(case=case):
                proc = simulate(source, emitted, child_status, total)
                self.assertEqual(proc.returncode, status, proc)
                lines = proc.stdout.splitlines()
                if verdict == "SKIPPED":
                    self.assertTrue(lines[-1].startswith("BCP/1 certification SKIPPED ("), proc)
                else:
                    self.assertEqual(lines[-1], "BCP/1 certification " + verdict, proc)
                if status == 1:
                    self.assertEqual(lines[-2], f"{len(emitted)}/{total} rows passed", proc)
                    self.assertNotIn(f"{total}/{total} PASS", lines, proc)
                    self.assertIn(diagnostic, proc.stderr)
                else:
                    self.assertEqual(lines[-2], f"{len(emitted)}/{total} PASS", proc)
                    self.assertFalse(proc.stderr, proc)


if __name__ == "__main__":
    unittest.main()
