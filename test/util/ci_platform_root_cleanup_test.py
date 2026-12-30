#!/usr/bin/env python3
"""Exercise the platform dispatcher's host scratch cleanup without Docker."""
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import time
import unittest


DISPATCHER = Path(__file__).resolve().parents[2] / "scripts/ci/run_ci_target.sh"
BUILD_BYTES = b"fixture build bytes\n"


class PlatformRootCleanupTest(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        work = Path(temp.name).resolve()
        self.scratch = work / "scratch"
        self.scratch.mkdir()
        repo = work / "fixture checkout"
        self.dispatch = repo / "scripts/ci/run_ci_target.sh"
        self.dispatch.parent.mkdir(parents=True)
        shutil.copyfile(DISPATCHER, self.dispatch)
        env_file = repo / "ci/test/00_setup_env_native_centos.sh"
        env_file.parent.mkdir(parents=True)
        env_file.touch()
        ci = repo / "ci/test_run_all.sh"
        ci.write_text(
            '#!/bin/bash\n'
            'set -eu\n'
            '[ -d "$BASE_ROOT_DIR" ]\n'
            'printf "%s\\n" "$BASE_ROOT_DIR" > "$CI_RECEIPT"\n'
            'printf "new run\\n" > "$BASE_ROOT_DIR/result"\n'
            'exit "$FIXTURE_CI_EXIT"\n'
        )
        ci.chmod(0o755)

        # The subprocess sees only the required system utilities and this
        # recorder as Docker. There is no fallback to the host PATH.
        bin_dir = work / "bin"
        bin_dir.mkdir()
        for program in ("awk", "df", "dirname", "find", "mkdir", "rm", "tr"):
            path = shutil.which(program)
            self.assertIsNotNone(path, f"Test requires {program}")
            (bin_dir / program).symlink_to(path)
        docker = bin_dir / "docker"
        docker.write_text(
            '#!/bin/bash\n'
            'printf "%s\\n" "$*" >> "$DOCKER_RECEIPT"\n'
            '[ "$#" -eq 1 ] && [ "$1" = info ]\n'
        )
        docker.chmod(0o755)
        self.ci_receipt = work / "ci.receipt"
        self.docker_receipt = work / "docker.receipt"
        self.environment = {
            "PATH": str(bin_dir),
            "TMPDIR": str(self.scratch),
            "CI_TMP_MIN_FREE_GB": "0",
            "BTX_LOCAL_RUN_ID": "current-qualification",
            "CI_RECEIPT": str(self.ci_receipt),
            "DOCKER_RECEIPT": str(self.docker_receipt),
        }

    def root_with_marker(self, label, pid, expired):
        root = self.scratch / f"btx-ci-root-platform-native-centos-{label}-0-{pid}"
        marker = root / "ci/scratch/out/result"
        marker.parent.mkdir(parents=True)
        marker.write_bytes(BUILD_BYTES)
        if expired:
            old = time.time() - 3 * 3600
            os.utime(root, (old, old))
        return root, marker

    def dispatch_platform(self, exit_code=0):
        result = subprocess.run(
            ["/bin/bash", str(self.dispatch), "platform-native-centos"],
            env=dict(self.environment, FIXTURE_CI_EXIT=str(exit_code)),
            capture_output=True, text=True, timeout=10,
        )
        self.assertEqual(result.returncode, exit_code, result.stderr)
        self.assertEqual(self.docker_receipt.read_text(), "info\n")
        current = Path(self.ci_receipt.read_text().strip())
        self.assertEqual(current.parent, self.scratch)
        self.assertTrue(current.name.startswith("btx-ci-root-platform-native-centos-current-qualification-0-"))
        self.assertFalse(current.exists(), "the dispatcher must clean its own completed root")
        print(f"fixture CI exit={result.returncode}, own root cleaned={not current.exists()}", flush=True)

    def test_expired_cleanup_keeps_an_active_root(self):
        exited = subprocess.Popen([sys.executable, "-c", "pass"])
        self.assertEqual(exited.wait(timeout=5), 0)
        with subprocess.Popen(
            [sys.executable, "-c", "import sys; sys.stdin.buffer.read()"],
            stdin=subprocess.PIPE,
        ) as owner:
            _, active_marker = self.root_with_marker("live", owner.pid, expired=True)
            expired, _ = self.root_with_marker("exited", exited.pid, expired=True)
            _, fresh_marker = self.root_with_marker("fresh", exited.pid, expired=False)
            self.dispatch_platform()
            self.assertIsNone(owner.poll(), "the old root's owner must still be running")
            self.assertFalse(expired.exists(), "an expired root with an exited owner should be cleaned")
            self.assertEqual(fresh_marker.read_bytes(), BUILD_BYTES)
            active = active_marker.read_bytes() if active_marker.is_file() else None
            print(f"old active marker preserved={active == BUILD_BYTES}, "
                  f"exited root cleaned={not expired.exists()}, fresh root preserved={fresh_marker.is_file()}",
                  flush=True)
            self.assertEqual(active, BUILD_BYTES, "cleanup removed a live platform run's outputs")

    def test_failed_ci_status_and_own_cleanup(self):
        self.dispatch_platform(exit_code=37)


if __name__ == "__main__":
    unittest.main()
