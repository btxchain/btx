#!/usr/bin/env python3
"""Exercise stock Git checkout against a disposable ModelNet local remote."""
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

HELPER_DIR = Path(__file__).resolve().parent


class ModelNetGitCloneTest(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory(prefix="modelnet-clone-")
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.source = self.root / "source"
        self.url = "btx://local/" + str(self.root / "remote")
        self.env = dict(os.environ, PATH=str(HELPER_DIR) + os.pathsep + os.environ["PATH"],
                        GIT_CONFIG_GLOBAL=os.devnull, GIT_CONFIG_NOSYSTEM="1",
                        GIT_TERMINAL_PROMPT="0", GIT_DEFAULT_HASH="sha1")
        self.git("init", "-q", "-b", "fixture-source", str(self.source))
        (self.source / "README").write_text("model checkout fixture\n", encoding="utf-8")
        self.git("-C", str(self.source), "add", "README")
        self.git("-C", str(self.source), "commit", "-q", "-m", "fixture")

    def git(self, *args):
        command = ["git", "-c", "protocol.btx.allow=always", "-c", "core.hooksPath=/dev/null",
                   "-c", "init.defaultBranch=main",
                   "-c", "user.name=Fixture", "-c", "user.email=fixture@example.invalid", *args]
        result = subprocess.run(command, cwd=self.root, env=self.env,
                                capture_output=True, text=True, timeout=10)
        self.assertEqual(result.returncode, 0, result.stderr)
        return result

    def push(self, ref):
        self.git("-C", str(self.source), "push", self.url, "HEAD:" + ref)

    def clone(self, *args):
        return self.git("clone", *args, self.url, str(self.root / "clone"))

    def assert_checkout(self, expected, clone):
        checkout = self.root / "clone"
        self.assertTrue((checkout / "README").is_file(), clone.stderr.strip())
        self.assertEqual((checkout / "README").read_text(encoding="utf-8"), "model checkout fixture\n")
        self.assertEqual(self.git("-C", str(checkout), "symbolic-ref", "HEAD").stdout.strip(),
                         "refs/heads/" + expected)

    def test_plain_clone_checks_out_only_custom_branch(self):
        self.push("refs/heads/models")
        self.assert_checkout("models", self.clone())

    def test_single_custom_branch_still_defaults_when_a_tag_exists(self):
        self.push("refs/heads/models")
        self.push("refs/tags/version")
        self.assert_checkout("models", self.clone())

    def test_explicit_branch_recovers_a_single_custom_checkout(self):
        self.push("refs/heads/models")
        self.assert_checkout("models", self.clone("--branch", "models"))

    def test_master_without_main_remains_preferred(self):
        self.push("refs/heads/models")
        self.push("refs/heads/master")
        self.assert_checkout("master", self.clone())

    def test_main_remains_the_preferred_branch(self):
        self.push("refs/heads/models")
        self.push("refs/heads/master")
        self.push("refs/heads/main")
        self.assert_checkout("main", self.clone())

    def test_multiple_custom_branches_keep_explicit_checkout(self):
        self.push("refs/heads/models")
        self.push("refs/heads/benchmarks")
        head = self.git("ls-remote", "--symref", self.url, "HEAD")
        self.assertNotIn("ref:", head.stdout)
        self.assert_checkout("benchmarks", self.clone("--branch", "benchmarks"))


if __name__ == "__main__":
    unittest.main()
