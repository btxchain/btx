#!/usr/bin/env python3
"""Exercise release manpage regeneration through its command-line entry point."""

import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest


SCRIPT = Path(__file__).resolve().parents[2] / "contrib/devtools/gen-manpages.py"
TOOLS = ("btxd", "btx-cli")


class GenManpagesTest(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory(prefix="btx-manpages-test-")
        self.addCleanup(directory.cleanup)
        root = Path(directory.name)
        binary_dir = root / "build" / "bin"
        binary_dir.mkdir(parents=True)
        self.man_dir = root / "doc" / "man"
        self.man_dir.mkdir(parents=True)
        for tool in TOOLS:
            binary = binary_dir / tool
            binary.write_text(
                '#!/bin/sh\nprintf "BTX version v0.34.18\\nCopyright (C) Test fixture\\n"\n',
                encoding="utf-8",
            )
            binary.chmod(0o755)
            (self.man_dir / f"{tool}.1").write_text(f"old {tool}\n", encoding="utf-8")
        (self.man_dir / "unrelated.1").write_text("preserve this page\n", encoding="utf-8")
        help2man = root / "help2man"
        help2man.write_text(
            '#!/bin/sh\nset -eu\n'
            'while [ "$1" != "-o" ]; do shift; done\n'
            'out="$2"\ntool="${3##*/}"\n'
            'if [ "$FIXTURE_FAILED_TOOL" = "$tool" ]; then\n'
            '    printf "fixture help2man failure: %s\\n" "$tool" >&2\n'
            '    exit 1\n'
            'fi\n'
            'if [ "$FIXTURE_NO_PAGE" != "$tool" ]; then\n'
            '    printf "updated %s\\n" "$tool" > "$out"\n'
            'fi\n',
            encoding="utf-8",
        )
        help2man.chmod(0o755)
        self.env = dict(os.environ, TOPDIR=str(root), BUILDDIR=str(binary_dir.parent),
                        MANDIR=str(self.man_dir), HELP2MAN=str(help2man))

    def generate(self, failed_tool="", skip_missing=True, no_page=""):
        argv = [sys.executable, str(SCRIPT)]
        if skip_missing:
            argv.append("--skip-missing-binaries")
        return subprocess.run(
            argv, env=dict(self.env, FIXTURE_FAILED_TOOL=failed_tool, FIXTURE_NO_PAGE=no_page),
            capture_output=True, text=True, timeout=20,
        )

    def read_pages(self):
        return {file.name: file.read_bytes() for file in self.man_dir.glob("*.1")}

    def test_failed_later_page_keeps_the_previous_set_and_allows_retry(self):
        before = self.read_pages()
        failed = self.generate(failed_tool="btx-cli")
        self.assertNotEqual(failed.returncode, 0)
        self.assertIn("fixture help2man failure: btx-cli", failed.stderr)
        self.assertEqual(self.read_pages(), before)
        self.assertEqual(len(list(self.man_dir.iterdir())), len(before))
        retry = self.generate()
        self.assertEqual(retry.returncode, 0, retry.stderr)
        self.assertEqual(self.read_pages(), {
            "btxd.1": b"updated btxd\n",
            "btx-cli.1": b"updated btx-cli\n",
            "unrelated.1": before["unrelated.1"],
        })

    def test_missing_binary_without_opt_in_still_refuses_before_generation(self):
        before = self.read_pages()
        result = self.generate(skip_missing=False)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("btx-tx not found or not an executable", result.stderr)
        self.assertEqual(self.read_pages(), before)

    def test_missing_generated_page_keeps_the_previous_set(self):
        before = self.read_pages()
        result = self.generate(no_page="btx-cli")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("btx-cli.1", result.stderr)
        self.assertEqual(self.read_pages(), before)

    def test_opted_in_partial_build_generates_only_available_pages(self):
        first = self.man_dir / "btxd.1"
        first.chmod(0o640)
        result = self.generate()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.read_pages(), {
            "btxd.1": b"updated btxd\n",
            "btx-cli.1": b"updated btx-cli\n",
            "unrelated.1": b"preserve this page\n",
        })
        self.assertEqual(first.stat().st_mode & 0o777, 0o640)


if __name__ == "__main__":
    unittest.main()
