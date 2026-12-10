#!/usr/bin/env python3
# Copyright (c) 2026 The BTX developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://opensource.org/license/mit/.
"""Exercise previous-release preparation without network or legacy processes."""

import hashlib
import importlib.util
import io
from pathlib import Path
import shutil
import subprocess
import tarfile
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch


SCRIPT = Path(__file__).resolve().parents[1] / "get_previous_releases.py"
SPEC = importlib.util.spec_from_file_location("previous_releases", SCRIPT)
fetcher = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(fetcher)
TAG = "v28.0"
ARCHIVE = "bitcoin-28.0-x86_64-linux-gnu.tar.gz"
TOOLS = {
    "bitcoind": b"fixture previous daemon\n",
    "bitcoin-cli": b"fixture previous CLI\n",
}


class PreviousReleaseDownloadTest(unittest.TestCase):
    def setUp(self):
        root = tempfile.TemporaryDirectory()
        self.addCleanup(root.cleanup)
        self.root = Path(root.name)
        self.releases = self.root / "releases"
        self.releases.mkdir()
        source = self.root / ARCHIVE
        with tarfile.open(source, "w:gz") as archive:
            for name, content in TOOLS.items():
                member = tarfile.TarInfo(f"bitcoin-28.0/bin/{name}")
                member.mode = 0o755
                member.size = len(content)
                archive.addfile(member, io.BytesIO(content))
        digest = hashlib.sha256(source.read_bytes()).hexdigest()
        checksums = patch.object(fetcher, "SHA256_SUMS", {digest: {"tarball": ARCHIVE}})
        checksums.start()
        self.addCleanup(checksums.stop)
        self.args = SimpleNamespace(platform="x86_64-linux-gnu", remove_dir=False)
        self.downloads = 0
        self.transfer_status = 0
        self.extract_status = 0
        real_run = subprocess.run

        def recorded_run(command, **kwargs):
            if command[0] == "curl":
                self.downloads += 1
                self.assertTrue(command[-1].endswith("/" + ARCHIVE), command)
                if self.transfer_status:
                    Path(ARCHIVE).write_bytes(b"interrupted download")
                else:
                    shutil.copyfile(source, ARCHIVE)
                return subprocess.CompletedProcess(command, self.transfer_status)
            if command[0] == "tar" and self.extract_status:
                path = Path(command[command.index("-C") + 1]) / "bin"
                path.mkdir()
                (path / "bitcoind").write_bytes(b"partial extraction")
                return subprocess.CompletedProcess(command, self.extract_status)
            self.assertEqual(command[0], "tar")
            return real_run(command, **kwargs)

        runner = patch.object(fetcher.subprocess, "run", side_effect=recorded_run)
        runner.start()
        self.addCleanup(runner.stop)

    def download(self):
        with fetcher.pushd(self.releases):
            return fetcher.download_binary(TAG, self.args)

    def usable_tools(self):
        found = {}
        for name in TOOLS:
            path = self.releases / TAG / "bin" / name
            if shutil.which(path):
                found[name] = path.read_bytes()
        return found

    def test_interrupted_fetch_then_plain_retry(self):
        self.transfer_status = 18
        first_status = self.download()
        failed_entries = sorted(p.name for p in self.releases.iterdir())
        self.transfer_status = 0
        retry_status = self.download()
        got = self.usable_tools()
        print(f"transfer status={first_status}, visible failed cache={failed_entries}, "
              f"retry status={retry_status}, transfer attempts={self.downloads}, usable tools={sorted(got)}")
        self.assertEqual((first_status, retry_status), (18, 0))
        self.assertEqual(got, TOOLS)
        self.assertEqual(self.downloads, 2)
        self.assertEqual(failed_entries, [])

    def test_failed_extraction_then_plain_retry(self):
        self.extract_status = 2
        first_status = self.download()
        failed_entries = sorted(p.name for p in self.releases.iterdir())
        self.extract_status = 0
        retry_status = self.download()
        got = self.usable_tools()
        print(f"extract status={first_status}, visible failed cache={failed_entries}, "
              f"retry status={retry_status}, transfer attempts={self.downloads}, usable tools={sorted(got)}")
        self.assertEqual((first_status, retry_status), (2, 0))
        self.assertEqual(got, TOOLS)
        self.assertEqual(self.downloads, 2)
        self.assertEqual(failed_entries, [])

    def test_complete_cache_is_reused(self):
        self.assertEqual(self.download(), 0)
        self.assertEqual(self.usable_tools(), TOOLS)
        self.assertEqual(self.download(), 0)
        print(f"healthy cache transfers={self.downloads}, usable tools={sorted(self.usable_tools())}")
        self.assertEqual(self.downloads, 1)
        self.assertEqual(self.usable_tools(), TOOLS)

    def test_preexisting_empty_cache_from_an_old_run_is_recovered(self):
        (self.releases / TAG).mkdir()
        self.assertEqual(self.download(), 0)
        print(f"old empty cache transfers={self.downloads}, usable tools={sorted(self.usable_tools())}")
        self.assertEqual(self.usable_tools(), TOOLS)
        self.assertEqual(self.downloads, 1)

    def test_explicit_refresh_leaves_working_cache_on_transfer_failure(self):
        self.assertEqual(self.download(), 0)
        self.args.remove_dir = True
        self.transfer_status = 18
        failed = self.download()
        cached = self.usable_tools()
        self.transfer_status = 0
        retried = self.download()
        print(f"refresh status={failed}, retained tools={sorted(cached)}, retry status={retried}")
        self.assertEqual((failed, retried), (18, 0))
        self.assertEqual(cached, TOOLS)
        self.assertEqual(self.usable_tools(), TOOLS)

    def test_incomplete_nonempty_cache_requires_explicit_refresh(self):
        partial = self.releases / TAG / "keep.txt"
        partial.parent.mkdir()
        partial.write_bytes(b"retained old cache")
        refused = self.download()
        saved = partial.read_bytes()
        self.args.remove_dir = True
        replaced = self.download()
        print(f"partial cache status={refused}, preserved={bool(saved)}, explicit refresh status={replaced}")
        self.assertEqual((refused, replaced), (1, 0))
        self.assertEqual(saved, b"retained old cache")
        self.assertFalse(partial.exists())
        self.assertEqual(self.usable_tools(), TOOLS)


if __name__ == "__main__":
    unittest.main()
