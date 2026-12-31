#!/usr/bin/env python3
# Copyright (c) 2026 The BTX developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://opensource.org/license/mit/.
"""A push that the helper cannot store must fail in stock git.

Git treats a bare "error <code>" status line as a warning and reports the push
as successful. A bad journal, a failed mirror, a failed save and a ref name the
helper refuses must therefore name each ref, so git rejects the push. The
scratch state lives under test-data/git-helper-state next to this repository
and is removed on exit.
"""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
import traceback
from pathlib import Path

HELPER = Path(__file__).resolve().parent / "git-remote-btx"
ROOT = Path(__file__).resolve().parents[3] / "test-data" / "git-helper-state"
REPO = ROOT / "repo"


def git_env() -> dict[str, str]:
    env = os.environ.copy()
    env["PATH"] = str(HELPER.parent) + os.pathsep + env.get("PATH", "")
    env["GIT_CONFIG_GLOBAL"] = "/dev/null"
    env["GIT_CONFIG_SYSTEM"] = "/dev/null"
    return env


def git(*args: str) -> subprocess.CompletedProcess[bytes]:
    return subprocess.run(
        ["git", "-C", str(REPO), "-c", "user.email=test@example.com", "-c", "user.name=test",
         "-c", "protocol.btx.allow=always", *args],
        cwd=str(ROOT), env=git_env(), stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=False)


def push_is_rejected(state: Path, what: str) -> None:
    pushed = git("push", "btx://local/" + str(state), "HEAD:refs/heads/main")
    text = pushed.stdout.decode("utf-8", "replace") + pushed.stderr.decode("utf-8", "replace")
    if pushed.returncode == 0 or "(BTX035_STATE)" not in text or "Traceback" in text:
        raise AssertionError(f"{what}: push was not rejected (rc={pushed.returncode}): {text!r}")


def list_is_rejected(state: Path, what: str) -> None:
    listed = subprocess.run(
        [sys.executable, str(HELPER), "origin", "btx://local/" + str(state)],
        input=b"list\n",
        cwd=str(ROOT), env=git_env(), stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=False)
    stdout = listed.stdout.decode("utf-8", "replace")
    stderr = listed.stderr.decode("utf-8", "replace")
    if listed.returncode != 0 or stdout != "\n" or "error: BTX035_STATE" not in stderr or "Traceback" in stderr:
        raise AssertionError(
            f"{what}: list did not report BTX035_STATE cleanly "
            f"(rc={listed.returncode}, stdout={stdout!r}, stderr={stderr!r})")


def test_bad_journal() -> None:
    state = ROOT / "bad-journal"
    state.mkdir()
    (state / "btx-ref-journal").write_text("not a journal\n", encoding="utf-8")
    push_is_rejected(state, "bad journal")


def test_non_utf8_journal() -> None:
    state = ROOT / "non-utf8-journal"
    state.mkdir()
    (state / "btx-ref-journal").write_bytes(b"\xff\xfe\x00")
    list_is_rejected(state, "non-utf8 journal")
    push_is_rejected(state, "non-utf8 journal")


def test_corrupt_sha_missing_tab() -> None:
    state = ROOT / "corrupt-sha-missing-tab"
    state.mkdir()
    (state / "btx-git-sha").write_text("refs/heads/main not-tab-separated\n", encoding="utf-8")
    list_is_rejected(state, "corrupt sha missing tab")
    push_is_rejected(state, "corrupt sha missing tab")
    if (state / "btx-ref-journal").exists():
        raise AssertionError("corrupt sha missing tab: journal written")


def test_corrupt_sha_bad_hex() -> None:
    cases = (
        ("short-nonhex", "refs/heads/main\tnot-a-sha\n"),
        ("uppercase-hex", f"refs/heads/main\t{'A' * 40}\n"),
        ("invalid-ref", f"refs/heads/a$b\t{'a' * 40}\n"),
    )
    for label, content in cases:
        state = ROOT / f"corrupt-sha-bad-hex-{label}"
        state.mkdir()
        (state / "btx-git-sha").write_text(content, encoding="utf-8")
        list_is_rejected(state, f"corrupt sha ({label})")
        push_is_rejected(state, f"corrupt sha ({label})")
        if (state / "btx-ref-journal").exists():
            raise AssertionError(f"corrupt sha ({label}): journal written")


def test_corrupt_sha_non_utf8() -> None:
    state = ROOT / "corrupt-sha-non-utf8"
    state.mkdir()
    (state / "btx-git-sha").write_bytes(b"\xff\xfe\x00")
    list_is_rejected(state, "corrupt sha non-utf8")
    push_is_rejected(state, "corrupt sha non-utf8")
    if (state / "btx-ref-journal").exists():
        raise AssertionError("corrupt sha non-utf8: journal written")


def test_corrupt_sha_directory() -> None:
    state = ROOT / "corrupt-sha-dir"
    (state / "btx-git-sha").mkdir(parents=True)
    list_is_rejected(state, "corrupt sha directory")
    push_is_rejected(state, "corrupt sha directory")
    if (state / "btx-ref-journal").exists():
        raise AssertionError("corrupt sha directory: journal written")


def test_failed_mirror() -> None:
    state = ROOT / "failed-mirror"
    state.mkdir()
    (state / "git-bare").write_text("not a repository\n", encoding="utf-8")
    push_is_rejected(state, "failed mirror")
    if (state / "btx-ref-journal").exists():
        raise AssertionError("failed mirror: journal written")


def test_failed_save() -> None:
    state = ROOT / "failed-save"
    (state / ".btx-ref-journal.tmp").mkdir(parents=True)
    push_is_rejected(state, "failed save")
    if (state / "btx-ref-journal").exists():
        raise AssertionError("failed save: journal written")


def test_refused_ref_name() -> None:
    # Git allows "$" in a ref name; the helper refuses it and must still name the ref.
    state = ROOT / "refused-ref"
    pushed = git("push", "btx://local/" + str(state), "HEAD:refs/heads/a$b")
    text = pushed.stdout.decode("utf-8", "replace") + pushed.stderr.decode("utf-8", "replace")
    if pushed.returncode == 0 or "(BTX035_PUSH_FORMAT)" not in text:
        raise AssertionError(f"refused ref name: push was not rejected (rc={pushed.returncode}): {text!r}")
    if (state / "btx-ref-journal").exists():
        raise AssertionError("refused ref name: journal written")


def main() -> int:
    shutil.rmtree(ROOT, ignore_errors=True)
    code = 0
    try:
        ROOT.mkdir(parents=True)
        subprocess.run(["git", "init", "-q", str(REPO)], cwd=str(ROOT), env=git_env(), check=True)
        (REPO / "README").write_text("hello\n", encoding="utf-8")
        if git("add", "README").returncode or git("commit", "-q", "-m", "init").returncode:
            raise AssertionError("could not create the scratch commit")
        for test in (
            test_bad_journal,
            test_non_utf8_journal,
            test_corrupt_sha_missing_tab,
            test_corrupt_sha_bad_hex,
            test_corrupt_sha_non_utf8,
            test_corrupt_sha_directory,
            test_failed_mirror,
            test_failed_save,
            test_refused_ref_name,
        ):
            test()
        print("PASS")
    except Exception as exc:
        traceback.print_exc()
        print(f"FAIL {exc}", file=sys.stderr)
        code = 1
    finally:
        shutil.rmtree(ROOT, ignore_errors=True)
        if ROOT.exists():
            print(f"FAIL leftover {ROOT}", file=sys.stderr)
            code = 1
    return code


if __name__ == "__main__":
    raise SystemExit(main())
