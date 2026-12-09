#!/usr/bin/env python3
# Copyright (c) 2026 The BTX developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://opensource.org/license/mit/.
"""A stock push whose sha map cannot be saved must leave the ref journal as it was.

apply_push saves the ref journal first and the git sha map second. When the
second save fails the push is refused, so the journal must not keep the new
tip: otherwise the refused push holds a sequence, and the retry of the same
commit is recorded again at the next sequence. The scratch state lives under
test-data/git-helper-partial next to this repository and is removed on exit.
"""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
import traceback
from pathlib import Path

HELPER = Path(__file__).resolve().parent / "git-remote-btx"
ROOT = Path(__file__).resolve().parents[3] / "test-data" / "git-helper-partial"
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


def commit(name: str) -> None:
    (REPO / name).write_text(name + "\n", encoding="utf-8")
    if git("add", name).returncode or git("commit", "-q", "-m", name).returncode:
        raise AssertionError(f"could not create the scratch commit {name}")


def journal_rows(state: Path) -> list[str]:
    path = state / "btx-ref-journal"
    if not path.exists():
        return []
    return path.read_text(encoding="utf-8").splitlines()[1:]


def push(state: Path) -> subprocess.CompletedProcess[bytes]:
    return git("push", "btx://local/" + str(state), "HEAD:refs/heads/main")


def refused_push(state: Path, what: str) -> None:
    pushed = push(state)
    text = pushed.stdout + pushed.stderr
    if b"BTX035_STATE" not in text:
        raise AssertionError(f"{what}: the push was not refused: {text!r}")


def test_new_ref() -> None:
    state = ROOT / "new-ref"
    (state / ".btx-git-sha.tmp").mkdir(parents=True)
    refused_push(state, "new ref")
    rows = journal_rows(state)
    if rows:
        raise AssertionError(f"new ref: the refused push left journal rows {rows!r}")
    (state / ".btx-git-sha.tmp").rmdir()
    retried = push(state)
    if retried.returncode != 0:
        raise AssertionError(f"new ref: retry failed: {retried.stderr!r}")
    rows = journal_rows(state)
    if len(rows) != 1 or rows[0].split("\t")[1] != "0":
        raise AssertionError(f"new ref: retry not recorded at sequence 0: {rows!r}")


def test_next_sequence() -> None:
    state = ROOT / "next-sequence"
    first = push(state)
    if first.returncode != 0:
        raise AssertionError(f"next sequence: first push failed: {first.stderr!r}")
    before = (state / "btx-ref-journal").read_bytes()
    commit("second")
    (state / ".btx-git-sha.tmp").mkdir()
    refused_push(state, "next sequence")
    if (state / "btx-ref-journal").read_bytes() != before:
        raise AssertionError(f"next sequence: the refused push changed the journal: {journal_rows(state)!r}")
    (state / ".btx-git-sha.tmp").rmdir()
    retried = push(state)
    if retried.returncode != 0:
        raise AssertionError(f"next sequence: retry failed: {retried.stderr!r}")
    rows = journal_rows(state)
    if len(rows) != 1 or rows[0].split("\t")[1] != "1":
        raise AssertionError(f"next sequence: retry not recorded at sequence 1: {rows!r}")


def main() -> int:
    shutil.rmtree(ROOT, ignore_errors=True)
    code = 0
    try:
        ROOT.mkdir(parents=True)
        subprocess.run(["git", "init", "-q", str(REPO)], cwd=str(ROOT), env=git_env(), check=True)
        commit("first")
        test_new_ref()
        test_next_sequence()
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
