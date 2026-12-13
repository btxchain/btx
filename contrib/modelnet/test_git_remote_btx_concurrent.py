#!/usr/bin/env python3
# Copyright (c) 2026 The BTX developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://opensource.org/license/mit/.
"""Two pushes to one ref journal are serialized.

A push that loads the journal while another push is between its load and its
save must see that push's tip, so a second record id at the same sequence is
BTX035_EQUIVOCATION and not a second "ok". A push that cannot take the lock
must name its ref, because git only warns about a bare error line. The scratch
state lives under
test-data/git-helper-lock next to this repository and is removed on exit.
"""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
import time
import traceback
from pathlib import Path

HELPER = Path(__file__).resolve().parent / "git-remote-btx"
ROOT = Path(__file__).resolve().parents[3] / "test-data" / "git-helper-lock"
STATE = ROOT / "state"
A, B = "a" * 96, "b" * 96


def test_concurrent_push_sees_the_other_tip() -> None:
    import fcntl
    STATE.mkdir(parents=True)
    with open(STATE / ".btx-ref-journal.lock", "a+b") as lock:
        # Stand in for a first push that holds the journal between load and save.
        fcntl.flock(lock.fileno(), fcntl.LOCK_EX)
        second = subprocess.Popen(
            [sys.executable, str(HELPER), "origin", str(STATE)],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, cwd=str(ROOT))
        second.stdin.write(f"push refs/heads/main:refs/heads/main 0 {B} -\n\n".encode())
        second.stdin.close()
        time.sleep(1.5)
        (STATE / "btx-ref-journal").write_text(f"v1\nrefs/heads/main\t0\t{A}\n", encoding="utf-8")
        fcntl.flock(lock.fileno(), fcntl.LOCK_UN)
    out = second.stdout.read().decode()
    second.wait(timeout=30)
    if "error refs/heads/main BTX035_EQUIVOCATION" not in out:
        raise AssertionError(f"second push was not serialized: {out!r}")
    journal = (STATE / "btx-ref-journal").read_text(encoding="utf-8")
    if journal != f"v1\nrefs/heads/main\t0\t{A}\n":
        raise AssertionError(journal)


def test_a_lock_failure_names_the_ref() -> None:
    shutil.rmtree(ROOT, ignore_errors=True)
    (STATE / ".btx-ref-journal.lock").mkdir(parents=True)
    push = subprocess.run(
        [sys.executable, str(HELPER), "origin", str(STATE)],
        input=f"push refs/heads/main:refs/heads/main 0 {A} -\n\n".encode(),
        capture_output=True, cwd=str(ROOT), timeout=30)
    out = push.stdout.decode()
    if out != "error refs/heads/main BTX035_STATE\n\n":
        raise AssertionError(f"lock failure was not reported per ref: {out!r}")
    if (STATE / "btx-ref-journal").exists():
        raise AssertionError("journal written without the lock")


def main() -> int:
    if os.name == "nt":
        print("SKIP POSIX lock check")
        return 0
    shutil.rmtree(ROOT, ignore_errors=True)
    code = 0
    try:
        test_concurrent_push_sees_the_other_tip()
        test_a_lock_failure_names_the_ref()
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
