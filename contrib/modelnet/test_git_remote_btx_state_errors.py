#!/usr/bin/env python3
# Copyright (c) 2026 The BTX developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://opensource.org/license/mit/.
"""A failed ref-journal read or push must fail in stock git.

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
        cwd=str(ROOT), env=git_env(), stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=False, timeout=10)


def push_is_rejected(state: Path, what: str) -> None:
    pushed = git("push", "btx://local/" + str(state), "HEAD:refs/heads/main")
    text = pushed.stdout.decode("utf-8", "replace") + pushed.stderr.decode("utf-8", "replace")
    if pushed.returncode == 0 or "(BTX035_STATE)" not in text:
        raise AssertionError(f"{what}: push was not rejected (rc={pushed.returncode}): {text!r}")


def test_bad_journal() -> None:
    state = ROOT / "bad-journal"
    state.mkdir()
    (state / "btx-ref-journal").write_text("not a journal\n", encoding="utf-8")
    push_is_rejected(state, "bad journal")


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


def test_unavailable_journal_is_not_an_empty_listing() -> None:
    state = ROOT / "listing"
    url = "btx://local/" + str(state)
    empty = git("ls-remote", url)
    assert empty.returncode == 0 and empty.stdout == b"", empty
    print("Fresh repository lists successfully with zero refs", flush=True)

    pushed = git("push", url, "HEAD:refs/heads/main")
    assert pushed.returncode == 0, pushed.stderr.decode("utf-8", "replace")
    head = git("rev-parse", "HEAD").stdout.strip()
    listed = git("ls-remote", url, "refs/heads/main")
    assert (listed.returncode, listed.stdout) == (0, head + b"\trefs/heads/main\n"), listed
    print("Healthy repository returns the original main ref", flush=True)

    journal = state / "btx-ref-journal"
    original = journal.read_bytes()
    saved_journal = state / "saved-ref-journal"
    journal.rename(saved_journal)
    journal.mkdir()
    refused = git("ls-remote", url)
    err = refused.stderr.decode("utf-8", "replace")
    print(f"Unavailable journal: git exit={refused.returncode}, refs={len(refused.stdout)}, "
          f"state error={'BTX035_STATE' in err}", flush=True)
    cloned = git("clone", url, str(ROOT / "unavailable-clone"))
    clone_err = cloned.stderr.decode("utf-8", "replace")
    print(f"Unavailable journal: clone exit={cloned.returncode}, "
          f"state error={'BTX035_STATE' in clone_err}", flush=True)

    assert journal.is_dir() and saved_journal.read_bytes() == original
    journal.rmdir()
    saved_journal.rename(journal)
    recovered = git("ls-remote", url, "refs/heads/main")
    assert (recovered.returncode, recovered.stdout) == (0, listed.stdout), recovered
    print("Restoring the original journal recovers the same main ref", flush=True)

    assert refused.returncode != 0 and refused.stdout == b"" and "BTX035_STATE" in err, err
    assert cloned.returncode != 0 and "BTX035_STATE" in clone_err, clone_err


def main() -> int:
    shutil.rmtree(ROOT, ignore_errors=True)
    code = 0
    try:
        ROOT.mkdir(parents=True)
        subprocess.run(["git", "init", "-q", str(REPO)], cwd=str(ROOT), env=git_env(), check=True)
        (REPO / "README").write_text("hello\n", encoding="utf-8")
        if git("add", "README").returncode or git("commit", "-q", "-m", "init").returncode:
            raise AssertionError("could not create the scratch commit")
        for test in (test_bad_journal, test_failed_mirror, test_failed_save, test_refused_ref_name,
                     test_unavailable_journal_is_not_an_empty_listing):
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
