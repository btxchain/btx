#!/usr/bin/env python3
"""Check or apply the exact source patch to a clean, explicitly selected checkout.

Default is read-only for the selected checkout, its index and object store. The
dry run uses temporary Git index/objects and verifies the exact resulting tree.
This never resets a branch, deletes runtime state, installs dependencies, edits
credentials, spends funds, pushes, merges or deploys. After committing an applied
changeset, exact reversal accepts that user-authored commit only while its tree
still equals the packaged integration tree. Reconcile any later changes manually.
"""
import argparse
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile

sys.dont_write_bytecode = True
from verify_package import verified_payload_bytes, verify


def main(reverse=False):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repo", type=Path, required=True)
    parser.add_argument("--package", type=Path, default=Path(__file__).resolve().parent.parent)
    parser.add_argument("--apply", action="store_true", help="perform the checked source/index change; otherwise no checkout changes")
    args = parser.parse_args()
    package, repo = args.package.resolve(strict=True), args.repo.resolve(strict=True)
    manifest = verify(package)
    patch = verified_payload_bytes(package, manifest, "changeset.patch")
    environment = os.environ.copy()
    for name in ("GIT_DIR", "GIT_WORK_TREE", "GIT_INDEX_FILE", "GIT_COMMON_DIR", "GIT_OBJECT_DIRECTORY",
                 "GIT_ALTERNATE_OBJECT_DIRECTORIES", "GIT_NAMESPACE", "GIT_PREFIX"):
        environment.pop(name, None)
    environment["GIT_OPTIONAL_LOCKS"] = "0"

    def git(*command, input_bytes=None, env=None):
        result = subprocess.run(["git", "-C", str(repo), *command], check=True, capture_output=True,
                                input=input_bytes, env=environment if env is None else env)
        return os.fsdecode(result.stdout).rstrip("\n")

    actual_repo = Path(git("rev-parse", "--show-toplevel")).resolve()
    if actual_repo != repo:
        raise SystemExit("--repo must select the checkout root exactly")
    head = git("rev-parse", "HEAD")
    starting_tree = git("rev-parse", "HEAD^{tree}")

    def require_clean():
        if git("status", "--porcelain", "--untracked-files=all"):
            raise SystemExit("Checkout has existing changes. Use a clean isolated worktree; no source files were changed.")

    require_clean()
    expected_start = manifest["integration_tree" if reverse else "base_tree"]
    expected_result = manifest["base_tree" if reverse else "integration_tree"]
    if not reverse and head != manifest["base_commit"]:
        raise SystemExit("Checkout is not the audited base " + manifest["base_commit"] +
                         ". Reconcile newer main in a separate branch before applying; no source files were changed.")
    if starting_tree != expected_start:
        description = "packaged integration" if reverse else "audited base"
        raise SystemExit("Checkout tree does not exactly match the " + description + " tree " + expected_start +
                         ". Exact reversal does not cover later changes; use a separate reviewed reconciliation. No source files were changed.")

    flags = ["apply", "--binary", "--whitespace=nowarn"]
    if reverse:
        flags.append("--reverse")
    # Both checks and actual application consume this one immutable snapshot.
    # The package's patch pathname is never reopened by Git.
    # A clean file can have stale cached stat data after being touched/restored.
    # Check its actual bytes here; requiring --index would refresh or reject that
    # harmless state during an otherwise read-only preflight.
    git(*flags, "--check", "-", input_bytes=patch)
    objects = Path(git("rev-parse", "--git-path", "objects"))
    if not objects.is_absolute():
        objects = repo / objects
    objects = objects.resolve(strict=True)
    with tempfile.TemporaryDirectory(prefix="btx-computenet-patch-check-") as temporary:
        temporary = Path(temporary)
        scratch_objects = temporary / "objects"
        scratch_objects.mkdir()
        isolated = environment.copy()
        isolated["GIT_INDEX_FILE"] = str(temporary / "index")
        isolated["GIT_OBJECT_DIRECTORY"] = str(scratch_objects)
        # Git supports C-style quoted alternate paths, including separators.
        isolated["GIT_ALTERNATE_OBJECT_DIRECTORIES"] = json.dumps(str(objects), ensure_ascii=False)
        git("read-tree", "HEAD", env=isolated)
        git(*flags, "--cached", "-", input_bytes=patch, env=isolated)
        predicted_tree = git("write-tree", env=isolated)
        if predicted_tree != expected_result:
            raise SystemExit("Verified patch does not produce the declared exact result tree. No source files were changed.")

    if args.apply:
        if git("rev-parse", "HEAD") != head:
            raise SystemExit("Checkout HEAD changed during verification. No source files were changed.")
        require_clean()
        # Only the explicit mutation path may refresh the real index metadata.
        git("update-index", "--refresh")
        git(*flags, "--index", "-", input_bytes=patch)
        if git("write-tree") != expected_result:
            raise SystemExit("Postcondition failed after source/index application. Preserve this worktree for inspection; no automatic reset was attempted.")
    print(json.dumps({"status": "APPLIED" if args.apply else "CHECK_PASS", "direction": "reverse" if reverse else "forward",
                      "base_commit": manifest["base_commit"], "starting_head": head,
                      "starting_tree": starting_tree, "result_tree": predicted_tree, "exact_tree_verified": True,
                      "source_files": manifest["changed_source_files"], "runtime_state_changed": False,
                      "next_step": "Review and commit the staged source changes." if args.apply else "Repeat with --apply to change source and index."}))


if __name__ == "__main__":
    main()
