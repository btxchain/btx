#!/usr/bin/env python3
"""Focused package helper tests using isolated local Git and malicious fixtures."""
import argparse
import contextlib
import copy
import hashlib
import io
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

sys.dont_write_bytecode = True
parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("--tools", type=Path, default=Path(__file__).resolve().parent.parent)
parser.add_argument("--receipt", type=Path, required=True)
args = parser.parse_args()
tools = args.tools.resolve()
sys.path.insert(0, str(tools))
import verify_package as verifier
import apply_changeset as application

results = []


def check(condition, message):
    if not condition:
        raise AssertionError(message)


def test(name, function):
    try:
        function()
        results.append({"test": name, "status": "PASS"})
    except Exception as error:
        results.append({"test": name, "status": "FAIL", "error": str(error)})


def invoke(command, cwd=None, env=None, expected=0):
    process = subprocess.run(command, cwd=cwd, env=env, capture_output=True, text=True, timeout=20)
    if expected == 0:
        check(process.returncode == 0, process.stdout + process.stderr)
    elif expected == 1:
        check(process.returncode != 0, "operation unexpectedly succeeded")
    return process


with tempfile.TemporaryDirectory(prefix="btx-cn-package-safe-") as temporary:
    root = Path(temporary)
    origin = root / "origin"
    origin.mkdir()

    def git(repo, *command):
        env = os.environ.copy()
        for name in ("GIT_DIR", "GIT_WORK_TREE", "GIT_INDEX_FILE", "GIT_OBJECT_DIRECTORY", "GIT_ALTERNATE_OBJECT_DIRECTORIES", "GIT_COMMON_DIR"):
            env.pop(name, None)
        env["GIT_OPTIONAL_LOCKS"] = "0"
        return invoke(["git", "-C", str(repo), *command], env=env).stdout.strip()

    def initialize(repo):
        git(repo, "init", "-q")
        git(repo, "config", "user.name", "Local Package Qualification")
        git(repo, "config", "user.email", "package-review@example.invalid")
        git(repo, "config", "commit.gpgsign", "false")
        git(repo, "config", "core.hooksPath", str(root / "no-hooks"))

    initialize(origin)
    (origin / "source.txt").write_text("baseline source\n")
    (origin / "unrelated.txt").write_text("baseline note\n")
    git(origin, "add", ".")
    git(origin, "commit", "-q", "-m", "fixture base")
    base = git(origin, "rev-parse", "HEAD")
    base_tree = git(origin, "rev-parse", "HEAD^{tree}")
    (origin / "source.txt").write_text("integrated source\n")
    (origin / "added.txt").write_text("new source\n")
    git(origin, "add", ".")
    git(origin, "commit", "-q", "-m", "fixture integration")
    integration = git(origin, "rev-parse", "HEAD")
    integration_tree = git(origin, "rev-parse", "HEAD^{tree}")
    patch = subprocess.run(["git", "-C", str(origin), "diff", "--binary", "--full-index", base, integration],
                           check=True, capture_output=True).stdout
    package = root / "package"
    package.mkdir()
    (package / "tools").mkdir()
    (package / "changeset.patch").write_bytes(patch)
    for name in ("verify_package.py", "apply_changeset.py", "rollback_changeset.py"):
        shutil.copyfile(tools / name, package / "tools" / name)
    entries = [{"path": path.relative_to(package).as_posix(), "bytes": path.stat().st_size,
                "sha256": hashlib.sha256(path.read_bytes()).hexdigest()}
               for path in sorted(package.rglob("*")) if path.is_file()]
    manifest = {"format": "btx-computenet-changeset-manifest-1", "base_commit": base,
                "integration_commit": integration, "base_tree": base_tree, "integration_tree": integration_tree,
                "changed_source_files": 2, "files": entries}

    def metadata(directory, value=manifest, raw=None):
        text = json.dumps(value, indent=2) + "\n" if raw is None else raw
        (directory / "MANIFEST.json").write_text(text)
        checksums = [item["sha256"] + "  " + item["path"] for item in value["files"]]
        checksums.append(hashlib.sha256(text.encode()).hexdigest() + "  MANIFEST.json")
        (directory / "SHA256SUMS").write_text("\n".join(checksums) + "\n")

    metadata(package)
    serial = 0

    def reject_mutation(function, before_read=False):
        global serial
        serial += 1
        candidate = root / ("bad-package-" + str(serial))
        shutil.copytree(package, candidate)
        function(candidate)
        original = verifier._metadata
        if before_read:
            verifier._metadata = lambda path: (_ for _ in ()).throw(AssertionError("payload read before rejecting unsafe structure"))
        try:
            try:
                verifier.verify(candidate)
            except (ValueError, OSError):
                return
            raise AssertionError("malicious fixture was accepted")
        finally:
            verifier._metadata = original

    def alter_manifest(change):
        def mutate(candidate):
            value = copy.deepcopy(manifest)
            change(value)
            metadata(candidate, value)
        return mutate

    test("valid_package_and_default_tools_directory_imports", lambda: (
        verifier.verify(package),
        invoke([sys.executable, str(package / "tools/verify_package.py")]),
        check(not list(package.rglob("__pycache__")), "tool imports mutated verified package")))
    test("changed_payload_rejected", lambda: reject_mutation(lambda p: (p / "changeset.patch").write_bytes(patch + b"x")))
    test("unexpected_regular_file_rejected", lambda: reject_mutation(lambda p: (p / "extra.txt").write_text("unexpected")))
    test("parent_traversal_rejected", lambda: reject_mutation(alter_manifest(lambda m: m["files"][0].update(path="../outside"))))
    test("windows_drive_path_rejected", lambda: reject_mutation(alter_manifest(lambda m: m["files"][0].update(path="C:/outside"))))
    test("backslash_path_rejected", lambda: reject_mutation(alter_manifest(lambda m: m["files"][0].update(path="..\\outside"))))
    test("duplicate_payload_entry_rejected", lambda: reject_mutation(alter_manifest(lambda m: m["files"].append(copy.deepcopy(m["files"][0])))))
    test("missing_exact_tree_anchor_rejected", lambda: reject_mutation(alter_manifest(lambda m: m.pop("base_tree"))))
    test("boolean_byte_count_rejected", lambda: reject_mutation(alter_manifest(lambda m: m["files"][0].update(bytes=True))))
    test("duplicate_json_key_rejected", lambda: reject_mutation(lambda p: metadata(p, raw=json.dumps(manifest).replace('"format":', '"format":"ambiguous","format":', 1))))
    test("duplicate_checksum_rejected", lambda: reject_mutation(lambda p: (p / "SHA256SUMS").write_text((p / "SHA256SUMS").read_text() + (p / "SHA256SUMS").read_text().splitlines()[0] + "\n")))

    def manifest_link(p):
        (p / "MANIFEST.json").unlink()
        (p / "MANIFEST.json").symlink_to(package / "MANIFEST.json")

    def ancestor_link(p):
        shutil.rmtree(p / "tools")
        (p / "tools").symlink_to(package / "tools", target_is_directory=True)

    test("manifest_symlink_rejected_before_content_read", lambda: reject_mutation(manifest_link, True))
    test("ancestor_symlink_rejected_before_content_read", lambda: reject_mutation(ancestor_link, True))
    if hasattr(os, "mkfifo"):
        test("unexpected_fifo_rejected_before_content_read", lambda: reject_mutation(lambda p: os.mkfifo(p / "extra.pipe"), True))

        def manifest_fifo(p):
            (p / "MANIFEST.json").unlink()
            os.mkfifo(p / "MANIFEST.json")

        test("manifest_fifo_rejected_without_blocking_read", lambda: reject_mutation(manifest_fifo, True))

    target = root / "target: with spaces"
    target.mkdir()
    initialize(target)
    git(target, "fetch", "-q", str(origin), base)
    git(target, "checkout", "-q", "--detach", "FETCH_HEAD")
    apply_script = package / "tools/apply_changeset.py"
    rollback_script = package / "tools/rollback_changeset.py"

    def cli(script=apply_script, candidate=package, extra=(), env=None, rejected=False):
        return invoke([sys.executable, str(script), "--repo", str(target), "--package", str(candidate), *extra],
                      env=env, expected=1 if rejected else 0)

    def fingerprint():
        paths = [target / ".git/index", target / ".git/HEAD", *sorted((target / ".git/objects").rglob("*")),
                 target / "source.txt", target / "unrelated.txt"]
        return {str(path.relative_to(target)): hashlib.sha256(path.read_bytes()).hexdigest() for path in paths if path.is_file()}

    def read_only():
        check(subprocess.run(["git", "-C", str(target), "cat-file", "-e", integration_tree], capture_output=True).returncode != 0,
              "fixture target unexpectedly already contains the integration objects")
        before = fingerprint()
        result = json.loads(cli().stdout)
        check(result["result_tree"] == integration_tree and result["exact_tree_verified"], "incorrect dry-run tree")
        check(fingerprint() == before and not (target / "added.txt").exists(), "dry run changed source/index/object store")

    test("temporary_index_and_objects_dry_run_is_read_only", read_only)

    def dirty():
        (target / "source.txt").write_text("user edit\n")
        before = fingerprint()
        try:
            cli(extra=("--apply",), rejected=True)
            check(fingerprint() == before, "dirty refusal altered source")
        finally:
            (target / "source.txt").write_text("baseline source\n")

    test("dirty_tracked_worktree_refused_without_mutation", dirty)

    def untracked():
        path = target / "user-file.txt"
        path.write_text("user work")
        try:
            cli(extra=("--apply",), rejected=True)
            check(path.read_text() == "user work", "untracked user file changed")
        finally:
            path.unlink()

    test("untracked_worktree_refused_without_mutation", untracked)

    def wrong_tree():
        candidate = root / "wrong-result-tree"
        shutil.copytree(package, candidate)
        changed = copy.deepcopy(manifest)
        changed["integration_tree"] = base_tree
        metadata(candidate, changed)
        before = fingerprint()
        cli(candidate=candidate, extra=("--apply",), rejected=True)
        check(fingerprint() == before and not (target / "added.txt").exists(), "wrong tree was applied")

    test("declared_result_tree_mismatch_refused_before_application", wrong_tree)

    def hostile_environment():
        external_index = root / "external-index"
        external_index.write_text("must remain unchanged")
        env = os.environ.copy()
        env.update(GIT_DIR=str(root / "other-git"), GIT_WORK_TREE=str(root), GIT_INDEX_FILE=str(external_index))
        result = json.loads(cli(env=env).stdout)
        check(result["result_tree"] == integration_tree and external_index.read_text() == "must remain unchanged",
              "inherited Git selectors redirected the explicit repository")

    test("inherited_git_repository_and_index_selectors_ignored", hostile_environment)

    def snapshot_and_roundtrip():
        original = application.verified_payload_bytes
        prior_argv = sys.argv

        def snapshot(*parameters):
            value = original(*parameters)
            (package / "changeset.patch").write_bytes(b"untrusted replacement after verification\n")
            return value

        application.verified_payload_bytes = snapshot
        sys.argv = [str(apply_script), "--repo", str(target), "--package", str(package), "--apply"]
        try:
            with contextlib.redirect_stdout(io.StringIO()) as output:
                application.main()
            check(json.loads(output.getvalue())["result_tree"] == integration_tree, "snapshot application changed tree")
            check(git(target, "write-tree") == integration_tree, "source/index differ from expected integration")
        finally:
            application.verified_payload_bytes = original
            sys.argv = prior_argv
            (package / "changeset.patch").write_bytes(patch)
        cli(script=rollback_script, rejected=True)  # Staged application must first be reviewed/committed.
        git(target, "commit", "-q", "-m", "user-authored application")
        user_commit = git(target, "rev-parse", "HEAD")
        check(user_commit != integration, "fixture must exercise a different user-authored commit")
        reverse = json.loads(cli(script=rollback_script, extra=("--apply",)).stdout)
        check(reverse["result_tree"] == base_tree and git(target, "write-tree") == base_tree,
              "committed application did not reverse to exact original tree")
        check(not (target / "added.txt").exists() and (target / "source.txt").read_text() == "baseline source\n",
              "reversal did not restore source bytes")
        git(target, "commit", "-q", "-m", "user-authored reversal")
        git(target, "checkout", "-q", "--detach", user_commit)
        (target / "unrelated.txt").write_text("later legitimate source change\n")
        git(target, "add", ".")
        git(target, "commit", "-q", "-m", "later user change")
        before = fingerprint()
        cli(script=rollback_script, extra=("--apply",), rejected=True)
        check(fingerprint() == before, "reverse over later source changes was not refused safely")

    test("verified_patch_snapshot_and_committed_exact_reversal", snapshot_and_roundtrip)
    check(not list(package.rglob("__pycache__")), "helper imports wrote bytecode into the package")

receipt = {"scope": "isolated synthetic Git/package fixtures; actual BTX archive clean-apply proof remains separate",
           "status": "PASS" if all(item["status"] == "PASS" for item in results) else "FAIL",
           "tests": len(results), "passed": sum(item["status"] == "PASS" for item in results),
           "failed": sum(item["status"] == "FAIL" for item in results), "results": results,
           "tools_sha256": {name: hashlib.sha256((tools / name).read_bytes()).hexdigest()
                            for name in ("verify_package.py", "apply_changeset.py", "rollback_changeset.py")}}
args.receipt.write_text(json.dumps(receipt, indent=2) + "\n")
print(json.dumps(receipt, indent=2))
sys.exit(0 if receipt["status"] == "PASS" else 1)
