#!/usr/bin/env python3
"""Build and run the real isolated remote-work scan regressions on Linux.

The existing component target links the production security service, SQLite,
cryptography and synthetic static sandbox probe. An optional clean baseline
checkout replaces only service.cpp in a separate overlay and must reproduce
both queue-limit regressions. No source checkout is modified by the runner.
"""

from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import shlex
import shutil
import subprocess
import sys


def run(argv: list[str], timeout: int = 600) -> dict:
    print("+ " + shlex.join(argv), flush=True)
    result = subprocess.run(argv, text=True, capture_output=True, timeout=timeout)
    print(result.stdout, end="", flush=True)
    print(result.stderr, end="", file=sys.stderr, flush=True)
    return {"command": argv, "returncode": result.returncode,
            "stdout": result.stdout, "stderr": result.stderr}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cmake", default="cmake")
    parser.add_argument("--ninja", help="optional explicit Ninja executable")
    parser.add_argument("--sqlite-include", type=Path)
    parser.add_argument("--sqlite-library", type=Path)
    parser.add_argument("--build-dir", type=Path, required=True)
    parser.add_argument("--baseline-root", type=Path,
                        help="clean PR #990 checkout; only its original service.cpp is substituted")
    parser.add_argument("--jobs", type=int, default=2)
    parser.add_argument("--json", type=Path, required=True)
    args = parser.parse_args()
    if not sys.platform.startswith("linux"):
        raise RuntimeError("these queue cases require the Linux static sandbox probe")
    if args.jobs < 1:
        raise RuntimeError("--jobs must be positive")
    root = Path(__file__).resolve().parents[2]
    build = args.build_dir.resolve()
    build.mkdir(parents=True, exist_ok=True)
    project = root / "test/util/model_security"
    service = root / "src/modelnet/security_v2/service.cpp"
    test = project / "security_tests.cpp"
    report = {"schema_version": 1, "whole_btxd_build": "NOT_RUN",
              "production_qualified": False, "synthetic_sandbox_probe": True,
              "source_sha256": {str(p.relative_to(root)): hashlib.sha256(p.read_bytes()).hexdigest()
                                for p in (service, test, project / "sandbox_probe.c")},
              "passed": False}
    cmake = shlex.split(args.cmake)
    options = ["-DCMAKE_BUILD_TYPE=Debug", "-DBTX_SOURCE_ROOT=" + str(root)]
    if args.ninja:
        options += ["-G", "Ninja", "-DCMAKE_MAKE_PROGRAM=" + str(Path(args.ninja).resolve())]
    if args.sqlite_include:
        options += ["-DSQLite3_INCLUDE_DIR=" + str(args.sqlite_include.resolve())]
    if args.sqlite_library:
        options += ["-DSQLite3_LIBRARY=" + str(args.sqlite_library.resolve())]

    def component(directory: Path, overlay: Path, baseline: bool) -> dict:
        commands = []
        commands.append(run(cmake + ["-S", str(project), "-B", str(directory)] + options +
                            ["-DBTX_SECURITY_OVERLAY=" + str(overlay)]))
        if commands[-1]["returncode"]:
            raise RuntimeError("component configuration failed")
        commands.append(run(cmake + ["--build", str(directory), "--target", "security-tests",
                                     "security-probe", "-j" + str(args.jobs)]))
        if commands[-1]["returncode"]:
            raise RuntimeError("component compilation failed")
        # The component intentionally refuses a public report directory. Its
        # existing EnsurePrivateDirectory creates this separate child at 0700.
        result_path = directory / "remote-work-scan-results" / "summary.json"
        commands.append(run([str(directory / "security-tests"), str(directory / "security-probe"),
                             str(result_path), "mesh-remote-work-scan"]))
        result = json.loads(result_path.read_text())
        status = {case["name"]: case["status"] for case in result["tests"]}
        expected = {
            "mesh-remote-work-scan-reaches-work-behind-skipped-ids": "PASS",
            "mesh-remote-work-scan-submits-two-per-tick": "FAIL" if baseline else "PASS",
            "mesh-remote-work-scan-waits-for-full-queue": "FAIL" if baseline else "PASS",
        }
        if status != expected:
            raise RuntimeError("unexpected component test results: " + json.dumps(result))
        if commands[-1]["returncode"] != (1 if baseline else 0):
            raise RuntimeError("unexpected component process exit status")
        if baseline and any("SEC_JOB_QUEUE_LIMIT" not in case.get("error", "")
                            for case in result["tests"] if case["status"] == "FAIL"):
            raise RuntimeError("baseline failed for a reason other than the demonstrated queue defect")
        return {"commands": commands, "results": result}

    try:
        report["after"] = component(build, root, False)
        if args.baseline_root:
            original_service = args.baseline_root.resolve() / "src/modelnet/security_v2/service.cpp"
            report["baseline_service_sha256"] = hashlib.sha256(original_service.read_bytes()).hexdigest()
            # Copy the production directory so baseline and fixed binaries differ
            # only in service.cpp. Headers, tests, crypto and SQLite stay identical.
            overlay = build / "baseline-overlay"
            destination = overlay / "src/modelnet/security_v2"
            shutil.copytree(root / "src/modelnet/security_v2", destination, dirs_exist_ok=True)
            shutil.copyfile(original_service, destination / "service.cpp")
            report["before"] = component(build / "baseline", overlay, True)
        report["passed"] = True
    finally:
        args.json.parent.mkdir(parents=True, exist_ok=True)
        args.json.write_text(json.dumps(report, indent=2) + "\n")
    print("PASS: 3 actual security component cases" +
          ("; original service reproduces both queue failures" if args.baseline_root else ""))
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (RuntimeError, OSError, subprocess.TimeoutExpired, ValueError) as exc:
        print("ERROR: " + str(exc), file=sys.stderr)
        sys.exit(1)
