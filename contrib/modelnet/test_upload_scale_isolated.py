#!/usr/bin/env python3
"""Run all original upload-scale test bodies with production components.

The original tests never use BasicTestingSetup's daemon/chain fixture. A
temporary copy removes only that include and changes BOOST_FIXTURE_TEST_SUITE
to BOOST_AUTO_TEST_SUITE. All test bodies, assertions and production sources
are unchanged. Boost headers are required; no full btxd link is attempted.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shlex
import subprocess
import sys
import tempfile


def run(argv: list[str]) -> dict:
    print("+ " + shlex.join(argv), flush=True)
    result = subprocess.run(argv, text=True, capture_output=True, timeout=300)
    print(result.stdout, end="", flush=True)
    print(result.stderr, end="", file=sys.stderr, flush=True)
    return {"command": argv, "returncode": result.returncode,
            "stdout": result.stdout, "stderr": result.stderr}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cxx", default=os.environ.get("CXX", "g++"))
    parser.add_argument("--boost-include", type=Path, help="directory containing boost/")
    parser.add_argument("--config-include", type=Path, help="optional configured build src/ directory")
    parser.add_argument("--json", type=Path)
    args = parser.parse_args()
    root = Path(__file__).resolve().parents[2]
    test = root / "src/test/modelnet_upload_scale_tests.cpp"
    original = test.read_text()
    substitutions = {
        "#include <test/util/setup_common.h>": "// Daemon fixture omitted for this isolated test target.",
        "BOOST_FIXTURE_TEST_SUITE(modelnet_upload_scale_tests, BasicTestingSetup)":
            "BOOST_AUTO_TEST_SUITE(modelnet_upload_scale_tests)",
    }
    transformed = original
    for old, new in substitutions.items():
        if transformed.count(old) != 1:
            raise RuntimeError("fixture adaptation anchor changed; review the original test before adapting it")
        transformed = transformed.replace(old, new, 1)
    source_paths = ["src/modelnet/upload_scheduler_drr.cpp", "src/modelnet/upload_scheduler.cpp",
                    "src/modelnet/policy.cpp", "src/modelnet/bulk_controller.cpp",
                    "src/univalue/lib/univalue.cpp", "src/univalue/lib/univalue_read.cpp",
                    "src/univalue/lib/univalue_write.cpp", "src/univalue/lib/univalue_get.cpp"]
    sources = [root / name for name in source_paths]
    report = {"schema_version": 1, "whole_btxd_build": "NOT_RUN", "production_qualified": False,
              "test_cases": len(re.findall(r"BOOST_AUTO_TEST_CASE\(", original)),
              "fixture_adaptations": substitutions,
              "source_sha256": {str(p.relative_to(root)): hashlib.sha256(p.read_bytes()).hexdigest() for p in sources + [test]}}
    cxx = shlex.split(args.cxx)
    flags = ["-std=c++20", "-O1", "-g", "-pthread", "-ffunction-sections", "-fdata-sections",
             "-I" + str(root / "src"), "-I" + str(root / "src/univalue/include")]
    if args.boost_include:
        flags.append("-I" + str(args.boost_include.resolve()))
    if args.config_include:
        flags.append("-I" + str(args.config_include.resolve()))
    linker = "-Wl,-dead_strip" if sys.platform == "darwin" else "-Wl,--gc-sections"
    with tempfile.TemporaryDirectory(prefix="btx-upload-scale-") as directory:
        build = Path(directory)
        copied_test = build / test.name
        copied_test.write_text(transformed)
        main_source = build / "main.cpp"
        main_source.write_text("#define BOOST_TEST_MODULE ModelnetUploadScaleIsolated\n#include <boost/test/included/unit_test.hpp>\n")
        executable = build / "scale-tests"
        report["build"] = run(cxx + flags + [str(main_source), str(copied_test)] + [str(p) for p in sources] + [linker, "-o", str(executable)])
        if report["build"]["returncode"]:
            raise RuntimeError("isolated scale tests did not compile")
        report["run"] = run([str(executable), "--color_output=no", "--log_level=test_suite", "--report_level=detailed"])
        if report["run"]["returncode"]:
            raise RuntimeError("isolated scale tests failed")
        report["passed"] = True
    if args.json:
        args.json.parent.mkdir(parents=True, exist_ok=True)
        args.json.write_text(json.dumps(report, indent=2) + "\n")
    print("PASS: " + str(report["test_cases"]) + " original upload-scale cases; daemon fixture omitted")
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (RuntimeError, OSError, subprocess.TimeoutExpired) as exc:
        print("ERROR: " + str(exc), file=sys.stderr)
        sys.exit(1)
