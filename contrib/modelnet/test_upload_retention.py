#!/usr/bin/env python3
"""Compile and exercise the actual upload scheduler/admission modules in isolation.

No daemon, wallet, network, third-party Python packages or downloaded build inputs
are used. This is also a replayable mutation check; compilation failures never
count as a killed mutant. Full native socket/crypto tests remain separate.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import shlex
import subprocess
import sys
import tempfile
import time


def digest(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def command(argv: list[str], *, timeout: int = 180) -> dict:
    started = time.monotonic()
    result = subprocess.run(argv, text=True, capture_output=True, timeout=timeout)
    print("+ " + shlex.join(argv), flush=True)
    if result.stdout:
        print(result.stdout, end="", flush=True)
    if result.stderr:
        print(result.stderr, end="", file=sys.stderr, flush=True)
    return {"command": argv, "returncode": result.returncode,
            "stdout": result.stdout, "stderr": result.stderr,
            "elapsed_seconds": round(time.monotonic() - started, 4)}


def replace_once(source: str, old: str, new: str) -> str:
    if source.count(old) != 1:
        raise RuntimeError("mutation anchor does not occur exactly once")
    return source.replace(old, new, 1)


def baseline_probe(root: Path, build: Path, cxx: list[str]) -> dict:
    """Instrument only a key-count accessor; keep original executable code intact."""
    base_header = root / "src/modelnet/upload_scheduler_drr.h"
    base_source = root / "src/modelnet/upload_scheduler_drr.cpp"
    include_dir = build / "baseline_include/modelnet"
    include_dir.mkdir(parents=True)
    header = base_header.read_text()
    if "TrackedPeerKeys()" not in header:
        anchor = "    const DrrConfig& Config() const { return m_cfg; }"
        accessor = "    size_t TrackedPeerKeys() const { return m_id_active.size() + m_ng_active.size() + m_id_deficit.size() + m_ng_deficit.size(); }\n"
        header = replace_once(header, anchor, accessor + anchor)
    (include_dir / "upload_scheduler_drr.h").write_text(header)
    probe = build / "baseline_probe.cpp"
    probe.write_text(r'''
#include <modelnet/upload_scheduler_drr.h>
#include <iostream>
#include <string>
#include <vector>
int main() {
    modelnet::UploadSchedulerDrr scheduler;
    std::string err;
    auto admit = [&](int n) {
        modelnet::DrrUploadRequest request;
        request.identity = "peer-" + std::to_string(n);
        request.netgroup = "ng-" + std::to_string(n);
        request.bytes = 1000;
        uint64_t id = 0;
        if (!scheduler.Enqueue(request, id, err)) return uint64_t{0};
        scheduler.RunEpoch();
        modelnet::DrrSelection selection;
        if (!scheduler.Select(selection) || selection.request_id != id) {
            scheduler.Release(id);
            return uint64_t{0};
        }
        scheduler.NoteAcceptedWork(id, request.bytes, err);
        return id;
    };
    std::vector<uint64_t> held;
    for (int i = 0; i < 4; ++i) held.push_back(admit(i));
    const auto active_keys = scheduler.TrackedPeerKeys();
    for (int i = 4; i < 10004; ++i) if (admit(i)) return 2;
    const auto after_refused = scheduler.TrackedPeerKeys();
    for (auto id : held) scheduler.Release(id);
    for (int i = 10004; i < 20004; ++i) {
        auto id = admit(i);
        if (!id) return 3;
        scheduler.Release(id);
    }
    const auto final_keys = scheduler.TrackedPeerKeys();
    const auto final_active = scheduler.Active();
    scheduler = modelnet::UploadSchedulerDrr(scheduler.Config());
    const auto old_id = admit(30000);
    scheduler = modelnet::UploadSchedulerDrr(scheduler.Config());
    const auto new_id = admit(30001);
    scheduler.Release(old_id);
    const bool old_release_cancelled_new = old_id == new_id && scheduler.Active() == 0;
    std::cout << "{\"active_keys\":" << active_keys
              << ",\"after_10000_refused\":" << after_refused
              << ",\"final_keys_after_10000_completed\":" << final_keys
              << ",\"active\":" << final_active
              << ",\"policy_reset_reused_id\":" << (old_id == new_id ? "true" : "false")
              << ",\"stale_release_cancelled_new_request\":" << (old_release_cancelled_new ? "true" : "false") << "}\n";
    return (after_refused > active_keys && final_keys > after_refused && final_active == 0 && old_release_cancelled_new) ? 0 : 1;
}
''')
    executable = build / "baseline_probe"
    compiled = command(cxx + ["-std=c++20", "-O2", "-I" + str(include_dir.parent),
                              "-I" + str(root / "src"), str(probe), str(base_source),
                              "-o", str(executable)])
    if compiled["returncode"]:
        raise RuntimeError("baseline probe did not compile")
    ran = command([str(executable)])
    if ran["returncode"]:
        raise RuntimeError("baseline resource-retention reproduction did not reproduce")
    return {"source_sha256": digest(base_source), "header_sha256": digest(base_header),
            "instrumentation": "read-only TrackedPeerKeys accessor only",
            "build": compiled, "run": ran, "observed": json.loads(ran["stdout"])}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cxx", default=os.environ.get("CXX", "g++"))
    parser.add_argument("--sanitize", choices=("none", "address", "thread"), default="none")
    parser.add_argument("--mutations", action="store_true")
    parser.add_argument("--baseline-root", type=Path)
    parser.add_argument("--json", type=Path)
    args = parser.parse_args()
    root = Path(__file__).resolve().parents[2]
    cxx = shlex.split(args.cxx)
    if not cxx:
        parser.error("--cxx must name a compiler")
    sources = [root / "src/modelnet/upload_scheduler_drr.cpp",
               root / "src/modelnet/upload_admission.cpp"]
    test_source = root / "src/test/modelnet_upload_retention_tests.cpp"
    hashes = {str(p.relative_to(root)): digest(p) for p in sources + [test_source,
              root / "src/modelnet/upload_scheduler_drr.h", root / "src/modelnet/upload_admission.h"]}
    report = {"schema_version": 1, "platform": platform.platform(), "source_sha256": hashes,
              "sanitizer": args.sanitize, "production_qualified": False,
              "sanitizer_environment": {key: os.environ[key] for key in ("ASAN_OPTIONS", "LSAN_OPTIONS", "TSAN_OPTIONS") if key in os.environ},
              "compiler": command(cxx + ["--version"]), "mutations": []}
    flags = ["-std=c++20", "-O2", "-g", "-Wall", "-Wextra", "-Werror", "-pthread",
             "-DBTX_UPLOAD_RETENTION_STANDALONE", "-I" + str(root / "src")]
    if args.sanitize == "address":
        flags += ["-O1", "-fno-omit-frame-pointer", "-fsanitize=address,undefined"]
    elif args.sanitize == "thread":
        flags += ["-O1", "-fno-omit-frame-pointer", "-fsanitize=thread"]
    with tempfile.TemporaryDirectory(prefix="btx-upload-retention-") as directory:
        build = Path(directory)
        executable = build / "upload_retention"
        report["build"] = command(cxx + flags + [str(test_source)] + [str(p) for p in sources] + ["-o", str(executable)])
        if report["build"]["returncode"]:
            raise RuntimeError("production units did not compile")
        report["run"] = command([str(executable)])
        if report["run"]["returncode"]:
            raise RuntimeError("production regression run failed")
        if args.baseline_root:
            report["baseline"] = baseline_probe(args.baseline_root.resolve(), build, cxx)
        if args.mutations:
            drr = sources[0].read_text()
            live = sources[1].read_text()
            variants = [
                ("retain_refused_keys", drr, replace_once(live,
                    "if (!g_upload_scheduler.Select(sel) || sel.request_id != request_id) {\n            g_upload_scheduler.ReleaseAndForgetIdlePeer(request_id);",
                    "if (!g_upload_scheduler.Select(sel) || sel.request_id != request_id) {\n            g_upload_scheduler.Release(request_id);")),
                ("retain_completed_keys", drr, replace_once(live,
                    "if (request_id == 0) return;\n    std::lock_guard<std::mutex> lock(g_upload_mu);\n    g_upload_scheduler.ReleaseAndForgetIdlePeer(request_id);",
                    "if (request_id == 0) return;\n    std::lock_guard<std::mutex> lock(g_upload_mu);\n    g_upload_scheduler.Release(request_id);")),
                ("reset_live_policy", drr, replace_once(live,
                    "g_upload_scheduler.SetAdmission(admission);",
                    "DrrConfig cfg; cfg.admission = admission; g_upload_scheduler = UploadSchedulerDrr(cfg);")),
                ("release_before_response_send", drr, replace_once(live,
                    "    return lease;", "    ReleaseModelUpload(lease->m_request_id); lease->m_request_id = 0;\n    return lease;")),
                ("forget_shared_active_identity", replace_once(drr,
                    "identity_queued = identity_queued || q.req.identity == identity;",
                    "identity_queued = false;"), live),
                ("erase_generic_carry_credit", replace_once(drr,
                    "ReleaseImpl(request_id, false);", "ReleaseImpl(request_id, true);"), live),
            ]
            for name, mutant_drr, mutant_live in variants:
                mutant_dir = build / name
                mutant_dir.mkdir()
                a = mutant_dir / "upload_scheduler_drr.cpp"
                b = mutant_dir / "upload_admission.cpp"
                a.write_text(mutant_drr)
                b.write_text(mutant_live)
                binary = mutant_dir / "tests"
                compiled = command(cxx + flags + [str(test_source), str(a), str(b), "-o", str(binary)])
                if compiled["returncode"]:
                    raise RuntimeError(name + " did not compile; this is not a killed mutant")
                ran = command([str(binary)])
                killed = ran["returncode"] == 1 and "FAIL " in ran["stderr"]
                report["mutations"].append({"name": name, "killed": killed, "build": compiled, "run": ran})
                if not killed:
                    raise RuntimeError(name + " survived or failed without a regression assertion")
        report["passed"] = True
    if args.json:
        args.json.parent.mkdir(parents=True, exist_ok=True)
        args.json.write_text(json.dumps(report, indent=2) + "\n")
    print("PASS: 11 production cases; " + str(len(report["mutations"])) + " mutation regressions detected")
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (RuntimeError, subprocess.TimeoutExpired, OSError) as exc:
        print("ERROR: " + str(exc), file=sys.stderr)
        sys.exit(1)
