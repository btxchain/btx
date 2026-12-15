#!/usr/bin/env python3
# Copyright (c) 2026 The BTX developers. MIT license.
"""Finite whole-integration acceptance. No dependency downloads or qualification.

Run only against isolated test builds. Every subprocess has a deadline, each
functional test gets distinct regtest ports/data, and all skips remain visible.
A successful result is software integration evidence, never a CMVP/HSM claim.
"""
from __future__ import annotations

import argparse
import configparser
import datetime as dt
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import shutil
import signal
import subprocess
import sys
import tempfile
import time
import xml.etree.ElementTree as ET

BASELINE = "6baa4fdd1493fcebb4b835882c20a92fc576871f"
REQUIRED_NATIVE = frozenset({
    "cryptocore_provider", "cryptocore_hsm_policy", "cryptocore_hsm_bridge",
    "cryptocore_public_transport", "cryptocore_enrollment_state", "cryptocore_swapnet_private",
    "cryptocore_swapnet_private_config", "cryptocore_swapnet_identity", "cryptocore_swapnet_identity_high",
    "cryptocore_policy_socket",
    "cryptocore_build_identity", "cryptocore_transport", "cryptocore_replay_store",
    "cryptocore_native_interop", "cryptocore_modelnet_runtime", "cryptocore_modelnet_process",
    "cryptocore_modelnet_approved_runtime",
})


class AcceptanceError(ValueError):
    pass


def need(condition, message):
    if not condition:
        raise AcceptanceError(message)


def sha256(path):
    digest = hashlib.sha256()
    with open(path, "rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def cache_values(path):
    values = {}
    for line in Path(path).read_text().splitlines():
        if line.startswith(("#", "//")) or "=" not in line or ":" not in line.split("=", 1)[0]:
            continue
        key, value = line.split("=", 1)
        values[key.split(":", 1)[0]] = value
    return values


def resolve_tool(value):
    located = shutil.which(value) if not Path(value).is_absolute() else value
    need(located is not None and Path(located).is_file() and os.access(located, os.X_OK),
         f"Executable tool is unavailable: {value}")
    return str(Path(located).resolve())


def binary(build, name, configuration):
    suffix = ".exe" if os.name == "nt" else ""
    name += suffix
    candidates = [build / "bin" / name, build / "bin" / configuration / name,
                  build / "src" / "cryptocore" / name,
                  build / "src" / "cryptocore" / configuration / name,
                  build / configuration / "bin" / name, build / name]
    for path in candidates:
        if path.is_file() and os.access(path, os.X_OK):
            return path.resolve()
    raise AcceptanceError(f"Required compiled executable not found: {name} in {build}")


def parse_junit(path):
    root = ET.parse(path).getroot()
    cases = []
    for case in root.iter("testcase"):
        skipped, failure, error = case.find("skipped"), case.find("failure"), case.find("error")
        disabled = case.get("status", "").lower() in {"notrun", "disabled", "skipped"}
        status = "SKIP" if skipped is not None or disabled else "FAIL" if failure is not None or error is not None else "PASS"
        detail = skipped if skipped is not None else failure if failure is not None else error
        cases.append({"id": ".".join(filter(None, [case.get("classname"), case.get("name")])),
                      "status": status,
                      "reason": ("disabled/not run" if disabled else "") if detail is None else (detail.get("message") or detail.text or "")[:4096]})
    need(cases, f"Empty test result is not acceptance: {path}")
    return cases


def result_status(stages, gates, strict):
    if any(stage["status"] == "FAIL" for stage in stages):
        return "FAIL", 1
    skipped = any(case["status"] == "SKIP" for stage in stages for case in stage.get("cases", []))
    if gates or skipped:
        return ("FAIL_ENVIRONMENT_GATES", 2) if strict else ("PASS_WITH_ENVIRONMENT_GATES", 0)
    return "PASS_SOFTWARE_INTEGRATION", 0


def source_manifest(source, manifest_file):
    document = json.loads(manifest_file.read_text())
    need(document.get("commit", document.get("baseline_commit")) == BASELINE,
         "Baseline source manifest does not bind the required PR #990 commit")
    rows = document.get("files")
    if isinstance(rows, list):
        mapped = {}
        for item in rows:
            need(isinstance(item, dict) and isinstance(item.get("path"), str), "Malformed baseline source row")
            need(item["path"] not in mapped, "Duplicate baseline source path")
            mapped[item["path"]] = item
        rows = mapped
    need(isinstance(rows, dict) and rows, "Complete baseline source manifest required")
    seen = set()
    for name, record in rows.items():
        path = Path(name)
        need(not path.is_absolute() and path.as_posix() == name and ".." not in path.parts and name not in {"", "."},
             "Noncanonical baseline source path")
        target = source / path
        for parent in target.parents:
            if parent == source:
                break
            need(not parent.is_symlink(), "Baseline source directory symlink is not allowed")
        if isinstance(record, str):
            record = {"sha256": record}
        need(isinstance(record, dict), "Malformed baseline file digest")
        if record.get("type") == "symlink":
            expected = record.get("target")
            need(isinstance(expected, str) and target.is_symlink() and os.readlink(target) == expected,
                 f"Baseline symlink differs: {name}")
            need(target.resolve(strict=True).is_relative_to(source), "Baseline symlink escapes its source tree")
        else:
            expected = record.get("sha256")
            need(isinstance(expected, str) and re.fullmatch(r"[0-9a-f]{64}", expected), "Invalid source SHA-256")
            need(not target.is_symlink() and target.is_file() and sha256(target) == expected,
                 f"Baseline source bytes differ: {name}")
        seen.add(name)
    actual = set()
    for directory, directories, files in os.walk(source, followlinks=False):
        if Path(directory) == source:
            directories[:] = [name for name in directories if name != ".git"]
        for name in list(directories):
            path = Path(directory) / name
            if path.is_symlink():
                actual.add(path.relative_to(source).as_posix())
                directories.remove(name)
        actual.update((Path(directory) / name).relative_to(source).as_posix() for name in files)
    need(actual == seen, "Baseline manifest is incomplete or source has additional files")
    return {"kind": "PINNED_SOURCE_MANIFEST", "commit": BASELINE, "files_verified": len(seen),
            "manifest_sha256": sha256(manifest_file), "provenance": document.get("provenance", "operator-supplied source manifest")}


UNITTEST_ENTRY = r'''
import json,sys,unittest
class Result(unittest.TextTestResult):
    def __init__(self,*args,**kwargs):super().__init__(*args,**kwargs);self.cases=[]
    def addSuccess(self,test):super().addSuccess(test);self.cases.append({'id':test.id(),'status':'PASS','reason':''})
    def addSkip(self,test,reason):super().addSkip(test,reason);self.cases.append({'id':test.id(),'status':'SKIP','reason':reason})
    def addFailure(self,test,error):super().addFailure(test,error);self.cases.append({'id':test.id(),'status':'FAIL','reason':self._exc_info_to_string(error,test)})
    def addError(self,test,error):super().addError(test,error);self.cases.append({'id':test.id(),'status':'FAIL','reason':self._exc_info_to_string(error,test)})
    def addUnexpectedSuccess(self,test):super().addUnexpectedSuccess(test);self.cases.append({'id':test.id(),'status':'FAIL','reason':'unexpected success'})
    def addExpectedFailure(self,test,error):super().addExpectedFailure(test,error);self.cases.append({'id':test.id(),'status':'SKIP','reason':'expected failure is not a passing acceptance test'})
    def addSubTest(self,test,subtest,error):
        super().addSubTest(test,subtest,error)
        if error is not None:self.cases.append({'id':subtest.id(),'status':'FAIL','reason':self._exc_info_to_string(error,test)})
result=unittest.TextTestRunner(verbosity=2,resultclass=Result).run(unittest.defaultTestLoader.discover(sys.argv[1]))
with open(sys.argv[2],'x') as output:json.dump({'tests':result.testsRun,'cases':result.cases},output,indent=2)
sys.exit(0 if result.wasSuccessful() and result.testsRun else 1)
'''


class Runner:
    def __init__(self, args):
        self.args = args
        self.repo, self.build, self.baseline = (Path(value).resolve() for value in (args.repo, args.build, args.baseline_build))
        self.report = Path(args.report).absolute()
        need(not self.report.exists(), "Report already exists; choose a new report path to preserve previous evidence")
        self.report.parent.mkdir(parents=True, exist_ok=True)
        self.artifacts = Path(tempfile.mkdtemp(prefix=self.report.stem + "-artifacts-", dir=self.report.parent))
        self.stages, self.gates = [], []
        self.completed = False
        self.started = dt.datetime.now(dt.timezone.utc).isoformat()
        self.env = os.environ.copy()
        self.env.pop("BTX_CRYPTOCORE_MANIFEST", None)
        self.env["PYTEST_ADDOPTS"] = ""
        self.env["PYTEST_DISABLE_PLUGIN_AUTOLOAD"] = "1"
        additions = [str(self.repo / "contrib" / "cryptocore"), str(self.repo / "contrib" / "swapnet")]
        additions += [str(Path(value).resolve()) for value in args.python_path]
        if self.env.get("PYTHONPATH"):
            additions.append(self.env["PYTHONPATH"])
        self.env["PYTHONPATH"] = os.pathsep.join(additions)
        self.python = resolve_tool(args.python)
        self.cmake = resolve_tool(args.cmake)
        self.ctest = resolve_tool(args.ctest or str(Path(self.cmake).with_name("ctest")))
        self.metadata = {"baseline_expected_commit": BASELINE, "repository": str(self.repo),
                         "candidate_build": str(self.build), "baseline_build": str(self.baseline)}

    def execute(self, name, argv, *, timeout=None, cwd=None):
        path = self.artifacts / (name + ".log")
        started = time.monotonic()
        print(f"[{name}] running", flush=True)
        code, timed_out = None, False
        with path.open("xb") as output:
            process = subprocess.Popen([str(value) for value in argv], cwd=cwd or self.repo, env=self.env,
                                       stdout=output, stderr=subprocess.STDOUT, start_new_session=True)
            try:
                code = process.wait(timeout=timeout or self.args.test_timeout)
            except (subprocess.TimeoutExpired, KeyboardInterrupt) as error:
                os.killpg(process.pid, signal.SIGTERM)
                try:
                    process.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    os.killpg(process.pid, signal.SIGKILL)
                    process.wait(timeout=10)
                if isinstance(error, KeyboardInterrupt):
                    raise
                timed_out = True
                code = 124
        stage = {"name": name, "argv": [str(value) for value in argv], "exit_code": code,
                 "duration_seconds": round(time.monotonic() - started, 3), "timed_out": timed_out,
                 "status": "PASS" if code == 0 else "FAIL", "log": str(path), "log_sha256": sha256(path)}
        self.stages.append(stage)
        print(f"[{name}] {stage['status']} ({stage['duration_seconds']}s)", flush=True)
        return stage

    def cases(self, stage, cases):
        stage["cases"] = cases
        if any(case["status"] == "FAIL" for case in cases):
            stage["status"] = "FAIL"
        if stage.get("exit_code", 0) in {0, 77} and cases and all(case["status"] == "SKIP" for case in cases):
            stage["status"] = "SKIP"

    def preflight(self):
        need(sys.platform.startswith("linux"), "Full approved-service integration acceptance currently targets Linux")
        need(self.build != self.baseline, "Candidate and baseline builds must be separate directories")
        cache = cache_values(self.build / "CMakeCache.txt")
        old = cache_values(self.baseline / "CMakeCache.txt")
        need(Path(cache["CMAKE_HOME_DIRECTORY"]).resolve() == self.repo, "Candidate build belongs to a different source tree")
        expected = {"BTX_WITH_CRYPTOCORE", "BTX_CRYPTOCORE_TESTS", "BTX_CRYPTOCORE_PLATFORM_SERVICES",
                    "WITH_MODELNET", "WITH_SQLITE", "ENABLE_WALLET", "BUILD_DAEMON", "BUILD_CLI", "BUILD_WALLET_TOOL", "WITH_ZMQ"}
        need(all(cache.get(name) in {"ON", "TRUE", "1"} for name in expected),
             "Candidate build must enable complete CryptoCore tests/services, ModelNet, daemon/CLI/wallet/SQLite and ZMQ")
        need(old.get("BTX_WITH_CRYPTOCORE", "OFF") in {"OFF", "FALSE", "0"}, "Pristine comparison build must not enable CryptoCore")
        source = Path(self.args.baseline_source or old["CMAKE_HOME_DIRECTORY"]).resolve()
        need(source != self.repo and source == Path(old["CMAKE_HOME_DIRECTORY"]).resolve(),
             "Baseline build source directory is not the selected pristine source")
        if self.args.baseline_source_manifest:
            self.metadata["baseline_source"] = source_manifest(source, Path(self.args.baseline_source_manifest).resolve())
        else:
            # Require a clean tracked source at the exact commit when git is
            # available. An archive without provenance is an explicit gate.
            git = shutil.which("git")
            if git and (source / ".git").exists():
                head = subprocess.run([git, "-C", str(source), "rev-parse", "HEAD"], capture_output=True, text=True, check=True, timeout=30).stdout.strip()
                status = subprocess.run([git, "-C", str(source), "status", "--porcelain", "--untracked-files=all"], capture_output=True, text=True, check=True, timeout=30).stdout
                need(head == BASELINE and not status, "Baseline checkout must be clean and pinned to the required PR #990 commit")
                self.metadata["baseline_source"] = {"kind": "CLEAN_GIT_CHECKOUT", "commit": head}
            else:
                self.gates.append("BASELINE_ARCHIVE_PROVENANCE_NOT_PROVIDED: supply --baseline-source-manifest")
                self.metadata["baseline_source"] = {"kind": "UNVERIFIED_ARCHIVE", "path": str(source)}
        need(importlib.util.find_spec("json") is not None, "Python standard library unavailable")
        deps = self.execute("python-dependencies", [self.python, "-c",
            "import json,platform,pytest,jsonschema,cryptography,zmq; from importlib.metadata import version; "
            "print(json.dumps({'python':platform.python_version(),**{x:version(x) for x in ['pytest','jsonschema','cryptography','pyzmq']}}))"])
        need(deps["status"] == "PASS", "Selected Python lacks required preinstalled test dependencies; no downloads are performed")
        self.metadata["python_dependencies"] = json.loads(Path(deps["log"]).read_text())

    def run(self):
        self.preflight()
        for name, build, targets in [("build-candidate", self.build, []),
                                      ("build-baseline", self.baseline, ["--target", "btxd", "btx-cli"])]:
            result = self.execute(name, [self.cmake, "--build", build, "--config", self.args.build_config,
                                        "--parallel", str(self.args.jobs), *targets], timeout=self.args.build_timeout)
            need(result["status"] == "PASS", "Build failed; refusing to test stale executable output")
        binaries = {name: binary(self.build, name, self.args.build_config) for name in
                    ["btxd", "btx-cli", "btx-wallet", "btx-modeld", "btx-modelnet-crypto", "btx-cryptocore-tool", "btx-cryptocore-gateway"]}
        old_daemon, old_cli = (binary(self.baseline, name, self.args.build_config) for name in ["btxd", "btx-cli"])
        need(old_daemon != binaries["btxd"] and sha256(old_daemon) != sha256(binaries["btxd"]),
             "Mixed-version acceptance requires independently built different binaries")
        self.metadata["binaries"] = {name: {"path": str(path), "sha256": sha256(path)} for name, path in binaries.items()}
        self.metadata["baseline_binaries"] = {name: {"path": str(path), "sha256": sha256(path)} for name, path in [("btxd", old_daemon), ("btx-cli", old_cli)]}
        self.env["BTX_CRYPTOCORE_TOOL"] = str(binaries["btx-cryptocore-tool"])
        self.env["BTX_WALLET_TOOL"] = str(binaries["btx-wallet"])
        # The branch's functional framework selects binaries from environment,
        # not --bitcoind/--bitcoincli arguments. Override both naming aliases.
        for variable, name in [("BTXD", "btxd"), ("BITCOIND", "btxd"),
                               ("BTXCLI", "btx-cli"), ("BITCOINCLI", "btx-cli"),
                               ("BTXWALLET", "btx-wallet"), ("BITCOINWALLET", "btx-wallet")]:
            self.env[variable] = str(binaries[name])
        configuration = self.build / "test" / "config.ini"
        parsed = configparser.ConfigParser()
        need(parsed.read(configuration), "Functional framework config.ini unavailable")
        need(Path(parsed["environment"]["SRCDIR"]).resolve() == self.repo, "Functional configuration belongs to a different source tree")
        for name in ["ENABLE_WALLET", "ENABLE_MODELNET", "ENABLE_CLI", "ENABLE_WALLET_TOOL", "ENABLE_BITCOIND", "ENABLE_ZMQ"]:
            need(parsed.getboolean("components", name, fallback=False), f"Functional component missing: {name}")
        listed = self.execute("native-test-inventory", [self.ctest, "--test-dir", self.build,
                              "-C", self.args.build_config, "--show-only=json-v1"])
        need(listed["status"] == "PASS", "CTest inventory failed")
        inventory = json.loads(Path(listed["log"]).read_text())
        names = {row["name"] for row in inventory["tests"]}
        need(REQUIRED_NATIVE <= names, "Missing mandatory native tests: " + ", ".join(sorted(REQUIRED_NATIVE - names)))
        junit = self.artifacts / "native.xml"
        native = self.execute("native-components", [self.ctest, "--test-dir", self.build,
            "-C", self.args.build_config, "-R", "^cryptocore_", "--no-tests=error", "--output-on-failure",
            "--output-junit", junit, "--timeout", str(self.args.test_timeout), "--parallel", str(self.args.jobs)],
            timeout=self.args.test_timeout * len(names))
        self.cases(native, parse_junit(junit))
        observed = {case["id"].split(".")[-1] for case in native["cases"]}
        need(REQUIRED_NATIVE <= observed, "CTest output omitted a mandatory native case")
        entry = self.artifacts / "unittest_entry.py"
        entry.write_text(UNITTEST_ENTRY)
        unit_json = self.artifacts / "python-core.json"
        core = self.execute("python-cryptocore", [self.python, entry,
                              self.repo / "contrib" / "cryptocore" / "tests", unit_json])
        unit = json.loads(unit_json.read_text())
        need(unit["tests"] > 0, "No CryptoCore Python tests executed")
        self.cases(core, unit["cases"])
        native_cases = [case for case in core["cases"] if "NativeServiceTests." in case["id"]]
        need(native_cases and not any(case["status"] == "SKIP" for case in native_cases),
             "Real native Python bridge tests must execute; compiled-tool absence is not an allowed skip")
        swap_xml = self.artifacts / "python-swapnet.xml"
        swap = self.execute("python-swapnet", [self.python, "-m", "pytest", "-q", "-o", "addopts=",
                             self.repo / "contrib" / "swapnet" / "tests", "--junitxml", swap_xml])
        self.cases(swap, parse_junit(swap_xml))
        funcs = [
            ("wallet-protection", "wallet_cryptocore_protection.py", ["--wallet-tool=" + str(binaries["btx-wallet"])]),
            ("funded-custody", "feature_cryptocore_custody.py", ["--cryptocore-tool=" + str(binaries["btx-cryptocore-tool"])]),
            ("bcp1-slh-height", "wallet_bcp1_slh_height.py", ["--descriptors",
              "--report=" + str(self.artifacts / "bcp1-slh-height-evidence.json")]),
            ("optional-service-isolation", "feature_cryptocore_optional.py", []),
            ("mixed-version-consensus", "feature_cryptocore_consensus.py", ["--baseline-bitcoind=" + str(old_daemon),
              "--baseline-cli=" + str(old_cli), "--report=" + str(self.artifacts / "mixed-consensus.json")]),
        ]
        for index, (name, script, extra) in enumerate(funcs):
            tmp = self.artifacts / ("regtest-" + name)
            result = self.execute(name, [self.python, self.repo / "test" / "functional" / script,
                "--configfile=" + str(configuration), "--portseed=" + str(self.args.portseed + index * 10),
                "--tmpdir=" + str(tmp), "--timeout-factor=" + str(self.args.timeout_factor), *extra])
            if result["exit_code"] == 77:
                result["status"] = "SKIP"
                self.cases(result, [{"id": script, "status": "SKIP", "reason": "Functional framework returned 77; inspect bounded log"}])
            else:
                self.cases(result, [{"id": script, "status": result["status"], "reason": ""}])
            if name == "mixed-version-consensus" and result["status"] == "PASS":
                proof = json.loads((self.artifacts / "mixed-consensus.json").read_text())
                need(proof.get("historical_mainnet_replay") is False and proof.get("reorganization_and_reindex_passed") is True,
                     "Mixed-version report scope or completion is invalid")
                self.metadata["mixed_consensus"] = proof
            if name == "bcp1-slh-height" and result["status"] == "PASS":
                proof = json.loads((self.artifacts / "bcp1-slh-height-evidence.json").read_text())
                need(proof.get("activation_height") == 110 and
                     proof.get("standardized_confirmed_at_height") == 110 and
                     proof.get("same_unsigned_transaction_and_digest") is True and
                     proof.get("bcp_preserved_both_signature_encodings") is True and
                     proof.get("tip_108", {}).get("legacy", {}).get("allowed") is True and
                     proof.get("tip_108", {}).get("standardized", {}).get("allowed") is False and
                     proof.get("tip_109", {}).get("legacy", {}).get("allowed") is False and
                     proof.get("tip_109", {}).get("standardized", {}).get("allowed") is True,
                     "BCP/1 SLH height-boundary report is incomplete or invalid")
                self.metadata["bcp1_slh_height"] = proof
            if result["status"] == "PASS":
                need(not tmp.exists(),
                     "Successful functional test retained its temporary node/wallet data: " + name)
        self.completed = True

    def finish(self, error=None):
        if not self.completed and error is None:
            error = "Runner did not complete every required stage"
        if error:
            self.stages.append({"name": "runner", "status": "FAIL", "reason": str(error)})
        status, code = result_status(self.stages, self.gates, self.args.strict)
        document = {"format": "BTXCC-INTEGRATION-ACCEPTANCE-2", "status": status,
                    "started_at_utc": self.started, "finished_at_utc": dt.datetime.now(dt.timezone.utc).isoformat(),
                    "strict": self.args.strict, "metadata": self.metadata, "stages": self.stages,
                    "environment_gates": self.gates,
                    "production_qualified": False, "hardware_qualified": False,
                    "historical_mainnet_replay": False,
                    "scope": "Local software integration, deterministic fixtures and isolated native regtest; no external deployment qualification",
                    "artifacts": str(self.artifacts)}
        with self.report.open("x") as output:
            json.dump(document, output, indent=2)
            output.write("\n")
        print(f"{status}: {self.report}", flush=True)
        return code


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ["repo", "build", "baseline-build", "report"]:
        parser.add_argument("--" + name, required=True)
    parser.add_argument("--baseline-source")
    parser.add_argument("--baseline-source-manifest")
    parser.add_argument("--cmake", default="cmake")
    parser.add_argument("--ctest")
    parser.add_argument("--python", default=sys.executable)
    parser.add_argument("--python-path", action="append", default=[], help="Existing reviewed dependency directory; repeat as needed")
    parser.add_argument("--jobs", type=int, default=min(8, os.cpu_count() or 1))
    parser.add_argument("--build-config", default="Release")
    parser.add_argument("--test-timeout", type=int, default=1800)
    parser.add_argument("--build-timeout", type=int, default=7200)
    parser.add_argument("--timeout-factor", type=int, default=3)
    parser.add_argument("--portseed", type=int, default=681)
    parser.add_argument("--strict", action="store_true", help="Any skipped test or unverified source gate makes acceptance fail")
    args = parser.parse_args()
    if not 1 <= args.jobs <= 64 or not 60 <= args.test_timeout <= 14400 or not 60 <= args.build_timeout <= 28800:
        parser.error("jobs/timeouts outside finite supported ranges")
    if not 1 <= args.timeout_factor <= 10 or not 1 <= args.portseed <= 5000:
        parser.error("timeout factor or regtest portseed outside supported range")
    runner = None
    try:
        runner = Runner(args)
        runner.run()
    except Exception as error:
        if runner is not None:
            return runner.finish(error)
        parser.error(str(error))
    except KeyboardInterrupt:
        if runner is not None:
            runner.finish("Interrupted; no acceptance declared")
        return 130
    return runner.finish()


if __name__ == "__main__":
    raise SystemExit(main())
