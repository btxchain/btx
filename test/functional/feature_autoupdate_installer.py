#!/usr/bin/env python3
# Copyright (c) 2026 The BTX developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://opensource.org/license/mit/.
"""Self-contained regression harness for contrib/autoupdate/install.sh.

The harness fakes only the expensive build and signature tools. It runs the
real installer script against a local signed-manifest shape and live target
processes so process targeting and pre-stop failure behavior are observable.
"""

import hashlib
import json
import os
from pathlib import Path
import platform
import shutil
import signal
import subprocess
import sys
import tarfile
import tempfile
import textwrap
import time


REPO_ROOT = Path(__file__).resolve().parents[2]
INSTALLER = REPO_ROOT / "contrib" / "autoupdate" / "install.sh"

PROCESS_CODE = r"""
import os
from pathlib import Path
import signal
import sys
import time

datadir = Path(sys.argv[1].split("=", 1)[1])
datadir.mkdir(parents=True, exist_ok=True)
(datadir / "pid").write_text(str(os.getpid()), encoding="utf8")

def handle_term(signum, frame):
    (datadir / "term.received").write_text(str(signum), encoding="utf8")
    raise SystemExit(0)

signal.signal(signal.SIGTERM, handle_term)
while True:
    time.sleep(1)
"""


def write_executable(path, text):
    path.write_text(textwrap.dedent(text).lstrip(), encoding="utf8")
    path.chmod(0o755)


def run(cmd, **kwargs):
    return subprocess.run(cmd, check=True, text=True, **kwargs)


def create_source_repo(root):
    source = root / "source-repo"
    source.mkdir()
    (source / "README.md").write_text("fake BTX source\n", encoding="utf8")
    run(["git", "init", "-q"], cwd=source)
    run(["git", "config", "user.email", "test@example.invalid"], cwd=source)
    run(["git", "config", "user.name", "Auto Update Test"], cwd=source)
    run(["git", "add", "README.md"], cwd=source)
    run(["git", "commit", "-q", "-m", "initial"], cwd=source)
    commit = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=source, text=True).strip()
    return source, commit


def create_fake_tools(root):
    tools = root / "tools"
    tools.mkdir()

    write_executable(
        tools / "cmake",
        r"""
        #!/usr/bin/env python3
        import os
        from pathlib import Path
        import sys

        def append_log(message):
            log = os.environ.get("BTX_TEST_ACTION_LOG")
            if log:
                with open(log, "a", encoding="utf8") as out:
                    out.write(message + "\n")

        argv = sys.argv[1:]
        append_log("cmake " + " ".join(argv))

        if "--build" in argv:
            if os.environ.get("BTX_TEST_BUILD_FAIL") in {"1", "build"}:
                sys.exit(43)

            build_dir = Path(argv[argv.index("--build") + 1])
            bin_dir = build_dir / "bin"
            bin_dir.mkdir(parents=True, exist_ok=True)

            (bin_dir / "btxd").write_text('''#!/bin/sh
        if [ "${1:-}" = "--version" ]; then
          case "${BTX_TEST_BINARY_VERIFY_FAIL:-}" in
            btxd|all) exit 31 ;;
          esac
          echo "BTX fake btxd"
          exit 0
        fi
        # Restarted as a daemon: optionally simulate a crash-looping bad release so the installer's
        # health probe + rollback can be exercised; otherwise come up healthy and stay alive.
        datadir=""
        for arg in "$@"; do
          case "$arg" in -datadir=*) datadir="${arg#-datadir=}" ;; esac
        done
        if [ -n "$datadir" ]; then
          printf '%s\\n' "$$" > "$datadir/pid"
          # Every pid this release ran as, so a test can check that none of them outlives a rollback.
          printf '%s\\n' "$$" >> "$datadir/source-btxd.pids"
          if [ "${BTX_TEST_EXIT_ON_START:-0}" = "1" ]; then exit 42; fi
          # Healthy = leave a readiness marker. Unhealthy = stay alive (so the basic liveness check
          # passes) but never become ready, so the RPC health probe fails and triggers rollback.
          if [ "${BTX_TEST_RESTART_UNHEALTHY:-0}" != "1" ]; then
            : > "$datadir/node.ready"
          fi
        fi
        # Short sleeps so that when the test SIGTERMs this shell on cleanup, any orphaned child
        # sleep exits within ~1s instead of lingering. Trap TERM/INT for a prompt exit too.
        trap 'exit 0' TERM INT
        while : ; do sleep 1; done
        ''', encoding="utf8")
            (bin_dir / "btx-cli").write_text('''#!/bin/sh
        if [ "${1:-}" = "--version" ]; then
          case "${BTX_TEST_BINARY_VERIFY_FAIL:-}" in
            btx-cli|all) exit 32 ;;
          esac
          echo "BTX fake btx-cli"
          exit 0
        fi

        datadir=""
        stop_requested=0
        probe_requested=0
        for arg in "$@"; do
          case "$arg" in
            -datadir=*) datadir="${arg#-datadir=}" ;;
            stop) stop_requested=1 ;;
            uptime|getblockchaininfo) probe_requested=1 ;;
          esac
        done

        if [ "$stop_requested" = "1" ]; then
          printf 'btx-cli stop datadir=%s args=%s\n' "$datadir" "$*" >> "$BTX_TEST_ACTION_LOG"
          if [ -n "$datadir" ]; then
            printf 'stop\n' > "$datadir/stop.called"
            rm -f "$datadir/node.ready"
            if [ -f "$datadir/pid" ]; then
              kill -TERM "$(cat "$datadir/pid")" 2>/dev/null || true
            fi
          fi
          exit 0
        fi

        if [ "$probe_requested" = "1" ]; then
          # Healthy iff the daemon came up and left its readiness marker with a live pid.
          if [ -n "$datadir" ] && [ -f "$datadir/node.ready" ] && [ -f "$datadir/pid" ] && kill -0 "$(cat "$datadir/pid")" 2>/dev/null; then
            echo 1; exit 0
          fi
          exit 60
        fi

        printf 'btx-cli args=%s\n' "$*" >> "$BTX_TEST_ACTION_LOG"
        exit 0
        ''', encoding="utf8")
            (bin_dir / "btxd").chmod(0o755)
            (bin_dir / "btx-cli").chmod(0o755)
            for helper in ("btx-modeld", "btx-guardd"):
                (bin_dir / helper).write_text("#!/bin/sh\nexit 0\n", encoding="utf8")
                (bin_dir / helper).chmod(0o755)
            (bin_dir / "test_btx").write_text("not part of a release", encoding="utf8")
            (bin_dir / "test_btx").chmod(0o755)
            sys.exit(0)

        if os.environ.get("BTX_TEST_BUILD_FAIL") == "configure":
            sys.exit(42)

        if "-B" in argv:
            Path(argv[argv.index("-B") + 1]).mkdir(parents=True, exist_ok=True)
        sys.exit(0)
        """,
    )

    write_executable(
        tools / "openssl",
        r"""
        #!/bin/sh
        printf 'openssl %s\n' "$*" >> "$BTX_TEST_ACTION_LOG"
        exit 0
        """,
    )

    write_executable(
        tools / "pgrep",
        r"""
        #!/bin/sh
        printf '%s\n' "$*" >> "$BTX_TEST_PGREP_LOG"
        if [ -n "${BTX_TEST_PGREP_PIDS:-}" ]; then
          printf '%b\n' "$BTX_TEST_PGREP_PIDS"
          exit 0
        fi
        if [ -n "${BTX_TEST_PGREP_PID:-}" ]; then
          printf '%s\n' "$BTX_TEST_PGREP_PID"
          exit 0
        fi
        exit 1
        """,
    )

    write_executable(
        tools / "c++",
        r"""
        #!/bin/sh
        exit 0
        """,
    )

    write_executable(
        tools / "uname",
        r"""
        #!/bin/sh
        if [ "${BTX_TEST_UNAME_LINUX_X86_64:-0}" = "1" ]; then
          case "${1:-}" in
            -s) printf '%s\n' Linux ;;
            -m) printf '%s\n' x86_64 ;;
            *) printf '%s\n' Linux ;;
          esac
          exit 0
        fi
        exec /usr/bin/uname "$@"
        """,
    )

    write_executable(
        tools / "nvidia-smi",
        r"""
        #!/bin/sh
        version="${BTX_TEST_NVIDIA_SMI_CUDA_VERSION:-}"
        [ -n "$version" ] || exit 9
        printf '| NVIDIA-SMI test  Driver Version: test  CUDA Version: %s |\n' "$version"
        """,
    )

    return tools


def create_manifest(root, source_repo, commit):
    origin = root / "origin"
    origin.mkdir()
    manifest = {
        "version": "99.0.0",
        "repo_url": str(source_repo),
        "script_url": (origin / "install.sh").as_uri(),
        "sig_url": (origin / "version.txt.sig").as_uri(),
        "git_ref": commit,
        "git_commit": commit,
    }
    (origin / "version.txt").write_text(json.dumps(manifest), encoding="utf8")
    (origin / "version.txt.sig").write_text("signature\n", encoding="utf8")
    (origin / "install.sh").write_text("#!/bin/sh\nexit 0\n", encoding="utf8")
    pub = root / "release.pub"
    pub.write_text("fake pubkey\n", encoding="utf8")
    return origin, pub


def start_fake_node(datadir):
    proc = subprocess.Popen(
        [sys.executable, "-c", PROCESS_CODE, f"-datadir={datadir}"],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        text=True,
    )
    deadline = time.monotonic() + 5
    while time.monotonic() < deadline:
        if (datadir / "pid").exists():
            return proc
        if proc.poll() is not None:
            raise AssertionError(f"fake node exited early with {proc.returncode}")
        time.sleep(0.05)
    raise AssertionError("fake node did not write pid file")


def stop_process(proc):
    if proc.poll() is not None:
        return
    proc.terminate()
    try:
        proc.wait(timeout=5)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.wait(timeout=5)


class Scenario:
    def __init__(self, name, extra_env=None):
        self.name = name
        self.extra_env = extra_env or {}
        self.tmp = None
        self.target = None
        self.distractor = None

    def __enter__(self):
        self.tmp = Path(tempfile.mkdtemp(prefix=f"btx-autoupdate-{self.name}-"))
        self.source_repo, self.commit = create_source_repo(self.tmp)
        self.tools = create_fake_tools(self.tmp)
        self.origin, self.pub = create_manifest(self.tmp, self.source_repo, self.commit)
        self.target_datadir = self.tmp / "target-datadir"
        self.distractor_datadir = self.tmp / "distractor-datadir"
        self.target = start_fake_node(self.target_datadir)
        self.distractor = start_fake_node(self.distractor_datadir)
        self.action_log = self.tmp / "actions.log"
        self.pgrep_log = self.tmp / "pgrep.log"
        return self

    def __exit__(self, exc_type, exc, tb):
        stop_process(self.target)
        stop_process(self.distractor)
        shutil.rmtree(self.tmp)

    def run_installer(self, installer=INSTALLER):
        env = os.environ.copy()
        env.update(
            {
                "PATH": f"{self.tools}{os.pathsep}{env['PATH']}",
                "HOME": str(self.tmp / "home"),
                "TMPDIR": str(self.tmp / "tmp"),
                "BTX_MANIFEST_URL": (self.origin / "version.txt").as_uri(),
                "BTX_MANIFEST_SIG_URL": (self.origin / "version.txt.sig").as_uri(),
                "BTX_TRUSTED_ORIGIN": self.origin.as_uri(),
                "BTX_RELEASE_PUB": str(self.pub),
                "BTX_GIT_REF": self.commit,
                "BTX_INSTALL_ROOT": str(self.tmp / "install"),
                "BTX_LINK_DIR": str(self.tmp / "links"),
                "BTX_CACHE_ROOT": str(self.tmp / "cache"),
                "BTX_AUTO_RESTART": "0",
                "BTX_START_IF_STOPPED": "0",
                "BTX_ENSURE_RETAIN_INDEX": "0",
                "BTX_STOP_TIMEOUT_SECONDS": "2",
                "BTX_JOBS": "1",
                "BTX_AUTOUPDATE_PID": str(self.target.pid),
                "BTX_AUTOUPDATE_DATADIR": str(self.target_datadir),
                "BTX_AUTOUPDATE": "1",
                # The harness stubs openssl. The installer defaults to ml-dsa-44,
                # which needs btx-util and a release pubkey this fixture does not have.
                "BTX_AUTOUPDATE_PUBKEY_ALGO": "secp256k1",
                "BTX_UPDATER_TEST_ALLOW_NON_BTXD_PID": "1",
                "BTX_TEST_ACTION_LOG": str(self.action_log),
                "BTX_TEST_PGREP_LOG": str(self.pgrep_log),
                "BTX_TEST_PGREP_PID": str(self.distractor.pid),
            }
        )
        env.update(self.extra_env)
        (self.tmp / "tmp").mkdir(exist_ok=True)
        return subprocess.run(
            [str(installer)],
            cwd=self.tmp,
            env=env,
            text=True,
            capture_output=True,
            timeout=60,
        )


def assert_no_pgrep_call(scenario):
    if scenario.pgrep_log.exists() and scenario.pgrep_log.read_text(encoding="utf8").strip():
        raise AssertionError(f"installer called pgrep:\n{scenario.pgrep_log.read_text(encoding='utf8')}")


def assert_success(result):
    if result.returncode != 0:
        raise AssertionError(
            f"installer unexpectedly failed with {result.returncode}\nSTDOUT:\n{result.stdout}\nSTDERR:\n{result.stderr}"
        )


def assert_failure(result):
    if result.returncode == 0:
        raise AssertionError(f"installer unexpectedly succeeded\nSTDOUT:\n{result.stdout}\nSTDERR:\n{result.stderr}")


def test_explicit_pid_and_datadir_bypass_pgrep():
    with Scenario("exact-target") as scenario:
        result = scenario.run_installer()
        assert_success(result)
        scenario.target.wait(timeout=5)

        assert_no_pgrep_call(scenario)
        if scenario.distractor.poll() is not None:
            raise AssertionError("distractor process was stopped")
        if not (scenario.target_datadir / "stop.called").exists():
            raise AssertionError("target datadir did not receive stop command")
        if (scenario.distractor_datadir / "stop.called").exists():
            raise AssertionError("distractor datadir received stop command")


def test_build_failure_does_not_stop_target():
    with Scenario("build-fails", {"BTX_TEST_BUILD_FAIL": "build", "BTX_ENSURE_RETAIN_INDEX": "1"}) as scenario:
        result = scenario.run_installer()
        assert_failure(result)
        time.sleep(0.2)

        assert_no_pgrep_call(scenario)
        if scenario.target.poll() is not None:
            raise AssertionError("target process stopped after build failure")
        if (scenario.target_datadir / "stop.called").exists():
            raise AssertionError("stop command was issued after build failure")
        if (scenario.target_datadir / "btx.conf").exists():
            raise AssertionError("target config was mutated after build failure")


def test_binary_verification_failure_does_not_stop_target():
    with Scenario("binary-fails", {"BTX_TEST_BINARY_VERIFY_FAIL": "btxd", "BTX_ENSURE_RETAIN_INDEX": "1"}) as scenario:
        result = scenario.run_installer()
        assert_failure(result)
        time.sleep(0.2)

        assert_no_pgrep_call(scenario)
        if scenario.target.poll() is not None:
            raise AssertionError("target process stopped after binary verification failure")
        if (scenario.target_datadir / "stop.called").exists():
            raise AssertionError("stop command was issued after binary verification failure")
        if (scenario.target_datadir / "btx.conf").exists():
            raise AssertionError("target config was mutated after binary verification failure")


def test_manual_mode_refuses_ambiguous_processes():
    with Scenario("manual-ambiguous") as scenario:
        scenario.extra_env.update(
            {
                "BTX_AUTOUPDATE": "0",
                "BTX_AUTOUPDATE_PID": "",
                "BTX_AUTOUPDATE_DATADIR": "",
                "BTX_TEST_PGREP_PID": "",
                "BTX_TEST_PGREP_PIDS": f"{scenario.target.pid}\n{scenario.distractor.pid}",
            }
        )
        result = scenario.run_installer()
        assert_failure(result)
        time.sleep(0.2)

        if scenario.target.poll() is not None:
            raise AssertionError("target process stopped after ambiguous manual detection")
        if scenario.distractor.poll() is not None:
            raise AssertionError("distractor process stopped after ambiguous manual detection")
        if (scenario.target_datadir / "stop.called").exists():
            raise AssertionError("target received stop command after ambiguous manual detection")
        if (scenario.distractor_datadir / "stop.called").exists():
            raise AssertionError("distractor received stop command after ambiguous manual detection")


# A minimal btxd/btx-cli pair for a prebuilt tarball: --version works, the daemon writes a pid +
# readiness marker and stays alive, and btx-cli answers the health probe / stop. Mirrors the fake
# cmake-built binaries closely enough to drive the prebuilt install path.
PREBUILT_BTXD = """#!/bin/sh
if [ "${1:-}" = "--version" ]; then echo "BTX prebuilt btxd"; exit 0; fi
datadir=""
for arg in "$@"; do case "$arg" in -datadir=*) datadir="${arg#-datadir=}" ;; esac; done
if [ -n "$datadir" ]; then printf '%s\\n' "$$" > "$datadir/pid"; : > "$datadir/node.ready"; fi
trap 'exit 0' TERM INT
while : ; do sleep 1; done
"""

PREBUILT_BTXCLI = """#!/bin/sh
if [ "${1:-}" = "--version" ]; then echo "BTX prebuilt btx-cli"; exit 0; fi
datadir=""
probe=0
for arg in "$@"; do
  case "$arg" in
    -datadir=*) datadir="${arg#-datadir=}" ;;
    uptime|getblockchaininfo) probe=1 ;;
    stop) [ -n "$datadir" ] && { rm -f "$datadir/node.ready"; [ -f "$datadir/pid" ] && kill -TERM "$(cat "$datadir/pid")" 2>/dev/null; }; exit 0 ;;
  esac
done
if [ "$probe" = "1" ]; then
  if [ -n "$datadir" ] && [ -f "$datadir/node.ready" ] && [ -f "$datadir/pid" ] && kill -0 "$(cat "$datadir/pid")" 2>/dev/null; then echo 1; exit 0; fi
  exit 60
fi
exit 0
"""


PREBUILT_BAD_BTXD = """#!/bin/sh
if [ "${1:-}" = "--version" ]; then exit 137; fi
exit 1
"""


def host_platform_keys():
    """Mirror detect_platform_keys() in install.sh for this host."""
    sysname = platform.system()
    os_name = {"Linux": "linux", "Darwin": "darwin"}.get(sysname, sysname.lower())
    arch = platform.machine()
    if arch in ("amd64", "x86_64"):
        arch = "x86_64"
    elif arch in ("arm64", "aarch64"):
        arch = "aarch64"
    keys = []
    if os_name == "linux":
        libc = "musl" if (list(Path("/lib").glob("ld-musl-*")) or "musl" in (platform.libc_ver()[0] or "").lower()) else "glibc"
        keys.append(f"{os_name}-{arch}-{libc}")
        if arch == "aarch64":
            keys.append(f"{os_name}-arm64-{libc}")
    else:
        keys.append(f"{os_name}-{arch}")
        if arch == "aarch64":
            keys.append(f"{os_name}-arm64")
    return keys


def build_prebuilt_tarball(tmp, tar_path, *, bad_btxd=False):
    staging = tmp / f"prebuilt-staging-{tar_path.name}"
    bindir = staging / "bin"
    bindir.mkdir(parents=True)
    write_executable(bindir / "btxd", PREBUILT_BAD_BTXD if bad_btxd else PREBUILT_BTXD)
    write_executable(bindir / "btx-cli", PREBUILT_BTXCLI)
    with tarfile.open(tar_path, "w:gz") as tar:
        tar.add(bindir / "btxd", arcname="bin/btxd")
        tar.add(bindir / "btx-cli", arcname="bin/btx-cli")


def _kill_datadir_daemon(datadir):
    pidf = Path(datadir) / "pid"
    if pidf.exists():
        try:
            os.kill(int(pidf.read_text().strip()), signal.SIGTERM)
        except (OSError, ValueError):
            pass


def test_healthy_restart_passes_health_probe():
    with Scenario("healthy-restart", {"BTX_AUTO_RESTART": "1"}) as scenario:
        try:
            result = scenario.run_installer()
            assert_success(result)
            if not (scenario.target_datadir / "node.ready").exists():
                raise AssertionError("restarted node never reported healthy")
            if "rolled back" in (result.stdout + result.stderr):
                raise AssertionError(f"a healthy update was spuriously rolled back:\n{result.stderr}")
            # Observability: the status log records the run reaching a healthy completion (N3).
            status = scenario.tmp / "install" / "status.jsonl"
            if not status.exists():
                raise AssertionError("installer did not write a status log")
            status_text = status.read_text(encoding="utf8")
            for needle in ('"stage": "health-probe", "state": "healthy"', '"stage": "complete", "state": "ok"'):
                if needle not in status_text:
                    raise AssertionError(f"status log missing {needle!r}:\n{status_text}")
        finally:
            _kill_datadir_daemon(scenario.target_datadir)


def test_initially_stopped_node():
    for name, requested, exits in (("cold-start-exit", True, True),
                                   ("cold-start", True, False),
                                   ("leave-stopped", False, False)):
        with Scenario(name, {"BTX_AUTOUPDATE": "0", "BTX_AUTOUPDATE_PID": "",
                             "BTX_TEST_PGREP_PID": "", "BTX_START_IF_STOPPED": str(int(requested)),
                             "BTX_TEST_EXIT_ON_START": str(int(exits))}) as scenario:
            stop_process(scenario.target)
            (scenario.target_datadir / "pid").unlink()
            try:
                result = scenario.run_installer()
                status = [json.loads(line) for line in
                          (scenario.tmp / "install" / "status.jsonl").read_text().splitlines()]
                events = [(event["stage"], event["state"]) for event in status]
                launched = (scenario.target_datadir / "source-btxd.pids").exists()
                if launched != requested:
                    raise AssertionError(f"{name}: launched={launched}, expected {requested}")
                if exits:
                    assert_failure(result)
                    if ("health-probe", "failed") not in events or ("complete", "ok") in events:
                        raise AssertionError(f"{name}: {events}")
                else:
                    assert_success(result)
                    if ("complete", "ok") not in events or (("health-probe", "healthy") in events) != requested:
                        raise AssertionError(f"{name}: {events}")
            finally:
                if (scenario.target_datadir / "node.ready").exists():
                    _kill_datadir_daemon(scenario.target_datadir)


def test_failed_cold_start_keeps_previous_installation():
    with Scenario("cold-start-rollback", {"BTX_AUTOUPDATE": "0", "BTX_AUTOUPDATE_PID": "",
                                         "BTX_TEST_PGREP_PID": "", "BTX_START_IF_STOPPED": "1",
                                         "BTX_TEST_RESTART_UNHEALTHY": "1"}) as scenario:
        stop_process(scenario.target)
        (scenario.target_datadir / "pid").unlink()
        install = scenario.tmp / "install"
        previous = install / "releases" / "old"
        (previous / "bin").mkdir(parents=True)
        write_executable(previous / "bin" / "btxd",
                         '#!/bin/sh\nif [ "$1" = "--version" ]; then exit 0; fi\n'
                         'touch "$BTX_TEST_ACTION_LOG.previous-started"\n')
        write_executable(previous / "bin" / "btx-cli", '#!/bin/sh\nprintf "previous CLI\\n"\n')
        (previous / "manifest.json").write_text('{"git_commit": "old"}', encoding="utf-8")
        current = install / "current"
        current.symlink_to(previous, target_is_directory=True)

        try:
            result = scenario.run_installer()
            assert_failure(result)
            if not (scenario.target_datadir / "source-btxd.pids").is_file():
                raise AssertionError("the candidate never started")
            if ("health-probe", "failed") not in _status_events(install / "status.jsonl"):
                raise AssertionError(f"unexpected installer failure: {result.stderr}")
            if current.resolve() != previous.resolve():
                raise AssertionError(f"failed cold start left active release {current.resolve().name}, expected old")
            cli = scenario.tmp / "links" / "btx-cli"
            if subprocess.check_output([cli, "--version"], text=True).strip() != "previous CLI":
                raise AssertionError("public CLI did not return to the previous release")
            if scenario.action_log.with_suffix(".log.previous-started").exists():
                raise AssertionError("rollback unexpectedly started the previously stopped daemon")
            failed_pid = int((scenario.target_datadir / "source-btxd.pids").read_text(encoding="utf8").strip())
            if _pid_alive(failed_pid):
                raise AssertionError("the failed candidate is still running after rollback")
        finally:
            _kill_datadir_daemon(scenario.target_datadir)


def test_unhealthy_restart_triggers_rollback_path():
    # New binary stays up but never becomes RPC-healthy -> probe fails. With no previous release to
    # roll back to, the installer must abort (non-zero) with a health-probe message rather than
    # silently leaving the node on a bad binary.
    with Scenario("unhealthy-restart", {"BTX_AUTO_RESTART": "1", "BTX_TEST_RESTART_UNHEALTHY": "1"}) as scenario:
        try:
            result = scenario.run_installer()
            assert_failure(result)
            if "health probe" not in (result.stdout + result.stderr):
                raise AssertionError(f"expected a health-probe failure message; got:\n{result.stderr}")
        finally:
            _kill_datadir_daemon(scenario.target_datadir)



def _pid_alive(pid):
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    return True


def test_rollback_stops_the_release_that_failed_its_probe():
    # The new release starts but never answers the health probe. The rollback
    # starts the previous release on the same data directory, so it must stop
    # the failed daemon first; btxd itself refuses a second process on a
    # locked data directory.
    with Scenario("rollback-stop", {"BTX_AUTO_RESTART": "1", "BTX_TEST_RESTART_UNHEALTHY": "1",
                                    "BTX_HEALTH_TIMEOUT_SECONDS": "2"}) as scenario:
        install = scenario.tmp / "install"
        previous = install / "releases" / "old"
        (previous / "bin").mkdir(parents=True)
        write_executable(previous / "bin" / "btxd", PREBUILT_BTXD)
        write_executable(previous / "bin" / "btx-cli", PREBUILT_BTXCLI)
        (previous / "manifest.json").write_text('{"git_commit": "old"}', encoding="utf8")
        current = install / "current"
        current.symlink_to(previous)
        links = scenario.tmp / "links"
        links.mkdir()
        for tool in ("btxd", "btx-cli"):
            (links / tool).symlink_to(current / "bin" / tool)
        failed_pids = scenario.target_datadir / "source-btxd.pids"
        try:
            result = scenario.run_installer()
            assert_failure(result)
            output = result.stdout + result.stderr
            if "rolled back to the previous release" not in output or current.resolve() != previous.resolve():
                raise AssertionError(f"expected a rollback to the previous release:\n{output}")
            if not failed_pids.exists():
                raise AssertionError(f"the new release never started:\n{output}")
            alive = [pid for pid in map(int, failed_pids.read_text(encoding="utf8").split()) if _pid_alive(pid)]
            if alive:
                raise AssertionError(f"the release that failed its health probe still runs after the rollback (pid {alive})")
        finally:
            _kill_datadir_daemon(scenario.target_datadir)
            if failed_pids.exists():
                for pid in map(int, failed_pids.read_text(encoding="utf8").split()):
                    try:
                        os.kill(pid, signal.SIGTERM)
                    except OSError:
                        pass


def _status_events(path):
    return [(event["stage"], event["state"]) for event in
            map(json.loads, path.read_text(encoding="utf8").splitlines())]


def _check_running_release(*, already_current=False, same_commit_copy=False, unhealthy=False,
                           restart=True, intermediate=False, serving_current=False):
    with Scenario("running-release") as scenario:
        install = scenario.tmp / "install"
        current = install / "current"
        status = install / "status.jsonl"
        datadir = scenario.target_datadir
        pid_file = datadir / "pid"
        requested_pids = datadir / "source-btxd.pids"
        previous_pids = datadir / "previous-btxd.pids"
        stop_process(scenario.target)
        pid_file.unlink()

        # Stage through the normal installer with no node running, then simulate a service
        # manager starting the executable from its pinned release path.
        scenario.extra_env.update({"BTX_AUTOUPDATE": "0", "BTX_AUTOUPDATE_PID": "",
                                   "BTX_TEST_PGREP_PID": ""})
        assert_success(scenario.run_installer())
        requested = current.resolve()
        running = requested
        if not already_current or same_commit_copy:
            running = (install / "releases" / "previous-release").resolve()
            (running / "bin").mkdir(parents=True)
            previous_daemon = PREBUILT_BTXD.replace(
                ': > "$datadir/node.ready"',
                'printf "%s\\n" "$$" >> "$datadir/previous-btxd.pids"; : > "$datadir/node.ready"',
            )
            write_executable(running / "bin" / "btxd", previous_daemon)
            write_executable(running / "bin" / "btx-cli", PREBUILT_BTXCLI)
            (running / "manifest.json").write_text(
                json.dumps({"git_commit": scenario.commit if same_commit_copy else "a" * 40}),
                encoding="utf8",
            )

        if intermediate:
            staged = install / "releases" / "staged-intermediate"
            shutil.copytree(running, staged)
            staged_daemon = previous_daemon.replace("previous-btxd.pids", "intermediate-btxd.pids")
            write_executable(staged / "bin" / "btxd", staged_daemon)
            (staged / "manifest.json").write_text(json.dumps({"git_commit": "b" * 40}), encoding="utf8")
            current.unlink()
            current.symlink_to(staged)
        elif serving_current:
            current.unlink()
            current.symlink_to(running)
            shutil.rmtree(requested)

        scenario.target = subprocess.Popen([str(running / "bin" / "btxd"), f"-datadir={datadir}"])
        try:
            deadline = time.monotonic() + 5
            while not (datadir / "node.ready").exists():
                assert scenario.target.poll() is None and time.monotonic() < deadline
                time.sleep(0.05)
            assert int(pid_file.read_text(encoding="utf8")) == scenario.target.pid
            status.unlink()
            scenario.extra_env.update({
                "BTX_AUTOUPDATE": "1",
                "BTX_AUTOUPDATE_PID": str(scenario.target.pid),
                "BTX_AUTOUPDATE_BIN_DIR": str(running / "bin"),
                "BTX_AUTO_RESTART": str(int(restart)),
                "BTX_TEST_RESTART_UNHEALTHY": str(int(unhealthy)),
                "BTX_HEALTH_TIMEOUT_SECONDS": "2",
            })
            result = scenario.run_installer()
            events = _status_events(status)
            assert scenario.distractor.poll() is None
            if already_current:
                assert_success(result)
                assert ("complete", "already-current") in events
                assert ("stop-node", "begin") not in events
                assert scenario.target.poll() is None
            elif not restart:
                assert_success(result)
                assert ("complete", "already-current") not in events, events
                assert ("stop-node", "begin") not in events and scenario.target.poll() is None, (
                    f"restart-disabled updater stopped the running daemon: pid_alive={scenario.target.poll() is None}"
                )
                assert ("restart", "pending") in events
                assert "running node still needs a restart" in result.stdout
                if intermediate:
                    assert current.resolve() == staged.resolve()
                if serving_current:
                    assert current.resolve() == running
                    assert (requested / "bin" / "btxd").is_file()
                assert scenario.target.poll() is None
            elif unhealthy:
                assert ("rollback", "begin") in events, events
                assert_failure(result)
                assert current.resolve() == running, f"rollback started {current.resolve().name}, expected {running.name}"
                failed_pid = int(requested_pids.read_text(encoding="utf8").strip())
                assert not _pid_alive(failed_pid)
            else:
                assert_success(result)
                assert ("health-probe", "healthy") in events, events
                assert ("complete", "ok") in events
                assert current.resolve() == requested

            active_pid = int(pid_file.read_text(encoding="utf8"))
            if restart and not already_current:
                scenario.target.wait(timeout=5)
                assert active_pid != scenario.target.pid and _pid_alive(active_pid)
                expected = previous_pids if unhealthy else requested_pids
                assert int(expected.read_text(encoding="utf8").splitlines()[-1]) == active_pid
            else:
                assert active_pid == scenario.target.pid
        finally:
            _kill_datadir_daemon(datadir)


def test_already_current_running_release_does_not_restart():
    _check_running_release(already_current=True)


def test_already_current_running_release_in_another_tree_does_not_restart():
    _check_running_release(already_current=True, same_commit_copy=True)


def test_already_installed_release_replaces_the_old_running_daemon():
    _check_running_release()


def test_already_installed_release_rolls_back_to_the_old_running_daemon():
    _check_running_release(unhealthy=True)


def test_already_installed_release_reports_pending_restart_when_disabled():
    _check_running_release(restart=False)


def test_restart_disabled_keeps_the_current_serving_release():
    _check_running_release(restart=False, serving_current=True)


def test_three_version_rollback_recovers_the_running_daemon():
    _check_running_release(intermediate=True, unhealthy=True)


def test_three_version_healthy_upgrade_activates_the_new_daemon():
    _check_running_release(intermediate=True)


def test_three_version_upgrade_can_stage_without_restarting():
    _check_running_release(intermediate=True, restart=False)


def test_rolled_back_version_is_not_retried_on_every_check():
    # After a rollback the previous release runs again, and its btxd launches the installer again
    # on its next check for the same manifest. Inside the backoff that run must not stop the node.
    with Scenario("rollback-backoff", {"BTX_AUTO_RESTART": "1", "BTX_TEST_RESTART_UNHEALTHY": "1",
                                       "BTX_HEALTH_TIMEOUT_SECONDS": "2"}) as scenario:
        install = scenario.tmp / "install"
        previous = install / "releases" / "old"
        (previous / "bin").mkdir(parents=True)
        write_executable(previous / "bin" / "btxd", PREBUILT_BTXD)
        write_executable(previous / "bin" / "btx-cli", PREBUILT_BTXCLI)
        (previous / "manifest.json").write_text('{"git_commit": "old"}', encoding="utf8")
        current = install / "current"
        current.symlink_to(previous)
        record = install / "update-backoff.json"
        status = install / "status.jsonl"
        node_pid = scenario.target_datadir / "pid"
        failed_pids = scenario.target_datadir / "source-btxd.pids"

        def read_record():
            if not record.exists():
                raise AssertionError("the rollback left no update-backoff record")
            return json.loads(record.read_text(encoding="utf8"))

        def relaunch_from_running_node(env):
            # The node that runs now launches the installer for the same manifest.
            scenario.extra_env.update(env)
            scenario.extra_env["BTX_AUTOUPDATE_PID"] = node_pid.read_text(encoding="utf8").strip()
            status.unlink(missing_ok=True)
            return scenario.run_installer()

        try:
            result = scenario.run_installer()
            assert_failure(result)
            if "rolled back to the previous release" not in result.stdout + result.stderr:
                raise AssertionError(f"expected a rollback:\n{result.stdout}\n{result.stderr}")
            got = read_record()
            if (got.get("version"), got.get("commit"), got.get("count")) != ("99.0.0", scenario.commit, 1):
                raise AssertionError(f"unexpected update-backoff record: {got!r}")

            # Same manifest, inside the backoff: skipped before the stop stage.
            old_pid = int(node_pid.read_text(encoding="utf8").strip())
            result = relaunch_from_running_node({})
            assert_success(result)
            events = _status_events(status)
            if ("update-backoff", "skipped") not in events or ("stop-node", "begin") in events:
                raise AssertionError(f"the rolled-back version was retried at once: {events}")
            if not _pid_alive(old_pid) or current.resolve() != previous.resolve():
                raise AssertionError("the skipped run touched the running node or the active release")

            # After the backoff the next run tries again, and a second rollback makes the count 2.
            result = relaunch_from_running_node({"BTX_UPDATE_BACKOFF_SECONDS": "0"})
            assert_failure(result)
            if ("stop-node", "begin") not in _status_events(status) or read_record().get("count") != 2:
                raise AssertionError(f"expected a second attempt and rollback: {read_record()!r}")

            # A manual run clears the record and installs the release.
            result = relaunch_from_running_node({"BTX_AUTOUPDATE": "0", "BTX_UPDATE_BACKOFF_SECONDS": "3600",
                                                 "BTX_TEST_RESTART_UNHEALTHY": "0"})
            assert_success(result)
            if record.exists() or current.resolve() == previous.resolve():
                raise AssertionError("a manual run did not clear the record and install the release")
        finally:
            _kill_datadir_daemon(scenario.target_datadir)
            if failed_pids.exists():
                for pid in map(int, failed_pids.read_text(encoding="utf8").split()):
                    try:
                        os.kill(pid, signal.SIGTERM)
                    except OSError:
                        pass


def test_failed_activation_restarts_previous_release():
    with Scenario("activation-swap", {"BTX_AUTO_RESTART": "1"}) as scenario:
        install = scenario.tmp / "install"
        previous = install / "releases" / "old"
        (previous / "bin").mkdir(parents=True)
        write_executable(previous / "bin" / "btxd", PREBUILT_BTXD)
        write_executable(previous / "bin" / "btx-cli", PREBUILT_BTXCLI)
        (previous / "manifest.json").write_text('{"git_commit": "old"}', encoding="utf8")
        current = install / "current"
        current.symlink_to(previous)
        links = scenario.tmp / "links"
        links.mkdir()
        for tool in ("btxd", "btx-cli"):
            (links / tool).symlink_to(current / "bin" / tool)
        _add_prebuilt_to_manifest(scenario)

        # Replace only the pointer-swap call in a disposable copy of the installer.
        # The fault remains armed through recovery and leaves the active pointer in place.
        faulted = scenario.tmp / "installer-swap-fault.sh"
        source = INSTALLER.read_text(encoding="utf8")
        swap = "os.replace(tmp, link)"
        if source.count(swap) != 1:
            raise AssertionError("cannot locate the updater's current-pointer swap")
        lines = source.splitlines(keepends=True)
        for i, line in enumerate(lines):
            if line.strip() == swap:
                indent = line[:len(line) - len(line.lstrip())]
                lines[i:i] = [
                    indent + 'if os.path.basename(link) == "current":\n',
                    indent + '    print("fixture: refused current swap", file=sys.stderr)\n',
                    indent + '    raise OSError("fixture current swap fault")\n',
                ]
                break
        write_executable(faulted, "".join(lines))

        def assert_rpc():
            run([str(links / "btx-cli"), f"-datadir={scenario.target_datadir}", "uptime"],
                timeout=5, capture_output=True)

        try:
            result = scenario.run_installer(faulted)
            assert_failure(result)
            scenario.target.wait(timeout=5)
            output = result.stdout + result.stderr
            if output.count("fixture: refused current swap") != 1 or current.resolve() != previous.resolve():
                raise AssertionError(f"unexpected activation path or current pointer:\n{output}")
            if not (scenario.target_datadir / "node.ready").exists():
                raise AssertionError(f"the previous release did not restart after the swap failed:\n{output}")
            assert_rpc()
            if list(install.glob("current.tmp.*")):
                raise AssertionError("failed swap left a temporary current link")

            scenario.extra_env["BTX_AUTOUPDATE_PID"] = (scenario.target_datadir / "pid").read_text().strip()
            # The failed activation was a rollback; retry as if its backoff had passed.
            scenario.extra_env["BTX_UPDATE_BACKOFF_SECONDS"] = "0"
            assert_success(scenario.run_installer())
            if current.resolve() == previous.resolve():
                raise AssertionError("healthy retry did not activate the new release")
            assert_rpc()
            if scenario.distractor.poll() is not None:
                raise AssertionError("activation touched the distractor process")
        finally:
            _kill_datadir_daemon(scenario.target_datadir)



def test_unusable_previous_release_leaves_running_node_untouched():
    with Scenario("broken-rollback", {"BTX_AUTO_RESTART": "1"}) as scenario:
        install = scenario.tmp / "install"
        previous = install / "releases" / "broken"
        (previous / "bin").mkdir(parents=True)
        for tool in ("btxd", "btx-cli"):
            write_executable(previous / "bin" / tool, '#!/bin/sh\nexec "$0.real" "$@"\n')
        (previous / "manifest.json").write_text('{"git_commit": "old"}', encoding="utf8")
        current = install / "current"
        current.symlink_to(previous)
        links = scenario.tmp / "links"
        links.mkdir()
        launcher = links / "btx-cli"
        write_executable(launcher, PREBUILT_BTXCLI)
        original = launcher.read_bytes()
        _add_prebuilt_to_manifest(scenario)
        try:
            result = scenario.run_installer()
            if scenario.target.poll() is not None or (scenario.target_datadir / "term.received").exists():
                raise AssertionError("installer stopped the node without a usable rollback release")
            assert_failure(result)
            output = result.stdout + result.stderr
            if "could not prepare release activation" not in output:
                raise AssertionError(f"unexpected activation failure:\n{output}")
            if current.resolve() != previous.resolve() or launcher.is_symlink() or launcher.read_bytes() != original:
                raise AssertionError("failed preparation changed the active release or public launcher")
            if scenario.distractor.poll() is not None:
                raise AssertionError("activation touched the distractor process")
        finally:
            _kill_datadir_daemon(scenario.target_datadir)



def test_macos_packaged_daemon_identity():
    with tempfile.TemporaryDirectory(prefix="btx-packaged-pid-") as tmp:
        root = Path(tmp).resolve()
        package = root / "with spaces"
        (package / "bin").mkdir(parents=True)
        (package / "libexec").mkdir()
        write_executable(package / "bin" / "btxd", "#!/bin/sh\nexit 0\n")
        executable = package / "libexec" / "btxd.real"
        source = root / "probe.c"
        source.write_text("#include <unistd.h>\nint main(void) { for (;;) pause(); }\n", encoding="utf8")
        run(["cc", str(source), "-o", str(executable)], timeout=20)
        unrelated = root / "btxd.real"
        shutil.copy2(executable, unrelated)
        datadir = root / "data with spaces"
        residual = '-uacomment=two words "quoted"'
        node = subprocess.Popen([str(executable), "-regtest", f"-datadir={datadir}", residual])
        other = subprocess.Popen([str(unrelated), "-regtest"])
        try:
            result = subprocess.run([
                "bash", "-c", """
set -eu
source "$1"
[[ "$(extract_runtime_flags "$2" --packaged-executable)" == "$4" ]]
require_btxd_like_process "$2"
flags=$(extract_runtime_flags "$2")
printf '%s\n' "$flags" | grep -Fx "DATADIR=$5"
printf '%s\n' "$flags" | grep -Fx "RESIDUAL=$6"
if require_btxd_like_process "$3" >/dev/null 2>&1; then
    exit 2
fi
""", "packaged-identity", str(INSTALLER), str(node.pid), str(other.pid), str(executable), str(datadir), residual,
            ], capture_output=True, text=True, timeout=10)
            assert_success(result)
        finally:
            stop_process(node)
            stop_process(other)


def _prebuilt_manifest_entry(scenario, name, *, bad_btxd=False, with_sha256=True):
    tar_path = scenario.origin / f"{name}.tar.gz"
    build_prebuilt_tarball(scenario.tmp, tar_path, bad_btxd=bad_btxd)
    sig_path = scenario.origin / f"{name}.tar.gz.sig"
    sig_path.write_text("signature\n", encoding="utf8")
    entry = {"url": tar_path.as_uri(), "sig_url": sig_path.as_uri()}
    if with_sha256:
        entry["sha256"] = hashlib.sha256(tar_path.read_bytes()).hexdigest()
    return entry


def _add_prebuilt_to_manifest(scenario, *, bad_btxd=False, with_sha256=True):
    """Augment the scenario's signed manifest with a prebuilt entry for this host, returning the
    platform key used."""
    key = host_platform_keys()[0]
    manifest = json.loads((scenario.origin / "version.txt").read_text(encoding="utf8"))
    manifest["prebuilt"] = {key: _prebuilt_manifest_entry(scenario, "btx-prebuilt", bad_btxd=bad_btxd,
                                                          with_sha256=with_sha256)}
    (scenario.origin / "version.txt").write_text(json.dumps(manifest), encoding="utf8")
    return key


def test_prebuilt_binary_is_used_without_source_build():
    with Scenario("prebuilt", {"BTX_AUTO_RESTART": "1"}) as scenario:
        try:
            key = _add_prebuilt_to_manifest(scenario)
            result = scenario.run_installer()
            assert_success(result)

            # The installed release came from the signed prebuilt, not a source build.
            release_manifest = json.loads((scenario.tmp / "install" / "current" / "manifest.json").read_text(encoding="utf8"))
            if release_manifest.get("source") != "prebuilt":
                raise AssertionError(f"expected source=prebuilt, got {release_manifest!r}")
            if release_manifest.get("platform") != key:
                raise AssertionError(f"expected platform={key}, got {release_manifest.get('platform')!r}")

            # No source build was performed.
            actions = scenario.action_log.read_text(encoding="utf8") if scenario.action_log.exists() else ""
            if "cmake --build" in actions or "--build" in actions:
                raise AssertionError(f"source build ran despite a usable prebuilt:\n{actions}")

            # Health probe passed and observability recorded the prebuilt install.
            status = (scenario.tmp / "install" / "status.jsonl").read_text(encoding="utf8")
            if '"stage": "prebuilt", "state": "installed"' not in status:
                raise AssertionError(f"status log missing prebuilt install:\n{status}")
            if not (scenario.target_datadir / "node.ready").exists():
                raise AssertionError("prebuilt node never reported healthy")
        finally:
            _kill_datadir_daemon(scenario.target_datadir)


def configure_runtime_only_path(scenario):
    """Allow runtime utilities and fixture verifiers, with no CMake or compiler."""
    runtime_path = scenario.tmp / "runtime-only"
    runtime_path.mkdir()
    for utility in (
        "awk", "bash", "basename", "cat", "cp", "curl", "date", "dirname", "git", "grep", "head", "ldd", "ls",
        "gzip", "mkdir", "mktemp", "mv", "nohup", "ps", "readlink", "rm", "sed", "sha256sum", "shasum", "sleep", "tar", "tr",
    ):
        executable = shutil.which(utility)
        if executable:
            (runtime_path / utility).symlink_to(executable)
    (runtime_path / "python3").symlink_to(sys.executable)
    for utility in ("nvidia-smi", "openssl", "pgrep", "uname"):
        (runtime_path / utility).symlink_to(scenario.tools / utility)
    scenario.extra_env["PATH"] = str(runtime_path)
    scenario.extra_env["BTX_MIN_FREE_GB"] = "0"


def test_prebuilt_installs_without_source_build_tools():
    with Scenario("prebuilt-runtime-only", {"BTX_AUTO_RESTART": "1"}) as scenario:
        try:
            key = _add_prebuilt_to_manifest(scenario)
            configure_runtime_only_path(scenario)
            result = scenario.run_installer()
            assert_success(result)

            manifest = json.loads((scenario.tmp / "install" / "current" / "manifest.json").read_text(encoding="utf8"))
            assert manifest["source"] == "prebuilt"
            assert manifest["platform"] == key
            assert manifest["git_commit"] == scenario.commit
            assert scenario.target.wait(timeout=5) == 0
            assert scenario.distractor.poll() is None
            assert (scenario.target_datadir / "node.ready").is_file()
            status = (scenario.tmp / "install" / "status.jsonl").read_text(encoding="utf8")
            assert '"stage": "health-probe", "state": "healthy"' in status
            actions = scenario.action_log.read_text(encoding="utf8")
            assert "cmake" not in actions
            assert actions.count("openssl ") == 2
        finally:
            _kill_datadir_daemon(scenario.target_datadir)


def test_runtime_only_host_preserves_running_release_on_failed_prebuilt():
    with Scenario("runtime-only-prebuilt-refusal") as scenario:
        key = _add_prebuilt_to_manifest(scenario)
        config = scenario.origin / "version.txt"
        manifest = json.loads(config.read_text(encoding="utf8"))
        manifest["prebuilt"][key]["sha256"] = "0" * 64
        config.write_text(json.dumps(manifest), encoding="utf8")
        configure_runtime_only_path(scenario)
        install_root = scenario.tmp / "install"
        previous = install_root / "releases" / "previous"
        (previous / "bin").mkdir(parents=True)
        write_executable(previous / "bin" / "btxd", PREBUILT_BTXD)
        write_executable(previous / "bin" / "btx-cli", PREBUILT_BTXCLI)
        previous_manifest = previous / "manifest.json"
        previous_manifest.write_text('{"git_commit": "previous"}', encoding="utf8")
        (install_root / "current").symlink_to(previous, target_is_directory=True)
        result = scenario.run_installer()
        assert_failure(result)
        output = result.stdout + result.stderr
        assert "prebuilt sha256 mismatch" in output, output
        assert "missing required command: cmake" in output, output
        assert (scenario.tmp / "install" / "current").resolve() == previous.resolve()
        assert scenario.target.poll() is None
        assert scenario.distractor.poll() is None
        assert not (scenario.target_datadir / "stop.called").exists()
        actions = scenario.action_log.read_text(encoding="utf8")
        assert actions.count("openssl ") == 1
        assert "cmake" not in actions


def test_cuda13_prebuilt_is_preferred_over_generic_linux():
    with Scenario(
        "prebuilt-cuda13",
        {
            "BTX_AUTO_RESTART": "1",
            "BTX_TEST_UNAME_LINUX_X86_64": "1",
            "BTX_TEST_NVIDIA_SMI_CUDA_VERSION": "13.2",
        },
    ) as scenario:
        try:
            manifest_path = scenario.origin / "version.txt"
            manifest = json.loads(manifest_path.read_text(encoding="utf8"))
            manifest["prebuilt"] = {
                "linux-x86_64-glibc": _prebuilt_manifest_entry(
                    scenario, "btx-prebuilt-generic-bad", bad_btxd=True
                ),
                "linux-x86_64-cuda12": _prebuilt_manifest_entry(
                    scenario, "btx-prebuilt-cuda12-bad", bad_btxd=True
                ),
                "linux-x86_64-cuda13": _prebuilt_manifest_entry(
                    scenario, "btx-prebuilt-cuda13"
                ),
            }
            manifest_path.write_text(json.dumps(manifest), encoding="utf8")

            result = scenario.run_installer()
            assert_success(result)
            release_manifest = json.loads(
                (scenario.tmp / "install" / "current" / "manifest.json").read_text(encoding="utf8")
            )
            if release_manifest.get("platform") != "linux-x86_64-cuda13":
                raise AssertionError(f"CUDA 13 archive was not preferred: {release_manifest!r}")
            actions = scenario.action_log.read_text(encoding="utf8") if scenario.action_log.exists() else ""
            if "--build" in actions:
                raise AssertionError(f"source build ran despite a usable CUDA 13 prebuilt:\n{actions}")
        finally:
            _kill_datadir_daemon(scenario.target_datadir)


def test_cuda12_prebuilt_is_preferred_over_generic_linux():
    with Scenario(
        "prebuilt-cuda12",
        {
            "BTX_AUTO_RESTART": "1",
            "BTX_TEST_UNAME_LINUX_X86_64": "1",
            "BTX_TEST_NVIDIA_SMI_CUDA_VERSION": "12.9",
        },
    ) as scenario:
        try:
            manifest_path = scenario.origin / "version.txt"
            manifest = json.loads(manifest_path.read_text(encoding="utf8"))
            manifest["prebuilt"] = {
                "linux-x86_64-glibc": _prebuilt_manifest_entry(
                    scenario, "btx-prebuilt-generic-bad", bad_btxd=True
                ),
                "linux-x86_64-cuda12": _prebuilt_manifest_entry(
                    scenario, "btx-prebuilt-cuda12"
                ),
                # A CUDA 12 driver must not attempt this newer flavor.
                "linux-x86_64-cuda13": _prebuilt_manifest_entry(
                    scenario, "btx-prebuilt-cuda13-bad", bad_btxd=True
                ),
            }
            manifest_path.write_text(json.dumps(manifest), encoding="utf8")

            result = scenario.run_installer()
            assert_success(result)
            release_manifest = json.loads(
                (scenario.tmp / "install" / "current" / "manifest.json").read_text(encoding="utf8")
            )
            if release_manifest.get("platform") != "linux-x86_64-cuda12":
                raise AssertionError(f"CUDA 12 archive was not preferred: {release_manifest!r}")
        finally:
            _kill_datadir_daemon(scenario.target_datadir)


def test_prebuilt_falls_back_to_source_when_disabled():
    with Scenario("prebuilt-disabled", {"BTX_AUTO_RESTART": "1", "BTX_PREFER_PREBUILT": "0"}) as scenario:
        try:
            _add_prebuilt_to_manifest(scenario)
            result = scenario.run_installer()
            assert_success(result)
            # With prebuilt disabled, the source-build path runs (cmake invoked) and the release is
            # marked as a source build.
            actions = scenario.action_log.read_text(encoding="utf8") if scenario.action_log.exists() else ""
            if "--build" not in actions:
                raise AssertionError(f"expected a source build when prebuilt disabled:\n{actions}")
            release_manifest = json.loads((scenario.tmp / "install" / "current" / "manifest.json").read_text(encoding="utf8"))
            if release_manifest.get("source") == "prebuilt":
                raise AssertionError("used prebuilt despite BTX_PREFER_PREBUILT=0")
        finally:
            _kill_datadir_daemon(scenario.target_datadir)


def test_source_build_installs_the_model_helpers():
    # btxd starts btx-modeld and btx-guardd from its own directory. A release
    # tree without them is a node without ModelNet after the update.
    with Scenario("source-helpers", {"BTX_AUTO_RESTART": "1"}) as scenario:
        try:
            assert_success(scenario.run_installer())
            bin_dir = scenario.tmp / "install" / "current" / "bin"
            for tool in ("btxd", "btx-cli", "btx-modeld", "btx-guardd"):
                if not os.access(bin_dir / tool, os.X_OK):
                    raise AssertionError(f"{tool} is missing in {sorted(p.name for p in bin_dir.iterdir())}")
            if (bin_dir / "test_btx").exists():
                raise AssertionError("a test program was installed")
        finally:
            _kill_datadir_daemon(scenario.target_datadir)


def _sha256_file(path):
    import hashlib
    return hashlib.sha256(path.read_bytes()).hexdigest()


def test_pinned_manifest_ignores_url_and_version_overrides():
    with Scenario(
        "pinned-manifest",
        {"BTX_AUTOUPDATE_PUBKEY_ALGO": "secp256k1"},
    ) as scenario:
        pinned_body = scenario.tmp / "pinned-version.txt"
        pinned_sig = scenario.tmp / "pinned-version.txt.sig"
        pinned_body.write_bytes((scenario.origin / "version.txt").read_bytes())
        pinned_sig.write_bytes((scenario.origin / "version.txt.sig").read_bytes())
        digest = _sha256_file(pinned_body)

        # A later refetch of the published URL must not replace the pinned body.
        replaced = json.loads(pinned_body.read_text(encoding="utf8"))
        replaced["version"] = "1.0.0"
        replaced["repo_url"] = "https://evil.example/not-the-repo"
        replaced["release_tag"] = "evil-tag"
        (scenario.origin / "version.txt").write_text(json.dumps(replaced), encoding="utf8")

        scenario.extra_env.update(
            {
                "BTX_PINNED_MANIFEST_PATH": str(pinned_body),
                "BTX_PINNED_MANIFEST_SIG_PATH": str(pinned_sig),
                "BTX_PINNED_MANIFEST_SHA256": digest,
                "BTX_MANIFEST_URL": "http://127.0.0.1:9/replaced-version.txt",
                "BTX_MANIFEST_SIG_URL": "http://127.0.0.1:9/replaced-version.txt.sig",
                "BTX_VERSION": "0.0.1",
                "BTX_REPO_URL": "https://evil.example/not-the-repo",
                "BTX_RELEASE_TAG": "evil-tag",
            }
        )
        result = scenario.run_installer()
        assert_success(result)
        output = result.stdout + result.stderr
        if "Version: 99.0.0" not in output:
            raise AssertionError(f"pinned version was not used:\n{output}")
        if "evil.example" in output or "evil-tag" in output or "Version: 0.0.1" in output:
            raise AssertionError(f"caller override replaced the pinned manifest:\n{output}")
        watermark = scenario.target_datadir / "autoupdate" / "highest-accepted-version"
        if watermark.read_text(encoding="utf8").strip() != "99.0.0":
            raise AssertionError(f"highest accepted version was not persisted: {watermark.read_text(encoding='utf8')!r}")

        lower = json.loads(pinned_body.read_text(encoding="utf8"))
        lower["version"] = "1.2.3"
        lower_body = scenario.tmp / "pinned-lower.txt"
        lower_sig = scenario.tmp / "pinned-lower.txt.sig"
        lower_body.write_text(json.dumps(lower), encoding="utf8")
        lower_sig.write_text("signature\n", encoding="utf8")
        scenario.extra_env.update(
            {
                "BTX_PINNED_MANIFEST_PATH": str(lower_body),
                "BTX_PINNED_MANIFEST_SIG_PATH": str(lower_sig),
                "BTX_PINNED_MANIFEST_SHA256": _sha256_file(lower_body),
            }
        )
        downgrade = scenario.run_installer()
        assert_failure(downgrade)
        if "lower than previously accepted" not in (downgrade.stdout + downgrade.stderr):
            raise AssertionError(
                f"expected a downgrade refusal; got:\n{downgrade.stdout}\n{downgrade.stderr}"
            )


def test_unreadable_highest_accepted_version_is_refused():
    # A floor path that exists but is not a readable file is not a missing
    # floor: btxd pauses auto-update for it (ReadHighestAcceptedVersion), and
    # the installer must refuse the manifest too, without replacing the path
    # or writing into it.
    for kind in ("directory", "dangling-symlink"):
        with Scenario(f"floor-{kind}") as scenario:
            watermark = scenario.target_datadir / "autoupdate" / "highest-accepted-version"
            watermark.parent.mkdir(parents=True, exist_ok=True)
            missing = scenario.tmp / "missing-floor"
            if kind == "directory":
                watermark.mkdir()
            else:
                watermark.symlink_to(missing)
            result = scenario.run_installer()
            assert_failure(result)
            output = result.stdout + result.stderr
            if "highest accepted version state is unreadable" not in output:
                raise AssertionError(f"expected an unreadable-floor refusal for the {kind}; got:\n{output}")
            if kind == "directory" and any(watermark.iterdir()):
                raise AssertionError("installer wrote into the floor directory")
            if kind == "dangling-symlink" and (not watermark.is_symlink() or missing.exists()):
                raise AssertionError("installer replaced or followed the dangling floor link")


def test_pinned_manifest_digest_mismatch_aborts():
    with Scenario(
        "pinned-digest",
        {"BTX_AUTOUPDATE_PUBKEY_ALGO": "secp256k1"},
    ) as scenario:
        pinned_body = scenario.tmp / "pinned-version.txt"
        pinned_sig = scenario.tmp / "pinned-version.txt.sig"
        pinned_body.write_bytes((scenario.origin / "version.txt").read_bytes())
        pinned_sig.write_bytes((scenario.origin / "version.txt.sig").read_bytes())
        scenario.extra_env.update(
            {
                "BTX_PINNED_MANIFEST_PATH": str(pinned_body),
                "BTX_PINNED_MANIFEST_SIG_PATH": str(pinned_sig),
                "BTX_PINNED_MANIFEST_SHA256": "0" * 64,
                "BTX_MANIFEST_URL": "http://127.0.0.1:9/replaced-version.txt",
                "BTX_MANIFEST_SIG_URL": "http://127.0.0.1:9/replaced-version.txt.sig",
            }
        )
        result = scenario.run_installer()
        assert_failure(result)
        if "digest does not match" not in (result.stdout + result.stderr):
            raise AssertionError(f"expected a digest mismatch; got:\n{result.stdout}\n{result.stderr}")


def test_unpinned_manifest_must_match_verified_version():
    # btxd 0.34.15 and older pass only the manifest URL and the version they
    # verified. The installer fetches the manifest again, so that fetch must not
    # be allowed to name another (for example an older, validly signed) version.
    with Scenario("unpinned-version", {"BTX_AUTOUPDATE_REMOTE_VERSION": "100.0.0"}) as scenario:
        result = scenario.run_installer()
        assert_failure(result)
        if "refusing manifest version 99.0.0: the node verified 100.0.0" not in (result.stdout + result.stderr):
            raise AssertionError(f"expected a version mismatch refusal; got:\n{result.stdout}\n{result.stderr}")
    with Scenario("unpinned-version-match", {"BTX_AUTOUPDATE_REMOTE_VERSION": "99.0.0"}) as scenario:
        assert_success(scenario.run_installer())


def test_python_module_in_working_directory_is_not_imported():
    # btxd starts the installer without changing directory. A json.py there must
    # not run inside the installer's python3 helpers.
    with Scenario("cwd-import") as scenario:
        marker = scenario.tmp / "planted-json-ran"
        (scenario.tmp / "json.py").write_text(
            f"open({str(marker)!r}, 'a').write('x')\nraise ImportError('planted')\n", encoding="utf8")
        assert_success(scenario.run_installer())
        if marker.exists():
            raise AssertionError("installer imported json.py from its working directory")


def test_unusable_prebuilt_falls_back_to_source_build():
    with Scenario("prebuilt-unusable", {"BTX_AUTO_RESTART": "1"}) as scenario:
        try:
            _add_prebuilt_to_manifest(scenario, bad_btxd=True)
            result = scenario.run_installer()
            assert_success(result)

            actions = scenario.action_log.read_text(encoding="utf8") if scenario.action_log.exists() else ""
            if "--build" not in actions:
                raise AssertionError(f"expected source build fallback after unusable prebuilt:\n{actions}")

            release_manifest = json.loads((scenario.tmp / "install" / "current" / "manifest.json").read_text(encoding="utf8"))
            if release_manifest.get("source") == "prebuilt":
                raise AssertionError("installed unusable prebuilt instead of source build fallback")

            status = (scenario.tmp / "install" / "status.jsonl").read_text(encoding="utf8")
            if '"stage": "prebuilt", "state": "rejected"' not in status:
                raise AssertionError(f"status log missing rejected prebuilt record:\n{status}")
        finally:
            _kill_datadir_daemon(scenario.target_datadir)


def test_prebuilt_without_sha256_is_not_used():
    # The artifact signature covers only SHA256(tarball), so any tarball ever signed with the
    # release key verifies, an older release included. Only the sha256 in the signed manifest
    # binds the prebuilt to this release; without it the installer must build from source.
    with Scenario("prebuilt-no-sha256", {"BTX_AUTO_RESTART": "1"}) as scenario:
        try:
            _add_prebuilt_to_manifest(scenario, with_sha256=False)
            result = scenario.run_installer()
            assert_success(result)

            release_manifest = json.loads((scenario.tmp / "install" / "current" / "manifest.json").read_text(encoding="utf8"))
            if release_manifest.get("source") == "prebuilt":
                raise AssertionError("installed a prebuilt that the signed manifest does not pin by sha256")
            actions = scenario.action_log.read_text(encoding="utf8") if scenario.action_log.exists() else ""
            if "--build" not in actions:
                raise AssertionError(f"expected a source build without a pinned prebuilt:\n{actions}")
        finally:
            _kill_datadir_daemon(scenario.target_datadir)


def test_prebuilt_without_sha256_is_not_downloaded():
    # Without a sha256 the artifact is ignored anyway, so the installer skips it before the
    # download. The tarball is removed from the origin: a download attempt would fail and log
    # "prebuilt download failed" instead of the missing-sha256 warning.
    with Scenario("prebuilt-no-sha256-no-download", {"BTX_AUTO_RESTART": "1"}) as scenario:
        try:
            _add_prebuilt_to_manifest(scenario, with_sha256=False)
            (scenario.origin / "btx-prebuilt.tar.gz").unlink()
            result = scenario.run_installer()
            assert_success(result)
            output = result.stdout + result.stderr
            if "has no sha256 in the signed manifest" not in output:
                raise AssertionError(f"expected the missing-sha256 warning before any download:\n{output}")
            if "prebuilt download failed" in output:
                raise AssertionError(f"downloaded a prebuilt that has no sha256:\n{output}")
        finally:
            _kill_datadir_daemon(scenario.target_datadir)

def main():
    if not INSTALLER.exists():
        raise SystemExit(f"installer not found: {INSTALLER}")

    tests = [
        test_explicit_pid_and_datadir_bypass_pgrep,
        test_build_failure_does_not_stop_target,
        test_binary_verification_failure_does_not_stop_target,
        test_manual_mode_refuses_ambiguous_processes,
        test_healthy_restart_passes_health_probe,
        test_initially_stopped_node,
        test_failed_cold_start_keeps_previous_installation,
        test_unhealthy_restart_triggers_rollback_path,
        test_rollback_stops_the_release_that_failed_its_probe,
        test_already_current_running_release_does_not_restart,
        test_already_current_running_release_in_another_tree_does_not_restart,
        test_already_installed_release_replaces_the_old_running_daemon,
        test_already_installed_release_rolls_back_to_the_old_running_daemon,
        test_already_installed_release_reports_pending_restart_when_disabled,
        test_restart_disabled_keeps_the_current_serving_release,
        test_three_version_rollback_recovers_the_running_daemon,
        test_three_version_healthy_upgrade_activates_the_new_daemon,
        test_three_version_upgrade_can_stage_without_restarting,
        test_rolled_back_version_is_not_retried_on_every_check,
        test_failed_activation_restarts_previous_release,
        test_unusable_previous_release_leaves_running_node_untouched,
        test_prebuilt_binary_is_used_without_source_build,
        test_prebuilt_installs_without_source_build_tools,
        test_runtime_only_host_preserves_running_release_on_failed_prebuilt,
        test_cuda13_prebuilt_is_preferred_over_generic_linux,
        test_cuda12_prebuilt_is_preferred_over_generic_linux,
        test_prebuilt_falls_back_to_source_when_disabled,
        test_source_build_installs_the_model_helpers,
        test_unusable_prebuilt_falls_back_to_source_build,
        test_prebuilt_without_sha256_is_not_used,
        test_prebuilt_without_sha256_is_not_downloaded,
        test_pinned_manifest_ignores_url_and_version_overrides,
        test_unreadable_highest_accepted_version_is_refused,
        test_pinned_manifest_digest_mismatch_aborts,
        test_unpinned_manifest_must_match_verified_version,
        test_python_module_in_working_directory_is_not_imported,
    ]
    if platform.system() == "Darwin" and shutil.which("cc"):
        tests.append(test_macos_packaged_daemon_identity)
    for test in tests:
        test()
        print(f"PASS {test.__name__}")


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        signal.raise_signal(signal.SIGINT)
