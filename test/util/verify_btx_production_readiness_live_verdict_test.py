#!/usr/bin/env python3
# Copyright (c) 2026 The BTX developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://opensource.org/license/mit/.

import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "scripts" / "verify_btx_production_readiness.sh"
SKIPS = [
    "parallel-gate", "lint", "m7-readiness", "m7-pool-e2e", "m5-genesis-freeze",
    "m7-external-miner", "launch-blockers", "benchmark-suite", "pow-scaling-suite",
    "m7-timeout-check", "m7-parallel-check", "parallel-timeout-check",
    "swarm-timeout-check", "production-loop-guard", "live-p2p",
]
DAEMON = r"""#!/bin/sh
for arg; do
    case "$arg" in -datadir=*) dir=${arg#*=};; esac
done
[ -n "$dir" ] || exit 2
i=0
while [ "$i" -lt 500 ]; do
    if [ -f "$dir/stopped" ]; then
        echo stopped > "$EVENTS"
        exit 0
    fi
    sleep 0.02
    i=$((i + 1))
done
exit 2
"""
CLI = r"""#!/bin/sh
while [ "$#" -gt 0 ]; do
    case "$1" in
        -datadir=*) dir=${1#*=};;
        -*) ;;
        *) break;;
    esac
    shift
done
case "$1" in
    getblockcount) echo "${COUNT:-10}";;
    getblocktemplate) echo '{"noncerange":"0000000000000000ffffffffffffffff"}';;
    generatetodescriptor)
        if [ "$2" = 5 ] && [ "${COMMAND_FAIL:-}" = yes ]; then
            echo "fixture command failed" >&2
            exit 1
        fi
        ;;
    generateblock) echo '{"hash":"fixture","hex":"00"}';;
    submitblock) echo null;;
    getbestblockhash) echo fixture;;
    getblockheader) printf '%0232d\n' 1;;
    stop) touch "$dir/stopped";;
    *) exit 2;;
esac
"""


class LiveVerdictTest(unittest.TestCase):
    def assert_verdict(self, expected, **settings):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            build = root / "build"
            (build / "bin").mkdir(parents=True)
            for name, script in {
                "btxd": DAEMON, "btx-cli": CLI,
                "test_btx": "#!/bin/sh\nexit 0\n", "btx-genesis": "#!/bin/sh\nexit 0\n",
            }.items():
                path = build / "bin" / name
                path.write_text(script, encoding="utf-8")
                path.chmod(0o755)
            env = {key: value for key, value in os.environ.items()
                   if not key.startswith("BTX_PROD_")}
            env.update(TMPDIR=temp, EVENTS=str(root / "events"), COMMAND_FAIL="no", COUNT="10")
            env.update(settings)
            artifact = root / "report.json"
            logs = root / "logs"
            result = subprocess.run(
                ["bash", str(SCRIPT), "--build-dir", str(build), "--artifact", str(artifact),
                 "--log-dir", str(logs), *("--skip-" + name for name in SKIPS)],
                env=env, capture_output=True, text=True, timeout=20,
            )
            report = json.loads(artifact.read_text(encoding="utf-8"))
            checks = {row["id"]: row["status"] for row in report["checks"]}
            self.assertEqual((root / "events").read_text(encoding="utf-8"), "stopped\n")
            self.assertEqual(list(root.glob("btx-prod-live.*")), [])
            observed = (result.returncode, report["overall_status"], checks)
            print(f"{settings or 'healthy'}: {observed}; process stopped and data removed")
            self.assertEqual(observed, (
                0 if expected == "pass" else 1,
                expected, {"binaries": "pass", "live_strict_mining": expected},
            ), (logs / "live_strict_mining.log").read_text(encoding="utf-8"))

    def test_command_failure_reports_failure(self):
        self.assert_verdict("fail", COMMAND_FAIL="yes")

    def test_low_count_reports_failure(self):
        self.assert_verdict("fail", COUNT="9")

    def test_healthy_run_passes(self):
        self.assert_verdict("pass")


if __name__ == "__main__":
    unittest.main()
