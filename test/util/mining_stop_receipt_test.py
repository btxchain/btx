#!/usr/bin/env python3
"""Exercise the stop result using a disposable POSIX Bash supervisor fixture."""

from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest


SCRIPT = Path(__file__).resolve().parents[2] / "contrib" / "mining" / "stop-live-mining.sh"
PID = "2147483646"
LOOP_COMMAND = "bash /srv/btx/contrib/mining/live-mining-loop.sh --wallet=miner"
BASH_ENV = r"""
enable -n kill
fixture_phase=initial
fixture_tick=0

kill() {
    if [[ "$*" == "-0 $FIXTURE_PID" ]]; then
        local alive
        alive="$FIXTURE_INITIAL_ALIVE"
        if [[ "$fixture_phase" == term && "$fixture_tick" -ge "$FIXTURE_TERM_EXIT" ]]; then
            alive=0
        elif [[ "$fixture_phase" == forced && "$fixture_tick" -ge "$FIXTURE_KILL_EXIT" ]]; then
            alive=0
        fi
        printf 'probe %s\n' "$alive" >> "$FIXTURE_TRACE"
        [[ "$alive" == 1 ]]
    elif [[ "$*" == "$FIXTURE_PID" ]]; then
        printf 'term\n' >> "$FIXTURE_TRACE"
        fixture_phase=term
        fixture_tick=0
    elif [[ "$*" == "-KILL $FIXTURE_PID" ]]; then
        printf 'forced\n' >> "$FIXTURE_TRACE"
        fixture_phase=forced
        fixture_tick=0
    else
        printf 'unexpected kill arguments\n' >&2
        exit 91
    fi
}

sleep() {
    [[ "$*" == 1 ]] || exit 92
    printf 'pause %s\n' "$fixture_phase" >> "$FIXTURE_TRACE"
    ((fixture_tick += 1))
}
"""


class MiningStopReceiptTest(unittest.TestCase):
    def invoke(self, *, recorded=True, initially_alive=True, term_exit=99, kill_exit=99,
               process=LOOP_COMMAND):
        with tempfile.TemporaryDirectory() as scratch:
            root = Path(scratch)
            commands = root / "commands"
            commands.mkdir()
            for command in ("cat", "rm"):
                (commands / command).symlink_to(shutil.which(command))
            ps = commands / "ps"
            ps.write_text('#!/bin/bash\n[[ -z "$FIXTURE_COMMAND" ]] || printf "%s\\n" "$FIXTURE_COMMAND"\n')
            ps.chmod(0o700)
            startup = root / "startup.sh"
            startup.write_text(BASH_ENV, encoding="utf-8")
            trace = root / "trace"
            results = root / "results"
            results.mkdir()
            pidfile = results / "live-mining-loop.pid"
            if recorded:
                pidfile.write_text(PID + "\n", encoding="ascii")
            proc = subprocess.run(
                ["/bin/bash", str(SCRIPT), f"--results-dir={results}"],
                cwd=root,
                env={
                    "PATH": str(commands),
                    "BASH_ENV": str(startup),
                    "FIXTURE_PID": PID,
                    "FIXTURE_COMMAND": process,
                    "FIXTURE_INITIAL_ALIVE": str(int(initially_alive)),
                    "FIXTURE_TERM_EXIT": str(term_exit),
                    "FIXTURE_KILL_EXIT": str(kill_exit),
                    "FIXTURE_TRACE": str(trace),
                },
                capture_output=True, text=True, timeout=10,
            )
            calls = trace.read_text().splitlines() if trace.exists() else []
            remaining = pidfile.read_text() if pidfile.exists() else None
            print(f"exit={proc.returncode}, success={bool(proc.stdout)}, retained={remaining is not None}, "
                  f"term={calls.count('term')}, forced={calls.count('forced')}, "
                  f"term_pauses={calls.count('pause term')}, forced_pauses={calls.count('pause forced')}")
            return proc, calls, remaining

    def test_exhausted_shutdown_retains_its_record(self):
        proc, calls, remaining = self.invoke()
        self.assertEqual(calls.count("term"), 1)
        self.assertEqual(calls.count("forced"), 1)
        self.assertEqual(calls.count("pause term"), 5)
        self.assertEqual(calls.count("pause forced"), 2)
        self.assertEqual(proc.returncode, 1, proc.stdout)
        self.assertEqual(remaining, PID + "\n")
        self.assertEqual(proc.stdout, "")
        self.assertIn("Could not confirm", proc.stderr)
        self.assertIn(PID, proc.stderr)
        self.assertIn("live-mining-loop.pid", proc.stderr)

    def test_confirmed_stop_removes_its_record(self):
        for term_exit, kill_exit, term_pauses, forced_pauses, forced in (
            (0, 99, 0, 0, 0),
            (2, 99, 2, 0, 0),
            (99, 0, 5, 0, 1),
            (99, 2, 5, 2, 1),
        ):
            with self.subTest(term_exit=term_exit, kill_exit=kill_exit):
                proc, calls, remaining = self.invoke(term_exit=term_exit, kill_exit=kill_exit)
                self.assertEqual(proc.returncode, 0, proc.stderr)
                self.assertEqual(proc.stdout, "Stopped live mining loop\n")
                self.assertEqual(proc.stderr, "")
                self.assertIsNone(remaining)
                self.assertEqual(calls.count("term"), 1)
                self.assertEqual(calls.count("forced"), forced)
                self.assertEqual(calls.count("pause term"), term_pauses)
                self.assertEqual(calls.count("pause forced"), forced_pauses)

    def test_no_active_loop_remains_a_success(self):
        for recorded, expected in ((False, []), (True, ["probe 0"])):
            with self.subTest(recorded=recorded):
                proc, calls, remaining = self.invoke(recorded=recorded, initially_alive=False)
                self.assertEqual(proc.returncode, 0, proc.stderr)
                self.assertEqual(proc.stdout, "Stopped live mining loop\n")
                self.assertEqual(proc.stderr, "")
                self.assertIsNone(remaining)
                self.assertEqual(calls, expected)

    def test_reused_pid_is_not_signalled(self):
        for command in ("/usr/bin/python3 backup.py", "vim contrib/mining/live-mining-loop.sh"):
            with self.subTest(command=command):
                proc, calls, remaining = self.invoke(process=command)
                self.assertEqual(calls, ["probe 1"])
                self.assertEqual(proc.returncode, 0, proc.stderr)
                self.assertIsNone(remaining)
                self.assertIn(f"PID {PID} is not a live mining loop", proc.stderr)

    def test_unknown_process_is_not_signalled(self):
        proc, calls, remaining = self.invoke(process="")
        self.assertNotIn("term", calls)
        self.assertNotIn("forced", calls)
        self.assertEqual(proc.returncode, 1, proc.stdout)
        self.assertEqual(remaining, PID + "\n")
        self.assertIn("Could not check", proc.stderr)


if __name__ == "__main__":
    unittest.main()
