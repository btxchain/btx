import contextlib
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from generate_local import find_gguf, generate_gguf


class GenerateGGUFTest(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.model = self.root / "test.gguf"

    def executable(self, name):
        path = self.root / name
        path.touch(mode=0o700)
        return path

    def generate(self, executable, completed):
        output = io.StringIO()
        with patch.dict(os.environ, {"BTX_LLAMA_CLI": str(executable), "BTX_LLAMA_NGL": "0"}):
            with patch("generate_local.subprocess.run", return_value=completed) as run:
                with contextlib.redirect_stdout(output):
                    generate_gguf(self.model, "test prompt", 8)
        return run.call_args, json.loads(output.getvalue())

    def test_prefers_companion_completion_without_console_output(self):
        cli = self.executable("llama-cli")
        completion = self.executable("llama-completion")
        call, result = self.generate(cli, subprocess.CompletedProcess([], 0, "generated text\n", "timings"))
        self.assertEqual(call.args[0], [str(completion), "-m", str(self.model), "-p", "test prompt",
                                        "-n", "8", "-ngl", "0", "--no-display-prompt", "--no-conversation"])
        self.assertEqual(result["text"], "generated text")
        self.assertTrue(result["generated"])

    def test_explicit_completion_disables_conversation(self):
        completion = self.executable("llama-completion")
        call, _ = self.generate(completion, subprocess.CompletedProcess([], 0, "result", ""))
        self.assertIn("--no-conversation", call.args[0])
        self.assertEqual(call.kwargs.get("stdin"), subprocess.DEVNULL)

    def test_old_or_custom_cli_keeps_existing_arguments(self):
        for name in ("llama-cli", "custom-generator"):
            with self.subTest(name=name):
                executable = self.executable(name)
                call, result = self.generate(executable, subprocess.CompletedProcess([], 0, "result", ""))
                self.assertEqual(call.args[0], [str(executable), "-m", str(self.model), "-p", "test prompt",
                                                "-n", "8", "-ngl", "0", "--no-display-prompt"])
                self.assertEqual(result["text"], "result")

    @unittest.skipUnless(os.name == "posix", "uses a POSIX executable fixture")
    def test_bare_configured_executable_runs_with_current_directory_off_path(self):
        self.model.touch()
        executable = self.executable("local-gguf-fixture")
        executable.write_text("#!/bin/sh\nprintf '%s\\n' 'offline fixture completion'\n", encoding="utf-8")
        adapter = Path(__file__).with_name("generate_local.py").resolve()
        proc = subprocess.run(
            [sys.executable, str(adapter), "--dir", str(self.root)],
            cwd=self.root,
            env={**os.environ, "PATH": os.defpath, "BTX_LLAMA_CLI": executable.name},
            input=json.dumps({"prompt": "test prompt", "max_new_tokens": 8}) + "\n",
            capture_output=True,
            text=True,
            timeout=10,
        )
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        result = json.loads(proc.stdout)
        self.assertTrue(result["generated"])
        self.assertEqual(result["text"], "offline fixture completion")

    def test_selects_first_shard_of_the_discovered_model(self):
        first = self.root / "test-00001-of-00003.gguf"
        second = self.root / "test-00002-of-00003.gguf"
        first.touch()
        second.touch()
        self.model.touch()
        with patch.object(Path, "rglob", return_value=iter([second, self.model, first])):
            self.assertEqual(find_gguf(self.root), first)

    def test_missing_first_shard_does_not_select_another_model(self):
        second = self.root / "test-00002-of-00003.gguf"
        second.touch()
        self.model.touch()
        output = io.StringIO()
        with patch.object(Path, "rglob", return_value=iter([second, self.model])):
            with contextlib.redirect_stdout(output), self.assertRaises(SystemExit):
                find_gguf(self.root)
        self.assertEqual(json.loads(output.getvalue()), {
            "ok": False, "error": "missing first GGUF shard: test-00001-of-00003.gguf", "generated": False,
        })

    def test_failed_backend_returns_json_failure(self):
        completion = self.executable("llama-completion")
        output = io.StringIO()
        with patch.dict(os.environ, {"BTX_LLAMA_CLI": str(completion)}):
            with patch("generate_local.subprocess.run",
                       return_value=subprocess.CompletedProcess([], 7, "partial", "backend failed")):
                with contextlib.redirect_stdout(output), self.assertRaises(SystemExit) as error:
                    generate_gguf(self.model, "test prompt", 8)
        self.assertNotEqual(error.exception.code, 0)
        self.assertEqual(json.loads(output.getvalue()), {"ok": False, "error": "backend failed", "generated": False})


if __name__ == "__main__":
    unittest.main()
