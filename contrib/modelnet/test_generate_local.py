import contextlib
import io
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

from generate_local import generate_gguf, read_request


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

    def test_decodes_backend_output_as_utf8(self):
        completion = self.executable("llama-completion")
        call, result = self.generate(completion, subprocess.CompletedProcess([], 0, "café 日本\n", ""))
        self.assertEqual(call.kwargs.get("encoding"), "utf-8")
        self.assertEqual(result["text"], "café 日本")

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


class GenerateRequestTest(unittest.TestCase):
    def test_preserves_raw_utf8_with_ascii_stdin(self):
        request = '{"prompt":"café","max_new_tokens":8}\n'.encode("utf-8")
        with io.TextIOWrapper(io.BytesIO(request), encoding="ascii", errors="surrogateescape") as stdin:
            with patch("sys.stdin", stdin):
                self.assertEqual(read_request(32), ("café", 8))

    def test_invalid_utf8_is_a_structured_failure(self):
        output = io.StringIO()
        request = b'{"prompt":"\xff"}\n'
        with io.TextIOWrapper(io.BytesIO(request), encoding="ascii", errors="surrogateescape") as stdin:
            with patch("sys.stdin", stdin), contextlib.redirect_stdout(output), self.assertRaises(SystemExit):
                read_request(32)
        result = json.loads(output.getvalue())
        self.assertFalse(result["generated"])
        self.assertIn("stdin json", result["error"])


if __name__ == "__main__":
    unittest.main()
