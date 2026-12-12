#!/usr/bin/env python3
"""Exercise literal help operands and real help with the standalone CLI."""
import contextlib
import io
import json
from pathlib import Path
import runpy
import unittest
from unittest.mock import patch

CLI = Path(__file__).resolve().parents[2] / "contrib/modelnet/btx-model"


class ModelCliArgvTest(unittest.TestCase):
    def invoke(self, *args):
        cli = runpy.run_path(str(CLI))
        calls = []

        def helper(sock, method, params, **kwargs):
            calls.append((sock, method, params))
            return {"model_id": "fixture", "results": []}, None

        with contextlib.redirect_stdout(io.StringIO()) as output:
            with patch.dict(cli["main"].__globals__, {"_try_rpc": helper}):
                cli["main"](list(args))
        return output.getvalue(), calls

    def test_help_is_a_literal_search_term_in_json_mode(self):
        text, calls = self.invoke("--json", "--socket", "./test.sock", "search", "help")
        self.assertEqual(calls, [("./test.sock", "searchmodels", [{"scope": "LOCAL", "text": "help"}])])
        self.assertEqual(json.loads(text)["results"], [])

    def test_help_is_a_literal_alias_with_a_positional_socket(self):
        text, calls = self.invoke("./test.sock", "alias", "fixture", "help", "--json")
        self.assertEqual(calls, [("./test.sock", "setmodelalias", ["fixture", "help"])])
        self.assertEqual(json.loads(text)["model_id"], "fixture")

    def test_help_can_be_used_as_a_model_reference(self):
        text, calls = self.invoke("--socket=./test.sock", "show", "help", "--json")
        self.assertEqual(calls, [("./test.sock", "showmodel", ["help"])])
        self.assertEqual(json.loads(text)["model_id"], "fixture")

    def test_explicit_help_uses_no_socket(self):
        for args in (
            ("help",),
            ("./missing.sock", "help"),
            ("--socket", "./missing.sock", "help"),
            ("--socket", "./missing.sock", "search", "--help"),
            ("-h",),
        ):
            with self.subTest(args=args):
                text, calls = self.invoke(*args)
                self.assertTrue(text.startswith("usage: btx-model"))
                self.assertEqual(calls, [])

    def test_normal_search_is_unchanged(self):
        text, calls = self.invoke("search", "ordinary", "--json", "--socket", "./test.sock")
        self.assertEqual(calls, [("./test.sock", "searchmodels", [{"scope": "LOCAL", "text": "ordinary"}])])
        self.assertEqual(json.loads(text)["results"], [])

    def assert_generate(self, args, prompt, max_new_tokens):
        _, calls = self.invoke("--json", "--socket", "./test.sock", "generate", "fixture", *args)
        self.assertEqual(calls, [(
            "./test.sock", "generatemodel",
            ["fixture", {"prompt": prompt, "max_new_tokens": max_new_tokens}],
        )])

    def test_generate_plain_prompt_with_opening_punctuation(self):
        for prompt in ("[INST] Summarize this.", "  {item} Explain this placeholder."):
            with self.subTest(prompt=prompt):
                self.assert_generate([prompt, "--max-new-tokens", "48"], prompt, 48)

    def test_generate_preserves_plain_prompt_and_json_array_text(self):
        for prompt in ("Summarize this.", '["an example"]'):
            with self.subTest(prompt=prompt):
                self.assert_generate([prompt], prompt, 32)

    def test_generate_preserves_json_options_and_explicit_prompt(self):
        for options in ('{"prompt":"Read this.","max_new_tokens":64}',
                        '\u00a0{"prompt":"Read this.","max_new_tokens":64}\u00a0'):
            with self.subTest(options=options):
                self.assert_generate([options], "Read this.", 64)
        self.assert_generate(["--prompt", "{literal}"], "{literal}", 32)

    def test_generate_still_requires_a_prompt(self):
        cli = runpy.run_path(str(CLI))
        with contextlib.redirect_stdout(io.StringIO()) as error:
            with self.assertRaises(SystemExit) as exited:
                cli["main"](["--json", "--socket", "./test.sock", "generate", "fixture", '{"max_new_tokens":64}'])
        self.assertEqual(exited.exception.code, 2)
        self.assertIn("generate requires a prompt", error.getvalue())


    def remove_alias(self, rows, *args):
        cli = runpy.run_path(str(CLI))
        calls = []
        def helper(_sock, method, params, **_kwargs):
            calls.append((method, params))
            if method == "getmodelaliases":
                return {"aliases": rows.copy()}, None
            if method == "removemodelalias":
                model_id, alias = params
                rows[:] = [row for row in rows
                           if (row["model_id"], row["alias"]) != (model_id, alias)]
                return {"model_id": model_id, "removed": True}, None
            return {}, None

        with contextlib.redirect_stdout(io.StringIO()) as output:
            with patch.dict(cli["main"].__globals__, {"_try_rpc": helper}):
                try:
                    cli["main"](["--json", "--socket", "./test.sock", "rm-alias", *args])
                    code = 0
                except SystemExit as exited:
                    code = exited.code
        return code, json.loads(output.getvalue()), calls

    def test_remove_ambiguous_alias_changes_neither_model(self):
        first = {"alias": "qwen-local", "model_id": "12" * 48}
        second = {"alias": "QWEN-LOCAL", "model_id": "34" * 48}
        for original in ([first, second], [second, first]):
            with self.subTest(models=[row["model_id"][:2] for row in original]):
                rows = original.copy()
                code, result, calls = self.remove_alias(rows, "qwen-local")
                self.assertEqual(
                    (code, rows, calls), (1, original, [("getmodelaliases", [])])
                )
                self.assertIn("ambiguous", result["error"])
                self.assertIn("MODEL_ID", result["error"])

    def test_remove_unique_alias_and_explicit_model_keep_legacy_behavior(self):
        first = {"alias": "qwen-local", "model_id": "12" * 48}
        second = {"alias": "QWEN-LOCAL", "model_id": "34" * 48}
        for original, args, expected, read in (
            ([first, first], ("Qwen-Local",), first, True),
            ([first, second], (second["model_id"], second["alias"]), second, False),
        ):
            with self.subTest(args=args):
                rows = original.copy()
                code, result, calls = self.remove_alias(rows, *args)
                self.assertEqual(code, 0)
                self.assertEqual(result["model_id"], expected["model_id"])
                removed = ("removemodelalias", [expected["model_id"], expected["alias"]])
                self.assertEqual(calls, ([("getmodelaliases", [])] if read else []) + [removed])
                self.assertEqual(rows, [row for row in original if row != expected])


if __name__ == "__main__":
    unittest.main()
