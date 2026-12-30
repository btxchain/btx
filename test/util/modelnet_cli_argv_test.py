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



class ModelCliUnhostTest(unittest.TestCase):
    FIRST = "a" * 96
    SECOND = "b" * 96
    URI = "btx://pqwy06q0q7wwzy70aeq45sxnlvq3mr067yt4jzphzvnfn2c4zc24zxz665zdprf0nwgskvqq9cq365u9n8l25"

    def unhost(self, ref, *, shared=False, legacy=False, catalog_available=True, prefer_first=False):
        cli = runpy.run_path(str(CLI))
        names = {self.FIRST: "shared", self.SECOND: "shared" if shared else "other"}
        state = {mid: {"model_id": mid, "pinned": True, "seeded": True,
                       "aliases": [name], "label": name, "bytes": 128}
                 for mid, name in names.items()}
        writes = []

        def helper(_sock, method, params, **_kwargs):
            if method == "getmodelaliases":
                return {"aliases": [{"model_id": mid, "alias": name} for mid, name in names.items()]}, None
            if method == "searchmodels":
                return {"results": [{"name": "search-only", "model_id": self.SECOND}]}, None
            if method == "listmodels":
                if not catalog_available:
                    return None, {"code": "IO", "message": "catalog unavailable"}
                return {"models": list(state.values())}, None
            self.assertIn(method, ("unhostmodel", "unpinmodel", "unseedmodel"))
            target = params[0]
            writes.append((method, target))
            if legacy and method == "unhostmodel":
                return None, {"code": "METHOD_NOT_FOUND", "message": "unknown model RPC"}
            if target == self.URI:
                target = self.SECOND
            if target not in state:
                matches = [mid for mid, name in names.items() if name == target]
                if len(matches) != 1 and not (matches and prefer_first):
                    return None, {"code": "INVALID_PARAMETER",
                                  "message": "alias names more than one model; use the model id"}
                target = matches[0]
            row = state[target]
            if method in ("unhostmodel", "unpinmodel"):
                row["pinned"] = False
            if method in ("unhostmodel", "unseedmodel"):
                row["seeded"] = False
            return dict(row), None

        code = 0
        with contextlib.redirect_stdout(io.StringIO()) as output:
            with patch.dict(cli["main"].__globals__, {"_try_rpc": helper}):
                try:
                    cli["main"](["--json", "--socket", "./test.sock", "unhost", ref])
                except SystemExit as error:
                    code = error.code
        return code, json.loads(output.getvalue()), writes, state

    def test_shared_name_refuses_before_either_replica_changes(self):
        for legacy, prefer_first in ((False, False), (False, True), (True, False)):
            with self.subTest(legacy=legacy, prefer_first=prefer_first):
                code, output, writes, state = self.unhost(
                    "shared", shared=True, legacy=legacy, prefer_first=prefer_first,
                )
                print(f"shared name legacy={legacy} prefers-first={prefer_first}: "
                      f"exit={code}, writes={[name for name, _ in writes]}, "
                      f"seeded={[row['seeded'] for row in state.values()]}")
                self.assertEqual(code, 1)
                self.assertIn("2 local models match", output["error"])
                self.assertEqual(writes, [])
                self.assertTrue(all(row["pinned"] and row["seeded"] for row in state.values()))
                self.assertTrue(all(row["bytes"] == 128 for row in state.values()))

    def test_unique_name_and_explicit_id_identify_the_expected_replica(self):
        for ref, shared in (("other", False), (self.SECOND, True), (self.URI, True)):
            with self.subTest(ref=ref, shared=shared):
                code, output, _, state = self.unhost(ref, shared=shared)
                self.assertEqual(code, 0)
                self.assertEqual(output["model_id"], self.SECOND)
                self.assertTrue(state[self.FIRST]["pinned"] and state[self.FIRST]["seeded"])
                self.assertFalse(state[self.SECOND]["pinned"] or state[self.SECOND]["seeded"])
                self.assertTrue(all(row["bytes"] == 128 for row in state.values()))

    def test_search_only_display_name_requires_the_local_model_id(self):
        code, output, writes, state = self.unhost("search-only")
        print(f"search-only name: exit={code}, writes={[name for name, _ in writes]}, "
              f"seeded={[row['seeded'] for row in state.values()]}")
        self.assertEqual(code, 1)
        self.assertIn("use the model id", output["error"])
        self.assertEqual(writes, [])
        self.assertTrue(all(row["seeded"] for row in state.values()))

    def test_explicit_id_is_still_usable_without_a_catalog_read(self):
        code, output, writes, state = self.unhost(self.SECOND, catalog_available=False)
        self.assertEqual(code, 0)
        self.assertEqual(output["model_id"], self.SECOND)
        self.assertEqual(writes, [("unhostmodel", self.SECOND)])
        self.assertTrue(state[self.FIRST]["seeded"])

    def test_legacy_unhost_uses_the_single_resolved_model(self):
        code, output, writes, state = self.unhost("other", legacy=True)
        self.assertEqual(code, 0)
        self.assertEqual(output["model_id"], self.SECOND)
        self.assertEqual(writes[-2:], [("unpinmodel", self.SECOND), ("unseedmodel", self.SECOND)])
        self.assertTrue(state[self.FIRST]["seeded"])
        self.assertFalse(state[self.SECOND]["pinned"] or state[self.SECOND]["seeded"])

    def test_named_unhost_refuses_when_the_local_catalog_is_unavailable(self):
        code, output, writes, state = self.unhost("other", catalog_available=False)
        print(f"catalog unavailable: exit={code}, writes={[name for name, _ in writes]}, "
              f"seeded={[row['seeded'] for row in state.values()]}")
        self.assertEqual(code, 1)
        self.assertIn("catalog unavailable", output["error"])
        self.assertEqual(writes, [])
        self.assertTrue(all(row["seeded"] for row in state.values()))


if __name__ == "__main__":
    unittest.main()
