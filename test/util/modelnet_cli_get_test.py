#!/usr/bin/env python3
"""Exercise btx-model retrieval and inspection against a scratch Unix-socket helper fixture."""

import json
import os
from pathlib import Path
import socketserver
import subprocess
import sys
import tempfile
import threading
import unittest

CLI = Path(__file__).resolve().parents[2] / "contrib/modelnet/btx-model"
# The resource URI example used by decoderesource.
URI = "btx://pqwy06q0q7wwzy70aeq45sxnlvq3mr067yt4jzphzvnfn2c4zc24zxz665zdprf0nwgskvqq9cq365u9n8l25"
MODEL_ID = "12" * 48
LOCAL_REFS = {URI, MODEL_ID, "local-model", "local-model.btx"}


class GetModelFixture(socketserver.StreamRequestHandler):
    timeout = 2

    def handle(self):
        request = json.loads(self.rfile.readline())
        method, params = request["method"], request["params"]
        self.server.calls.append((method, params))
        reply = {"id": request["id"], "result": None, "error": None}
        if method == "getmodel":
            target, _mode = params
            # The helper checks a relative operand in its own working directory.
            card = self.server.directory / target
            if card.is_file():
                selected = json.loads(card.read_text(encoding="utf-8"))["uri"]
                reply["result"] = {"selected": selected, "automatic_spend_atoms": 0}
            elif target in LOCAL_REFS:
                reply["result"] = {"selected": target, "automatic_spend_atoms": 0}
            else:
                reply["error"] = {"code": "INVALID_PARAMETER", "message": f"unresolved {target}"}
        elif method == "getmodelaliases":
            reply["result"] = {"aliases": [{"alias": "legacy-alias", "model_id": MODEL_ID}]}
        elif method in {"getmodelmanifest", "exportmodelpath"}:
            target, = params
            if target == self.server.refused_target:
                reply["error"] = {"code": "INVALID_PARAMETER", "message": "no local checkout"}
            elif target in LOCAL_REFS:
                reply["result"] = {
                    "model_id": MODEL_ID,
                    "artifact_id": "34" * 48,
                    "source_path": str(self.server.directory),
                    "files": [{"path": "model.gguf", "size": 7, "sha384": "56" * 48}],
                }
            else:
                reply["error"] = {"code": "INVALID_PARAMETER", "message": f"unresolved {target}"}
        else:
            reply["error"] = {"code": "METHOD_NOT_FOUND"}
        self.wfile.write((json.dumps(reply) + "\n").encode("utf-8"))


class ModelCliGetTest(unittest.TestCase):
    def setUp(self):
        work = tempfile.TemporaryDirectory(prefix="btx-get-")
        self.addCleanup(work.cleanup)
        root = Path(work.name)
        self.caller = root / "caller"
        self.caller.mkdir()
        self.helper = root / "helper"
        self.helper.mkdir()
        self.socket_path = root / "get.sock"
        self.server = socketserver.UnixStreamServer(str(self.socket_path), GetModelFixture)
        self.addCleanup(self.server.server_close)
        self.server.directory = self.helper
        self.server.calls = []
        self.server.refused_target = None
        worker = threading.Thread(target=self.server.serve_forever, kwargs={"poll_interval": 0.01})
        worker.start()
        self.addCleanup(worker.join)
        self.addCleanup(self.server.shutdown)
        self.card = self.caller / "model.btx"
        self.card.write_text(json.dumps({"uri": URI}), encoding="utf-8")

    def invoke(self, *args, verb="get"):
        return subprocess.run(
            [sys.executable, str(CLI), "--json", "--socket", str(self.socket_path), verb, *args],
            cwd=self.caller, capture_output=True, text=True, timeout=5, check=False,
        )

    def assert_get(self, args, target, mode, selected):
        self.server.calls.clear()
        result = self.invoke(*args)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(json.loads(result.stdout), {"selected": selected, "automatic_spend_atoms": 0})
        self.assertEqual(self.server.calls, [("getmodel", [target, mode])])

    def test_documented_relative_card_uses_callers_file(self):
        self.assert_get(("./model.btx",), os.path.join(os.path.realpath(self.caller), "./model.btx"),
                        "FREE_ONLY", URI)

    def test_pull_relative_card_uses_callers_file(self):
        result = self.invoke("./model.btx", verb="pull")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(json.loads(result.stdout), {"selected": URI, "automatic_spend_atoms": 0})
        self.assertEqual(self.server.calls, [
            ("getmodel", [os.path.join(os.path.realpath(self.caller), "./model.btx"), "FREE_ONLY"]),
        ])

    def test_pull_keeps_direct_names_absolute_cards_and_legacy_aliases(self):
        for operand, expected in ((str(self.card), URI), ("local-model.btx", "local-model.btx"),
                                  ("legacy-alias", MODEL_ID)):
            with self.subTest(operand=operand):
                self.server.calls.clear()
                (self.caller / "local-model.btx").write_text("ordinary local file", encoding="utf-8")
                result = self.invoke(operand, verb="pull")
                self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
                self.assertEqual(json.loads(result.stdout)["selected"], expected)
                expected_calls = [("getmodel", [operand, "FREE_ONLY"])]
                if operand == "legacy-alias":
                    expected_calls += [("getmodelaliases", []), ("getmodel", [MODEL_ID, "FREE_ONLY"])]
                self.assertEqual(self.server.calls, expected_calls)

    def test_pull_still_rejects_paid_mode_before_helper_call(self):
        result = self.invoke("./model.btx", "EXPLICIT_PAID", verb="pull")
        self.assertEqual(result.returncode, 2, result.stdout + result.stderr)
        self.assertIn("pull is FREE_ONLY only", json.loads(result.stdout)["error"])
        self.assertEqual(self.server.calls, [])

    def test_helper_side_card_with_same_name_does_not_win(self):
        (self.helper / self.card.name).write_text(json.dumps({"uri": "btx://decoy"}), encoding="utf-8")
        self.assert_get((self.card.name,), str(self.card.resolve()), "FREE_ONLY", URI)

    def test_absolute_card_and_direct_references_keep_default_mode(self):
        self.assert_get((str(self.card),), str(self.card), "FREE_ONLY", URI)
        for target in LOCAL_REFS:
            with self.subTest(target=target):
                self.assert_get((target,), target, "FREE_ONLY", target)

    def test_local_noncard_does_not_replace_a_model_name(self):
        name = "local-model.btx"
        (self.caller / name).write_text("ordinary file", encoding="utf-8")
        self.assert_get((name,), name, "FREE_ONLY", name)

    def test_explicit_mode_is_forwarded(self):
        for mode in ("FREE_ONLY", {"retrieval_policy": "FREE_ONLY", "automatic_spend_atoms": 0}):
            with self.subTest(mode=mode):
                operand = mode if isinstance(mode, str) else json.dumps(mode)
                self.assert_get((str(self.card), operand), str(self.card), mode, URI)

    def test_spend_options_are_refused_before_helper_call(self):
        for options, error in (
            ({"auto_pay": True}, "refusing auto_pay"),
            ({"automatic_spend_atoms": 1}, "automatic_spend_atoms must be 0"),
        ):
            with self.subTest(options=options):
                result = self.invoke("./model.btx", json.dumps(options))
                self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
                failure = json.loads(result.stdout)
                self.assertIn(error, failure["error"])
                self.assertEqual(failure["automatic_spend_atoms"], 0)
                self.assertEqual(self.server.calls, [])


    def test_inspect_caller_card_matches_uri(self):
        (self.helper / self.card.name).write_text(json.dumps({"uri": "btx://decoy"}), encoding="utf-8")
        for verb, method in (("files", "getmodelmanifest"), ("path", "exportmodelpath")):
            direct = self.invoke(URI, verb=verb)
            self.assertEqual(direct.returncode, 0, direct.stdout + direct.stderr)
            expected = json.loads(direct.stdout)
            self.assertEqual(expected["model_id"], MODEL_ID)
            self.assertEqual(expected["artifact_id"], "34" * 48)
            self.assertEqual(expected["files"][0]["sha384"], "56" * 48)
            self.assertEqual(expected["automatic_spend_atoms"], 0)
            for operand in ("./model.btx", str(self.card)):
                with self.subTest(verb=verb, operand=operand):
                    self.server.calls.clear()
                    result = self.invoke(operand, verb=verb)
                    self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
                    self.assertEqual(json.loads(result.stdout), expected)
                    self.assertEqual(self.server.calls, [(method, [URI])])

    def test_inspect_missing_or_noncard_operand_keeps_model_name(self):
        for verb, method in (("files", "getmodelmanifest"), ("path", "exportmodelpath")):
            name = "local-model.btx"
            alias_file = self.caller / name
            for present in (False, True):
                with self.subTest(verb=verb, ordinary_file=present):
                    if present:
                        alias_file.write_text("ordinary file", encoding="utf-8")
                    else:
                        alias_file.unlink(missing_ok=True)
                    self.server.calls.clear()
                    result = self.invoke(name, verb=verb)
                    self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
                    reads = [call for call in self.server.calls if call[0] == method]
                    self.assertEqual(reads, [(method, [name])])

    def test_inspect_card_preserves_refusal_without_filename_retry(self):
        self.server.refused_target = URI
        for verb, method in (("files", "getmodelmanifest"), ("path", "exportmodelpath")):
            with self.subTest(verb=verb):
                self.server.calls.clear()
                result = self.invoke("./model.btx", verb=verb)
                self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
                self.assertIn("no local checkout", result.stdout)
                self.assertEqual(self.server.calls, [(method, [URI])])


if __name__ == "__main__":
    unittest.main()
