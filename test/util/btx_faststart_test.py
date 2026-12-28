#!/usr/bin/env python3
"""Unit coverage for contrib/faststart/btx-faststart.py."""

from __future__ import annotations

import argparse
import contextlib
import hashlib
import http.client
import importlib.util
import io
import json
import os
import pathlib
import sys
import tempfile
import time
import unittest
from unittest import mock


ROOT = pathlib.Path(__file__).resolve().parents[2]
SCRIPT_PATH = ROOT / "contrib" / "faststart" / "btx-faststart.py"


def load_module():
    spec = importlib.util.spec_from_file_location("btx_faststart", SCRIPT_PATH)
    assert spec is not None
    assert spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


class BTXFaststartTest(unittest.TestCase):
    def setUp(self):
        self.module = load_module()

    def test_monitor_returns_when_snapshot_is_validated_before_restart(self):
        ordinary = {"blocks": 20, "validated": True}
        pending = {"blocks": 120, "snapshot_blockhash": "11" * 32, "validated": False}
        validated = {**pending, "validated": True}
        responses = [
            {"chainstates": [ordinary, pending]},
            {"chainstates": [validated]},
            AssertionError("polled again after native background validation completed"),
        ]
        output = io.StringIO()
        with mock.patch.object(self.module, "rpc_json", side_effect=responses) as rpc, \
             mock.patch.object(self.module.time, "sleep") as sleep, \
             contextlib.redirect_stdout(output):
            self.module.monitor_chainstates(["btx-cli"], poll_secs=3, follow=False)
        self.assertEqual(rpc.call_args_list, [mock.call(["btx-cli"], "getchainstates")] * 2)
        sleep.assert_called_once_with(3)
        self.assertEqual(output.getvalue().count("chainstate bootstrap complete"), 1)

    def test_completion_requires_one_explicitly_validated_chainstate(self):
        for chainstates, expected in (
            ([{"validated": True}], True),
            ([{"snapshot_blockhash": "11" * 32, "validated": False}], False),
            ([{"validated": False}], False),
            ([{}], False),
            ([], False),
            ([{"validated": True}, {"validated": False}], False),
        ):
            with self.subTest(chainstates=chainstates):
                self.assertEqual(self.module.is_complete(chainstates), expected)

    def test_follow_keeps_watching_after_snapshot_validation(self):
        validated = {"chainstates": [{"snapshot_blockhash": "11" * 32, "validated": True}]}
        output = io.StringIO()
        with mock.patch.object(self.module, "rpc_json", side_effect=[validated, validated, StopIteration]), \
             mock.patch.object(self.module.time, "sleep") as sleep, \
             contextlib.redirect_stdout(output), self.assertRaises(StopIteration):
            self.module.monitor_chainstates(["btx-cli"], poll_secs=3, follow=True)
        self.assertEqual(sleep.call_args_list, [mock.call(3), mock.call(3)])
        self.assertEqual(output.getvalue().count("chainstate bootstrap complete"), 1)

    def test_snapshot_from_args_reads_manifest_entry(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            root = pathlib.Path(tmpdir)
            manifest_path = root / "snapshot.manifest.json"
            manifest_path.write_text(
                json.dumps(
                    {
                        "chain": "main",
                        "url": "https://example.invalid/snapshot.dat",
                        "snapshot_sha256": "ab" * 32,
                        "height": 60760,
                        "blockhash": "11" * 32,
                    }
                )
                + "\n",
                encoding="utf-8",
            )

            args = argparse.Namespace(
                snapshot_url=None,
                snapshot_sha256=None,
                snapshot_name=None,
                snapshot_manifest=str(manifest_path),
                chain="main",
            )
            snapshot_url, snapshot_sha256, snapshot_name, snapshot_entry = self.module.snapshot_from_args(args)

            self.assertEqual(snapshot_url, "https://example.invalid/snapshot.dat")
            self.assertEqual(snapshot_sha256, "ab" * 32)
            self.assertEqual(snapshot_name, "snapshot.dat")
            self.assertEqual(snapshot_entry["height"], 60760)

    def test_write_preset_conf_scopes_non_main_networks(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            root = pathlib.Path(tmpdir)
            conf_path = self.module.write_preset_conf(
                root,
                "service",
                "regtest",
                ["txindex=1"],
            )

            text = conf_path.read_text(encoding="utf-8")
            self.assertIn("[regtest]\n", text)
            self.assertIn("rpcbind=127.0.0.1", text)
            self.assertTrue(text.rstrip().endswith("txindex=1"))

    def test_snapshot_preflight_preserves_existing_preset_on_failure(self):
        with tempfile.TemporaryDirectory() as tmpdir, mock.patch.dict(self.module.os.environ, clear=True):
            root = pathlib.Path(tmpdir)
            workdir = root / "faststart"
            conf = self.module.write_preset_conf(workdir, "service", "regtest")
            original = conf.read_bytes()
            args = ["miner", "--chain=regtest", f"--datadir={root}"]
            cases = (
                (["--snapshot-manifest", str(root / "missing.json")], FileNotFoundError),
                (["--snapshot-url", "https://example.invalid/snapshot.dat"], KeyError),
            )
            for source, error in cases:
                with self.subTest(source=source), mock.patch.object(self.module.subprocess, "run") as rpc:
                    with self.assertRaises(error):
                        self.module.main([*args, *source])
                    rpc.assert_not_called()
                    self.assertEqual(conf.read_bytes(), original)

    def test_require_snapshot_sha256_rejects_missing_hash_by_default(self):
        with self.assertRaisesRegex(KeyError, "missing snapshot_sha256/sha256"):
            self.module.require_snapshot_sha256(
                "https://example.invalid/snapshot.dat",
                None,
                False,
            )

    def test_validate_snapshot_receipt_checks_base_height(self):
        self.module.validate_snapshot_receipt({"base_height": 60760}, {"height": 60760})

        with self.assertRaisesRegex(RuntimeError, "height mismatch"):
            self.module.validate_snapshot_receipt({"base_height": 60761}, {"height": 60760})

    def test_validate_snapshot_chainstates_checks_snapshot_blockhash(self):
        self.module.validate_snapshot_chainstates(
            {
                "chainstates": [
                    {"blocks": 1, "validated": True},
                    {"blocks": 60760, "snapshot_blockhash": "11" * 32, "validated": False},
                ]
            },
            {"blockhash": "11" * 32},
        )

        with self.assertRaisesRegex(RuntimeError, "blockhash mismatch"):
            self.module.validate_snapshot_chainstates(
                {
                    "chainstates": [
                        {"blocks": 60760, "snapshot_blockhash": "22" * 32, "validated": False},
                    ]
                },
                {"blockhash": "11" * 32},
            )

    def test_manifest_header_probes_share_the_wait_deadline(self):
        # Every child eventually returns a successful reply. A late reply cannot
        # satisfy the operator's wait budget, including across both RPC probes.
        cli = [
            sys.executable, "-c",
            "import json, sys, time; time.sleep(float(sys.argv[1] if "
            "sys.argv[3] == 'getblockchaininfo' else sys.argv[2])); "
            "print(json.dumps(dict(headers=299)))",
        ]
        for delays, entry in (
            (("1.5", "0"), {"height": 299}),
            (("0.65", "0.65"), {"height": 299, "blockhash": "11" * 32}),
        ):
            with self.subTest(entry=entry):
                with self.assertRaisesRegex(TimeoutError, "snapshot anchor header"):
                    self.module.wait_for_snapshot_header([*cli, *delays], entry, 1)
            with self.subTest(entry=entry, reply="timely"):
                self.module.wait_for_snapshot_header([*cli, "0", "0"], entry, 1)

    def test_wait_for_snapshot_header_returns_when_anchor_blockhash_arrives(self):
        attempts: list[str] = []

        original_run = self.module.subprocess.run
        original_rpc_json = self.module.rpc_json
        original_sleep = self.module.time.sleep
        try:
            def fake_run(cmd, stdout=None, stderr=None, text=None, timeout=None):
                attempts.append(cmd[-1])

                class Result:
                    returncode = 0 if len(attempts) >= 2 else 1

                return Result()

            def fake_rpc_json(cmd, method, *params, timeout=None):
                self.assertEqual(method, "getblockchaininfo")
                return {"headers": 299}

            self.module.subprocess.run = fake_run
            self.module.rpc_json = fake_rpc_json
            self.module.time.sleep = lambda _: None

            self.module.wait_for_snapshot_header(
                ["btx-cli"],
                {"height": 299, "blockhash": "11" * 32},
                2,
            )
        finally:
            self.module.subprocess.run = original_run
            self.module.rpc_json = original_rpc_json
            self.module.time.sleep = original_sleep

        self.assertEqual(attempts, ["11" * 32, "11" * 32])

    def test_wait_for_snapshot_header_times_out_when_height_never_arrives(self):
        original_rpc_json = self.module.rpc_json
        original_time = self.module.time.time
        original_monotonic = self.module.time.monotonic
        original_sleep = self.module.time.sleep
        try:
            now = {"value": 0}

            def fake_rpc_json(cmd, method, *params, timeout=None):
                self.assertEqual(method, "getblockchaininfo")
                return {"headers": 42}

            def fake_time():
                return now["value"]

            def fake_sleep(seconds):
                now["value"] += seconds

            self.module.rpc_json = fake_rpc_json
            self.module.time.time = fake_time
            self.module.time.monotonic = fake_time
            self.module.time.sleep = fake_sleep

            with self.assertRaisesRegex(TimeoutError, "snapshot anchor header"):
                self.module.wait_for_snapshot_header(
                    ["btx-cli"],
                    {"height": 299},
                    2,
                )
        finally:
            self.module.rpc_json = original_rpc_json
            self.module.time.time = original_time
            self.module.time.monotonic = original_monotonic
            self.module.time.sleep = original_sleep

    def test_mirrored_cli_rpc_args_copies_rpc_connection_overrides(self):
        mirrored = self.module.mirrored_cli_rpc_args(
            [
                "-listen=0",
                "-rpcport=18445",
                "-rpcuser=alice",
                "-rpcpassword=secret",
                "-addnode=127.0.0.1:18444",
            ]
        )

        self.assertEqual(
            mirrored,
            [
                "-rpcport=18445",
                "-rpcuser=alice",
                "-rpcpassword=secret",
            ],
        )

    def test_snapshot_superseded_by_active_chain_matches_anchor_blockhash(self):
        original_run = self.module.subprocess.run
        try:
            def fake_run(cmd, capture_output=False, text=False):
                class Result:
                    if cmd[-2] == "getblockhash":
                        returncode = 0
                        stdout = "ab" * 32 + "\n"
                    else:
                        returncode = 0
                        stdout = "319\n"

                return Result()

            self.module.subprocess.run = fake_run

            self.assertTrue(
                self.module.snapshot_superseded_by_active_chain(
                    ["btx-cli"],
                    {"height": 299, "blockhash": "AB" * 32},
                )
            )
        finally:
            self.module.subprocess.run = original_run

    def test_snapshot_superseded_by_active_chain_falls_back_to_height(self):
        original_run = self.module.subprocess.run
        try:
            def fake_run(cmd, capture_output=False, text=False):
                class Result:
                    if cmd[-2] == "getblockhash":
                        returncode = 1
                        stdout = ""
                    else:
                        returncode = 0
                        stdout = "319\n"

                return Result()

            self.module.subprocess.run = fake_run

            self.assertTrue(
                self.module.snapshot_superseded_by_active_chain(
                    ["btx-cli"],
                    {"height": 299},
                )
            )
        finally:
            self.module.subprocess.run = original_run

    def test_github_token_from_env_prefers_btx_github_token(self):
        with mock.patch.dict(
            self.module.os.environ,
            {
                "GH_TOKEN": "gh-token",
                "GITHUB_TOKEN": "github-token",
                "BTX_GITHUB_TOKEN": "btx-token",
            },
            clear=False,
        ):
            self.assertEqual(self.module.github_token_from_env(), "btx-token")

    def test_snapshot_manifest_download_uses_github_asset_api_with_token(self):
        manifest_url = "https://github.com/example/btx/releases/download/v29.2/snapshot.manifest.json"
        release_url = "https://api.github.com/repos/example/btx/releases/tags/v29.2"
        asset_url = "https://api.github.com/repos/example/btx/releases/assets/1"
        recorded_requests: list[tuple[str, dict[str, str]]] = []

        class Response(io.BytesIO):
            def __enter__(self):
                return self

            def __exit__(self, exc_type, exc, tb):
                self.close()
                return False

        payloads = {
            release_url: json.dumps(
                {
                    "assets": [
                        {
                            "name": "snapshot.manifest.json",
                            "url": asset_url,
                            "browser_download_url": manifest_url,
                        }
                    ]
                }
            ).encode("utf-8"),
            asset_url: b'{"main":{"url":"https://example.invalid/snapshot.dat","sha256":"' + (b"ab" * 32) + b'"}}\n',
        }

        def fake_urlopen(request):
            if isinstance(request, str):
                url = request
                headers: dict[str, str] = {}
            else:
                url = request.full_url
                headers = {key.lower(): value for key, value in request.header_items()}
            recorded_requests.append((url, headers))
            return Response(payloads[url])

        original_urlopen = self.module.urllib.request.urlopen
        try:
            self.module.urllib.request.urlopen = fake_urlopen
            with mock.patch.dict(self.module.os.environ, {"GH_TOKEN": "test-token"}, clear=False):
                resolved_manifest_url, manifest_headers = self.module.github_release_headers(manifest_url)
                manifest = self.module.load_json_source(
                    resolved_manifest_url,
                    headers=manifest_headers,
                )
        finally:
            self.module.urllib.request.urlopen = original_urlopen

        self.assertEqual(manifest["main"]["url"], "https://example.invalid/snapshot.dat")
        self.assertEqual(recorded_requests[0][0], release_url)
        self.assertEqual(recorded_requests[0][1].get("authorization"), "Bearer test-token")
        self.assertEqual(recorded_requests[0][1].get("accept"), self.module.GITHUB_JSON_ACCEPT)
        self.assertEqual(recorded_requests[1][0], asset_url)
        self.assertEqual(recorded_requests[1][1].get("authorization"), "Bearer test-token")
        self.assertEqual(recorded_requests[1][1].get("accept"), self.module.GITHUB_BINARY_ACCEPT)

    def test_download_snapshot_uses_github_asset_api_with_token(self):
        snapshot_url = "https://github.com/example/btx/releases/download/v29.2/snapshot.dat"
        release_url = "https://api.github.com/repos/example/btx/releases/tags/v29.2"
        asset_url = "https://api.github.com/repos/example/btx/releases/assets/2"
        snapshot_bytes = b"snapshot-bytes\n"
        recorded_requests: list[tuple[str, dict[str, str]]] = []

        class Response(io.BytesIO):
            def __enter__(self):
                return self

            def __exit__(self, exc_type, exc, tb):
                self.close()
                return False

        payloads = {
            release_url: json.dumps(
                {
                    "assets": [
                        {
                            "name": "snapshot.dat",
                            "url": asset_url,
                            "browser_download_url": snapshot_url,
                        }
                    ]
                }
            ).encode("utf-8"),
            asset_url: snapshot_bytes,
        }

        def fake_urlopen(request):
            if isinstance(request, str):
                url = request
                headers: dict[str, str] = {}
            else:
                url = request.full_url
                headers = {key.lower(): value for key, value in request.header_items()}
            recorded_requests.append((url, headers))
            return Response(payloads[url])

        original_urlopen = self.module.urllib.request.urlopen
        try:
            self.module.urllib.request.urlopen = fake_urlopen
            with mock.patch.dict(self.module.os.environ, {"BTX_GITHUB_TOKEN": "test-token"}, clear=False):
                with tempfile.TemporaryDirectory() as tmpdir:
                    destination = pathlib.Path(tmpdir) / "snapshot.dat"
                    self.module.download_snapshot(
                        snapshot_url,
                        destination,
                        self.module.hashlib.sha256(snapshot_bytes).hexdigest(),
                    )
                    self.assertEqual(destination.read_bytes(), snapshot_bytes)
        finally:
            self.module.urllib.request.urlopen = original_urlopen

        self.assertEqual(recorded_requests[0][0], release_url)
        self.assertEqual(recorded_requests[0][1].get("accept"), self.module.GITHUB_JSON_ACCEPT)
        self.assertEqual(recorded_requests[1][0], asset_url)
        self.assertEqual(recorded_requests[1][1].get("accept"), self.module.GITHUB_BINARY_ACCEPT)

    def test_redirect_to_another_host_drops_authorization(self):
        handler = self.module._StripAuthOnHostChange()
        request = self.module.urllib.request.Request(
            "https://api.github.com/repos/example/btx/releases/assets/2",
            headers={"Authorization": "Bearer test-token"},
        )
        redirected = handler.redirect_request(
            request,
            None,
            302,
            "Found",
            {},
            "https://objects.githubusercontent.com/example/snapshot.dat",
        )
        self.assertIsNotNone(redirected)
        self.assertIsNone(redirected.get_header("Authorization"))

        same_host = handler.redirect_request(
            request,
            None,
            302,
            "Found",
            {},
            "https://api.github.com/repos/example/btx/releases/assets/3",
        )
        self.assertEqual(same_host.get_header("Authorization"), "Bearer test-token")

        downgraded_scheme = handler.redirect_request(
            request,
            None,
            302,
            "Found",
            {},
            "http://api.github.com/repos/example/btx/releases/assets/3",
        )
        self.assertIsNotNone(downgraded_scheme)
        self.assertIsNone(downgraded_scheme.get_header("Authorization"))

        changed_port = handler.redirect_request(
            request,
            None,
            302,
            "Found",
            {},
            "https://api.github.com:8443/repos/example/btx/releases/assets/3",
        )
        self.assertIsNotNone(changed_port)
        self.assertIsNone(changed_port.get_header("Authorization"))

    def test_download_snapshot_falls_back_to_curl_for_github_asset_disconnect(self):
        token = "ghp_argv_must_not_show_this"
        original_open_url = self.module.open_url
        original_which = self.module.shutil.which
        original_run = self.module.subprocess.run
        original_github_release_headers = self.module.github_release_headers

        try:
            def fake_open_url(source, *, headers=None):
                raise http.client.RemoteDisconnected("closed")

            recorded: list[tuple[list[str], str]] = []

            def fake_which(name):
                if name == "curl":
                    return "/usr/bin/curl"
                return original_which(name)

            def fake_run(cmd, check, **kwargs):
                recorded.append((list(cmd), kwargs.get("input")))
                pathlib.Path(cmd[cmd.index("--output") + 1]).write_bytes(b"snapshot-bytes\n")
                class Result:
                    returncode = 0
                return Result()

            self.module.open_url = fake_open_url
            self.module.shutil.which = fake_which
            self.module.subprocess.run = fake_run
            self.module.github_release_headers = lambda _source: (
                "https://api.github.com/repos/example/btx/releases/assets/2",
                self.module.github_api_headers(token, accept=self.module.GITHUB_BINARY_ACCEPT),
            )
            with tempfile.TemporaryDirectory() as tmpdir:
                destination = pathlib.Path(tmpdir) / "snapshot.dat"
                self.module.download_snapshot(
                    "https://github.com/example/btx/releases/download/v29.2/snapshot.dat",
                    destination,
                    self.module.hashlib.sha256(b"snapshot-bytes\n").hexdigest(),
                )
                self.assertEqual(destination.read_bytes(), b"snapshot-bytes\n")
        finally:
            self.module.open_url = original_open_url
            self.module.shutil.which = original_which
            self.module.subprocess.run = original_run
            self.module.github_release_headers = original_github_release_headers

        self.assertEqual(len(recorded), 1)
        argv, stdin = recorded[0]
        self.assertEqual(argv[0], "/usr/bin/curl")
        self.assertEqual(argv[-1], "https://api.github.com/repos/example/btx/releases/assets/2")
        # The token reaches curl on stdin, never on its command line.
        self.assertFalse(any(token in arg for arg in argv), "token found in curl argv")
        self.assertEqual(argv[argv.index("--config") + 1], "-")
        self.assertIn(f'header = "Accept: {self.module.GITHUB_BINARY_ACCEPT}"\n', stdin)
        self.assertIn(f'header = "Authorization: Bearer {token}"\n', stdin)

    def test_curl_fallback_rejects_header_line_breaks(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            destination = pathlib.Path(tmpdir) / "snapshot.dat"
            with mock.patch.object(self.module.shutil, "which", return_value="/usr/bin/curl"), \
                    mock.patch.object(self.module.subprocess, "run") as run:
                with self.assertRaisesRegex(ValueError, "unsafe for curl config"):
                    self.module.download_with_curl(
                        "https://api.github.com/repos/example/btx/releases/assets/2",
                        destination,
                        {"Authorization": "Bearer token\nurl = \"https://example.invalid\""},
                    )
            run.assert_not_called()
            self.assertFalse(destination.exists())

    def test_snapshot_from_args_uses_logical_release_download_url_for_filename_only_manifest(self):
        manifest_url = "https://github.com/example/btx/releases/download/v29.2/snapshot.manifest.json"
        original_github_release_headers = self.module.github_release_headers
        original_load_json_source = self.module.load_json_source
        try:
            self.module.github_release_headers = lambda source: (
                "https://api.github.com/repos/example/btx/releases/assets/1",
                self.module.github_api_headers("test-token", accept=self.module.GITHUB_BINARY_ACCEPT),
            )
            self.module.load_json_source = lambda source, headers=None: {
                "chain": "main",
                "filename": "snapshot.dat",
                "sha256": "ab" * 32,
            }
            args = argparse.Namespace(
                snapshot_url=None,
                snapshot_sha256=None,
                snapshot_name=None,
                snapshot_manifest=manifest_url,
                chain="main",
            )
            snapshot_url, snapshot_sha256, snapshot_name, snapshot_entry = self.module.snapshot_from_args(args)
        finally:
            self.module.github_release_headers = original_github_release_headers
            self.module.load_json_source = original_load_json_source

        self.assertEqual(
            snapshot_url,
            "https://github.com/example/btx/releases/download/v29.2/snapshot.dat",
        )
        self.assertEqual(snapshot_sha256, "ab" * 32)
        self.assertEqual(snapshot_name, "snapshot.dat")
        self.assertEqual(snapshot_entry["filename"], "snapshot.dat")

    def test_snapshot_filename_rejects_absolute_and_parent_components(self):
        for unsafe in ("/tmp/evil.dat", "../evil.dat", "dir/snapshot.dat", "..", "foo/../../etc/passwd"):
            with self.assertRaisesRegex(ValueError, "parent-directory|absolute"):
                self.module.reject_unsafe_snapshot_filename(unsafe)
        self.assertEqual(self.module.reject_unsafe_snapshot_filename("snapshot.dat"), "snapshot.dat")

        args = argparse.Namespace(
            snapshot_url=None,
            snapshot_sha256=None,
            snapshot_name=None,
            snapshot_manifest=None,
            chain="main",
        )
        with tempfile.TemporaryDirectory() as tmpdir:
            manifest_path = pathlib.Path(tmpdir) / "snapshot.manifest.json"
            manifest_path.write_text(
                json.dumps(
                    {
                        "chain": "main",
                        "url": "https://example.invalid/snapshot.dat",
                        "sha256": "ab" * 32,
                        "filename": "../snapshot.dat",
                    }
                )
                + "\n",
                encoding="utf-8",
            )
            args.snapshot_manifest = str(manifest_path)
            with self.assertRaisesRegex(ValueError, "parent-directory|absolute"):
                self.module.snapshot_from_args(args)

    def test_main_anchors_a_relative_datadir_for_daemon_and_rpc(self):
        with contextlib.ExitStack() as resources:
            root = pathlib.Path(resources.enter_context(tempfile.TemporaryDirectory())).resolve()
            resources.callback(os.chdir, pathlib.Path.cwd())
            os.chdir(root)
            datadir = root / "node"
            source = root / "snapshot.dat"
            source.write_bytes(b"snapshot fixture")
            manifest = root / "manifest.json"
            manifest.write_text(json.dumps({
                "chain": "regtest",
                "filename": source.name,
                "sha256": hashlib.sha256(source.read_bytes()).hexdigest(),
            }))
            probe = resources.enter_context(
                mock.patch.object(self.module.subprocess, "run", return_value=mock.Mock(returncode=1))
            )
            launch = resources.enter_context(mock.patch.object(self.module, "run_quiet"))
            readiness = resources.enter_context(mock.patch.object(self.module, "wait_for_rpc_ready"))
            rpc = resources.enter_context(mock.patch.object(self.module, "rpc_json", return_value={}))
            resources.enter_context(mock.patch.object(self.module, "monitor_chainstates"))
            resources.enter_context(contextlib.redirect_stdout(io.StringIO()))
            self.assertEqual(self.module.main([
                "service", "--chain=regtest", "--btxd=btxd", "--btx-cli=btx-cli",
                f"--datadir={datadir.name}", f"--snapshot-manifest={manifest}",
            ]), 0)

            config = datadir / "faststart" / "faststart.conf"
            snapshot = config.with_name(source.name)
            options = [f"-datadir={datadir}", f"-conf={config}", "-chain=regtest"]
            cli = ["btx-cli", *options, "-rpcclienttimeout=0"]
            self.assertEqual(probe.call_args.args[0], [*cli, "getblockcount"])
            launch.assert_called_once_with(["btxd", "-daemon", *options])
            self.assertEqual(readiness.call_args.args[0], cli)
            rpc.assert_any_call(cli, "loadtxoutset", str(snapshot))
            self.assertTrue(config.is_file())
            self.assertEqual(snapshot.read_bytes(), source.read_bytes())

    def test_main_bounds_readiness_probes_and_preserves_healthy_startup(self):
        cases = (
            ("attach-stalled", True, 1, ["readiness"], "initial"),
            ("initial-stalled", False, 1, ["readiness"], "initial"),
            ("launch-stalled", False, 1, ["readiness", "launch", "readiness", "stop"], "startup"),
            ("attach-ready", True, 0, ["readiness", "load", "chainstates", "chainstates"], None),
            ("launch-ready-after-retry", False, 4,
             ["readiness", "launch", "readiness", "readiness", "load", "chainstates", "chainstates"], None),
        )
        for name, no_start, seconds, expected_trace, failure in cases:
            with self.subTest(case=name), tempfile.TemporaryDirectory() as tmpdir:
                root = pathlib.Path(tmpdir)
                trace = root / "trace.txt"
                snapshot = root / "source.dat"
                snapshot.write_bytes(b"local test snapshot")
                manifest = root / "manifest.json"
                manifest.write_text(json.dumps({
                    "chain": "regtest",
                    "filename": "snapshot.dat",
                    "url": snapshot.as_uri(),
                    "sha256": hashlib.sha256(snapshot.read_bytes()).hexdigest(),
                }))
                fixture = root / "fixture.py"
                fixture.write_text(
                    f"#!{sys.executable}\n"
                    "import sys, time\nfrom pathlib import Path\n"
                    f"trace = Path({str(trace)!r})\n"
                    f"mode = {name!r}\n"
                    "calls = trace.read_text().splitlines() if trace.exists() else []\n"
                    "def event(value):\n"
                    "    with trace.open('a') as output: output.write(value + '\\n')\n"
                    "if '-daemon' in sys.argv:\n"
                    "    event('launch')\n"
                    "elif 'getblockcount' in sys.argv:\n"
                    "    event('readiness')\n"
                    "    count = calls.count('readiness')\n"
                    "    if mode.startswith('launch') and count == 0: sys.exit(1)\n"
                    "    if mode == 'launch-ready-after-retry' and count == 1: sys.exit(1)\n"
                    "    if mode.endswith('stalled'): time.sleep(2.5)\n"
                    "    print(0)\n"
                    "elif 'loadtxoutset' in sys.argv:\n"
                    "    assert Path(sys.argv[-1]).read_bytes() == b'local test snapshot'\n"
                    "    event('load')\n"
                    "    print('{}')\n"
                    "elif 'getchainstates' in sys.argv:\n"
                    "    event('chainstates')\n"
                    "    print('{\"chainstates\": [{\"validated\": true}]}')\n"
                    "elif 'stop' in sys.argv:\n"
                    "    event('stop')\n"
                    "else: sys.exit(66)\n"
                )
                fixture.chmod(0o700)
                args = ["service", "--chain=regtest", f"--datadir={root / 'node'}",
                        f"--btxd={fixture}", f"--btx-cli={fixture}", f"--snapshot-manifest={manifest}",
                        f"--rpc-wait-secs={seconds}"]
                if no_start:
                    args.append("--no-start-daemon")
                output = io.StringIO()
                start = time.monotonic()
                error = None
                with contextlib.redirect_stdout(output):
                    try:
                        status = self.module.main(args)
                    except TimeoutError as caught:
                        error = str(caught)
                        status = None
                elapsed = time.monotonic() - start
                observed = trace.read_text().splitlines()
                print(f"readiness {name}: elapsed={elapsed:.2f}s result={error or status} trace={observed}")
                if failure:
                    self.assertIsNotNone(error, f"{name} passed after {elapsed:.2f}s: {observed}")
                    self.assertIn("Timed out", error)
                    self.assertIn("RPC", error)
                    self.assertLess(elapsed, 2.25)
                else:
                    self.assertEqual(status, 0)
                    self.assertIn("chainstate bootstrap complete", output.getvalue())
                self.assertEqual(observed, expected_trace)

    def test_main_reuses_verified_download_after_header_timeout(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            root = pathlib.Path(tmpdir)
            source = root / "snapshot.dat"
            contents = b"snapshot fixture"
            source.write_bytes(contents)
            snapshot = root / "node" / "faststart" / source.name
            anchor = "11" * 32
            manifest = root / "manifest.json"
            manifest.write_text(json.dumps({
                "chain": "regtest",
                "filename": source.name,
                "url": source.as_uri(),
                "sha256": hashlib.sha256(contents).hexdigest(),
                "height": 20,
                "blockhash": anchor,
            }), encoding="utf-8")
            args = [
                "service", "--chain=regtest", "--no-start-daemon",
                f"--datadir={root / 'node'}", f"--snapshot-manifest={manifest}",
                "--header-wait-secs=1",
            ]
            header_ready = False

            def cli(command, **_kwargs):
                if command[-1] == "getblockcount":
                    return mock.Mock(returncode=0, stdout="1\n")
                if command[-2:] == ["getblockheader", anchor]:
                    return mock.Mock(returncode=0 if header_ready else 1)
                if command[-2:] == ["getblockhash", "20"]:
                    return mock.Mock(returncode=1)
                self.fail(f"unexpected CLI call: {command[-2:]}")

            def rpc_json(_command, method, *params, **_kwargs):
                if method == "getblockchaininfo":
                    return {"headers": 20 if header_ready else 1}
                if method == "loadtxoutset":
                    self.assertTrue(header_ready)
                    self.assertEqual(params, (str(snapshot),))
                    self.assertEqual(snapshot.read_bytes(), contents)
                    return {"base_height": 20}
                self.assertEqual(method, "getchainstates")
                return {"chainstates": [
                    {"blocks": 20, "snapshot_blockhash": anchor, "validated": True}
                ]}

            output = io.StringIO()
            with (
                mock.patch.object(self.module.subprocess, "run", side_effect=cli),
                mock.patch.object(self.module, "rpc_json", side_effect=rpc_json) as rpc,
                mock.patch.object(self.module, "open_url", wraps=self.module.open_url) as open_url,
                contextlib.redirect_stdout(output),
            ):
                with self.assertRaisesRegex(TimeoutError, "waiting for snapshot anchor header"):
                    self.module.main(args)
                self.assertEqual(snapshot.read_bytes(), contents)
                open_url.assert_called_once()
                self.assertEqual([call.args[1] for call in rpc.call_args_list], ["getblockchaininfo"])

                source.rename(root / "unavailable.dat")
                header_ready = True
                self.assertEqual(self.module.main(args), 0)
                self.assertEqual(open_url.call_count, 1)

            self.assertEqual(snapshot.read_bytes(), contents)
            self.assertEqual([call.args[1] for call in rpc.call_args_list].count("loadtxoutset"), 1)
            self.assertIn("reusing verified snapshot:", output.getvalue())
            self.assertIn("chainstate bootstrap complete", output.getvalue())

    def test_download_snapshot_does_not_reuse_invalid_or_unpinned_bytes(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            root = pathlib.Path(tmpdir)
            source = root / "source.dat"
            destination = root / "snapshot.dat"
            source_bytes = b"new snapshot"
            previous_bytes = b"old snapshot"
            source.write_bytes(source_bytes)
            source_digest = hashlib.sha256(source_bytes).hexdigest()
            destination.write_bytes(previous_bytes)
            self.assertEqual(
                self.module.download_snapshot(source.as_uri(), destination, source_digest),
                destination,
            )
            self.assertEqual(destination.read_bytes(), source_bytes)

            destination.write_bytes(previous_bytes)
            with self.assertRaisesRegex(ValueError, "Snapshot SHA256 is required"):
                self.module.download_snapshot(source.as_uri(), destination, None)
            self.assertEqual(destination.read_bytes(), previous_bytes)

            destination.write_bytes(previous_bytes)
            self.assertEqual(
                self.module.download_snapshot(
                    source.as_uri(), destination, None, allow_missing_sha256=True
                ),
                destination,
            )
            self.assertEqual(destination.read_bytes(), source_bytes)

            destination.write_bytes(previous_bytes)
            with self.assertRaisesRegex(ValueError, "Snapshot SHA256 mismatch"):
                self.module.download_snapshot(source.as_uri(), destination, "ab" * 32)
            self.assertEqual(destination.read_bytes(), previous_bytes)
            self.assertEqual(list(root.glob("*.partial")), [])

    def test_main_skips_loadtxoutset_when_snapshot_is_already_superseded(self):
        original_run = self.module.subprocess.run
        original_snapshot_from_args = self.module.snapshot_from_args
        original_require_snapshot_sha256 = self.module.require_snapshot_sha256
        original_download_snapshot = self.module.download_snapshot
        original_wait_for_snapshot_header = self.module.wait_for_snapshot_header
        original_snapshot_superseded_by_active_chain = self.module.snapshot_superseded_by_active_chain
        original_monitor_chainstates = self.module.monitor_chainstates
        original_rpc_json = self.module.rpc_json
        try:
            with tempfile.TemporaryDirectory() as tmpdir:
                datadir = pathlib.Path(tmpdir) / "node"
                seen_methods: list[str] = []

                class Result:
                    returncode = 0

                self.module.subprocess.run = lambda *args, **kwargs: Result()
                self.module.snapshot_from_args = (
                    lambda _args: (
                        "https://example.invalid/snapshot.dat",
                        "ab" * 32,
                        "snapshot.dat",
                        {"height": 299, "blockhash": "11" * 32},
                    )
                )
                self.module.require_snapshot_sha256 = lambda *args, **kwargs: None
                self.module.download_snapshot = (
                    lambda _url, destination, _sha256, **_kwargs: destination.write_text("snapshot", encoding="utf-8")
                )
                self.module.wait_for_snapshot_header = lambda *args, **kwargs: None
                self.module.snapshot_superseded_by_active_chain = lambda *args, **kwargs: True
                self.module.monitor_chainstates = lambda *args, **kwargs: None

                def fake_rpc_json(_cmd, method, *params):
                    seen_methods.append(method)
                    return {}

                self.module.rpc_json = fake_rpc_json

                stdout = io.StringIO()
                with contextlib.redirect_stdout(stdout):
                    exit_code = self.module.main(
                        [
                            "service",
                            "--chain=regtest",
                            f"--datadir={datadir}",
                        ]
                    )

                self.assertEqual(exit_code, 0)
                self.assertNotIn("loadtxoutset", seen_methods)
                self.assertIn("skipping loadtxoutset", stdout.getvalue())
                self.assertTrue((datadir / "faststart" / "snapshot.dat").exists())
        finally:
            self.module.subprocess.run = original_run
            self.module.snapshot_from_args = original_snapshot_from_args
            self.module.require_snapshot_sha256 = original_require_snapshot_sha256
            self.module.download_snapshot = original_download_snapshot
            self.module.wait_for_snapshot_header = original_wait_for_snapshot_header
            self.module.snapshot_superseded_by_active_chain = original_snapshot_superseded_by_active_chain
            self.module.monitor_chainstates = original_monitor_chainstates
            self.module.rpc_json = original_rpc_json

    def test_main_refuses_a_different_active_anchor_after_native_load_refusal(self):
        self.check_main_with_different_active_anchor(native_load_succeeds=False)

    def test_main_allows_native_load_of_a_different_active_anchor(self):
        self.check_main_with_different_active_anchor(native_load_succeeds=True)

    def check_main_with_different_active_anchor(self, *, native_load_succeeds):
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            snapshot = root / "snapshot.dat"
            snapshot.write_bytes(b"snapshot fixture")
            manifest = root / "manifest.json"
            manifest.write_text(json.dumps({
                "chain": "regtest",
                "filename": snapshot.name,
                "height": 299,
                "blockhash": "11" * 32,
                "sha256": hashlib.sha256(snapshot.read_bytes()).hexdigest(),
            }), encoding="utf-8")
            datadir = root / "node"
            rpc_calls = []

            def cli_run(cmd, **kwargs):
                if cmd[-2:] == ["getblockhash", "299"]:
                    return self.module.subprocess.CompletedProcess(cmd, 0, "22" * 32 + "\n")
                if cmd[-2:] == ["getblockheader", "11" * 32]:
                    return self.module.subprocess.CompletedProcess(cmd, 0)
                if cmd[-1] == "getblockcount":
                    return self.module.subprocess.CompletedProcess(cmd, 0, "319\n")
                raise AssertionError(cmd)

            def rpc_json(_cmd, method, *args, **kwargs):
                rpc_calls.append(method)
                if method == "getblockchaininfo":
                    return {"headers": 319}
                if method == "loadtxoutset":
                    if not native_load_succeeds:
                        raise RuntimeError("Work does not exceed active chainstate.")
                    return {"base_height": 299}
                if method == "getchainstates":
                    state = {"blocks": 319, "validated": True}
                    if native_load_succeeds:
                        state["snapshot_blockhash"] = "11" * 32
                    return {"chainstates": [state]}
                raise AssertionError(method)

            stdout = io.StringIO()
            with mock.patch.object(self.module.subprocess, "run", side_effect=cli_run), \
                 mock.patch.object(self.module, "rpc_json", side_effect=rpc_json), \
                 contextlib.redirect_stdout(stdout):
                args = ["service", "--chain=regtest", "--no-start-daemon",
                        f"--datadir={datadir}", f"--snapshot-manifest={manifest}"]
                if native_load_succeeds:
                    self.assertEqual(self.module.main(args), 0)
                else:
                    with self.assertRaisesRegex(RuntimeError, "Work does not exceed active chainstate"):
                        self.module.main(args)
            self.assertEqual(rpc_calls.count("loadtxoutset"), 1, stdout.getvalue())
            if native_load_succeeds:
                self.assertIn("loadtxoutset result:", stdout.getvalue())
            else:
                self.assertNotIn("getchainstates", rpc_calls)
                self.assertNotIn("bootstrap complete", stdout.getvalue())
            self.assertEqual((datadir / "faststart" / snapshot.name).read_bytes(), snapshot.read_bytes())

    def test_main_treats_mid_load_snapshot_supersession_as_non_fatal(self):
        original_run = self.module.subprocess.run
        original_snapshot_from_args = self.module.snapshot_from_args
        original_require_snapshot_sha256 = self.module.require_snapshot_sha256
        original_download_snapshot = self.module.download_snapshot
        original_wait_for_snapshot_header = self.module.wait_for_snapshot_header
        original_snapshot_superseded_by_active_chain = self.module.snapshot_superseded_by_active_chain
        original_monitor_chainstates = self.module.monitor_chainstates
        original_rpc_json = self.module.rpc_json
        try:
            with tempfile.TemporaryDirectory() as tmpdir:
                datadir = pathlib.Path(tmpdir) / "node"

                class Result:
                    returncode = 0

                self.module.subprocess.run = lambda *args, **kwargs: Result()
                self.module.snapshot_from_args = (
                    lambda _args: (
                        "https://example.invalid/snapshot.dat",
                        "ab" * 32,
                        "snapshot.dat",
                        {"height": 299, "blockhash": "11" * 32},
                    )
                )
                self.module.require_snapshot_sha256 = lambda *args, **kwargs: None
                self.module.download_snapshot = (
                    lambda _url, destination, _sha256, **_kwargs: destination.write_text("snapshot", encoding="utf-8")
                )
                self.module.wait_for_snapshot_header = lambda *args, **kwargs: None
                self.module.snapshot_superseded_by_active_chain = mock.Mock(side_effect=[False, True])
                self.module.monitor_chainstates = lambda *args, **kwargs: None

                def fake_rpc_json(_cmd, method, *params):
                    if method == "loadtxoutset":
                        raise RuntimeError(
                            "loadtxoutset failed:\nerror code: -32603\nerror message:\n"
                            "Unable to load UTXO snapshot: Population failed: Work does not exceed active chainstate."
                        )
                    return {}

                self.module.rpc_json = fake_rpc_json

                stdout = io.StringIO()
                with contextlib.redirect_stdout(stdout):
                    exit_code = self.module.main(
                        [
                            "service",
                            "--chain=regtest",
                            f"--datadir={datadir}",
                        ]
                    )

                self.assertEqual(exit_code, 0)
                self.assertEqual(self.module.snapshot_superseded_by_active_chain.call_count, 2)
                self.assertIn("during loadtxoutset; continuing", stdout.getvalue())
                self.assertTrue((datadir / "faststart" / "snapshot.dat").exists())
        finally:
            self.module.subprocess.run = original_run
            self.module.snapshot_from_args = original_snapshot_from_args
            self.module.require_snapshot_sha256 = original_require_snapshot_sha256
            self.module.download_snapshot = original_download_snapshot
            self.module.wait_for_snapshot_header = original_wait_for_snapshot_header
            self.module.snapshot_superseded_by_active_chain = original_snapshot_superseded_by_active_chain
            self.module.monitor_chainstates = original_monitor_chainstates
            self.module.rpc_json = original_rpc_json

    def test_local_snapshot_asset_base_resolves_to_downloadable_file_uri(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            root = pathlib.Path(tmpdir).resolve()
            bundle_dir = root / "bundle"
            cache_dir = root / "cache"
            download_dir = root / "download"
            bundle_dir.mkdir()
            cache_dir.mkdir()
            download_dir.mkdir()

            payload = b"local release bundle snapshot fixture"
            snapshot_sha = hashlib.sha256(payload).hexdigest()
            (bundle_dir / "snapshot.dat").write_bytes(payload)

            # btx-agent-setup copies snapshot.manifest.json into cache_dir without snapshot.dat
            # and passes --snapshot-asset-base=<local bundle dir>.
            manifest_path = cache_dir / "snapshot.manifest.json"
            manifest_path.write_text(
                json.dumps({
                    "chain": "main",
                    "filename": "snapshot.dat",
                    "sha256": snapshot_sha,
                }),
                encoding="utf-8",
            )

            args = argparse.Namespace(
                snapshot_url=None,
                snapshot_sha256=None,
                snapshot_name=None,
                snapshot_manifest=str(manifest_path),
                snapshot_asset_base=str(bundle_dir),
                chain="main",
            )
            snapshot_url, resolved_sha, snapshot_name, _entry = self.module.snapshot_from_args(args)
            dest = download_dir / snapshot_name
            self.module.download_snapshot(snapshot_url, dest, resolved_sha)
            self.assertEqual(snapshot_url, (bundle_dir / "snapshot.dat").as_uri())
            self.assertEqual(resolved_sha, snapshot_sha)
            self.assertEqual(snapshot_name, "snapshot.dat")
            self.assertEqual(dest.read_bytes(), payload)

            # URL --snapshot-asset-base continues to join cleanly without file:// conversion.
            url_args = argparse.Namespace(
                snapshot_url=None,
                snapshot_sha256=None,
                snapshot_name=None,
                snapshot_manifest=str(manifest_path),
                snapshot_asset_base="https://example.invalid/releases/v0.34.9/",
                chain="main",
            )
            url_resolved, _, _, _ = self.module.snapshot_from_args(url_args)
            self.assertEqual(url_resolved, "https://example.invalid/releases/v0.34.9/snapshot.dat")

    def run_main_that_launches_daemon(self, error, *, rpc_results=None, stop_results=(), stderr=None):
        """Run main() with no node up yet, ending in error; return its btx-cli calls and stderr.

        rpc_results feeds rpc_json(); without it the wait for RPC raises error.
        stop_results holds the exit code or exception of each "btx-cli stop".
        """
        with contextlib.ExitStack() as resources:
            root = pathlib.Path(resources.enter_context(tempfile.TemporaryDirectory())).resolve()
            source = root / "snapshot.dat"
            source.write_bytes(b"snapshot fixture")
            manifest = root / "manifest.json"
            manifest.write_text(json.dumps({
                "chain": "regtest",
                "filename": source.name,
                "sha256": hashlib.sha256(source.read_bytes()).hexdigest(),
            }))
            clock = [0.0]

            def fake_sleep(seconds):
                clock[0] += seconds

            run = resources.enter_context(mock.patch.object(self.module.subprocess, "run", side_effect=[
                result if isinstance(result, BaseException) else mock.Mock(returncode=result)
                for result in (1, *stop_results)
            ]))
            launch = resources.enter_context(mock.patch.object(self.module, "run_quiet"))
            resources.enter_context(mock.patch.object(
                self.module, "wait_for_rpc_ready", side_effect=error if rpc_results is None else None))
            resources.enter_context(mock.patch.object(self.module, "rpc_json", side_effect=rpc_results))
            resources.enter_context(mock.patch.object(self.module.time, "sleep", fake_sleep))
            resources.enter_context(mock.patch.object(self.module.time, "monotonic", lambda: clock[0]))
            resources.enter_context(contextlib.redirect_stdout(io.StringIO()))
            stderr = resources.enter_context(contextlib.redirect_stderr(stderr or io.StringIO()))
            with self.assertRaises(type(error)) as caught:
                self.module.main([
                    "service", "--chain=regtest", "--btxd=btxd", "--btx-cli=btx-cli",
                    "--daemon-arg=-rpcpassword=not-for-logs",
                    f"--datadir={root / 'node'}", f"--snapshot-manifest={manifest}",
                ])
            self.assertIs(caught.exception, error)
            launch.assert_called_once()
            return [call.args[0][-1] for call in run.call_args_list], stderr.getvalue()

    def test_main_stops_self_started_daemon_on_loadtxoutset_failure(self):
        error = RuntimeError("simulated loadtxoutset failure")
        calls, stderr = self.run_main_that_launches_daemon(error, rpc_results=[error], stop_results=[0])
        self.assertEqual(calls, ["getblockcount", "stop"])
        self.assertIn("stopping the btxd started by this script", stderr)
        self.assertIn("btxd accepted the stop request", stderr)
        self.assertNotIn("still be running", stderr)

    def test_main_stops_self_started_daemon_when_stderr_is_closed(self):
        class ClosedStderr(io.StringIO):
            def write(self, _text):
                raise BrokenPipeError

        error = KeyboardInterrupt()
        calls, _ = self.run_main_that_launches_daemon(
            error, rpc_results=[error], stop_results=[0], stderr=ClosedStderr())
        self.assertEqual(calls, ["getblockcount", "stop"])

    def test_main_leaves_bootstrapped_daemon_running_when_monitor_ends(self):
        for error in (KeyboardInterrupt(), RuntimeError("simulated getchainstates failure")):
            with self.subTest(error=type(error).__name__):
                # Replies to loadtxoutset, to the snapshot check, and to the monitor's first poll.
                calls, stderr = self.run_main_that_launches_daemon(error, rpc_results=[{}, {}, error])
                self.assertEqual(calls, ["getblockcount"])
                self.assertEqual(stderr, "")

    def test_main_retries_stop_while_self_started_daemon_warms_up(self):
        # btx-cli exits with 1 before the RPC server is up, and with 28 during warm-up.
        calls, stderr = self.run_main_that_launches_daemon(
            TimeoutError("simulated slow start"), stop_results=[1, 28, 28, 0])
        self.assertEqual(calls, ["getblockcount", "stop", "stop", "stop", "stop"])
        self.assertIn("btxd accepted the stop request", stderr)
        self.assertNotIn("still be running", stderr)

    def test_main_reports_self_started_daemon_that_was_not_stopped(self):
        attempts = 1000
        cases = (
            ("warm-up outlasts the deadline", [28] * attempts),
            ("no RPC reply", [1] * attempts),
            ("stop hangs", [self.module.subprocess.TimeoutExpired("btx-cli", 1)]),
            ("second Ctrl-C", [28, KeyboardInterrupt()]),
        )
        for name, stop_results in cases:
            with self.subTest(case=name):
                calls, stderr = self.run_main_that_launches_daemon(
                    TimeoutError("simulated slow start"), stop_results=stop_results)
                self.assertLess(calls.count("stop"), attempts)
                self.assertIn("may still be running", stderr)
                self.assertRegex(stderr, r"stop it with: btx-cli -datadir=.* stop\n")
                self.assertIn("-rpcpassword=<password>", stderr)
                self.assertNotIn("not-for-logs", stderr)
                self.assertNotIn("accepted the stop request", stderr)

    def test_main_does_not_stop_preexisting_daemon_on_loadtxoutset_failure(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            root = pathlib.Path(tmpdir).resolve()
            source = root / "snapshot.dat"
            source.write_bytes(b"snapshot fixture")
            manifest = root / "manifest.json"
            manifest.write_text(json.dumps({
                "chain": "regtest",
                "filename": source.name,
                "sha256": hashlib.sha256(source.read_bytes()).hexdigest(),
            }))
            cli_calls = []

            def fake_run(cmd, **_kwargs):
                cli_calls.append(list(cmd))
                return mock.Mock(returncode=0, stdout="0\n")

            def fake_rpc_json(_cmd, method, *_params, **_kwargs):
                if method == "loadtxoutset":
                    raise RuntimeError("simulated loadtxoutset failure")
                return {}

            with mock.patch.object(self.module.subprocess, "run", side_effect=fake_run), \
                 mock.patch.object(self.module, "run_quiet") as launch, \
                 mock.patch.object(self.module, "wait_for_rpc_ready"), \
                 mock.patch.object(self.module, "rpc_json", side_effect=fake_rpc_json), \
                 contextlib.redirect_stdout(io.StringIO()):
                with self.assertRaisesRegex(RuntimeError, "simulated loadtxoutset failure"):
                    self.module.main([
                        "service", "--chain=regtest", "--btxd=btxd", "--btx-cli=btx-cli",
                        f"--datadir={root / 'node'}", f"--snapshot-manifest={manifest}",
                    ])

            launch.assert_not_called()
            self.assertEqual([cmd[-1] for cmd in cli_calls], ["getblockcount"])


if __name__ == "__main__":
    unittest.main()
