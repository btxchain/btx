#!/usr/bin/env python3
"""Run an isolated native btxd/btx-cli regtest startup and RPC compatibility probe.

The temporary node has no peers, funds or existing wallets. A broken optional
ComputeNet manifest must leave monetary RPC available. This is not funded
settlement, production cryptography or two-physical-host qualification.
"""
import argparse
import base64
import hashlib
import http.client
import json
import os
from pathlib import Path
import re
import socket
import subprocess
import tempfile
import time


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--daemon", type=Path, required=True)
    parser.add_argument("--cli", type=Path, required=True)
    parser.add_argument("--receipt", type=Path, required=True)
    parser.add_argument("--mode", choices=["baseline", "compiled-off", "disabled", "unavailable"], required=True)
    parser.add_argument("--library-path", default="")
    args = parser.parse_args()
    daemon, cli = args.daemon.resolve(strict=True), args.cli.resolve(strict=True)
    env = os.environ.copy()
    if args.library_path:
        env["LD_LIBRARY_PATH"] = args.library_path
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
    with tempfile.TemporaryDirectory(prefix="btx-cn-native-node-") as directory:
        datadir = Path(directory)
        datadir.chmod(0o700)
        flags = ["-regtest=1", "-server=1", "-listen=0", "-connect=0", "-dnsseed=0", "-discover=0",
                 "-rpcbind=127.0.0.1", "-rpcallowip=127.0.0.1", f"-rpcport={port}", f"-datadir={datadir}"]
        if args.mode == "unavailable":
            flags += ["-computenet=1", f"-computenetmanifest={datadir}/deliberately-missing-manifest.json"]
        log_path = datadir / "native-startup.log"
        with log_path.open("w") as log:
            process = subprocess.Popen([str(daemon), *flags], env=env, stdout=log, stderr=subprocess.STDOUT)

            def rpc(method, params=None):
                cookie = (datadir / "regtest/.cookie").read_text().strip()
                connection = http.client.HTTPConnection("127.0.0.1", port, timeout=3)
                try:
                    body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": params or []})
                    connection.request("POST", "/", body, {"Authorization": "Basic " + base64.b64encode(cookie.encode()).decode(),
                                                            "Content-Type": "application/json"})
                    response = json.loads(connection.getresponse().read())
                    if response.get("error"):
                        raise RuntimeError(json.dumps(response["error"]))
                    return response["result"]
                finally:
                    connection.close()

            try:
                deadline, last_error = time.monotonic() + 75, "startup pending"
                while True:
                    if process.poll() is not None:
                        raise RuntimeError("native daemon exited: " + log_path.read_text()[-5000:])
                    try:
                        chain = rpc("getblockchaininfo")
                        break
                    except (OSError, RuntimeError, ValueError, http.client.HTTPException) as error:
                        last_error = str(error)
                        if time.monotonic() >= deadline:
                            raise RuntimeError("native startup timeout: " + last_error + "\n" + log_path.read_text()[-5000:])
                        time.sleep(0.1)
                assert chain["chain"] == "regtest" and chain["blocks"] == 0
                help_text = rpc("help")
                methods = sorted(set(match.group(1) for line in help_text.splitlines()
                                     if (match := re.match(r"^([a-z][a-z0-9_]+)(?:\s|$)", line))))
                cli_args = [str(cli), "-regtest=1", f"-datadir={datadir}", f"-rpcport={port}"]
                response = subprocess.run(cli_args + ["getblockchaininfo"], env=env, text=True, capture_output=True, timeout=10)
                assert response.returncode == 0 and json.loads(response.stdout)["chain"] == "regtest", response.stderr
                status = None
                if args.mode not in {"baseline", "compiled-off"}:
                    status = rpc("getcomputenetstatus", [{}])
                    assert status["enabled"] is False and status["automatic_spend_atoms"] == "0"
                    assert status["status"] == ("DISABLED" if args.mode == "disabled" else "UNAVAILABLE")
                    cli_status = subprocess.run(cli_args + ["getcomputenetstatus", "{}"], env=env, text=True, capture_output=True, timeout=10)
                    assert cli_status.returncode == 0 and json.loads(cli_status.stdout)["status"] == status["status"], cli_status.stderr
                receipt = {"suite": "native_btxd_rpc_compatibility", "status": "PASS", "mode": args.mode,
                           "chain": chain["chain"], "height": chain["blocks"], "rpc_methods": methods,
                           "daemon_sha256": hashlib.sha256(daemon.read_bytes()).hexdigest(),
                           "cli_sha256": hashlib.sha256(cli.read_bytes()).hexdigest(), "computenet_status": status,
                           "native_tcp_rpc": True, "physical_hosts": 1, "funded_settlement": False,
                           "existing_user_data_accessed": False}
                rpc("stop")
                process.wait(timeout=15)
                assert process.returncode == 0
                receipt["graceful_shutdown"] = True
                args.receipt.parent.mkdir(parents=True, exist_ok=True)
                args.receipt.write_text(json.dumps(receipt, indent=2) + "\n")
                print(json.dumps({"status": "PASS", "mode": args.mode, "rpc_methods": len(methods), "native_tcp_rpc": True}))
            finally:
                if process.poll() is None:
                    process.terminate()
                    try:
                        process.wait(timeout=10)
                    except subprocess.TimeoutExpired:
                        process.kill()
                        process.wait(timeout=5)


if __name__ == "__main__":
    main()
