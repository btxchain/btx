#!/usr/bin/env python3
# Copyright (c) 2026 The BTX developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://opensource.org/license/mit/.
"""btx-hcpd does not confirm a change that it could not save.

The daemon writes hcp-state.json after a change. When that write fails, the
client must get an error, and the change must not stay visible until the next
restart drops it. Requests that change nothing are still answered.

Isolated loopback btx-hcpd only.
"""

import json
import subprocess
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

from test_framework.test_framework import BitcoinTestFramework, SkipTest
from test_framework.util import assert_equal, get_datadir_path, p2p_port


class ModelNetHcpdStateSave(BitcoinTestFramework):
    def set_test_params(self):
        # HCP-only: no btxd/modeld.
        self.num_nodes = 0
        self.setup_clean_chain = True
        self.proc = None

    def setup_network(self):
        pass

    def setup_nodes(self):
        pass

    def skip_test_if_missing_module(self):
        self.skip_if_platform_not_posix()
        builddir = self.config["environment"].get("BUILDDIR")
        self.hcpd = Path(builddir) / "bin" / "btx-hcpd"
        if not self.hcpd.is_file():
            raise SkipTest("btx-hcpd not found")

    def http(self, method, path, body=None, headers=None):
        data = None if body is None else json.dumps(body, sort_keys=True, separators=(",", ":")).encode()
        req = urllib.request.Request(self.url + path, data=data, method=method, headers=headers or {})
        try:
            with urllib.request.urlopen(req, timeout=10) as r:
                return r.status, json.loads(r.read())
        except urllib.error.HTTPError as e:
            with e:
                return e.code, json.loads(e.read())

    def start(self):
        self.proc = subprocess.Popen([str(self.hcpd), f"-bind=127.0.0.1:{self.port}", f"-datadir={self.dir}", "-cr12=1"],
                                     stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        for _ in range(100):
            assert self.proc.poll() is None, "btx-hcpd did not start"
            try:
                self.http("GET", "/health")
                break
            except OSError:
                time.sleep(0.1)
        _, pkce = self.http("GET", "/lab/pkce?verifier=v1")
        redirect = "https://app.example/cb"
        query = urllib.parse.urlencode({"account": "account-demo", "client_id": "c", "redirect": redirect,
                                        "state": "s", "challenge": pkce["challenge"]})
        _, auth = self.http("GET", f"/lab/authorize?{query}")
        _, token = self.http("GET", f"/lab/token?code={auth['code']}&verifier=v1&redirect={redirect}")
        self.token = token["access_token"]

    def stop(self):
        if self.proc is not None and self.proc.poll() is None:
            self.proc.terminate()
            self.proc.wait(timeout=10)

    def proof(self, method, path):
        query = urllib.parse.urlencode({"htm": method, "htu": "https://exchange.example/btx/hcp/v1" + path,
                                        "access_token": self.token})
        _, proof = self.http("GET", f"/lab/dpop?{query}")
        return {"Authorization": "Bearer " + self.token, "DPoP": json.dumps(proof, separators=(",", ":"))}

    def add_role(self, name, headers=None):
        return self.http("POST", "/layer/roles", {"role": "DISCOVERY", "manifest_id": name},
                         headers or self.proof("POST", "/layer/roles"))

    def roles(self):
        status, body = self.http("GET", "/layer/roles", headers=self.proof("GET", "/layer/roles"))
        assert_equal(status, 200)
        return [name for name in ("role-saved", "role-lost", "role-retry") if name in json.dumps(body)]

    def run_test(self):
        self.port = p2p_port(0)
        self.url = f"http://127.0.0.1:{self.port}"
        self.dir = Path(get_datadir_path(self.options.tmpdir, 0)) / "state"
        self.dir.mkdir(parents=True)
        try:
            self.start()
            assert_equal(self.add_role("role-saved")[0], 201)
            assert_equal(self.roles(), ["role-saved"])

            self.log.info("A change that cannot be saved is refused and not kept")
            # A directory in place of the temporary file fails the write for every user, root included.
            blocker = self.dir / "hcp-state.json.tmp"
            (blocker / "x").mkdir(parents=True)
            used = self.proof("POST", "/layer/roles")
            status, body = self.add_role("role-lost", used)
            assert_equal(status, 500)
            assert "PERSIST_FAILED" in json.dumps(body), body
            assert_equal(self.roles(), ["role-saved"])

            self.log.info("Requests that change nothing are answered as before")
            assert_equal(self.http("POST", "/capabilities/search", {})[0], 200)
            assert_equal(self.http("POST", "/layer/roles", {"role": "DISCOVERY", "manifest_id": "x"})[0], 401)

            self.log.info("The same change works once the state can be saved")
            (blocker / "x").rmdir()
            blocker.rmdir()
            assert_equal(self.add_role("role-lost", used)[0], 401)  # the proof was used
            assert_equal(self.add_role("role-retry")[0], 201)

            self.log.info("A restart keeps exactly the confirmed changes")
            self.stop()
            self.start()
            assert_equal(self.roles(), ["role-saved", "role-retry"])
        finally:
            self.stop()


if __name__ == "__main__":
    ModelNetHcpdStateSave(__file__).main()
