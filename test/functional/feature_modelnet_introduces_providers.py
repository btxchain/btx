#!/usr/bin/env python3
# Copyright (c) 2026 The BTX developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""A contact with many models still introduces other providers.

Nodes learn providers from their contacts, at most 16 records per message. A
contact with 16 or more models filled the message with its own models, so a new
node never learned of any other provider from it.

A small PCP server on 127.0.0.1 stands in for the router and gives the provider
a public address, because the exchange carries public addresses only.
"""

import json
import os
import socket
import struct
import subprocess
import tempfile
import threading
import time
from pathlib import Path

from test_framework.test_framework import BitcoinTestFramework, SkipTest
from test_framework.util import p2p_port

GATEWAY = ("127.0.0.1", 5351)
# Reserved address, nobody answers there.
PUBLIC_IP = "240.0.0.1"
CONTACT_PORT_NODE = 5
PROVIDER_PORT_NODE = 6
MODELS = 20


class ModelNetIntroducesProvidersTest(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 2
        self.setup_clean_chain = True

    def skip_test_if_missing_module(self):
        self.skip_if_platform_not_posix()
        self.helper = Path(self.config["environment"]["BUILDDIR"]) / "bin" / "btx-modeld"
        if not self.helper.is_file():
            raise SkipTest("btx-modeld not found")

    def setup_network(self):
        self.contact = f"127.0.0.1:{p2p_port(CONTACT_PORT_NODE)}"
        common = ["-modellandiscovery=0", "-natpmp=0", "-disablewallet=1", "-modelfollowpeers=0"]
        self.add_nodes(self.num_nodes, [
            [*common, "-modelhost=1", f"-modelbind={self.contact}"],
            [*common, "-modelbind=0", f"-modelpeer={self.contact}"],
        ])
        self.start_node(0)
        self.wait_for_helper(self.nodes[0])

    def wait_for_helper(self, node):
        self.wait_until(lambda: node.getmodelnetworkinfo().get("owner_helper_pid", 0) > 0, timeout=60)

    def write_model(self, directory, name):
        path = Path(directory) / f"{name}.safetensors"
        header = b'{"t":{"dtype":"U8","shape":[16],"data_offsets":[0,16]}}'
        path.write_bytes(len(header).to_bytes(8, "little") + header + name.encode().ljust(16, b"-"))
        return str(path)

    def bind_gateway(self):
        # The PCP port is fixed. Another test may hold it for a moment.
        self.gateway = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            self.gateway.bind(GATEWAY)
            return True
        except OSError:
            self.gateway.close()
            return False

    def answer(self):
        while True:
            try:
                data, peer = self.gateway.recvfrom(1100)
            except socket.timeout:
                continue
            except OSError:
                return  # closed
            if data[0] != 2:
                continue
            lifetime = struct.unpack(">I", data[4:8])[0]
            now = int(time.time()) & 0xffffffff
            address = bytes(10) + b"\xff\xff" + socket.inet_aton(PUBLIC_IP)
            self.gateway.sendto(bytes([2, 0x81, 0, 0]) + struct.pack(">II", min(lifetime, 600), now) + bytes(12) +
                                data[24:42] + struct.pack(">H", 41000) + address, peer)

    def provider_rpc(self, method, *params):
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
            sock.settimeout(30)
            try:
                sock.connect(str(self.socket_path))
            except OSError:
                return None  # not started yet
            sock.sendall(json.dumps({"jsonrpc": "1.0", "id": 1, "method": method, "params": params}).encode() + b"\n")
            sock.shutdown(socket.SHUT_WR)
            data = b"".join(iter(lambda: sock.recv(1 << 16), b""))
        return json.loads(data)["result"]

    def run_test(self):
        contact, new_node = self.nodes
        for i in range(MODELS):
            contact.hostmodel(self.write_model(self.options.tmpdir, f"own{i}"))

        self.wait_until(self.bind_gateway, timeout=60)
        self.gateway.settimeout(0.2)
        threading.Thread(target=self.answer, daemon=True).start()
        # A short path: a Unix socket path is limited to about 100 bytes.
        directory = tempfile.TemporaryDirectory(prefix="btxint-")
        self.socket_path = Path(directory.name) / "m.sock"
        # btxd would ask the real router for its own port, so it stays out.
        provider = subprocess.Popen(
            [self.helper, f"-modeldir={directory.name}/m", f"-modelrpcsocket={self.socket_path}", "-modelstorage=8MiB",
             "-pwcchain=regtest", "-modellandiscovery=0", f"-modelbind=127.0.0.1:{p2p_port(PROVIDER_PORT_NODE)}",
             f"-modelpeer={self.contact}", "-modelfollowpeers=0"],
            env={**os.environ, "BTX_MODEL_PCP_LAB": "1", "BTX_MODEL_PCP_GATEWAY": GATEWAY[0]},
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        try:
            self.wait_until(lambda: (self.provider_rpc("getmodelnetworkinfo") or {}).get("nat_status") == "mapped", timeout=60)
            assert self.provider_rpc("hostmodel", self.write_model(directory.name, "other"))["model_id"]

            self.log.info("The contact knows the provider")
            self.wait_until(lambda: contact.getmodelnetworkinfo()["providers_known"] == 1, timeout=60)

            self.log.info(f"The contact has {MODELS} models and still introduces the provider to a new node")
            self.start_node(1)
            self.wait_for_helper(new_node)
            self.wait_until(lambda: new_node.getmodelnetworkinfo()["providers_known"] == 1, timeout=40)
        finally:
            provider.terminate()
            provider.wait(timeout=60)
            self.gateway.close()
            directory.cleanup()


if __name__ == "__main__":
    ModelNetIntroducesProvidersTest(__file__).main()
