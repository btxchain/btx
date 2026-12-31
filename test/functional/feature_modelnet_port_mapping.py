#!/usr/bin/env python3
# Copyright (c) 2026 The BTX developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://opensource.org/license/mit/.
"""The model port stays open on the router for as long as the node runs.

A PCP or NAT-PMP gateway opens a port for a limited time. A gateway on
127.0.0.1 stands in for the router here and grants a few seconds only.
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
from test_framework.util import assert_equal, p2p_port

GATEWAY = ("127.0.0.1", 5351)
LIFETIME = 6
EXTERNAL_PORT = 41000
EXTERNAL_IP = socket.inet_aton("198.51.100.8")


class Gateway:
    """Holds one mapping. Another PCP nonce cannot change it (RFC 6887, 11.3)."""

    def __init__(self, pcp):
        self.pcp = pcp
        self.answers = True
        self.expires = 0
        self.port = None
        self.nonce = None
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        # The PCP port is fixed. Another test may hold it for a moment.
        deadline = time.time() + 180
        while True:
            try:
                self.sock.bind(GATEWAY)
                break
            except OSError:
                if time.time() > deadline:
                    raise
                time.sleep(0.5)
        self.sock.settimeout(0.2)
        self.running = True
        self.thread = threading.Thread(target=self.run)
        self.thread.start()

    def is_open(self):
        return time.time() < self.expires

    def close(self):
        self.running = False
        self.thread.join()
        self.sock.close()

    def grant(self, port, lifetime):
        lifetime = min(lifetime, LIFETIME)
        if lifetime or port == self.port:
            self.port = port
            self.expires = time.time() + lifetime
        return lifetime

    def reply(self, data):
        now = struct.pack(">I", int(time.time()) & 0xffffffff)
        if data[0] == 2:
            if not self.pcp:
                return bytes([0, 0x80, 0, 1]) + now  # unsupported version
            nonce, port = data[24:36], struct.unpack(">H", data[40:42])[0]
            allowed = not self.is_open() or nonce == self.nonce
            lifetime = 0
            if allowed:
                self.nonce = nonce
                lifetime = self.grant(port, struct.unpack(">I", data[4:8])[0])
            return (bytes([2, 0x81, 0, 0 if allowed else 2]) + struct.pack(">I", lifetime) + now + bytes(12) +
                    data[24:42] + struct.pack(">H", EXTERNAL_PORT) + bytes(10) + b"\xff\xff" + EXTERNAL_IP)
        if data[1] == 0:
            return bytes([0, 0x80, 0, 0]) + now + EXTERNAL_IP
        port, _, lifetime = struct.unpack(">HHI", data[4:12])
        lifetime = self.grant(port, lifetime)
        return bytes([0, data[1] | 0x80, 0, 0]) + now + struct.pack(">HHI", port, EXTERNAL_PORT if lifetime else 0, lifetime)

    def run(self):
        while self.running:
            try:
                data, peer = self.sock.recvfrom(2048)
            except socket.timeout:
                continue
            if self.answers:
                self.sock.sendto(self.reply(data), peer)


class ModelNetPortMappingTest(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 0

    def skip_test_if_missing_module(self):
        self.skip_if_platform_not_posix()
        self.helper = Path(self.config["environment"]["BUILDDIR"]) / "bin" / "btx-modeld"
        if not self.helper.is_file():
            raise SkipTest("btx-modeld not found")

    def setup_network(self):
        pass

    def nat_status(self):
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
            sock.settimeout(30)
            try:
                sock.connect(str(self.socket_path))
            except OSError:
                return None  # not started yet
            sock.sendall(b'{"jsonrpc":"1.0","id":1,"method":"getmodelnetworkinfo","params":[]}\n')
            sock.shutdown(socket.SHUT_WR)
            data = b"".join(iter(lambda: sock.recv(1 << 16), b""))
        return json.loads(data)["result"]["nat_status"]

    def test_protocol(self, pcp):
        gateway = Gateway(pcp)
        # A short path: a Unix socket path is limited to about 100 bytes.
        directory = tempfile.TemporaryDirectory(prefix="btxmap-")
        self.socket_path = Path(directory.name) / "m.sock"
        port = p2p_port(0)
        # btxd would ask the real router for its own port, so it stays out.
        helper = subprocess.Popen(
            [self.helper, f"-modeldir={directory.name}/m", f"-modelrpcsocket={self.socket_path}", "-modelstorage=8MiB",
             "-pwcchain=regtest", "-modellandiscovery=0", f"-modelbind=127.0.0.1:{port}"],
            env={**os.environ, "BTX_MODEL_PCP_LAB": "1", "BTX_MODEL_PCP_GATEWAY": GATEWAY[0]},
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        try:
            self.wait_until(lambda: self.nat_status() == "mapped", timeout=60)
            assert_equal(gateway.port, port)

            self.log.info("The port is still open after several lifetimes")
            end = time.time() + 3 * LIFETIME
            while time.time() < end:
                assert gateway.is_open()
                time.sleep(0.2)
            assert_equal(self.nat_status(), "mapped")

            self.log.info("Without an answer the node says so, and asks again")
            gateway.answers = False
            self.wait_until(lambda: self.nat_status() == "unmapped", timeout=60)
            assert not gateway.is_open()
            gateway.answers = True
            self.wait_until(lambda: self.nat_status() == "mapped", timeout=60)
            assert gateway.is_open()

            self.log.info("Stopping the helper closes the port")
            helper.terminate()
            assert_equal(helper.wait(timeout=60), 0)
            assert not gateway.is_open()
        finally:
            helper.kill()
            helper.wait()
            gateway.close()
            directory.cleanup()

    def run_test(self):
        for pcp in (False, True):
            self.log.info("Gateway with %s", "PCP" if pcp else "NAT-PMP")
            self.test_protocol(pcp)


if __name__ == "__main__":
    ModelNetPortMappingTest(__file__).main()
