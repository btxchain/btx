#!/usr/bin/env python3
# Copyright (c) 2026 The BTX developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://opensource.org/license/mit/.
"""Test the Tor controller against a mock Tor control port.

The mock drops the first connection while a reply is still owed, or after a
reply with too many lines. The node must set up its onion service on the next
connection.

The node must also reject ADD_ONION replies with a missing or invalid service
ID or a malformed private key, and refuse a malformed cached key, so that a key
can never add an argument or a command to a later ADD_ONION.
"""
import base64
import hashlib
import socket
import threading

from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import (
    assert_equal,
    p2p_port,
    tor_port,
)

MAX_LINE_COUNT = 1000


def onion_v3_service_id(seed, valid_checksum=True):
    pubkey = hashlib.sha256(seed).digest()
    version = b"\x03"
    checksum = hashlib.sha3_256(b".onion checksum" + pubkey + version).digest()[:2]
    if not valid_checksum:
        checksum = bytes(b ^ 0xff for b in checksum)
    return base64.b32encode(pubkey + checksum + version).decode().lower()


SERVICE_ID = onion_v3_service_id(b"feature_torcontrol")
INVALID_SERVICE_ID = onion_v3_service_id(b"feature_torcontrol", valid_checksum=False)
# 64 bytes, the size of an Ed25519 v3 key blob
PRIVATE_KEY = "ED25519-V3:" + base64.b64encode(hashlib.sha512(b"feature_torcontrol").digest()).decode()
# Keys that would add a command or an argument to ADD_ONION, with the text each injects
INJECTED_KEYS = [
    # A line break ends the ADD_ONION command, so Tor runs the rest of the key as a second command
    (f"{PRIVATE_KEY}\r\nSIGNAL SHUTDOWN\r\n", "SIGNAL SHUTDOWN"),
    # A space ends the key argument, so Tor parses the rest of the key as further ADD_ONION arguments
    (f"{PRIVATE_KEY} Flags=Detach", "Flags=Detach"),
]


class MockTorControl:
    """Tor control port stand-in. The first connection follows first_conn;
    every later connection gets the normal replies. An ADD_ONION reply
    carries service_id and private_key, each left out when None."""

    def __init__(self, port, first_conn=None, *, service_id=SERVICE_ID, private_key=PRIVATE_KEY):
        self.first_conn = first_conn
        self.service_id = service_id
        self.private_key = private_key
        self.commands = []  # one list of received commands per connection
        self.conns = []
        self.lock = threading.Lock()
        self.sock = socket.create_server(("127.0.0.1", port))
        self.sock.settimeout(0.5)
        self.running = True
        self.thread = threading.Thread(target=self._serve, daemon=True)
        self.thread.start()

    def stop(self):
        self.running = False
        self.thread.join(timeout=10)
        self.sock.close()

    def connection_commands(self, index):
        with self.lock:
            return list(self.commands[index]) if index < len(self.commands) else []

    def all_commands(self):
        with self.lock:
            return [command for commands in self.commands for command in commands]

    def add_onion_keys(self):
        return [command.split()[1] for command in self.all_commands() if command.startswith("ADD_ONION ")]

    def end_connection(self):
        """Close the newest connection from this side, so the node reconnects."""
        with self.lock:
            conn = self.conns[-1]
        conn.shutdown(socket.SHUT_WR)

    def _serve(self):
        while self.running:
            try:
                conn, _ = self.sock.accept()
            except socket.timeout:
                continue
            with self.lock:
                index = len(self.commands)
                self.commands.append([])
                self.conns.append(conn)
            threading.Thread(target=self._handle, args=(conn, index), daemon=True).start()

    def _reply(self, command):
        if command == "PROTOCOLINFO 1":
            return '250-PROTOCOLINFO 1\r\n250-AUTH METHODS=NULL\r\n250-VERSION Tor="0.4.8.10"\r\n250 OK\r\n'
        if command == "AUTHENTICATE":
            return "250 OK\r\n"
        if command == "GETINFO net/listeners/socks":
            return '250-net/listeners/socks="127.0.0.1:9050"\r\n250 OK\r\n'
        if command.startswith("ADD_ONION "):
            reply = "" if self.service_id is None else f"250-ServiceID={self.service_id}\r\n"
            if self.private_key is not None:
                reply += f"250-PrivateKey={self.private_key}\r\n"
            return reply + "250 OK\r\n"
        return "510 Unrecognized command\r\n"

    def _handle(self, conn, index):
        conn.settimeout(0.5)
        buf = b""
        try:
            while self.running:
                try:
                    data = conn.recv(4096)
                except socket.timeout:
                    continue
                if not data:
                    return
                buf += data
                while b"\r\n" in buf:
                    line, buf = buf.split(b"\r\n", 1)
                    command = line.decode()
                    with self.lock:
                        self.commands[index].append(command)
                    if index == 0 and self.first_conn == "close_before_reply":
                        return
                    if index == 0 and self.first_conn == "close_mid_reply":
                        conn.sendall(b"250-PROTOCOLINFO 1\r\n250-AUTH METHODS=NULL\r\n")
                        return
                    if index == 0 and self.first_conn == "too_many_lines":
                        conn.sendall(b"250-Continuing\r\n" * (MAX_LINE_COUNT + 1))
                        continue
                    conn.sendall(self._reply(command).encode())
        except OSError:
            pass
        finally:
            conn.close()


class TorControlTest(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 1

    def tor_args(self, port):
        return [
            # Separate onion bind, so the node does not warn about a shared port.
            f"-bind=127.0.0.1:{tor_port(0)}=onion",
            f"-torcontrol=127.0.0.1:{port}",
            "-listenonion=1",
            # Never start a real tor from the test.
            "-torexecute=0",
            "-debug=tor",
        ]

    def private_key_path(self):
        return self.nodes[0].chain_path / "onion_v3_private_key"

    def start_with_mock(self, port, cached_private_key=None):
        """(Re)start the node against the mock on port, with cached_private_key
        in the key cache file, or with no cache file when it is None."""
        self.stop_node(0)
        key_path = self.private_key_path()
        if cached_private_key is None:
            key_path.unlink(missing_ok=True)
        else:
            key_path.write_bytes(cached_private_key.encode())
        self.start_node(0, extra_args=self.tor_args(port))

    def run_case(self, first_conn, port):
        self.log.info(f"First control connection: {first_conn}; the next one must set up the onion service")
        node = self.nodes[0]
        mock = MockTorControl(port, first_conn)
        self.restart_node(0, extra_args=self.tor_args(port))
        self.wait_until(lambda: len(mock.connection_commands(1)) >= 4, timeout=30)
        assert_equal(mock.connection_commands(0)[0], "PROTOCOLINFO 1")
        commands = mock.connection_commands(1)
        assert_equal(commands[:3], ["PROTOCOLINFO 1", "AUTHENTICATE", "GETINFO net/listeners/socks"])
        assert commands[3].startswith("ADD_ONION ")
        onion = f"{mock.service_id}.onion"
        self.wait_until(lambda: onion in [a["address"] for a in node.getnetworkinfo()["localaddresses"]], timeout=30)
        self.stop_node(0)
        mock.stop()

    def test_reply_without_service_id(self, port):
        self.log.info("Test a later ADD_ONION reply without its own service ID")
        node = self.nodes[0]
        # No key in the first reply, so the node keeps asking for a new one.
        mock = MockTorControl(port, private_key=None)
        with node.assert_debug_log([f"Got tor service ID {SERVICE_ID}"], timeout=30):
            self.start_with_mock(port)
        mock.service_id = None
        mock.private_key = PRIVATE_KEY
        with node.assert_debug_log(["Error parsing ADD_ONION parameters:"], timeout=30):
            mock.end_connection()
            self.wait_until(lambda: len(mock.add_onion_keys()) >= 2, timeout=30)
        mock.end_connection()
        self.wait_until(lambda: len(mock.add_onion_keys()) >= 3, timeout=30)
        # The key in the rejected reply is not adopted.
        assert_equal(mock.add_onion_keys()[2], "NEW:ED25519-V3")
        self.stop_node(0)
        mock.stop()

    def test_invalid_service_id(self, port):
        self.log.info("Test an invalid service ID returned by ADD_ONION")
        mock = MockTorControl(port, service_id=INVALID_SERVICE_ID)
        with self.nodes[0].assert_debug_log(["ADD_ONION returned an invalid service ID"], timeout=30):
            self.start_with_mock(port)
        assert not self.private_key_path().exists()
        mock.end_connection()
        self.wait_until(lambda: len(mock.add_onion_keys()) >= 2, timeout=30)
        # The key in the rejected reply is not adopted.
        assert_equal(mock.add_onion_keys()[1], "NEW:ED25519-V3")
        self.stop_node(0)
        mock.stop()

    def test_returned_private_key(self, port):
        node = self.nodes[0]
        key_path = self.private_key_path()

        self.log.info("Test that a valid returned private key is cached")
        mock = MockTorControl(port)
        with node.assert_debug_log(["Cached service private key"], timeout=30):
            self.start_with_mock(port)
        assert_equal(key_path.read_bytes(), PRIVATE_KEY.encode())
        self.stop_node(0)
        mock.stop()

        for private_key, injected in INJECTED_KEYS:
            self.log.info(f"Test {injected!r} injected through a returned private key")
            # A reply line ends at CRLF and an unquoted value at a space, so only a quoted value can carry either
            escaped_private_key = private_key.replace("\r", "\\r").replace("\n", "\\n")
            mock = MockTorControl(port, private_key=f'"{escaped_private_key}"')
            with node.assert_debug_log(["ADD_ONION returned a malformed private key"], timeout=30):
                self.start_with_mock(port)
            assert not key_path.exists()
            self.stop_node(0)
            mock.stop()

        for malformed_private_key in (
            PRIVATE_KEY.replace("ED25519-V3:", "RSA1024:", 1),
            "ED25519-V3:$" + PRIVATE_KEY.partition(":")[2][1:],
            "ED25519-V3:AA==",
        ):
            self.log.info(f"Test malformed returned private key {malformed_private_key[:16]}...")
            mock = MockTorControl(port, private_key=malformed_private_key)
            with node.assert_debug_log(["ADD_ONION returned a malformed private key"], timeout=30):
                self.start_with_mock(port)
            assert not key_path.exists()
            self.stop_node(0)
            mock.stop()

    def test_cached_private_key(self, port):
        node = self.nodes[0]
        key_path = self.private_key_path()

        self.log.info("Test that a valid cached private key is reused")
        mock = MockTorControl(port, private_key=None)
        self.start_with_mock(port, cached_private_key=PRIVATE_KEY)
        self.wait_until(lambda: PRIVATE_KEY in mock.add_onion_keys(), timeout=30)
        self.stop_node(0)
        mock.stop()

        for private_key, injected in INJECTED_KEYS:
            self.log.info(f"Test {injected!r} injected through a cached private key")
            mock = MockTorControl(port)
            with node.assert_debug_log([f"Refusing to use cached private key {key_path}"], timeout=30):
                self.start_with_mock(port, cached_private_key=private_key)
            assert not any(injected in command for command in mock.all_commands())
            self.stop_node(0)
            mock.stop()

    def run_test(self):
        self.run_case("close_before_reply", p2p_port(self.num_nodes + 1))
        self.run_case("close_mid_reply", p2p_port(self.num_nodes + 2))
        self.run_case("too_many_lines", p2p_port(self.num_nodes + 3))
        self.test_reply_without_service_id(p2p_port(self.num_nodes + 4))
        self.test_invalid_service_id(p2p_port(self.num_nodes + 5))
        self.test_returned_private_key(p2p_port(self.num_nodes + 6))
        self.test_cached_private_key(p2p_port(self.num_nodes + 7))


if __name__ == '__main__':
    TorControlTest(__file__).main()
