#!/usr/bin/env python3
# Copyright (c) 2026 The BTX developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://opensource.org/license/mit/.
"""Decode and dispatch real SwapNet test-peer frames without a live daemon.

Run: python3 test/util/swapnet_p2p_framework_test.py
This covers the four directory frames missing in PR #990's test peer (#1300),
including swdir/swref replies that the existing live functional test does not
necessarily receive. No sockets are opened. V2 tests initialize paired ciphers
with a fixed secret; they exercise framing, not the handshake or PQ transport.
"""

from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "functional"))

from test_framework.messages import msg_generic  # noqa: E402
from test_framework.p2p import P2PInterface  # noqa: E402
from test_framework.v2_p2p import EncryptedP2PState  # noqa: E402


DIRECTORY_COMMANDS = (b"swdget", b"swdir", b"swrget", b"swref")
SWAPNET_COMMANDS = (
    b"swhello", b"swget", b"swprov", b"swrfq", b"swquote", b"swterms",
    b"swreceipt", b"swcap", b"swoget", b"swopage", b"swoffer", b"sworeq",
    *DIRECTORY_COMMANDS,
)


class SwapNetP2PFrameworkTest(unittest.TestCase):
    def make_pair(self, *, encrypted=False):
        sender, receiver = P2PInterface(), P2PInterface()
        for peer, initiating in ((sender, True), (receiver, False)):
            peer.peer_connect_helper("127.0.0.1", 18444, "regtest", 1)
            if encrypted:
                peer.v2_state = EncryptedP2PState(initiating=initiating, net="regtest")
                peer.v2_state.initialize_v2_transport(bytes.fromhex("42" * 32))
                peer.v2_state.tried_v2_handshake = True
        return sender, receiver

    def test_all_commands_decode_and_dispatch_with_opaque_payloads(self):
        for encrypted in (False, True):
            sender, receiver = self.make_pair(encrypted=encrypted)
            for command in SWAPNET_COMMANDS:
                with self.subTest(command=command, encrypted=encrypted):
                    payload = b'{"version":1}\x00\xff' + command
                    # A generic sender is deliberate: missing message classes,
                    # decoder registrations or callbacks must each fail here.
                    receiver.data_received(sender.build_message(msg_generic(command, payload)))
                    key = command.decode("ascii")
                    self.assertEqual(receiver.message_count[key], 1)
                    self.assertEqual(receiver.last_message[key].payload, payload)
                    self.assertEqual(receiver.recvbuf, b"")

    def test_fragmented_directory_headers_and_payloads(self):
        for encrypted in (False, True):
            sender, receiver = self.make_pair(encrypted=encrypted)
            for command in DIRECTORY_COMMANDS:
                payload = b'{"version":1,"records":[]}'
                frame = sender.build_message(msg_generic(command, payload))
                key = command.decode("ascii")
                with self.subTest(command=command, encrypted=encrypted):
                    for byte in frame[:-1]:
                        receiver.data_received(bytes([byte]))
                        self.assertEqual(receiver.message_count[key], 0)
                    receiver.data_received(frame[-1:])
                    self.assertEqual(receiver.message_count[key], 1)
                    self.assertEqual(receiver.last_message[key].payload, payload)

    def test_coalesced_directory_replies_leave_no_buffered_frames(self):
        for encrypted in (False, True):
            sender, receiver = self.make_pair(encrypted=encrypted)
            frames = [sender.build_message(msg_generic(c, c + b"\x00")) for c in DIRECTORY_COMMANDS]
            receiver.data_received(b"".join(frames))
            for command in DIRECTORY_COMMANDS:
                key = command.decode("ascii")
                self.assertEqual(receiver.message_count[key], 1)
                self.assertEqual(receiver.last_message[key].payload, command + b"\x00")
            self.assertEqual(receiver.recvbuf, b"")

    def test_unknown_command_remains_an_error(self):
        sender, receiver = self.make_pair()
        with self.assertLogs("TestFramework.p2p", level="ERROR"):
            with self.assertRaisesRegex(ValueError, "unknown msgtype"):
                receiver.data_received(sender.build_message(msg_generic(b"swunknown", b"{}")))


if __name__ == "__main__":
    unittest.main()
