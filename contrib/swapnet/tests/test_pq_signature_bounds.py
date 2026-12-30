"""Regression tests for post-quantum BTXCCPUB1 signature bounds across SwapNet.

Real BTX P2MR wallets produce BIP-322 witness-stack signatures of ~5,024 chars
(ML-DSA-44) or ~10,564 chars (SLH-DSA-128s), making BTXCCPUB1:<pub>:<sig>:<wsig>
envelopes ~12,544 chars (ML-DSA-44) or ~18,084 chars (SLH-DSA-128s).
"""
from pathlib import Path
import json
import tempfile
import unittest

from swapnet.authorization import Principal
from swapnet.canonical import digest
from swapnet.errors import SwapError
from swapnet.market_application import Application
from swapnet.policy import Mandate
from swapnet.store import Store
from swapnet import node_invites, public_market, quote as quote_mod
from test_market_application import Driver
from test_public_market import BTC, BTX, Identity, NETWORK, NOW


class SlhDsaSizedIdentity(Identity):
    """Emits realistic 18,084-char SLH-DSA-128s BTXCCPUB1 signatures."""

    def sign(self, message: str) -> str:
        tag = digest("TEST-SIG", {"id": self.name, "message": message})
        # ML-DSA-44 SPKI DER hex (2,668) + ML-DSA-44 sig hex (4,840) +
        # SLH-DSA-128s BIP-322 Base64 wallet_sig (10,564) = 18,084 chars total.
        pub_hex = (tag * 42)[:2668]
        sig_hex = (tag * 76)[:4840]
        wallet_sig = ("A" * 10500) + tag
        return f"BTXCCPUB1:{pub_hex}:{sig_hex}:{wallet_sig}"

    def verify(self, address: str, signature: str, message: str) -> bool:
        tag = digest("TEST-SIG", {"id": address, "message": message})
        pub_hex = (tag * 42)[:2668]
        sig_hex = (tag * 76)[:4840]
        wallet_sig = ("A" * 10500) + tag
        return signature == f"BTXCCPUB1:{pub_hex}:{sig_hex}:{wallet_sig}"


class PqSignatureBoundsTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.messages = []
        self.now = NOW
        self.apps = []
        self.owner = Principal("owner", True, "wallet")
        for n in range(2):
            directory = Path(self.tmp.name) / str(n)
            directory.mkdir(mode=0o700)
            store = Store(directory / "state.sqlite")
            identity = SlhDsaSizedIdentity("node" + str(n))

            def send(peer, command, raw, source=n):
                self.messages.append((source, peer, command, raw))
                return True

            app = Application(
                store,
                NETWORK,
                identity,
                None,
                {BTX: Driver("btx"), BTC: Driver("btc")},
                send,
                clock=lambda: self.now,
            )
            self.apps.append(app)
        maker = self.apps[0]
        maker.rpc(self.owner, "setswapmode", {"mode": "maker"})
        mandate = Mandate("owner", BTC, "1000", "500", "10", NOW + 3600, "3" * 64)
        maker.store.install_mandate(mandate, owner_authorized=True)
        maker.rpc(
            self.owner,
            "setswapmarket",
            {
                "market": {
                    "sell_asset": BTX,
                    "buy_asset": BTC,
                    "numerator": "2",
                    "denominator": "1",
                    "maker_fee_atoms": "1",
                    "max_receive_network_fee_atoms": "2",
                    "max_input_atoms": "200",
                    "expires_at": NOW + 3600,
                },
                "mandate_id": mandate.id,
                "max_local_fee_atoms": "10",
                "refund_fee_atoms": "5",
                "claim_fee_atoms": "5",
            },
        )
        self.apps[0].peer_connected(1)
        self.apps[1].peer_connected(0)
        self.pump()

    def tearDown(self):
        for app in self.apps:
            app.close()
        self.tmp.cleanup()

    def pump(self):
        for _ in range(100):
            for app in self.apps:
                app.tick()
            if not self.messages:
                return
            messages, self.messages = self.messages, []
            for source, target, command, raw in messages:
                self.apps[target].on_message(source, command, raw)
        self.fail("Wire did not quiesce")

    def test_slh_dsa_sized_btxccpub1_offer_quote_and_invite_succeed(self):
        maker, taker = self.apps
        sample_sig = maker.identity.sign("probe")
        self.assertGreater(len(sample_sig), 18000)
        self.assertLessEqual(len(sample_sig), 32768)

        published = maker.rpc(
            self.owner,
            "publishswapoffer",
            {"sell_asset": BTX, "buy_asset": BTC, "sizes": ["100"], "kind": "firm", "slots": 1, "ttl": 120},
        )
        self.pump()
        offers = taker.rpc(self.owner, "listswappublicoffers", {})["offers"]
        self.assertEqual(len(offers), 1)
        offer = offers[0]["body"]

        req = taker.rpc(
            self.owner,
            "requestpublicswapquote",
            {"provider": offer["provider"], "offer_id": offer["offer_id"], "tier": 0},
        )
        self.pump()
        quotes = taker.rpc(self.owner, "getswapquotes", {"request_id": req["request_id"]})["quotes"]
        self.assertEqual(len(quotes), 1)
        self.assertEqual(quotes[0]["minimum_receive_atoms"], "197")

        invite = node_invites.create(
            maker.identity,
            NETWORK,
            ["203.0.113.10:8333"],
            self.now,
            ttl=3600,
            allow_private=True,
        )
        inspected = node_invites.inspect(
            invite["uri"], NETWORK, self.now, maker.identity.verify, allow_private=True
        )
        self.assertEqual(inspected["provider"], maker.identity.address())

    def test_oversized_signature_still_rejected(self):
        maker = self.apps[0]
        published = maker.rpc(
            self.owner,
            "publishswapoffer",
            {"sell_asset": BTX, "buy_asset": BTC, "sizes": ["100"], "kind": "firm", "slots": 1, "ttl": 120},
        )
        oversized_env = {"body": published["offer"]["body"], "signature": "B" * 32769}
        with self.assertRaises(SwapError) as ctx:
            public_market.validate_offer(oversized_env, NETWORK, self.now, lambda *a: True)
        self.assertEqual(ctx.exception.code, "SIGNATURE")

    def test_schemas_permit_slh_dsa_btxccpub1_signatures(self):
        root = Path(__file__).resolve().parents[1] / "schemas"
        for name in ("peer-invitation-v1.schema.json", "public-offer-v1.schema.json"):
            schema = json.loads((root / name).read_text())
            self.assertGreaterEqual(schema["properties"]["signature"]["maxLength"], 32768, name)


if __name__ == "__main__":
    unittest.main()
