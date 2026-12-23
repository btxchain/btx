"""A directory frame has to fit the 64 KiB wire limit with BTXCCPUB1 signatures.

The identity below is Ed25519 with padding, so the records have the size a btxd
wallet produces. It does not exercise btxd's embedded Python/P2MR bridge.
"""
import pytest

from swapnet.canonical import MAX_FRAME, loads
from test_directory_row_retention import BOOKS, envelope, memory_book, opened, send
from test_public_market import NOW, Identity

# BTXCCPUB1 text length with an ML-DSA-44 and with an SLH-DSA-128s wallet key.
SIZES = (12544, 18084)


class SizedIdentity(Identity):
    def __init__(self, name, size):
        super().__init__(name)
        self.size = size

    def sign(self, message):
        return super().sign(message).ljust(self.size, ".")

    def verify(self, address, signature, message):
        return super().verify(address, signature.rstrip("."), message)


def filled(app, book, command, size, count):
    signers = [SizedIdentity(f"node-{size}-{n}", size) for n in range(count)]
    for n, signer in enumerate(signers):
        send(app, command, envelope(book, signer, NOW), peer=100 + n)
    assert len(memory_book(app, book).records) == count
    return signers


@pytest.mark.parametrize("size", SIZES)
@pytest.mark.parametrize("book, command", BOOKS)
def test_a_pull_is_answered_with_a_page_that_fits(tmp_path, book, command, size):
    sent = []
    clock = [NOW]
    with opened(tmp_path, clock, identity=SizedIdentity("observer", size),
                send=lambda *frame: sent.append(frame) or True) as app:
        filled(app, book, command, size, 6)
        app.peer_connected(7)
        sent.clear()
        app.on_message(7, "swdget" if book == "directory" else "swrget", '{"version":1}')
        replies = [raw for peer, name, raw in sent if name == command]
        assert len(replies) == 1
        assert len(replies[0]) <= MAX_FRAME
        assert 3 <= len(loads(replies[0])["envelopes"]) <= 4


def test_a_page_cut_by_bytes_is_followed_to_the_end(tmp_path):
    clock = [NOW]
    wire = []
    (tmp_path / "hub").mkdir(mode=0o700)
    (tmp_path / "new").mkdir(mode=0o700)
    with opened(tmp_path / "hub", clock, identity=SizedIdentity("hub", SIZES[0]),
                send=lambda peer, name, raw: wire.append(("new", name, raw)) or True) as hub, \
         opened(tmp_path / "new", clock, identity=SizedIdentity("new", SIZES[0]),
                send=lambda peer, name, raw: wire.append(("hub", name, raw)) or True) as new:
        filled(hub, "directory", "swdir", SIZES[0], 11)
        for peer in tuple(hub.peers):
            hub.peer_disconnected(peer)
        hub.peer_connected(1)
        new.peer_connected(1)
        wire[:] = [("hub", "swdget", '{"version":1}')]
        pages = []
        for _ in range(31):
            while wire:
                target, name, raw = wire.pop(0)
                if target == "new" and name == "swdir":
                    pages.append(clock[0])
                if name in ("swdget", "swdir"):
                    (hub if target == "hub" else new).on_message(1, name, raw)
            clock[0] += 1
            new.tick()
        assert set(new.directory_book.records) == set(hub.directory_book.records)
        # A follow-up in the same second would exceed the receiver's inbound burst.
        assert pages == [NOW, NOW + 10, NOW + 20]


def test_relayed_records_that_do_not_fit_wait_for_the_next_frame(tmp_path):
    sent = []
    clock = [NOW]
    with opened(tmp_path, clock, identity=SizedIdentity("observer", SIZES[0]),
                send=lambda *frame: sent.append(frame) or True) as app:
        app.peer_connected(7)
        signers = [SizedIdentity(f"relay-{n}", SIZES[0]) for n in range(7)]
        for signer in signers:
            app._queue_directory_relay("swdir", signer.address(), envelope("directory", signer, NOW), NOW + 600)
        sent.clear()
        app._flush_directory_relays()
        app._flush_directory_relays()
        frames = [raw for peer, name, raw in sent if name == "swdir"]
        assert all(len(raw) <= MAX_FRAME for raw in frames)
        relayed = [env["body"]["identity"] for raw in frames for env in loads(raw)["envelopes"]]
        assert sorted(relayed) == sorted(signer.address() for signer in signers)


def test_a_page_of_short_signatures_still_carries_eight_records(tmp_path):
    sent = []
    clock = [NOW]
    with opened(tmp_path, clock, identity=SizedIdentity("observer", 5024),
                send=lambda *frame: sent.append(frame) or True) as app:
        filled(app, "directory", "swdir", 5024, 9)
        app.peer_connected(7)
        sent.clear()
        app.on_message(7, "swdget", '{"version":1}')
        assert [len(loads(raw)["envelopes"]) for _, name, raw in sent if name == "swdir"] == [8]
