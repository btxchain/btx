"""An EVM claim older than the recent log window still yields its preimage.

SwapNetHTLC keeps only the state in storage; the preimage is only in the
Claimed log. A responder whose short leg is on EVM and who observes the claim
more than CLAIM_LOG_RANGE blocks late must still learn the preimage, or it
cannot claim the long leg before the initiator refunds it. No daemon.
"""
import hashlib
from types import SimpleNamespace

from swapnet.evm import keccak256
from swapnet.evm_driver import CLAIM_LOG_RANGE, EVMDriver
from swapnet.machine import LegObservation
from swapnet.policy import ChainClock

NOW = 1_800_000_000
SECRET = bytes.fromhex('5a' * 32)
CONTRACT = '0x' + '11' * 20
LOCK = 'cd' * 32
LOCKED = '0x' + keccak256(b'Locked(bytes32,bytes32,address,address,address,uint256,uint64)').hex()
TERMS = SimpleNamespace(hashlock=hashlib.sha256(SECRET).hexdigest(), refund_key='0x' + '22' * 20,
                        claim_key='0x' + '33' * 20, amount_atoms='1000', lock_value=NOW + 50_000)
REF = {'txid': '0x' + '99' * 32, 'lock_id': LOCK, 'salt': 'bb' * 32}


class Book:
    def __init__(self):
        self.saved = {}

    def setting(self, key, default=None):
        return self.saved.get(key, default)

    def set_setting(self, key, value):
        self.saved[key] = value


class Chain:
    def __init__(self, tip, funding, claim, claimed=True, empty_once=0):
        self.tip, self.funding, self.claim, self.claimed = tip, funding, claim, claimed
        self.queries = []
        # How many reads that cover the claim answer [] first, as a node behind
        # a load balancer or with an unfinished log index can.
        self.empty_once = empty_once


def driver(chain, book=None):
    d = EVMDriver.__new__(EVMDriver)
    d.contract = CONTRACT
    d.asset = SimpleNamespace(id='evm:' + '44' * 32 + ':56:native')
    d.journal = book or Book()
    d.now = lambda: NOW
    d.verify_terms = lambda t: None
    d.clock = lambda: ChainClock('evm', chain.tip, NOW, NOW, 1, 24)
    d.adapter = SimpleNamespace(observe=lambda lid, exp, now: LegObservation(
        True, True, True, 1, True, chain.claimed, False, False, now))

    def rpc(method, *args):
        if method == 'eth_getTransactionReceipt':
            return {'blockNumber': hex(chain.funding), 'blockHash': '0x' + 'ab' * 32, 'status': '0x1',
                    'logs': [{'address': CONTRACT, 'topics': [LOCKED, '0x' + LOCK]}]}
        if method == 'eth_getBlockByNumber':
            if args[0] == 'latest':
                return {'number': hex(chain.tip), 'hash': '0x' + 'ee' * 32}
            return {'number': args[0], 'hash': '0x' + 'ab' * 32}
        if method == 'eth_getLogs':
            lo, hi = int(args[0]['fromBlock'], 16), int(args[0]['toBlock'], 16)
            chain.queries.append((lo, hi))
            if chain.claim is not None and lo <= chain.claim <= hi:
                if chain.empty_once:
                    chain.empty_once -= 1
                    return []
                return [{'data': '0x' + SECRET.hex()}]
            return []
        raise AssertionError(method)

    d.rpc = rpc
    return d


def each_read_fits(chain):
    return all(0 < hi - lo + 1 <= CLAIM_LOG_RANGE for lo, hi in chain.queries)


def test_recent_claim_needs_one_read():
    chain = Chain(tip=10_000, funding=8_000, claim=9_500)
    assert driver(chain).observe(TERMS, REF).preimage == SECRET.hex()
    assert len(chain.queries) == 1 and each_read_fits(chain)


def test_claim_older_than_the_window_is_found_by_paging():
    chain = Chain(tip=20_000, funding=8_000, claim=8_900)
    book = Book()
    found = []
    for _ in range(3):
        found.append(driver(chain, book).observe(TERMS, REF).preimage)
    assert found[0] == SECRET.hex()
    assert each_read_fits(chain)
    # The window that held the claim is read again, so the preimage stays known.
    chain.tip += 5_000
    assert driver(chain, book).observe(TERMS, REF).preimage == SECRET.hex()


def test_paging_moves_one_window_per_observation():
    chain = Chain(tip=20_000, funding=1_000, claim=4_500)
    book = Book()
    results = [driver(chain, book).observe(TERMS, REF).preimage for _ in range(5)]
    # 1000..2023, 2024..3047, 3048..4071, 4072..5095: found on the fourth.
    assert results[:3] == [None, None, None] and results[3] == SECRET.hex()
    assert each_read_fits(chain)


def test_no_paging_while_storage_does_not_say_claimed():
    chain = Chain(tip=20_000, funding=1_000, claim=None, claimed=False)
    assert driver(chain).observe(TERMS, REF).preimage is None
    assert len(chain.queries) == 1


def test_recent_window_has_exactly_the_range():
    chain = Chain(tip=50_000, funding=16, claim=None, claimed=False)
    driver(chain).observe(TERMS, REF)
    assert chain.queries == [(50_000 - CLAIM_LOG_RANGE + 1, 50_000)]


def test_a_window_answered_empty_once_is_read_again():
    # The window with the claim comes back empty once. Paging passes it, reaches
    # the recent window and starts over at the funding block.
    chain = Chain(tip=6_000, funding=1_000, claim=1_500, empty_once=1)
    book = Book()
    results = [driver(chain, book).observe(TERMS, REF).preimage for _ in range(8)]
    assert SECRET.hex() in results
    first_found = results.index(SECRET.hex())
    assert first_found > 0 and all(r == SECRET.hex() for r in results[first_found:])
    assert each_read_fits(chain)


def test_paging_never_stops_for_good():
    # Storage says Claimed but no log answers: the cursor cycles through the
    # older windows (1000.., 2024..) instead of parking past the tip.
    chain = Chain(tip=4_000, funding=1_000, claim=None)
    book = Book()
    for _ in range(6):
        driver(chain, book).observe(TERMS, REF)
    paged = [q[0] for q in chain.queries if q[0] < 4_000 - CLAIM_LOG_RANGE + 1]
    assert paged == [1_000, 2_024] * 3
