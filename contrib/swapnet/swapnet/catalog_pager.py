"""Pace bounded provider replies using the existing signed swprov frames."""
from collections import OrderedDict
from dataclasses import dataclass

from .errors import require

_REPLY_INTERVAL = 5
_REPLY_LIFETIME = 600


@dataclass
class _Reply:
    after: str
    remaining: int
    next_at: int
    expires_at: int


class CatalogPager:
    def __init__(self, clock, max_peers=128, total=8):
        self.now = clock
        self.max_peers = max_peers
        self.total = total
        self.streams = OrderedDict()

    def request(self, peer, after, limit):
        require(type(after) is str and len(after) <= 256, 'CURSOR', 'Invalid provider cursor')
        require(type(limit) is int and 1 <= limit <= 32, 'LIMIT', 'Invalid page size')
        now = self.now()
        self.expire(now)
        if peer in self.streams or len(self.streams) >= self.max_peers:
            return False
        self.streams[peer] = _Reply(after, limit, now, now + _REPLY_LIFETIME)
        return True

    def expire(self, now):
        for peer, reply in list(self.streams.items()):
            if now >= reply.expires_at:
                self.close(peer)

    def close(self, peer):
        self.streams.pop(peer, None)

    def pump(self, fetch, send):
        now = self.now()
        self.expire(now)
        attempts = self.total
        for peer, reply in list(self.streams.items()):
            if attempts == 0:
                break
            if now < reply.next_at:
                continue
            attempts -= 1
            page = fetch(reply.after)
            records = page['providers']
            if not records:
                self.close(peer)
                continue
            record, = records
            reply.next_at = now + _REPLY_INTERVAL
            if send(peer, record):
                reply.after = record['body']['identity']
                reply.remaining -= 1
                if reply.remaining == 0 or page['next_cursor'] is None:
                    self.close(peer)
                    continue
            self.streams.move_to_end(peer)
