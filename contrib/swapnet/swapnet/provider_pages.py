"""Negotiated provider catalog pages with a legacy discovery fallback."""

from __future__ import annotations

from collections import OrderedDict
from dataclasses import dataclass
import secrets

from .canonical import dumps, exact_fields, hex32, loads
from .discovery import MAX_PROVIDERS
from .errors import require

COMMAND = 'swpcat'
_PAGE_SIZE = 8
_PAGE_BYTES = 40 * 1024
_NEGOTIATION_SECONDS = 3
_PAGE_INTERVAL = 7
_REPLY_TIMEOUT = 15
_MAX_ATTEMPTS = 3
_REQUESTS_PER_TICK = 8


@dataclass
class _Peer:
    legacy_at: int | None
    capable: bool = False
    legacy_attempts: int = 0
    legacy_sent: bool = False
    cursor: str = ''
    due: int | None = None
    token: str | None = None
    attempts: int = 0
    count: int = 0
    reply_at: int = 0
    ready_at: int = 0


class ProviderPages:
    def __init__(self, network):
        self.network = network
        self.peers = OrderedDict()

    def join(self, peer, now, send):
        self.peers[peer] = _Peer(legacy_at=now + _NEGOTIATION_SECONDS)
        self._send(send, peer, 'hello', network=self.network)

    def leave(self, peer):
        self.peers.pop(peer, None)

    def pause(self):
        self.peers.clear()

    @staticmethod
    def _send(send, peer, kind, **fields):
        return send(peer, COMMAND, dumps({'version': 1, 'kind': kind, **fields}).decode())

    def tick(self, now, send):
        budget = _REQUESTS_PER_TICK
        for peer, state in list(self.peers.items()):
            if budget == 0:
                break
            if state.legacy_at is not None and now >= state.legacy_at:
                budget -= 1
                state.legacy_sent = bool(send(peer, 'swget', dumps({'after': '', 'limit': 32}).decode()))
                state.legacy_attempts += 1
                state.legacy_at = None
                if not state.legacy_sent and state.legacy_attempts < _MAX_ATTEMPTS:
                    state.legacy_at = now + _PAGE_INTERVAL
                self.peers.move_to_end(peer)
                continue
            if state.due is None or now < state.due:
                continue
            if state.attempts == _MAX_ATTEMPTS:
                state.due = state.token = None
                if not state.count and not state.legacy_sent and state.legacy_attempts < _MAX_ATTEMPTS:
                    state.legacy_at = now
                continue
            budget -= 1
            token = secrets.token_hex(32)
            accepted = self._send(send, peer, 'get', token=token, after=state.cursor)
            state.attempts += 1
            state.token = token if accepted else None
            state.due = now + (_REPLY_TIMEOUT if accepted else _PAGE_INTERVAL)
            self.peers.move_to_end(peer)

    def receive(self, peer, raw, now, send, catalog, accept):
        state = self.peers.get(peer)
        if state is None:
            return
        require(len(raw) <= _PAGE_BYTES, 'PROVIDER_PAGE', 'Provider page exceeds size limit')
        packet = loads(raw)
        require(type(packet) is dict and type(packet.get('version')) is int
                and packet['version'] == 1, 'PROVIDER_PAGE', 'Unknown provider catalog version')
        kind = packet.get('kind')
        if kind in ('hello', 'ready'):
            exact_fields(packet, {'version', 'kind', 'network'})
            require(packet['network'] == self.network, 'NETWORK', 'Wrong provider catalog network')
            if not state.capable:
                state.capable = True
                state.legacy_at = None
                state.due = now
            if kind == 'hello' and now >= state.ready_at:
                state.ready_at = now + _PAGE_INTERVAL
                self._send(send, peer, 'ready', network=self.network)
            return

        require(state.capable, 'PROVIDER_PAGE', 'Provider catalog capability not negotiated')
        if kind == 'get':
            exact_fields(packet, {'version', 'kind', 'token', 'after'})
            token = hex32(packet['token'])
            after = packet['after']
            require(type(after) is str and len(after) <= 256, 'CURSOR', 'Invalid provider cursor')
            if now >= state.reply_at:
                state.reply_at = now + _PAGE_INTERVAL
                self._reply(peer, now, send, catalog, token, after)
            return
        require(kind == 'page', 'PROVIDER_PAGE', 'Unknown provider catalog message')
        self._receive_page(state, packet, now, accept)

    def _reply(self, peer, now, send, catalog, token, after):
        # One lookahead row identifies a real end even on an exact page boundary.
        entries = catalog.page(now, after, _PAGE_SIZE + 1)
        selected = []
        message = {'version': 1, 'kind': 'page', 'token': token, 'after': after,
                   'records': selected, 'next_cursor': None}
        for record in entries[:_PAGE_SIZE]:
            trial = selected + [record]
            cursor = record['body']['identity'] if len(trial) < len(entries) else None
            # Avoid serializing an over-limit trial. These fields already have
            # canonical encodings, and the comma costs one extra byte.
            overhead = len(dumps({**message, 'records': [], 'next_cursor': cursor}))
            if overhead + sum(len(dumps(item)) + 1 for item in trial) > _PAGE_BYTES:
                break
            selected.append(record)
        require(not entries or selected, 'PROVIDER_PAGE', 'Provider record exceeds page limit')
        if len(selected) < len(entries):
            message['next_cursor'] = selected[-1]['body']['identity']
        send(peer, COMMAND, dumps(message).decode())

    @staticmethod
    def _receive_page(state, packet, now, accept):
        exact_fields(packet, {'version', 'kind', 'token', 'after', 'records', 'next_cursor'})
        token = hex32(packet['token'])
        if state.token is None or token != state.token or now > state.due:
            return
        require(packet['after'] == state.cursor, 'CURSOR', 'Unexpected provider cursor')
        records = packet['records']
        require(type(records) is list and len(records) <= _PAGE_SIZE
                and state.count + len(records) <= MAX_PROVIDERS, 'PROVIDER_PAGE', 'Too many provider records')
        last = state.cursor
        for record in records:
            require(type(record) is dict and type(record.get('body')) is dict,
                    'PROVIDER_PAGE', 'Missing signed provider body')
            identity = record['body'].get('identity')
            require(type(identity) is str and last < identity and len(identity) <= 256,
                    'CURSOR', 'Provider identities must be strictly ordered')
            last = identity
        cursor = packet['next_cursor']
        require(cursor is None or (records and cursor == last), 'CURSOR', 'Invalid provider continuation')
        for record in records:
            accept(record)
        state.count += len(records)
        state.token = None
        state.attempts = 0
        state.due = None
        if cursor is not None and state.count < MAX_PROVIDERS:
            state.cursor = cursor
            state.due = now + _PAGE_INTERVAL
