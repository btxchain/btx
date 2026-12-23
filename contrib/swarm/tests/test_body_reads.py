"""A body that arrives in several parts must be read to its end."""
import asyncio
import hashlib
import json
from types import SimpleNamespace

import pytest

from btxmesh import cli
from btxmesh.codec import encode
from btxmesh.engines import InferenceClient
from btxmesh.errors import MeshError
from btxmesh.l1 import L1Observer
from btxmesh.transport import PeerTransport, bounded_body

PART = 64 * 1024


class Body:
    """asyncio.StreamReader.read(n), like aiohttp's, returns what has arrived."""

    def __init__(self, data, status=200, announce=True):
        self.data, self.status = data, status
        self.content_length = len(data) if announce else None

    async def __aenter__(self):
        self.content = asyncio.StreamReader()
        self.feeder = asyncio.create_task(self.feed())
        return self

    async def __aexit__(self, *exc):
        self.feeder.cancel()

    async def feed(self):
        for start in range(0, len(self.data), PART):
            self.content.feed_data(self.data[start:start + PART])
            await asyncio.sleep(0)
        self.content.feed_eof()


def transport_for(answers):
    transport = object.__new__(PeerTransport)
    transport.peers = {"peer": {"endpoint": "https://127.0.0.1:1"}}
    transport.client_ssl = {"peer": None}
    transport.session = SimpleNamespace(request=lambda method, url, **_: Body(answers[url.split(":1", 1)[1]]))
    return transport


class Session:
    """Answers every request with one body."""

    def __init__(self, data):
        self.data = data

    def __call__(self, **_):
        return self

    async def __aenter__(self):
        return self

    async def __aexit__(self, *exc):
        pass

    def request(self, *_, **__):
        return Body(self.data)

    post = request


def test_request_body_in_parts():
    data = bytes(range(256)) * 1024

    async def read(limit, announce=True):
        async with Body(data, announce=announce) as request:
            return await bounded_body(request, limit)

    assert asyncio.run(read(len(data))) == data
    for announce in (True, False):
        with pytest.raises(MeshError, match="BODY_LIMIT"):
            asyncio.run(read(len(data) - 1, announce))


def test_response_body_in_parts():
    data = bytes(range(256)) * 1024
    transport = transport_for({"/pieces": data})
    assert asyncio.run(transport.raw("peer", "GET", "/pieces", limit=len(data))) == data
    with pytest.raises(MeshError, match="BODY_LIMIT"):
        asyncio.run(transport.raw("peer", "GET", "/pieces", limit=len(data) - 1))


def test_fetch_artifact_with_a_full_piece():
    data = b"weights!" * (512 * 1024)
    piece = hashlib.sha384(data).hexdigest()
    manifest = {"artifact": piece, "bytes": len(data), "pieces": [{"digest": piece, "bytes": len(data)}]}
    stored = {}
    store = SimpleNamespace(
        missing=lambda realm, m: m["pieces"],
        put_piece=lambda realm, raw, expected: stored.__setitem__(expected, raw),
        accept_manifest=lambda realm, m: None,
    )
    transport = transport_for({
        f"/blobs/realm/{piece}/manifest": encode(manifest),
        f"/pieces/realm/{piece}": data,
    })
    asyncio.run(transport.fetch_artifact("peer", store, "realm", piece))
    assert hashlib.sha384(stored[piece]).hexdigest() == piece


def test_local_command_reply_in_parts(monkeypatch, tmp_path):
    reply = {"items": ["x" * 1000] * 300}
    (tmp_path / "local.token").write_text("token")
    monkeypatch.setattr(cli.aiohttp, "UnixConnector", lambda **_: None)
    monkeypatch.setattr(cli.aiohttp, "ClientSession", Session(encode(reply)))
    assert asyncio.run(cli.local_request(tmp_path, "/state")) == reply


def test_node_rpc_reply_in_parts(monkeypatch, tmp_path):
    result = {"hex": "00" * 150000}
    cookie = tmp_path / ".cookie"
    cookie.write_text("__cookie__:test")
    monkeypatch.setattr(cli.aiohttp, "ClientSession", Session(json.dumps({"result": result, "error": None}).encode()))
    observer = L1Observer("http://127.0.0.1:1", cookie, "0" * 64)
    assert asyncio.run(observer.rpc("getrawtransaction", ["0" * 64, True])) == result


def test_inference_reply_in_parts(monkeypatch):
    text = "word " * 40000
    monkeypatch.setattr(cli.aiohttp, "ClientSession", Session(json.dumps({"choices": [{"text": text}]}).encode()))
    client = InferenceClient("http://127.0.0.1:1", "model", approved_endpoints={"http://127.0.0.1:1"})
    assert asyncio.run(client.complete("hello"))["text"] == text
