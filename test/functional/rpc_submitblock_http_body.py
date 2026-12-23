#!/usr/bin/env python3
# Copyright (c) 2026 The BTX developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://opensource.org/license/mit/.
"""HTTP JSON-RPC accepts bodies above 32 MiB so submitblock can carry a 24 MB block."""

import http.client
import json
import urllib.parse

from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal, assert_raises_rpc_error, str_to_b64str

HTTP_MAX_BODY = 64 * 1024 * 1024
PREVIOUS_HTTP_BODY = 32 * 1024 * 1024
MAX_BLOCK_SERIALIZED_SIZE = 24_000_000


class SubmitBlockHttpBodyTest(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 1
        self.setup_clean_chain = True

    def run_test(self):
        node = self.nodes[0]
        tmpl = node.getblocktemplate({"rules": ["segwit"]})
        assert_equal(tmpl["block_capacity"]["rpc_max_body_size"], HTTP_MAX_BODY)
        assert_equal(tmpl["block_capacity"]["rpc_max_block_serialized_size"], MAX_BLOCK_SERIALIZED_SIZE)
        assert_equal(tmpl["block_capacity"]["max_block_serialized_size"], MAX_BLOCK_SERIALIZED_SIZE)

        # Body larger than 32 MiB and at most 64 MiB must reach RPC.
        # submitblock of this hex returns a JSON-RPC error; HTTP 413 is a failure.
        hex_chars = 34_000_000
        body = json.dumps({
            "jsonrpc": "1.0",
            "id": "http-body",
            "method": "submitblock",
            "params": ["00" * (hex_chars // 2)],
        }).encode()
        assert PREVIOUS_HTTP_BODY < len(body) <= HTTP_MAX_BODY, len(body)

        url = urllib.parse.urlparse(node.url)
        authpair = f"{url.username}:{url.password}"
        headers = {
            "Authorization": f"Basic {str_to_b64str(authpair)}",
            "Content-Type": "application/json",
        }
        conn = http.client.HTTPConnection(url.hostname, url.port, timeout=120)
        conn.request("POST", "/", body, headers)
        resp = conn.getresponse()
        payload = resp.read()
        conn.close()
        assert resp.status != http.client.REQUEST_ENTITY_TOO_LARGE, (
            f"HTTP 413 for body of {len(body)} bytes: {payload[:200]!r}"
        )
        parsed = json.loads(payload)
        assert "error" in parsed or "result" in parsed, payload[:200]

        # One byte over the consensus ceiling must be refused even though the
        # HTTP body is well under 64 MiB.
        assert_raises_rpc_error(
            -8,
            "hexdata exceeds maximum serialized block size of 24000000 bytes",
            node.submitblock,
            "00" * (MAX_BLOCK_SERIALIZED_SIZE + 1),
        )


if __name__ == "__main__":
    SubmitBlockHttpBodyTest(__file__).main()
