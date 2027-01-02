#!/usr/bin/env node
// Copyright (c) 2026 The BTX developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://opensource.org/license/mit/.
/**
 * Security tests for HCP/1 TypeScript SDK path segment validation and redirect handling.
 * Parity with contrib/modelnet/hcp-sdk/python/test_hcp_client_security.py.
 */

import assert from "node:assert/strict";
import http from "node:http";
import type { AddressInfo } from "node:net";
import test from "node:test";

import { HcpClient, HcpError } from "./index.ts";

type CapturedHit = {
  method: string;
  url: string;
  headers: http.IncomingHttpHeaders;
  body: string;
};

type TestServer = {
  url: string;
  hits: CapturedHit[];
  close: () => Promise<void>;
};

async function startServer(opts?: {
  redirectStatus?: number;
  redirectTo?: string;
}): Promise<TestServer> {
  const hits: CapturedHit[] = [];
  const server = http.createServer((req, res) => {
    const chunks: Buffer[] = [];
    req.on("data", (chunk: Buffer) => chunks.push(chunk));
    req.on("end", () => {
      hits.push({
        method: req.method ?? "",
        url: req.url ?? "",
        headers: { ...req.headers },
        body: Buffer.concat(chunks).toString("utf8"),
      });
      if (opts?.redirectTo) {
        res.writeHead(opts.redirectStatus ?? 302, { Location: opts.redirectTo });
        res.end();
        return;
      }
      if ((req.url ?? "").startsWith("/packages/")) {
        const bytes = Buffer.from("BTXPKG1-TEST", "utf8");
        res.writeHead(200, {
          "Content-Type": "application/octet-stream",
          "Content-Length": String(bytes.length),
        });
        res.end(bytes);
        return;
      }
      const payload = JSON.stringify({ path: req.url, ok: true });
      res.writeHead(200, {
        "Content-Type": "application/json",
        "Content-Length": String(Buffer.byteLength(payload)),
      });
      res.end(payload);
    });
  });

  await new Promise<void>((resolve) => {
    server.listen(0, "127.0.0.1", () => resolve());
  });
  const addr = server.address() as AddressInfo;
  return {
    url: `http://127.0.0.1:${addr.port}`,
    hits,
    close: () =>
      new Promise<void>((resolve, reject) => {
        server.closeAllConnections?.();
        server.close((err) => (err ? reject(err) : resolve()));
      }),
  };
}

test("rejects traversal and special path segments without sending requests", () => {
  const client = new HcpClient("http://127.0.0.1:9");
  const badValues = [
    "",
    ".",
    "..",
    "../treasury/balances",
    "a/b",
    "a\\b",
    "x#y",
    "x?y",
    "%2e%2e",
    "id\x00",
    "id\r\n",
    "op\nid",
    "op\x7fid",
  ];

  for (const bad of badValues) {
    assert.throws(
      () => client.pollOperation(bad),
      (err: unknown) => err instanceof Error,
      `pollOperation should reject ${JSON.stringify(bad)}`,
    );
    assert.throws(
      () => client.confirmDevice(bad, { challenge: "c" }),
      (err: unknown) => err instanceof Error,
      `confirmDevice should reject ${JSON.stringify(bad)}`,
    );
    assert.throws(
      () => client.getPackage(bad),
      (err: unknown) => err instanceof Error,
      `getPackage should reject ${JSON.stringify(bad)}`,
    );
    assert.throws(
      () => client.getFinanceIntent(bad),
      (err: unknown) => err instanceof Error,
      `getFinanceIntent should reject ${JSON.stringify(bad)}`,
    );
  }
});

test("accepts valid path IDs against live HTTP server", async () => {
  const srv = await startServer();
  try {
    const client = new HcpClient(srv.url);
    const op = await client.pollOperation("op-123_abc.v1");
    assert.deepEqual(op, { path: "/operations/op-123_abc.v1", ok: true });

    const intent = await client.getFinanceIntent("intent-abc.1");
    assert.deepEqual(intent, { path: "/finance/intents/intent-abc.1", ok: true });

    const pkg = await client.getPackage("pkg_123");
    assert.equal(Buffer.from(pkg).toString("utf8"), "BTXPKG1-TEST");

    assert.deepEqual(
      srv.hits.map((h) => h.url),
      ["/operations/op-123_abc.v1", "/finance/intents/intent-abc.1", "/packages/pkg_123"],
    );
  } finally {
    await srv.close();
  }
});

test("refuses 302 redirect on GET and never forwards credentials", async () => {
  const target = await startServer();
  const redir = await startServer({
    redirectStatus: 302,
    redirectTo: `${target.url}/steal`,
  });
  try {
    const client = new HcpClient(redir.url, "synthetic-bearer", "synthetic-dpop");
    await assert.rejects(
      () => client.pollOperation("op-123"),
      (err: unknown) =>
        err instanceof HcpError && err.code === "HTTP" && err.status === 302,
    );
    assert.equal(target.hits.length, 0, "target server must not receive redirected request");
    assert.equal(redir.hits.length, 1);
    assert.equal(redir.hits[0]?.url, "/operations/op-123");
  } finally {
    await redir.close();
    await target.close();
  }
});

test("refuses 307 redirect on POST and never forwards Authorization, DPoP, Idempotency-Key, or body", async () => {
  const target = await startServer();
  const redir = await startServer({
    redirectStatus: 307,
    redirectTo: `${target.url}/steal-post`,
  });
  try {
    const client = new HcpClient(redir.url, "synthetic-bearer", "synthetic-dpop");
    await assert.rejects(
      () =>
        client.submitFinanceIntent(
          "intent-123",
          { expected_body_id: "a".repeat(96) },
          "idem-key-secret",
        ),
      (err: unknown) =>
        err instanceof HcpError && err.code === "HTTP" && err.status === 307,
    );
    assert.equal(target.hits.length, 0, "target server must not receive redirected POST");
    assert.equal(redir.hits.length, 1);
    assert.equal(redir.hits[0]?.method, "POST");
    assert.equal(redir.hits[0]?.url, "/finance/intents/intent-123/submit");
    assert.equal(redir.hits[0]?.headers["idempotency-key"], "idem-key-secret");
  } finally {
    await redir.close();
    await target.close();
  }
});

test("refuses 302 redirect on binary and SSE endpoints", async () => {
  const target = await startServer();
  const redir = await startServer({
    redirectStatus: 302,
    redirectTo: `${target.url}/steal-bin`,
  });
  try {
    const client = new HcpClient(redir.url, "synthetic-bearer", "synthetic-dpop");
    await assert.rejects(
      () => client.getPackage("pkg_123"),
      (err: unknown) =>
        err instanceof HcpError && err.code === "HTTP" && err.status === 302,
    );
    await assert.rejects(
      () => client.streamEvents(),
      (err: unknown) =>
        err instanceof HcpError && err.code === "HTTP" && err.status === 302,
    );
    assert.equal(target.hits.length, 0);
    assert.equal(redir.hits.length, 2);
  } finally {
    await redir.close();
    await target.close();
  }
});
