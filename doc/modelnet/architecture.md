# Architecture — isolated model helper

v0.34.20 is the shipped release. `v0.34.19` is the previous shipped release.
The model plane is a **separate process** from monetary validation. Consensus
is unchanged.

```
btx-open / btx-cli / btx-qt
        |  local unix JSON-RPC
        v
   btx-modeld  <---- PQ1 TLS 1.3 /btx-model/2/ ----> peer btx-modeld
        ^
        |  optional proxy
      btxd  (owns btx-modeld lifecycle by default; -modelrpcsocket for an external helper)
```

## Why two processes

v1.1 and B0 require that a helper crash, PQ failure, or corrupt store leave
ExactReplay, mempool, wallet, and issuance running. `btxd` must not take
`cs_main` for model hashing, TLS, or piece I/O.

`NODE_MODEL_RELAY` / `NODE_MODEL_HOST` are unauthenticated P2P hints
(`sendmodels` / `getmdpeers` / `mdpeers`). They are not in
`SeedsServiceFlags()`, do not make `MayHaveUsefulAddressDB` true, and never
insert artifact endpoints into AddrMan.

## Helper flags (`btx-modeld`)

| Flag | Meaning |
|---|---|
| `-modeldir=` | Catalog and piece store. Never wallet or chainstate. One `btx-modeld` at a time: a second one on the same directory does not start. |
| `-modelstorage=` / `-modelcache=` | Payload quota. Packaged default **auto** (bounded 10% of the model-store filesystem, 32 GiB–512 GiB, never below the free-space reserve). `0` is explicit no-payload. Explicit sizes (`80GiB`) are FIXED. |
| `-modelseed=` | `auto` (default): demand-seed after intentional import/retrieve. `manual` / `off` disable auto-advertise. |
| `-modelpreserverare` | Opt-in fetch of qualified under-replicated models into spare quota. |
| `-modelbind=` | PQ1 listen `host:port`. Packaged `btxd` default is `0.0.0.0:29447` (participant listen), or `off` when `btxd` does not listen (`-listen=0`). Bind failure is unix-only, not a monetary failure. Empty/`off` = unix RPC only. Standalone `btx-modeld` without `-modelbind` stays unix-only. `-modelhost` still does not imply `NODE_MODEL_HOST`. |
| `-modelrpcsocket=` | Unix JSON-RPC socket. |
| `-modeltransport=pq1` | Only accepted value; anything else fail-closes. |
| `-modeltlscert=` / `-modeltlskey=` | Self-signed ML-DSA-44 material (generated if missing). |
| `-modelhost` | Serve seeded artifacts. |
| `-modelrelay` | CPU-only discovery relay: no GPU, no wallet, no payload required. |
| `-decode=` | Decode a URI and exit. |

`btxd -modelrpcsocket=` defaults to `<datadir>/modelnet/modeld.sock`.
A `btx-modeld` that `btxd` started also reports in `debug.log`, on lines that
begin with `model helper:`: look there when it does not start or does not listen.
Packaged 0.34.7 `btxd` **starts and supervises** `btx-modeld` (`-modelnet=1`)
unless `-modelnet=0` or an explicit `-modelrpcsocket` already names an
external helper. If the owned helper is down, model RPCs fail closed;
monetary RPCs are unaffected. `-modelnetrequired=1` is the only way helper
failure becomes a chain startup failure.

`NODE_MODEL_HOST` is advertised only when `-modelhost` is set after proven
reachability. A running helper does not by itself make the node a public host.

## NAT / reachability (0.34.7)

PQ1 native HTTP is **client connects, server responds**. A NATed participant
that cannot accept inbound TCP can still:

- retrieve over outbound sessions
- serve pieces to peers that already connected inbound
- keep demand-seeded bytes for later

It cannot accept a *new* WAN inbound without a successful mapping or an explicit
public endpoint. Automatic monetary PCP/NAT-PMP maps the **monetary** P2P
port only; it is not reused for the model plane (wallet RPC and monetary
hidden/private endpoints are never published as model contacts). Model-plane
PCP mapping is a remaining limitation: `public_host_reachable` stays false
and `nat_limited` is true until an operator proves reachability (`-modelhost`
after a working public endpoint). Strict PQ1 is never weakened for traversal.

## Native HTTP (`/btx-model/2/`)

HTTP/1.1 is framing. Authority is PQ1 + verified bytes.

| Endpoint | Body |
|---|---|
| `POST /hello` | Protocol/suite identity. Automatic spend reported as 0. |
| `GET /manifests/{id}` | Manifest JSON (hex IDs in URLs). |
| `GET /transfers/{id}/pieces/{file}/{piece}` | **Raw piece** `application/octet-stream` (≤ 4 MiB) plus `X-BTX-*` proof headers. Do not hex-encode the payload. |
| quotes / payment / releases | Not implemented in this tree; capabilities stay false. |

Connections keep-alive. Reconnect after 8 GiB or a stalled idle. TLS records
are size-bounded so WAN/NAT PMTU blackholes cannot stall a 4 MiB piece.

## Data on disk

Default helper layout under `-modeldir` (often `<datadir>/modelnet/` when
`btxd` starts the path, or an explicit directory for a researcher-only
install):

```
modeldir/
  catalog.json
  store/                 4 MiB pieces + piece-index
  tls/cert.pem key.pem   ML-DSA-44, not a wallet
  modeld.sock
```

Never put the catalog in `wallets/` or `chainstate/`.

On helper start, a `catalog.json`, `watches.json`, `channels.json`,
`safety_advisories.json`, or `bounty-store.json` field of the wrong type is
kept. The helper starts. Catalog, watch, and channel saves are refused until
the file is repaired. Safety keeps the other reports and refuses to save over
the damaged file. A restored `bounty-store.json` reloads chain facts before
the next change is saved. Whole-file retrieve progress counts streamed bytes,
so `getmodeljob` does not stay at 0 percent. A restored retrieve job reports
`running` once its worker starts. The whole-file shortcut stays until one
piece has arrived. A `governor-permit.json` whose `upload_bps` is not an
integer is unreadable. The host socket is closed.

## Local execution after acquire

After `BYTES_VERIFIED` / `PINNED`, `exportmodelpath` rebuilds a checkout.
`loadmodel` may keep SafeTensors resident via `BTX_MODEL_CUDA_LOADER`.
`generatemodel` runs a local adapter when the replica matches this host
profile ([generate.md](generate.md)). CUDA smoke is not generate. BTX does
not ship a remote inference API or a network server.
