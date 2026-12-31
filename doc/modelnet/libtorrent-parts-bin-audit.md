# libtorrent / qBittorrent parts-bin audit (swarm)

This source is **0.34.20**. v0.34.19 is the shipped release. `v0.34.18` is the previous shipped release. Consensus is unchanged. `automatic_spend_atoms` stays `"0"`.

Study-only. Not vendored. qBittorrent is GPL — do not copy into BTX.

| Tree | SHA (local clone) |
|---|---|
| libtorrent 2.1 | `0608fecaea9f46dd4df62957fe6b839ca68109fa` |
| qBittorrent | `8d3997ac784e42c452a1226287b6b06639b04358` (UX only) |

Borrowed ideas: rarest-first, endgame, PEX hints, availability maps,
adaptive request windows, snubbing. BTX uses SHA-384 pieces, PQ1, and
model service identities — not torrent infohashes or BitTorrent wire.
