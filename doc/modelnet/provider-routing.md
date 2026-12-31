# Provider routing

This source is **0.34.20**. v0.34.20 is the shipped release. `v0.34.19` is the previous shipped release. Consensus is unchanged. `automatic_spend_atoms` stays `"0"`.

Distributed provider discovery for `btx://` resources. Not a generic DHT.

**This build.** `POST /ext/providers/put` writes the local provider cache. `lookupmodelproviders` reads that cache. The helper does not fill the routing table and does not run iterative lookups, so `routing_table_size` stays 0.
Not IPFS. Not monetary AddrMan.

## Record

Typed `btx-provider-v1` only. Fields: resource id, service identity,
candidate endpoints, reachability kind, complete flag or compact piece
ranges (capped), sequence, expiry, ML-DSA-44 pubkey + signature.

Domain: `BTX/ModelProviderRecord/v1`. The service id must be
`ProviderId(pubkey)`. Routers cache and forward; they do not author
records. Sequence rollback and expiry are rejected.

Records mean “I can provide these model bytes.” They do **not** mean
“send me prompts.”

TTL is on the order of an hour. Renew while the provider is active.
Disappearance is expiry, not a global delete.

Announce on initial availability, material range changes, completion,
reachability/relay changes, and periodic renewal — not every piece
mutation.

## Routing table

Separate from monetary AddrMan. 48 buckets, k=8, netgroup cap 2 per
bucket. Routing id is a stable hash of the model service identity.

`PUBLIC_DIRECT` / `PUBLIC_MAPPED` nodes may answer queries (server role).
Private / relay-reachable nodes query and publish through reachable peers
and do not accept arbitrary inbound routing traffic.

Lookups: local cache → closest contacts → bounded iterative queries
(16 queries, parallelism 3, 8s). No unbounded recursion.

## Persistence

A bounded subset of recently healthy contacts may be stored across
restart and revalidated asynchronously. Stale contacts are not a
permanent dependency. Fresh connectivity overrides cache.
