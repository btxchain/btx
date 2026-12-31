# Mirroring (0.34.8 surface)

**Candidate and evidence:** this source tree is **0.34.20** (`CLIENT_VERSION_IS_RELEASE=true`, `CLIENT_VERSION_RC=0`). The shipped release is **v0.34.20**. `v0.34.19` is the previous shipped release. A release-build flag is not native qualification. See [native participation and release evidence](swarm/16_NATIVE_EXECUTION_AND_RELEASE_EVIDENCE.md) for the current defaults, RPC observations, complete helper build, and remaining hardware/deployment gates. Older version-labelled sections below describe their historical surface introduction.

**Status:** this tree is **0.34.20**. The shipped release is
**v0.34.20**. `v0.34.19` is the previous shipped release. `getmodelmirror` / `setmodelmirror` /
`setmodelprofile` exist in this helper (keep-N, `automatic_spend_atoms=0`).
The CLI wrapper **fails closed** if an older helper lacks the method. This
page is not a PASS and not evidence that a public mirror is running.

CLI: `contrib/modelnet/btx-model mirror --publisher … --keep-latest N --json`
and `profile set mirror`. Recipe for the infrastructure preset:
[../../contrib/modelnet/recipes/infra-profile.json](../../contrib/modelnet/recipes/infra-profile.json).
Profiles and cloud: [storage-backends.md](storage-backends.md).
Follow vs folder: [watches.md](watches.md).

## Architecture principle

> BTX pieces are the unit of verification and swarm exchange. They do not
> have to be the unit of cloud storage.
>
> A hyperscale origin should bootstrap decentralization, not impose its
> billing model on the swarm.

A mirror is a **node role** (large quota + declarative keep/follow), not a
consensus privilege and not a search ranking privilege. Relay on an
infrastructure node still must **not** cache payloads.

## Profiles are config presets

`PERSONAL` / `INFRASTRUCTURE` / `MIRROR` / `CUSTOM` expand to ordinary
args (storage cap, seed, follow, preserve, relay, index, `host=auto`,
upload cap). They are **not** protocol. They must not bypass the resource
governor (thermal / battery / congestion / disk still bind). They grant
**no** monetary, search, or consensus extra rights.

```bash
contrib/modelnet/btx-model --json profile show
contrib/modelnet/btx-model --json profile set personal
contrib/modelnet/btx-model --json profile set infrastructure
contrib/modelnet/btx-model --json profile set mirror
contrib/modelnet/btx-model --json profile set custom '{"storage_bytes":null}'
```

The optional object is sent intact to `setmodelprofile`. Supported override
fields are `relay`, `index`, `follow_peers`, `preserve_rare` (Booleans),
`host_mode`, `storage_arg` or `storage_bytes`, `auto_cap_bytes`, `upload_bps`,
and `seed` (`auto`, `manual`, or `off`). `storage_bytes:null` selects auto;
explicit zero disables payload storage. Storage aliases cannot both be
present. Unknown/duplicate fields and nonzero `automatic_spend_atoms` are
rejected. Storage/quota application is queued to the helper loop; inspect
the subsequent `getmodelnetworkinfo`/doctor response for the effective quota.
No profile grants inference, training, private-data access, or payment authority.
A `governor-permit.json` whose `upload_bps` is not an integer is unreadable.
The host socket is closed. Profile `upload_bps` stays a nonnegative integer or
byte-size string.

`INFRASTRUCTURE`: relay + index + host-auto as **independent** roles, larger
AUTO target. Host advertisement still requires proven reachability and at
least one verified seeded range (`-modelhost=auto` must not OR
`NODE_MODEL_HOST` at init merely because the arg is set).

`MIRROR`: large quota plus declarative keep/follow. Still `automatic_spend_atoms
= 0`.

## Mirror policy

```bash
contrib/modelnet/btx-model --json mirror
contrib/modelnet/btx-model --json mirror --publisher '<publisher_id>' --keep-latest 3
```

Keep-N is “keep the latest N verified artifacts matching the selector.”
It is not a paid pin and not an auto-`getmodel` of arbitrary advertisements.
When a download needs room, the models it keeps stay on disk like pinned ones.
An older model of the same selector can be removed. Latest means the order of
the `NEWEST` feed. If only kept and pinned models are left, the download is
refused.
Preserve-rare remains a separate explicit flag (`-modelpreserverare`).

### 0.34.9-dev: `min_independent_origins` (>= 1)

`setmodelmirror` also accepts `min_independent_origins` (**integer >= 1**).
It sets the minimum number of *independent* origins a kept artifact should be
seen from before it counts as mirrored. This is a **local keep/follow policy**
on the model plane: not consensus, not fork choice, not a search-ranking
signal, and **not** a monetary privilege or spend authority.
`automatic_spend_atoms` stays **0**; a mirror never auto-pays a pin.

```bash
contrib/modelnet/btx-model --json mirror --publisher '<publisher_id>' --keep-latest 3 --min-independent-origins 2
```

Counting independent origins is this node's own observation, not global truth,
and not WAN evidence. A fetch that sees fewer origins than the target still
**succeeds**; `getmodelimport` reports `below_min_independent_origins` and
`getmodelmirror` reports `fetch_fails_below_min: false`. Extra origins (OCI /
OMS / Sigstore / Cosign) are additional evidence-only sources; they do **not**
replace BTX identity or BTX signatures. Keep the monetary plane unchanged:
mirrors store no wallet secrets and money stays on `btxd`.

### Retrying a mirror update

Each mutating `btx-model mirror` invocation creates a fresh request key. For a
retry after an uncertain result, choose `--idempotency-key KEY` on the original
command and reuse the same key with the same arguments. Changed arguments need
a new key; conflicting reuse is refused. Inspection without update options
remains read-only. The helper's replay cache lasts for its process lifetime;
this does not promise replay protection across a helper restart.

## Cloud is optional

A mirror may use local disk only. Attaching R2/S3 is optional backing, not
required for the role. FakeS3 is unit-tested; live HTTPS/R2 is **NOT_RUN**
(OpenSSL HTTPS transport is compiled; live R2 WAN is not PASS). SCALE huge
is **NOT_RUN**. R2 AUTO is `SOURCE_FILES` + `STREAM_FILE`. Pieces remain the
swarm unit. See [cloud-seeding.md](cloud-seeding.md). Secrets never appear in
mirror JSON. GUI is 0.34.8-dev source (`BUILD_GUI=OFF`).
`CLIENT_VERSION_IS_RELEASE=true` for the 0.34.20 candidate (native release evidence remains separate).
