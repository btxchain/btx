# Local management CLI

Install `contrib/cryptocore` in a private runtime with its declared dependencies.
`btx-cryptocore-manage` (also `python -m btx_cryptocore.management` or
`contrib/cryptocore/tools/manage.py`) dispatches one bounded JSON request from
stdin. It uses the same native backend and module qualification checks as the
custody service. Pass executable and provider-manifest paths on the command
line. Private keys and legacy recovery secrets appear only in stdin, never in
command arguments, environment variables, exception output, or logs.

```bash
btx-cryptocore-manage \
  --executable /opt/btx/bin/btx-cryptocore-tool \
  --manifest /etc/btx/cryptocore/provider.json < private-request.json
```

Protect any request file containing secrets with mode 0600 in an owner-only
directory, or supply it from an authenticated secret manager over the anonymous
stdin pipe. The command consumes at most 32 MiB and emits exactly one JSON
response. `--public-test` explicitly permits nonapproved tests. Omit it for
qualified operations. This program contains no network listener, broadcast
method, package-install hook, or arbitrary shell execution.

The exact request schema is `management-request.schema.json`:

```json
{
  "version": 1,
  "operation": "key-create",
  "parameters": {
    "key_ref": "receipt-v1",
    "algorithm": "ML-DSA-44",
    "purpose": "RECEIPT",
    "allowed_contexts_b64": ["QlRYL0NyeXB0b0NvcmUvRXZpZGVuY2UvdjE="]
  }
}
```

The example context is the exact evidence signature context. The result contains
both DER `public_key_b64` and canonical raw `public_key_raw_b64`. Use the raw
representation for enrollment roots, credentials, native custody mappings and
release authorities. Neither field contains a private key.

## Operator notes (0.34.19)

Public CryptoCore is on by default. This command still needs the explicit
provider manifest above for approved mode and the private gateway. Method 0
wallets still unlock. Method 2 is used only when a manifest is selected.

`btx-wallet migrateprotection` keeps a locked wallet's plaintext shielded row
only when it decodes as one complete tree-only record (no keys, notes, note
classes, or witnesses). Any other plaintext shielded row is refused.

## Available operations

| Operation | Purpose and required parameters |
|---|---|
| `key-create` | Generate a new key: `key_ref`, `algorithm`, `purpose`, `allowed_contexts_b64` |
| `key-import` | Import and classify a key: creation fields plus `private_key_b64`, `encoding`, `origin_ref` |
| `key-retire` | Tombstone and remove the local encrypted key: `key_ref`, `reason`; no backup-erasure assertion |
| `receipt-append` | Append one idempotent signed receipt: `ledger`, `operation_id`, `event` |
| `receipt-export` | Export a bounded range: `ledger`, `first`, `last`; `last` may be null |
| `receipt-batch` | Sign a batch root: `ledger`, `first`, `last`, `previous_batch_hash` |
| `receipt-checkpoint` | Sign a head for independent retention: `ledger`, `application_state_digest` (or null) |
| `evidence-verify` | Verify a complete receipt chain: `records`, `ledger_id`, `trusted_keys`, `trusted_observed_at_ms` |
| `evidence-renew` | Verify and reattest historical records: `records`, `trusted_keys`, `trusted_observed_at_ms`, `key_ref`, `key_id`, `algorithm`, `anchor_ref` |
| `artifact-verify` | Authenticate a complete container without plaintext output: `path`, `kek_ref`, `artifact_id` (or null) |
| `migration-convert` | Convert an authenticated legacy object: `root`, `kek_ref`, `name`, `source_format`, `secret_b64`, `sodium_library` |
| `migration-status` | Read conversion journal entries: `root`, `kek_ref` |
| `migration-recover` | Finish or safely abort an interrupted conversion: `root`, `kek_ref`, `migration_id` |
| `migration-rollback` | Restore original encrypted bytes: `root`, `kek_ref`, `migration_id` |
| `migration-retire-backup` | Explicitly retire retained encrypted backup: `root`, `kek_ref`, `migration_id`, `independently_verified_recovery=true` |
| `release-sign` | Sign a complete release manifest: `release_manifest`, `key_ref`, `key_id`, `algorithm` |
| `release-verify` | Verify threshold, inventory and provider binding: release verification fields below |
| `release-accept` | Persist monotonic accepted release counter: verification fields plus `database` |

A `ledger` object always contains `database`, `ledger_id`, `key_ref`, `key_id` and
`algorithm`. Provision its owner-only parent directory first. Appending the same
operation and event is idempotent; reusing the identifier for a different event
fails. `receipt-export` and `migration-status` initialize/open their respective
service databases and can create missing schema; they are operational service
commands. For outage recovery without initializing a provider or changing a
custody database, use the separate `btx-cryptocore recover-status` command.

Historical trusted-key entries contain `key_id`, `algorithm`, `public_key_b64`,
`valid_from_ms`, `valid_until_ms`, `revoked_at_ms` (or null), and
`purpose="EVIDENCE"`. `trusted_observed_at_ms` must be null unless an independently
trusted timestamp/checkpoint supports that observation time. A timestamp written
by the original signer is insufficient. Retain signed checkpoints with an
independent monotonic witness; retaining them beside a restorable database alone
does not protect against restoring every local copy.

## Migration inputs and recovery

The `root` is a pre-provisioned private directory. `name` is a single basename,
not an arbitrary path. `source_format` is `BTXENC2` or `BTXAUTH1-EXPORT`; the latter
is an authenticated per-secret wallet export, not a wallet database. `secret_b64`
is the exact 32-byte legacy decryption secret. For `BTXENC2`, supply the absolute
trusted `sodium_library`; for `BTXAUTH1-EXPORT`, this field must be null. Conversion
preserves imported provenance and writes only authenticated new ciphertext and
an encrypted backup. It never changes native key derivation, public keys or
on-chain encodings.

Keep the returned `migration_id`. Recovery, rollback and retirement use this
stable identifier. Backup retirement is an explicit destructive operator action;
set its confirmation field only after an independent restoration test. The
command does not claim physical-media erasure or delete remote backups.

## Release verification fields

`release-verify` and `release-accept` require `envelope`, `trusted_keys`,
`threshold`, `loader_version`, `product`, `channel`, `staging_root` and
`target_provider_manifest`. Authority entries contain `key_id`, `algorithm`,
raw `public_key_b64`, `not_before_ms`, `not_after_ms` and `revoked`.

For `BTXCC-RELEASE-2`, the signed `provider_manifest_digest` is the versioned
`BTXCC-PROVIDER-POLICY-1` projection of the actual trusted target manifest. Only
the top-level `qualification_claim_sha384` is excluded, so the independently
issued claim can be attached after release acceptance without a hash cycle.
All other policy fields stay bound. The command computes the digest itself.
Historical `BTXCC-RELEASE-1` continues to use SHA-384 of exact manifest bytes;
its meaning is never silently changed.

Counter state is local and monotonic; preserve it with independent rollback
protection. The complete staging inventory is verified before accepting its
counter. This general management acceptance neither installs nor executes files
and does not create a native deployment qualification. New qualified installation
uses `btx-cryptocore-deploy accept` and the signed fixed-entrypoint launcher in
`release-and-build-binding.md`. That path requires version 2, independent
bootstrap trust, actual executable/library identities and an explicit reviewed
per-service qualification record.

The Python APIs `verify_release` and `ReleaseState.accept` require
`expected_provider_manifest_digest` explicitly. This makes configuration binding
a required input for SDK clients as well as CLI users.
