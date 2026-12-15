# Durable private-envelope replay consumption

`PersistentReplayStore` is the POSIX persistence implementation for `open_message`'s authenticated replay callback. It replaces an application-only in-memory set with an atomic, durable record shared by threads and processes.

## Integration

Provision a private directory owned by the service account under protected parent directories. For example, the deployment administrator can create `/var/lib/btx-cryptocore/replay` with mode `0700`. The store requires an absolute canonical path. It rejects symlinks, traversal components, group/world-writable parents, owners other than root or the effective service user, and a final directory that grants any group/other permission.

```cpp
#include <btx/cryptocore/replay_store.hpp>

// provider, peer keys, identities and wire come from the configured application.
// Keep replay alive throughout all open_message calls and across key rotations.
auto replay = std::make_shared<btx::cryptocore::PersistentReplayStore>(
    provider, "/var/lib/btx-cryptocore/replay");

auto message = btx::cryptocore::open_message(
    *provider, recipient_key, sender_verification_key, authenticated_wire,
    expected_network, expected_application, expected_sender, expected_recipient,
    now_seconds,
    [replay](const btx::cryptocore::MessageBinding& binding,
             btx::cryptocore::ByteView wire_sha384) {
        return replay->consume(binding, wire_sha384);
    });

// Only now may the authenticated plaintext enter the financial policy engine.
// That engine independently enforces economic idempotency using operation_id.
```

The provider must outlive its operations; the store retains shared ownership of it. The store owns its directory descriptor and closes it on destruction. Its directory remains persistent. A callback capturing the store by shared ownership cannot outlive the store accidentally.

`consume` belongs only in the post-authentication callback. Do not expose it as an unauthenticated endpoint or call it for messages that failed signature or AEAD verification.

## Record identity and contents

The filename is the lowercase SHA-384 digest, followed by `.replay`, of this unambiguous encoded sequence:

1. Domain `BTX/CryptoCore/Replay/v1`.
2. Network genesis identifier.
3. Application identifier.
4. Sender identifier.
5. Recipient identifier.
6. Economic operation identifier.
7. Transport sequence number.

String fields have a four-byte unsigned big-endian length prefix. The sequence field has length eight and an eight-byte unsigned big-endian value. Names and identifiers must be printable bounded ASCII; the network identifier must be 64 lowercase hexadecimal characters. The sequence must be nonzero.

Certificate keys, credential versions, and expiry are deliberately excluded from the filename. Rewrapping or rotating keys cannot erase a previously consumed sender/operation/sequence identity. Network, application, and recipient fields isolate separate application contexts in a shared directory.

A complete record is 56 bytes: ASCII `BTXRPLY1`, followed by the 48-byte SHA-384 digest of the authenticated wire envelope. It contains no plaintext or private key. The directory structure and access timing are local metadata; the directory therefore remains private.

## Atomicity and failure behavior

The store uses `openat` with `O_CREAT | O_EXCL | O_NOFOLLOW` and mode `0600` relative to its securely opened directory. Exactly one process can create a given record. It writes the complete record, calls `fsync` on the record, then calls `fsync` on the containing directory before returning `true`.

An existing filename returns `false` for both replay and conflicting ciphertext. It is never followed or overwritten, including when the existing entry is a symlink, empty, or corrupt. A partial write or synchronization failure throws. The store never removes an uncertain record to permit a retry.

`false` means the envelope is rejected. It does not mean that a financial effect completed successfully. Query the independent operation journal for the economic result. A crash can leave a replay tombstone before the financial policy engine committed the operation. Recovery uses a newly authenticated transport sequence with the same economic operation identifier; the policy engine determines whether to resume, return an existing result, or reject a conflict.

There is no expiry cleanup or reset operation. Retain the same directory during process restarts, credential rotation, and service updates. Restoring an older directory can restore replay opportunities, so backup/restore must preserve the operation journal, replay state, and independently retained checkpoints consistently. An administrator with write access to the service's entire state remains inside the trust boundary.

## Capacity and deployment

The implementation deliberately does not claim a global record-count limit based on a racy process-local counter. Configure filesystem space and inode quotas, enforce authenticated request-rate limits, monitor available capacity, and reject new work when durable storage is unavailable. Each admitted envelope consumes one file plus filesystem metadata. A disk-full or quota error fails closed and cannot authorize a financial effect.

Use a local filesystem whose `O_EXCL`, file `fsync`, and directory `fsync` semantics have been qualified for the deployment. The implementation does not silently fall back when these operations are unsupported. Network filesystems, clustered failover, snapshot restoration, and power-loss durability require their own operational tests. No automatic record deletion is supplied because deleting replay state requires a separately specified retention and financial-finality policy.

## Tests

`cryptocore_replay_store_tests` exercises real filesystem persistence, process restart behavior, conflicting ciphertext, empty crash tombstones, record permissions, invalid bindings, twelve concurrent threads, six concurrent processes, protected directory checks, symlink rejection, and preservation of a symlink target. These are finite local tests; the empty-record test models a torn write and does not claim physical power-loss qualification.
