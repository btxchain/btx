# Journal migration, modes and rollback

The public market adds offer, finite-slot, request, refusal and preview tables to the version 2 journal. Fresh and existing version 2 journals retain SQLite `PRAGMA user_version=2`. `getswaphealth.database_schema` reports that stored version. An unsupported journal version still stops startup. Before any rollback, [follow the maintenance procedure](MIGRATION_AND_ROLLBACK.md#rollback). The version number alone cannot tell you whether an older binary understands the current market records. Never reset the version flag manually.

Before upgrading, export the [encrypted SwapNet recovery bundle](RECOVERY.md#backup) while the node is running and back up the native BTX wallet separately. Save both backups outside the installation and datadir, then stop the node cleanly and preserve the old application binaries. Backups and chain data are not replaced by the shared catalog. Source rollback cannot undo contracts or authorize a second payment.

A new journal starts as taker so the build dogfoods SwapNet. A saved maker or observe choice persists unless `-swapnetmode=recovery` is set. `-swapnet=0` does not start the engine. `setswapmode` cannot clear a startup recovery lock. An explicit `-swapnet=0` still makes the SwapNet RPCs report disabled.

Mode changes prevent new quotes/commitments but do not reinterpret immutable funded terms. Saved previously authorized sessions retain the maintained coordinator's claim/refund/rebroadcast behavior, fee caps and finality rules. New EVM deployment-attestation and readiness rules are applied only at entry to new obligations, not as an extra gate in recovery of existing ones.

Unfunded public slots expire or are withdrawn without releasing an already transferred monetary reservation. Database updates transition a bound public allocation to a normal reservation atomically. A crash after a response was sent is resolved by the original RFQ/quote/session identity. A preview-confirm retry uses the same saved mandate and quote; it cannot create a second trade.

Use `contrib/swapnet/tools/restore_recovery.py` only with the node stopped, the correct locally verified genesis and an empty destination. Keep the passphrase out of command history. Restore the corresponding native wallet. Do not merge journals, reuse a restored EVM account in two active nodes, delete a live WAL file or overwrite corrupted financial data automatically.

Shared public caches are reconstructible and not signing authority. A corrupt/unreadable shared cache fails closed instead of silently accepting altered records. A signed local receipt and a saved audit head aid reconciliation but cannot override independent blockchain truth.

Windows owner-private ACL support protects the existing portable vault layout. No DPAPI-only ciphertext migration is performed, so the encrypted export remains portable. Native Windows ACL, crash-durability and cross-account restore tests remain separate gates.
