# Managing the Wallet

Note: BTX operational runbooks usually set explicit `-datadir` / `-conf` paths
(for example `/var/lib/btx` or `~/.btx/btx.conf`). Default directory paths
below apply when those options are not provided.

For BTX-native P2MR custody, PQ multisig, timelocked recovery, external-signer
verification, shielded viewing-key separation, and AI-safe operating rules, see
the [BTX Key Management Guide](btx-key-management-guide.md). This document
remains the wallet-lifecycle reference for backup, restore, encryption, and
migration behavior.

## 1. Backing Up and Restoring The Wallet

### 1.1 Creating the Wallet

Since version 0.21, BTX no longer has a default wallet.
Wallets can be created with the `createwallet` RPC or with the `Create wallet` GUI menu item.

In the GUI, the `Create a new wallet` button is displayed on the main screen when there is no wallet loaded. Alternatively, there is the option `File` ->`Create wallet`.

The following command, for example, creates a descriptor wallet. More information about this command may be found by running `btx-cli help createwallet`.

```
$ btx-cli createwallet "wallet-01"
```

By default, wallets are created in the `wallets` folder of the data directory, which varies by operating system, as shown below. The user can change the default by using the `-datadir` or `-walletdir` initialization parameters.

| Operating System | Default wallet directory                                    |
| -----------------|:------------------------------------------------------------|
| Linux            | `~/.btx/wallets`                                            |
| Windows          | `%LOCALAPPDATA%\BTX\wallets`                                |
| macOS            | `~/Library/Application Support/BTX/wallets`                 |

If the BTX directory does not exist yet, `btxd` reuses a legacy Bitcoin Core data directory only when it already looks like a BTX one (for example it holds `btx.conf`, BTX block files or a BTX `debug.log`); otherwise it uses the BTX directory above.

### 1.2 Encrypting the Wallet

The `wallet.dat` file is not encrypted by default and is, therefore, vulnerable if an attacker gains access to the device where the wallet or the backups are stored.

Wallet encryption may prevent unauthorized access. However, this significantly increases the risk of losing coins due to forgotten passphrases. There is no way to recover a passphrase. This tradeoff should be well thought out by the user.

Wallet encryption may also not protect against more sophisticated attacks. An attacker can, for example, obtain the password by installing a keylogger on the user's machine.

After encrypting the wallet or changing the passphrase, a new backup needs to be created immediately. The keypool is flushed. A legacy HD wallet replaces its HD seed, so coins received by that new seed cannot be recovered from the previous backups. An existing P2MR descriptor seed is kept.

The wallet's private key may be encrypted with the following command:

```
$ btx-cli -rpcwallet="wallet-01" encryptwallet "passphrase"
```

Once encrypted, the passphrase can be changed with the `walletpassphrasechange` command.

```
$ btx-cli -rpcwallet="wallet-01" walletpassphrasechange "oldpassphrase" "newpassphrase"
```

The argument passed to `-rpcwallet` is the name of the wallet to be encrypted.

Only the wallet's private key is encrypted. All other wallet information, such as transactions, is still visible.

The wallet's private key can also be encrypted in the `createwallet` command via the `passphrase` argument:

```
$ btx-cli -named createwallet wallet_name="wallet-01" passphrase="passphrase"
```

Note that if the passphrase is lost, all the coins in the wallet will also be lost forever.

### 1.3 Unlocking the Wallet

If the wallet is encrypted and the user tries any operation related to private keys, such as sending bitcoins, an error message will be displayed.

```
$ btx-cli -rpcwallet="wallet-01" sendtoaddress "btx1qexampleaddress0000000000000000000000000" 0.01
error code: -13
error message:
Error: Please enter the wallet passphrase with walletpassphrase first.
```

To unlock the wallet and allow it to run these operations, the `walletpassphrase` RPC is required.

This command takes the passphrase and an argument called `timeout`, which specifies the time in seconds that the wallet decryption key is stored in memory. After this period expires, the user needs to execute this RPC again.

```
$ btx-cli -rpcwallet="wallet-01" walletpassphrase "passphrase" 120
```

In the GUI, there is no specific menu item to unlock the wallet. When the user sends bitcoins, the passphrase will be prompted automatically.

### 1.4 Backing Up the Wallet

To backup the wallet, the `backupwallet` RPC or the `Backup Wallet` GUI menu item must be used to ensure the file is in a safe state when the copy is made.

In the RPC, the destination parameter must include the name of the file. Otherwise, the command will return an error message like "Error: Wallet backup failed!" for descriptor wallets. If it is a legacy wallet, it will be copied and a file will be created with the default file name `wallet.dat`.

```
$ btx-cli -rpcwallet="wallet-01" backupwallet /home/node01/Backups/backup-01.dat
```

In the GUI, the wallet is selected in the `Wallet` drop-down list in the upper right corner. If this list is not present, the wallet can be loaded in `File` ->`Open Wallet` if necessary. Then, the backup can be done in `File` -> `Backup Wallet…`.

This backup file can be stored on one or multiple offline devices, which must be reliable enough to work in an emergency and be malware free. Backup files can be regularly tested to avoid problems in the future.

If the computer has malware, it can compromise the wallet when recovering the backup file. One way to minimize this is to not connect the backup to an online device.

If both the wallet and all backups are lost for any reason, the bitcoins related to this wallet will become permanently inaccessible.

### 1.4.1 BTX Browser Wallet Bundle RPC

The separately deployed BTX browser wallet exports a v1 `.btxwallet` JSON file
for self-custody recovery into a native node wallet. This file contains the
plaintext PQ master seed, so treat it like private-key material: keep it offline,
delete temporary copies, and do not confuse it with the encrypted `.bundle.btx`
operator backup archive.

Two node RPCs support this browser-wallet recovery path:

- `restorewalletbundle` creates and loads a new blank descriptor wallet, verifies
  the `.btxwallet` metadata, installs the PQ master seed, activates the P2MR
  receive/change descriptors, and optionally rescans from the bundle birthday
- `importwalletbundle` imports the same bundle into the selected existing
  descriptor wallet
- `exportwalletbundle` exports a single-seed descriptor wallet back into a
  browser-compatible plaintext `.btxwallet` JSON file; its birthday is the
  age of the wallet unless you pass one
- both RPCs verify the bundle format, version, chain/network, account, seed
  length, derived first receive address, and descriptor strings before import

Examples:

```
$ btx-cli restorewalletbundle "webwallet" /secure/offline/btx-wallet.btxwallet.json

$ btx-cli -rpcwallet="webwallet" importwalletbundle /secure/offline/btx-wallet.btxwallet.json false

$ btx-cli -rpcwallet="webwallet" exportwalletbundle /secure/offline/webwallet.btxwallet.json
```

Use `restorewalletbundle` for the normal browser-to-node recovery flow. Use
`importwalletbundle` only when you have already created the destination
descriptor wallet. Use `exportwalletbundle` only when you intentionally need a
plaintext browser-compatible file; use `backupwalletbundlearchive` for routine
encrypted node backups.

The manual browser-wallet fallback is also supported:

```
$ btx-cli createwallet "webwallet" false true "" false true

$ btx-cli -rpcwallet="webwallet" importdescriptors \
    '[{"desc":"<receive descriptor>","timestamp":1,"active":true,"range":[0,100]},
      {"desc":"<change descriptor>","timestamp":1,"active":true,"internal":true,"range":[0,100]}]' \
    '[]' \
    '["<pq_master_seed hex>"]'
```

See [BTX Browser Wallet and Node Wallet Interop](btxwallet-browser-node-interop.md)
for the full `.btxwallet` schema boundary, browser/node import and export flows,
and why native node wallets should usually use encrypted `.bundle.btx` archives.

#### Recovery when historical blocks are unavailable

A successful `.btxwallet` seed import does not mean that all historical payments
have been found. `rescan=false` skips the explicit import rescan; shielded key
rehydration can still scan and report missing history. A zero displayed balance
is not a reliable recovery result while discovery is incomplete.

Deferred encrypted seed restore on pruned history requires a build containing
[the fresh-restore correction in #753](https://github.com/btxchain/btx/pull/753).
Check that the correction is present before relying on this route. The procedure
below starts from a **successful encrypted seed restore** whose scan is
incomplete. A failed restore can leave a destination wallet behind; its presence
does not prove that the requested seed was installed. Preserve that destination
and the original bundle rather than overwriting its seed or deleting it to retry.
Use a fresh wallet name for another restore attempt.

##### Identify incomplete discovery

Unlock the successfully restored wallet using its wallet passphrase, then check
`z_verifywalletintegrity`. `scan_incomplete=true` means discovery is incomplete;
`z_getbalance` can also report that condition. Missing seed/key warnings while
locked must be re-evaluated after unlock. A full `rescanblockchain 0` cannot read
blocks that the node has pruned, and a failed or aborted scan is not recovery.

Keep the original `.btxwallet` file private: it contains the plaintext master
seed. For the continuation below, use `backupwallet` to copy the restored wallet
database. This is different from another seed export or an archive export; an
encrypted database backup still requires its wallet passphrase. See the
[backup and archive formats](#143-btx-wallet-bundle-archive-rpc) and
[encrypted backup recovery guidance](wallet-encrypted-backup-recovery.md) for
their separate credential and address-discovery requirements.

##### Preserve the database and move to available history

The following examples use `seed-recovery` for the successfully restored wallet
on the incomplete-history node. Use an existing private backup directory and a new filename. Protect the
backup and its wallet passphrase. Check each command succeeds before continuing.
On that node:

```sh
btx-cli -rpcwallet=seed-recovery walletlock
btx-cli -rpcwallet=seed-recovery backupwallet "/secure/recovery/seed-recovery.dat"
```

After confirming that the backup succeeded, unload the source wallet:

```sh
btx-cli unloadwallet "seed-recovery" false
```

Transfer that backup to a
trusted full-history node and verify that the copied file matches it. These steps assume both nodes
use the same network and the same corrected build, as in the tested route. The destination must have the historical
blocks needed for a scan from genesis and be synchronized with the chain being
recovered. Turning pruning off alone does not restore blocks already deleted.

On the full-history node, choose an unused destination name and restore the
copied database. The path below refers to a file on that node:

```sh
btx-cli restorewallet "recovered-wallet" "/secure/recovery/seed-recovery.dat"
```

Only after that restore succeeds, unlock the newly restored wallet and scan:

```sh
btx-cli -rpcwallet=recovered-wallet -stdinwalletpassphrase walletpassphrase 600
btx-cli -rpcwallet=recovered-wallet rescanblockchain 0
```

Enter the wallet passphrase at the prompt. Adjust the unlock timeout for the
operation; follow scan errors rather than assuming an unlock completed recovery.
Omit `stop_height`: a historical partial shielded rescan can be refused. This
continuation uses the restored database's seed and keys, without re-importing the
seed or editing shielded state. Keep the incomplete-history copy unloaded while
using the recovered wallet.

##### Verify the result

After the scan succeeds, while the recovered wallet is unlocked:

```sh
btx-cli -rpcwallet=recovered-wallet z_verifywalletintegrity
btx-cli -rpcwallet=recovered-wallet z_getbalance
btx-cli -rpcwallet=recovered-wallet z_listunspent
```

Require `scan_incomplete=false`, `master_seed_available=true` and
`integrity_ok=true`, and check warnings and known receipts against your records.
These local checks do not prove that arbitrarily distant derived addresses have
been searched. Do not treat an unexpected balance as final. Relock with
`walletlock` when finished and retain a new database backup after recovery.

The RPC route was exercised with disposable wallets in a two-node CPU regtest,
including restart, recovery of the original note, confirmed spending and later
receiving. The CLI examples were checked against source, not executed. It is not qualification of production-scale recovery, arbitrary
address gaps, in-place redownload/reindex, GUI recovery, cross-version migration
or abrupt interruption. It requires no movement of coins between the two wallet
copies to discover the historical receipts.

### 1.4.2 BTX Wallet Backup Bundle RPC

BTX now provides a native per-wallet RPC for consistent backup exports:

- `backupwalletbundle` writes a new bundle directory for the selected wallet
- it captures the `backupwallet` file, descriptor exports, shielded viewing-key exports when permitted, `getbalances` + `z_gettotalbalance` snapshots, integrity metadata, and a manifest
- after the post-61000 privacy fork, omitted `include_viewing_keys` defaults to `false`
- if the wallet is encrypted and locked, `btx-cli -stdinwalletpassphrase` can prompt for the passphrase without echo and relock the wallet after export

Example:

```
$ btx-cli -rpcwallet=mywallet -stdinwalletpassphrase \
    backupwalletbundle /var/backups/btx/mywallet-bundle
```

The bundle directory is not encrypted. Its `listdescriptors_private.json` holds the wallet's private descriptors, including the PQ seeds, in plaintext, and this is also true for an encrypted wallet: anyone who can read that file can spend the wallet's funds without the wallet passphrase. Only the `backupwallet` file in it keeps the wallet encryption. So the RPC reports `wallet_passphrase_required_to_spend: false` for such a bundle, and for an encrypted wallet it adds a warning. Store the directory like the seed itself, or use the encrypted archive below.

### 1.4.3 BTX Wallet Bundle Archive RPC

BTX also provides a native encrypted single-file archive flow:

- `backupwalletbundlearchive` writes one passphrase-encrypted `.bundle.btx` file for the selected wallet
- it contains the same `backupwallet` file, descriptor exports, shielded viewing-key exports when permitted, `getbalances` + `z_gettotalbalance` snapshots, integrity metadata, and manifest captured by `backupwalletbundle`
- `restorewalletbundlearchive` restores that archive directly back into a wallet
- `btx-cli -stdinwalletpassphrase` can supply the wallet unlock passphrase without echo
- `btx-cli -stdinbundlepassphrase` can supply the archive encryption or restore passphrase without echo

Example:

```
$ btx-cli -rpcwallet=mywallet \
    -stdinwalletpassphrase \
    -stdinbundlepassphrase \
    backupwalletbundlearchive /var/backups/btx/mywallet.bundle.btx

$ btx-cli -stdinbundlepassphrase \
    restorewalletbundlearchive restored-wallet /var/backups/btx/mywallet.bundle.btx
```

This is the preferred sealed-offline backup flow when operators want a single encrypted file per wallet without relying on external archive tooling.

Compare the returned `archive_sha256` with `sha256sum mywallet.bundle.btx` after copying the file. Older BTX versions reported the double SHA-256 digest in reverse byte order under the same name. To check a saved value from those versions, hash the **binary** SHA-256 digest a second time and reverse the 32 result bytes before converting to hex. The archive format is unchanged.

The archive holds the same plaintext `listdescriptors_private.json` inside its encryption, so for the PQ seeds the archive passphrase is the only protection: whoever has the archive and its archive passphrase can spend without the wallet passphrase. Choose a strong archive passphrase and keep it apart from the archive. `restorewalletbundlearchive` itself restores only the encrypted `backupwallet` file, which still needs the wallet passphrase to spend.

### 1.4.4 BTX Secure Backup Utility

BTX ships a helper script for the production backup flow that:

- loads wallets temporarily if needed
- prompts for wallet passphrases only when private exports require unlock
- runs `z_verifywalletintegrity` before export
- writes `backupwallet` snapshots, descriptor exports, `getbalances` + `z_gettotalbalance` snapshots, integrity metadata, and a manifest
- records `loadwallet`, archive, and integrity warnings in `export_warnings.log`, and includes per-wallet `integrity_ok` / `integrity_warnings` summary fields in the top-level manifest
- when `--encrypt-output` is used, stages only a short-lived backup snapshot in scratch space and writes the final archive atomically
- exports raw shielded viewing keys only when the active privacy regime still permits them and `--skip-viewing-keys` is not set
- optionally writes native encrypted `.bundle.btx` archives for each wallet

Without `--encrypt-output`, each wallet directory gets a plaintext `listdescriptors_private.json` (the private descriptors with their PQ seeds) whenever the wallet has private keys, encrypted or not.

Example:

```
$ scripts/wallet_secure_backup.py \
    --cli build-btx/bin/btx-cli \
    --datadir /var/lib/btx \
    --output-dir /var/backups/btx \
    --encrypt-output
```

With `--encrypt-output`, the wrapper keeps the timestamped top-level export tree for metadata and index files, but writes each wallet itself as a native encrypted archive instead of a plaintext wallet bundle directory. In this mode the script preserves the native RPC default for `include_viewing_keys`, so post-61000 exports stay metadata-only unless you explicitly request otherwise through the RPC surface. `--remove-plaintext` remains accepted as a compatibility no-op because there are no plaintext per-wallet bundle directories in this mode.

If the target datadir is on `testnet`, `testnet4`, `signet`, or `regtest`, add the corresponding base CLI flag with `--cli-arg`, for example `--cli-arg=-regtest`.

### 1.5 Backup Frequency

The original Bitcoin Core wallet was a collection of unrelated private keys. If a non-HD wallet had received funds to an address and then was restored from a backup made before the address was generated, then any funds sent to that address would have been lost because there was no deterministic mechanism to derive the address again.

Bitcoin Core [version 0.13](https://github.com/bitcoin/bitcoin/blob/master/doc/release-notes/release-notes-0.13.0.md) introduced HD wallets with deterministic key derivation. With HD wallets, users no longer lose funds when restoring old backups because all addresses are derived from the HD wallet seed.

This means that a single backup is enough to recover the coins at any time. It is still recommended to make regular backups (once a week) or after a significant number of new transactions to maintain the metadata, such as labels. Metadata cannot be retrieved from a blockchain rescan, so if the backup is too old, the metadata will be lost forever.

Wallets created before version 0.13 are not HD and must be backed up every 100 keys used since the previous backup, or even more often to maintain the metadata.

### 1.6 Restoring the Wallet From a Backup

To restore a wallet, the `restorewallet` RPC or the `Restore Wallet` GUI menu item (`File` -> `Restore Wallet…`) must be used.

```
$ btx-cli restorewallet "restored-wallet" /home/node01/Backups/backup-01.dat
```

After that, `getwalletinfo` can be used to check if the wallet has been fully restored.

```
$ btx-cli -rpcwallet="restored-wallet" getwalletinfo
```

The restored wallet can also be loaded in the GUI via `File` ->`Open wallet`.

## Wallet Passphrase

Understanding wallet security is crucial for safely storing your Bitcoin. A key aspect is the wallet passphrase, used for encryption. Let's explore its nuances, role, encryption process, and limitations.

- **Not the Seed:**
The wallet passphrase and the seed are two separate components in wallet security. The seed, or HD seed, functions as a master key for deriving private and public keys in a hierarchical deterministic (HD) wallet. In contrast, the passphrase serves as an additional layer of security specifically designed to secure the private keys within the wallet. The passphrase serves as a safeguard, demanding an additional layer of authentication to access funds in the wallet.

- **Protection Against Unauthorized Access:**
The passphrase serves as a protective measure, securing your funds in situations where an unauthorized user gains access to your unlocked computer or device while your wallet application is active. Without the passphrase, they would be unable to access your wallet's funds or execute transactions. However, it's essential to be aware that someone with access can potentially compromise the security of your passphrase by installing a keylogger.

- **Doesn't Encrypt Metadata or Public Keys:**
It's important to note that the passphrase primarily secures the private keys and access to funds within the wallet. It does not encrypt metadata associated with transactions or public keys. Information about your transaction history and the public keys involved may still be visible.

- **Risk of Fund Loss if Forgotten or Lost:**
If the wallet passphrase is too complex and is subsequently forgotten or lost, there is a risk of losing access to the funds permanently. A forgotten passphrase will result in the inability to unlock the wallet and access the funds.

## Migrating Legacy Wallets to Descriptor Wallets

Legacy wallets (traditional non-descriptor wallets) can be migrated to become Descriptor wallets
through the use of the `migratewallet` RPC. Migrated wallets will have all of their addresses and private keys added to
a newly created Descriptor wallet that has the same name as the original wallet. Because Descriptor
wallets do not support having private keys and watch-only scripts, there may be up to two
additional wallets created after migration. In addition to a descriptor wallet of the same name,
there may also be a wallet named `<name>_watchonly` and `<name>_solvables`. `<name>_watchonly`
contains all of the watchonly scripts. `<name>_solvables` contains any scripts which the wallet
knows but is not watching the corresponding P2(W)SH scripts.

Migrated wallets will also generate new addresses differently. While the same BIP 32 seed will be
used, the BIP 44, 49, 84, and 86 standard derivation paths will be used. After migrating, a new
backup of the wallet(s) will need to be created.

Given that there is an extremely large number of possible configurations for the scripts that
Legacy wallets can know about, be watching for, and be able to sign for, `migratewallet` only
makes a best effort attempt to capture all of these things into Descriptor wallets. There may be
unforeseen configurations which result in some scripts being excluded. If a migration fails
unexpectedly or otherwise misses any scripts, please create an issue on GitHub. A backup of the
original wallet can be found in the wallet directory with the name `<name>-<timestamp>.legacy.bak`.

The backup can be restored using the methods discussed in the
[Restoring the Wallet From a Backup](#16-restoring-the-wallet-from-a-backup) section.
