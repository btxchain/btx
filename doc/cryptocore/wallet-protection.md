# Native wallet protection and authenticated migration

## Scope and selection

The optional Linux implementation is in `src/wallet/cryptocore_protection.*` and
the existing `CCrypter`/wallet call sites. Select it explicitly with
`-walletcryptocoremanifest=/absolute/root-owned/provider.json`. Missing or failed
approved qualification cannot select the old cipher as a fallback. The public
wallet behavior remains unchanged when this option is absent.

`PUBLIC_TEST` requires both regtest and the explicit `-walletcryptocoretest` flag.
It tests real formats and native interoperability but is never an approved
deployment. Qualification of `btxd` and qualification of `btx-wallet` are distinct
executable bindings. Give each its own manifest/claim and accepted deployment
channel. Both readers require the `wallet_protection` service; migration also
requires `wallet_migration`.

The implementation changes protection of existing secret bytes. It does not
change `pq_keyderivation.cpp`, native address derivation, spending algorithms,
historical verification or seed recovery. Existing key origin remains legacy
after conversion. A stronger storage envelope cannot retroactively qualify the
original RNG or deterministic key-generation event. Institutional custody can
instead generate qualified new keys and use separately authorized ordinary
native transfers; this package never initiates that migration of funds.

## New native protection format

| Field | Encoding |
|---|---|
| Magic | Eight ASCII bytes `BTXAUTH2` |
| Nonce | 12 bytes generated internally by the selected AES-GCM provider |
| Tag | 16-byte AES-GCM authentication tag |
| Ciphertext | Exact encrypted secret bytes |

AAD is the magic, the original 32-byte secret identity, a four-byte big-endian
purpose length, and the exact purpose bytes. Purpose values distinguish native
private keys, PQ master seeds, descriptor seeds/maps, shielded state and wallet
master keys. The master-key purpose is
`wallet-master-key:PBKDF2-HMAC-SHA512-v2` with an all-zero identity.

`CMasterKey.nDerivationMethod=2` selects PBKDF2-HMAC-SHA512, a new 32-byte salt,
310,000 iterations and a 32-byte derived key. The password is its exact byte
sequence; new passwords must be 14–1024 bytes. Legacy derivation method 0 and its
historical parameters are unchanged in the public reader. No method-number or
encoding is silently reinterpreted.

The selected approved reader refuses legacy secrets outside the explicit offline
migration scope. Corrupting an AEAD magic/header cannot fall through to CBC.
Failed decryptions clear plaintext output. Failed unlock/seed loading clears the
in-memory wallet key before returning an RPC error; failed password changes do
not retain an accidentally unlocked wallet or commit partially changed metadata.

## Offline database conversion

Stop the source wallet's node or unload the wallet and release all database
handles. Supply a new absolute destination under an owner-only directory.
The tool obtains the native database's exclusive access and refuses a concurrent
wallet owner. The command is:

```bash
btx-wallet -datadir=/private/node -wallet=source \
  -walletcryptocoremanifest=/etc/btx-cryptocore/wallet-migration.json \
  -walletmigrationdestination=/private/wallets/protected \
  -walletpassphrasefd=3 -walletnewpassphrasefd=4 \
  -walletpassphrasebinary=1 migrateprotection
```

Descriptors 3 and 4 must be supplied by a trusted local launcher. With binary
mode each contains a four-byte big-endian byte count and the exact password
bytes. This supports NUL, CR, LF and UTF-8 without changing the recovery secret.
The bounded line mode rejects CR/NUL and uses newline termination. Passwords are
never command-line argument values or environment variables.

The migrator reads native serialized records, authenticates every existing
authenticated secret, verifies decrypted legacy private keys against their
public keys, and retains the original seed/private-key bytes. It uses new
provider entropy for the wallet master and salts, then writes all protected
records in a transaction to a fresh SQLite wallet. The original source is never
rewritten. It reopens the new database through the actual native wallet loader,
unlocks it with the new password, locks it again and fsyncs before publishing
the new directory with a no-replace rename. Existing destination paths are
never overwritten.

Supported records include encrypted legacy keys, descriptor private keys,
encrypted PQ master seeds, descriptor seeds, descriptor seed maps and shielded
state. Nonsecret serialized records remain exact. This includes the plaintext
tree-only shielded state that a locked encrypted wallet writes for each
connected block: it is retained only when it decodes completely as a supported
state with no key sets, notes, note classes or witnesses. Any other plaintext
shielded state is treated as a plaintext secret. Plaintext secrets inside an
encrypted source, unauthenticated legacy seed records, incompatible multiple
master keys, unknown encrypted record extensions and already-migrated databases
fail before a replacement is published. Such sources require their existing
native recovery procedure; refusing ambiguous conversion preserves the source.

The copy operation is bounded to one million records and 512 MiB of serialized
records. An interrupted run can leave only an unpublished private encrypted
staging copy or an already published authenticated destination; the original
source is still present. Preserve both until the operator has independently
verified recovery. Do not delete the original backup as part of integration.

## Executed regression

`wallet_cryptocore_protection.py` runs the compiled wallet migrator and daemon.
It checks byte-exact unusual passwords, wrong-password rejection, unchanged
source bytes, a retained tree-only shielded state written by a block connected
while the source was locked, rejection of a plaintext shielded state with an
extra byte, no overwrite, exact native address/script and descriptor identity,
native PQ message signing, password rotation, corruption rejection and a locked
state after a seed-authentication failure. It finally reopens the original wallet
through the ordinary public path. This is a real native database/regtest result;
the fixture uses `PUBLIC_TEST`, so deployment qualification remains separate.
