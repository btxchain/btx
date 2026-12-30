// Copyright (c) 2026 The BTX developers. Distributed under the MIT license.
#ifndef BITCOIN_WALLET_CRYPTOCORE_PROTECTION_H
#define BITCOIN_WALLET_CRYPTOCORE_PROTECTION_H
#include <wallet/crypter.h>
#include <util/fs.h>
#include <memory>
#include <span>
#include <string>
class ArgsManager;
namespace btx::cryptocore { class Provider; }
namespace wallet {
class WalletDatabase;
bool WalletCryptoCoreEnabled();
// True only when -walletcryptocoremanifest is set. A live public provider does not select method 2.
bool WalletCryptoCoreManifestSelected();
// True when approved_material (method 2 or a BTXAUTH2 payload) is presented and that manifest is omitted.
// The public provider is not a substitute. Ordinary method 0 passes approved_material false.
bool WalletApprovedMaterialMissingManifest(bool approved_material);
void RefuseApprovedWalletWithoutManifest(bool approved_material);
bool WalletLegacyMigrationAllowed();
std::shared_ptr<btx::cryptocore::Provider> WalletCryptoCoreProvider(const std::string& service="wallet_protection");
bool IsCryptoCoreSecret(std::span<const unsigned char> payload);
bool EncryptCryptoCoreSecret(std::span<const unsigned char> key,std::span<const unsigned char> plaintext,
    const uint256& identity,std::string_view purpose,std::vector<unsigned char>& ciphertext);
bool DecryptCryptoCoreSecret(std::span<const unsigned char> key,std::span<const unsigned char> ciphertext,
    const uint256& identity,std::string_view purpose,CKeyingMaterial& plaintext);
// Offline, copy-on-migrate. Source is retained; publish a new wallet only after
// atomic conversion and a real native-wallet unlock verifies every key/seed.
bool MigrateWalletProtection(const ArgsManager& args,const std::string& source_name,
    const fs::path& source_path,std::string& error);
}
#endif
