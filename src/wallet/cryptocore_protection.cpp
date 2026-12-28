// Copyright (c) 2026 The BTX developers. Distributed under the MIT license.
#if defined(_WIN32)
#ifndef NOMINMAX
#define NOMINMAX
#endif
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#endif
#include <wallet/cryptocore_protection.h>
#include <chainparamsbase.h>
#include <common/args.h>
#include <common/system.h>
#include <crypto/ct_utils.h>
#include <hash.h>
#include <key.h>
#include <wallet/db.h>
#include <wallet/shielded_wallet.h>
#include <wallet/wallet.h>
#include <wallet/walletdb.h>
#include <wallet/walletutil.h>
#include <cryptocore/src/bridge_internal.hpp>
#include <algorithm>
#include <array>
#include <cerrno>
#include <climits>
#include <mutex>
#if defined(__linux__)
#include <sys/syscall.h>
#include <linux/fs.h>
#include <unistd.h>
#elif defined(__APPLE__)
#include <sys/stdio.h>
#include <unistd.h>
#elif defined(_WIN32)
#include <windows.h>
#include <io.h>
#endif
#include <util/translation.h>

namespace wallet {
namespace {
constexpr std::array<unsigned char,8> MAGIC{'B','T','X','A','U','T','H','2'};
constexpr unsigned int KDF_METHOD=2;
constexpr unsigned int ITERATIONS=310000;
std::mutex provider_mutex;
std::shared_ptr<btx::cryptocore::Provider> provider;
UniValue provider_manifest;
std::string loaded_manifest;
thread_local bool legacy_migration_read=false;
struct LegacyMigrationScope {
    bool old{legacy_migration_read};
    LegacyMigrationScope(){legacy_migration_read=true;}
    ~LegacyMigrationScope(){legacy_migration_read=old;}
};
std::vector<unsigned char> associated(const uint256& id,std::string_view purpose){
    if(purpose.empty()||purpose.size()>1024)throw std::runtime_error("wallet protection purpose bounds");
    std::vector<unsigned char> out(MAGIC.begin(),MAGIC.end());
    out.insert(out.end(),id.begin(),id.end());
    for(int i=3;i>=0;--i)out.push_back(purpose.size()>>(8*i));
    out.insert(out.end(),purpose.begin(),purpose.end());return out;
}
void must(bool ok,const char* why){if(!ok)throw std::runtime_error(why);}
int read_fd(int fd,void* data,std::size_t count){
#if defined(_WIN32)
    if(count>static_cast<std::size_t>(INT_MAX))return -1;
    return _read(fd,data,static_cast<unsigned>(count));
#else
    return static_cast<int>(::read(fd,data,count));
#endif
}
SecureString password_fd(const ArgsManager& args,const char* name){
    must(args.IsArgSet(name),"both password descriptors are required");
    const auto fd=args.GetIntArg(name,-1);must(fd>=0&&fd<=INT_MAX,"password descriptor bounds");
    SecureString password;char c;
    if(args.GetBoolArg("-walletpassphrasebinary",false)){
        std::array<unsigned char,4> header{};std::size_t read_count=0;
        while(read_count<header.size()){auto n=read_fd(static_cast<int>(fd),header.data()+read_count,header.size()-read_count);
            if(n<0&&errno==EINTR)continue;must(n>0,"binary password length read");read_count+=n;}
        std::size_t length=0;for(auto b:header)length=(length<<8)|b;must(length>0&&length<=1024,"binary password length bounds");
        password.resize(length);read_count=0;
        while(read_count<length){auto n=read_fd(static_cast<int>(fd),password.data()+read_count,length-read_count);
            if(n<0&&errno==EINTR)continue;must(n>0,"binary password bytes truncated");read_count+=n;}
        return password;
    }
    for(;;){auto n=read_fd(static_cast<int>(fd),&c,1);if(n<0&&errno==EINTR)continue;must(n>=0,"password descriptor read");if(n==0||c=='\n')break;
        must(c!='\0'&&c!='\r'&&password.size()<1024,"password encoding/length");password.push_back(c);}
    return password;
}
struct RawRecord {
    DataStream bytes;
    template<typename Stream>void Serialize(Stream& stream)const{stream.write(Span{bytes.data(),bytes.size()});}
};
struct Row {RawRecord key,value;};
struct ClearVector {std::vector<unsigned char>& value;~ClearVector(){memory_cleanse(value.data(),value.size());}};
std::vector<Row> records(DatabaseBatch& batch){
    auto cursor=batch.GetNewCursor();must(bool(cursor),"wallet cursor unavailable");std::vector<Row> rows;std::size_t bytes=0;
    for(;;){DataStream key,value;auto state=cursor->Next(key,value);if(state==DatabaseCursor::Status::DONE)break;
        must(state==DatabaseCursor::Status::MORE,"wallet cursor failed");bytes+=key.size()+value.size();
        must(rows.size()<1000000&&bytes<=512ull*1024*1024,"wallet migration bounded to 512 MiB of records");
        rows.push_back({{std::move(key)},{std::move(value)}});
    }return rows;
}
void only_end(const DataStream& stream){must(stream.eof(),"noncanonical wallet migration record");}
// Config's in-class default is Approved. The in-process provider is PublicTest and stays unqualified.
// Approved/BTXAUTH2 callers refuse this default when -walletcryptocoremanifest is omitted.
btx::cryptocore::Config public_wallet_provider_config(){
    auto config=btx::cryptocore::Config::public_test();
    must(config.mode==btx::cryptocore::Mode::PublicTest,"public wallet provider must stay unqualified");
    return config;
}
#if defined(_WIN32)
void flush_directory(const fs::path& path,const char* why){
    HANDLE handle=CreateFileW(path.c_str(),GENERIC_READ|GENERIC_WRITE,FILE_SHARE_READ|FILE_SHARE_WRITE|FILE_SHARE_DELETE,nullptr,OPEN_EXISTING,FILE_FLAG_BACKUP_SEMANTICS,nullptr);
    must(handle!=INVALID_HANDLE_VALUE,why);
    const BOOL flushed=FlushFileBuffers(handle);
    CloseHandle(handle);
    must(flushed!=FALSE,why);
}
#endif
}
bool WalletCryptoCoreManifestSelected(){return !gArgs.GetArg("-walletcryptocoremanifest","").empty();}
bool WalletApprovedMaterialMissingManifest(bool approved_material){return approved_material&&!WalletCryptoCoreManifestSelected();}
void RefuseApprovedWalletWithoutManifest(bool approved_material){if(WalletApprovedMaterialMissingManifest(approved_material))throw std::runtime_error("missing -walletcryptocoremanifest");}
bool WalletCryptoCoreEnabled(){
    if(WalletCryptoCoreManifestSelected())return true;
    try{return static_cast<bool>(WalletCryptoCoreProvider());}catch(const std::exception&){return false;}
}
bool WalletLegacyMigrationAllowed(){return legacy_migration_read;}
std::shared_ptr<btx::cryptocore::Provider> WalletCryptoCoreProvider(const std::string& service){
    std::lock_guard lock(provider_mutex);const auto path=gArgs.GetArg("-walletcryptocoremanifest","");
    if(!provider){
        if(path.empty()){
            auto candidate=std::make_shared<btx::cryptocore::Provider>(public_wallet_provider_config());
            candidate->require_healthy();
            loaded_manifest.clear();provider=std::move(candidate);
        }else{
            auto raw=::readfile(path,1024*1024);auto manifest=::parse({raw.begin(),raw.end()});auto cfg=::config(manifest);
            if(cfg.mode==btx::cryptocore::Mode::Approved){raw=::readfile(path,1024*1024,false,true);manifest=::parse({raw.begin(),raw.end()});cfg=::config(manifest);}
            else must(gArgs.GetChainType()==ChainType::REGTEST&&gArgs.GetBoolArg("-walletcryptocoretest",false),"unqualified wallet protection is regtest-only");
            auto candidate=std::make_shared<btx::cryptocore::Provider>(cfg);
            provider_manifest=std::move(manifest);loaded_manifest=path;provider=std::move(candidate);
        }
    }
    must(loaded_manifest==path,"wallet provider cannot change in a running process");
    if(!path.empty()&&provider->mode()==btx::cryptocore::Mode::Approved){
        auto proof=::evidence(*provider,provider_manifest);
        must(proof["deployment_qualified"].get_bool(),"wallet protection deployment is unqualified");
        bool permitted=false;for(const auto& item:proof["qualified_services"].getValues())if(::str(item,"operation")==service)permitted=true;
        must(permitted,"wallet service not in deployment qualification");
    }provider->require_healthy();return provider;
}
bool IsCryptoCoreSecret(std::span<const unsigned char> payload){return payload.size()>=MAGIC.size()&&std::equal(MAGIC.begin(),MAGIC.end(),payload.begin());}
bool EncryptCryptoCoreSecret(std::span<const unsigned char> key,std::span<const unsigned char> plaintext,const uint256& id,std::string_view purpose,std::vector<unsigned char>& ciphertext){
    RefuseApprovedWalletWithoutManifest(true);
    try{auto p=WalletCryptoCoreProvider();if(!p||key.size()!=32)return false;auto aad=associated(id,purpose);auto box=p->seal(key,plaintext,aad);
        ciphertext.assign(MAGIC.begin(),MAGIC.end());ciphertext.insert(ciphertext.end(),box.nonce.begin(),box.nonce.end());
        ciphertext.insert(ciphertext.end(),box.tag.begin(),box.tag.end());ciphertext.insert(ciphertext.end(),box.ciphertext.begin(),box.ciphertext.end());return true;
    }catch(const std::exception&){ciphertext.clear();return false;}
}
bool DecryptCryptoCoreSecret(std::span<const unsigned char> key,std::span<const unsigned char> ciphertext,const uint256& id,std::string_view purpose,CKeyingMaterial& plaintext){
    plaintext.clear();
    // A BTXAUTH2 header is Approved material even when truncated. Do not open it with the public provider.
    if(IsCryptoCoreSecret(ciphertext))RefuseApprovedWalletWithoutManifest(true);
    try{auto p=WalletCryptoCoreProvider();if(!p||key.size()!=32||!IsCryptoCoreSecret(ciphertext)||ciphertext.size()<36)return false;
        btx::cryptocore::AeadBox box;std::copy_n(ciphertext.begin()+8,12,box.nonce.begin());std::copy_n(ciphertext.begin()+20,16,box.tag.begin());
        box.ciphertext.assign(ciphertext.begin()+36,ciphertext.end());auto decoded=p->open(key,box,associated(id,purpose));
        plaintext.assign(decoded.data(),decoded.data()+decoded.size());return true;
    }catch(const std::exception&){plaintext.clear();return false;}
}

bool MigrateWalletProtection(const ArgsManager& args,const std::string& source_name,const fs::path& source_path,std::string& error){
    fs::path temporary;
    try{
        must(!args.GetArg("-walletcryptocoremanifest","").empty(),"explicit wallet provider manifest required");
        auto p=WalletCryptoCoreProvider("wallet_migration");must(bool(p),"explicit wallet provider manifest required");
        LegacyMigrationScope legacy_scope;
        const auto destination=fs::PathFromString(args.GetArg("-walletmigrationdestination",""));
        must(destination.is_absolute()&&!fs::exists(destination),"new absolute wallet destination required");
        auto destination_text=fs::PathToString(destination);
#if !defined(_WIN32)
        std::filesystem::path dest(destination_text);
        ::Fd parent(::directory(dest.parent_path(),false));struct stat parent_info{};
        must(fstat(parent.n,&parent_info)==0&&parent_info.st_uid==geteuid()&&!(parent_info.st_mode&0077),"private destination parent required");
#else
        must(fs::is_directory(destination.parent_path()),"private destination parent required");
#endif
        auto old_password=password_fd(args,"-walletpassphrasefd"),new_password=password_fd(args,"-walletnewpassphrasefd");
        must(new_password.size()>=14,"new wallet protection password must be at least 14 bytes");
        DatabaseOptions source_options;source_options.require_existing=true;DatabaseStatus status;bilingual_str reason;
        auto source=MakeDatabase(source_path,source_options,status,reason);must(bool(source),"cannot exclusively open source wallet; stop its node first");
        auto source_batch=source->MakeBatch();auto rows=records(*source_batch);
        CKeyingMaterial old_master;std::vector<unsigned int> master_ids;
        for(const auto& row:rows){auto key=row.key.bytes;std::string type;key>>type;if(type!=DBKeys::MASTER_KEY)continue;
            unsigned int id;key>>id;only_end(key);auto value=row.value.bytes;CMasterKey master;value>>master;only_end(value);CCrypter c;CKeyingMaterial decoded;
            must(c.SetKeyFromPassphrase(old_password,master.vchSalt,master.nDeriveIterations,master.nDerivationMethod)&&c.Decrypt(master.vchCryptedKey,decoded)&&decoded.size()==32,"source wallet password did not unlock every master key");
            if(old_master.empty())old_master=decoded;else must(btx::cryptocore::constant_time_equal(old_master,decoded),"multiple different wallet masters require explicit recovery before migration");master_ids.push_back(id);
        }
        must(!old_master.empty(),"migration requires an encrypted native wallet");
        auto random=p->random(32);CKeyingMaterial new_master(random.data(),random.data()+random.size());std::size_t converted=0;
        const std::set<std::string> plaintext_types{DBKeys::KEY,DBKeys::OLD_KEY,DBKeys::WALLETDESCRIPTORKEY,DBKeys::PQMASTERSEED,DBKeys::WALLETDESCRIPTORPQSEED,DBKeys::WALLETDESCRIPTORPQSEEDMAP};
        for(auto& row:rows){auto key=row.key.bytes;auto value=row.value.bytes;std::string type;key>>type;
            must(!plaintext_types.count(type),"plaintext key material in encrypted wallet requires native recovery before migration");
            if(type==DBKeys::SHIELDEDSTATE){
                // A locked encrypted wallet persists its public tree and scan cursor
                // here on every block. Retain exactly that; any other plaintext
                // shielded state may hold secrets and needs native recovery.
                only_end(key);std::vector<unsigned char> state;ClearVector clear_state{state};value>>state;only_end(value);
                must(IsTreeOnlyShieldedStateRecord(state),"plaintext key material in encrypted wallet requires native recovery before migration");continue;
            }
            DataStream replacement;
            if(type==DBKeys::MASTER_KEY){
                unsigned int id;key>>id;only_end(key);CMasterKey master;value>>master;only_end(value);
                auto salt=p->random(32);master.vchSalt.assign(salt.data(),salt.data()+salt.size());master.nDerivationMethod=KDF_METHOD;master.nDeriveIterations=ITERATIONS;master.vchOtherDerivationParameters.clear();CCrypter c;
                must(c.SetKeyFromPassphrase(new_password,master.vchSalt,master.nDeriveIterations,master.nDerivationMethod)&&c.Encrypt(new_master,master.vchCryptedKey),"new master protection failed");replacement<<master;
            }else if(type==DBKeys::CRYPTED_KEY||type==DBKeys::WALLETDESCRIPTORCKEY){
                if(type==DBKeys::WALLETDESCRIPTORCKEY){uint256 descriptor;key>>descriptor;}
                CPubKey public_key;key>>public_key;only_end(key);must(public_key.IsFullyValid(),"invalid native public key");
                std::vector<unsigned char> encrypted;value>>encrypted;
                if(type==DBKeys::CRYPTED_KEY&&!value.eof()){uint256 checksum;value>>checksum;must(checksum==Hash(encrypted),"legacy key checksum mismatch");}only_end(value);
                CKey actual;must(DecryptKey(old_master,encrypted,public_key,actual),"legacy key does not match its native public key");
                const auto* actual_bytes = reinterpret_cast<const unsigned char*>(actual.begin());
                CKeyingMaterial plain(actual_bytes, actual_bytes + actual.size());std::vector<unsigned char> protected_key;
                must(EncryptCryptoCoreSecret(new_master,plain,public_key.GetHash(),"native-private-key",protected_key),"key reprotection failed");
                replacement<<protected_key;if(type==DBKeys::CRYPTED_KEY)replacement<<Hash(protected_key);++converted;
            }else if(type==DBKeys::PQMASTERSEEDCRYPT||type==DBKeys::SHIELDEDSTATECRYPT||type==DBKeys::WALLETDESCRIPTORPQSEEDCRYPT||type==DBKeys::WALLETDESCRIPTORPQSEEDMAPCRYPT){
                std::string purpose;
                if(type==DBKeys::PQMASTERSEEDCRYPT)purpose="pqmasterseed";
                else if(type==DBKeys::SHIELDEDSTATECRYPT)purpose="shieldedstate";
                else{uint256 id;key>>id;purpose=(type==DBKeys::WALLETDESCRIPTORPQSEEDCRYPT?"pqdescriptorseed:":"pqdescriptorseedmap:")+id.ToString();}
                only_end(key);std::pair<uint256,std::vector<unsigned char>> payload;value>>payload;only_end(value);
                std::vector<unsigned char> plain;ClearVector clear_plain{plain};bool authenticated=false;
                must(DecryptAuthenticatedSecret(old_master,payload.second,payload.first,plain,purpose,&authenticated)&&authenticated,"legacy secret authentication failed; unauthenticated conversion is prohibited");
                if(type==DBKeys::PQMASTERSEEDCRYPT||type==DBKeys::WALLETDESCRIPTORPQSEEDCRYPT)must(plain.size()==32,"native seed size mismatch");
                std::vector<unsigned char> encrypted;const bool success=EncryptCryptoCoreSecret(new_master,plain,payload.first,purpose,encrypted);memory_cleanse(plain.data(),plain.size());must(success,"seed reprotection failed");
                replacement<<std::make_pair(payload.first,encrypted);++converted;
            }else{
                // Refuse future secret-format extensions until their semantics
                // have a reviewed migrator; retain all nonsecret records exactly.
                must(type.find("crypt")==std::string::npos&&type!="cryptocoreprotection","unknown or already-migrated protection record");continue;
            }
            row.value.bytes=std::move(replacement);
        }
        must(converted>0,"no protected wallet secrets to migrate");
        temporary=fs::PathFromString(destination_text+".new-"+::hex(p->random(16)));
        must(fs::create_directory(temporary),"migration staging exists");fs::permissions(temporary,fs::perms::owner_all);
        DatabaseOptions options;options.require_create=true;options.require_format=DatabaseFormat::SQLITE;
        auto migrated=MakeDatabase(temporary,options,status,reason);must(bool(migrated),"cannot create migrated wallet");
        {auto batch=migrated->MakeBatch();must(batch->TxnBegin(),"migration transaction unavailable");
            try{for(const auto& row:rows)must(batch->Write(row.key,row.value,true),"migration record write");
                must(batch->Write(std::string("cryptocoreprotection"),std::string("BTXAUTH2;PBKDF2-HMAC-SHA512;LEGACY_NATIVE_KEYS_RETAINED")),"migration provenance write");
                must(batch->TxnCommit(),"migration commit failed");
            }catch(...){batch->TxnAbort();throw;}}
        migrated->Flush();
        {CWallet verification(nullptr,source_name+"-protection-check",std::move(migrated));
            must(verification.LoadWallet(CWallet::do_init_used_flag::Skip)==DBErrors::LOAD_OK,"native reload of protected wallet failed");
            must(verification.Unlock(new_password),"native protected wallet unlock failed");verification.Lock();verification.Close();}
        source_batch.reset();source->Close();source.reset();
#if defined(_WIN32)
        flush_directory(temporary,"migration directory durability failed");
#else
        {::Fd staged(::directory(std::filesystem::path(fs::PathToString(temporary)),false));must(fsync(staged.n)==0,"migration directory durability failed");}
#endif
        // Publish only an entirely encrypted, committed, reopen-verified copy.
        must(!fs::exists(destination),"destination appeared during migration");
#if defined(__linux__)
        must(syscall(SYS_renameat2,parent.n,fs::PathToString(temporary.filename()).c_str(),parent.n,dest.filename().c_str(),RENAME_NOREPLACE)==0,"migration publish failed or destination exists");
        must(fsync(parent.n)==0,"migration publish durability failed");
#elif defined(__APPLE__)
        must(renamex_np(fs::PathToString(temporary).c_str(),fs::PathToString(destination).c_str(),RENAME_EXCL)==0,"migration publish failed or destination exists");
        must(fsync(parent.n)==0,"migration publish durability failed");
#elif defined(_WIN32)
        must(MoveFileExW(temporary.c_str(),destination.c_str(),0)!=FALSE,"migration publish failed or destination exists");
        flush_directory(destination.parent_path(),"migration publish durability failed");
#else
        must(false,"migration publish is not implemented on this platform");
#endif
        temporary.clear();return true;
    }catch(const std::exception& e){error=e.what();if(!temporary.empty()){std::error_code ec;fs::remove_all(temporary,ec);}return false;}
}
}
