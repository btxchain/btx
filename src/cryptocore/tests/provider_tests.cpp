// Copyright (c) 2026 The BTX developers. Distributed under the MIT license.
#include <btx/cryptocore/provider.hpp>
#include <openssl/encoder.h>
#include <openssl/evp.h>
#include <algorithm>
#include <atomic>
#include <cstdlib>
#include <functional>
#include <iostream>
#include <thread>
using namespace btx::cryptocore;
namespace {
int count=0;
void require(bool condition,const char* label){if(!condition)throw std::runtime_error(label);++count;}
void rejects(const std::function<void()>& f,const char* label){try{f();}catch(const CryptoError&){++count;return;}throw std::runtime_error(label);}
void reject_code(const std::function<void()>& f,ErrorCode expected,const char* label){try{f();}catch(const CryptoError&e){require(e.code()==expected,label);return;}throw std::runtime_error(label);}
std::string hex(ByteView b){static const char h[]="0123456789abcdef";std::string s;for(auto c:b){s+=h[c>>4];s+=h[c&15];}return s;}
}
int main(){try{
    // Environment poisoning must not influence the isolated explicitly chosen context.
#ifndef _WIN32
    setenv("OPENSSL_CONF","/nonexistent/untrusted.cnf",1);
    setenv("OPENSSL_MODULES","/nonexistent/untrusted",1);
#endif
    Provider p(Config::public_test());
    require(p.mode()==Mode::PublicTest,"mode classification");
    require(!p.evidence().approved_property_selection,"test provider must not claim approval");
    require(p.evidence().provider_name=="default","provider identity");
    require(p.healthy(),"healthy provider");
    require(p.capabilities().size()==10,"capabilities");
    auto secret=p.random(32);auto other=p.random(32);require(!constant_time_equal(secret,other),"DRBG independent output");
    require(hex(p.hash(Digest::Sha256,bytes_of("abc")))=="ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad","SHA256 known answer");
    require(hex(p.hash(Digest::Sha384,bytes_of("abc")))=="cb00753f45a35e8bb5a03d699ac65007272c32ab0eded1631a8b605a43ff5bed8086072ba1e7cc2358baeca134c825a7","SHA384 known answer");
    Bytes hmac_key(20,0x0b);
    require(hex(p.hmac(Digest::Sha256,hmac_key,bytes_of("Hi There")))=="b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7","HMAC RFC4231");
    for(auto a:{Algorithm::MlDsa44,Algorithm::MlDsa87,Algorithm::SlhDsaShake128s}){
        auto key=p.generate_key(a);auto pub=p.import_public_der(a,p.export_public_der(key));
        auto rawpub=p.import_public_raw(a,p.export_public_raw(key));
        auto privbytes=p.export_private_der(key);auto imported=p.import_private_der(a,privbytes,KeyOrigin::ImportedUnqualified);
        auto rawprivbytes=p.export_private_raw(key);auto importedraw=p.import_private_raw(a,rawprivbytes,KeyOrigin::ImportedUnqualified);
        auto sig=p.sign(key,bytes_of("message"),bytes_of("BTX/CryptoCore/Test/v1"));
        require(p.verify(pub,bytes_of("message"),sig,bytes_of("BTX/CryptoCore/Test/v1")),"signature DER verification");
        require(p.verify(rawpub,bytes_of("message"),sig,bytes_of("BTX/CryptoCore/Test/v1")),"signature raw verification");
        require(!p.verify(pub,bytes_of("different"),sig,bytes_of("BTX/CryptoCore/Test/v1")),"wrong message rejection");
        require(!p.verify(pub,bytes_of("message"),sig,bytes_of("BTX/CryptoCore/Other/v1")),"wrong domain rejection");
        auto sig2=p.sign(imported,bytes_of("message"));require(p.verify(pub,bytes_of("message"),sig2),"private DER reimport");
        auto sig3=p.sign(importedraw,bytes_of("message"));require(p.verify(pub,bytes_of("message"),sig3),"private raw reimport");
        sig[0]^=1;require(!p.verify(pub,bytes_of("message"),sig,bytes_of("BTX/CryptoCore/Test/v1")),"corrupt signature rejection");
        require(!p.verify(pub,bytes_of("message"),ByteView(sig.data(),sig.size()-1)),"truncated signature rejection");
        rejects([&]{p.sign(pub,bytes_of("message"));},"public key cannot sign");
        rejects([&]{p.export_private_der(pub);},"public key cannot export private DER");
        rejects([&]{p.export_private_raw(pub);},"public key cannot export raw private key");
        Bytes longcontext(256);rejects([&]{p.sign(key,bytes_of("message"),longcontext);},"signature context limit");
        auto der=p.export_public_der(pub);der.push_back(0);rejects([&]{p.import_public_der(a,der);},"trailing DER rejection");
        Bytes privcopy(privbytes.data(),privbytes.data()+privbytes.size());privcopy.push_back(0);rejects([&]{p.import_private_der(a,privcopy,KeyOrigin::ImportedUnqualified);},"trailing private DER rejection");OPENSSL_cleanse(privcopy.data(),privcopy.size());
        rejects([&]{p.import_private_raw(a,rawprivbytes,KeyOrigin::Generated);},"false generation origin rejected");
        key.destroy();require(!key.valid(),"destroy clears key handle");rejects([&]{p.sign(key,bytes_of("message"));},"destroyed key unusable");
    }
    for(auto a:{Algorithm::MlKem768,Algorithm::MlKem1024}){
        auto key=p.generate_key(a);auto publickey=p.import_public_der(a,p.export_public_der(key));
        auto enc=p.encapsulate(publickey);auto dec=p.decapsulate(key,enc.ciphertext);require(constant_time_equal(enc.shared_secret,dec),"MLKEM shared secret");
        auto changed=enc.ciphertext;changed[13]^=2;auto implicit=p.decapsulate(key,changed);require(!constant_time_equal(enc.shared_secret,implicit),"MLKEM implicit rejection changes key");
        changed.pop_back();rejects([&]{p.decapsulate(key,changed);},"MLKEM malformed ciphertext length");
        rejects([&]{p.sign(key,bytes_of("message"));},"KEM cannot sign");
        rejects([&]{p.decapsulate(publickey,enc.ciphertext);},"public key cannot decapsulate");
    }
    auto box=p.seal(secret,bytes_of("protected content"),bytes_of("object/version/1"));
    auto opened=p.open(secret,box,bytes_of("object/version/1"));require(constant_time_equal(opened,bytes_of("protected content")),"AES GCM roundtrip");
    auto box2=p.seal(secret,bytes_of("protected content"),bytes_of("object/version/1"));require(box.nonce!=box2.nonce,"fresh internal GCM IV");
    reject_code([&]{p.open(secret,box,bytes_of("object/version/2"));},ErrorCode::AuthenticationFailed,"GCM AAD authentication");
    box.tag[0]^=1;reject_code([&]{p.open(secret,box,bytes_of("object/version/1"));},ErrorCode::AuthenticationFailed,"GCM tag authentication");
    box.tag[0]^=1;box.ciphertext[0]^=1;reject_code([&]{p.open(secret,box,bytes_of("object/version/1"));},ErrorCode::AuthenticationFailed,"GCM ciphertext authentication");
    auto empty=p.seal(secret,{},{});require(p.open(secret,empty,{}).empty(),"zero length GCM");
    auto wrapped=p.wrap_key(secret,other);auto unwrapped=p.unwrap_key(secret,wrapped);require(constant_time_equal(other,unwrapped),"AES wrap roundtrip");
    wrapped[0]^=1;reject_code([&]{p.unwrap_key(secret,wrapped);},ErrorCode::AuthenticationFailed,"AES wrap authentication");
    auto derived=p.hkdf(Digest::Sha384,secret,other,bytes_of("BTX/test"),48);
    auto rederived=p.hkdf(Digest::Sha384,secret,other,bytes_of("BTX/test"),48);require(constant_time_equal(derived,rederived),"HKDF deterministic");
    auto changed=p.hkdf(Digest::Sha384,secret,other,bytes_of("BTX/changed"),48);require(!constant_time_equal(derived,changed),"HKDF domain separation");
    rejects([&]{p.hkdf(Digest::Sha384,secret,other,{},48*255+1);},"HKDF RFC5869 length bound");
    auto password=bytes_of("correct horse battery staple");Bytes salt(16,4);auto password_key=p.pbkdf2(password,salt,210000);
    require(constant_time_equal(password_key,p.pbkdf2(password,salt,210000)),"PBKDF2 reproducible");
    rejects([&]{p.pbkdf2(password,salt,2000);},"PBKDF2 weak cost rejected");
    rejects([&]{p.pbkdf2(bytes_of("short"),salt,210000);},"PBKDF2 short password rejected");
    rejects([&]{p.pbkdf2(password,Bytes(8,0),210000);},"PBKDF2 short salt rejected");
    auto key=p.generate_key(Algorithm::MlDsa44);Provider another(Config::public_test());
    {
        // Encrypted DER is not an authenticated migration format and must not
        // request a terminal password. Encode a real encrypted fixture in memory.
        auto* encoder=OSSL_ENCODER_CTX_new_for_pkey(key.native_handle(),EVP_PKEY_KEYPAIR,"DER","EncryptedPrivateKeyInfo",p.properties());
        require(encoder!=nullptr,"encrypted fixture encoder");
        const auto password=bytes_of("fixture-only-encryption-password");
        require(OSSL_ENCODER_CTX_set_cipher(encoder,"AES-256-CBC",p.properties())==1&&OSSL_ENCODER_CTX_set_passphrase(encoder,password.data(),password.size())==1,"encrypted fixture setup");
        unsigned char* encoded=nullptr;std::size_t length=0;
        int result=OSSL_ENCODER_to_data(encoder,&encoded,&length);OSSL_ENCODER_CTX_free(encoder);
        require(result==1&&length>0,"encrypted fixture encoding");
        rejects([&]{p.import_private_der(Algorithm::MlDsa44,ByteView(encoded,length),KeyOrigin::ImportedUnqualified);},"encrypted DER rejected without prompting");
        OPENSSL_clear_free(encoded,length);
    }
    rejects([&]{another.sign(key,bytes_of("message"));},"cross context key rejection");
    rejects([&]{p.import_public_der(Algorithm::MlDsa87,p.export_public_der(key));},"algorithm confusion rejection");
    rejects([&]{p.import_public_der(Algorithm::MlDsa44,Bytes{1,2,3});},"malformed DER rejection");
    rejects([&]{algorithm_from_name("RSA");},"unapproved algorithm not in API");
    Config missing;missing.expected_module_sha256=std::string(64,'0');missing.expected_config_sha256=std::string(64,'0');
    missing.expected_operating_environment=Provider::operating_environment();missing.deployment_qualification_id="negative-test-only";
    missing.module_file="/nonexistent/fips.so";missing.integrity_config_file="/nonexistent/fipsmodule.cnf";
    rejects([&]{Provider approved(missing);},"missing FIPS provider fails closed");
    Config wrongenv=missing;wrongenv.expected_operating_environment="other";
    reject_code([&]{Provider approved(wrongenv);},ErrorCode::UnqualifiedEnvironment,"mismatching environment fails closed");
    std::atomic<int> completed{0};std::vector<std::thread> workers;
    for(int t=0;t<4;++t)workers.emplace_back([&]{for(int i=0;i<8;++i){auto x=p.seal(secret,bytes_of("parallel"),{});auto y=p.open(secret,x,{});if(!constant_time_equal(y,bytes_of("parallel")))std::abort();}++completed;});
    for(auto&t:workers)t.join();
    require(completed==4,"parallel independent cipher contexts");
    p.fail_closed();require(!p.healthy(),"failure latches");reject_code([&]{p.random(32);},ErrorCode::SelfTestFailure,"random unavailable after failure");
    reject_code([&]{p.sign(key,bytes_of("message"));},ErrorCode::SelfTestFailure,"sign unavailable after failure");
    reject_code([&]{p.self_test();},ErrorCode::SelfTestFailure,"self test cannot clear failure latch");
    std::cout<<"PASS provider checks="<<count<<" mode=PUBLIC_TEST actual_crypto=true approved_mode_tested=false\n";return 0;
}catch(const std::exception&e){std::cerr<<"FAIL provider: "<<e.what()<<"\n";return 1;}}
