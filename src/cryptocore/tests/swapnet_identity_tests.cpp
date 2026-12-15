// Copyright (c) 2026 The BTX developers. MIT license.
#include <swapnet/private_identity.h>
#include "../src/bridge_internal.hpp"
#include <btx/cryptocore/tls.hpp>
#include <filesystem>
#include <fstream>
#include <ctime>
#include <sys/stat.h>
#include <unistd.h>
using namespace btx::cryptocore;
namespace {
int checks=0;
void check(bool value,const char* why){if(!value)throw std::runtime_error(why);++checks;}
template<class F>void reject(F f,const char* why){bool rejected=false;try{f();}catch(const std::exception&){rejected=true;}check(rejected,why);}
void write_text(const std::filesystem::path& path,const std::string& value){std::ofstream out(path,std::ios::binary|std::ios::trunc);out<<value;out.close();check(bool(out)&&chmod(path.c_str(),0600)==0,"test fixture file");}
std::string call(swapnet::PrivateIdentity& identity,const std::string& method,const std::vector<std::string>& args){UniValue v(UniValue::VARR);for(const auto& x:args)v.push_back(x);return identity.Call(method,v.write());}
std::string signed_message(swapnet::PrivateIdentity& identity,const std::string& message){auto result=parse(call(identity,"_swapnet_private_sign",{message}));require(result.isStr(),"sign result");return result.get_str();}
bool verified(swapnet::PrivateIdentity& identity,const std::string& sender,const std::string& signature,const std::string& message){return parse(call(identity,"_swapnet_private_verify",{sender,signature,message})).get_bool();}
UniValue enrollment(const std::string& identity,const Bytes& der,Provider& p,std::uint64_t epoch,bool revoked=false){
    UniValue row(UniValue::VOBJ);row.pushKV("organization","org");row.pushKV("node",identity);row.pushKV("service","swapnet-signature");row.pushKV("endpoint","private-financial-identity");row.pushKV("application","BTX-SWAPNET-SIG1");row.pushKV("spki_sha384_b64",b64(p.hash(Digest::Sha384,der)));row.pushKV("credential_version",1);row.pushKV("revocation_epoch",epoch);row.pushKV("not_before",std::time(nullptr)-10);row.pushKV("not_after",std::time(nullptr)+3600);row.pushKV("revoked",revoked);return row;
}
}
int main(int argc,char** argv){try{
    const std::string algorithm=argc==2&&std::string(argv[1])=="high"?"ML-DSA-87":"ML-DSA-44";
    const char* home=getenv("HOME");require(home,"HOME required");std::string pattern=std::string(home)+"/btx-private-identity-XXXXXX";require(mkdtemp(pattern.data()),"test folder");const std::filesystem::path dir(pattern);
    struct Cleanup{std::filesystem::path dir;~Cleanup(){std::error_code ec;std::filesystem::remove_all(dir,ec);}} cleanup{dir};
    Provider provider(Config::public_test());auto kek=provider.random(32);write_text(dir/"kek",std::string(reinterpret_cast<const char*>(kek.data()),kek.size()));
    UniValue manifest(UniValue::VOBJ);manifest.pushKV("version",1);manifest.pushKV("mode","PUBLIC_TEST");manifest.pushKV("key_directory",dir.string());manifest.pushKV("vault_kek_file",(dir/"kek").string());manifest.pushKV("keks",UniValue(UniValue::VOBJ));
    auto generate=[&](const std::string& key,const std::string& purpose){UniValue args(UniValue::VOBJ),contexts(UniValue::VARR);contexts.push_back(b64(bytes_of("BTX/SWAPNET/PRIVATE-SIGNATURE/1")));args.pushKV("key_ref",key);args.pushKV("algorithm",algorithm);args.pushKV("purpose",purpose);args.pushKV("allowed_contexts_b64",contexts);return execute(provider,manifest,"key_create",args);};
    auto a=generate("alice-identity","IDENTITY"),b=generate("bob-identity","IDENTITY");auto ader=field(a,"public_key_b64"),bder=field(b,"public_key_b64");
    auto acred=enrollment("alice",ader,provider,1),bcred=enrollment("bob",bder,provider,1);
    auto publish=[&](std::uint64_t epoch,const UniValue& ac,const UniValue& bc){UniValue snap(UniValue::VOBJ),entries(UniValue::VARR);entries.push_back(ac);entries.push_back(bc);snap.pushKV("version",1);snap.pushKV("organization","org");snap.pushKV("epoch",epoch);snap.pushKV("expires_at",std::time(nullptr)+3600);snap.pushKV("entries",entries);auto encoded=canonical(snap);write_text(dir/"snapshot.json",encoded);write_text(dir/"authority","BTXCE1\norg\n"+std::to_string(epoch)+"\n"+hex(provider.hash(Digest::Sha384,bytes_of(encoded)))+"\n");};
    publish(1,acred,bcred);
    auto proof_raw=readfile((dir/"snapshot.json").string(),1024*1024);write_text(dir/"proof.json",{proof_raw.begin(),proof_raw.end()});
    auto proof_hash=hex(provider.hash(Digest::Sha384,proof_raw));

    auto keyrow=[&](const std::string& who,const Bytes& der,const UniValue& cred,const std::string& process){UniValue r(UniValue::VOBJ);r.pushKV("identity",who);r.pushKV("algorithm",algorithm);r.pushKV("public_key_b64",b64(der));r.pushKV("enrollment",cred);r.pushKV("enrollment_snapshot",(dir/"snapshot.json").string());r.pushKV("enrollment_state_file",(dir/(process+"-"+who+".state")).string());r.pushKV("enrollment_authority_checkpoint",(dir/"authority").string());r.pushKV("enrollment_authority_uid",static_cast<std::int64_t>(geteuid()));r.pushKV("archive_only",false);r.pushKV("enrollment_proof_file",(dir/"proof.json").string());r.pushKV("enrollment_proof_sha384",proof_hash);return r;};
    const auto network=std::string(64,'a');
    auto config=[&](const std::string& who,const std::string& n){UniValue c(UniValue::VOBJ),keys(UniValue::VARR);keys.push_back(keyrow("alice",ader,acred,who));keys.push_back(keyrow("bob",bder,bcred,who));c.pushKV("version",1);c.pushKV("network",n);c.pushKV("local_identity",who);c.pushKV("key_ref",who+"-identity");c.pushKV("algorithm",algorithm);c.pushKV("keys",keys);auto m=manifest;m.pushKV("swapnet_identity",c);return m;};
    write_text(dir/"alice.json",config("alice",network).write());write_text(dir/"bob.json",config("bob",network).write());
    reject([&]{swapnet::PrivateIdentity forbidden((dir/"alice.json").string(),network,"alice",false);},"mainnet cannot use test identity provider");
    swapnet::PrivateIdentity alice((dir/"alice.json").string(),network,"alice",true),bob((dir/"bob.json").string(),network,"bob",true);
    const std::vector<std::string> domains{"BTX/SWAPNET/ENVELOPE/2","BTX/SWAPNET/PUBLIC-RFQ/1","BTX/SWAPNET/QUOTE/1","BTX/SWAPNET/AGREEMENT/1","BTX/SWAPNET/SETTLEMENT-RECEIPT/1"};
    for(const auto& domain:domains){auto message=domain+":"+std::string(64,'b');auto signature=signed_message(alice,message);check(signature.rfind("BTXCCSIG1:"+algorithm+":",0)==0,"explicit private signature profile");check(verified(bob,"alice",signature,message),"native private financial ML-DSA signature verified");check(!verified(bob,"bob",signature,message),"financial identity substitution rejected");auto changed=message;changed.back()='c';check(!verified(bob,"alice",signature,changed),"financial payload substitution rejected");check(!verified(bob,"alice","ordinary-native-wallet-signature",message),"private signature downgrade rejected");}
    reject([&]{(void)signed_message(alice,"BTX/SWAPNET/PROVIDER/1:"+std::string(64,'b'));},"private key cannot sign public discovery identity");
    reject([&]{(void)signed_message(alice,std::string(32,'x'));},"private identity cannot sign a treasury digest");
    reject([&]{(void)signed_message(alice,"BTX/SWAPNET/QUOTE/1:"+std::string(64,'G'));},"noncanonical financial digest rejected");
    auto message=domains.front()+":"+std::string(64,'b');auto signature=signed_message(alice,message);
    write_text(dir/"bob-other.json",config("bob",std::string(64,'c')).write());swapnet::PrivateIdentity other((dir/"bob-other.json").string(),std::string(64,'c'),"bob",true);
    check(!verified(other,"alice",signature,message),"private signature binds exact network genesis");
    const auto before=signature;signature.back()=signature.back()=='A'?'B':'A';check(!verified(bob,"alice",signature,message),"signature tampering rejected");signature=before;
    auto wrong=manifest;auto wrong_config=config("alice",network)["swapnet_identity"];wrong_config.pushKV("key_ref","bob-identity");wrong.pushKV("swapnet_identity",wrong_config);write_text(dir/"wrong.json",wrong.write());
    reject([&]{swapnet::PrivateIdentity bad((dir/"wrong.json").string(),network,"alice",true);},"opaque signer cannot select another enrolled identity key");
    acred=enrollment("alice",ader,provider,2,true);bcred=enrollment("bob",bder,provider,2);publish(2,acred,bcred);
    check(!verified(bob,"alice",signature,message),"current revocation denies a new financial commitment");
    auto historical=parse(call(bob,"_swapnet_private_verify_evidence",{"alice",signature,message}));
    check(historical["verified"].get_bool()&&!historical["credential_current"].get_bool()&&
          !historical["authorization"].get_bool()&&!historical["trusted_signing_time"].get_bool(),"revoked signature evidence retains integrity without live authority");
    check(historical["enrollment_proof_sha384"].get_str()==proof_hash&&historical["enrollment_epoch"].getInt<int>()==1,"archived enrollment proof reported");
    auto changed=message;changed.back()='d';
    check(!parse(call(bob,"_swapnet_private_verify_evidence",{"alice",signature,changed}))["verified"].get_bool(),"historical signature tamper rejected");
    reject([&]{(void)signed_message(alice,message);},"revoked local identity cannot sign financial messages");
    reject([&]{swapnet::PrivateIdentity restored((dir/"alice.json").string(),network,"alice",true);},"revoked identity remains unavailable after restart");
    auto saved=readfile((dir/"bob.json").string(),1024*1024);auto archived=parse({saved.begin(),saved.end()});
    auto archive_config=archived["swapnet_identity"];UniValue archive_keys(UniValue::VARR);
    for(auto row:archive_config["keys"].getValues()){if(str(row,"identity")=="alice")row.pushKV("archive_only",true);archive_keys.push_back(row);}
    archive_config.pushKV("keys",archive_keys);archived.pushKV("swapnet_identity",archive_config);write_text(dir/"archive.json",archived.write());
    swapnet::PrivateIdentity archive((dir/"archive.json").string(),network,"bob",true);
    check(parse(call(archive,"_swapnet_private_verify_evidence",{"alice",signature,message}))["verified"].get_bool(),"explicit archived key permits integrity review");
    check(!verified(archive,"alice",signature,message),"archived key never grants current authorization");
    write_text(dir/"proof.json","{}");
    reject([&]{(void)call(archive,"_swapnet_private_verify_evidence",{"alice",signature,message});},"tampered historical enrollment proof rejected");
    std::cout<<"PASS SwapNet private identity algorithm="<<algorithm<<" checks="<<checks<<" real_ML_DSA=true profile=PUBLIC_TEST deployment_qualification=false\n";return 0;
}catch(const std::exception& error){std::cerr<<"FAIL SwapNet private identity: "<<error.what()<<'\n';return 1;}}
