// Copyright (c) 2026 The BTX developers. MIT license.
#include <swapnet/private_identity.h>
#include <btx/cryptocore/enrollment_state.hpp>
#include <btx/cryptocore/tls.hpp>
#include "../cryptocore/src/tls_qualification.hpp"
#include <ctime>
#include <mutex>
#include <map>
using namespace btx::cryptocore;
namespace swapnet {
namespace {
constexpr auto PREFIX="BTXCCSIG1:";
constexpr auto CONTEXT="BTX/SWAPNET/PRIVATE-SIGNATURE/1";
Enrollment credential(const UniValue& e){
    shape(e,{"organization","node","service","endpoint","application","spki_sha384_b64","credential_version","revocation_epoch","not_before","not_after","revoked"});
    require(e["revoked"].isBool(),"private signature credential revocation type");
    return {str(e,"organization"),str(e,"node"),str(e,"service"),str(e,"endpoint"),str(e,"application"),field(e,"spki_sha384_b64",48),num(e,"credential_version"),num(e,"revocation_epoch"),static_cast<std::int64_t>(num(e,"not_before")),static_cast<std::int64_t>(num(e,"not_after")),e["revoked"].get_bool()};
}
void financial_message(const std::string& message){
    static const std::set<std::string> domains{"BTX/SWAPNET/ENVELOPE/2","BTX/SWAPNET/PUBLIC-RFQ/1",
        "BTX/SWAPNET/QUOTE/1","BTX/SWAPNET/AGREEMENT/1","BTX/SWAPNET/SETTLEMENT-RECEIPT/1"};
    auto colon=message.find(':');require(colon!=std::string::npos&&domains.count(message.substr(0,colon))&&
        message.size()==colon+65&&std::all_of(message.begin()+colon+1,message.end(),[](char c){return(c>='0'&&c<='9')||(c>='a'&&c<='f');}),
        "private signer only accepts versioned financial application messages");
}
std::string textfile(const std::string& path,bool root=false){auto b=readfile(path,1024*1024,false,root);return {b.begin(),b.end()};}
}
struct PrivateIdentity::Impl {
    struct Record {
        UniValue config;
        Enrollment expected;
        std::string identity,id,algorithm;
        bool archive_only{false};
        std::string proof_digest;
        Key key;
        std::unique_ptr<EnrollmentCheckpoint> checkpoint;
    };
    UniValue manifest,config;
    std::shared_ptr<Provider> provider;
    std::string network,local,key_ref,local_id,algorithm;
    std::map<std::string,std::unique_ptr<Record>> records;
    std::mutex mutex;
    Impl(const std::string& file,const std::string& n,const std::string& l,bool regtest):network(n),local(l){
        manifest=parse(textfile(file));auto options=::config(manifest);
        require(regtest||options.mode==Mode::Approved,"private financial signer test mode is regtest-only");
        if(options.mode==Mode::Approved){manifest=parse(textfile(file,true));options=::config(manifest);}
        provider=std::make_shared<Provider>(options);config=manifest["swapnet_identity"];
        shape(config,{"version","network","local_identity","key_ref","algorithm","keys"});
        require(num(config,"version")==1&&str(config,"network")==network&&str(config,"local_identity")==local,
                "private financial signer identity/network mismatch");
        key_ref=str(config,"key_ref");ref(key_ref);algorithm=str(config,"algorithm");
        require(algorithm=="ML-DSA-44"||algorithm=="ML-DSA-87","private financial signer algorithm rejected");
        require(config["keys"].isArray()&&config["keys"].size()>0&&config["keys"].size()<=128,
                "private financial identity key limit");
        RequireQualifiedService(*provider,manifest,"swapnet_identity_sign");
        RequireQualifiedService(*provider,manifest,"swapnet_identity_verify");
        for(const auto& row:config["keys"].getValues()){
            shape(row,{"identity","algorithm","public_key_b64","enrollment","enrollment_snapshot",
                       "enrollment_state_file","enrollment_authority_checkpoint","enrollment_authority_uid",
                       "enrollment_proof_file","enrollment_proof_sha384","archive_only"});
            require(row["archive_only"].isBool(),"private identity archive classification");
            auto record=std::make_unique<Record>();record->config=row;record->archive_only=row["archive_only"].get_bool();record->identity=str(row,"identity");record->algorithm=str(row,"algorithm");
            require((record->algorithm=="ML-DSA-44"||record->algorithm=="ML-DSA-87")&&
                    (algorithm!="ML-DSA-87"||record->algorithm=="ML-DSA-87"||record->archive_only),"private verify algorithm/profile rejected");
            auto der=field(row,"public_key_b64",16384);record->key=provider->import_public_der(algorithm_from_name(record->algorithm),der);
            record->id=hex(provider->hash(Digest::Sha384,der));record->expected=credential(row["enrollment"]);
            const auto& e=record->expected;
            require(!record->identity.empty()&&record->identity.size()<=256&&e.node==record->identity&&
                    e.service=="swapnet-signature"&&e.application=="BTX-SWAPNET-SIG1"&&
                    constant_time_equal(e.spki_sha384,provider->hash(Digest::Sha384,der))&&
                    e.credential_version>0&&e.revocation_epoch>0&&!e.revoked,"private identity credential binding");
            record->checkpoint=std::make_unique<EnrollmentCheckpoint>(str(row,"enrollment_state_file"),
                str(row,"enrollment_authority_checkpoint"),num(row,"enrollment_authority_uid"),options.mode==Mode::Approved);
            require(!records.count(record->id),"duplicate private identity key");
            historical_proof(*record);
            if(!record->archive_only&&record->identity==local&&record->algorithm==algorithm){require(local_id.empty(),"ambiguous local private identity key");local_id=record->id;}
            records.emplace(record->id,std::move(record));
        }
        require(!local_id.empty(),"local private identity key not enrolled");
        auto& own=*records.at(local_id);current(own);
        Vault vault{*provider,manifest};auto document=vault.load(key_ref);
        require(str(document["metadata"],"purpose")=="IDENTITY","private signer cannot use treasury or other-purpose key");
        auto key=vault.get(key_ref,algorithm,bytes_of(CONTEXT));
        require(provider->export_public_der(key)==provider->export_public_der(own.key),"private vault key does not match enrolled identity");
    }
    void historical_proof(Record& record){
        const auto& c=record.config;const auto& e=record.expected;
        auto raw=read_authority_file(str(c,"enrollment_proof_file"),num(c,"enrollment_authority_uid"),1024*1024);
        auto proof=parse({raw.begin(),raw.end()});shape(proof,{"version","organization","epoch","expires_at","entries"});
        const auto fingerprint=hex(provider->hash(Digest::Sha384,bytes_of(canonical(proof))));
        require(str(c,"enrollment_proof_sha384")==fingerprint&&num(proof,"version")==1&&
                str(proof,"organization")==e.organization&&num(proof,"epoch")==e.revocation_epoch&&
                proof["entries"].isArray()&&proof["entries"].size()<=4096,"historical identity proof binding rejected");
        unsigned matches=0;
        for(const auto& row:proof["entries"].getValues()){
            auto old=credential(row);
            require(old.organization==e.organization&&old.revocation_epoch==e.revocation_epoch,"historical identity proof scope");
            if(old.node==e.node&&old.service==e.service&&old.endpoint==e.endpoint&&old.application==e.application&&
               old.credential_version==e.credential_version&&constant_time_equal(old.spki_sha384,e.spki_sha384)&&
               !old.revoked&&old.not_before==e.not_before&&old.not_after==e.not_after&&old.not_before<old.not_after)++matches;
        }
        require(matches==1,"historical identity proof is missing or ambiguous");record.proof_digest=fingerprint;
    }
    void current(Record& record){
        require(!record.archive_only,"archived identity is evidence-only");
        const auto& c=record.config;const auto& expected=record.expected;
        auto raw=read_authority_file(str(c,"enrollment_snapshot"),num(c,"enrollment_authority_uid"),1024*1024);
        auto document=parse({raw.begin(),raw.end()});shape(document,{"version","organization","epoch","expires_at","entries"});
        auto now=std::time(nullptr);auto epoch=num(document,"epoch");
        require(num(document,"version")==1&&str(document,"organization")==expected.organization&&now>=0&&
                num(document,"expires_at")>static_cast<std::uint64_t>(now)&&epoch>=expected.revocation_epoch&&
                document["entries"].isArray()&&document["entries"].size()<=4096,"private identity credential snapshot unavailable or stale");
        record.checkpoint->accept(expected.organization,epoch,provider->hash(Digest::Sha384,bytes_of(canonical(document))));
        unsigned matches=0;
        for(const auto& row:document["entries"].getValues()){
            auto e=credential(row);
            require(e.organization==expected.organization&&e.revocation_epoch==epoch,"private signature credential organization/epoch");
            if(e.node==expected.node&&e.service==expected.service&&e.endpoint==expected.endpoint&&e.application==expected.application&&
               e.credential_version==expected.credential_version&&constant_time_equal(e.spki_sha384,expected.spki_sha384)&&
               !e.revoked&&e.not_before<=now&&e.not_after>now)++matches;
        }
        require(matches==1,"private financial identity key revoked, expired or ambiguous");
    }
    Bytes message(const std::string& identity,const std::string& id,const std::string& value){
        financial_message(value);Bytes data;
        for(const auto& part:std::vector<std::string>{CONTEXT,network,identity,id,value}){
            require(part.find('\0')==std::string::npos,"private signature binding contains NUL");
            data.insert(data.end(),part.begin(),part.end());data.push_back(0);
        }return data;
    }
    std::string sign(const std::string& value){
        financial_message(value);RequireQualifiedService(*provider,manifest,"swapnet_identity_sign");
        auto& own=*records.at(local_id);current(own);
        Vault vault{*provider,manifest};auto doc=vault.load(key_ref);
        require(str(doc["metadata"],"purpose")=="IDENTITY","private identity key purpose changed");
        auto key=vault.get(key_ref,algorithm,bytes_of(CONTEXT));
        require(provider->export_public_der(key)==provider->export_public_der(own.key),"private key replaced without enrollment");
        auto data=message(local,local_id,value);auto signature=provider->sign(key,data,bytes_of(CONTEXT));
        require(provider->verify(own.key,data,signature,bytes_of(CONTEXT)),"private financial signer returned invalid signature");
        return std::string(PREFIX)+algorithm+":"+local_id+":"+b64(signature);
    }
    Record* signature_record(const std::string& identity,const std::string& signature){
        if(signature.size()>16384||signature.rfind(PREFIX,0)!=0)return nullptr;
        const auto first=signature.find(':',std::char_traits<char>::length(PREFIX));
        if(first==std::string::npos)return nullptr;const auto second=signature.find(':',first+1);if(second==std::string::npos)return nullptr;
        auto requested_algorithm=signature.substr(std::char_traits<char>::length(PREFIX),first-std::char_traits<char>::length(PREFIX));
        auto id=signature.substr(first+1,second-first-1);auto found=records.find(id);
        if(found==records.end()||found->second->identity!=identity||found->second->algorithm!=requested_algorithm)return nullptr;
        return found->second.get();
    }
    bool verify_bytes(Record& record,const std::string& signature,const std::string& value){
        const auto first=signature.find(':',std::char_traits<char>::length(PREFIX));
        const auto second=signature.find(':',first+1);
        return provider->verify(record.key,message(record.identity,record.id,value),unb64(signature.substr(second+1),8192),bytes_of(CONTEXT));
    }
    bool verify(const std::string& identity,const std::string& signature,const std::string& value){
        financial_message(value);RequireQualifiedService(*provider,manifest,"swapnet_identity_verify");
        auto* record=signature_record(identity,signature);if(!record)return false;
        current(*record);return verify_bytes(*record,signature,value);
    }
    UniValue verify_evidence(const std::string& identity,const std::string& signature,const std::string& value){
        financial_message(value);RequireQualifiedService(*provider,manifest,"swapnet_identity_verify");
        UniValue out(UniValue::VOBJ);out.pushKV("verified",false);out.pushKV("authorization",false);
        out.pushKV("historical_only",true);out.pushKV("signature_profile","BTX-SWAPNET-SIG1");
        out.pushKV("trusted_signing_time",false);out.pushKV("credential_current",false);
        out.pushKV("assurance","historical signature integrity; does not establish past authorization or a trusted signing time");
        auto* record=signature_record(identity,signature);if(!record)return out;
        // An immutable administrator-pinned enrollment proof authenticates the
        // archived key. Expiry/revocation never grants it live authority here.
        historical_proof(*record);if(!verify_bytes(*record,signature,value))return out;
        bool live=false;try{current(*record);live=true;}catch(const CryptoError&){}
        out.pushKV("verified",true);out.pushKV("credential_current",live);
        out.pushKV("algorithm",record->algorithm);out.pushKV("key_sha384",record->id);
        out.pushKV("organization",record->expected.organization);
        out.pushKV("credential_version",record->expected.credential_version);
        out.pushKV("enrollment_epoch",record->expected.revocation_epoch);
        out.pushKV("enrollment_proof_sha384",record->proof_digest);
        out.pushKV("credential_not_before",record->expected.not_before);out.pushKV("credential_not_after",record->expected.not_after);
        out.pushKV("approved_verification_service",provider->mode()==Mode::Approved);
        out.pushKV("original_signing_service_qualified",false);
        return out;
    }
};
PrivateIdentity::PrivateIdentity(const std::string& manifest,const std::string& network,const std::string& local,bool regtest)
    :m(std::make_unique<Impl>(manifest,network,local,regtest)){}
PrivateIdentity::~PrivateIdentity()=default;
bool PrivateIdentity::HighAssurance()const{return m->algorithm=="ML-DSA-87";}
std::string PrivateIdentity::Call(const std::string& method,const std::string& params){
    std::lock_guard lock(m->mutex);auto args=parse(params);require(args.isArray(),"private signature internal parameters");
    if(method=="_swapnet_private_sign"){
        require(args.size()==1&&args[0].isStr(),"private signature request shape");return UniValue(m->sign(args[0].get_str())).write();
    }
    require((method=="_swapnet_private_verify"||method=="_swapnet_private_verify_evidence")&&args.size()==3&&args[0].isStr()&&args[1].isStr()&&args[2].isStr(),"private signature verification shape");
    if(method=="_swapnet_private_verify_evidence")return m->verify_evidence(args[0].get_str(),args[1].get_str(),args[2].get_str()).write();
    bool valid=false;try{valid=m->verify(args[0].get_str(),args[1].get_str(),args[2].get_str());}catch(const CryptoError&){valid=false;}
    return UniValue(valid).write();
}
std::shared_ptr<PrivateIdentity> LoadPrivateIdentity(const std::string& routing,const std::string& network,bool regtest){
    auto document=parse(textfile(routing,!regtest));
    require(num(document,"version")==1&&str(document,"network")==network,"private signature routing network mismatch");
    return std::make_shared<PrivateIdentity>(str(document,"identity_manifest"),network,str(document,"local_identity"),regtest);
}
}
