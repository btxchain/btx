// Copyright (c) 2026 The BTX developers. MIT license.
#include <swapnet/private_router.h>
#include <btx/cryptocore/enrollment_state.hpp>
#include "../cryptocore/src/tls_qualification.hpp"
#include <ctime>
#include <mutex>
using namespace btx::cryptocore;
namespace swapnet {
namespace {
Enrollment parse_enrollment(const UniValue& value) {
    shape(value,{"organization","node","service","endpoint","application","spki_sha384_b64",
                 "credential_version","revocation_epoch","not_before","not_after","revoked"});
    require(value["revoked"].isBool(),"SwapNet revocation boolean required");
    return {str(value,"organization"),str(value,"node"),str(value,"service"),str(value,"endpoint"),
            str(value,"application"),field(value,"spki_sha384_b64",48),num(value,"credential_version"),
            num(value,"revocation_epoch"),static_cast<std::int64_t>(num(value,"not_before")),
            static_cast<std::int64_t>(num(value,"not_after")),value["revoked"].get_bool()};
}
std::string file_text(const std::string& path,bool secret=false,bool root=false) {
    auto data=readfile(path,1024*1024,secret,root);
    struct Wipe { Bytes& data; bool secret; ~Wipe(){if(secret&&!data.empty())OPENSSL_cleanse(data.data(),data.size());} } wipe{data,secret};
    return {data.begin(),data.end()};
}
UniValue routing_document(const std::string& path,bool root){
    auto document=parse(file_text(path,false,root));
    if(!document.exists("settlement_policy")){
        UniValue policy(UniValue::VOBJ);policy.pushKV("mode","NATIVE_ONLY");policy.pushKV("allowed_assets",UniValue(UniValue::VARR));
        document.pushKV("settlement_policy",policy);
    }
    shape(document,{"version","network","local_identity","identity_manifest","endpoints","settlement_policy"});
    const auto& policy=document["settlement_policy"];shape(policy,{"mode","allowed_assets"});
    const auto mode=str(policy,"mode");require((mode=="NATIVE_ONLY"||mode=="COMPATIBILITY")&&
        policy["allowed_assets"].isArray()&&policy["allowed_assets"].size()<=32&&
        (mode=="COMPATIBILITY"||policy["allowed_assets"].empty()),"private settlement policy rejected");
    for(const auto& asset:policy["allowed_assets"].getValues())require(asset.isStr()&&asset.get_str().size()<=160,"private settlement asset identifier");
    return document;
}
struct EndpointState {
    UniValue manifest, config;
    std::shared_ptr<Provider> provider;
    std::shared_ptr<TlsContext> context;
    std::shared_ptr<TrustStore> trust=std::make_shared<TrustStore>();
    std::unique_ptr<EnrollmentCheckpoint> checkpoint;
    Enrollment initial;
    std::string certificate,roots;
    std::uint64_t epoch{0};
    Bytes snapshot_digest;
    std::mutex mutex;
    EndpointState(const std::string& filename,bool regtest) {
        manifest=parse(file_text(filename));auto options=::config(manifest);
        require(regtest||options.mode==Mode::Approved,"SwapNet PUBLIC_TEST endpoints are restricted to regtest");
        if(options.mode==Mode::Approved){manifest=parse(file_text(filename,false,true));options=::config(manifest);}
        provider=std::make_shared<Provider>(options);config=manifest["swapnet"];
        shape(config,{"mode","ip","port","profile","certificate_file","private_key_file","trust_roots_file",
                      "tls_qualification_id","tls_qualification_file","tls_qualification_sha384","expected_peer",
                      "enrollment_snapshot","enrollment_state_file","enrollment_authority_checkpoint","enrollment_authority_uid"});
        initial=parse_enrollment(config["expected_peer"]);
        require(initial.service=="swapnet"&&initial.application=="BTX-SWAPNET-V1"&&!initial.revoked&&
                initial.credential_version>0&&initial.revocation_epoch>0&&initial.spki_sha384.size()==48,
                "SwapNet enrollment purpose/profile rejected");
        auto profile_name=str(config,"profile");Profile profile;
        if(profile_name=="BTX-PQ1-FIPS-V1")profile=Profile::Pq1Approved;
        else if(profile_name=="BTX-PQ1-HIGH-V1")profile=Profile::HighApproved;
        else if(profile_name=="PUBLIC_TEST"&&regtest&&options.mode==Mode::PublicTest)profile=Profile::Pq1;
        else bad("SwapNet private cryptographic profile rejected");
        certificate=file_text(str(config,"certificate_file"));
        roots=file_text(str(config,"trust_roots_file"),false,options.mode==Mode::Approved);
        ValidateTlsQualification(*provider,manifest,config,certificate,roots,"swapnet_tls");
        TlsConfig tls{profile,certificate,file_text(str(config,"private_key_file"),true),roots,str(config,"tls_qualification_id")};
        struct WipePem { std::string& value; ~WipePem(){if(!value.empty())OPENSSL_cleanse(value.data(),value.size());} } wipe_pem{tls.private_key_pem};
        context=std::make_shared<TlsContext>(provider,tls);
        checkpoint=std::make_unique<EnrollmentCheckpoint>(str(config,"enrollment_state_file"),
            str(config,"enrollment_authority_checkpoint"),num(config,"enrollment_authority_uid"),
            options.mode==Mode::Approved);
        (void)refresh();
    }
    Enrollment refresh() {
        std::lock_guard lock(mutex);
        ValidateTlsQualification(*provider,manifest,config,certificate,roots,"swapnet_tls");
        const auto raw=read_authority_file(str(config,"enrollment_snapshot"),num(config,"enrollment_authority_uid"),1024*1024);
        auto snapshot=parse({raw.begin(),raw.end()});shape(snapshot,{"version","organization","epoch","expires_at","entries"});
        const auto now=std::time(nullptr);
        require(now>=0&&num(snapshot,"version")==1&&str(snapshot,"organization")==initial.organization&&
                num(snapshot,"expires_at")>static_cast<std::uint64_t>(now)&&snapshot["entries"].isArray()&&
                snapshot["entries"].size()<=4096,"SwapNet enrollment snapshot stale or malformed");
        const auto next=num(snapshot,"epoch");
        require(next>=initial.revocation_epoch&&next>=epoch,"SwapNet enrollment rollback rejected");
        auto digest=provider->hash(Digest::Sha384,bytes_of(canonical(snapshot)));
        checkpoint->accept(initial.organization,next,digest);
        std::vector<Enrollment> entries;
        std::optional<Enrollment> selected;
        for(const auto& row:snapshot["entries"].getValues()) {
            auto current=parse_enrollment(row);
            require(current.organization==initial.organization&&current.revocation_epoch==next,
                    "SwapNet enrollment scope mismatch");
            if(current.node==initial.node&&current.service==initial.service&&
               current.endpoint==initial.endpoint&&current.application==initial.application&&
               !current.revoked&&current.not_before<=now&&current.not_after>now) {
                require(!selected&&current.credential_version>=initial.credential_version,
                        "SwapNet identity ambiguous or credential version rolled back");
                if(current.credential_version==initial.credential_version)
                    require(constant_time_equal(current.spki_sha384,initial.spki_sha384),
                            "SwapNet same-version key substitution rejected");
                selected=current;
            }
            entries.push_back(std::move(current));
        }
        if(next>epoch){trust->replace(initial.organization,next,entries);epoch=next;snapshot_digest=digest;}
        else require(constant_time_equal(snapshot_digest,digest),"SwapNet same-epoch equivocation rejected");
        require(selected.has_value(),"SwapNet peer revoked, expired or not enrolled");
        return *selected;
    }
};
}
std::string LoadPrivateRecoveryConfig(const std::string& path,const std::string& network,bool regtest) {
    auto document=routing_document(path,!regtest);
    require(num(document,"version")==1&&str(document,"network")==network&&document["endpoints"].isArray()&&
            document["endpoints"].size()>0&&document["endpoints"].size()<=32,"SwapNet private recovery manifest rejected");
    UniValue result(UniValue::VOBJ),peers(UniValue::VOBJ);
    const auto local=str(document,"local_identity");require(!local.empty()&&local.size()<=256,"SwapNet recovery identity");
    std::set<std::string> identities;std::set<std::uint64_t> peer_ids;
    for(const auto& row:document["endpoints"].getValues()){
        shape(row,{"peer_id","identity","manifest_file"});const auto id=num(row,"peer_id");const auto identity=str(row,"identity");
        require(id>=PRIVATE_PEER_BASE&&id<PRIVATE_PEER_BASE+65536&&peer_ids.insert(id).second&&
                !identity.empty()&&identity.size()<=256&&identity!=local&&identities.insert(identity).second,
                "SwapNet recovery routing identity rejected");
        peers.pushKV(std::to_string(id),identity);
    }
    result.pushKV("required",true);result.pushKV("local_identity",local);result.pushKV("peers",peers);result.pushKV("settlement_policy",document["settlement_policy"]);result.pushKV("high_assurance",false);return result.write();
}
std::shared_ptr<PrivateRouter> LoadPrivateRouter(const std::string& path,const std::string& network,bool regtest) {
    auto load_endpoints=[&](const UniValue& document,bool& approved){
        require(num(document,"version")==1&&str(document,"network")==network&&document["endpoints"].isArray()&&
                document["endpoints"].size()>0&&document["endpoints"].size()<=32,"SwapNet private route manifest rejected");
        std::vector<PrivateEndpoint> endpoints;
        approved=false;
        for(const auto& row:document["endpoints"].getValues()){
            shape(row,{"peer_id","identity","manifest_file"});
            auto state=std::make_shared<EndpointState>(str(row,"manifest_file"),regtest);
            approved=approved||state->provider->mode()==Mode::Approved;
            PrivateEndpoint endpoint;
            const auto peer_id=num(row,"peer_id");require(peer_id>=PRIVATE_PEER_BASE&&peer_id<PRIVATE_PEER_BASE+65536,"SwapNet private peer id range");
            endpoint.peer=static_cast<PeerId>(peer_id);endpoint.identity=str(row,"identity");
            endpoint.ip=str(state->config,"ip");const auto port=num(state->config,"port");require(port>0&&port<=65535,"SwapNet private port range");endpoint.port=port;
            const auto mode=str(state->config,"mode");require(mode=="connect"||mode=="listen","SwapNet private endpoint mode");endpoint.listen=mode=="listen";
            endpoint.context=state->context;endpoint.trust=state->trust;endpoint.refresh=[state]{return state->refresh();};
            endpoints.push_back(std::move(endpoint));
        }
        return endpoints;
    };
    auto document=routing_document(path,false);
    bool approved=false;
    auto endpoints=load_endpoints(document,approved);
    if(approved||!regtest){
        document=routing_document(path,true);
        endpoints=load_endpoints(document,approved);
    }
    return std::make_shared<PrivateRouter>(network,str(document,"local_identity"),std::move(endpoints),document["settlement_policy"].write());
}
}
