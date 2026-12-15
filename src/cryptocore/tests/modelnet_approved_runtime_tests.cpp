// Copyright (c) 2026 The BTX developers. MIT license.
// Synthetic qualification records exercise the production approved binding.
// This test cannot qualify a deployment. Authority and service use real UIDs.
#include "modelnet_runtime_fixture.hpp"
#include <grp.h>
#include <limits>

namespace {
void fixture_file(const std::filesystem::path& path,const std::string& content,
                  mode_t mode=0444,uid_t owner=0)
{
    write(path,content);
    check(chown(path.c_str(),owner,owner)==0&&chmod(path.c_str(),mode)==0,"approved fixture file ownership");
}
UniValue object_service(const char* operation)
{
    UniValue result(UniValue::VOBJ);result.pushKV("operation",operation);
    result.pushKV("approved_service_reference","SYNTHETIC_MODELNET_TEST_ONLY");
    result.pushKV("key_provenance_policy","GENERATED_OR_EXPLICITLY_QUALIFIED");return result;
}
void approved_binding_run(const std::filesystem::path& path,ByteView secret)
{
    std::string error;
    check(ConfigurePq1CryptoRuntime((path/"a.json").string(),error),"approved ModelNet production runtime selection");
    Pq1Context server;
    auto client_runtime=std::make_shared<Pq1ApprovedRuntime>((path/"b.json").string());
    Pq1Context client(client_runtime);
    check(server.Ready()&&server.ApprovedProvider()&&client.Ready()&&client.ApprovedProvider(),"both native contexts are approved-provider bound");
    check(server.CryptoProfile()=="BTX-PQ1-FIPS-V1","versioned native approved profile");
    Pair sockets(server,client);sockets.handshake();
    check(!Pq1AuthorizeIo(sockets.server,error),"approved application payload denied before identity binding");
    check(sockets.bind(server,client),"approved enrolled peer and exporter binding");
    Bytes plaintext(131071,0x6d),ciphertext,decoded;
    check(WrapReleaseArtifact({secret.data(),secret.size()},{plaintext.data(),plaintext.size()},ciphertext,error),"actual selected approved artifact writer");
    const auto http=std::string("HTTP/1.1 200 OK\r\nContent-Length: ")+std::to_string(ciphertext.size())+"\r\n\r\n"+std::string(ciphertext.begin(),ciphertext.end());
    auto sending=std::async(std::launch::async,[&]{std::string why;return SslWriteAll(sockets.server,sockets.fd[0],http,10000,nullptr,why);});
    const auto received=SslReadHttp(sockets.client,sockets.fd[1],http.size()+1024,10000,nullptr,&error);
    check(sending.get()&&received==http,"actual ModelNet HTTP artifact transfer over approved runtime TLS");
    client_runtime->QualifyStorage();client_runtime->AuthorizeReleaseSecret(secret);
    check(UnwrapBtxEnc3(*client_runtime->Provider(),{secret.data(),secret.size()},{ciphertext.data(),ciphertext.size()},decoded,error)&&decoded==plaintext,"independent approved client storage context recovers exact bytes");
    auto wrong=client_runtime->Provider()->random(32);
    refused([&]{client_runtime->AuthorizeReleaseSecret(wrong);},"unqualified release secret refused");
    refused([&]{auto unqualified=std::make_shared<Pq1ApprovedRuntime>((path/"missing-service.json").string());},"approved runtime cannot inherit another named service");
    int authority=open((path/"authority.txt").c_str(),O_WRONLY);
    check(authority<0&&(errno==EACCES||errno==EPERM),"service UID cannot rewrite independent authority checkpoint");
    std::cout<<"ModelNet approved runtime checks="<<checks<<" pass=true synthetic_records_only=true deployment_qualified=false\n";
}
}

int main(int argc,char** argv){try{
    std::signal(SIGPIPE,SIG_IGN);
    if(argc!=7){std::cerr<<"usage: modelnet-approved-runtime MODULE CONFIG MODULE_SHA256 CONFIG_SHA256 FIXTURE_PARENT SERVICE_UID\n";return 2;}
    if(geteuid()!=0){std::cerr<<"approved ModelNet fixture requires an isolated administrator and a distinct service UID\n";return 77;}
    const auto parsed_uid=std::stoul(argv[6]);
    check(parsed_uid>0&&parsed_uid<std::numeric_limits<uid_t>::max(),"distinct service UID required");
    const auto service_uid=static_cast<uid_t>(parsed_uid);
    const auto path=std::filesystem::path(argv[5])/("modelnet-approved-"+std::to_string(getpid()));
    check(std::filesystem::create_directory(path),"approved fixture directory creation");
    check(chmod(path.c_str(),0755)==0,"approved fixture directory mode");
    struct Cleanup{std::filesystem::path path;~Cleanup(){std::error_code ec;std::filesystem::remove_all(path,ec);}}cleanup{path};
    // Probe separate ownership before creating any synthetic qualification.
    // One-UID user namespaces cannot satisfy this boundary and must not fake it.
    const auto probe=path/"uid-probe";write(probe,"TEST_ONLY");
    if(chown(probe.c_str(),service_uid,service_uid)!=0){
        if(errno==EINVAL||errno==EPERM){std::cerr<<"approved ModelNet gate not executed: independent service UID/GID unavailable\n";return 77;}
        throw std::runtime_error("service UID probe failed");
    }
    std::filesystem::remove(probe);
    Config cfg;cfg.module_file=argv[1];cfg.integrity_config_file=argv[2];
    cfg.expected_module_sha256=argv[3];cfg.expected_config_sha256=argv[4];
    cfg.expected_operating_environment=Provider::operating_environment();
    cfg.deployment_qualification_id="SYNTHETIC_APPROVED_MODELNET_NOT_DEPLOYMENT_QUALIFICATION";
    cfg.max_operation_bytes=RELEASE_WRAP_MAX_BYTES+1024;
    Provider provider(cfg);const auto binding=build_binding_json(capture_build_identity(provider,true));
    auto root_key=provider.generate_key(Algorithm::MlDsa44),a_key=provider.generate_key(Algorithm::MlDsa44),b_key=provider.generate_key(Algorithm::MlDsa44);
    auto root=certificate(provider,root_key,root_key,nullptr,true,1);
    auto a=certificate(provider,a_key,root_key,root.get(),false,2),b=certificate(provider,b_key,root_key,root.get(),false,3);
    const auto roots=pem(root.get()),a_cert=pem(a.get()),b_cert=pem(b.get());
    fixture_file(path/"roots.pem",roots);fixture_file(path/"a.pem",a_cert);fixture_file(path/"b.pem",b_cert);
    fixture_file(path/"a.key",keypem(a_key),0400,service_uid);fixture_file(path/"b.key",keypem(b_key),0400,service_uid);
    auto secret=provider.random(32);const auto now=static_cast<int64_t>(std::time(nullptr));
    UniValue entries(UniValue::VARR);entries.push_back(enrollment(provider,a_key,"server","server:29447",1));entries.push_back(enrollment(provider,b_key,"client","client:29447",1));
    UniValue snapshot(UniValue::VOBJ);snapshot.pushKV("version",1);snapshot.pushKV("organization","org-modelnet");snapshot.pushKV("epoch",1);snapshot.pushKV("expires_at",now+1800);snapshot.pushKV("entries",entries);
    const auto snapshot_bytes=canonical(snapshot);fixture_file(path/"snapshot.json",snapshot_bytes);
    fixture_file(path/"authority.txt","BTXCE1\norg-modelnet\n1\n"+hex(provider.hash(Digest::Sha384,bytes_of(snapshot_bytes)))+"\n");
    auto manifest=[&](const std::string& node,const std::string& key,const std::string& cert,bool tls_allowed){
        std::filesystem::create_directory(path/ node);
        check(chown((path/node).c_str(),service_uid,service_uid)==0&&chmod((path/node).c_str(),0700)==0,"service-owned private checkpoint directory");
        const auto qualifier=path/(node+"-qualification.json"),acceptance_file=path/(node+"-acceptance.json"),tls_file=path/(node+"-tls.json");
        UniValue tls_claim(UniValue::VOBJ);
        tls_claim.pushKV("version",1);tls_claim.pushKV("qualification_id","SYNTHETIC_MODELNET_TLS_TEST_ONLY");tls_claim.pushKV("profile_id","BTX-PQ1-FIPS-V1");
        tls_claim.pushKV("provider_qualification_id",cfg.deployment_qualification_id);tls_claim.pushKV("module_sha256",cfg.expected_module_sha256);tls_claim.pushKV("config_sha256",cfg.expected_config_sha256);
        tls_claim.pushKV("library_version",provider.evidence().library_version);tls_claim.pushKV("operating_environment",cfg.expected_operating_environment);
        tls_claim.pushKV("certificate_sha384",hex(provider.hash(Digest::Sha384,bytes_of(cert))));tls_claim.pushKV("trust_roots_sha384",hex(provider.hash(Digest::Sha384,bytes_of(roots))));
        tls_claim.pushKV("key_provenance_ref","SYNTHETIC_PROVIDER_GENERATED_TEST_KEY");tls_claim.pushKV("approved_service_reference","SYNTHETIC_TLS_TEST_ONLY");tls_claim.pushKV("not_before_utc",now-10);tls_claim.pushKV("expires_utc",now+1800);tls_claim.pushKV("status","QUALIFIED");tls_claim.pushKV("scope","pure-pq-mutual-tls");
        fixture_file(tls_file,canonical(tls_claim));
        UniValue m(UniValue::VOBJ),c(UniValue::VOBJ);m.pushKV("version",1);m.pushKV("mode","APPROVED");m.pushKV("provider_version","3.5.9");
        m.pushKV("module_file",cfg.module_file);m.pushKV("integrity_config_file",cfg.integrity_config_file);m.pushKV("module_sha256",cfg.expected_module_sha256);m.pushKV("config_sha256",cfg.expected_config_sha256);
        m.pushKV("operating_environment",cfg.expected_operating_environment);m.pushKV("qualification_id",cfg.deployment_qualification_id);m.pushKV("deployment_qualified",true);
        m.pushKV("qualification_claim_file",qualifier.string());m.pushKV("qualification_claim_sha384",std::string(96,'0'));
        c.pushKV("profile","BTX-PQ1-FIPS-V1");c.pushKV("network",std::string(64,'a'));c.pushKV("certificate_file",(path/(key+".pem")).string());c.pushKV("private_key_file",(path/(key+".key")).string());c.pushKV("trust_roots_file",(path/"roots.pem").string());
        c.pushKV("tls_qualification_id","SYNTHETIC_MODELNET_TLS_TEST_ONLY");c.pushKV("tls_qualification_file",tls_file.string());c.pushKV("tls_qualification_sha384",hex(provider.hash(Digest::Sha384,bytes_of(canonical(tls_claim)))));
        c.pushKV("expected_peers",entries);c.pushKV("enrollment_snapshot",(path/"snapshot.json").string());c.pushKV("enrollment_state_file",(path/node/"enrollment.state").string());c.pushKV("enrollment_authority_checkpoint",(path/"authority.txt").string());c.pushKV("enrollment_authority_uid",0);
        UniValue provenance(UniValue::VOBJ),secrets(UniValue::VARR);provenance.pushKV("sha384",hex(provider.hash(Digest::Sha384,secret)));provenance.pushKV("origin_ref","SYNTHETIC_APPROVED_GENERATION_TEST_ONLY");provenance.pushKV("generation_qualified",true);provenance.pushKV("expires_at",now+1800);secrets.push_back(provenance);c.pushKV("qualified_release_secrets",secrets);m.pushKV("modelnet",c);
        UniValue accepted(UniValue::VOBJ),bindings(UniValue::VARR);bindings.push_back(binding);
        const auto release_hash=hex(provider.hash(Digest::Sha384,bytes_of("SYNTHETIC_TEST_RELEASE_"+node)));
        accepted.pushKV("format","BTXCC-ACCEPTED-RELEASE-2");accepted.pushKV("product","btx-cryptocore");accepted.pushKV("channel","TEST_ONLY");accepted.pushKV("version_counter",1);accepted.pushKV("manifest_sha384",release_hash);accepted.pushKV("accepted_at_ms",(now-10)*1000);accepted.pushKV("expires_at_ms",(now+1800)*1000);accepted.pushKV("approved_verifier",true);accepted.pushKV("build_bindings",bindings);accepted.pushKV("provider_policy_digest_algorithm","BTXCC-PROVIDER-POLICY-1");accepted.pushKV("provider_policy_sha384",provider_policy_digest(provider,m));
        fixture_file(acceptance_file,canonical(accepted));
        UniValue claim(UniValue::VOBJ),services(UniValue::VARR);if(tls_allowed)services.push_back(object_service("modelnet_tls"));services.push_back(object_service("modelnet_storage"));
        claim.pushKV("version",2);claim.pushKV("qualification_id",cfg.deployment_qualification_id);claim.pushKV("product","btx-cryptocore");claim.pushKV("profile_id","BTX-APPROVED-1");claim.pushKV("certificate","5586");claim.pushKV("provider_version","3.5.9");claim.pushKV("module_sha256",cfg.expected_module_sha256);claim.pushKV("config_sha256",cfg.expected_config_sha256);claim.pushKV("operating_environment",cfg.expected_operating_environment);claim.pushKV("not_before_utc",now-10);claim.pushKV("expires_utc",now+1800);claim.pushKV("status","QUALIFIED");claim.pushKV("scope","provider-services");claim.pushKV("build_binding",binding);claim.pushKV("release_manifest_sha384",release_hash);claim.pushKV("release_counter",1);claim.pushKV("release_acceptance_file",acceptance_file.string());claim.pushKV("release_acceptance_sha384",hex(provider.hash(Digest::Sha384,bytes_of(canonical(accepted)))));claim.pushKV("services",services);
        fixture_file(qualifier,canonical(claim));
        // UniValue pushKV replaces an existing object field rather than appending it.
        m.pushKV("qualification_claim_sha384",hex(provider.hash(Digest::Sha384,bytes_of(canonical(claim)))));
        fixture_file(path/(node+".json"),canonical(m));
    };
    manifest("a","a",a_cert,true);manifest("b","b",b_cert,true);manifest("missing-service","a",a_cert,false);
    const auto child=fork();check(child>=0,"approved ModelNet service child");
    if(child==0){
        if(setgroups(0,nullptr)!=0||setgid(service_uid)!=0||setuid(service_uid)!=0){std::cerr<<"distinct service credentials unavailable\n";_exit(77);}
        try{approved_binding_run(path,secret);std::cout.flush();_exit(0);}
        catch(const std::exception& e){std::cerr<<"approved ModelNet runtime failed: "<<e.what()<<'\n';_exit(1);}
    }
    int status=0;check(waitpid(child,&status,0)==child,"approved ModelNet service wait");
    return WIFEXITED(status)?WEXITSTATUS(status):1;
}catch(const std::exception& e){std::cerr<<"approved ModelNet fixture failed: "<<e.what()<<'\n';return 1;}}
