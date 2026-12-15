// Copyright (c) 2026 The BTX developers. MIT license.
#include "modelnet_runtime_fixture.hpp"
int main(int argc,char** argv){try{
    std::signal(SIGPIPE,SIG_IGN);
    if(argc==5) {
        const int probe=socket(AF_UNIX,SOCK_STREAM,0);
        if(probe<0 && (errno==EPERM || errno==EAFNOSUPPORT)) {
            std::cerr<<"ModelNet process acceptance unavailable: host denies AF_UNIX sockets; required release gate was not executed\n";
            return 77;
        }
        check(probe>=0,"ModelNet process acceptance socket preflight");
        close(probe);
    }
    if(argc==6 && std::string(argv[1])=="--approved-storage") {
        Config config;
        config.module_file=argv[2];config.integrity_config_file=argv[3];
        config.expected_module_sha256=argv[4];config.expected_config_sha256=argv[5];
        config.expected_operating_environment=Provider::operating_environment();
        config.deployment_qualification_id="NATIVE_STORAGE_TEST_ONLY_NO_DEPLOYMENT_QUALIFICATION";
        config.max_operation_bytes=RELEASE_WRAP_MAX_BYTES+1024;
        Provider approved(config);check(approved.mode()==Mode::Approved,"actual approved provider selected");
        auto secret=approved.random(32);Bytes plain(1024*1024+57,0x75),cipher,decoded;std::string error;
        check(WrapBtxEnc3(approved,{secret.data(),secret.size()},{plain.data(),plain.size()},cipher,error),"approved native artifact writer");
        check(UnwrapBtxEnc3(approved,{secret.data(),secret.size()},{cipher.data(),cipher.size()},decoded,error)&&decoded==plain,"approved native artifact reader");
        for(auto at:{size_t(8),size_t(40),size_t(48),size_t(60),cipher.size()-1}){
            auto altered=cipher;altered[at]^=1;decoded.assign(5,42);
            check(!UnwrapBtxEnc3(approved,{secret.data(),secret.size()},{altered.data(),altered.size()},decoded,error)&&decoded.empty(),"approved artifact mutation rejected before release");
        }
        Bytes other;check(WrapBtxEnc3(approved,{secret.data(),secret.size()},{plain.data(),plain.size()},other,error)&&other!=cipher,"approved distinct artifact keys and IVs");
        approved.fail_closed();check(!WrapBtxEnc3(approved,{secret.data(),secret.size()},{plain.data(),plain.size()},other,error)&&other.empty(),"native storage cannot bypass latched provider failure");
        std::cout<<"ModelNet native approved-provider storage passed checks="<<checks<<" deployment_qualified=false\n";
        return 0;
    }
    auto p=std::make_shared<Provider>(Config::public_test());
    auto root_key=p->generate_key(Algorithm::MlDsa44),a_key=p->generate_key(Algorithm::MlDsa44),b_key=p->generate_key(Algorithm::MlDsa44),unknown_key=p->generate_key(Algorithm::MlDsa44);
    auto root=certificate(*p,root_key,root_key,nullptr,true,1),a=certificate(*p,a_key,root_key,root.get(),false,2),b=certificate(*p,b_key,root_key,root.get(),false,3),unknown=certificate(*p,unknown_key,root_key,root.get(),false,4);
    const auto path=std::filesystem::path(std::getenv("HOME"))/("btx-modelnet-tests-"+std::to_string(getpid()));
    check(std::filesystem::create_directory(path),"private fixture directory");std::filesystem::permissions(path,std::filesystem::perms::owner_all);
    struct Cleanup{std::filesystem::path p;~Cleanup(){std::error_code ec;std::filesystem::remove_all(p,ec);}}cleanup{path};
    for(const auto* name:{"state-a","state-b","state-other","state-restart"}){std::filesystem::create_directory(path/name);std::filesystem::permissions(path/name,std::filesystem::perms::owner_all);}
    write(path/"root.pem",pem(root.get()));write(path/"a.pem",pem(a.get()));write(path/"a.key",keypem(a_key));write(path/"b.pem",pem(b.get()));write(path/"b.key",keypem(b_key));write(path/"unknown.pem",pem(unknown.get()));write(path/"unknown.key",keypem(unknown_key));
    const auto ae=enrollment(*p,a_key,"server","server:29447",1),be=enrollment(*p,b_key,"client","client:29447",1);
    UniValue snapshot(UniValue::VOBJ),entries(UniValue::VARR);entries.push_back(ae);entries.push_back(be);snapshot.pushKV("version",1);snapshot.pushKV("organization","org-modelnet");snapshot.pushKV("epoch",1);snapshot.pushKV("expires_at",static_cast<int64_t>(std::time(nullptr)+1800));snapshot.pushKV("entries",entries);
    auto install=[&](const UniValue& document){auto encoded=canonical(document);write(path/"snapshot.json",encoded);write(path/"authority.txt","BTXCE1\norg-modelnet\n"+std::to_string(num(document,"epoch"))+"\n"+hex(p->hash(Digest::Sha384,bytes_of(encoded)))+"\n");};
    install(snapshot);
    auto manifest=[&](const std::string& key,const std::string& state,const std::string& network=std::string(64,'a')){
        UniValue m(UniValue::VOBJ),c(UniValue::VOBJ);m.pushKV("version",1);m.pushKV("mode","PUBLIC_TEST");
        c.pushKV("profile","PUBLIC_TEST");c.pushKV("network",network);c.pushKV("certificate_file",(path/(key+".pem")).string());c.pushKV("private_key_file",(path/(key+".key")).string());c.pushKV("trust_roots_file",(path/"root.pem").string());c.pushKV("tls_qualification_id","TEST_ONLY");c.pushKV("expected_peers",entries);c.pushKV("enrollment_snapshot",(path/"snapshot.json").string());c.pushKV("enrollment_state_file",(path/state/"enrollment.state").string());c.pushKV("enrollment_authority_checkpoint",(path/"authority.txt").string());c.pushKV("enrollment_authority_uid",static_cast<uint64_t>(geteuid()));m.pushKV("modelnet",c);return m;
    };
    auto ma=manifest("a","state-a"),mb=manifest("b","state-b");write(path/"a.json",canonical(ma));write(path/"b.json",canonical(mb));
    // Public behavior remains independently usable before any explicit selection.
    {Pq1Context public_a,public_b;std::string err;check(public_a.Ready()&&public_b.Ready()&&!public_a.EnrolledRuntime(),"public context independent");check(public_a.LoadSelfSignedMlDsa(pem(a.get()),keypem(a_key),err)&&public_b.LoadSelfSignedMlDsa(pem(b.get()),keypem(b_key),err),"public TLS identity unchanged");NegotiatedPq1 n;check(HandshakePair(public_a,public_b,n,err)&&IsStrictPq1(n),"public strict PQ1 compatibility");}
    // A failed explicit selection must latch failure, never select public defaults.
    {const auto child=fork();check(child>=0,"selection fail-closed child");if(child==0){std::string err;const bool failed=!ConfigurePq1CryptoRuntime((path/"missing.json").string(),err);Pq1Context context;_exit(failed&&!context.Ready()?0:1);}int status=0;waitpid(child,&status,0);check(WIFEXITED(status)&&WEXITSTATUS(status)==0,"failed explicit provider selection cannot fall back");}
    std::string err;check(ConfigurePq1CryptoRuntime((path/"a.json").string(),err),"production runtime selection");
    Pq1Context server;auto runtime_b=std::make_shared<Pq1ApprovedRuntime>((path/"b.json").string());Pq1Context client(runtime_b);
    check(server.Ready()&&server.EnrolledRuntime()&&client.Ready(),"default context is runtime bound");
    check(!server.LoadSelfSignedMlDsa(pem(b.get()),keypem(b_key),err),"approved identity cannot be replaced by public path");
    check(!ConfigurePq1CryptoRuntime("",err),"configured profile cannot be downgraded");
    Pair pair(server,client);pair.handshake();
    check(!Pq1AuthorizeIo(pair.server,err),"application data denied before enrollment binding");
    check(pair.bind(server,client),"enrolled endpoint and exporter binding");
    check(Pq1AuthorizeIo(pair.server,err)&&Pq1AuthorizeIo(pair.client,err),"enrolled session authorized");
    const auto storage=SelectedModelStorageProvider();check(storage!=nullptr,"native approved storage provider selected");
    auto secret=storage->random(32);Bytes plain(65536);for(size_t i=0;i<plain.size();++i)plain[i]=i%251;
    Bytes encrypted,decrypted;
    check(WrapReleaseArtifact({secret.data(),secret.size()},{plain.data(),plain.size()},encrypted,err),"native runtime-selected AES-GCM artifact write");
    const auto response=std::string("HTTP/1.1 200 OK\r\nContent-Length: ")+std::to_string(encrypted.size())+"\r\n\r\n"+std::string(encrypted.begin(),encrypted.end());
    auto sending=std::async(std::launch::async,[&]{std::string e;return SslWriteAll(pair.server,pair.fd[0],response,5000,nullptr,e);});
    const auto received=SslReadHttp(pair.client,pair.fd[1],response.size()+1024,5000,nullptr,&err);
    check(sending.get()&&received==response,"actual ModelNet HTTP artifact exchange over enrolled PQ TLS");
    check(UnwrapReleaseArtifact({secret.data(),secret.size()},{encrypted.data(),encrypted.size()},decrypted,err)&&decrypted==plain,"native selected storage reader returns exact artifact");
    Bytes second;check(WrapBtxEnc3(*storage,{secret.data(),secret.size()},{plain.data(),plain.size()},second,err)&&second!=encrypted,"independent artifact salt/key/nonce");
    for(size_t offset:{size_t(6),size_t(8),size_t(40),size_t(48),size_t(60),encrypted.size()-1}){auto corrupt=encrypted;corrupt[offset]^=1;decrypted.assign(8,0x31);check(!UnwrapBtxEnc3(*storage,{secret.data(),secret.size()},{corrupt.data(),corrupt.size()},decrypted,err)&&decrypted.empty(),"tampered artifact exposes no plaintext");}
    auto wrong=storage->random(32);check(!UnwrapBtxEnc3(*storage,{wrong.data(),wrong.size()},{encrypted.data(),encrypted.size()},decrypted,err),"wrong storage secret rejected");
    auto legacy_key=HkdfSha384({secret.data(),secret.size()},{},{reinterpret_cast<const unsigned char*>("BTX/ReleaseCipher/v1"),20},32);
    // Exact historical format; fixed nonce is a deterministic test vector only.
    Bytes nonce(24,0x19),legacy{'B','T','X','E','N','C','2',0},cipher;
    check(XChaCha20Poly1305Encrypt({legacy_key.data(),legacy_key.size()},{nonce.data(),nonce.size()},{},{plain.data(),plain.size()},cipher),"historical cipher vector");legacy.insert(legacy.end(),nonce.begin(),nonce.end());legacy.insert(legacy.end(),cipher.begin(),cipher.end());
    check(!UnwrapReleaseArtifact({secret.data(),secret.size()},{legacy.data(),legacy.size()},decrypted,err),"legacy decoding requires explicit recovery conversion");
    Bytes converted;check(MigrateBtxEnc2To3(*storage,{secret.data(),secret.size()},{legacy.data(),legacy.size()},converted,err),"authenticated native legacy migration");check(UnwrapBtxEnc3(*storage,{secret.data(),secret.size()},{converted.data(),converted.size()},decrypted,err)&&decrypted==plain,"migrated artifact authenticates unchanged bytes");
    auto corrupted=legacy;corrupted.back()^=1;check(!MigrateBtxEnc2To3(*storage,{secret.data(),secret.size()},{corrupted.data(),corrupted.size()},converted,err)&&converted.empty(),"invalid legacy ciphertext never emits new artifact");
    check(LooksLikeReleaseEnvelope({reinterpret_cast<const unsigned char*>("BTXENC9\0"),8}),"unknown encrypted version cannot downgrade to plaintext");
    if(argc>=2){
        const auto manifest_path=(path/"a.json").string();
        check(run_tool(argv[1],{"csr","--manifest",manifest_path,"--output-directory",(path/"identity").string(),"--organization","org-modelnet","--node","new-node"}),"actual native enrollment CSR utility");
        check(std::filesystem::exists(path/"identity/request.pem")&&std::filesystem::exists(path/"identity/provenance.json"),"CSR and key provenance committed");
        check(!run_tool(argv[1],{"csr","--manifest",manifest_path,"--output-directory",(path/"identity").string(),"--organization","org-modelnet","--node","new-node"}),"CSR utility cannot silently replace identity");
        check(run_tool(argv[1],{"secret","--manifest",manifest_path,"--destination",(path/"new-secret").string()}),"native secret generation utility");
        check(readfile((path/"new-secret").string(),32,true).size()==32,"release secret private file");
        write(path/"legacy.enc",std::string(legacy.begin(),legacy.end()));
        write(path/"release-secret",std::string(reinterpret_cast<const char*>(secret.data()),secret.size()));
        const auto source_digest=hex(p->hash(Digest::Sha384,legacy));
        std::vector<std::string> command{"migrate","--manifest",manifest_path,"--source",(path/"legacy.enc").string(),"--source-sha384",source_digest,"--secret-file",(path/"release-secret").string(),"--destination",(path/"converted.enc").string()};
        check(run_tool(argv[1],command),"actual native authenticated migration utility");
        const auto output=readfile((path/"converted.enc").string(),RELEASE_WRAP_MAX_BYTES,true);
        check(UnwrapBtxEnc3(*storage,{secret.data(),secret.size()},{output.data(),output.size()},decrypted,err)&&decrypted==plain,"CLI migration authenticates exact artifact");
        check(readfile((path/"legacy.enc").string(),RELEASE_WRAP_MAX_BYTES)==legacy,"CLI migration preserves source ciphertext");
        check(!run_tool(argv[1],command),"CLI migration never overwrites destination");
        command.back()=(path/"bad.enc").string();command[6]=std::string(96,'0');
        check(!run_tool(argv[1],command)&&!std::filesystem::exists(path/"bad.enc"),"migration preimage mismatch writes nothing");
    }
    if(argc==5)
        check(run_tool(argv[4],{argv[3],"--modeld",argv[2],"--fixture",path.string()},false),
              "real ModelNet daemon transfer and native encrypted release lifecycle");
    {Pair endpoint(server,client);endpoint.handshake();check(!client.AuthorizeSession(endpoint.client,"wrong:29447",err),"endpoint mismatch rejected before payload");}
    auto other=manifest("b","state-other",std::string(64,'b'));write(path/"other.json",canonical(other));
    {auto other_runtime=std::make_shared<Pq1ApprovedRuntime>((path/"other.json").string());Pq1Context other_context(other_runtime);Pair network(server,other_context);network.handshake();check(!network.bind(server,other_context),"network mismatch fails exporter exchange");check(!Pq1AuthorizeIo(network.server,err),"network mismatch releases no application data");}
    auto un=manifest("unknown","state-other");write(path/"unknown.json",canonical(un));
    {auto un_runtime=std::make_shared<Pq1ApprovedRuntime>((path/"unknown.json").string());Pq1Context un_context(un_runtime);Pair denied(server,un_context);denied.handshake();check(!server.AuthorizeSession(denied.server,"",err),"valid PQ certificate with unknown enrollment rejected");check(!Pq1AuthorizeIo(denied.server,err),"unknown organization key cannot send data");}
    UniValue next(UniValue::VOBJ),next_entries(UniValue::VARR);next_entries.push_back(enrollment(*p,a_key,"server","server:29447",2));next_entries.push_back(enrollment(*p,b_key,"client","client:29447",2,true));next.pushKV("version",1);next.pushKV("organization","org-modelnet");next.pushKV("epoch",2);next.pushKV("expires_at",static_cast<int64_t>(std::time(nullptr)+1800));next.pushKV("entries",next_entries);install(next);
    check(!Pq1AuthorizeIo(pair.server,err),"live credential revocation blocks existing session");
    auto restart=manifest("a","state-restart");write(path/"restart.json",canonical(restart));auto restarted=std::make_shared<Pq1ApprovedRuntime>((path/"restart.json").string());Pq1Context restarted_context(restarted);
    {Pair denied(restarted_context,client);denied.handshake();check(!restarted_context.AuthorizeSession(denied.server,"",err),"revoked credential remains denied after restart");}
    write(path/"snapshot.json",canonical(snapshot));
    refused([&]{Pq1ApprovedRuntime rollback((path/"restart.json").string());},"old snapshot cannot restore revoked key after restart");
    check(!Pq1AuthorizeIo(pair.server,err),"revoked session cannot be reauthorized by rollback");
    std::cout<<"ModelNet native runtime/storage checks: "<<checks<<" passed (PUBLIC_TEST; not qualification)\n";
    return 0;
}catch(const std::exception& e){std::cerr<<"ModelNet runtime test failed: "<<e.what()<<'\n';return 1;}}
