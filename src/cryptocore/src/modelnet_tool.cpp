// Copyright (c) 2026 The BTX developers. MIT license.
#include "tls_qualification.hpp"
#include <modelnet/crypto.h>
#include <util/translation.h>
const TranslateFn G_TRANSLATION_FUN{nullptr};
#include <openssl/core_names.h>
#include <openssl/pem.h>
#include <openssl/x509.h>
#include <map>

namespace {
std::map<std::string,std::string> arguments(int argc, char** argv)
{
    require(argc >= 4 && (argc % 2) == 0, "usage: btx-modelnet-crypto csr|secret|migrate --manifest FILE [--field VALUE ...]");
    std::map<std::string,std::string> out;
    for (int i = 2; i < argc; i += 2)
        require(std::string(argv[i]).starts_with("--") && out.emplace(argv[i]+2, argv[i+1]).second,
                "duplicate or invalid option");
    return out;
}
void exact(const std::map<std::string,std::string>& args, std::initializer_list<const char*> names)
{
    require(args.size() == names.size(), "missing or unexpected option");
    for (const auto* name : names) require(args.count(name), "missing option");
}
void csr(Provider& provider, const std::map<std::string,std::string>& args)
{
    exact(args, {"manifest", "output-directory", "organization", "node"});
    const auto& organization = args.at("organization");
    const auto& node = args.at("node");
    ref(organization); ref(node);
    auto key = provider.generate_key(Algorithm::MlDsa44);
    std::unique_ptr<X509_REQ, decltype(&X509_REQ_free)> request(X509_REQ_new_ex(provider.libctx(), provider.properties()), X509_REQ_free);
    require(request && X509_REQ_set_version(request.get(),0) == 1 &&
            X509_REQ_set_pubkey(request.get(), key.native_handle()) == 1, "CSR initialization");
    auto* subject = X509_REQ_get_subject_name(request.get());
    require(X509_NAME_add_entry_by_txt(subject,"O",MBSTRING_ASC,reinterpret_cast<const unsigned char*>(organization.data()),organization.size(),-1,0)==1 &&
            X509_NAME_add_entry_by_txt(subject,"CN",MBSTRING_ASC,reinterpret_cast<const unsigned char*>(node.data()),node.size(),-1,0)==1,
            "CSR subject");
    std::unique_ptr<EVP_MD_CTX, decltype(&EVP_MD_CTX_free)> md(EVP_MD_CTX_new(),EVP_MD_CTX_free);
    EVP_PKEY_CTX* signature = nullptr;
    require(md && EVP_DigestSignInit_ex(md.get(),&signature,nullptr,provider.libctx(),provider.properties(),key.native_handle(),nullptr)==1 &&
            X509_REQ_sign_ctx(request.get(),md.get())>0, "CSR signature");
    if (provider.mode()==Mode::Approved) {
        int approved = 0;
        OSSL_PARAM params[]{OSSL_PARAM_construct_int(OSSL_ALG_PARAM_FIPS_APPROVED_INDICATOR,&approved),OSSL_PARAM_construct_end()};
        if (!signature || EVP_PKEY_CTX_get_params(signature,params)!=1 || approved!=1) {
            provider.fail_closed(); bad("CSR signature is not an approved service");
        }
    }
    require(X509_REQ_verify_ex(request.get(),key.native_handle(),provider.libctx(),provider.properties())==1,
            "CSR verification failed");
    std::unique_ptr<BIO, decltype(&BIO_free)> key_bio(BIO_new(BIO_s_mem()), BIO_free), csr_bio(BIO_new(BIO_s_mem()), BIO_free);
    struct WipeKeyBio {
        BIO* bio;
        ~WipeKeyBio() {
            if (!bio) return;
            char* data = nullptr;
            const long len = BIO_get_mem_data(bio, &data);
            if (data && len > 0) OPENSSL_cleanse(data, static_cast<size_t>(len));
        }
    } wipe_key_bio{key_bio.get()};
    require(key_bio && csr_bio && PEM_write_bio_PrivateKey(key_bio.get(),key.native_handle(),nullptr,nullptr,0,nullptr,nullptr)==1 &&
            PEM_write_bio_X509_REQ(csr_bio.get(),request.get())==1, "CSR/key PEM encoding");
    char *key_data = nullptr, *csr_data = nullptr;
    const long key_length=BIO_get_mem_data(key_bio.get(),&key_data), csr_length=BIO_get_mem_data(csr_bio.get(),&csr_data);
    require(key_length>0 && csr_length>0, "CSR/key PEM bytes");
    std::filesystem::path target(args.at("output-directory"));
    Fd parent(directory(target.parent_path(),false));
    require(mkdirat(parent.n,target.filename().c_str(),0700)==0, "identity output directory already exists or unavailable");
    createfile(target.string(),"key.pem",{reinterpret_cast<unsigned char*>(key_data),static_cast<size_t>(key_length)});
    createfile(target.string(),"request.pem",{reinterpret_cast<unsigned char*>(csr_data),static_cast<size_t>(csr_length)});
    UniValue provenance(UniValue::VOBJ);
    provenance.pushKV("version",1); provenance.pushKV("organization",organization); provenance.pushKV("node",node);
    provenance.pushKV("algorithm","ML-DSA-44"); provenance.pushKV("purpose","MODELNET_TRANSPORT");
    provenance.pushKV("origin","PROVIDER_GENERATED"); provenance.pushKV("mode",provider.mode()==Mode::Approved?"APPROVED":"PUBLIC_TEST");
    provenance.pushKV("provider_version",provider.evidence().provider_version);
    provenance.pushKV("qualification_id",provider.evidence().deployment_qualification_id);
    provenance.pushKV("spki_sha384",hex(provider.hash(Digest::Sha384,provider.export_public_der(key))));
    provenance.pushKV("request_sha384",hex(provider.hash(Digest::Sha384,{reinterpret_cast<unsigned char*>(csr_data),static_cast<size_t>(csr_length)})));
    provenance.pushKV("enrolled",false);
    createfile(target.string(),"provenance.json",bytes_of(canonical(provenance)));
    require(fsync(parent.n)==0,"identity directory durability");
    std::cout << provenance.write() << '\n';
}
void migrate(Provider& provider, const std::map<std::string,std::string>& args)
{
    exact(args,{"manifest","source","source-sha384","secret-file","destination"});
    auto source=readfile(args.at("source"),modelnet::RELEASE_WRAP_MAX_BYTES);
    require(hex(provider.hash(Digest::Sha384,source))==args.at("source-sha384"),"legacy artifact preimage mismatch");
    auto key=secret_file(args.at("secret-file"));
    Bytes wrapped;
    std::string error;
    require(modelnet::MigrateBtxEnc2To3(provider,{key.data(),key.size()},{source.data(),source.size()},wrapped,error),
            "legacy authentication or approved conversion failed");
    std::filesystem::path destination(args.at("destination"));
    require(destination!=std::filesystem::path(args.at("source")),"migration source must be preserved");
    createfile(destination.parent_path().string(),destination.filename().string(),wrapped);
    UniValue result(UniValue::VOBJ);
    result.pushKV("version",1); result.pushKV("source_format","BTXENC2"); result.pushKV("destination_format","BTXENC3");
    result.pushKV("source_sha384",args.at("source-sha384")); result.pushKV("destination_sha384",hex(provider.hash(Digest::Sha384,wrapped)));
    result.pushKV("source_preserved",true); result.pushKV("plaintext_written",false);
    result.pushKV("source_decoder_approved",false); result.pushKV("destination_provider_approved",provider.mode()==Mode::Approved);
    result.pushKV("release_secret_origin","IMPORTED_UNQUALIFIED");
    std::cout << result.write() << '\n';
}
void secret(Provider& provider, const std::map<std::string,std::string>& args)
{
    exact(args,{"manifest","destination"});
    auto material = provider.random(32);
    std::filesystem::path destination(args.at("destination"));
    createfile(destination.parent_path().string(),destination.filename().string(),material);
    UniValue provenance(UniValue::VOBJ);
    provenance.pushKV("version",1); provenance.pushKV("purpose","MODELNET_RELEASE_SECRET");
    provenance.pushKV("origin","PROVIDER_GENERATED");
    provenance.pushKV("mode",provider.mode()==Mode::Approved?"APPROVED":"PUBLIC_TEST");
    provenance.pushKV("qualification_id",provider.evidence().deployment_qualification_id);
    provenance.pushKV("module_sha256",provider.evidence().module_sha256);
    provenance.pushKV("sha384",hex(provider.hash(Digest::Sha384,material)));
    provenance.pushKV("enrolled",false);
    createfile(destination.parent_path().string(),destination.filename().string()+".provenance.json",bytes_of(canonical(provenance)));
    std::cout << provenance.write() << '\n';
}
}
int main(int argc,char** argv)
{
    try {
        const auto args=arguments(argc,argv);
        require(args.count("manifest"),"manifest required");
        auto raw=readfile(args.at("manifest"),1024*1024);
        auto manifest=parse({raw.begin(),raw.end()});
        auto cfg=config(manifest); cfg.max_operation_bytes=modelnet::RELEASE_WRAP_MAX_BYTES+1024;
        if(cfg.mode==Mode::Approved){raw=readfile(args.at("manifest"),1024*1024,false,true);manifest=parse({raw.begin(),raw.end()});cfg=config(manifest);cfg.max_operation_bytes=modelnet::RELEASE_WRAP_MAX_BYTES+1024;}
        Provider provider(cfg);
        const auto operation=std::string(argv[1]);
        RequireQualifiedService(provider,manifest,operation=="csr"?"modelnet_identity":operation=="secret"?"modelnet_storage":"modelnet_storage_migration");
        if(std::string(argv[1])=="csr")csr(provider,args);
        else if(std::string(argv[1])=="secret")secret(provider,args);
        else if(std::string(argv[1])=="migrate")migrate(provider,args);
        else bad("unknown ModelNet crypto operation");
        return 0;
    } catch(const std::exception& e){std::cerr<<"ModelNet crypto rejected: "<<e.what()<<'\n';return 1;}
}
