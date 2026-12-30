// Copyright (c) 2026 The BTX developers. MIT software license.
// Uses the repository's real native resource/manifest/merkle implementations;
// data fixtures are inert bytes and confer no model-execution qualification.
#include <computenet/modelnet_bridge.h>
#include <modelnet/resource_uri.h>
#include <modelnet/store.h>
#include <util/translation.h>
#include <span.h>
#include <atomic>
#include <chrono>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <functional>
#include <thread>
#ifndef _WIN32
#include <fcntl.h>
#include <unistd.h>
#endif
const TranslateFn G_TRANSLATION_FUN{nullptr};
using namespace computenet;
namespace cc=btx::cryptocore;
namespace {
void Check(bool v,const char* why){if(!v)throw std::runtime_error(why);}
template<typename F>void Refuses(ErrorCode code,F fn){try{fn();}catch(const Error& e){if(e.code()!=code)throw;return;}throw std::runtime_error(std::string("expected ")+ErrorName(code));}
struct Fixture{
    std::shared_ptr<cc::Provider> provider=std::make_shared<cc::Provider>(cc::Config::public_test());
    std::shared_ptr<CryptoContext> crypto=std::make_shared<CryptoContext>(provider,true);
    std::filesystem::path directory;Bytes bytes;modelnet::VerifiedManifest vm;ModelArtifactRequest request;
    explicit Fixture(std::size_t size=1024){
#ifndef _WIN32
        std::string tmpl=(std::filesystem::canonical(std::filesystem::temp_directory_path())/"btx-cn-modelnet-XXXXXX").string();std::vector<char> name(tmpl.begin(),tmpl.end());name.push_back(0);auto* d=mkdtemp(name.data());if(!d)throw std::runtime_error("mkdtemp failed");directory=d;
#else
        throw std::runtime_error("POSIX qualification only");
#endif
        bytes.resize(size);for(std::size_t i=0;i<size;++i)bytes[i]=static_cast<std::uint8_t>((i*17+33)%251);
        {std::ofstream file(directory/"weights.safetensors",std::ios::binary);file.write(reinterpret_cast<const char*>(bytes.data()),bytes.size());}
        auto sha=provider->hash(cc::Digest::Sha384,bytes);modelnet::CoreFile file;file.path="weights.safetensors";file.size=bytes.size();std::copy(sha.begin(),sha.end(),file.sha384.data.begin());file.pieces_root=modelnet::BuildChunkTree(Span<const unsigned char>(bytes.data(),bytes.size())).back().front();vm.core.files.push_back(file);
        Bytes encoded;std::string error;Check(modelnet::EncodeModelCore(vm.core,encoded,error),"native encode model");vm.model_id=modelnet::ModelCoreId(encoded);vm.artifact.model_id=vm.model_id;vm.artifact.files=vm.core.files;Check(modelnet::EncodeArtifactCore(vm.artifact,encoded,error),"native encode artifact");vm.artifact_id=modelnet::ArtifactCoreId(encoded);
        request.network_genesis=crypto->Hash(cc::bytes_of("network"));request.runtime_artifact_sha256=crypto->Hash(cc::bytes_of("runtime executable"));request.input_sha256=crypto->Hash(cc::bytes_of("inference input"));request.policy_sha256=crypto->Hash(cc::bytes_of("operator policy"));Check(modelnet::EncodeResource(modelnet::ResourceKind::MODEL,vm.model_id,request.resource_uri,error),"native resource URI");request.staged_directory=directory.string();request.expected_manifest_sha384=ModelManifestDigest(*crypto,vm);request.manifest=Manifest();request.maximum_total_bytes=100*1024*1024;
    }
    ~Fixture(){std::error_code ec;std::filesystem::remove_all(directory,ec);}
    UniValue Manifest(){UniValue manifest(UniValue::VOBJ),files(UniValue::VARR);manifest.pushKV("model_id",vm.model_id.Hex());manifest.pushKV("artifact_id",vm.artifact_id.Hex());manifest.pushKV("format_profile",vm.core.format_profile);manifest.pushKV("execution_profile",vm.core.execution_profile);for(const auto& file:vm.core.files){UniValue row(UniValue::VOBJ);row.pushKV("path",file.path);row.pushKV("role",modelnet::FileRoleName(file.role));row.pushKV("size",file.size);row.pushKV("sha384",file.sha384.Hex());row.pushKV("pieces_root",file.pieces_root.Hex());files.push_back(row);}manifest.pushKV("files",files);return manifest;}
    VerifiedModelArtifact Verify(){return VerifyModelArtifact(crypto,request.network_genesis,request);}
};
void ValidAndDistinct(){Fixture f;auto verified=f.Verify();const auto& b=verified.Binding();Check(b.files.size()==1&&b.native_model_id==f.vm.model_id&&b.native_artifact_id==f.vm.artifact_id,"native identity preserved");Check(b.files[0].exported_file_sha384!=b.native_model_id&&b.canonical_manifest_sha384!=b.native_model_id&&b.runtime_artifact_sha256==f.request.runtime_artifact_sha256&&!b.execution_authorized,"resource/bytes/runtime/authority separate");const int fd=verified.DuplicateReadOnlyFd(0);
#ifndef _WIN32
        char first{};Check(pread(fd,&first,1,0)==1&&static_cast<std::uint8_t>(first)==f.bytes[0],"validated read-only descriptor");Check((fcntl(fd,F_GETFL)&O_ACCMODE)==O_RDONLY,"descriptor read-only");close(fd);
#endif
}
void PiecesAndEmpty(){Fixture f(modelnet::PIECE_SIZE*2+17);auto v=f.Verify();Check(v.Binding().files[0].pieces_root==f.vm.core.files[0].pieces_root,"streaming padded three-piece root matches native tree");Fixture empty(0);auto zero=empty.Verify();Check(zero.Binding().files[0].size_bytes==0&&zero.Binding().files[0].pieces_root==modelnet::EmptyFileRoot(),"native empty-file identity");}
void WrongNativeIdentity(){Fixture f;auto original=f.request.resource_uri;std::string err;auto wrong=f.vm.model_id;wrong.data[0]^=1;Check(modelnet::EncodeResource(modelnet::ResourceKind::MODEL,wrong,f.request.resource_uri,err),"construct unrelated URI");Refuses(ErrorCode::Conflict,[&]{f.Verify();});f.request.resource_uri=original;f.request.expected_manifest_sha384.data[0]^=1;Refuses(ErrorCode::Conflict,[&]{f.Verify();});}
void ResourceKindAndCanonical(){Fixture f;std::string err;Check(modelnet::EncodeResource(modelnet::ResourceKind::ARTIFACT,f.vm.model_id,f.request.resource_uri,err),"substitution URI");Refuses(ErrorCode::Conflict,[&]{f.Verify();});Check(modelnet::EncodeResource(modelnet::ResourceKind::MODEL,f.vm.model_id,f.request.resource_uri,err),"canonical URI");f.request.resource_uri=f.request.resource_uri.substr(6);Refuses(ErrorCode::Conflict,[&]{f.Verify();});}
void WrongBytesAndBounds(){Fixture f;{std::fstream file(f.directory/"weights.safetensors",std::ios::binary|std::ios::in|std::ios::out);file.put('x');}Refuses(ErrorCode::Conflict,[&]{f.Verify();});Fixture limits;limits.request.maximum_total_bytes=1;Refuses(ErrorCode::ResourceExhausted,[&]{limits.Verify();});auto wrong=limits.request.network_genesis;wrong[0]^=1;Refuses(ErrorCode::WrongGenesis,[&]{VerifyModelArtifact(limits.crypto,wrong,limits.request);});}
void SymlinkAndHardlink(){
#ifndef _WIN32
    Fixture f;std::filesystem::rename(f.directory/"weights.safetensors",f.directory/"actual");Check(symlink("actual",(f.directory/"weights.safetensors").c_str())==0,"create link");Refuses(ErrorCode::UnsafePath,[&]{f.Verify();});std::filesystem::remove(f.directory/"weights.safetensors");Check(link((f.directory/"actual").c_str(),(f.directory/"weights.safetensors").c_str())==0,"create hardlink");Refuses(ErrorCode::UnsafePath,[&]{f.Verify();});
#endif
}
// Linux can stamp file times with the scheduler tick. A write in the same tick
// as the fixture leaves mtime and ctime unchanged, so let the tick pass first.
void DescriptorRecheck(){Fixture f;auto verified=f.Verify();std::this_thread::sleep_for(std::chrono::milliseconds(50));{std::fstream file(f.directory/"weights.safetensors",std::ios::binary|std::ios::in|std::ios::out);file.put('x');}Refuses(ErrorCode::Conflict,[&]{verified.Recheck();});Refuses(ErrorCode::Conflict,[&]{verified.DuplicateReadOnlyFd(0);});}
void ManifestUnknownAndProfile(){Fixture f;f.request.manifest.pushKV("signed_ok",true);Refuses(ErrorCode::InvalidArgument,[&]{f.Verify();});f.request.manifest=f.Manifest();f.request.manifest.pushKVEnd("model_id",f.vm.model_id.Hex());Refuses(ErrorCode::InvalidArgument,[&]{f.Verify();});}
void MutationDuringStreaming(){
#ifndef _WIN32
    Fixture f(12*1024*1024);const int fd=open((f.directory/"weights.safetensors").c_str(),O_WRONLY|O_CLOEXEC);Check(fd>=0,"open mutation fd");std::atomic<bool> done{false},started{false};std::thread writer([&]{char value=1;while(!done){pwrite(fd,&value,1,0);value^=1;started=true;std::this_thread::yield();}});while(!started)std::this_thread::yield();bool changed=false;try{f.Verify();}catch(const Error& e){changed=e.code()==ErrorCode::Conflict&&std::string(e.what()).find("CHANGED_DURING_HASH")!=std::string::npos;}done=true;writer.join();close(fd);Check(changed,"concurrent in-place mutation must be detected from descriptor fingerprint");
#endif
}
} // namespace
int main(){const std::vector<std::pair<const char*,std::function<void()>>> tests{{"native_resource_and_file_identity_separation",ValidAndDistinct},{"streaming_native_merkle_and_empty_file",PiecesAndEmpty},{"native_uri_manifest_substitution",WrongNativeIdentity},{"native_kind_and_canonical_uri",ResourceKindAndCanonical},{"file_digest_budget_genesis",WrongBytesAndBounds},{"symlink_and_hardlink_refusal",SymlinkAndHardlink},{"descriptor_changed_after_hash",DescriptorRecheck},{"manifest_unknown_duplicate_fields",ManifestUnknownAndProfile},{"concurrent_file_change_during_streaming",MutationDuringStreaming}};unsigned failed=0;for(const auto& [name,test]:tests){try{test();std::cout<<"PASS "<<name<<'\n';}catch(const std::exception& e){++failed;std::cout<<"FAIL "<<name<<": "<<e.what()<<'\n';}}std::cout<<"{\"suite\":\"computenet_modelnet_bridge\",\"tests\":"<<tests.size()<<",\"passed\":"<<tests.size()-failed<<",\"failed\":"<<failed<<",\"native_modelnet_apis\":true,\"model_execution_qualified\":false,\"cryptocore_mode\":\"public_test\"}\n";return failed?1:0;}
