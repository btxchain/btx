// Copyright (c) 2026 The BTX developers. MIT software license.
#include <computenet/modelnet_bridge.h>
#include <modelnet/resource_uri.h>
#include <modelnet/store.h>
#include <algorithm>
#include <array>
#include <cerrno>
#include <set>
#include <optional>
#include <utility>
#ifndef _WIN32
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
#endif

namespace computenet {
namespace cc=btx::cryptocore;
namespace {
void Require(bool ok,ErrorCode code,const char* text){if(!ok)throw Error(code,text);}
void LE(Bytes& out,std::uint64_t n,unsigned count){for(unsigned i=0;i<count;++i)out.push_back(n>>(8*i));}
modelnet::Digest48 Digest48(const cc::Bytes& bytes){Require(bytes.size()==48,ErrorCode::CryptoCoreUnavailable,"invalid CryptoCore SHA-384 result");modelnet::Digest48 out;std::copy(bytes.begin(),bytes.end(),out.data.begin());return out;}
modelnet::Digest48 DomainHash(const CryptoContext& crypto,std::string_view domain,std::span<const std::uint8_t> bytes)
{
    Require(!domain.empty()&&domain.size()<=255,ErrorCode::InvalidArgument,"invalid native digest domain");Bytes input;LE(input,domain.size(),2);input.insert(input.end(),domain.begin(),domain.end());LE(input,bytes.size(),8);input.insert(input.end(),bytes.begin(),bytes.end());return Digest48(crypto.Provider()->hash(cc::Digest::Sha384,input));
}
void StrictManifest(const UniValue& value)
{
    Require(value.isObject(),ErrorCode::InvalidArgument,"native manifest object required");
    std::set<std::string> seen;const std::set<std::string> allowed{"model_id","artifact_id","format_profile","execution_profile","files"};
    for(const auto& key:value.getKeys())Require(allowed.contains(key)&&seen.insert(key).second,ErrorCode::InvalidArgument,"unknown or duplicate native manifest field");
    Require(value["model_id"].isStr()&&value["artifact_id"].isStr()&&value["files"].isArray()&&value["files"].size()>0&&value["files"].size()<=1024,ErrorCode::InvalidArgument,"native manifest shape or count invalid");
    for(const auto* key:{"model_id","artifact_id"}){modelnet::Digest48 id;std::string err;Require(modelnet::Digest48::FromHex(value[key].get_str(),id,err)&&!id.IsNull(),ErrorCode::InvalidArgument,"native manifest ID must be canonical SHA-384");}
    for(const auto* key:{"format_profile","execution_profile"})if(value.exists(key)){Require(value[key].isNum(),ErrorCode::InvalidArgument,"native profile integer required");const auto n=ParseUnsigned(value[key].getValStr(),2);Require(std::string(key)=="format_profile"?n>=1:n<=1,ErrorCode::InvalidArgument,"native profile unsupported");}
    for(const auto& file:value["files"].getValues()){
        Require(file.isObject()&&file.size()==5,ErrorCode::InvalidArgument,"native file record shape invalid");const std::set<std::string> keys{"path","role","size","sha384","pieces_root"};std::set<std::string> got;
        for(const auto& key:file.getKeys())Require(keys.contains(key)&&got.insert(key).second,ErrorCode::InvalidArgument,"unknown or duplicate native file field");
        Require(file["path"].isStr()&&file["path"].get_str().size()<=240&&file["role"].isStr()&&file["role"].get_str().size()<=16&&file["size"].isNum()&&file["sha384"].isStr()&&file["pieces_root"].isStr(),ErrorCode::InvalidArgument,"invalid native file field type");
        ParseUnsigned(file["size"].getValStr(),modelnet::MAX_FILE_BYTES);for(const auto* key:{"sha384","pieces_root"}){modelnet::Digest48 id;std::string err;Require(modelnet::Digest48::FromHex(file[key].get_str(),id,err),ErrorCode::InvalidArgument,"native file commitment invalid");}
    }
}
std::pair<Bytes,Bytes> NativeEncodings(const modelnet::VerifiedManifest& manifest)
{
    Bytes model,artifact;std::string error;Require(modelnet::EncodeModelCore(manifest.core,model,error),ErrorCode::Conflict,"MODELNET_MODEL_CORE_INVALID");Require(modelnet::EncodeArtifactCore(manifest.artifact,artifact,error),ErrorCode::Conflict,"MODELNET_ARTIFACT_CORE_INVALID");return{std::move(model),std::move(artifact)};
}
#ifndef _WIN32
class Fd {
public:
    explicit Fd(int fd=-1):value(fd){}~Fd(){if(value>=0)close(value);}Fd(Fd&& other)noexcept:value(std::exchange(other.value,-1)){}Fd& operator=(Fd&& other)noexcept{if(this!=&other){if(value>=0)close(value);value=std::exchange(other.value,-1);}return *this;}Fd(const Fd&)=delete;Fd& operator=(const Fd&)=delete;int value;
};
std::vector<std::string> Components(const std::string& path,bool absolute)
{
    Require(!path.empty()&&path.size()<=4096&&path.find('\0')==std::string::npos&&path.back()!='/'&&(absolute?path.front()=='/':path.front()!='/'),ErrorCode::UnsafePath,"invalid artifact path");std::vector<std::string> result;std::size_t p=absolute?1:0;
    while(p<path.size()){auto end=path.find('/',p);if(end==std::string::npos)end=path.size();auto part=path.substr(p,end-p);Require(!part.empty()&&part!="."&&part!=".."&&part.size()<=255,ErrorCode::UnsafePath,"artifact path traversal rejected");result.push_back(part);p=end+1;}return result;
}
Fd OpenRoot(const std::string& path)
{
    Fd current(open("/",O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC));Require(current.value>=0,ErrorCode::UnsafePath,"cannot open artifact root");
    for(const auto& part:Components(path,true)){Fd next(openat(current.value,part.c_str(),O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC));Require(next.value>=0,ErrorCode::UnsafePath,"artifact directory symlink or inaccessible path");current=std::move(next);}
    struct stat st{};Require(fstat(current.value,&st)==0&&S_ISDIR(st.st_mode)&&(st.st_uid==0||st.st_uid==geteuid())&&(st.st_mode&0022)==0,ErrorCode::UnsafePath,"artifact staging root ownership/mode unsafe");return current;
}
Fd OpenFile(int root,const std::string& relative)
{
    std::string err;Require(modelnet::IsPortableRelPath(relative,err),ErrorCode::UnsafePath,"unsafe ModelNet relative path");auto parts=Components(relative,false);Fd directory(fcntl(root,F_DUPFD_CLOEXEC,3));Require(directory.value>=0,ErrorCode::ResourceExhausted,"artifact directory fd unavailable");
    for(std::size_t i=0;i+1<parts.size();++i){Fd next(openat(directory.value,parts[i].c_str(),O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC));Require(next.value>=0,ErrorCode::UnsafePath,"artifact ancestor symlink rejected");directory=std::move(next);}
    Fd file(openat(directory.value,parts.back().c_str(),O_RDONLY|O_NOFOLLOW|O_CLOEXEC|O_NONBLOCK));Require(file.value>=0,ErrorCode::UnsafePath,"artifact file symlink or unreadable file");return file;
}
struct Fingerprint {
    dev_t dev{};ino_t inode{};off_t size{};mode_t mode{};uid_t owner{};nlink_t links{};timespec modified{},changed{};
};
Fingerprint FingerprintFd(int fd)
{
    struct stat st{};Require(fstat(fd,&st)==0&&S_ISREG(st.st_mode)&&st.st_nlink==1&&(st.st_mode&0022)==0&&(st.st_uid==0||st.st_uid==geteuid()),ErrorCode::UnsafePath,"artifact must be owned, regular, non-writable-by-others and not hardlinked");
    Fingerprint out;out.dev=st.st_dev;out.inode=st.st_ino;out.size=st.st_size;out.mode=st.st_mode;out.owner=st.st_uid;out.links=st.st_nlink;
#if defined(__APPLE__)
    out.modified=st.st_mtimespec;out.changed=st.st_ctimespec;
#else
    out.modified=st.st_mtim;out.changed=st.st_ctim;
#endif
    return out;
}
bool Same(const Fingerprint& a,const Fingerprint& b){return a.dev==b.dev&&a.inode==b.inode&&a.size==b.size&&a.mode==b.mode&&a.owner==b.owner&&a.links==b.links&&a.modified.tv_sec==b.modified.tv_sec&&a.modified.tv_nsec==b.modified.tv_nsec&&a.changed.tv_sec==b.changed.tv_sec&&a.changed.tv_nsec==b.changed.tv_nsec;}
class PieceTree {
public:
    explicit PieceTree(const CryptoContext& c):crypto(c){piece.reserve(modelnet::PIECE_SIZE);}
    void Add(std::span<const std::uint8_t> bytes){while(!bytes.empty()){const auto count=std::min<std::size_t>(modelnet::PIECE_SIZE-piece.size(),bytes.size());piece.insert(piece.end(),bytes.begin(),bytes.begin()+count);bytes=bytes.subspan(count);if(piece.size()==modelnet::PIECE_SIZE)Flush();}}
    modelnet::Digest48 Finish(){if(!piece.empty())Flush();if(count==0)return DomainHash(crypto,"BTX/ModelEmpty/v2",{});std::uint64_t target=1;while(target<count)target<<=1;while(count<target){Bytes pad;LE(pad,count,8);Push(DomainHash(crypto,"BTX/ModelChunkPad/v2",pad));}for(const auto& digest:stack)if(digest)return *digest;throw Error(ErrorCode::Conflict,"piece root unavailable");}
private:
    const CryptoContext& crypto;Bytes piece;std::uint64_t count{0};std::array<std::optional<modelnet::Digest48>,64> stack{};
    void Flush(){Bytes body;body.reserve(piece.size()+12);LE(body,count,8);LE(body,piece.size(),4);body.insert(body.end(),piece.begin(),piece.end());Push(DomainHash(crypto,"BTX/ModelChunk/v2",body));piece.clear();}
    void Push(modelnet::Digest48 digest){std::size_t level=0;std::uint64_t position=count++;while(position&1){Require(level<stack.size()&&stack[level].has_value(),ErrorCode::Conflict,"piece tree internal state invalid");Bytes body(stack[level]->data.begin(),stack[level]->data.end());body.insert(body.end(),digest.data.begin(),digest.data.end());digest=DomainHash(crypto,"BTX/ModelChunkNode/v2",body);stack[level].reset();position>>=1;++level;}Require(level<stack.size(),ErrorCode::ResourceExhausted,"piece tree limit exceeded");stack[level]=digest;}
};
#endif
} // namespace
struct VerifiedModelArtifact::Impl {
    ModelArtifactBinding binding;
#ifndef _WIN32
    struct File {Fd descriptor;Fingerprint initial;};
    Fd root;
    std::vector<File> files;
#endif
};
VerifiedModelArtifact::VerifiedModelArtifact(std::unique_ptr<Impl> impl):m_impl(std::move(impl)){}
VerifiedModelArtifact::~VerifiedModelArtifact()=default;
VerifiedModelArtifact::VerifiedModelArtifact(VerifiedModelArtifact&&)noexcept=default;
VerifiedModelArtifact& VerifiedModelArtifact::operator=(VerifiedModelArtifact&&)noexcept=default;
const ModelArtifactBinding& VerifiedModelArtifact::Binding()const noexcept{return m_impl->binding;}
void VerifiedModelArtifact::Recheck()const
{
    Require(static_cast<bool>(m_impl),ErrorCode::InvalidState,"artifact handle has been moved");
#ifdef _WIN32
    throw Error(ErrorCode::SandboxUnavailable,"artifact descriptors unqualified on Windows");
#else
    for(std::size_t i=0;i<m_impl->files.size();++i){const auto& f=m_impl->files[i];Require(Same(f.initial,FingerprintFd(f.descriptor.value)),ErrorCode::Conflict,"ARTIFACT_CHANGED_AFTER_HASH");auto current=OpenFile(m_impl->root.value,m_impl->binding.files[i].relative_path);Require(Same(f.initial,FingerprintFd(current.value)),ErrorCode::Conflict,"ARTIFACT_PATH_REPLACED_AFTER_HASH");}
#endif
}
int VerifiedModelArtifact::DuplicateReadOnlyFd(std::size_t index)const
{
    Recheck();Require(index<m_impl->binding.files.size(),ErrorCode::InvalidArgument,"artifact index out of bounds");
#ifdef _WIN32
    throw Error(ErrorCode::SandboxUnavailable,"artifact descriptors unqualified on Windows");
#else
    const int fd=fcntl(m_impl->files[index].descriptor.value,F_DUPFD_CLOEXEC,3);Require(fd>=0,ErrorCode::ResourceExhausted,"artifact duplicate fd unavailable");return fd;
#endif
}
modelnet::Digest48 ModelManifestDigest(const CryptoContext& crypto,const modelnet::VerifiedManifest& manifest)
{
    const auto [model,artifact]=NativeEncodings(manifest);Bytes body;LE(body,model.size(),8);body.insert(body.end(),model.begin(),model.end());LE(body,artifact.size(),8);body.insert(body.end(),artifact.begin(),artifact.end());return DomainHash(crypto,"BTX/ComputeNet/ModelManifest/v1",body);
}
VerifiedModelArtifact VerifyModelArtifact(std::shared_ptr<CryptoContext> crypto,const Id& genesis,const ModelArtifactRequest& request)
{
    Require(crypto&&!IsZero(genesis)&&request.network_genesis==genesis,ErrorCode::WrongGenesis,"artifact request belongs to another network");Require(!IsZero(request.runtime_artifact_sha256)&&!IsZero(request.input_sha256)&&!IsZero(request.policy_sha256)&&!request.expected_manifest_sha384.IsNull(),ErrorCode::InvalidArgument,"artifact request must pin distinct runtime/input/policy/manifest identities");
    Require(request.maximum_files>0&&request.maximum_files<=1024&&request.maximum_total_bytes>0&&request.maximum_total_bytes<=(1ULL<<40),ErrorCode::InvalidArgument,"artifact verification limits invalid");
    StrictManifest(request.manifest);Require(request.manifest["files"].size()<=request.maximum_files,ErrorCode::ResourceExhausted,"artifact file count exceeds operator cap");
    modelnet::Resource resource;std::string error;Require(modelnet::DecodeResource(request.resource_uri,resource,error),ErrorCode::Conflict,"MODELNET_RESOURCE_URI_INVALID");Require(resource.Uri()==request.resource_uri&&(resource.kind==modelnet::ResourceKind::MODEL||resource.kind==modelnet::ResourceKind::ARTIFACT),ErrorCode::Conflict,"canonical native model or artifact URI required");
    modelnet::VerifiedManifest manifest;Require(modelnet::VerifyManifestAgainstRequest(request.manifest,resource.digest,manifest,error),ErrorCode::Conflict,"MODELNET_MANIFEST_ID_MISMATCH");
    Require((resource.kind==modelnet::ResourceKind::MODEL?manifest.model_id:manifest.artifact_id)==resource.digest,ErrorCode::Conflict,"MODELNET_RESOURCE_KIND_SUBSTITUTION");
    const auto [model_bytes,artifact_bytes]=NativeEncodings(manifest);Require(DomainHash(*crypto,"BTX/ModelCore/v2",model_bytes)==manifest.model_id&&DomainHash(*crypto,"BTX/Artifact/v2",artifact_bytes)==manifest.artifact_id,ErrorCode::Conflict,"CRYPTOCORE_MODELNET_ID_MISMATCH");
    const auto manifest_digest=ModelManifestDigest(*crypto,manifest);Require(manifest_digest==request.expected_manifest_sha384,ErrorCode::Conflict,"MODELNET_CANONICAL_MANIFEST_MISMATCH");
    auto impl=std::make_unique<VerifiedModelArtifact::Impl>();auto& binding=impl->binding;binding.network_genesis=genesis;binding.resource_uri=request.resource_uri;binding.native_model_id=manifest.model_id;binding.native_artifact_id=manifest.artifact_id;binding.canonical_manifest_sha384=manifest_digest;binding.runtime_artifact_sha256=request.runtime_artifact_sha256;binding.input_sha256=request.input_sha256;binding.policy_sha256=request.policy_sha256;
#ifdef _WIN32
    throw Error(ErrorCode::SandboxUnavailable,"ModelNet staged descriptor isolation unqualified on Windows");
#else
    impl->root=OpenRoot(request.staged_directory);std::uint64_t total=0;
    for(const auto& file:manifest.core.files){Require(file.size<=request.maximum_total_bytes-total,ErrorCode::ResourceExhausted,"artifact byte budget exceeded");total+=file.size;auto fd=OpenFile(impl->root.value,file.path);const auto initial=FingerprintFd(fd.value);Require(initial.size>=0&&static_cast<std::uint64_t>(initial.size)==file.size,ErrorCode::Conflict,"MODELNET_FILE_SIZE_MISMATCH");
        std::uint64_t offset=0;PieceTree tree(*crypto);const auto sha=crypto->Provider()->hash_stream(cc::Digest::Sha384,[&](std::span<std::uint8_t> buffer)->std::size_t{ssize_t n;do{n=pread(fd.value,buffer.data(),buffer.size(),offset);}while(n<0&&errno==EINTR);Require(n>=0,ErrorCode::Conflict,"MODELNET_FILE_READ_FAILED");if(n>0){Require(static_cast<std::uint64_t>(n)<=file.size-offset,ErrorCode::Conflict,"ARTIFACT_CHANGED_DURING_HASH");offset+=n;tree.Add(buffer.first(n));}return n;},std::max<std::uint64_t>(1,file.size));
        const auto after=FingerprintFd(fd.value);Require(Same(initial,after)&&offset==file.size,ErrorCode::Conflict,"ARTIFACT_CHANGED_DURING_HASH");const auto digest=Digest48(sha),root=tree.Finish();Require(digest==file.sha384&&root==file.pieces_root,ErrorCode::Conflict,"MODELNET_FILE_DIGEST_OR_PIECES_MISMATCH");
        // Re-resolve only to detect path replacement; the validated fd is retained.
        auto current=OpenFile(impl->root.value,file.path);Require(Same(initial,FingerprintFd(current.value)),ErrorCode::Conflict,"ARTIFACT_PATH_CHANGED_DURING_HASH");binding.files.push_back({file.path,file.size,digest,root});impl->files.push_back({std::move(fd),initial});
    }
    const Fields ids{{"genesis",Hex(genesis)},{"resource_uri",binding.resource_uri},{"model_id",manifest.model_id.Hex()},{"artifact_id",manifest.artifact_id.Hex()},{"manifest_sha384",manifest_digest.Hex()},{"runtime_sha256",Hex(binding.runtime_artifact_sha256)},{"input_sha256",Hex(binding.input_sha256)},{"policy_sha256",Hex(binding.policy_sha256)}};binding.binding_id=crypto->Hash(EncodeFields(ids));VerifiedModelArtifact verified(std::move(impl));verified.Recheck();return verified;
#endif
}
} // namespace computenet
