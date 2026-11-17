#include "control/windows/WindowsRuntimePeerVerifier.h"
#include <array>
#include <vector>
#include <utility>
#ifdef _WIN32
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <aclapi.h>
#include <sddl.h>
#include <bcrypt.h>
#include <winver.h>
#endif
namespace devour::control {
std::uintptr_t duplicateRegisteredRuntimePipe(std::uintptr_t,const RuntimeEndpointPolicy&,bool) noexcept;
bool runtimePipeSecurityCurrent(std::uintptr_t,const RuntimeEndpointPolicy&) noexcept;
namespace {
#ifdef _WIN32
class Handle final {
public:
    explicit Handle(HANDLE value=nullptr) noexcept:value_(value) {}
    ~Handle(){if(valid())CloseHandle(value_);}
    Handle(const Handle&)=delete;Handle& operator=(const Handle&)=delete;
    Handle(Handle&& other) noexcept:value_(std::exchange(other.value_,nullptr)) {}
    Handle& operator=(Handle&& other) noexcept {
        if(this!=&other){if(valid())CloseHandle(value_);value_=std::exchange(other.value_,nullptr);}return *this;
    }
    HANDLE get() const noexcept{return value_;}
    bool valid() const noexcept{return value_ && value_!=INVALID_HANDLE_VALUE;}
private:HANDLE value_{};
};
std::optional<std::wstring> toWide(const std::string& text) {
    if(text.empty() || text.size()>4096U)return {};
    const auto count=MultiByteToWideChar(CP_UTF8,MB_ERR_INVALID_CHARS,text.data(),static_cast<int>(text.size()),nullptr,0);
    if(count<=0)return {};std::wstring out(static_cast<std::size_t>(count),L'\0');
    if(MultiByteToWideChar(CP_UTF8,MB_ERR_INVALID_CHARS,text.data(),static_cast<int>(text.size()),out.data(),count)!=count)return {};return out;
}
std::optional<std::string> toUtf8(std::wstring_view text) {
    if(text.empty() || text.size()>32768U)return {};
    const auto count=WideCharToMultiByte(CP_UTF8,WC_ERR_INVALID_CHARS,text.data(),static_cast<int>(text.size()),nullptr,0,nullptr,nullptr);
    if(count<=0)return {};std::string out(static_cast<std::size_t>(count),'\0');
    if(WideCharToMultiByte(CP_UTF8,WC_ERR_INVALID_CHARS,text.data(),static_cast<int>(text.size()),out.data(),count,nullptr,nullptr)!=count)return {};return out;
}
bool trustedWriter(PSID sid) {
    if(!sid || !IsValidSid(sid))return false;LPWSTR raw{};if(!ConvertSidToStringSidW(sid,&raw))return false;
    const std::wstring_view text(raw);
    const bool trusted=text==L"S-1-5-18" || text==L"S-1-5-32-544" ||
        text==L"S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464"; // TrustedInstaller
    LocalFree(raw);return trusted;
}
bool protectedAcl(HANDLE file,bool requireProtected=false) {
    PSECURITY_DESCRIPTOR raw{};PSID ownerSid{};PACL acl{};
    if(GetSecurityInfo(file,SE_FILE_OBJECT,OWNER_SECURITY_INFORMATION|DACL_SECURITY_INFORMATION,&ownerSid,nullptr,&acl,nullptr,&raw)!=ERROR_SUCCESS)return false;
    const std::unique_ptr<void,decltype(&LocalFree)> owner(raw,LocalFree);
    SECURITY_DESCRIPTOR_CONTROL control{};DWORD revision{};
    if(!acl || !trustedWriter(ownerSid) || !GetSecurityDescriptorControl(raw,&control,&revision) ||
        (requireProtected && (control&SE_DACL_PROTECTED)==0U))return false;
    constexpr ACCESS_MASK writable=FILE_WRITE_DATA|FILE_APPEND_DATA|FILE_WRITE_EA|FILE_WRITE_ATTRIBUTES|FILE_DELETE_CHILD|
        DELETE|WRITE_DAC|WRITE_OWNER|GENERIC_WRITE|GENERIC_ALL;
    for(DWORD index=0;index<acl->AceCount;++index) {
        void* entry{};if(!GetAce(acl,index,&entry))return false;const auto* header=static_cast<ACE_HEADER*>(entry);
        if((header->AceFlags&INHERIT_ONLY_ACE)!=0U)continue;
        if(header->AceType==ACCESS_DENIED_ACE_TYPE)continue;
        if(header->AceType!=ACCESS_ALLOWED_ACE_TYPE)return false;
        const auto* ace=static_cast<ACCESS_ALLOWED_ACE*>(entry);
        if((ace->Mask&writable)!=0U && !trustedWriter(const_cast<DWORD*>(&ace->SidStart)))return false;
    }
    return true;
}
bool noReparse(HANDLE file,bool directory) noexcept {
    BY_HANDLE_FILE_INFORMATION info{};
    return GetFileType(file)==FILE_TYPE_DISK && GetFileInformationByHandle(file,&info) &&
        (info.dwFileAttributes&FILE_ATTRIBUTE_REPARSE_POINT)==0U &&
        (((info.dwFileAttributes&FILE_ATTRIBUTE_DIRECTORY)!=0U)==directory);
}
bool samePath(std::wstring_view left,std::wstring_view right) noexcept {
    return left.size()==right.size() && CompareStringOrdinal(left.data(),static_cast<int>(left.size()),right.data(),static_cast<int>(right.size()),TRUE)==CSTR_EQUAL;
}
struct PinnedComponent {Handle file;bool directory{},protectedRequired{},rootBoundary{};};
struct PinnedPath {
    std::vector<PinnedComponent> components;
    HANDLE leaf() const noexcept{return components.back().file.get();}
    bool current() const {
        for(const auto& component:components)if(!noReparse(component.file.get(),component.directory) ||
            (component.protectedRequired && !protectedAcl(component.file.get(),component.rootBoundary)))return false;
        return true;
    }
};
std::optional<PinnedPath> pinInstalledFile(const std::string& text,const std::string& rootText) {
    if(!canonicalRuntimeImagePath(text) || !canonicalRuntimeImagePath(rootText))return {};
    const auto path=toWide(text),root=toWide(rootText);if(!path || !root || path->size()<=root->size() ||
        (*path)[root->size()]!=L'\\' || !samePath(std::wstring_view(*path).substr(0,root->size()),*root))return {};
    const auto drive=path->substr(0,3U);if(GetDriveTypeW(drive.c_str())!=DRIVE_FIXED)return {};
    PinnedPath result;std::size_t end=3U;
    for(;;) {
        const bool directory=end<path->size();const auto prefix=path->substr(0,end);
        const bool enforce=end>=root->size(),rootBoundary=end==root->size();
        // No write/delete sharing: an accepted image, receipt or ancestor cannot
        // be replaced/reparsed under the held admission. No fallback on denial.
        const DWORD access=(directory ? FILE_READ_ATTRIBUTES : GENERIC_READ)|(enforce ? READ_CONTROL : 0U);
        Handle file(CreateFileW(prefix.c_str(),access,FILE_SHARE_READ,nullptr,OPEN_EXISTING,
            FILE_FLAG_OPEN_REPARSE_POINT|(directory ? FILE_FLAG_BACKUP_SEMANTICS : 0U),nullptr));
        if(!file.valid() || !noReparse(file.get(),directory) || (enforce && !protectedAcl(file.get(),rootBoundary)))return {};
        result.components.push_back({std::move(file),directory,enforce,rootBoundary});
        if(!directory)break;
        const auto next=path->find(L'\\',end==3U ? 3U : end+1U);end=next==path->npos ? path->size() : next;
    }
    std::array<wchar_t,8192U> finalName{};const auto count=GetFinalPathNameByHandleW(result.leaf(),finalName.data(),static_cast<DWORD>(finalName.size()),FILE_NAME_NORMALIZED|VOLUME_NAME_DOS);
    if(count<5U || count>=finalName.size() || !std::wstring_view(finalName.data(),count).starts_with(L"\\\\?\\") ||
        !samePath(std::wstring_view(finalName.data()+4U,count-4U),*path))return {};
    return result;
}
std::optional<std::vector<std::uint8_t>> readReceipt(HANDLE file) {
    LARGE_INTEGER length{};if(!GetFileSizeEx(file,&length) || length.QuadPart<=0 || length.QuadPart>WindowsFrontendReceiptMaximumBytes)return {};
    std::vector<std::uint8_t> bytes(static_cast<std::size_t>(length.QuadPart));DWORD count{};
    if(!ReadFile(file,bytes.data(),static_cast<DWORD>(bytes.size()),&count,nullptr) || count!=bytes.size())return {};return bytes;
}
struct AlgorithmCloser {void operator()(void* handle) const noexcept {if(handle)BCryptCloseAlgorithmProvider(handle,0U);}};
struct HashCloser {void operator()(void* handle) const noexcept {if(handle)BCryptDestroyHash(handle);}};
std::optional<std::string> sha256(HANDLE file) {
    LARGE_INTEGER length{},begin{};
    if(!GetFileSizeEx(file,&length) || length.QuadPart<=0 || length.QuadPart>256LL*1024LL*1024LL || !SetFilePointerEx(file,begin,nullptr,FILE_BEGIN))return {};
    BCRYPT_ALG_HANDLE algorithm{};if(BCryptOpenAlgorithmProvider(&algorithm,BCRYPT_SHA256_ALGORITHM,nullptr,0U)<0)return {};
    const std::unique_ptr<void,AlgorithmCloser> algorithmOwner(algorithm);
    DWORD objectSize{},returned{};
    if(BCryptGetProperty(algorithm,BCRYPT_OBJECT_LENGTH,reinterpret_cast<PUCHAR>(&objectSize),sizeof(objectSize),&returned,0U)<0 || objectSize>1024U*1024U)return {};
    std::vector<std::uint8_t> object(objectSize);BCRYPT_HASH_HANDLE hash{};
    if(BCryptCreateHash(algorithm,&hash,object.data(),objectSize,nullptr,0U,0U)<0)return {};
    const std::unique_ptr<void,HashCloser> hashOwner(hash);std::array<std::uint8_t,65536U> buffer{};std::uint64_t total{};
    for(;;) {
        DWORD count{};if(!ReadFile(file,buffer.data(),static_cast<DWORD>(buffer.size()),&count,nullptr))return {};
        if(count==0U)break;total+=count;
        if(total>static_cast<std::uint64_t>(length.QuadPart) || BCryptHashData(hash,buffer.data(),count,0U)<0)return {};
    }
    std::array<std::uint8_t,32U> digest{};
    if(total!=static_cast<std::uint64_t>(length.QuadPart) || BCryptFinishHash(hash,digest.data(),static_cast<ULONG>(digest.size()),0U)<0)return {};
    constexpr char hex[]="0123456789abcdef";std::string out;out.reserve(64U);
    for(const auto byte:digest){out.push_back(hex[byte>>4U]);out.push_back(hex[byte&15U]);}return out;
}
std::optional<std::string> imageVersion(const std::string& text) {
    const auto path=toWide(text);if(!path)return {};DWORD ignored{};const auto size=GetFileVersionInfoSizeW(path->c_str(),&ignored);
    if(size==0U || size>1024U*1024U)return {};std::vector<std::uint8_t> data(size);
    if(!GetFileVersionInfoW(path->c_str(),0U,size,data.data()))return {};
    VS_FIXEDFILEINFO* info{};UINT length{};
    if(!VerQueryValueW(data.data(),L"\\",reinterpret_cast<void**>(&info),&length) || !info || length<sizeof(*info) || info->dwSignature!=0xfeef04bdU)return {};
    return std::to_string(HIWORD(info->dwFileVersionMS))+"."+std::to_string(LOWORD(info->dwFileVersionMS))+"."+
        std::to_string(HIWORD(info->dwFileVersionLS))+"."+std::to_string(LOWORD(info->dwFileVersionLS));
}
std::optional<RuntimeIdentity> processIdentity(HANDLE process,HANDLE token,RuntimePeerRole role) {
    if(WaitForSingleObject(process,0U)!=WAIT_TIMEOUT)return {};
    RuntimeIdentity identity;identity.processId=GetProcessId(process);identity.role=role;
    FILETIME creation{},exit{},kernel{},user{};DWORD returned{};TOKEN_STATISTICS stats{};DWORD session{};
    if(!GetProcessTimes(process,&creation,&exit,&kernel,&user) ||
        !GetTokenInformation(token,TokenStatistics,&stats,sizeof(stats),&returned) || returned<sizeof(stats) ||
        !GetTokenInformation(token,TokenSessionId,&session,sizeof(session),&returned) || returned<sizeof(session))return {};
    identity.creationTime=(static_cast<std::uint64_t>(creation.dwHighDateTime)<<32U)|creation.dwLowDateTime;
    identity.logonId=(static_cast<std::uint64_t>(static_cast<std::uint32_t>(stats.AuthenticationId.HighPart))<<32U)|stats.AuthenticationId.LowPart;identity.sessionId=session;
    DWORD needed{};GetTokenInformation(token,TokenUser,nullptr,0U,&needed);if(needed<sizeof(TOKEN_USER) || needed>65536U)return {};
    std::vector<std::uint8_t> tokenUser(needed);
    if(!GetTokenInformation(token,TokenUser,tokenUser.data(),needed,&returned) || returned<sizeof(TOKEN_USER))return {};
    LPWSTR sid{};if(!ConvertSidToStringSidW(reinterpret_cast<TOKEN_USER*>(tokenUser.data())->User.Sid,&sid))return {};
    const auto encodedSid=toUtf8(sid);LocalFree(sid);if(!encodedSid)return {};identity.sid=*encodedSid;
    std::array<wchar_t,32768U> path{};DWORD count=static_cast<DWORD>(path.size());
    if(!QueryFullProcessImageNameW(process,0U,path.data(),&count))return {};const auto encodedPath=toUtf8(std::wstring_view(path.data(),count));
    if(!encodedPath)return {};identity.imagePath=*encodedPath;return identity;
}
struct NativeLifetime final : RuntimePeerLifetime {
    Handle pipe,process,token;
    PinnedPath image,receipt;
    RuntimeEndpointPolicy policy;
    RuntimeIdentity captured;
    bool serverEnd{};
    std::optional<RuntimeIdentity> observe() const noexcept override {
        try {
            ULONG pid{},session{};DWORD available{};
            if(!runtimePipeSecurityCurrent(reinterpret_cast<std::uintptr_t>(pipe.get()),policy) ||
                !PeekNamedPipe(pipe.get(),nullptr,0U,nullptr,&available,nullptr) ||
                !(serverEnd ? GetNamedPipeClientProcessId(pipe.get(),&pid) : GetNamedPipeServerProcessId(pipe.get(),&pid)) ||
                !(serverEnd ? GetNamedPipeClientSessionId(pipe.get(),&session) : GetNamedPipeServerSessionId(pipe.get(),&session)) ||
                pid!=captured.processId || session!=captured.sessionId || !image.current() || !receipt.current())return {};
            HANDLE rawToken{};if(!OpenProcessToken(process.get(),TOKEN_QUERY,&rawToken))return {};
            const Handle currentToken(rawToken);
            auto observed=processIdentity(process.get(),currentToken.get(),captured.role);if(!observed)return {};
            observed->imageSha256=captured.imageSha256;observed->imageVersion=captured.imageVersion;
            return observed;
        } catch(...) {return {};}
    }
};
std::optional<RuntimePeerEvidence> nativeEvidence(const WindowsRuntimePeerConfiguration& configuration,std::uintptr_t raw,RuntimePeerRole role) {
    const bool serverEnd=role==RuntimePeerRole::Frontend;
    Handle pipe(reinterpret_cast<HANDLE>(duplicateRegisteredRuntimePipe(raw,configuration.endpoint,serverEnd)));if(!pipe.valid())return {};
    ULONG pid{},session{};
    if(!(serverEnd ? GetNamedPipeClientProcessId(pipe.get(),&pid) : GetNamedPipeServerProcessId(pipe.get(),&pid)) ||
        !(serverEnd ? GetNamedPipeClientSessionId(pipe.get(),&session) : GetNamedPipeServerSessionId(pipe.get(),&session)))return {};
    Handle process(OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION|SYNCHRONIZE,FALSE,pid));if(!process.valid())return {};
    HANDLE rawToken{};if(!OpenProcessToken(process.get(),TOKEN_QUERY,&rawToken))return {};Handle token(rawToken);
    auto identity=processIdentity(process.get(),token.get(),role);
    if(!identity || identity->processId!=pid || identity->sessionId!=session || identity->principal()!=configuration.endpoint.principal)return {};
    const auto& receiptPath=role==RuntimePeerRole::Runtime ? configuration.runtimeReceiptPath : configuration.frontendReceiptPath;
    auto receipt=pinInstalledFile(receiptPath,configuration.installedRoot);if(!receipt)return {};
    const auto receiptBytes=readReceipt(receipt->leaf());if(!receiptBytes)return {};
    const auto pins=decodeWindowsFrontendReceipt(*receiptBytes);if(!pins || pins->role!=role || pins->installedImagePath!=identity->imagePath)return {};
    auto image=pinInstalledFile(identity->imagePath,configuration.installedRoot);if(!image)return {};
    const auto digest=sha256(image->leaf()),version=imageVersion(identity->imagePath);if(!digest || !version)return {};
    identity->imageSha256=*digest;identity->imageVersion=*version;
    if(!runtimeImageMatchesReceipt(*identity,*pins))return {};
    auto lifetime=std::make_shared<NativeLifetime>();lifetime->pipe=std::move(pipe);lifetime->process=std::move(process);lifetime->token=std::move(token);
    lifetime->image=std::move(*image);lifetime->receipt=std::move(*receipt);lifetime->policy=configuration.endpoint;
    lifetime->captured=*identity;lifetime->serverEnd=serverEnd;
    if(!lifetime->observe())return {};
    return RuntimePeerEvidence{*identity,*pins,std::move(lifetime),configuration.endpoint.pipeName,true,true,true,true,true,false};
}
#endif
}
WindowsRuntimePeerVerifier::WindowsRuntimePeerVerifier(WindowsRuntimePeerConfiguration configuration)
    :policy_(configuration.endpoint),expectedTrustEpoch_(configuration.expectedTrustEpoch),
      expectedServiceSha256_(configuration.expectedServiceSha256),capture_([configuration=std::move(configuration)](auto pipe,auto role)->std::optional<RuntimePeerEvidence> {
#ifdef _WIN32
        return nativeEvidence(configuration,pipe,role);
#else
        (void)configuration;(void)pipe;(void)role;return {};
#endif
    }) {}
WindowsRuntimePeerVerifier::WindowsRuntimePeerVerifier(RuntimeEndpointPolicy policy,
    std::function<std::optional<RuntimePeerEvidence>(std::uintptr_t,RuntimePeerRole)> capture,bool contract,
    std::uint64_t epoch,std::string serviceSha256)
    :policy_(std::move(policy)),expectedTrustEpoch_(epoch),expectedServiceSha256_(std::move(serviceSha256)),
      capture_(std::move(capture)),contractOnly_(contract) {}
WindowsRuntimePeerVerifier WindowsRuntimePeerVerifier::forContractTests(RuntimeEndpointPolicy policy,
    std::shared_ptr<const ContractRuntimePeerFactsProvider> provider,std::uint64_t epoch,std::string serviceSha256) {
    return WindowsRuntimePeerVerifier(std::move(policy),[provider=std::move(provider)](auto pipe,auto role) {
        return provider ? provider->capture(pipe,role) : std::nullopt;
    },true,epoch,std::move(serviceSha256));
}
std::shared_ptr<const AuthenticatedRuntimePeer> WindowsRuntimePeerVerifier::verify(std::uintptr_t pipe,RuntimePeerRole role) const noexcept {
    try {
        if(pipe==0U || !validRuntimeEndpointPolicy(policy_) || !capture_ || (role!=RuntimePeerRole::Frontend && role!=RuntimePeerRole::Runtime))return {};
        auto evidence=capture_(pipe,role);
        if(!evidence || evidence->endpointName!=policy_.pipeName || !evidence->localEndpoint || !evidence->firstInstance ||
            !evidence->sidAndSystemAcl || !evidence->protectedInstalledImage || !evidence->protectedReceiptFile || evidence->pathHasReparsePoint ||
            evidence->identity.processId==0U || evidence->identity.creationTime==0U || evidence->identity.role!=role ||
            evidence->identity.principal()!=policy_.principal || !evidence->lifetime || !runtimeImageMatchesReceipt(evidence->identity,evidence->protectedReceipt) ||
            !windowsFrontendReceiptTrustMatches(evidence->protectedReceipt,expectedTrustEpoch_,expectedServiceSha256_))return {};
        auto peer=std::shared_ptr<const AuthenticatedRuntimePeer>(new AuthenticatedRuntimePeer(std::move(evidence->identity),std::move(evidence->lifetime),contractOnly_));
        return peer->current() ? peer : std::shared_ptr<const AuthenticatedRuntimePeer>{};
    } catch(...) {return {};}
}
}
