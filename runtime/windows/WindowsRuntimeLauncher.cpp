#include "runtime/windows/WindowsRuntimeLauncher.h"
#include "client_runtime/RuntimeOwnerLease.h"
#include "control/ClientControlClient.h"
#include "control/windows/WindowsRuntimePipe.h"
#include <QDateTime>
#include <algorithm>
#include <array>
#include <limits>
#include <thread>
#include <utility>
#include <vector>
#ifdef _WIN32
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <aclapi.h>
#include <bcrypt.h>
#include <sddl.h>
#include <winver.h>
#endif

namespace devour::runtime {
namespace {
using namespace devour::control;
bool belowRoot(const std::string& path,const std::string& root) noexcept {
    return canonicalRuntimeImagePath(path) && canonicalRuntimeImagePath(root) && path.size()>root.size()+1U &&
        path.starts_with(root) && path[root.size()]=='\\';
}
bool validPeer(const RuntimeLaunchProbe& probe,const WindowsRuntimeLaunchConfiguration& configuration,bool contract) {
    return probe.status==RuntimeProbeStatus::Ready && probe.peer && probe.peer->current() &&
        probe.peer->contractOnly()==contract && probe.peer->identity().role==RuntimePeerRole::Runtime &&
        probe.peer->identity().principal()==configuration.peers.endpoint.principal &&
        probe.peer->identity().imagePath==configuration.runtimeImagePath;
}
#ifdef _WIN32
class Handle final {
public:
    explicit Handle(HANDLE value=nullptr) noexcept:value_(value) {}
    ~Handle() { if(valid()) CloseHandle(value_); }
    Handle(const Handle&)=delete; Handle& operator=(const Handle&)=delete;
    Handle(Handle&& other) noexcept:value_(std::exchange(other.value_,nullptr)) {}
    Handle& operator=(Handle&& other) noexcept {
        if(this!=&other) { if(valid()) CloseHandle(value_); value_=std::exchange(other.value_,nullptr); } return *this;
    }
    HANDLE get() const noexcept { return value_; }
    bool valid() const noexcept { return value_ && value_!=INVALID_HANDLE_VALUE; }
private: HANDLE value_{};
};
std::optional<std::wstring> wide(const std::string& text) {
    if(text.empty() || text.size()>4096U) return {};
    const auto size=MultiByteToWideChar(CP_UTF8,MB_ERR_INVALID_CHARS,text.data(),static_cast<int>(text.size()),nullptr,0);
    if(size<=0) return {}; std::wstring result(static_cast<std::size_t>(size),L'\0');
    if(MultiByteToWideChar(CP_UTF8,MB_ERR_INVALID_CHARS,text.data(),static_cast<int>(text.size()),result.data(),size)!=size) return {};
    return result;
}
bool samePath(std::wstring_view left,std::wstring_view right) noexcept {
    return left.size()==right.size() && CompareStringOrdinal(left.data(),static_cast<int>(left.size()),right.data(),static_cast<int>(right.size()),TRUE)==CSTR_EQUAL;
}
bool sidText(PSID sid,const std::string& text) {
    LPSTR raw{}; if(!sid || !IsValidSid(sid) || !ConvertSidToStringSidA(sid,&raw)) return false;
    const std::unique_ptr<void,decltype(&LocalFree)> owner(raw,LocalFree); return text==raw;
}
bool trustedWriter(PSID sid) {
    return sidText(sid,"S-1-5-18") || sidText(sid,"S-1-5-32-544") ||
        sidText(sid,"S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464");
}
PSID allowedAceSid(const ACCESS_ALLOWED_ACE* ace) noexcept {
    constexpr auto offset=static_cast<std::size_t>(offsetof(ACCESS_ALLOWED_ACE,SidStart));
    const auto size=static_cast<std::size_t>(ace->Header.AceSize);
    if(size<offset+8U) return nullptr;
    auto* sid=const_cast<DWORD*>(&ace->SidStart); const auto* native=static_cast<const SID*>(static_cast<const void*>(sid));
    if(native->SubAuthorityCount>SID_MAX_SUB_AUTHORITIES || size!=offset+GetSidLengthRequired(native->SubAuthorityCount) || !IsValidSid(sid)) return nullptr;
    return sid;
}
bool protectedFile(HANDLE file,bool requireProtected) {
    PSECURITY_DESCRIPTOR raw{}; PSID ownerSid{}; PACL acl{};
    if(GetSecurityInfo(file,SE_FILE_OBJECT,OWNER_SECURITY_INFORMATION|DACL_SECURITY_INFORMATION,&ownerSid,nullptr,&acl,nullptr,&raw)!=ERROR_SUCCESS) return false;
    const std::unique_ptr<void,decltype(&LocalFree)> owner(raw,LocalFree);
    SECURITY_DESCRIPTOR_CONTROL flags{}; DWORD revision{};
    if(!acl || !IsValidAcl(acl) || !trustedWriter(ownerSid) || !GetSecurityDescriptorControl(raw,&flags,&revision) ||
        (requireProtected && (flags&SE_DACL_PROTECTED)==0U)) return false;
    constexpr ACCESS_MASK writable=FILE_WRITE_DATA|FILE_APPEND_DATA|FILE_WRITE_EA|FILE_WRITE_ATTRIBUTES|FILE_DELETE_CHILD|
        DELETE|WRITE_DAC|WRITE_OWNER|GENERIC_WRITE|GENERIC_ALL;
    for(DWORD i=0U;i<acl->AceCount;++i) {
        void* entry{}; if(!GetAce(acl,i,&entry)) return false; const auto* header=static_cast<ACE_HEADER*>(entry);
        if((header->AceFlags&INHERIT_ONLY_ACE)!=0U || header->AceType==ACCESS_DENIED_ACE_TYPE) continue;
        if(header->AceType!=ACCESS_ALLOWED_ACE_TYPE) return false;
        const auto* ace=static_cast<ACCESS_ALLOWED_ACE*>(entry);
        const auto sid=allowedAceSid(ace); if(!sid || ((ace->Mask&writable)!=0U && !trustedWriter(sid))) return false;
    }
    return true;
}
bool noReparse(HANDLE file,bool directory) noexcept {
    BY_HANDLE_FILE_INFORMATION info{};
    return GetFileType(file)==FILE_TYPE_DISK && GetFileInformationByHandle(file,&info) &&
        (info.dwFileAttributes&FILE_ATTRIBUTE_REPARSE_POINT)==0U &&
        (((info.dwFileAttributes&FILE_ATTRIBUTE_DIRECTORY)!=0U)==directory);
}
struct Component { Handle handle; bool directory{},enforce{},rootBoundary{}; };
struct PinnedPath {
    std::vector<Component> components;
    HANDLE leaf() const noexcept { return components.back().handle.get(); }
    bool current() const {
        for(const auto& part:components) if(!noReparse(part.handle.get(),part.directory) ||
            (part.enforce && !protectedFile(part.handle.get(),part.rootBoundary))) return false;
        return !components.empty();
    }
};
std::optional<PinnedPath> pinFile(const std::string& text,const std::string& rootText) {
    if(!belowRoot(text,rootText)) return {};
    const auto path=wide(text),root=wide(rootText); if(!path || !root || GetDriveTypeW(path->substr(0U,3U).c_str())!=DRIVE_FIXED) return {};
    PinnedPath result; std::size_t end=3U;
    for(;;) {
        const bool directory=end<path->size(),enforce=end>=root->size(),rootBoundary=end==root->size();
        const auto prefix=path->substr(0U,end);
        // Holding every component without write/delete sharing prevents an
        // accepted ancestor, receipt or image being replaced under this proof.
        Handle file(CreateFileW(prefix.c_str(),(directory ? FILE_READ_ATTRIBUTES : GENERIC_READ)|(enforce ? READ_CONTROL : 0U),
            FILE_SHARE_READ,nullptr,OPEN_EXISTING,FILE_FLAG_OPEN_REPARSE_POINT|(directory ? FILE_FLAG_BACKUP_SEMANTICS : 0U),nullptr));
        if(!file.valid() || !noReparse(file.get(),directory) || (enforce && !protectedFile(file.get(),rootBoundary))) return {};
        result.components.push_back({std::move(file),directory,enforce,rootBoundary});
        if(!directory) break;
        const auto next=path->find(L'\\',end==3U ? 3U : end+1U); end=next==path->npos ? path->size() : next;
    }
    std::array<wchar_t,8192U> finalName{};
    const auto length=GetFinalPathNameByHandleW(result.leaf(),finalName.data(),static_cast<DWORD>(finalName.size()),FILE_NAME_NORMALIZED|VOLUME_NAME_DOS);
    if(length<5U || length>=finalName.size() || !std::wstring_view(finalName.data(),length).starts_with(L"\\\\?\\") ||
        !samePath(std::wstring_view(finalName.data()+4U,length-4U),*path)) return {};
    return result;
}
std::optional<std::vector<std::uint8_t>> readReceipt(HANDLE file) {
    LARGE_INTEGER length{};
    if(!GetFileSizeEx(file,&length) || length.QuadPart<=0 || length.QuadPart>WindowsFrontendReceiptMaximumBytes) return {};
    std::vector<std::uint8_t> bytes(static_cast<std::size_t>(length.QuadPart)); DWORD read{};
    if(!ReadFile(file,bytes.data(),static_cast<DWORD>(bytes.size()),&read,nullptr) || read!=bytes.size()) return {}; return bytes;
}
struct AlgorithmCloser { void operator()(void* value) const noexcept { if(value) BCryptCloseAlgorithmProvider(value,0U); } };
struct HashCloser { void operator()(void* value) const noexcept { if(value) BCryptDestroyHash(value); } };
std::optional<std::string> sha256(HANDLE file) {
    LARGE_INTEGER length{},begin{};
    if(!GetFileSizeEx(file,&length) || length.QuadPart<=0 || length.QuadPart>256LL*1024LL*1024LL || !SetFilePointerEx(file,begin,nullptr,FILE_BEGIN)) return {};
    BCRYPT_ALG_HANDLE rawAlgorithm{}; if(BCryptOpenAlgorithmProvider(&rawAlgorithm,BCRYPT_SHA256_ALGORITHM,nullptr,0U)<0) return {};
    const std::unique_ptr<void,AlgorithmCloser> algorithm(rawAlgorithm); DWORD objectSize{},returned{};
    if(BCryptGetProperty(rawAlgorithm,BCRYPT_OBJECT_LENGTH,reinterpret_cast<PUCHAR>(&objectSize),sizeof(objectSize),&returned,0U)<0 || objectSize>1024U*1024U) return {};
    std::vector<std::uint8_t> object(objectSize); BCRYPT_HASH_HANDLE rawHash{};
    if(BCryptCreateHash(rawAlgorithm,&rawHash,object.data(),objectSize,nullptr,0U,0U)<0) return {};
    const std::unique_ptr<void,HashCloser> hash(rawHash); std::array<std::uint8_t,65536U> buffer{}; std::uint64_t total{};
    for(;;) {
        DWORD read{}; if(!ReadFile(file,buffer.data(),static_cast<DWORD>(buffer.size()),&read,nullptr)) return {};
        if(read==0U) break; total+=read;
        if(total>static_cast<std::uint64_t>(length.QuadPart) || BCryptHashData(rawHash,buffer.data(),read,0U)<0) return {};
    }
    std::array<std::uint8_t,32U> digest{};
    if(total!=static_cast<std::uint64_t>(length.QuadPart) || BCryptFinishHash(rawHash,digest.data(),static_cast<ULONG>(digest.size()),0U)<0) return {};
    constexpr char hex[]="0123456789abcdef"; std::string result; result.reserve(64U);
    for(const auto value:digest) { result+=hex[value>>4U]; result+=hex[value&15U]; } return result;
}
std::optional<std::string> version(const std::string& text) {
    const auto path=wide(text); if(!path) return {}; DWORD ignored{};
    const auto length=GetFileVersionInfoSizeW(path->c_str(),&ignored); if(length==0U || length>1024U*1024U) return {};
    std::vector<std::uint8_t> bytes(length); if(!GetFileVersionInfoW(path->c_str(),0U,length,bytes.data())) return {};
    VS_FIXEDFILEINFO* info{}; UINT returned{};
    if(!VerQueryValueW(bytes.data(),L"\\",reinterpret_cast<void**>(&info),&returned) || !info || returned<sizeof(*info) || info->dwSignature!=0xfeef04bdU) return {};
    return std::to_string(HIWORD(info->dwFileVersionMS))+"."+std::to_string(LOWORD(info->dwFileVersionMS))+"."+
        std::to_string(HIWORD(info->dwFileVersionLS))+"."+std::to_string(LOWORD(info->dwFileVersionLS));
}
class NativeImageLifetime final : public RuntimeLaunchImageLifetime {
public:
    PinnedPath image,receipt;
    bool current() const noexcept override { try { return image.current() && receipt.current(); } catch(...) { return false; } }
};
std::optional<RuntimeLaunchImageEvidence> inspectNativeImage(const WindowsRuntimeLaunchConfiguration& configuration) {
    auto receipt=pinFile(configuration.peers.runtimeReceiptPath,configuration.peers.installedRoot); if(!receipt) return {};
    const auto receiptBytes=readReceipt(receipt->leaf()); if(!receiptBytes) return {};
    const auto pins=decodeWindowsFrontendReceipt(*receiptBytes);
    if(!pins || pins->role!=RuntimePeerRole::Runtime || pins->installedImagePath!=configuration.runtimeImagePath) return {};
    auto image=pinFile(configuration.runtimeImagePath,configuration.peers.installedRoot); if(!image) return {};
    const auto digest=sha256(image->leaf()),imageVersion=version(configuration.runtimeImagePath);
    if(!digest || !imageVersion || *digest!=pins->imageSha256 || *imageVersion!=pins->imageVersion) return {};
    auto lifetime=std::make_shared<NativeImageLifetime>(); lifetime->image=std::move(*image); lifetime->receipt=std::move(*receipt);
    if(!lifetime->current()) return {}; return RuntimeLaunchImageEvidence{*pins,std::move(lifetime),true,true,true,false};
}
bool sameActualUser(const WindowsRuntimeLaunchConfiguration& configuration) {
    const auto actual=captureCurrentRuntimeInteractiveUser();
    return actual && actual->primaryToken && actual->interactive && !actual->elevated && !actual->systemAccount &&
        actual->principal.sessionId!=0U && actual->principal==configuration.peers.endpoint.principal;
}
constexpr DWORD MutexAccess=SYNCHRONIZE|MUTEX_MODIFY_STATE|READ_CONTROL;
bool privateMutex(HANDLE mutex,const std::string& principal) {
    PSECURITY_DESCRIPTOR raw{}; PSID ownerSid{}; PACL acl{};
    if(GetSecurityInfo(mutex,SE_KERNEL_OBJECT,OWNER_SECURITY_INFORMATION|DACL_SECURITY_INFORMATION,&ownerSid,nullptr,&acl,nullptr,&raw)!=ERROR_SUCCESS) return false;
    const std::unique_ptr<void,decltype(&LocalFree)> owner(raw,LocalFree); SECURITY_DESCRIPTOR_CONTROL flags{}; DWORD revision{};
    if(!acl || !IsValidAcl(acl) || acl->AceCount!=2U || !sidText(ownerSid,principal) ||
        !GetSecurityDescriptorControl(raw,&flags,&revision) || (flags&SE_DACL_PROTECTED)==0U) return false;
    bool user=false,system=false;
    for(DWORD i=0U;i<acl->AceCount;++i) {
        void* entry{}; if(!GetAce(acl,i,&entry)) return false;
        const auto* ace=static_cast<ACCESS_ALLOWED_ACE*>(entry);
        if(ace->Header.AceType!=ACCESS_ALLOWED_ACE_TYPE || ace->Header.AceFlags!=0U || ace->Mask!=MutexAccess) return false;
        auto* sid=allowedAceSid(ace); if(!sid) return false;
        if(sidText(sid,principal) && !user) user=true;
        else if(sidText(sid,"S-1-5-18") && !system) system=true; else return false;
    }
    return user && system;
}
class NativeElectionLease final : public RuntimeLaunchElectionLease {
public:
    NativeElectionLease(Handle mutex,std::string sid): mutex_(std::move(mutex)),sid_(std::move(sid)) {}
    ~NativeElectionLease() override { if(owned_ && !ReleaseMutex(mutex_.get())) std::terminate(); }
    HANDLE handle() const noexcept { return mutex_.get(); }
    void acquired() noexcept { owned_=true; }
    bool held() const noexcept override { try { return owned_ && privateMutex(mutex_.get(),sid_); } catch(...) { return false; } }
private: Handle mutex_; std::string sid_; bool owned_{};
};
bool writeTyped(WindowsRuntimePipe& pipe,const QByteArray& frame) {
    return frame.size()>4 && pipe.writeFrame(std::span(reinterpret_cast<const std::uint8_t*>(frame.constData()+4),static_cast<std::size_t>(frame.size()-4)),std::chrono::milliseconds(30));
}
bool receiveTyped(WindowsRuntimePipe& pipe,ClientControlClient& client) {
    const auto payload=pipe.readFrame(std::chrono::milliseconds(30)); if(!payload || payload->size()>MaximumControlFrameBytes) return false;
    const auto size=static_cast<std::uint32_t>(payload->size()); QByteArray frame;
    for(int shift=24;shift>=0;shift-=8) frame.append(static_cast<char>((size>>static_cast<unsigned>(shift))&255U));
    frame.append(reinterpret_cast<const char*>(payload->data()),static_cast<qsizetype>(payload->size()));
    // No QJsonDocument/native frame pre-parser: A5 validates the entire frame,
    // handshake, grammar and correlation before readiness becomes observable.
    return client.receive(frame)==ControlError::None;
}
class NativeLaunchBackend final : public ContractRuntimeLaunchBackend {
public:
    explicit NativeLaunchBackend(WindowsRuntimeLaunchConfiguration configuration): configuration_(std::move(configuration)) {}
    RuntimeLaunchProbe probe(const WindowsRuntimeLaunchConfiguration& configuration) override {
        if(!sameActualUser(configuration)) return {RuntimeProbeStatus::Refused,{}};
        auto pipe=WindowsRuntimePipe::connectClient(configuration.peers.endpoint,std::chrono::milliseconds(0));
        if(!pipe) {
            const auto name=wide(configuration.peers.endpoint.pipeName); if(!name) return {RuntimeProbeStatus::Refused,{}};
            SetLastError(ERROR_SUCCESS); const auto available=WaitNamedPipeW(name->c_str(),NMPWAIT_NOWAIT); const auto error=GetLastError();
            return {!available && error==ERROR_FILE_NOT_FOUND ? RuntimeProbeStatus::Absent : RuntimeProbeStatus::Refused,{}};
        }
        const auto peer=WindowsRuntimePeerVerifier(configuration.peers).verify(pipe->nativeHandle(),RuntimePeerRole::Runtime);
        if(!peer || peer->contractOnly() || !peer->current()) return {RuntimeProbeStatus::Refused,{}};
        ClientControlClient client(peer,configuration.peers.endpoint.principal);
        if(!writeTyped(*pipe,client.hello(QStringLiteral("launcher-hello"))) || !receiveTyped(*pipe,client)) return {RuntimeProbeStatus::Refused,{}};
        const auto status=client.request({{"schema",ControlSchemaVersion},{"type","request"},{"request_id","launcher-status"},
            {"expected_revision","0"},{"deadline_unix_ms",static_cast<double>(QDateTime::currentMSecsSinceEpoch()+1000)},
            {"command","runtime.status"},{"parameters",QJsonObject{}}});
        if(!writeTyped(*pipe,status)) return {RuntimeProbeStatus::Refused,{}};
        for(unsigned i=0U;i<4U;++i) {
            if(!receiveTyped(*pipe,client)) return {RuntimeProbeStatus::Refused,{}};
            const auto& response=client.lastResponse();
            if(response.value("request_id")==QJsonValue("launcher-status")) {
                if(!response.value("ok").toBool() || client.needsResnapshot() || !peer->current()) return {RuntimeProbeStatus::Refused,{}};
                return {RuntimeProbeStatus::Ready,peer};
            }
        }
        return {RuntimeProbeStatus::Refused,{}};
    }
    RuntimeLaunchElection acquireElection(const std::string& sid) override {
        if(!sameActualUser(configuration_) || sid!=configuration_.peers.endpoint.principal.sid) return {};
        const auto wideSid=wide(sid),name=wide("Global\\Devour.ClientRuntime.Launch.v1."+sid); if(!wideSid || !name) return {};
        const auto sddl=L"O:"+*wideSid+L"D:P(A;;0x00120001;;;"+*wideSid+L")(A;;0x00120001;;;SY)";
        PSECURITY_DESCRIPTOR raw{}; if(!ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl.c_str(),SDDL_REVISION_1,&raw,nullptr)) return {};
        const std::unique_ptr<void,decltype(&LocalFree)> descriptor(raw,LocalFree);
        SECURITY_ATTRIBUTES security{sizeof(SECURITY_ATTRIBUTES),raw,FALSE};
        Handle mutex(CreateMutexExW(&security,name->c_str(),0U,MutexAccess));
        if(!mutex.valid() || !privateMutex(mutex.get(),sid)) return {};
        auto lease=std::make_unique<NativeElectionLease>(std::move(mutex),sid);
        const auto wait=WaitForSingleObject(lease->handle(),0U);
        if(wait==WAIT_TIMEOUT) return {RuntimeElectionStatus::Busy,{}};
        if(wait!=WAIT_OBJECT_0 && wait!=WAIT_ABANDONED) return {};
        lease->acquired(); if(!lease->held()) return {}; return {RuntimeElectionStatus::Acquired,std::move(lease)};
    }
    RuntimeOwnerPresence ownerPresence(const std::string& sid) override {
        if(!sameActualUser(configuration_) || sid!=configuration_.peers.endpoint.principal.sid) return RuntimeOwnerPresence::Refused;
        const auto name=wide(client_runtime::runtimeOwnerNamespace(sid)); if(!name) return RuntimeOwnerPresence::Refused;
        Handle owner(OpenMutexW(MutexAccess,FALSE,name->c_str()));
        if(!owner.valid()) return GetLastError()==ERROR_FILE_NOT_FOUND ? RuntimeOwnerPresence::Absent : RuntimeOwnerPresence::Refused;
        if(!privateMutex(owner.get(),sid)) return RuntimeOwnerPresence::Refused;
        const auto wait=WaitForSingleObject(owner.get(),0U);
        if(wait==WAIT_TIMEOUT) return RuntimeOwnerPresence::Present;
        if(wait==WAIT_OBJECT_0 || wait==WAIT_ABANDONED)
            return ReleaseMutex(owner.get()) ? RuntimeOwnerPresence::Absent : RuntimeOwnerPresence::Refused;
        return RuntimeOwnerPresence::Refused;
    }
    std::optional<RuntimeLaunchImageEvidence> inspectImage(const WindowsRuntimeLaunchConfiguration& configuration) override {
        return sameActualUser(configuration) ? inspectNativeImage(configuration) : std::nullopt;
    }
    bool launch(const WindowsRuntimeLaunchConfiguration& configuration,const VerifiedRuntimeLaunchImage& proof) override {
        if(!sameActualUser(configuration) || proof.contractOnly() || !proof.current() || proof.receipt().installedImagePath!=configuration.runtimeImagePath) return false;
        const auto path=wide(configuration.runtimeImagePath),directory=wide(configuration.runtimeImagePath.substr(0U,configuration.runtimeImagePath.rfind('\\')));
        if(!path || !directory) return false; auto command=L"\""+*path+L"\" --supervised";
        STARTUPINFOW startup{}; startup.cb=sizeof(startup); PROCESS_INFORMATION process{};
        // Explicit application path, no shell/PATH search, no inherited stdio,
        // process/token/job handles or frontend-owned termination authority.
        // This does not assert survival of logoff or a containing job (A12).
        if(!CreateProcessW(path->c_str(),command.data(),nullptr,nullptr,FALSE,CREATE_NO_WINDOW|CREATE_NEW_PROCESS_GROUP,
            nullptr,directory->c_str(),&startup,&process)) return false;
        const Handle processHandle(process.hProcess),threadHandle(process.hThread); return true;
    }
    std::uint64_t monotonicMilliseconds() const noexcept override { return GetTickCount64(); }
    void wait(std::chrono::milliseconds duration) override { std::this_thread::sleep_for(duration); }
private: WindowsRuntimeLaunchConfiguration configuration_;
};
#endif
}

bool validRuntimeLaunchConfiguration(const WindowsRuntimeLaunchConfiguration& configuration) noexcept {
    const auto& policy=configuration.policy;
    return control::validRuntimeEndpointPolicy(configuration.peers.endpoint) &&
        belowRoot(configuration.runtimeImagePath,configuration.peers.installedRoot) &&
        configuration.runtimeImagePath.ends_with("\\devour-clientd.exe") &&
        belowRoot(configuration.peers.runtimeReceiptPath,configuration.peers.installedRoot) &&
        belowRoot(configuration.peers.frontendReceiptPath,configuration.peers.installedRoot) &&
        policy.maximumProbeAttempts>=2U && policy.maximumProbeAttempts<=32U &&
        policy.readinessTimeout>=std::chrono::milliseconds(1) && policy.readinessTimeout<=std::chrono::seconds(10) &&
        policy.initialBackoff>=std::chrono::milliseconds(1) && policy.initialBackoff<=std::chrono::seconds(1) &&
        policy.maximumBackoff>=policy.initialBackoff && policy.maximumBackoff<=std::chrono::seconds(2);
}
VerifiedRuntimeLaunchImage::VerifiedRuntimeLaunchImage(control::WindowsFrontendReceipt receipt,
    std::shared_ptr<const RuntimeLaunchImageLifetime> lifetime, bool contract)
    : receipt_(std::move(receipt)), lifetime_(std::move(lifetime)), contractOnly_(contract) {}
bool VerifiedRuntimeLaunchImage::current() const noexcept {
    try { return lifetime_ && lifetime_->current(); } catch(...) { return false; }
}
WindowsRuntimeLauncher::WindowsRuntimeLauncher(WindowsRuntimeLaunchConfiguration configuration)
    : configuration_(std::move(configuration)) {
#ifdef _WIN32
    backend_=std::make_shared<NativeLaunchBackend>(configuration_);
#endif
}
WindowsRuntimeLauncher::WindowsRuntimeLauncher(WindowsRuntimeLaunchConfiguration configuration,
    std::shared_ptr<ContractRuntimeLaunchBackend> backend, bool contract)
    : configuration_(std::move(configuration)), backend_(std::move(backend)), contractOnly_(contract) {}
WindowsRuntimeLauncher WindowsRuntimeLauncher::forContractTests(WindowsRuntimeLaunchConfiguration configuration,
    std::shared_ptr<ContractRuntimeLaunchBackend> backend) {
    return WindowsRuntimeLauncher(std::move(configuration), std::move(backend), true);
}
RuntimeLaunchResult WindowsRuntimeLauncher::ensureRunning(RuntimeLaunchRequest request) {
    const std::lock_guard lock(mutex_);
    RuntimeLaunchResult result; result.contractOnly=contractOnly_; result.lifetime=WindowsRuntimeSupervisor::designedLifetime();
    const auto refuse=[&](const char* error) { result.status=RuntimeLaunchStatus::Refused; result.error=error; return result; };
    if(!validRuntimeLaunchConfiguration(configuration_) || !backend_) return refuse("launch_configuration_refused");
    try {
        const auto observe=[&]() { ++result.probes; return backend_->probe(configuration_); };
        const auto ready=[&](const RuntimeLaunchProbe& probe) {
            if(!validPeer(probe,configuration_,contractOnly_)) return false;
            result.status=result.launches ? RuntimeLaunchStatus::ReadyLaunched : RuntimeLaunchStatus::ReadyAttached;
            result.peer=probe.peer; result.error.clear(); return true;
        };
        auto probe=observe();
        if(ready(probe)) return result;
        if(probe.status!=RuntimeProbeStatus::Absent) return refuse("runtime_peer_refused");
        if(request==RuntimeLaunchRequest::ReadOnlyStatus) { result.error="runtime_absent"; return result; }
        if(launchAttempted_) return refuse("previous_launch_outcome_unknown");
        const auto begin=backend_->monotonicMilliseconds();
        const auto timeout=static_cast<std::uint64_t>(configuration_.policy.readinessTimeout.count());
        const auto deadline=begin>std::numeric_limits<std::uint64_t>::max()-timeout ? std::numeric_limits<std::uint64_t>::max() : begin+timeout;
        std::unique_ptr<RuntimeLaunchElectionLease> election;
        bool ownerObserved=false; auto backoff=configuration_.policy.initialBackoff;
        while(result.probes<configuration_.policy.maximumProbeAttempts && backend_->monotonicMilliseconds()<deadline) {
            if(!election) {
                auto acquired=backend_->acquireElection(configuration_.peers.endpoint.principal.sid);
                if(acquired.status==RuntimeElectionStatus::Refused) return refuse("launch_election_refused");
                if(acquired.status==RuntimeElectionStatus::Acquired) {
                    if(!acquired.lease || !acquired.lease->held()) return refuse("launch_election_lost");
                    election=std::move(acquired.lease);
                    probe=observe(); if(ready(probe)) return result;
                    if(probe.status!=RuntimeProbeStatus::Absent) return refuse("runtime_peer_refused");
                }
            }
            if(election) {
                if(!election->held()) return refuse("launch_election_lost");
                if(result.launches==0U && !ownerObserved) {
                    const auto owner=backend_->ownerPresence(configuration_.peers.endpoint.principal.sid);
                    if(owner==RuntimeOwnerPresence::Refused) return refuse("principal_owner_refused");
                    ownerObserved=owner==RuntimeOwnerPresence::Present;
                    if(!ownerObserved) {
                        const auto evidence=backend_->inspectImage(configuration_);
                        const auto image=evidence ? admitImage(configuration_,*evidence,contractOnly_) : nullptr;
                        if(!image || !image->current() || !election->held()) return refuse("runtime_image_refused");
                        if(backend_->monotonicMilliseconds()>=deadline) return refuse("runtime_image_verification_timeout");
                        // Once a process may have been created, this launcher
                        // instance never mints another child. Later exact peers
                        // may attach; only the supervisor owns crash restarts.
                        launchAttempted_=true; ++result.launches;
                        if(!backend_->launch(configuration_,*image)) return refuse("runtime_launch_refused");
                    }
                }
            }
            if(result.probes>=configuration_.policy.maximumProbeAttempts) break;
            const auto now=backend_->monotonicMilliseconds(); if(now>=deadline) break;
            const auto remaining=std::chrono::milliseconds(static_cast<std::chrono::milliseconds::rep>(deadline-now));
            const auto pause=(std::min)(backoff,remaining);
            backend_->wait(pause); result.waited+=pause;
            backoff=(std::min)(backoff*2,configuration_.policy.maximumBackoff);
            probe=observe(); if(ready(probe)) return result;
            if(probe.status!=RuntimeProbeStatus::Absent) return refuse("runtime_peer_refused");
        }
        if(result.launches) { result.status=RuntimeLaunchStatus::TimedOut; result.error="runtime_readiness_timeout"; return result; }
        return refuse(ownerObserved ? "principal_owner_unresponsive" : "launch_election_timeout");
    } catch(...) {
        if(result.launches) { result.status=RuntimeLaunchStatus::TimedOut; result.error="runtime_launch_outcome_unknown"; return result; }
        return refuse("runtime_launch_unavailable");
    }
}
std::shared_ptr<const VerifiedRuntimeLaunchImage> WindowsRuntimeLauncher::admitImage(
    const WindowsRuntimeLaunchConfiguration& configuration, RuntimeLaunchImageEvidence evidence, bool contract) {
    if(!validRuntimeLaunchConfiguration(configuration) || !evidence.protectedInstalledRoot || !evidence.protectedImage ||
        !evidence.protectedReceipt || evidence.pathHasReparsePoint || !evidence.lifetime || !evidence.lifetime->current() ||
        evidence.receipt.role!=control::RuntimePeerRole::Runtime || evidence.receipt.installedImagePath!=configuration.runtimeImagePath ||
        !control::canonicalRuntimeSha256(evidence.receipt.imageSha256) || !control::canonicalRuntimeImageVersion(evidence.receipt.imageVersion)) return {};
    return std::shared_ptr<const VerifiedRuntimeLaunchImage>(new VerifiedRuntimeLaunchImage(std::move(evidence.receipt),std::move(evidence.lifetime),contract));
}
std::shared_ptr<const VerifiedRuntimeLaunchImage> WindowsRuntimeLauncher::pinInstalledRuntimeImage(
    const WindowsRuntimeLaunchConfiguration& configuration) {
    try {
        if(!validRuntimeLaunchConfiguration(configuration)) return {};
#ifdef _WIN32
        const auto evidence=inspectNativeImage(configuration);
        return evidence ? admitImage(configuration,*evidence,false) : nullptr;
#else
        return {};
#endif
    } catch(...) { return {}; }
}
}
