#include "control/windows/WindowsRuntimePipe.h"
#include <algorithm>
#include <array>
#include <map>
#include <mutex>
#include <thread>
#include <utility>
#ifdef _WIN32
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <sddl.h>
#include <aclapi.h>
#endif
namespace devour::control {
namespace {
#ifdef _WIN32
constexpr std::size_t MaximumRegisteredPipes=32U;
constexpr DWORD MaximumServerInstances=16U;
struct RawPipeGuard {
    HANDLE value{INVALID_HANDLE_VALUE};
    ~RawPipeGuard() {if(value!=INVALID_HANDLE_VALUE && value)CloseHandle(value);}
    void release() noexcept {value=INVALID_HANDLE_VALUE;}
};
struct ServerGroup {
    HANDLE anchor{INVALID_HANDLE_VALUE};
    ~ServerGroup() { if(anchor!=INVALID_HANDLE_VALUE)CloseHandle(anchor); }
    bool current() const noexcept {
        ULONG pid{};DWORD flags{};
        return anchor!=INVALID_HANDLE_VALUE && GetNamedPipeInfo(anchor,&flags,nullptr,nullptr,nullptr) &&
            (flags&PIPE_SERVER_END)!=0U && GetNamedPipeServerProcessId(anchor,&pid) && pid==GetCurrentProcessId();
    }
};
struct RegisteredPipe { RuntimeEndpointPolicy policy;bool server{};std::shared_ptr<ServerGroup> group; };
struct PipeRegistry {
    std::mutex mutex;
    std::map<std::uintptr_t,RegisteredPipe> pipes;
    std::map<std::string,std::weak_ptr<ServerGroup>> groups;
};
PipeRegistry& registry() { static PipeRegistry value;return value; }
bool samePolicy(const RuntimeEndpointPolicy& a,const RuntimeEndpointPolicy& b) noexcept {
    return a.pipeName==b.pipeName && a.principal==b.principal && a.firstInstance==b.firstInstance &&
        a.localOnly==b.localOnly && a.sidAndSystemOnly==b.sidAndSystemOnly && a.maxFrameBytes==b.maxFrameBytes;
}
std::wstring wide(const std::string& value) { return {value.begin(),value.end()}; } // canonical pipe/SID ASCII only
bool sidEquals(PSID sid,std::wstring_view text) {
    LPWSTR raw{};if(!sid || !ConvertSidToStringSidW(sid,&raw))return false;
    const bool equal=std::wstring_view(raw)==text;LocalFree(raw);return equal;
}
bool pipeAcl(HANDLE handle,const RuntimeEndpointPolicy& policy) {
    PSECURITY_DESCRIPTOR raw{};PACL acl{};
    if(GetSecurityInfo(handle,SE_FILE_OBJECT,DACL_SECURITY_INFORMATION,nullptr,nullptr,&acl,nullptr,&raw)!=ERROR_SUCCESS)return false;
    const std::unique_ptr<void,decltype(&LocalFree)> owner(raw,LocalFree);
    SECURITY_DESCRIPTOR_CONTROL control{};DWORD revision{};
    if(!acl || !GetSecurityDescriptorControl(raw,&control,&revision) || (control&SE_DACL_PROTECTED)==0U || acl->AceCount!=2U)return false;
    bool user=false,system=false;const auto sid=wide(policy.principal.sid);
    for(DWORD index=0;index<acl->AceCount;++index) {
        void* item{};if(!GetAce(acl,index,&item))return false;
        const auto* header=static_cast<ACE_HEADER*>(item);
        if(header->AceType!=ACCESS_ALLOWED_ACE_TYPE || header->AceFlags!=0U)return false;
        const auto* ace=static_cast<ACCESS_ALLOWED_ACE*>(item);auto* principal=const_cast<DWORD*>(&ace->SidStart);
        if(sidEquals(principal,L"S-1-5-18") && !system && (ace->Mask==GENERIC_ALL || ace->Mask==FILE_ALL_ACCESS))system=true;
        else if(sidEquals(principal,sid) && !user && (ace->Mask==(GENERIC_READ|GENERIC_WRITE) || ace->Mask==(FILE_GENERIC_READ|FILE_GENERIC_WRITE)))user=true;
        else return false;
    }
    return user && system;
}
using Deadline=std::chrono::steady_clock::time_point;
bool validTimeout(std::chrono::milliseconds timeout) noexcept {return timeout.count()>=0 && timeout<=std::chrono::seconds(30);}
bool pauseUntil(Deadline deadline) {
    const auto now=std::chrono::steady_clock::now();if(now>=deadline)return false;
    std::this_thread::sleep_for((std::min)(std::chrono::milliseconds(2),std::chrono::duration_cast<std::chrono::milliseconds>(deadline-now)));
    return std::chrono::steady_clock::now()<deadline;
}
bool transfer(HANDLE handle,std::span<std::uint8_t> bytes,bool write,Deadline deadline) {
    std::size_t offset=0U;
    do {
        DWORD count{};const auto size=static_cast<DWORD>(bytes.size()-offset);
        const BOOL ok=write ? WriteFile(handle,bytes.data()+offset,size,&count,nullptr) : ReadFile(handle,bytes.data()+offset,size,&count,nullptr);
        if(ok) {offset+=count;if(offset==bytes.size())return true;}
        else if(GetLastError()!=ERROR_NO_DATA)return false;
    } while(pauseUntil(deadline));
    return false;
}
#endif
}

// Internal native binding: only handles created by this module are eligible.
// Retaining the FIRST_PIPE_INSTANCE anchor excludes a replacement group while
// extra same-process instances exist. A missing/lost anchor never falls back.
std::uintptr_t duplicateRegisteredRuntimePipe(std::uintptr_t raw,const RuntimeEndpointPolicy& policy,bool server) noexcept {
#ifdef _WIN32
    try {
        auto& state=registry();const std::lock_guard lock(state.mutex);const auto found=state.pipes.find(raw);
        if(found==state.pipes.end() || found->second.server!=server || !samePolicy(found->second.policy,policy) ||
            (server && (!found->second.group || !found->second.group->current())) || !pipeAcl(reinterpret_cast<HANDLE>(raw),policy))return 0U;
        HANDLE duplicate{};
        if(!DuplicateHandle(GetCurrentProcess(),reinterpret_cast<HANDLE>(raw),GetCurrentProcess(),&duplicate,0U,FALSE,DUPLICATE_SAME_ACCESS))return 0U;
        return reinterpret_cast<std::uintptr_t>(duplicate);
    } catch(...) {return 0U;}
#else
    (void)raw;(void)policy;(void)server;return 0U;
#endif
}
bool runtimePipeSecurityCurrent(std::uintptr_t raw,const RuntimeEndpointPolicy& policy) noexcept {
#ifdef _WIN32
    try {return raw && pipeAcl(reinterpret_cast<HANDLE>(raw),policy);}catch(...) {return false;}
#else
    (void)raw;(void)policy;return false;
#endif
}
WindowsRuntimePipe::WindowsRuntimePipe(std::uintptr_t handle,RuntimeEndpointPolicy policy,bool server)
    :handle_(handle),policy_(std::move(policy)),server_(server) {}
WindowsRuntimePipe::~WindowsRuntimePipe() { close(); }
std::unique_ptr<WindowsRuntimePipe> WindowsRuntimePipe::createServer(const RuntimeEndpointPolicy& policy) {
#ifdef _WIN32
    if(!validRuntimeEndpointPolicy(policy))return {};
    auto& state=registry();const std::lock_guard lock(state.mutex);
    if(state.pipes.size()>=MaximumRegisteredPipes)return {};
    for(auto i=state.groups.begin();i!=state.groups.end();) {if(i->second.expired())i=state.groups.erase(i);else ++i;}
    std::shared_ptr<ServerGroup> group;
    if(const auto found=state.groups.find(policy.pipeName);found!=state.groups.end()) {
        group=found->second.lock();if(!group || !group->current())return {};
    }
    const std::wstring sddl=L"D:P(A;;GA;;;SY)(A;;GRGW;;;"+wide(policy.principal.sid)+L")";
    PSECURITY_DESCRIPTOR raw{};
    if(!ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl.c_str(),SDDL_REVISION_1,&raw,nullptr))return {};
    const std::unique_ptr<void,decltype(&LocalFree)> descriptor(raw,LocalFree);
    SECURITY_ATTRIBUTES security{sizeof(SECURITY_ATTRIBUTES),raw,FALSE};
    const auto name=wide(policy.pipeName);
    HANDLE pipe=CreateNamedPipeW(name.c_str(),PIPE_ACCESS_DUPLEX|(group ? 0U : FILE_FLAG_FIRST_PIPE_INSTANCE),
        PIPE_TYPE_BYTE|PIPE_READMODE_BYTE|PIPE_NOWAIT|PIPE_REJECT_REMOTE_CLIENTS,MaximumServerInstances,
        static_cast<DWORD>(policy.maxFrameBytes+4U),static_cast<DWORD>(policy.maxFrameBytes+4U),0U,&security);
    if(pipe==INVALID_HANDLE_VALUE)return {};
    RawPipeGuard pipeOwner{pipe};
    if(!group) {
        group=std::make_shared<ServerGroup>();
        if(!DuplicateHandle(GetCurrentProcess(),pipe,GetCurrentProcess(),&group->anchor,0U,FALSE,DUPLICATE_SAME_ACCESS))return {};
        state.groups[policy.pipeName]=group;
    }
    const auto handle=reinterpret_cast<std::uintptr_t>(pipe);
    if(!pipeAcl(pipe,policy))return {};
    try {
        state.pipes.emplace(handle,RegisteredPipe{policy,true,std::move(group)});
        auto result=std::unique_ptr<WindowsRuntimePipe>(new WindowsRuntimePipe(handle,policy,true));
        pipeOwner.release();return result;
    } catch(...) {state.pipes.erase(handle);return {};}
#else
    (void)policy;return {};
#endif
}
std::unique_ptr<WindowsRuntimePipe> WindowsRuntimePipe::connectClient(const RuntimeEndpointPolicy& policy,std::chrono::milliseconds timeout) {
#ifdef _WIN32
    if(!validRuntimeEndpointPolicy(policy) || !validTimeout(timeout))return {};
    const auto deadline=std::chrono::steady_clock::now()+timeout;const auto name=wide(policy.pipeName);
    do {
        HANDLE pipe=CreateFileW(name.c_str(),GENERIC_READ|GENERIC_WRITE,0U,nullptr,OPEN_EXISTING,SECURITY_SQOS_PRESENT|SECURITY_IDENTIFICATION,nullptr);
        if(pipe!=INVALID_HANDLE_VALUE) {
            RawPipeGuard pipeOwner{pipe};
            DWORD mode=PIPE_READMODE_BYTE|PIPE_NOWAIT;
            if(!SetNamedPipeHandleState(pipe,&mode,nullptr,nullptr) || !pipeAcl(pipe,policy))return {};
            auto& state=registry();const std::lock_guard lock(state.mutex);
            if(state.pipes.size()>=MaximumRegisteredPipes)return {};
            const auto handle=reinterpret_cast<std::uintptr_t>(pipe);
            try {
                state.pipes.emplace(handle,RegisteredPipe{policy,false,{}});
                auto result=std::unique_ptr<WindowsRuntimePipe>(new WindowsRuntimePipe(handle,policy,false));
                pipeOwner.release();return result;
            } catch(...) {state.pipes.erase(handle);return {};}
        }
        const auto error=GetLastError();if(error!=ERROR_FILE_NOT_FOUND && error!=ERROR_PIPE_BUSY)return {};
    } while(pauseUntil(deadline));
#else
    (void)policy;(void)timeout;
#endif
    return {};
}
bool WindowsRuntimePipe::accept(std::chrono::milliseconds timeout) {
#ifdef _WIN32
    if(!handle_ || !server_ || !validTimeout(timeout))return false;
    const auto deadline=std::chrono::steady_clock::now()+timeout;
    do {
        // NOWAIT TRUE can mean only transition to listening. Microsoft defines
        // ERROR_PIPE_CONNECTED as the actual connection proof in this mode.
        if(!ConnectNamedPipe(reinterpret_cast<HANDLE>(handle_),nullptr)) {
            const auto error=GetLastError();if(error==ERROR_PIPE_CONNECTED)return true;
            if(error!=ERROR_PIPE_LISTENING) {close();return false;}
        }
    } while(pauseUntil(deadline));
#else
    (void)timeout;
#endif
    return false;
}
std::optional<std::vector<std::uint8_t>> WindowsRuntimePipe::readFrame(std::chrono::milliseconds timeout) {
#ifdef _WIN32
    if(!handle_ || !validTimeout(timeout))return {};
    const auto deadline=std::chrono::steady_clock::now()+timeout;std::array<std::uint8_t,4U> header{};
    if(!transfer(reinterpret_cast<HANDLE>(handle_),header,false,deadline)) {close();return {};}
    const auto size=(static_cast<std::uint32_t>(header[0])<<24U)|(static_cast<std::uint32_t>(header[1])<<16U)|
        (static_cast<std::uint32_t>(header[2])<<8U)|header[3];
    if(size==0U || size>policy_.maxFrameBytes) {close();return {};}
    std::vector<std::uint8_t> payload(size);
    if(!transfer(reinterpret_cast<HANDLE>(handle_),payload,false,deadline)) {close();return {};}
    return payload;
#else
    (void)timeout;return {};
#endif
}
bool WindowsRuntimePipe::writeFrame(std::span<const std::uint8_t> payload,std::chrono::milliseconds timeout) {
#ifdef _WIN32
    if(!handle_ || !validTimeout(timeout) || payload.empty() || payload.size()>policy_.maxFrameBytes) {close();return false;}
    const auto size=static_cast<std::uint32_t>(payload.size());
    std::vector<std::uint8_t> frame={static_cast<std::uint8_t>(size>>24U),static_cast<std::uint8_t>(size>>16U),static_cast<std::uint8_t>(size>>8U),static_cast<std::uint8_t>(size)};
    frame.insert(frame.end(),payload.begin(),payload.end());
    if(!transfer(reinterpret_cast<HANDLE>(handle_),frame,true,std::chrono::steady_clock::now()+timeout)) {close();return false;}
    return true;
#else
    (void)payload;(void)timeout;return false;
#endif
}
void WindowsRuntimePipe::close() noexcept {
#ifdef _WIN32
    if(handle_) {
        auto& state=registry();{const std::lock_guard lock(state.mutex);state.pipes.erase(handle_);}
        const auto pipe=reinterpret_cast<HANDLE>(handle_);if(server_)DisconnectNamedPipe(pipe);CloseHandle(pipe);
    }
#endif
    handle_=0U;
}
}
