#include "agent/windows/WindowsClientRuntimeTrust.h"
#include "agent/WindowsClientUserContract.h"
#include <nlohmann/json.hpp>
#include <algorithm>
#include <limits>
#include <stdexcept>
#ifdef _WIN32
#include "agent/windows/WindowsProcessIdentity.h"
#include "agent/windows/WindowsUpdateLaunch.h"
#define NOMINMAX
#include <windows.h>
#endif

namespace devour::agent {
namespace {
bool digest(std::string_view text) noexcept {
    return text.size()==64U && std::ranges::all_of(text,[](char c){return (c>='0'&&c<='9')||(c>='a'&&c<='f');});
}
char lower(char c) noexcept { return c>='A'&&c<='Z' ? static_cast<char>(c-'A'+'a'):c; }
bool equalPath(std::string_view a,std::string_view b) noexcept {
    return a.size()==b.size()&&std::equal(a.begin(),a.end(),b.begin(),[](char x,char y){return lower(x)==lower(y);});
}
bool path(std::string_view text) noexcept {
    if(text.size()<4U||text.size()>1024U||text[0]<'A'||text[0]>'Z'||text[1]!=':'||text[2]!='\\'||text.back()=='\\')return false;
    if(!std::ranges::all_of(text,[](char c){return c>=32&&c<=126&&c!='/'&&c!='"'&&c!='<'&&c!='>'&&c!='|'&&c!='?'&&c!='*';}))return false;
    if(text.find(':',2U)!=std::string_view::npos)return false;
    for(std::size_t start=3U;start<text.size();) {
        auto end=text.find('\\',start);if(end==std::string_view::npos)end=text.size();
        const auto part=text.substr(start,end-start);
        if(part.empty()||part=="."||part==".."||part.front()==' '||part.back()==' '||part.back()=='.')return false;
        start=end+1U;
    }
    return true;
}
bool valid(const WindowsClientRuntimeTrust& value) noexcept {
    return value.epoch!=0U&&path(value.guiPath)&&path(value.daemonPath)&&path(value.servicePath)&&
        digest(value.guiSha256)&&digest(value.daemonSha256)&&digest(value.serviceSha256)&&
        value.guiSha256!=value.daemonSha256&&value.guiSha256!=value.serviceSha256&&value.daemonSha256!=value.serviceSha256&&
        !equalPath(value.guiPath,value.daemonPath)&&!equalPath(value.guiPath,value.servicePath)&&!equalPath(value.daemonPath,value.servicePath);
}
}
std::string encodeWindowsClientRuntimeTrust(const WindowsClientRuntimeTrust& value) {
    if(!valid(value))return {};
    const auto text=nlohmann::json{{"daemon_path",value.daemonPath},{"daemon_sha256",value.daemonSha256},
        {"epoch",value.epoch},{"gui_path",value.guiPath},{"gui_sha256",value.guiSha256},
        {"magic","RBAGENTTRUST1"},{"service_path",value.servicePath},{"service_sha256",value.serviceSha256}}.dump();
    return text.size()<=WindowsClientRuntimeTrustMaximumBytes ? text:std::string{};
}
std::optional<WindowsClientRuntimeTrust> decodeWindowsClientRuntimeTrust(std::string_view text,
    std::string_view legacyGuiSha256) noexcept {
    try {
        if(text.empty()||text.size()>WindowsClientRuntimeTrustMaximumBytes||!digest(legacyGuiSha256))return {};
        const auto j=nlohmann::json::parse(text);
        if(!j.is_object()||j.size()!=8U||j.at("magic")!="RBAGENTTRUST1"||!j.at("epoch").is_number_unsigned())return {};
        WindowsClientRuntimeTrust value{j.at("epoch").get<std::uint64_t>(),j.at("gui_path").get<std::string>(),
            j.at("gui_sha256").get<std::string>(),j.at("daemon_path").get<std::string>(),j.at("daemon_sha256").get<std::string>(),
            j.at("service_path").get<std::string>(),j.at("service_sha256").get<std::string>()};
        // Re-encoding also refuses duplicate members, alternate number/escape
        // spellings, whitespace, unknown keys and noncanonical field order.
        if(value.guiSha256!=legacyGuiSha256||encodeWindowsClientRuntimeTrust(value)!=text)return {};
        return value;
    }catch(...){return {};}
}
std::optional<WindowsAgentCallerRole> windowsAgentCallerRole(const WindowsClientRuntimeTrust& trust,
    const WindowsAgentCallerFacts& facts) noexcept {
    if(!valid(trust)||!facts.heldProcess||!facts.protectedImage||!facts.verifiedService||
        facts.processId==0U||facts.processStart==0U||facts.logonId==0U||!isCanonicalWindowsUserSid(facts.userSid)||
        !equalPath(facts.servicePath,trust.servicePath)||facts.serviceSha256!=trust.serviceSha256)return {};
    if(equalPath(facts.imagePath,trust.guiPath)&&facts.imageSha256==trust.guiSha256)return WindowsAgentCallerRole::LegacyGui;
    if(equalPath(facts.imagePath,trust.daemonPath)&&facts.imageSha256==trust.daemonSha256)return WindowsAgentCallerRole::Runtime;
    return {};
}
bool windowsAgentCallerCommandAllowed(WindowsAgentCallerRole role,LocalAgentCommand command) noexcept {
    return (role==WindowsAgentCallerRole::LegacyGui||role==WindowsAgentCallerRole::Runtime)&&
        static_cast<unsigned>(command)<=static_cast<unsigned>(LocalAgentCommand::LiveApplicationPolicyCapabilities);
}
bool windowsAgentTrustCleanupCommand(LocalAgentCommand command) noexcept {
    // No mode change, reconnect, Stage, Prepare or arbitrary privileged call
    // gains authority merely because a trust tuple has been replaced.
    switch(command) {
    case LocalAgentCommand::ProtectionStatus: case LocalAgentCommand::ReleaseOwnedProtection:
    case LocalAgentCommand::DisconnectSession: case LocalAgentCommand::ReleaseProtection:
    case LocalAgentCommand::DisconnectOpenVpnLan: case LocalAgentCommand::ReleaseOpenVpnLanProtection:
    case LocalAgentCommand::DropStandby: case LocalAgentCommand::CancelConnect:return true;
    default:return false;
    }
}
WindowsClientRuntimeTrustState::WindowsClientRuntimeTrustState(WindowsClientRuntimeTrust trust) {
    if(!valid(trust))throw std::invalid_argument("invalid optional agent caller trust");
    auto initial=std::make_shared<const WindowsClientRuntimeTrust>(std::move(trust));
    current_.store(initial);issued_.store(std::make_shared<const Issued>(Issued{initial}));
#ifdef _WIN32
    callers_.store(std::make_shared<const Callers>());
#endif
}
std::shared_ptr<const WindowsClientRuntimeTrust> WindowsClientRuntimeTrustState::snapshot() const noexcept
{return current_.load(std::memory_order_acquire);}
bool WindowsClientRuntimeTrustState::replace(WindowsClientRuntimeTrust next,
    const std::function<bool(std::string_view)>& persist) noexcept {
    try {
        std::unique_lock lock(writer_,std::try_to_lock);if(!lock||!persist||!valid(next))return false;
        const auto old=snapshot();
        if(old->epoch==std::numeric_limits<std::uint64_t>::max()||next.epoch!=old->epoch+1U||next.guiPath!=old->guiPath||next.guiSha256!=old->guiSha256)return false;
        const auto encoded=encodeWindowsClientRuntimeTrust(next);if(encoded.empty())return false;
        auto replacement=std::make_shared<const WindowsClientRuntimeTrust>(std::move(next));
        auto history=std::make_shared<Issued>();
        for(const auto& entry:*issued_.load(std::memory_order_acquire))if(!entry.expired())history->push_back(entry);
        if(history->size()>=64U)return false;history->push_back(replacement);
        // No current snapshot/history changes if the atomic durable write
        // fails or throws. All allocations precede the commit callback.
        if(!persist(encoded))return false;
        issued_.store(std::move(history),std::memory_order_release);
        current_.store(std::move(replacement),std::memory_order_release);return true;
    }catch(...){return false;}
}
bool WindowsClientRuntimeTrustState::permits(const std::shared_ptr<const WindowsClientRuntimeTrust>& captured,
    WindowsAgentCallerRole role,LocalAgentCommand command) const noexcept {
    if(!captured||!windowsAgentCallerCommandAllowed(role,command))return false;
    const auto current=snapshot();if(captured==current)return true;
    if(!windowsAgentTrustCleanupCommand(command)||captured->epoch>=current->epoch)return false;
    // A forged or foreign state's snapshot is never cleanup authority.
    const auto history=issued_.load(std::memory_order_acquire);
    return std::ranges::any_of(*history,[&](const auto& weak){return weak.lock()==captured;});
}
bool WindowsClientRuntimeTrustState::permits(const std::shared_ptr<const WindowsClientRuntimeTrust>& captured,
    WindowsAgentCallerRole role,const LocalAgentWireRequest& request) const noexcept {
    if(!permits(captured,role,request.command))return false;
    // A retained cleanup status is never a new explicit Start/reconnect ticket.
    // These optional flags can turn ordinary ProtectionStatus into admission.
    return captured==snapshot()||(!request.includeConnectAuthority&&!request.connectAuthority&&
        !request.explicitStartAuthorityRequest);
}
#ifdef _WIN32
struct WindowsClientRuntimeTrustState::CallerEntry {
    std::uint32_t processId{};
    std::wstring sid;
    std::uint64_t userEpoch{};
    WindowsAgentCallerCapture capture;
};
std::optional<WindowsAgentCallerCapture> WindowsClientRuntimeTrustState::captureUsing(
    std::uint32_t pid,std::wstring_view sid,std::uint64_t userEpoch,const ContractCapture& producer,bool contract) noexcept {
    try {
        if(pid==0U||sid.empty()||userEpoch==0U||!producer)return {};
        const auto current=snapshot();auto captured=producer(current);
        if(captured) {
            if(!captured->current()||captured->trust!=current||captured->actor.authorizationEpoch()!=userEpoch||
                !windowsAgentCallerCommandAllowed(captured->role,LocalAgentCommand::Capabilities))return {};
            captured->contractOnly=contract;
            auto entry=std::make_shared<const CallerEntry>(CallerEntry{pid,std::wstring(sid),userEpoch,*captured});
            auto previous=callers_.load(std::memory_order_acquire);
            for(;;) {
                auto next=std::make_shared<Callers>();
                for(const auto& old:*previous) {
                    if(!old->capture.current())continue;
                    if(old->processId==pid&&old->sid==sid&&old->userEpoch==userEpoch&&old->capture.contractOnly==contract)continue;
                    next->push_back(old);
                }
                if(next->size()>=64U)return {};
                next->push_back(entry);
                std::shared_ptr<const Callers> desired=std::move(next);
                if(callers_.compare_exchange_weak(previous,desired,std::memory_order_release,std::memory_order_acquire))return captured;
            }
        }
        // A new pipe request may retrieve ONLY this previously admitted live
        // process, never another launch of an old allowlisted digest. The held
        // actor defeats PID reuse; SID/users epoch and native lifetime remain.
        const auto previous=callers_.load(std::memory_order_acquire);
        for(const auto& old:*previous)if(old->processId==pid&&old->sid==sid&&old->userEpoch==userEpoch&&
            old->capture.contractOnly==contract&&old->capture.current()&&
            permits(old->capture.trust,old->capture.role,LocalAgentCommand::ReleaseOwnedProtection))return old->capture;
        return {};
    }catch(...){return {};}
}
std::optional<WindowsAgentCallerCapture> WindowsClientRuntimeTrustState::captureCaller(
    std::uint32_t pid,std::wstring_view sid,std::uint64_t epoch) noexcept {
    return captureUsing(pid,sid,epoch,[&](auto trust){return captureWindowsAgentCaller(pid,sid,epoch,std::move(trust));},false);
}
std::optional<WindowsAgentCallerCapture> WindowsClientRuntimeTrustState::captureCallerForContractTests(
    std::uint32_t pid,std::wstring_view sid,std::uint64_t epoch,const ContractCapture& producer) noexcept {
    return captureUsing(pid,sid,epoch,producer,true);
}
namespace {
struct Handle {
    HANDLE value{};explicit Handle(HANDLE v=nullptr):value(v){}
    ~Handle(){if(value&&value!=INVALID_HANDLE_VALUE)CloseHandle(value);}
    Handle(const Handle&)=delete;Handle& operator=(const Handle&)=delete;
};
struct ScHandle {
    SC_HANDLE value{};explicit ScHandle(SC_HANDLE v):value(v){}
    ~ScHandle(){if(value)CloseServiceHandle(value);}
};
std::wstring wide(std::string_view text){return {text.begin(),text.end()};}
struct HeldCaller {
    AuthenticatedDiagnosticActor caller,service;
    std::shared_ptr<void> callerImage,serviceImage;
    std::uint32_t servicePid{};
    bool current() const noexcept {return caller.alive()&&service.alive()&&servicePid==GetCurrentProcessId();}
};
bool serviceIdentity(const WindowsClientRuntimeTrust& trust,std::shared_ptr<HeldCaller>& held) {
    const auto image=currentProcessImagePath();
    if(!image||!equalPath(std::string(image->string()),trust.servicePath))return false;
    ScHandle manager(OpenSCManagerW(nullptr,nullptr,SC_MANAGER_CONNECT));if(!manager.value)return false;
    ScHandle service(OpenServiceW(manager.value,L"DevourVpnAgent",SERVICE_QUERY_STATUS|SERVICE_QUERY_CONFIG));if(!service.value)return false;
    SERVICE_STATUS_PROCESS status{};DWORD returned{};
    if(!QueryServiceStatusEx(service.value,SC_STATUS_PROCESS_INFO,reinterpret_cast<LPBYTE>(&status),sizeof(status),&returned)||
        status.dwCurrentState!=SERVICE_RUNNING||status.dwProcessId!=GetCurrentProcessId()||status.dwServiceType!=SERVICE_WIN32_OWN_PROCESS)return false;
    std::vector<std::uint8_t> config(8192U);
    if(!QueryServiceConfigW(service.value,reinterpret_cast<QUERY_SERVICE_CONFIGW*>(config.data()),static_cast<DWORD>(config.size()),&returned))return false;
    const auto* info=reinterpret_cast<QUERY_SERVICE_CONFIGW*>(config.data());const auto expected=L"\""+wide(trust.servicePath)+L"\"";
    if(!info->lpBinaryPathName||_wcsicmp(info->lpBinaryPathName,expected.c_str())||!info->lpServiceStartName||
        _wcsicmp(info->lpServiceStartName,L"LocalSystem")||info->dwServiceType!=SERVICE_WIN32_OWN_PROCESS||info->dwStartType!=SERVICE_AUTO_START)return false;
    held->serviceImage=holdWindowsProtectedPath(std::filesystem::path(wide(trust.servicePath)),false);
    const auto actor=captureAuthenticatedDiagnosticActor(GetCurrentProcessId(),L"S-1-5-18",trust.serviceSha256,1U);
    if(!held->serviceImage||!actor)return false;
    held->service=*actor;held->servicePid=status.dwProcessId;return true;
}
}
WindowsAgentTrustRead readWindowsAgentCallerTrustRegistry(std::string_view legacy) noexcept {
    try {
        DWORD type{},size{};
        auto status=RegGetValueW(HKEY_LOCAL_MACHINE,L"SOFTWARE\\Devour\\VpnAgent",L"AgentCallerTrustV1",
            RRF_RT_ANY|RRF_SUBKEY_WOW6464KEY,&type,nullptr,&size);
        if(status==ERROR_FILE_NOT_FOUND)return {WindowsAgentTrustReadStatus::Absent,{}};
        if(status!=ERROR_SUCCESS||type!=REG_SZ||size<sizeof(wchar_t)||size>(WindowsClientRuntimeTrustMaximumBytes+1U)*sizeof(wchar_t)||size%sizeof(wchar_t))return {};
        std::vector<wchar_t> text(size/sizeof(wchar_t));
        if(RegGetValueW(HKEY_LOCAL_MACHINE,L"SOFTWARE\\Devour\\VpnAgent",L"AgentCallerTrustV1",
            RRF_RT_REG_SZ|RRF_SUBKEY_WOW6464KEY,&type,text.data(),&size)!=ERROR_SUCCESS||type!=REG_SZ||
            size!=text.size()*sizeof(wchar_t)||text.back()!=L'\0')return {};
        std::string encoded;encoded.reserve(text.size()-1U);
        for(std::size_t i=0;i+1U<text.size();++i){if(text[i]<32||text[i]>126)return {};encoded.push_back(static_cast<char>(text[i]));}
        auto trust=decodeWindowsClientRuntimeTrust(encoded,legacy);if(!trust)return {};
        return {WindowsAgentTrustReadStatus::Valid,std::move(trust)};
    }catch(...){return {};}
}
bool WindowsAgentCallerCapture::current() const noexcept {
    try {return actor.alive()&&actor.hasProtectionScope()&&trust&&nativeCurrent&&nativeCurrent();}catch(...){return false;}
}
std::optional<WindowsAgentCallerCapture> captureWindowsAgentCaller(std::uint32_t pid,
    std::wstring_view expectedUserSid,std::uint64_t userEpoch,std::shared_ptr<const WindowsClientRuntimeTrust> trust) noexcept {
    try {
        if(!trust||!valid(*trust)||pid==0U||userEpoch==0U)return {};
        Handle process(OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION|SYNCHRONIZE,FALSE,pid));if(!process.value)return {};
        HANDLE rawToken{};if(!OpenProcessToken(process.value,TOKEN_QUERY,&rawToken))return {};Handle token(rawToken);
        std::wstring image(32768U,L'\0');DWORD count=static_cast<DWORD>(image.size());
        if(!QueryFullProcessImageNameW(process.value,0U,image.data(),&count))return {};image.resize(count);
        std::string encoded;for(wchar_t c:image){if(c<32||c>126)return {};encoded.push_back(static_cast<char>(c));}
        const bool gui=equalPath(encoded,trust->guiPath),runtime=equalPath(encoded,trust->daemonPath);if(!gui&&!runtime)return {};
        auto held=std::make_shared<HeldCaller>();held->callerImage=holdWindowsProtectedPath(std::filesystem::path(image),false);
        if(!held->callerImage||!serviceIdentity(*trust,held))return {};
        const auto& hash=gui?trust->guiSha256:trust->daemonSha256;
        auto actor=captureAuthenticatedDiagnosticActor(pid,expectedUserSid,hash,userEpoch);if(!actor)return {};held->caller=*actor;
        TOKEN_STATISTICS stats{};DWORD returned{};FILETIME creation{},exit{},kernel{},user{};
        if(!GetTokenInformation(token.value,TokenStatistics,&stats,sizeof(stats),&returned)||returned<sizeof(stats)||
            !GetProcessTimes(process.value,&creation,&exit,&kernel,&user)||WaitForSingleObject(process.value,0U)!=WAIT_TIMEOUT)return {};
        WindowsAgentCallerFacts facts{encoded,hash,trust->servicePath,trust->serviceSha256,
            std::string(expectedUserSid.begin(),expectedUserSid.end()),pid,
            (static_cast<std::uint64_t>(creation.dwHighDateTime)<<32U)|creation.dwLowDateTime,
            (static_cast<std::uint64_t>(static_cast<std::uint32_t>(stats.AuthenticationId.HighPart))<<32U)|stats.AuthenticationId.LowPart,
            true,true,true};
        const auto role=windowsAgentCallerRole(*trust,facts);if(!role)return {};
        WindowsAgentCallerCapture result{*actor,*role,std::move(trust),[held]{return held->current();}};
        return result.current()?std::optional{std::move(result)}:std::nullopt;
    }catch(...){return {};}
}
#endif
}
