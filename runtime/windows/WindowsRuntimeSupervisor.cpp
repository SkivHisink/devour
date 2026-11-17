#include "runtime/windows/WindowsRuntimeSupervisor.h"
#include <array>
#include <vector>
#ifdef _WIN32
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <sddl.h>
#endif

namespace devour::runtime {
namespace {
bool daemonPath(const std::string& path) {
    return control::canonicalRuntimeImagePath(path) && path.ends_with("\\devour-clientd.exe");
}
bool validUser(const RuntimeInteractiveUser& user) {
    return user.primaryToken && user.interactive && !user.elevated && !user.systemAccount &&
        control::canonicalRuntimeSid(user.principal.sid) && user.principal.sid!="S-1-5-18" &&
        user.principal.sid!="S-1-5-19" && user.principal.sid!="S-1-5-20" &&
        user.principal.sessionId!=0U && user.principal.logonId!=0U;
}
bool validPolicy(const WindowsRuntimeSupervisorPolicy& policy) {
    // Task Scheduler's documented minimum RestartInterval is one minute.
    // This product policy deliberately caps both attempts and interval.
    return policy.restartCount>=1U && policy.restartCount<=5U &&
        policy.restartInterval>=std::chrono::seconds(60) && policy.restartInterval<=std::chrono::seconds(900);
}
bool validReceipt(const control::WindowsFrontendReceipt& receipt) {
    return receipt.role==control::RuntimePeerRole::Runtime && daemonPath(receipt.installedImagePath) &&
        control::canonicalRuntimeSha256(receipt.imageSha256) && control::canonicalRuntimeImageVersion(receipt.imageVersion);
}
bool validPlan(const WindowsRuntimeSupervisorPlan& plan) {
    return validUser({plan.principal,true,true,false,false}) && validReceipt(plan.runtimeReceipt) && validPolicy(plan.policy) &&
        plan.taskName=="Devour.ClientDaemon."+plan.principal.sid && plan.logonType=="InteractiveToken" &&
        plan.runLevel=="LeastPrivilege" && plan.multipleInstancesPolicy=="IgnoreNew" &&
        plan.lifetime.survivesFrontendExit && !plan.lifetime.nativeFrontendLifetimeVerified &&
        plan.lifetime.logonTaskDesigned && !plan.lifetime.logonTaskRegistered &&
        !plan.lifetime.nativeLogonVerified && !plan.lifetime.supportsLastLogoffPersistence && !plan.lifetime.supportsBootBeforeLogon;
}
std::string xmlEscape(const std::string& text) {
    std::string result;
    for(const auto c:text) {
        if(c=='&') result+="&amp;"; else if(c=='<') result+="&lt;"; else if(c=='>') result+="&gt;";
        else if(c=='\"') result+="&quot;"; else if(c=='\'') result+="&apos;"; else result+=c;
    }
    return result;
}
void replace(std::string& text,const std::string& from,const std::string& to) {
    std::size_t offset=0U;
    while((offset=text.find(from,offset))!=std::string::npos) { text.replace(offset,from.size(),to); offset+=to.size(); }
}
}

std::optional<RuntimeInteractiveUser> captureCurrentRuntimeInteractiveUser() noexcept {
#ifdef _WIN32
    try {
        HANDLE raw{}; if(!OpenProcessToken(GetCurrentProcess(),TOKEN_QUERY,&raw)) return {};
        struct Closer { void operator()(void* h) const noexcept { if(h) CloseHandle(h); } };
        const std::unique_ptr<void,Closer> token(raw);
        TOKEN_STATISTICS statistics{}; TOKEN_ELEVATION elevation{}; DWORD session{},returned{};
        if(!GetTokenInformation(raw,TokenStatistics,&statistics,sizeof(statistics),&returned) || returned<sizeof(statistics) ||
            !GetTokenInformation(raw,TokenSessionId,&session,sizeof(session),&returned) || returned<sizeof(session) ||
            !GetTokenInformation(raw,TokenElevation,&elevation,sizeof(elevation),&returned) || returned<sizeof(elevation)) return {};
        DWORD processSession{};
        if(!ProcessIdToSessionId(GetCurrentProcessId(),&processSession) || processSession!=session) return {};
        DWORD needed{}; GetTokenInformation(raw,TokenUser,nullptr,0U,&needed);
        if(needed<sizeof(TOKEN_USER) || needed>65536U) return {};
        std::vector<std::uint8_t> userBytes(needed);
        if(!GetTokenInformation(raw,TokenUser,userBytes.data(),needed,&returned) || returned<sizeof(TOKEN_USER)) return {};
        const auto* user=reinterpret_cast<const TOKEN_USER*>(userBytes.data());
        if(!IsValidSid(user->User.Sid)) return {};
        LPSTR sid{}; if(!ConvertSidToStringSidA(user->User.Sid,&sid)) return {};
        const std::unique_ptr<void,decltype(&LocalFree)> sidOwner(sid,LocalFree);
        RuntimeInteractiveUser result;
        result.principal={sid,(static_cast<std::uint64_t>(static_cast<std::uint32_t>(statistics.AuthenticationId.HighPart))<<32U)|
            statistics.AuthenticationId.LowPart,session};
        result.primaryToken=statistics.TokenType==TokenPrimary;
        result.elevated=elevation.TokenIsElevated!=0U;
        result.systemAccount=result.principal.sid=="S-1-5-18" || result.principal.sid=="S-1-5-19" || result.principal.sid=="S-1-5-20";
        needed=0U; GetTokenInformation(raw,TokenGroups,nullptr,0U,&needed);
        if(needed<sizeof(TOKEN_GROUPS) || needed>65536U) return {};
        std::vector<std::uint8_t> groupBytes(needed);
        if(!GetTokenInformation(raw,TokenGroups,groupBytes.data(),needed,&returned) || returned<sizeof(TOKEN_GROUPS)) return {};
        const auto* groups=reinterpret_cast<const TOKEN_GROUPS*>(groupBytes.data());
        if(groups->GroupCount>(returned-FIELD_OFFSET(TOKEN_GROUPS,Groups))/sizeof(SID_AND_ATTRIBUTES)) return {};
        alignas(SID) std::array<std::uint8_t,SECURITY_MAX_SID_SIZE> interactiveBytes{}; DWORD interactiveSize=static_cast<DWORD>(interactiveBytes.size());
        if(!CreateWellKnownSid(WinInteractiveSid,nullptr,interactiveBytes.data(),&interactiveSize)) return {};
        for(DWORD i=0U;i<groups->GroupCount;++i) {
            const auto& group=groups->Groups[i];
            if((group.Attributes&SE_GROUP_ENABLED)!=0U && (group.Attributes&SE_GROUP_USE_FOR_DENY_ONLY)==0U &&
                IsValidSid(group.Sid) && EqualSid(group.Sid,interactiveBytes.data())) result.interactive=true;
        }
        return result;
    } catch(...) { return {}; }
#else
    return {};
#endif
}
std::optional<WindowsRuntimeSupervisorPlan> WindowsRuntimeSupervisor::design(
    const RuntimeInteractiveUser& user, const control::WindowsFrontendReceipt& receipt, WindowsRuntimeSupervisorPolicy policy) {
    if(!validUser(user) || !validReceipt(receipt) || !validPolicy(policy)) return {};
    WindowsRuntimeSupervisorPlan plan; plan.principal=user.principal; plan.runtimeReceipt=receipt; plan.policy=policy;
    plan.taskName="Devour.ClientDaemon."+user.principal.sid; plan.lifetime=designedLifetime(); return plan;
}
std::string WindowsRuntimeSupervisor::renderLogonTask(const WindowsRuntimeSupervisorPlan& plan) {
    if(!validPlan(plan)) return {};
    // Kept byte-equivalent to the off-package source template by the pure gate.
    // Rendering conveys no registration or token evidence.
    std::string xml=R"xml(<?xml version="1.0" encoding="UTF-8"?>
<Task version="1.4" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <RegistrationInfo>
    <URI>\@DEVOUR_RUNTIME_TASK_NAME@</URI>
    <Description>Devour per-user daemon; interactive logon only; A12 native acceptance required.</Description>
  </RegistrationInfo>
  <Triggers>
    <LogonTrigger><Enabled>true</Enabled><UserId>@DEVOUR_RUNTIME_SID@</UserId></LogonTrigger>
  </Triggers>
  <Principals>
    <Principal id="RuntimeUser"><UserId>@DEVOUR_RUNTIME_SID@</UserId><LogonType>InteractiveToken</LogonType><RunLevel>LeastPrivilege</RunLevel></Principal>
  </Principals>
  <Settings>
    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>
    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>
    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>
    <AllowHardTerminate>false</AllowHardTerminate>
    <StartWhenAvailable>false</StartWhenAvailable>
    <RunOnlyIfNetworkAvailable>false</RunOnlyIfNetworkAvailable>
    <AllowStartOnDemand>true</AllowStartOnDemand>
    <Enabled>true</Enabled>
    <ExecutionTimeLimit>PT0S</ExecutionTimeLimit>
    <RestartOnFailure><Interval>PT@DEVOUR_RUNTIME_RESTART_SECONDS@S</Interval><Count>@DEVOUR_RUNTIME_RESTART_COUNT@</Count></RestartOnFailure>
  </Settings>
  <Actions Context="RuntimeUser">
    <Exec><Command>@DEVOUR_RUNTIME_IMAGE_XML@</Command><Arguments>--supervised</Arguments><WorkingDirectory>@DEVOUR_RUNTIME_DIRECTORY_XML@</WorkingDirectory></Exec>
  </Actions>
</Task>
)xml";
    replace(xml,"@DEVOUR_RUNTIME_TASK_NAME@",plan.taskName); replace(xml,"@DEVOUR_RUNTIME_SID@",plan.principal.sid);
    replace(xml,"@DEVOUR_RUNTIME_IMAGE_XML@",xmlEscape(plan.runtimeReceipt.installedImagePath));
    const auto lastSlash=plan.runtimeReceipt.installedImagePath.rfind('\\');
    replace(xml,"@DEVOUR_RUNTIME_DIRECTORY_XML@",xmlEscape(plan.runtimeReceipt.installedImagePath.substr(0U,lastSlash)));
    replace(xml,"@DEVOUR_RUNTIME_RESTART_SECONDS@",std::to_string(plan.policy.restartInterval.count()));
    replace(xml,"@DEVOUR_RUNTIME_RESTART_COUNT@",std::to_string(plan.policy.restartCount)); return xml;
}
std::optional<std::chrono::seconds> WindowsRuntimeSupervisor::crashRestartDelay(
    const WindowsRuntimeSupervisorPlan& plan, unsigned failureNumber) {
    if(!validPlan(plan) || failureNumber==0U || failureNumber>plan.policy.restartCount) return {};
    return plan.policy.restartInterval;
}
RuntimeLifetimeMetadata WindowsRuntimeSupervisor::designedLifetime() {
    RuntimeLifetimeMetadata lifetime;
    lifetime.effectiveLifetime="frontend-independent process by design under current interactive user token; logon task designed, not registered; native frontend/job/logoff/boot lifetime unverified (A12)";
    return lifetime;
}
}
