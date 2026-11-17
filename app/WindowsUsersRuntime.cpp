#include "app/WindowsUsersRuntime.h"
#ifdef _WIN32
#include "app/ClientBootstrapConfiguration.h"
#include "agent/windows/WindowsClientUsersPolicy.h"
#include "agent/windows/WindowsProcessIdentity.h"
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <shellapi.h>
#include <algorithm>
#include <filesystem>
namespace devour::app {
namespace {
struct Handle{HANDLE value{};~Handle(){if(value && value!=INVALID_HANDLE_VALUE)CloseHandle(value);}};
struct Service{SC_HANDLE value{};~Service(){if(value)CloseServiceHandle(value);}};
WindowsUsersRuntimeError resultCode(DWORD result)
{
    using E=agent::WindowsUserAdminError;
    switch(static_cast<E>(result)){
    case E::None:return WindowsUsersRuntimeError::None;
    case E::Unauthorized:return WindowsUsersRuntimeError::NotAdministrator;
    case E::InvalidSid:return WindowsUsersRuntimeError::InvalidUser;
    case E::NotLocalUser:return WindowsUsersRuntimeError::NativeLocalUserRequired;
    case E::MachineBusy:return WindowsUsersRuntimeError::MachineBusy;
    case E::Limit:return WindowsUsersRuntimeError::Limit;
    case E::CommitMismatch:return WindowsUsersRuntimeError::CommitMismatch;
    default:return WindowsUsersRuntimeError::NativeFailure;
    }
}
class Runtime final:public IWindowsUsersRuntime {
public:
    WindowsUsersRuntimeListResult listLocalUsers()override{
        WindowsUsersRuntimeListResult result;
        result.administrator=agent::windowsCurrentAccountIsAdministrator();
        if(!result.administrator){result.error=WindowsUsersRuntimeError::NotAdministrator;return result;}
        const auto users=agent::windowsLocalUserAccounts();if(!users){result.error=WindowsUsersRuntimeError::NativeFailure;return result;}
        result.available=true;result.error=WindowsUsersRuntimeError::None;
        for(const auto& user:*users)result.users.push_back({QString::fromStdWString(user.sid),QString::fromStdWString(user.displayName),user.allowed});
        return result;
    }
    WindowsUsersRuntimeError applyAllowedUserChange(const QString& text,bool allow)override{
        const auto sid=text.toStdString();
        if(!agent::isCanonicalWindowsUserSid(sid))return WindowsUsersRuntimeError::InvalidUser;
        if(!agent::windowsCurrentAccountIsAdministrator())return WindowsUsersRuntimeError::NotAdministrator;
        const auto accounts=agent::windowsLocalUserAccounts();
        if(!accounts || !std::ranges::any_of(*accounts,[&](const auto& u){return u.sid==text.toStdWString();}))return WindowsUsersRuntimeError::NativeLocalUserRequired;
        Service manager{OpenSCManagerW(nullptr,nullptr,SC_MANAGER_CONNECT)};
        Service service{manager.value?OpenServiceW(manager.value,L"DevourVpnAgent",SERVICE_QUERY_CONFIG):nullptr};
        if(!service.value)return WindowsUsersRuntimeError::CapabilityUnavailable;
        DWORD size{};QueryServiceConfigW(service.value,nullptr,0,&size);
        if(size<sizeof(QUERY_SERVICE_CONFIGW) || size>16384U)return WindowsUsersRuntimeError::NativeFailure;
        std::vector<std::uint8_t> bytes(size);auto* config=reinterpret_cast<QUERY_SERVICE_CONFIGW*>(bytes.data());
        if(!QueryServiceConfigW(service.value,config,size,&size) || !config->lpBinaryPathName)return WindowsUsersRuntimeError::NativeFailure;
        const std::wstring command(config->lpBinaryPathName);
        if(command.size()<3U || command.size()>1026U || command.front()!=L'"' || command.back()!=L'"')return WindowsUsersRuntimeError::NativeFailure;
        const std::filesystem::path image(command.substr(1U,command.size()-2U));
        if(!image.is_absolute() || image.lexically_normal()!=image || image.native().starts_with(L"\\\\") ||
            (image.filename()!=L"DevourVpnAgent.exe" && image.filename()!=L"devour-vpn-agent.exe") ||
            image.native().find(L'"')!=std::wstring::npos)return WindowsUsersRuntimeError::NativeFailure;
        auto ancestor=image.root_path();for(const auto& part:image.relative_path()){
            ancestor/=part;const auto attributes=GetFileAttributesW(ancestor.c_str());
            if(attributes==INVALID_FILE_ATTRIBUTES || (attributes&FILE_ATTRIBUTE_REPARSE_POINT))return WindowsUsersRuntimeError::NativeFailure;
        }
        Handle held{CreateFileW(image.c_str(),GENERIC_READ|FILE_READ_ATTRIBUTES,FILE_SHARE_READ,nullptr,OPEN_EXISTING,
            FILE_FLAG_OPEN_REPARSE_POINT,nullptr)};
        if(held.value==INVALID_HANDLE_VALUE)return WindowsUsersRuntimeError::NativeFailure;
        const auto hash=agent::fileSha256(image);if(!hash)return WindowsUsersRuntimeError::NativeFailure;
        auto canonical=*hash;std::ranges::transform(canonical,canonical.begin(),[](char c){return c>='A' && c<='F'?static_cast<char>(c+32):c;});
        if(canonical!=bootstrap::WindowsAgentExpectedSha256)return WindowsUsersRuntimeError::NativeFailure;
        const auto arguments=std::wstring(allow?L"--allow-user ":L"--disallow-user ")+text.toStdWString();
        SHELLEXECUTEINFOW launch{sizeof(SHELLEXECUTEINFOW)};
        launch.fMask=SEE_MASK_NOCLOSEPROCESS|SEE_MASK_NOASYNC;launch.lpVerb=L"runas";
        launch.lpFile=image.c_str();launch.lpParameters=arguments.c_str();launch.nShow=SW_HIDE;
        if(!ShellExecuteExW(&launch))return GetLastError()==ERROR_CANCELLED?WindowsUsersRuntimeError::Cancelled:WindowsUsersRuntimeError::NativeFailure;
        Handle process{launch.hProcess};DWORD code{};
        if(!process.value || WaitForSingleObject(process.value,60000U)!=WAIT_OBJECT_0 || !GetExitCodeProcess(process.value,&code))return WindowsUsersRuntimeError::NativeFailure;
        return resultCode(code);
    }
    void cancel()noexcept override{} // cancellation before elevation is handled by the consent controller
};
}
std::shared_ptr<IWindowsUsersRuntime> makeWindowsUsersRuntime(){return std::make_shared<Runtime>();}
} // namespace devour::app
#endif
