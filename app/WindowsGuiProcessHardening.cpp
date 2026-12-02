#include "app/WindowsGuiProcessHardening.h"

#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <aclapi.h>

#include <array>

namespace devour::app {
namespace {

DWORD restrictProcessAccess() noexcept
{
    HANDLE token = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token)) return GetLastError();
    alignas(TOKEN_USER) std::array<BYTE, sizeof(TOKEN_USER) + SECURITY_MAX_SID_SIZE> user{};
    DWORD size = 0;
    const DWORD tokenError = GetTokenInformation(token, TokenUser, user.data(),
        static_cast<DWORD>(user.size()), &size) ? ERROR_SUCCESS : GetLastError();
    CloseHandle(token);
    if (tokenError != ERROR_SUCCESS) return tokenError;

    constexpr DWORD userAccess = PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE |
        PROCESS_TERMINATE | READ_CONTROL;
    constexpr auto aceSize = sizeof(ACCESS_ALLOWED_ACE) - sizeof(DWORD) + SECURITY_MAX_SID_SIZE;
    alignas(DWORD) std::array<BYTE, sizeof(ACL) + 4 * aceSize> storage{};
    const auto acl = reinterpret_cast<PACL>(storage.data());
    if (!InitializeAcl(acl, static_cast<DWORD>(storage.size()), ACL_REVISION) ||
        !AddAccessAllowedAce(acl, ACL_REVISION, userAccess,
            reinterpret_cast<TOKEN_USER*>(user.data())->User.Sid)) return GetLastError();

    const auto allow = [acl](WELL_KNOWN_SID_TYPE type, DWORD access) {
        alignas(DWORD) std::array<BYTE, SECURITY_MAX_SID_SIZE> sid{};
        DWORD sidSize = static_cast<DWORD>(sid.size());
        return CreateWellKnownSid(type, nullptr, sid.data(), &sidSize) &&
            AddAccessAllowedAce(acl, ACL_REVISION, access, sid.data());
    };
    // OWNER RIGHTS removes the owner's implicit WRITE_DAC. Grant ordinary
    // identity queries and termination while reserving injection-capable
    // process handle rights to SYSTEM and enabled administrators.
    if (!allow(WinCreatorOwnerRightsSid, READ_CONTROL) ||
        !allow(WinLocalSystemSid, PROCESS_ALL_ACCESS) ||
        !allow(WinBuiltinAdministratorsSid, PROCESS_ALL_ACCESS)) return GetLastError();

    return SetSecurityInfo(GetCurrentProcess(), SE_KERNEL_OBJECT,
        DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
        nullptr, nullptr, acl, nullptr);
}

} // namespace

WindowsGuiProcessHardeningResult hardenWindowsGuiProcess() noexcept
{
    const auto processAccessError = restrictProcessAccess();

    PROCESS_MITIGATION_IMAGE_LOAD_POLICY imagePolicy{};
    imagePolicy.NoRemoteImages = 1;
    imagePolicy.NoLowMandatoryLabelImages = 1;
    imagePolicy.PreferSystem32Images = 1;
    const DWORD imageLoadError = SetProcessMitigationPolicy(ProcessImageLoadPolicy,
        &imagePolicy, sizeof(imagePolicy)) ? ERROR_SUCCESS : GetLastError();

    PROCESS_MITIGATION_EXTENSION_POINT_DISABLE_POLICY extensionPolicy{};
    extensionPolicy.DisableExtensionPoints = 1;
    const DWORD extensionPointError = SetProcessMitigationPolicy(ProcessExtensionPointDisablePolicy,
        &extensionPolicy, sizeof(extensionPolicy)) ? ERROR_SUCCESS : GetLastError();

    return {processAccessError, imageLoadError, extensionPointError};
}

} // namespace devour::app
