#include "app/WindowsGuiProcessHardening.h"

#define NOMINMAX
#include <windows.h>
#include <aclapi.h>

#include <array>
#include <iostream>

namespace {

bool check(bool condition, const char* message)
{
    if (!condition) std::cerr << "FAIL: " << message << '\n';
    return condition;
}

bool checkAccountAccess()
{
    constexpr DWORD queryAccess = PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE |
        PROCESS_TERMINATE | READ_CONTROL;
    const HANDLE query = OpenProcess(queryAccess, FALSE, GetCurrentProcessId());
    std::array<wchar_t, MAX_PATH> image{};
    DWORD length = static_cast<DWORD>(image.size());
    bool passed = check(query && QueryFullProcessImageNameW(query, 0, image.data(), &length) &&
            length != 0 && WaitForSingleObject(query, 0) == WAIT_TIMEOUT,
        "same-account identity query, waiting and termination rights are available");
    if (query) CloseHandle(query);

    const auto denied = [](DWORD access) {
        const HANDLE handle = OpenProcess(access, FALSE, GetCurrentProcessId());
        if (!handle) return GetLastError() == ERROR_ACCESS_DENIED;
        CloseHandle(handle);
        return false;
    };
    passed &= check(denied(PROCESS_VM_WRITE), "fresh process VM-write handle is denied");
    passed &= check(denied(PROCESS_VM_OPERATION), "fresh process VM-operation handle is denied");
    passed &= check(denied(PROCESS_CREATE_THREAD), "fresh process thread-creation handle is denied");
    passed &= check(denied(PROCESS_DUP_HANDLE), "fresh process handle-duplication handle is denied");
    passed &= check(denied(WRITE_DAC), "the process owner cannot replace the DACL");
    return passed;
}

} // namespace

int main()
{
    HANDLE token = nullptr;
    if (!check(OpenProcessToken(GetCurrentProcess(), TOKEN_DUPLICATE | TOKEN_QUERY, &token) != FALSE,
            "read the test process token")) return 1;

    // Make the user the actual process owner even under an elevated runner so
    // the test exercises the owner's implicit WRITE_DAC path.
    alignas(TOKEN_USER) std::array<BYTE, sizeof(TOKEN_USER) + SECURITY_MAX_SID_SIZE> user{};
    DWORD bytes = 0;
    const bool ownerSet = GetTokenInformation(token, TokenUser, user.data(),
            static_cast<DWORD>(user.size()), &bytes) &&
        SetSecurityInfo(GetCurrentProcess(), SE_KERNEL_OBJECT, OWNER_SECURITY_INFORMATION,
            reinterpret_cast<TOKEN_USER*>(user.data())->User.Sid, nullptr, nullptr, nullptr) == ERROR_SUCCESS;

    alignas(DWORD) std::array<BYTE, SECURITY_MAX_SID_SIZE> admins{};
    bytes = static_cast<DWORD>(admins.size());
    SID_AND_ATTRIBUTES disabledGroup{admins.data(), 0};
    HANDLE restricted = nullptr;
    const bool filtered = CreateWellKnownSid(WinBuiltinAdministratorsSid, nullptr, admins.data(), &bytes) &&
        CreateRestrictedToken(token, DISABLE_MAX_PRIVILEGE, 1, &disabledGroup, 0, nullptr, 0, nullptr, &restricted);
    CloseHandle(token);
    if (!check(ownerSet && filtered, "prepare a same-user filtered token and set the fixture owner")) {
        if (restricted) CloseHandle(restricted);
        return 1;
    }

    const auto result = devour::app::hardenWindowsGuiProcess();
    bool passed = check(result.processAccessError == 0 && result.imageLoadError == 0 &&
            result.extensionPointError == 0, "Windows applied the process restrictions");
    if (!passed) std::cerr << "Win32 status: " << result.processAccessError << ' '
        << result.imageLoadError << ' ' << result.extensionPointError << '\n';

    PROCESS_MITIGATION_IMAGE_LOAD_POLICY imagePolicy{};
    passed &= check(GetProcessMitigationPolicy(GetCurrentProcess(), ProcessImageLoadPolicy,
            &imagePolicy, sizeof(imagePolicy)) && imagePolicy.NoRemoteImages &&
            imagePolicy.NoLowMandatoryLabelImages && imagePolicy.PreferSystem32Images,
        "remote and low-label image loads are blocked and System32 images are preferred");
    PROCESS_MITIGATION_EXTENSION_POINT_DISABLE_POLICY extensionPolicy{};
    passed &= check(GetProcessMitigationPolicy(GetCurrentProcess(), ProcessExtensionPointDisablePolicy,
            &extensionPolicy, sizeof(extensionPolicy)) && extensionPolicy.DisableExtensionPoints,
        "legacy extension-point image injection is disabled");

    // Keep the original integrity level so the kernel access checks below
    // attribute the denial to the DACL, independent of the test runner's IL.
    if (check(ImpersonateLoggedOnUser(restricted) != FALSE, "impersonate the filtered token")) {
        passed &= checkAccountAccess();
        passed &= check(RevertToSelf() != FALSE, "restore the original token");
    } else {
        passed = false;
    }
    CloseHandle(restricted);
    if (passed) std::cout << "PASS: process access and mitigation policies\n";
    return passed ? 0 : 1;
}
