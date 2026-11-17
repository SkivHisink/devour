#pragma once

#include <windows.h>

// Private named objects carry only these test-process identities. No product
// paths, registry entries, services or desktop applications are involved.
struct InteractiveLaunchFixture {
    DWORD desktopProcess{};
    DWORD helperProcess{};
    DWORD controlProcess{};
    DWORD error{};
    LONG cleanEnvironment{};
    LONG helperJobAssigned{};
    DWORD workerStage{};
    DWORD workerError{};
    char workerDiagnostic[256]{};
};

inline constexpr wchar_t interactiveLaunchPoison[] = L"DEVOUR_TEST_INSTALLER_ONLY_ENV_107";
