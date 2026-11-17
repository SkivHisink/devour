#pragma once

#ifdef _WIN32

#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <Windows.h>

#include <optional>
#include <string>
#include <string_view>

namespace devour::agent {

// TokenUser identifies the process account, not an impersonated thread or an
// administrator group membership. An unreadable token is not a negative match.
[[nodiscard]] std::optional<bool>
isWindowsCurrentProcessLocalSystem() noexcept;

class WindowsProfileValidityBootAnchor final {
public:
    WindowsProfileValidityBootAnchor() = default;

    // Injectable only for isolated HKCU fixtures. Production callers use the
    // fixed HKLM location and descriptor through the default constructor.
    static constexpr std::wstring_view TestKeyPrefix =
        L"Software\\Devour.ProfileValidityBootAnchor.Tests.";
    WindowsProfileValidityBootAnchor(
        HKEY root, std::wstring subKey, std::wstring securityDescriptor);

    // The volatile key's creation class publishes the complete random marker
    // in the same registry operation that creates the key. Reopening never
    // writes or repairs an existing marker. All failures return nullopt.
    [[nodiscard]] std::optional<std::string> readOrCreate() const noexcept;

private:
    HKEY root_{HKEY_LOCAL_MACHINE};
    std::wstring subKey_{L"SOFTWARE\\Devour.ProfileValidityBoot.v1"};
    std::wstring securityDescriptor_{L"D:P(A;;KA;;;SY)(A;;KA;;;BA)"};
    bool testLocation_{false};
};

} // namespace devour::agent

#endif
