#include "agent/windows/WindowsUserspaceFirewallCleanup.h"

#ifdef _WIN32

#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <netfw.h>
#include <shlobj.h>
#include <knownfolders.h>

#include <cstdlib>
#include <iostream>
#include <string>
#include <string_view>

namespace {

void expect(const bool condition, const std::string_view message)
{
    if (!condition) {
        std::cerr << "FAIL: " << message << '\n';
        std::exit(EXIT_FAILURE);
    }
}

void onlyTheExactLegacyManagedHysteriaTcpAllowIsEligible()
{
    using devour::agent::WindowsUserspaceFirewallRuleEvidence;
    using devour::agent::windowsUserspaceLegacyFirewallRuleEligible;
    PWSTR raw = nullptr;
    const auto knownFolderError = SHGetKnownFolderPath(FOLDERID_ProgramData, KF_FLAG_DEFAULT, nullptr, &raw);
    expect(SUCCEEDED(knownFolderError) && raw != nullptr, "machine ProgramData known folder unavailable");
    std::wstring path(raw);
    CoTaskMemFree(raw);
    if (!path.empty() && path.back() != L'\\') path += L'\\';
    path += L"DevourAgent\\engines\\hysteria2\\hysteria.exe";
    const auto ruleName = [](const std::wstring_view application) {
        return L"sing-tun (" + std::wstring(application) + L")";
    };
    const WindowsUserspaceFirewallRuleEvidence own{
        .name = ruleName(path), .applicationName = std::wstring(path),
        .direction = NET_FW_RULE_DIR_IN, .action = NET_FW_ACTION_ALLOW,
        .protocol = NET_FW_IP_PROTOCOL_TCP};
    expect(windowsUserspaceLegacyFirewallRuleEligible(path, own),
        "the exact legacy managed Hysteria inbound TCP allow was refused");
    auto changed = own;
    changed.applicationName = path;
    for (auto& c : changed.applicationName) {
        if (c >= L'a' && c <= L'z') c = static_cast<wchar_t>(c - L'a' + L'A');
    }
    expect(windowsUserspaceLegacyFirewallRuleEligible(path, changed),
        "Windows path case differences changed ownership");

    constexpr std::wstring_view foreign = L"C:\\Program Files\\FlyFrogLLC\\Happ\\tun\\sing-box.exe";
    changed = own;
    changed.name = ruleName(foreign);
    changed.applicationName = std::wstring(foreign);
    expect(!windowsUserspaceLegacyFirewallRuleEligible(path, changed),
        "the owner's foreign Happ sing-tun rule was adopted");
    changed.name = own.name;
    expect(!windowsUserspaceLegacyFirewallRuleEligible(path, changed),
        "a same-name foreign application was adopted");
    changed = own;
    changed.direction = NET_FW_RULE_DIR_OUT;
    expect(!windowsUserspaceLegacyFirewallRuleEligible(path, changed), "an outbound rule was adopted");
    changed = own;
    changed.action = NET_FW_ACTION_BLOCK;
    expect(!windowsUserspaceLegacyFirewallRuleEligible(path, changed), "a block rule was adopted");
    changed = own;
    changed.protocol = NET_FW_IP_PROTOCOL_UDP;
    expect(!windowsUserspaceLegacyFirewallRuleEligible(path, changed), "a UDP rule was adopted");
    changed = own;
    changed.name += L" extra";
    expect(!windowsUserspaceLegacyFirewallRuleEligible(path, changed), "a rule name suffix was ignored");
    auto traversal = path;
    traversal.insert(traversal.find(L"hysteria2\\"), L"hysteria2\\..\\");
    auto slashes = path;
    for (auto& c : slashes) if (c == L'\\') c = L'/';
    for (const auto& invalid : {
             std::wstring(L"C:\\OtherProgramData\\DevourAgent\\engines\\hysteria2\\hysteria.exe"),
             std::wstring(L"C:\\Users\\fixture\\hysteria.exe"), traversal, L"\\\\?\\" + path,
             std::wstring(L"%ProgramData%\\DevourAgent\\engines\\hysteria2\\hysteria.exe"), slashes}) {
        changed = own;
        changed.name = ruleName(invalid);
        changed.applicationName = invalid;
        expect(!windowsUserspaceLegacyFirewallRuleEligible(invalid, changed),
            "an arbitrary, noncanonical or aliased configured application was accepted");
    }
    changed = own;
    changed.applicationName.push_back(L'\0');
    changed.applicationName += L"foreign";
    expect(!windowsUserspaceLegacyFirewallRuleEligible(path, changed),
        "an embedded-null application suffix was ignored");
}

} // namespace

int main()
{
    // Eligibility and OS known-folder reads only: never instantiate firewall
    // COM, enumerate policy, remove a rule or change network state in a test.
    onlyTheExactLegacyManagedHysteriaTcpAllowIsEligible();
    std::cout << "PASS: exact legacy managed userspace firewall ownership\n";
    return EXIT_SUCCESS;
}

#endif
