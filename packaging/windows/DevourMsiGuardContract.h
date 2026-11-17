#pragma once

// Pure parsing/decision boundary shared with inert regression tests. No Windows
// calls, process launches, file mutations, or public MSI paths enter this layer.
#include <algorithm>
#include <cstddef>
#include <map>
#include <set>
#include <stdexcept>
#include <string>
#include <string_view>
#include <vector>

namespace devour::installer {
template<class Acquire, class Read>
auto readMutableTransactionSnapshot(Acquire acquire, Read read) {
    // The returned value owns the snapshot, never its mutable read lease.
    // Close that lease before a privileged child can atomically publish it.
    auto lease = acquire();
    return read(lease);
}
inline std::map<std::wstring, std::wstring> systemProcessEnvironment(
    const std::wstring& windows, const std::wstring& system,
    const std::wstring& programData, const std::wstring& programFiles) {
    // All inputs come from Windows directory/known-folder APIs under SYSTEM,
    // never the invoking user's environment. Machine DPAPI reads fail in an
    // isolated child without SystemDrive even with absolute document paths.
    if (windows.size() < 3 || windows[1] != L':' || windows[2] != L'\\' ||
        !((windows[0] >= L'A' && windows[0] <= L'Z') || (windows[0] >= L'a' && windows[0] <= L'z')))
        throw std::runtime_error("RB_MSI_SYSTEM_ENVIRONMENT_REFUSED");
    return {{L"SystemRoot", windows}, {L"WINDIR", windows},
        {L"SystemDrive", windows.substr(0, 2)}, {L"PATH", system + L";" + windows},
        {L"PSModulePath", system + L"\\WindowsPowerShell\\v1.0\\Modules"},
        {L"ProgramData", programData}, {L"ProgramFiles", programFiles},
        {L"TEMP", windows + L"\\Temp"}, {L"TMP", windows + L"\\Temp"}};
}
inline bool lowerHex(std::string_view value, std::size_t size) noexcept {
    return value.size() == size && std::all_of(value.begin(), value.end(), [](char c) {
        return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f');
    });
}
inline bool canonicalAttempt(std::string_view value) noexcept {
    if (value.size() != 36 || value == "00000000-0000-0000-0000-000000000000") return false;
    for (std::size_t i = 0; i < value.size(); ++i) {
        if (i == 8 || i == 13 || i == 18 || i == 23) {
            if (value[i] != '-') return false;
        } else if (!lowerHex(value.substr(i, 1), 1)) return false;
    }
    return true;
}
inline bool bridgeRelativePath(std::string_view path) noexcept {
    if (path.empty() || path.size() > 512) return false;
    std::size_t start = 0;
    while (start < path.size()) {
        auto end = path.find('/', start);
        if (end == path.npos) end = path.size();
        const auto part = path.substr(start, end - start);
        if (part.empty() || part == "." || part == ".." || part.back() == '.') return false;
        // Win32 device names and alternate streams must never alias an ordinary
        // package leaf. Canonical package names do not need any such spelling.
        std::string folded(part.substr(0, part.find('.')));
        for (auto& c : folded) if (c >= 'A' && c <= 'Z') c = static_cast<char>(c + ('a' - 'A'));
        if (folded == "con" || folded == "prn" || folded == "aux" || folded == "nul" ||
            (folded.size() == 4 && (folded.starts_with("com") || folded.starts_with("lpt")) && folded[3] >= '1' && folded[3] <= '9')) return false;
        if (!std::all_of(part.begin(), part.end(), [](char c) {
            return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
                   (c >= '0' && c <= '9') || c == '_' || c == '-' || c == '.';
        })) return false;
        if (end == path.size()) return true;
        start = end + 1;
    }
    return false;
}
struct BridgePin { std::string path; std::string sha256; };
inline std::vector<BridgePin> parseBridgeManifest(std::string_view bytes, std::string_view attempt) {
    const auto invalid = [] { throw std::runtime_error("RB_MSI_BRIDGE_MANIFEST_REFUSED"); };
    if (!canonicalAttempt(attempt) || bytes.empty() || bytes.size() > 65536 || bytes.back() != '\n' ||
        std::any_of(bytes.begin(), bytes.end(), [](unsigned char c) { return c > 127 || (c < 32 && c != '\n' && c != '\t'); })) invalid();
    std::size_t offset = 0;
    auto line = [&]() {
        const auto end = bytes.find('\n', offset);
        if (end == bytes.npos) { invalid(); return std::string_view{}; }
        const auto result = bytes.substr(offset, end - offset); offset = end + 1; return result;
    };
    if (line() != "RBMSIBRIDGE1" || line() != attempt) invalid();
    std::vector<BridgePin> result;
    std::set<std::string> foldedPaths;
    while (offset < bytes.size()) {
        const auto row = line(); const auto tab = row.find('\t');
        if (tab == row.npos || row.find('\t', tab + 1) != row.npos) invalid();
        const auto path = row.substr(0, tab), sha = row.substr(tab + 1);
        if (!bridgeRelativePath(path) || !lowerHex(sha, 64) || result.size() >= 128 ||
            (!result.empty() && result.back().path >= path)) invalid();
        std::string folded(path);
        for (auto& c : folded) if (c >= 'A' && c <= 'Z') c = static_cast<char>(c + ('a' - 'A'));
        if (!foldedPaths.insert(folded).second) invalid();
        result.push_back({std::string(path), std::string(sha)});
    }
    for (const auto required : {"provision-agent.ps1", "devour-install-diagnostics.ps1", "devour-user-account.ps1",
                                "devour-installer-native.ps1", "DevourInstallerNative.dll", "bin/devour-vpn-agent.exe"}) {
        if (std::none_of(result.begin(), result.end(), [&](const auto& pin) { return pin.path == required; })) invalid();
    }
    return result;
}
inline bool policyRefusesScript(bool enabledPresent, unsigned long enabled, std::wstring_view executionPolicy) noexcept {
    if (enabledPresent && enabled == 0) return true;
    const auto equals = [&](std::wstring_view expected) {
        if (executionPolicy.size() != expected.size()) return false;
        for (std::size_t i = 0; i < expected.size(); ++i) {
            auto c = executionPolicy[i]; if (c >= L'A' && c <= L'Z') c += L'a' - L'A';
            if (c != expected[i]) return false;
        }
        return true;
    };
    return equals(L"allsigned") || equals(L"restricted");
}
inline bool missingRegisteredComponentAllowed(int state, bool canonicalPath, bool fileIsMissing) noexcept {
    // INSTALLSTATE_LOCAL=3, INSTALLSTATE_ABSENT=2, INSTALLSTATE_BROKEN=0.
    return canonicalPath && (state == 3 || (fileIsMissing && (state == 2 || state == 0)));
}
inline bool exactOwnedService(std::wstring_view name, std::wstring_view image, std::wstring_view account,
                              unsigned long type, std::wstring_view canonicalAgent) {
    if (account != L"LocalSystem" || type != 0x10) return false; // SERVICE_WIN32_OWN_PROCESS only
    std::wstring expected = L"\"" + std::wstring(canonicalAgent) + L"\"";
    if (name == L"DevourAmneziaWireGuardTunnel") expected += L" --amneziawg-tunnel-helper";
    else if (name == L"DevourAmneziaWireGuardReserveTunnel") expected += L" --amneziawg-tunnel-reserve-helper";
    else if (name != L"DevourVpnAgent") return false;
    if (image.size() != expected.size()) return false;
    for (std::size_t i = 0; i < image.size(); ++i) {
        auto a = image[i], b = expected[i];
        if (a >= L'A' && a <= L'Z') a += L'a' - L'A';
        if (b >= L'A' && b <= L'Z') b += L'a' - L'A';
        if (a != b) return false;
    }
    return true;
}
} // namespace devour::installer
