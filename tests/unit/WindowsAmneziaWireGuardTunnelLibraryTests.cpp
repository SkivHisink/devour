#include "agent/windows/WindowsAmneziaWireGuardTunnelLibrary.h"
#include "agent/windows/WindowsProcessIdentity.h"

#define NOMINMAX
#include <windows.h>
#include <winioctl.h>

#include <array>
#include <chrono>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <functional>
#include <iostream>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>

namespace {

std::string LibraryPath;
std::string LibrarySha256;
std::string WintunPath;
std::string WintunSha256;

using devour::agent::WindowsAmneziaWireGuardTunnelLibrary;
using devour::agent::
    WindowsAmneziaWireGuardTunnelLibraryConfiguration;

void expect(const bool condition, const std::string& message)
{
    if (!condition) {
        throw std::runtime_error(message);
    }
}

void serviceNamesAreCanonical()
{
    expect(
        devour::agent::isCanonicalWindowsAmneziaWireGuardServiceName(
            L"DevourAwg_0123456789") &&
            !devour::agent::isCanonicalWindowsAmneziaWireGuardServiceName(
                L"") &&
            !devour::agent::isCanonicalWindowsAmneziaWireGuardServiceName(
                L"AmneziaWGTunnel$secret") &&
            !devour::agent::isCanonicalWindowsAmneziaWireGuardServiceName(
                L"service name"),
        "unsafe AWG service name was accepted");
}

void configuredUpstreamLibraryLoadsExactExport()
{
    if (LibraryPath.empty() || LibrarySha256.empty() ||
        WintunPath.empty() || WintunSha256.empty()) {
        std::cout << "SKIP upstream library path not configured\n";
        return;
    }
    const WindowsAmneziaWireGuardTunnelLibraryConfiguration configuration{
        .dllPath =
            std::filesystem::absolute(LibraryPath).lexically_normal(),
        .expectedSha256 = LibrarySha256,
        .wintunPath =
            std::filesystem::absolute(WintunPath).lexically_normal(),
        .expectedWintunSha256 = WintunSha256,
    };
    expect(
        devour::agent::
            isValidWindowsAmneziaWireGuardTunnelLibraryConfiguration(
                configuration),
        "pinned upstream tunnel library failed validation");
    WindowsAmneziaWireGuardTunnelLibrary library(configuration);
    expect(library.available(),
           "pinned upstream tunnel service export was unavailable");
}

class TemporaryLibraries final {
public:
    TemporaryLibraries()
        : directory(std::filesystem::temp_directory_path() /
            ("devour-awg-availability-" + std::to_string(
                std::chrono::steady_clock::now().time_since_epoch().count())))
    {
        expect(std::filesystem::create_directory(directory), "unable to create availability fixture directory");
        write(directory / "tunnel.dll", "first-tunnel");
        write(directory / "wintun.dll", "first-wintun");
    }
    ~TemporaryLibraries()
    {
        std::error_code ignored;
        for (const auto name : {"tunnel.dll", "wintun.dll", "replacement.dll"})
            std::filesystem::remove(directory / name, ignored);
        std::filesystem::remove(directory, ignored);
    }
    static void write(const std::filesystem::path& path, const std::string_view bytes)
    {
        std::ofstream stream(path, std::ios::binary | std::ios::trunc);
        stream.write(bytes.data(), static_cast<std::streamsize>(bytes.size()));
        stream.close();
        expect(static_cast<bool>(stream), "unable to write availability fixture");
    }
    [[nodiscard]] WindowsAmneziaWireGuardTunnelLibraryConfiguration configuration() const
    {
        const auto tunnel = devour::agent::fileSha256(directory / "tunnel.dll");
        const auto wintun = devour::agent::fileSha256(directory / "wintun.dll");
        expect(tunnel.has_value() && wintun.has_value(), "unable to hash availability fixture");
        return {.dllPath = directory / "tunnel.dll", .expectedSha256 = *tunnel,
            .wintunPath = directory / "wintun.dll", .expectedWintunSha256 = *wintun,
            .requireAgentManagedFirewall = true};
    }
    std::filesystem::path directory;
};

[[nodiscard]] bool positiveNativeUsn(const std::filesystem::path& path)
{
    const HANDLE file = CreateFileW(path.c_str(), GENERIC_READ,
        FILE_SHARE_READ | FILE_SHARE_DELETE, nullptr, OPEN_EXISTING, 0U, nullptr);
    expect(file != INVALID_HANDLE_VALUE, "unable to observe native change-token fixture");
    READ_FILE_USN_DATA versions{2U, 3U};
    alignas(std::uint64_t) std::array<unsigned char, 1024U> buffer{};
    DWORD returned = 0U;
    const bool observed = DeviceIoControl(file, FSCTL_READ_FILE_USN_DATA, &versions, sizeof(versions),
        buffer.data(), static_cast<DWORD>(buffer.size()), &returned, nullptr) != FALSE;
    CloseHandle(file);
    if (!observed || returned < sizeof(USN_RECORD_COMMON_HEADER)) return false;
    USN_RECORD_COMMON_HEADER header{};
    std::memcpy(&header, buffer.data(), sizeof(header));
    if (header.MajorVersion == 2U && returned >= offsetof(USN_RECORD_V2, FileName)) {
        USN_RECORD_V2 record{};
        std::memcpy(&record, buffer.data(), offsetof(USN_RECORD_V2, FileName));
        return record.Usn > 0;
    }
    if (header.MajorVersion == 3U && returned >= offsetof(USN_RECORD_V3, FileName)) {
        USN_RECORD_V3 record{};
        std::memcpy(&record, buffer.data(), offsetof(USN_RECORD_V3, FileName));
        return record.Usn > 0;
    }
    return false;
}

void unchangedAvailabilityCachesVerificationAndConfigurationChangesInvalidate()
{
    TemporaryLibraries libraries;
    auto config = libraries.configuration();
    std::size_t calls = 0U;
    devour::agent::WindowsAmneziaWireGuardAvailabilityCache cache([&](const auto& value) {
        ++calls;
        return devour::agent::isValidWindowsAmneziaWireGuardTunnelLibraryConfiguration(value);
    });
    const bool changeTokens = positiveNativeUsn(config.dllPath) && positiveNativeUsn(config.wintunPath);
    expect(cache.available(config) && cache.available(config) && calls == (changeTokens ? 1U : 2U),
        "unchanged availability did not honor native change-token cache/fresh-verification fallback");
    const auto initialCalls = calls;
    auto changed = config;
    changed.requireAgentManagedFirewall = false;
    expect(cache.available(changed) && calls == initialCalls + 1U, "firewall configuration change reused native availability");
    changed.expectedSha256 = std::string(64U, '0');
    expect(!cache.available(changed) && calls == initialCalls + 2U, "mismatched configured pin reused native availability");
    expect(cache.available(config) && calls == initialCalls + 3U, "restored configuration retained the mismatched result");
    changed = config;
    changed.expectedWintunSha256 = std::string(64U, '0');
    expect(!cache.available(changed) && calls == initialCalls + 4U, "changed Wintun pin reused native availability");
}

void modifiedReplacedOrMissingDllInvalidatesAvailability()
{
    for (const auto filename : {"tunnel.dll", "wintun.dll"}) {
        TemporaryLibraries libraries;
        const auto config = libraries.configuration();
        const auto path = libraries.directory / filename;
        std::size_t calls = 0U;
        devour::agent::WindowsAmneziaWireGuardAvailabilityCache cache([&](const auto& value) {
            ++calls;
            return devour::agent::isValidWindowsAmneziaWireGuardTunnelLibraryConfiguration(value);
        });
        expect(cache.available(config) && calls == 1U, "initial availability fixture failed");
        const auto originalTime = std::filesystem::last_write_time(path);
        // Same-size in-place modification with restored mtime must still miss;
        // timestamps alone are insufficient during rapid consecutive writes.
        TemporaryLibraries::write(path, "other-tunnel");
        std::filesystem::last_write_time(path, originalTime);
        expect(!cache.available(config) && calls == 2U, "modified DLL retained cached availability");
        const auto replacement = libraries.directory / "replacement.dll";
        TemporaryLibraries::write(replacement, "wrong-native");
        std::filesystem::last_write_time(replacement, originalTime);
        std::filesystem::remove(path);
        std::filesystem::rename(replacement, path);
        expect(!cache.available(config) && calls == 3U, "replaced DLL bypassed configured pins");
        TemporaryLibraries::write(replacement, filename == std::string_view("tunnel.dll") ? "first-tunnel" : "first-wintun");
        std::filesystem::last_write_time(replacement, originalTime);
        std::filesystem::remove(path);
        std::filesystem::rename(replacement, path);
        expect(cache.available(config) && calls == 4U, "replacement DLL identity did not trigger fresh verification");
        std::filesystem::remove(path);
        expect(!cache.available(config) && calls == 4U, "missing DLL retained cached availability");
        TemporaryLibraries::write(path, filename == std::string_view("tunnel.dll") ? "first-tunnel" : "first-wintun");
        expect(cache.available(config) && calls == 5U, "recreated DLL did not invalidate missing availability");
    }
}

void rapidSameSizeRestoredMtimeWritesAndOpenWritersInvalidateAvailability()
{
    for (const auto filename : {"tunnel.dll", "wintun.dll"}) {
        TemporaryLibraries libraries;
        const auto config = libraries.configuration();
        const auto path = libraries.directory / filename;
        const auto originalTime = std::filesystem::last_write_time(path);
        const auto original = filename == std::string_view("tunnel.dll") ? "first-tunnel" : "first-wintun";
        std::size_t calls = 0U;
        devour::agent::WindowsAmneziaWireGuardAvailabilityCache cache([&](const auto& value) {
            ++calls;
            return devour::agent::isValidWindowsAmneziaWireGuardTunnelLibraryConfiguration(value);
        });
        expect(cache.available(config) && calls == 1U, "rapid-write availability setup failed");
        for (std::size_t iteration = 0U; iteration < 32U; ++iteration) {
            const auto before = calls;
            TemporaryLibraries::write(path, "other-tunnel");
            std::filesystem::last_write_time(path, originalTime);
            expect(!cache.available(config) && calls == before + 1U,
                "rapid same-size restored-mtime modification retained cached availability");
            TemporaryLibraries::write(path, original);
            std::filesystem::last_write_time(path, originalTime);
            expect(cache.available(config) && calls == before + 2U,
                "rapid restored DLL did not trigger fresh pinned verification");
        }
        const HANDLE writer = CreateFileW(path.c_str(), GENERIC_READ | GENERIC_WRITE,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr, OPEN_EXISTING, 0U, nullptr);
        expect(writer != INVALID_HANDLE_VALUE, "unable to open writable DLL fixture");
        const auto before = calls;
        const bool whileWritable = cache.available(config);
        CloseHandle(writer);
        expect(!whileWritable && calls == before,
            "open writable dependency reused a cached positive availability result");
        expect(cache.available(config) && calls == before + 1U,
            "closing the writable dependency did not require fresh pinned verification");
    }
}

} // namespace

int main(const int argc, char* argv[])
{
    if (argc == 5) {
        LibraryPath = argv[1];
        LibrarySha256 = argv[2];
        WintunPath = argv[3];
        WintunSha256 = argv[4];
    } else if (argc != 1) {
        std::cerr <<
            "usage: test [tunnel.dll sha256 wintun.dll wintun-sha256]\n";
        return 2;
    }
    const std::vector<std::pair<std::string, std::function<void()>>> tests{
        {"service names", serviceNamesAreCanonical},
        {"upstream export", configuredUpstreamLibraryLoadsExactExport},
        {"unchanged availability cache and config invalidation", unchangedAvailabilityCachesVerificationAndConfigurationChangesInvalidate},
        {"modified replaced and missing DLL invalidate availability", modifiedReplacedOrMissingDllInvalidatesAvailability},
        {"rapid restored-mtime writes and open writers invalidate availability", rapidSameSizeRestoredMtimeWritesAndOpenWritersInvalidateAvailability},
    };
    std::size_t failures = 0U;
    for (const auto& [name, test] : tests) {
        try {
            test();
            std::cout << "PASS " << name << '\n';
        } catch (const std::exception& error) {
            ++failures;
            std::cerr << "FAIL " << name << ": " << error.what() << '\n';
        }
    }
    return failures == 0U ? 0 : 1;
}
