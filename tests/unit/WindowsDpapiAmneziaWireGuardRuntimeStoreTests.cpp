#include "agent/windows/WindowsAmneziaWireGuardRuntime.h"

#ifdef _WIN32

#define NOMINMAX
#include <windows.h>
#include <aclapi.h>

#include <algorithm>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <functional>
#include <iostream>
#include <iterator>
#include <span>
#include <stdexcept>
#include <string>
#include <thread>
#include <utility>
#include <vector>

namespace {

using devour::agent::WindowsAmneziaWireGuardRuntimeStoreError;
using devour::agent::WindowsDpapiAmneziaWireGuardRuntimeStore;
using devour::profile::SecretBytes;

void expect(const bool condition, const std::string& message)
{
    if (!condition) {
        throw std::runtime_error(message);
    }
}

class TemporaryDirectory final {
public:
    TemporaryDirectory()
    {
        std::vector<wchar_t> buffer(32768U);
        const DWORD length = GetTempPathW(
            static_cast<DWORD>(buffer.size()), buffer.data());
        if (length == 0U || length >= buffer.size()) {
            throw std::runtime_error("unable to locate temp directory");
        }
        root_ = std::filesystem::path(
                    std::wstring(buffer.data(), length)) /
            ("DevourAwgRuntimeStoreTests-" +
             std::to_string(GetCurrentProcessId()) + "-" +
             std::to_string(GetTickCount64()));
        std::error_code error;
        if (!std::filesystem::create_directories(root_, error) || error) {
            throw std::runtime_error("unable to create temp directory");
        }
    }

    ~TemporaryDirectory()
    {
        std::error_code ignored;
        std::filesystem::remove_all(root_, ignored);
    }

    [[nodiscard]] const std::filesystem::path& path() const noexcept
    {
        return root_;
    }

private:
    std::filesystem::path root_;
};

[[nodiscard]] std::vector<std::uint8_t> readAll(
    const std::filesystem::path& path)
{
    std::ifstream stream(path, std::ios::binary);
    if (!stream) {
        throw std::runtime_error("unable to read protected record");
    }
    return std::vector<std::uint8_t>(
        std::istreambuf_iterator<char>(stream),
        std::istreambuf_iterator<char>());
}

[[nodiscard]] bool contains(
    const std::span<const std::uint8_t> haystack,
    const std::span<const std::uint8_t> needle)
{
    return std::search(
               haystack.begin(), haystack.end(), needle.begin(), needle.end()) !=
        haystack.end();
}

[[nodiscard]] bool daclIsProtected(const std::filesystem::path& path)
{
    PSECURITY_DESCRIPTOR descriptor = nullptr;
    std::wstring mutablePath = path.wstring();
    const DWORD result = GetNamedSecurityInfoW(
        mutablePath.data(),
        SE_FILE_OBJECT,
        DACL_SECURITY_INFORMATION,
        nullptr,
        nullptr,
        nullptr,
        nullptr,
        &descriptor);
    if (result != ERROR_SUCCESS || descriptor == nullptr) {
        if (descriptor != nullptr) {
            LocalFree(descriptor);
        }
        return false;
    }
    SECURITY_DESCRIPTOR_CONTROL control = 0U;
    DWORD revision = 0U;
    const bool protectedDacl = GetSecurityDescriptorControl(
            descriptor, &control, &revision) &&
        (control & SE_DACL_PROTECTED) != 0U;
    LocalFree(descriptor);
    return protectedDacl;
}

void recordIsOpaqueProtectedAndClearable()
{
    TemporaryDirectory temporary;
    const auto root = temporary.path() / "state";
    WindowsDpapiAmneziaWireGuardRuntimeStore store(root);
    const std::string plaintext =
        "[Interface]\nPrivateKey = TOP-SECRET\nJc = 5\n";
    const std::vector<std::uint8_t> expected(
        plaintext.begin(), plaintext.end());
    expect(store.save(SecretBytes(expected)) ==
               WindowsAmneziaWireGuardRuntimeStoreError::None,
           "DPAPI save failed");
    auto loaded = store.load();
    expect(loaded.loaded() &&
               std::ranges::equal(
                   loaded.quickConfiguration->bytes(), expected),
           "DPAPI runtime record changed after load");
    const auto protectedBytes = readAll(store.recordPath());
    expect(!contains(protectedBytes, expected),
           "quick configuration leaked in the on-disk record");
    expect(daclIsProtected(root) && daclIsProtected(store.recordPath()),
           "runtime record or directory inherited a mutable DACL");
    HANDLE scanner = CreateFileW(store.recordPath().c_str(), GENERIC_READ,
        FILE_SHARE_READ, nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    expect(scanner != INVALID_HANDLE_VALUE, "FILE_SHARE_READ antivirus fixture open failed");
    const auto scanned = store.load();
    CloseHandle(scanner);
    expect(scanned.loaded() && std::ranges::equal(scanned.quickConfiguration->bytes(), expected),
        "a read-only antivirus handle prevented AWG runtime startup configuration load");
    scanner = CreateFileW(store.recordPath().c_str(), GENERIC_READ,
        0U, nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    expect(scanner != INVALID_HANDLE_VALUE, "transient exclusive antivirus fixture open failed");
    std::jthread finishRead([scanner] { Sleep(30U); CloseHandle(scanner); });
    const auto afterScan = store.load();
    finishRead.join();
    expect(afterScan.loaded(), "transient antivirus read contention became permanent AWG failure");
    scanner = CreateFileW(store.recordPath().c_str(), GENERIC_READ,
        FILE_SHARE_READ, nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    expect(scanner != INVALID_HANDLE_VALUE, "transient delete scanner fixture open failed");
    std::jthread finishClear([scanner] { Sleep(30U); CloseHandle(scanner); });
    const auto cleared = store.clear();
    finishClear.join();
    expect(cleared == WindowsAmneziaWireGuardRuntimeStoreError::None,
        "bounded antivirus handle release prevented exact AWG record retirement");
    expect(store.clear() ==
               WindowsAmneziaWireGuardRuntimeStoreError::None &&
               store.clear() ==
                   WindowsAmneziaWireGuardRuntimeStoreError::None &&
               store.load().error ==
                   WindowsAmneziaWireGuardRuntimeStoreError::NotFound,
           "runtime record clear was not idempotent");
}

void corruptionFailsClosed()
{
    TemporaryDirectory temporary;
    WindowsDpapiAmneziaWireGuardRuntimeStore store(
        temporary.path() / "state");
    const std::vector<std::uint8_t> original{1U, 2U, 3U, 4U};
    expect(store.save(SecretBytes(original)) ==
               WindowsAmneziaWireGuardRuntimeStoreError::None,
           "setup save failed");
    {
        const std::vector<std::uint8_t> corrupt{0x52U, 0x42U, 0xffU};
        std::ofstream stream(
            store.recordPath(), std::ios::binary | std::ios::trunc);
        stream.write(
            reinterpret_cast<const char*>(corrupt.data()),
            static_cast<std::streamsize>(corrupt.size()));
        if (!stream) {
            throw std::runtime_error("unable to corrupt record");
        }
    }
    const auto loaded = store.load();
    expect(!loaded.loaded() &&
               (loaded.error ==
                    WindowsAmneziaWireGuardRuntimeStoreError::UnprotectFailure ||
                loaded.error ==
                    WindowsAmneziaWireGuardRuntimeStoreError::InvalidRecord),
           "corrupt DPAPI runtime record was accepted");
}

void invalidConfigurationAndPayloadAreRejected()
{
    bool relativeRejected = false;
    try {
        WindowsDpapiAmneziaWireGuardRuntimeStore invalid("relative");
        static_cast<void>(invalid);
    } catch (const std::invalid_argument&) {
        relativeRejected = true;
    }
    expect(relativeRejected, "relative state root was accepted");

    TemporaryDirectory temporary;
    WindowsDpapiAmneziaWireGuardRuntimeStore store(
        temporary.path() / "state");
    expect(store.save(SecretBytes{}) ==
               WindowsAmneziaWireGuardRuntimeStoreError::InvalidRecord,
           "empty quick configuration was persisted");
}

} // namespace

int main()
{
    const std::vector<std::pair<std::string, std::function<void()>>> tests{
        {"opaque protected record", recordIsOpaqueProtectedAndClearable},
        {"corruption fails closed", corruptionFailsClosed},
        {"invalid configuration", invalidConfigurationAndPayloadAreRejected},
    };
    std::size_t passed = 0U;
    for (const auto& [name, test] : tests) {
        try {
            test();
            ++passed;
            std::cout << "[PASS] " << name << '\n';
        } catch (const std::exception& error) {
            std::cerr << "[FAIL] " << name << ": " << error.what() << '\n';
        }
    }
    std::cout << passed << '/' << tests.size() << " tests passed\n";
    return passed == tests.size() ? 0 : 1;
}

#else

int main()
{
    return 77;
}

#endif
