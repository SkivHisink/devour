#include "agent/windows/WindowsDpapiAgentEncryptionIdentityStore.h"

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

using devour::agent::AgentEncryptionIdentityError;
using devour::agent::WindowsDpapiAgentEncryptionIdentityStore;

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
        std::vector<wchar_t> buffer(32768U, L'\0');
        const DWORD length = GetTempPathW(
            static_cast<DWORD>(buffer.size()),
            buffer.data());
        if (length == 0U || length >= buffer.size()) {
            throw std::runtime_error(
                "unable to locate temp directory");
        }
        root_ = std::filesystem::path(
            std::wstring(buffer.data(), length)) /
            ("DevourAgentIdentityTests-" +
                std::to_string(GetCurrentProcessId()) + "-" +
                std::to_string(GetTickCount64()));
        std::error_code error;
        if (!std::filesystem::create_directories(root_, error) ||
            error) {
            throw std::runtime_error(
                "unable to create temp directory");
        }
    }

    TemporaryDirectory(const TemporaryDirectory&) = delete;
    TemporaryDirectory& operator=(
        const TemporaryDirectory&) = delete;

    ~TemporaryDirectory()
    {
        std::error_code ignored;
        std::filesystem::remove_all(root_, ignored);
    }

    [[nodiscard]] const std::filesystem::path& path() const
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
        throw std::runtime_error("unable to read identity record");
    }
    return std::vector<std::uint8_t>(
        std::istreambuf_iterator<char>(stream),
        std::istreambuf_iterator<char>());
}

[[nodiscard]] bool contains(
    const std::vector<std::uint8_t>& haystack,
    const std::span<const std::uint8_t> needle)
{
    return std::search(
               haystack.begin(),
               haystack.end(),
               needle.begin(),
               needle.end()) != haystack.end();
}

[[nodiscard]] bool daclIsProtected(
    const std::filesystem::path& path)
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
    const bool protectedDacl =
        GetSecurityDescriptorControl(
            descriptor, &control, &revision) &&
        (control & SE_DACL_PROTECTED) != 0U;
    LocalFree(descriptor);
    return protectedDacl;
}

void identityPersistsOpaqueAndProtected()
{
    TemporaryDirectory temporary;
    const auto root = temporary.path() / "identity";
    WindowsDpapiAgentEncryptionIdentityStore store(root);

    auto created = store.loadOrCreate();
    expect(created.loaded(), "identity creation failed");
    const auto expectedPublic =
        created.material->identity.publicKey;
    const auto expectedPrivate =
        std::vector<std::uint8_t>(
            created.material->privateKey.bytes().begin(),
            created.material->privateKey.bytes().end());
    const std::string expectedKeyId =
        created.material->identity.keyId;

    auto loaded = store.load();
    expect(loaded.loaded(), "persisted identity did not load");
    expect(
        loaded.material->identity.publicKey == expectedPublic &&
            loaded.material->identity.keyId == expectedKeyId &&
            std::ranges::equal(
                loaded.material->privateKey.bytes(),
                expectedPrivate),
        "persisted identity changed");

    const auto protectedRecord =
        readAll(store.identityPath());
    expect(
        !contains(protectedRecord, expectedPublic),
        "public key leaked as plaintext in record");
    expect(
        !contains(protectedRecord, expectedPrivate),
        "private key leaked as plaintext in record");
    expect(
        std::search(
            protectedRecord.begin(),
            protectedRecord.end(),
            expectedKeyId.begin(),
            expectedKeyId.end()) == protectedRecord.end(),
        "key ID leaked as plaintext in record");
    expect(
        daclIsProtected(root),
        "identity directory DACL is inheritable");
    expect(
        daclIsProtected(store.identityPath()),
        "identity record DACL is inheritable");
    HANDLE scanner = CreateFileW(store.identityPath().c_str(), GENERIC_READ,
        FILE_SHARE_READ, nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    expect(scanner != INVALID_HANDLE_VALUE, "identity FILE_SHARE_READ scanner fixture failed");
    const auto scanned = store.load();
    CloseHandle(scanner);
    expect(scanned.loaded() && scanned.material->identity.keyId == expectedKeyId,
        "read-only scanner prevented loading the unchanged service identity");
    scanner = CreateFileW(store.identityPath().c_str(), GENERIC_READ,
        0U, nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    expect(scanner != INVALID_HANDLE_VALUE, "identity transient scanner fixture failed");
    std::jthread finishScan([scanner] { Sleep(30U); CloseHandle(scanner); });
    const auto afterScan = store.load();
    finishScan.join();
    expect(afterScan.loaded() && afterScan.material->identity.keyId == expectedKeyId,
        "transient antivirus sharing failure rotated or lost the service identity");
}

void corruptionFailsClosedWithoutRotation()
{
    TemporaryDirectory temporary;
    const auto root = temporary.path() / "identity";
    WindowsDpapiAgentEncryptionIdentityStore store(root);
    expect(store.loadOrCreate().loaded(), "identity creation failed");

    const std::vector<std::uint8_t> corrupt{
        0x52U, 0x42U, 0x00U, 0xffU,
    };
    {
        std::ofstream stream(
            store.identityPath(),
            std::ios::binary | std::ios::trunc);
        stream.write(
            reinterpret_cast<const char*>(corrupt.data()),
            static_cast<std::streamsize>(corrupt.size()));
        if (!stream) {
            throw std::runtime_error(
                "unable to corrupt identity record");
        }
    }

    const auto result = store.loadOrCreate();
    expect(
        !result.loaded() &&
            (result.error ==
                    AgentEncryptionIdentityError::
                        UnprotectFailure ||
                result.error ==
                    AgentEncryptionIdentityError::
                        InvalidRecord),
        "corrupt identity was silently rotated");
    expect(
        readAll(store.identityPath()) == corrupt,
        "corrupt identity record was overwritten");
}

void missingAndInvalidConfigurationAreDistinct()
{
    TemporaryDirectory temporary;
    WindowsDpapiAgentEncryptionIdentityStore store(
        temporary.path() / "identity");
    const auto missing = store.load();
    expect(
        !missing.loaded() &&
            missing.error ==
                AgentEncryptionIdentityError::NotFound,
        "missing identity was not reported");

    bool relativeRejected = false;
    try {
        WindowsDpapiAgentEncryptionIdentityStore invalid(
            "relative");
        static_cast<void>(invalid);
    } catch (const std::invalid_argument&) {
        relativeRejected = true;
    }
    expect(relativeRejected, "relative root was accepted");
}

} // namespace

int main()
{
    const std::vector<
        std::pair<std::string, std::function<void()>>>
        tests{
            {
                "identity persists opaque and protected",
                identityPersistsOpaqueAndProtected,
            },
            {
                "corruption fails closed",
                corruptionFailsClosedWithoutRotation,
            },
            {
                "missing and invalid configuration",
                missingAndInvalidConfigurationAreDistinct,
            },
        };

    std::size_t passed = 0U;
    for (const auto& [name, test] : tests) {
        try {
            test();
            ++passed;
            std::cout << "[PASS] " << name << '\n';
        } catch (const std::exception& error) {
            std::cerr << "[FAIL] " << name << ": "
                      << error.what() << '\n';
        }
    }
    std::cout << passed << '/' << tests.size()
              << " tests passed\n";
    return passed == tests.size() ? 0 : 1;
}

#else

int main()
{
    return 77;
}

#endif
