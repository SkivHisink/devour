#include "agent/windows/WindowsProfileValidityBootAnchor.h"

#ifdef _WIN32

#include <bcrypt.h>
#include <sddl.h>

#include <algorithm>
#include <array>
#include <cstddef>
#include <memory>
#include <stdexcept>
#include <utility>

namespace devour::agent {
namespace {

constexpr std::size_t MarkerCharacters = 64U;

struct HandleCloser {
    void operator()(void* handle) const noexcept
    {
        if (handle != nullptr) {
            CloseHandle(handle);
        }
    }
};

struct LocalDeleter {
    void operator()(void* memory) const noexcept
    {
        if (memory != nullptr) {
            LocalFree(memory);
        }
    }
};

class RegistryHandle final {
public:
    explicit RegistryHandle(const HKEY handle) noexcept : handle_(handle) {}
    RegistryHandle(const RegistryHandle&) = delete;
    RegistryHandle& operator=(const RegistryHandle&) = delete;
    ~RegistryHandle()
    {
        if (handle_ != nullptr) {
            RegCloseKey(handle_);
        }
    }
    [[nodiscard]] HKEY get() const noexcept { return handle_; }

private:
    HKEY handle_;
};

[[nodiscard]] bool validMarker(const std::wstring_view value) noexcept
{
    return value.size() == MarkerCharacters &&
        std::ranges::all_of(value, [](const wchar_t character) {
            return (character >= L'0' && character <= L'9') ||
                (character >= L'a' && character <= L'f');
        });
}

[[nodiscard]] std::optional<std::wstring> randomMarker()
{
    std::array<UCHAR, 32U> bytes{};
    if (BCryptGenRandom(nullptr, bytes.data(), static_cast<ULONG>(bytes.size()),
                        BCRYPT_USE_SYSTEM_PREFERRED_RNG) < 0) {
        return std::nullopt;
    }
    constexpr std::wstring_view Hex = L"0123456789abcdef";
    std::wstring result;
    result.reserve(MarkerCharacters);
    for (const UCHAR byte : bytes) {
        result.push_back(Hex[byte >> 4U]);
        result.push_back(Hex[byte & 15U]);
    }
    return result;
}

} // namespace

std::optional<bool> isWindowsCurrentProcessLocalSystem() noexcept
{
    HANDLE rawToken = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &rawToken)) {
        return std::nullopt;
    }
    const std::unique_ptr<void, HandleCloser> token(rawToken);
    alignas(TOKEN_USER)
        std::array<std::byte, sizeof(TOKEN_USER) + SECURITY_MAX_SID_SIZE> buffer{};
    DWORD returned = 0U;
    if (!GetTokenInformation(token.get(), TokenUser, buffer.data(),
                             static_cast<DWORD>(buffer.size()), &returned) ||
        returned < sizeof(TOKEN_USER) || returned > buffer.size()) {
        return std::nullopt;
    }
    const auto* user = reinterpret_cast<const TOKEN_USER*>(buffer.data());
    if (user->User.Sid == nullptr || !IsValidSid(user->User.Sid)) {
        return std::nullopt;
    }
    return IsWellKnownSid(user->User.Sid, WinLocalSystemSid) != FALSE;
}

WindowsProfileValidityBootAnchor::WindowsProfileValidityBootAnchor(
    const HKEY root, std::wstring subKey, std::wstring securityDescriptor)
    : root_(root)
    , subKey_(std::move(subKey))
    , securityDescriptor_(std::move(securityDescriptor))
    , testLocation_(true)
{
    if (root_ != HKEY_CURRENT_USER || !subKey_.starts_with(TestKeyPrefix) ||
        !validMarker(std::wstring_view(subKey_).substr(TestKeyPrefix.size())) ||
        securityDescriptor_.empty() ||
        securityDescriptor_.find(L'\0') != std::wstring::npos) {
        throw std::invalid_argument("boot-anchor injection requires an isolated HKCU fixture");
    }
}

std::optional<std::string>
WindowsProfileValidityBootAnchor::readOrCreate() const noexcept
{
    try {
        if (!testLocation_ &&
            isWindowsCurrentProcessLocalSystem() != std::optional<bool>{true}) {
            return std::nullopt;
        }
        auto candidate = randomMarker();
        if (!candidate) {
            return std::nullopt;
        }
        PSECURITY_DESCRIPTOR rawDescriptor = nullptr;
        if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(
                securityDescriptor_.c_str(), SDDL_REVISION_1,
                &rawDescriptor, nullptr)) {
            return std::nullopt;
        }
        const std::unique_ptr<void, LocalDeleter> descriptor(rawDescriptor);
        SECURITY_ATTRIBUTES attributes{};
        attributes.nLength = static_cast<DWORD>(sizeof(attributes));
        attributes.lpSecurityDescriptor = descriptor.get();
        attributes.bInheritHandle = FALSE;
        HKEY rawKey = nullptr;
        DWORD disposition = 0U;
        // The class is immutable via the ordinary registry value APIs. Using
        // it here avoids a create-then-write interval and a process-local lock.
        // Microsoft permits ignoring lpClass; readback below then fails closed.
        const auto status = RegCreateKeyExW(
            root_, subKey_.c_str(), 0U, candidate->data(), REG_OPTION_VOLATILE,
            KEY_QUERY_VALUE | KEY_WOW64_64KEY, &attributes, &rawKey, &disposition);
        if (status != ERROR_SUCCESS) {
            return std::nullopt;
        }
        const RegistryHandle key(rawKey);
        if (disposition != REG_CREATED_NEW_KEY &&
            disposition != REG_OPENED_EXISTING_KEY) {
            return std::nullopt;
        }
        std::array<wchar_t, MarkerCharacters + 1U> stored{};
        DWORD length = static_cast<DWORD>(stored.size());
        if (RegQueryInfoKeyW(key.get(), stored.data(), &length, nullptr,
                            nullptr, nullptr, nullptr, nullptr, nullptr,
                            nullptr, nullptr, nullptr) != ERROR_SUCCESS ||
            length != MarkerCharacters || stored[MarkerCharacters] != L'\0') {
            return std::nullopt;
        }
        const std::wstring_view marker(stored.data(), length);
        if (!validMarker(marker) ||
            (disposition == REG_CREATED_NEW_KEY && marker != *candidate)) {
            return std::nullopt;
        }
        std::string encoded;
        encoded.reserve(marker.size());
        for (const wchar_t character : marker) {
            encoded.push_back(static_cast<char>(character));
        }
        return encoded;
    } catch (...) {
        return std::nullopt;
    }
}

} // namespace devour::agent

#endif
