#include "failover/windows/WindowsFailoverSessionTime.h"

#ifdef _WIN32

#include "profile/OpenSslCrypto.h"

#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <Windows.h>
#include <ntsecapi.h>

#include <array>
#include <cstddef>
#include <cstdint>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace devour::failover {
namespace {

constexpr std::string_view AnchorDomain =
    "Devour.WindowsLogonSessionAnchor.v1:";

class UniqueHandle final {
public:
    explicit UniqueHandle(const HANDLE handle = nullptr) noexcept
        : handle_(handle)
    {
    }

    UniqueHandle(const UniqueHandle&) = delete;
    UniqueHandle& operator=(const UniqueHandle&) = delete;
    UniqueHandle(UniqueHandle&& other) noexcept
        : handle_(std::exchange(other.handle_, nullptr))
    {
    }
    UniqueHandle& operator=(UniqueHandle&& other) noexcept
    {
        if (this != &other) {
            if (handle_ != nullptr) {
                CloseHandle(handle_);
            }
            handle_ = std::exchange(other.handle_, nullptr);
        }
        return *this;
    }

    ~UniqueHandle()
    {
        if (handle_ != nullptr) {
            CloseHandle(handle_);
        }
    }

    [[nodiscard]] HANDLE get() const noexcept
    {
        return handle_;
    }

    [[nodiscard]] bool valid() const noexcept
    {
        return handle_ != nullptr;
    }

private:
    HANDLE handle_;
};

class UniqueLsaBuffer final {
public:
    explicit UniqueLsaBuffer(
        PSECURITY_LOGON_SESSION_DATA value = nullptr) noexcept
        : value_(value)
    {
    }

    UniqueLsaBuffer(const UniqueLsaBuffer&) = delete;
    UniqueLsaBuffer& operator=(const UniqueLsaBuffer&) = delete;

    ~UniqueLsaBuffer()
    {
        if (value_ != nullptr) {
            LsaFreeReturnBuffer(value_);
        }
    }

    [[nodiscard]] PSECURITY_LOGON_SESSION_DATA
    get() const noexcept
    {
        return value_;
    }

private:
    PSECURITY_LOGON_SESSION_DATA value_;
};

void appendU32(
    std::vector<std::uint8_t>& destination,
    const std::uint32_t value)
{
    for (std::size_t index = 0U; index < 4U; ++index) {
        destination.push_back(static_cast<std::uint8_t>(
            (value >> (index * 8U)) & 0xffU));
    }
}

void appendU64(
    std::vector<std::uint8_t>& destination,
    const std::uint64_t value)
{
    for (std::size_t index = 0U; index < 8U; ++index) {
        destination.push_back(static_cast<std::uint8_t>(
            (value >> (index * 8U)) & 0xffU));
    }
}

[[nodiscard]] std::string hexDigest(
    const std::span<const std::uint8_t, 32> digest)
{
    constexpr std::array<char, 16> Hex{
        '0', '1', '2', '3', '4', '5', '6', '7',
        '8', '9', 'a', 'b', 'c', 'd', 'e', 'f',
    };
    std::string encoded;
    encoded.reserve(FailoverSessionAnchorIdSize);
    for (const std::uint8_t byte : digest) {
        encoded.push_back(Hex[(byte >> 4U) & 0x0fU]);
        encoded.push_back(Hex[byte & 0x0fU]);
    }
    return encoded;
}

[[nodiscard]] std::optional<std::string>
currentLogonSessionAnchor()
{
    HANDLE rawToken = nullptr;
    if (!OpenProcessToken(
            GetCurrentProcess(), TOKEN_QUERY, &rawToken)) {
        return std::nullopt;
    }
    UniqueHandle token(rawToken);

    TOKEN_STATISTICS statistics{};
    DWORD returnedLength = 0U;
    if (!GetTokenInformation(
            token.get(),
            TokenStatistics,
            &statistics,
            sizeof(statistics),
            &returnedLength) ||
        returnedLength < sizeof(statistics)) {
        return std::nullopt;
    }

    PSECURITY_LOGON_SESSION_DATA rawSession = nullptr;
    LUID authenticationId = statistics.AuthenticationId;
    if (LsaGetLogonSessionData(
            &authenticationId, &rawSession) != 0 ||
        rawSession == nullptr) {
        return std::nullopt;
    }
    UniqueLsaBuffer session(rawSession);
    const auto* data = session.get();
    constexpr std::size_t RequiredSize =
        offsetof(SECURITY_LOGON_SESSION_DATA, LogonTime) +
        sizeof(LARGE_INTEGER);
    if (data->Size < RequiredSize ||
        data->LogonId.LowPart != authenticationId.LowPart ||
        data->LogonId.HighPart != authenticationId.HighPart ||
        data->LogonTime.QuadPart <= 0) {
        return std::nullopt;
    }

    std::vector<std::uint8_t> binding;
    binding.reserve(AnchorDomain.size() + 24U);
    binding.insert(
        binding.end(), AnchorDomain.begin(), AnchorDomain.end());
    appendU32(binding, authenticationId.LowPart);
    appendU32(
        binding,
        static_cast<std::uint32_t>(
            authenticationId.HighPart));
    appendU64(
        binding,
        static_cast<std::uint64_t>(
            data->LogonTime.QuadPart));
    appendU32(binding, data->Session);

    const auto digest = profile::sha256(std::string_view(
        reinterpret_cast<const char*>(binding.data()),
        binding.size()));
    if (!digest.has_value()) {
        return std::nullopt;
    }
    return hexDigest(*digest);
}

} // namespace

std::optional<FailoverSessionTimePoint>
WindowsFailoverSessionTimeSource::sample() const noexcept
{
    try {
        auto anchor = currentLogonSessionAnchor();
        if (!anchor.has_value()) {
            return std::nullopt;
        }
        return FailoverSessionTimePoint{
            .sessionAnchorId = std::move(*anchor),
            .monotonicMilliseconds =
                static_cast<std::uint64_t>(GetTickCount64()),
        };
    } catch (...) {
        return std::nullopt;
    }
}

} // namespace devour::failover

#endif
