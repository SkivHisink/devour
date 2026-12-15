#include "agent/windows/WindowsSplitApplicationIdentity.h"

#include "agent/LocalAgentContract.h"

#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <fwpmu.h>

#include <array>
#include <filesystem>
#include <limits>
#include <memory>
#include <string>

namespace devour::agent {
namespace {

constexpr std::wstring_view ExtendedPathPrefix = L"\\\\?\\";

bool equalPath(const std::wstring_view left, const std::wstring_view right)
{
    return CompareStringOrdinal(left.data(), static_cast<int>(left.size()),
        right.data(), static_cast<int>(right.size()), TRUE) == CSTR_EQUAL;
}

// Retain the handle across app-ID lookup and reject junctions, short aliases
// and other names whose target is different from the literal saved selector.
std::shared_ptr<void> openCanonicalImage(const std::wstring& path)
{
    const auto extended = std::wstring(ExtendedPathPrefix) + path;
    const HANDLE image = CreateFileW(extended.c_str(), FILE_READ_ATTRIBUTES,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr, OPEN_EXISTING,
        FILE_ATTRIBUTE_NORMAL, nullptr);
    if (image == INVALID_HANDLE_VALUE) return {};
    const auto held = std::shared_ptr<void>(image, [](void* handle) { (void)CloseHandle(handle); });
    std::wstring finalPath(extended.size() + 1U, L'\0');
    const DWORD length = GetFinalPathNameByHandleW(image, finalPath.data(),
        static_cast<DWORD>(finalPath.size()), FILE_NAME_NORMALIZED | VOLUME_NAME_DOS);
    if (!length || length >= finalPath.size() || GetFileType(image) != FILE_TYPE_DISK) return {};
    finalPath.resize(length);
    BY_HANDLE_FILE_INFORMATION info{};
    if (!equalPath(extended, finalPath) || !GetFileInformationByHandle(image, &info) ||
        (info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY)) return {};
    return held;
}

struct SquirrelVersion {
    std::array<std::uint32_t, 4U> number{};
    std::wstring prerelease;
    bool operator<(const SquirrelVersion& other) const
    {
        if (number != other.number) return number < other.number;
        if (prerelease.empty() != other.prerelease.empty()) return !prerelease.empty();
        return CompareStringOrdinal(prerelease.c_str(), -1, other.prerelease.c_str(), -1, TRUE) == CSTR_LESS_THAN;
    }
};

std::optional<SquirrelVersion> squirrelVersion(std::wstring_view name)
{
    if (name.size() < 7U || !equalPath(name.substr(0U, 4U), L"app-")) return {};
    name.remove_prefix(4U);
    SquirrelVersion version;
    const auto hyphen = name.find(L'-');
    if (hyphen != std::wstring_view::npos) {
        const auto label = name.substr(hyphen + 1U);
        if (label.empty() || label.find_first_not_of(
                L"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz.-") != std::wstring_view::npos) return {};
        version.prerelease = label;
        name = name.substr(0U, hyphen);
    }
    for (std::size_t part = 0U; part < version.number.size(); ++part) {
        const auto dot = name.find(L'.');
        const auto digits = name.substr(0U, dot);
        if (digits.empty() || digits.size() > 10U ||
            digits.find_first_not_of(L"0123456789") != std::wstring_view::npos) return {};
        std::uint64_t number = 0U;
        for (const wchar_t digit : digits) number = number * 10U + (digit - L'0');
        if (number > (std::numeric_limits<std::uint32_t>::max)()) return {};
        version.number[part] = static_cast<std::uint32_t>(number);
        if (dot == std::wstring_view::npos) return part == 0U ? std::nullopt : std::optional(version);
        name.remove_prefix(dot + 1U);
    }
    return {};
}

struct InstalledImage {
    std::wstring path;
    std::shared_ptr<void> handle;
};

InstalledImage selectImage(const std::wstring& path)
{
    InstalledImage original{path, openCanonicalImage(path)};
    const std::filesystem::path saved(path);
    const auto root = saved.parent_path().parent_path();
    const auto savedVersion = squirrelVersion(saved.parent_path().filename().native());
    // The saved path identifies a single install root, including relocated
    // LocalAppData. Resolve only siblings below that root with a canonical
    // Update.exe marker and the same executable filename.
    if (!savedVersion || root == root.root_path() || !openCanonicalImage((root / L"Update.exe").native())) return original;

    InstalledImage selected = original;
    std::optional<SquirrelVersion> latest = original.handle ? savedVersion : std::nullopt;
    std::error_code error;
    std::filesystem::directory_iterator entry(std::wstring(ExtendedPathPrefix) + root.native(), error);
    constexpr std::size_t MaximumEntries = 256U;
    for (std::size_t count = 0U; !error && entry != std::filesystem::directory_iterator{}; entry.increment(error)) {
        if (count++ == MaximumEntries) return original;
        const auto directory = entry->path().filename();
        const auto version = squirrelVersion(directory.native());
        if (!version || (latest && !(*latest < *version))) continue;
        auto candidate = (root / directory / saved.filename()).native();
        if (auto held = openCanonicalImage(candidate)) {
            selected = {std::move(candidate), std::move(held)};
            latest = version;
        }
    }
    return error ? original : selected;
}

} // namespace

std::optional<std::vector<std::uint8_t>> windowsSplitApplicationId(const std::string_view executable,
    const bool requireLiteralImage) noexcept
{
    try {
        if (!isValidSplitTunnelExecutable(executable)) return {};
        const int length = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, executable.data(),
            static_cast<int>(executable.size()), nullptr, 0);
        if (length <= 0 || length > 1024) return {};
        std::wstring path(static_cast<std::size_t>(length), L'\0');
        if (MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, executable.data(),
                static_cast<int>(executable.size()), path.data(), length) != length) return {};
        const auto image = selectImage(path);
        if (!image.handle || (requireLiteralImage && !equalPath(image.path, path))) return {};
        const auto extended = std::wstring(ExtendedPathPrefix) + image.path;
        FWP_BYTE_BLOB* raw = nullptr;
        const auto status = FwpmGetAppIdFromFileName0(extended.c_str(), &raw);
        const std::unique_ptr<FWP_BYTE_BLOB, void(*)(FWP_BYTE_BLOB*)> application(raw, [](FWP_BYTE_BLOB* blob) {
            void* allocation = blob;
            FwpmFreeMemory0(&allocation);
        });
        if (status != ERROR_SUCCESS || !application || !application->data ||
            !application->size || application->size > 8192U) return {};
        return std::vector<std::uint8_t>(application->data, application->data + application->size);
    } catch (...) { return {}; }
}

} // namespace devour::agent
