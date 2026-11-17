#include "client/SignedProfileImportFile.h"

#include <algorithm>
#include <array>
#include <cstdint>

#ifdef _WIN32
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <Windows.h>
#else
#include <cerrno>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
#endif

namespace devour::client {

SignedProfileImportDocument readSignedProfileImportFile(
    const std::filesystem::path& path) noexcept
{
    try {
        if (path.empty() || !path.is_absolute() || path.filename().empty() ||
            path.native().size() > 32767U || path != path.lexically_normal()) {
            return {.error = SignedProfileImportError::UnsafePath};
        }
        SignedProfileImportDocument result;
        std::array<char, 16384U> buffer{};
#ifdef _WIN32
        const auto native = path.native();
        if (native.find(L'\0') != std::wstring::npos || native.starts_with(L"\\\\") ||
            native.starts_with(L"//") || native.find(L':', 2U) != std::wstring::npos) {
            return {.error = SignedProfileImportError::UnsafePath};
        }
        const HANDLE handle = CreateFileW(native.c_str(), GENERIC_READ, FILE_SHARE_READ,
            nullptr, OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_SEQUENTIAL_SCAN,
            nullptr);
        if (handle == INVALID_HANDLE_VALUE) {
            return {.error = SignedProfileImportError::ReadFailure};
        }
        struct Close { HANDLE handle; ~Close() { CloseHandle(handle); } } close{handle};
        BY_HANDLE_FILE_INFORMATION info{};
        if (GetFileType(handle) != FILE_TYPE_DISK ||
            !GetFileInformationByHandle(handle, &info) ||
            (info.dwFileAttributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT))) {
            return {.error = SignedProfileImportError::UnsafePath};
        }
        if (info.nFileSizeHigh != 0U || info.nFileSizeLow > MaximumSignedProfileImportBytes) {
            return {.error = SignedProfileImportError::TooLarge};
        }
        for (;;) {
            DWORD count = 0U;
            if (!ReadFile(handle, buffer.data(), static_cast<DWORD>(buffer.size()), &count, nullptr)) {
                return {.error = SignedProfileImportError::ReadFailure};
            }
            if (count == 0U) break;
            if (count > MaximumSignedProfileImportBytes - result.document.size()) {
                return {.error = SignedProfileImportError::TooLarge};
            }
            result.document.append(buffer.data(), count);
        }
#else
        if (path.native().find('\0') != std::string::npos) {
            return {.error = SignedProfileImportError::UnsafePath};
        }
        const int descriptor = open(path.c_str(), O_RDONLY | O_NONBLOCK | O_NOFOLLOW | O_CLOEXEC);
        if (descriptor < 0) {
            return {.error = errno == ELOOP ? SignedProfileImportError::UnsafePath
                                          : SignedProfileImportError::ReadFailure};
        }
        struct Close { int descriptor; ~Close() { close(descriptor); } } closer{descriptor};
        struct stat info{};
        if (fstat(descriptor, &info) != 0 || !S_ISREG(info.st_mode)) {
            return {.error = SignedProfileImportError::UnsafePath};
        }
        if (info.st_size < 0 || static_cast<std::uintmax_t>(info.st_size) >
                MaximumSignedProfileImportBytes) {
            return {.error = SignedProfileImportError::TooLarge};
        }
        for (;;) {
            const auto count = read(descriptor, buffer.data(), buffer.size());
            if (count < 0 && errno == EINTR) continue;
            if (count < 0) return {.error = SignedProfileImportError::ReadFailure};
            if (count == 0) break;
            if (static_cast<std::size_t>(count) >
                MaximumSignedProfileImportBytes - result.document.size()) {
                return {.error = SignedProfileImportError::TooLarge};
            }
            result.document.append(buffer.data(), static_cast<std::size_t>(count));
        }
#endif
        if (result.document.empty()) {
            return {.error = SignedProfileImportError::InvalidInput};
        }
        return result;
    } catch (...) {
        return {.error = SignedProfileImportError::ReadFailure};
    }
}

std::string_view signedProfileImportErrorCode(const SignedProfileImportError error) noexcept
{
    switch (error) {
    case SignedProfileImportError::None: return "none";
    case SignedProfileImportError::Unavailable: return "unavailable";
    case SignedProfileImportError::InvalidInput: return "invalid_input";
    case SignedProfileImportError::TooLarge: return "too_large";
    case SignedProfileImportError::UnsafePath: return "unsafe_path";
    case SignedProfileImportError::ReadFailure: return "read_failure";
    case SignedProfileImportError::NotEnrolled: return "not_enrolled";
    case SignedProfileImportError::TrustRejected: return "trust_rejected";
    case SignedProfileImportError::AgentRejected: return "agent_rejected";
    }
    return "unavailable";
}

} // namespace devour::client
