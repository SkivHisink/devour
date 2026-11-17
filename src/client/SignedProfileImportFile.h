#pragma once

#include <cstddef>
#include <filesystem>
#include <string>
#include <string_view>

namespace devour::client {

inline constexpr std::size_t MaximumSignedProfileImportBytes = 5U * 1024U * 1024U;

enum class SignedProfileImportError {
    None, Unavailable, InvalidInput, TooLarge, UnsafePath, ReadFailure,
    NotEnrolled, TrustRejected, AgentRejected,
};

struct SignedProfileImportDocument {
    std::string document;
    SignedProfileImportError error{SignedProfileImportError::None};
};

// Reads one explicitly selected regular local file without following a final
// symlink/reparse point or blocking on a FIFO. Never writes to the source file.
[[nodiscard]] SignedProfileImportDocument readSignedProfileImportFile(
    const std::filesystem::path& path) noexcept;
[[nodiscard]] std::string_view signedProfileImportErrorCode(
    SignedProfileImportError error) noexcept;

} // namespace devour::client
