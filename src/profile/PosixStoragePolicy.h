#pragma once

#include <cstdint>
#include <string_view>

namespace devour::profile::storage::posix_policy {

enum class NodeKind {
    Directory,
    RegularFile,
    Other,
};

struct NodeMetadata {
    NodeKind kind{NodeKind::Other};
    std::uint64_t ownerId{0U};
    std::uint32_t mode{0U};
    std::uint64_t linkCount{0U};
};

inline constexpr std::uint32_t PermissionMask = 0777U;
inline constexpr std::uint32_t PrivateDirectoryMode = 0700U;
inline constexpr std::uint32_t PrivateFileMode = 0600U;
inline constexpr std::uint32_t GroupOrOtherWriteMask = 0022U;
inline constexpr std::uint32_t StickyBit = 01000U;

[[nodiscard]] bool isSafePathComponent(std::string_view value) noexcept;

// Lexical admission for an Android Context-supplied canonical app directory.
// No aliases, empty components, dot segments, or sibling-prefix matches.
[[nodiscard]] bool isCanonicalAbsolutePath(std::string_view value) noexcept;
[[nodiscard]] bool isStrictDescendantPath(
    std::string_view canonicalRoot, std::string_view target) noexcept;

// Ancestors may be system-owned, user-owned, and publicly readable. They must
// not be writable by another principal, except for the conventional
// root-owned sticky temporary-directory boundary.
[[nodiscard]] bool isSafeAncestorDirectory(
    const NodeMetadata& metadata) noexcept;

// An app-private final directory/file can be tightened from read/execute
// exposure, but it is never repaired after group/other write access or after a
// hard-link/owner/type mismatch.
[[nodiscard]] bool canHardenPrivateDirectory(
    const NodeMetadata& metadata,
    std::uint64_t effectiveUserId) noexcept;

[[nodiscard]] bool isPrivateDirectory(
    const NodeMetadata& metadata,
    std::uint64_t effectiveUserId) noexcept;

[[nodiscard]] bool canHardenPrivateFile(
    const NodeMetadata& metadata,
    std::uint64_t effectiveUserId) noexcept;

[[nodiscard]] bool isPrivateFile(
    const NodeMetadata& metadata,
    std::uint64_t effectiveUserId) noexcept;

// Android descendants reject exposed or special modes rather than repairing
// them. Only the Context-provided filesDir bootstrap may tighten permissions.
[[nodiscard]] bool isExactAndroidPrivateDirectory(
    const NodeMetadata& metadata, std::uint64_t effectiveUserId) noexcept;
[[nodiscard]] bool isExactAndroidPrivateFile(
    const NodeMetadata& metadata, std::uint64_t effectiveUserId) noexcept;

} // namespace devour::profile::storage::posix_policy
