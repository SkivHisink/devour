#include "profile/PosixStoragePolicy.h"

#include <algorithm>

namespace devour::profile::storage::posix_policy {

bool isSafePathComponent(const std::string_view value) noexcept
{
    return !value.empty() && value != "." && value != ".." &&
        std::ranges::find(value, '/') == value.end() &&
        std::ranges::find(value, '\0') == value.end();
}

bool isCanonicalAbsolutePath(const std::string_view value) noexcept
{
    if (value.size() < 2U || value.front() != '/' || value.back() == '/') {
        return false;
    }
    std::size_t begin = 1U;
    while (begin < value.size()) {
        const auto end = value.find('/', begin);
        const auto length = end == std::string_view::npos
            ? value.size() - begin : end - begin;
        if (!isSafePathComponent(value.substr(begin, length))) {
            return false;
        }
        if (end == std::string_view::npos) {
            return true;
        }
        begin = end + 1U;
    }
    return false;
}

bool isStrictDescendantPath(
    const std::string_view canonicalRoot, const std::string_view target) noexcept
{
    return isCanonicalAbsolutePath(canonicalRoot) &&
        isCanonicalAbsolutePath(target) && target.size() > canonicalRoot.size() &&
        target.starts_with(canonicalRoot) && target[canonicalRoot.size()] == '/';
}

bool isSafeAncestorDirectory(const NodeMetadata& metadata) noexcept
{
    if (metadata.kind != NodeKind::Directory) {
        return false;
    }
    if ((metadata.mode & GroupOrOtherWriteMask) == 0U) {
        return true;
    }
    return metadata.ownerId == 0U &&
        (metadata.mode & StickyBit) != 0U;
}

bool canHardenPrivateDirectory(
    const NodeMetadata& metadata,
    const std::uint64_t effectiveUserId) noexcept
{
    return metadata.kind == NodeKind::Directory &&
        metadata.ownerId == effectiveUserId &&
        (metadata.mode & GroupOrOtherWriteMask) == 0U;
}

bool isPrivateDirectory(
    const NodeMetadata& metadata,
    const std::uint64_t effectiveUserId) noexcept
{
    return canHardenPrivateDirectory(metadata, effectiveUserId) &&
        (metadata.mode & PermissionMask) == PrivateDirectoryMode;
}

bool canHardenPrivateFile(
    const NodeMetadata& metadata,
    const std::uint64_t effectiveUserId) noexcept
{
    return metadata.kind == NodeKind::RegularFile &&
        metadata.ownerId == effectiveUserId && metadata.linkCount == 1U &&
        (metadata.mode & GroupOrOtherWriteMask) == 0U;
}

bool isPrivateFile(
    const NodeMetadata& metadata,
    const std::uint64_t effectiveUserId) noexcept
{
    return canHardenPrivateFile(metadata, effectiveUserId) &&
        (metadata.mode & PermissionMask) == PrivateFileMode;
}

bool isExactAndroidPrivateDirectory(
    const NodeMetadata& metadata, const std::uint64_t effectiveUserId) noexcept
{
    return isPrivateDirectory(metadata, effectiveUserId) &&
        (metadata.mode & 07777U) == PrivateDirectoryMode;
}

bool isExactAndroidPrivateFile(
    const NodeMetadata& metadata, const std::uint64_t effectiveUserId) noexcept
{
    return isPrivateFile(metadata, effectiveUserId) &&
        (metadata.mode & 07777U) == PrivateFileMode;
}

} // namespace devour::profile::storage::posix_policy
