#pragma once

#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace devour::profile::storage {

namespace detail { inline thread_local bool refuseStorageLockContention=false; }
// A same-thread locking policy, not storage/root authority. The runtime owner
// enters it only around a short concrete storage call: an old store must not
// wait on a foreign sidecar while holding the A3 ticket needed by Stop.
// Existing in-process GUI calls keep their original wait behavior.
class NonblockingStorageLockScope final {
public:
    NonblockingStorageLockScope() noexcept : previous_(detail::refuseStorageLockContention)
    { detail::refuseStorageLockContention=true; }
    ~NonblockingStorageLockScope() { detail::refuseStorageLockContention=previous_; }
    NonblockingStorageLockScope(const NonblockingStorageLockScope&)=delete;
    NonblockingStorageLockScope& operator=(const NonblockingStorageLockScope&)=delete;
private:bool previous_{};
};
[[nodiscard]] inline bool nonblockingStorageLocksRequired() noexcept
{ return detail::refuseStorageLockContention; }

enum class AtomicWriteError {
    None,
    CreateDirectoryFailure,
    UnsafePath,
    OpenFailure,
    WriteFailure,
    FlushFailure,
    ReplaceFailure,
};

enum class BoundedReadError {
    None,
    NotFound,
    UnsafePath,
    OpenFailure,
    ReadFailure,
    TooLarge,
};

struct BoundedFileRead {
    std::vector<std::uint8_t> bytes;
    BoundedReadError error{BoundedReadError::None};

    [[nodiscard]] bool loaded() const noexcept
    {
        return error == BoundedReadError::None;
    }
};

enum class RemoveFileError {
    None,
    NotFound,
    UnsafePath,
    RemoveFailure,
    FlushFailure,
};

enum class PrivateDirectoryError {
    None,
    CreateFailure,
    UnsafePath,
    OpenFailure,
};

[[nodiscard]] bool isCanonicalUuid(std::string_view value) noexcept;

[[nodiscard]] std::optional<std::string> profileStorageKey(
    std::string_view profileId);

[[nodiscard]] AtomicWriteError atomicWriteFile(
    const std::filesystem::path& target,
    std::span<const std::uint8_t> bytes);

[[nodiscard]] BoundedFileRead readFileBounded(
    const std::filesystem::path& target,
    std::size_t maximumBytes);

[[nodiscard]] RemoveFileError removeFile(
    const std::filesystem::path& target);

// Creates or reopens one absolute application-private directory. POSIX
// traversal is descriptor-relative, rejects symlinked or writable ancestors,
// and requires the final directory to be owned by the effective user with
// mode 0700 before returning success.
[[nodiscard]] PrivateDirectoryError ensurePrivateDirectory(
    const std::filesystem::path& directory);

#if defined(__ANDROID__) || defined(DEVOUR_ANDROID_PRIVATE_STORAGE_CONTRACT)
// Call once with Context.getFilesDir().getCanonicalPath(), before opening any
// lifecycle storage. The app-owned directory is tightened to 0700 and pinned
// by descriptor/device/inode; all later paths must descend from this anchor.
// Android system ancestors are deliberately not opened or modified.
[[nodiscard]] PrivateDirectoryError configureAndroidPrivateStorageRoot(
    const std::filesystem::path& canonicalFilesDirectory);
#endif

} // namespace devour::profile::storage
