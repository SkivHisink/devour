#include "profile/StorageSupport.h"

#include "profile/OpenSslCrypto.h"
#include "profile/PosixStoragePolicy.h"

#include <algorithm>
#include <array>
#include <atomic>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <fstream>
#include <limits>
#include <mutex>
#include <string>
#include <system_error>
#include <utility>
#include <vector>

#ifdef _WIN32
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <Windows.h>
#include "agent/windows/WindowsPrivateReceipt.h"
#include "agent/windows/WindowsClientUsersPolicy.h"
#else
#include <cerrno>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
#endif

namespace devour::profile::storage {
namespace {

std::atomic<std::uint64_t> tempSequence{0};

#ifdef _WIN32
std::filesystem::path makeTemporaryPath(
    const std::filesystem::path& target,
    const std::uint64_t sequence)
{
    const auto processId = static_cast<std::uint64_t>(GetCurrentProcessId());
    return target.parent_path() /
        (target.filename().string() + ".tmp." + std::to_string(processId) +
            "." + std::to_string(sequence));
}

bool prepareParentDirectory(const std::filesystem::path& target)
{
    if (target.empty() || target.filename().empty() ||
        target.parent_path().empty()) {
        return false;
    }

    std::error_code error;
    std::filesystem::create_directories(target.parent_path(), error);
    return !error &&
        std::filesystem::is_directory(target.parent_path(), error) && !error;
}

class UniqueHandle final {
public:
    explicit UniqueHandle(const HANDLE handle) noexcept
        : handle_(handle)
    {
    }

    UniqueHandle(const UniqueHandle&) = delete;
    UniqueHandle& operator=(const UniqueHandle&) = delete;
    UniqueHandle(UniqueHandle&& other) noexcept
        : handle_(std::exchange(other.handle_, INVALID_HANDLE_VALUE))
    {
    }
    UniqueHandle& operator=(UniqueHandle&& other) noexcept
    {
        if (this != &other) {
            if (handle_ != INVALID_HANDLE_VALUE) {
                CloseHandle(handle_);
            }
            handle_ = std::exchange(other.handle_, INVALID_HANDLE_VALUE);
        }
        return *this;
    }

    ~UniqueHandle()
    {
        if (handle_ != INVALID_HANDLE_VALUE) {
            CloseHandle(handle_);
        }
    }

    [[nodiscard]] HANDLE get() const noexcept
    {
        return handle_;
    }

private:
    HANDLE handle_{INVALID_HANDLE_VALUE};
};

AtomicWriteError writeWindowsFile(
    const std::filesystem::path& target,
    const std::span<const std::uint8_t> bytes)
{
    std::filesystem::path temporary;
    HANDLE rawHandle = INVALID_HANDLE_VALUE;
    for (std::size_t attempt = 0; attempt < 128U; ++attempt) {
        temporary = makeTemporaryPath(
            target, tempSequence.fetch_add(1U, std::memory_order_relaxed));
        rawHandle = CreateFileW(
            temporary.c_str(),
            GENERIC_WRITE,
            0,
            nullptr,
            CREATE_NEW,
            FILE_ATTRIBUTE_NORMAL,
            nullptr);
        if (rawHandle != INVALID_HANDLE_VALUE) {
            break;
        }
        if (GetLastError() != ERROR_FILE_EXISTS) {
            return AtomicWriteError::OpenFailure;
        }
    }
    if (rawHandle == INVALID_HANDLE_VALUE) {
        return AtomicWriteError::OpenFailure;
    }

    AtomicWriteError result = AtomicWriteError::None;
    {
        UniqueHandle handle(rawHandle);
        std::size_t offset = 0;
        while (offset < bytes.size()) {
            const std::size_t remaining = bytes.size() - offset;
            const auto chunk = static_cast<DWORD>(std::min(
                remaining,
                static_cast<std::size_t>(
                    (std::numeric_limits<DWORD>::max)())));
            DWORD written = 0;
            if (!WriteFile(
                    handle.get(),
                    bytes.data() + offset,
                    chunk,
                    &written,
                    nullptr) ||
                written != chunk) {
                result = AtomicWriteError::WriteFailure;
                break;
            }
            offset += written;
        }
        if (result == AtomicWriteError::None &&
            !FlushFileBuffers(handle.get())) {
            result = AtomicWriteError::FlushFailure;
        }
    }

    if (result == AtomicWriteError::None &&
        !MoveFileExW(
            temporary.c_str(),
            target.c_str(),
            MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)) {
        result = AtomicWriteError::ReplaceFailure;
    }

    if (result != AtomicWriteError::None) {
        std::error_code ignored;
        std::filesystem::remove(temporary, ignored);
    }
    return result;
}

BoundedFileRead readWindowsFile(
    const std::filesystem::path& target,
    const std::size_t maximumBytes)
{
    std::ifstream input(target, std::ios::binary);
    if (!input) {
        std::error_code error;
        if (!std::filesystem::exists(target, error) && !error) {
            return {{}, BoundedReadError::NotFound};
        }
        return {{}, BoundedReadError::OpenFailure};
    }

    BoundedFileRead result;
    std::array<char, 8192U> buffer{};
    while (input) {
        const std::size_t remaining = maximumBytes - result.bytes.size();
        const std::size_t requested = remaining >= buffer.size()
            ? buffer.size()
            : remaining + 1U;
        input.read(buffer.data(), static_cast<std::streamsize>(requested));
        const auto received = input.gcount();
        if (received > 0) {
            if (static_cast<std::size_t>(received) > remaining) {
                return {{}, BoundedReadError::TooLarge};
            }
            const auto* begin = reinterpret_cast<const std::uint8_t*>(
                buffer.data());
            result.bytes.insert(
                result.bytes.end(), begin, begin + received);
        }
    }
    if (!input.eof()) {
        return {{}, BoundedReadError::ReadFailure};
    }
    return result;
}

RemoveFileError removeWindowsFile(const std::filesystem::path& target)
{
    std::error_code error;
    const bool removed = std::filesystem::remove(target, error);
    if (error) {
        return RemoveFileError::RemoveFailure;
    }
    return removed ? RemoveFileError::None : RemoveFileError::NotFound;
}

#else

class UniqueDescriptor final {
public:
    explicit UniqueDescriptor(const int descriptor = -1) noexcept
        : descriptor_(descriptor)
    {
    }

    UniqueDescriptor(const UniqueDescriptor&) = delete;
    UniqueDescriptor& operator=(const UniqueDescriptor&) = delete;
    UniqueDescriptor(UniqueDescriptor&& other) noexcept
        : descriptor_(std::exchange(other.descriptor_, -1))
    {
    }
    UniqueDescriptor& operator=(UniqueDescriptor&& other) noexcept
    {
        if (this != &other) {
            reset(std::exchange(other.descriptor_, -1));
        }
        return *this;
    }

    ~UniqueDescriptor()
    {
        reset();
    }

    [[nodiscard]] int get() const noexcept
    {
        return descriptor_;
    }

    [[nodiscard]] bool closeChecked() noexcept
    {
        const int descriptor = std::exchange(descriptor_, -1);
        return descriptor < 0 || close(descriptor) == 0;
    }

    void reset(const int descriptor = -1) noexcept
    {
        if (descriptor_ >= 0) {
            close(descriptor_);
        }
        descriptor_ = descriptor;
    }

private:
    int descriptor_{-1};
};

enum class DirectoryOpenError {
    None,
    NotFound,
    CreateFailure,
    UnsafePath,
    OpenFailure,
};

struct OpenParentDirectory {
    UniqueDescriptor descriptor;
    std::string filename;
    DirectoryOpenError error{DirectoryOpenError::None};
};

posix_policy::NodeMetadata metadataFrom(const struct stat& status) noexcept
{
    posix_policy::NodeKind kind = posix_policy::NodeKind::Other;
    if (S_ISDIR(status.st_mode)) {
        kind = posix_policy::NodeKind::Directory;
    } else if (S_ISREG(status.st_mode)) {
        kind = posix_policy::NodeKind::RegularFile;
    }
    return {
        kind,
        static_cast<std::uint64_t>(status.st_uid),
        static_cast<std::uint32_t>(status.st_mode),
        static_cast<std::uint64_t>(status.st_nlink),
    };
}

DirectoryOpenError classifyDirectoryOpenFailure(const int error) noexcept
{
    if (error == ENOENT) {
        return DirectoryOpenError::NotFound;
    }
    if (error == ELOOP || error == ENOTDIR) {
        return DirectoryOpenError::UnsafePath;
    }
    return DirectoryOpenError::OpenFailure;
}

#if defined(__ANDROID__) || defined(DEVOUR_ANDROID_PRIVATE_STORAGE_CONTRACT)
struct AndroidPrivateStorageAnchor {
    std::mutex mutex;
    std::filesystem::path path;
    UniqueDescriptor descriptor;
    dev_t device{};
    ino_t inode{};
};

AndroidPrivateStorageAnchor& androidPrivateStorageAnchor()
{
    static AndroidPrivateStorageAnchor anchor;
    return anchor;
}

bool hasCanonicalSpelling(const std::filesystem::path& path)
{
    if (!posix_policy::isCanonicalAbsolutePath(path.native())) {
        return false;
    }
    char* resolved = realpath(path.c_str(), nullptr);
    if (resolved == nullptr) {
        return false;
    }
    const bool canonical = path.native() == resolved;
    std::free(resolved);
    return canonical;
}

bool isExactPrivateDirectory(const struct stat& status)
{
    return posix_policy::isExactAndroidPrivateDirectory(
        metadataFrom(status), static_cast<std::uint64_t>(geteuid()));
}

OpenParentDirectory openAndroidParentDirectory(
    const std::filesystem::path& target, const bool createMissing)
{
    auto& anchor = androidPrivateStorageAnchor();
    std::lock_guard lock(anchor.mutex);
    if (anchor.descriptor.get() < 0 ||
        !posix_policy::isStrictDescendantPath(anchor.path.native(), target.native())) {
        return {UniqueDescriptor{}, {}, DirectoryOpenError::UnsafePath};
    }

    // Check both the retained object and its canonical name. Replacing or
    // renaming the filesDir must never silently switch the authority root.
    UniqueDescriptor named(open(anchor.path.c_str(),
        O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC));
    struct stat pinnedStatus {};
    struct stat namedStatus {};
    if (!hasCanonicalSpelling(anchor.path) || named.get() < 0 ||
        fstat(anchor.descriptor.get(), &pinnedStatus) != 0 ||
        fstat(named.get(), &namedStatus) != 0 ||
        !isExactPrivateDirectory(pinnedStatus) ||
        !isExactPrivateDirectory(namedStatus) ||
        pinnedStatus.st_dev != anchor.device || pinnedStatus.st_ino != anchor.inode ||
        namedStatus.st_dev != anchor.device || namedStatus.st_ino != anchor.inode) {
        return {UniqueDescriptor{}, {}, DirectoryOpenError::UnsafePath};
    }
    UniqueDescriptor current(fcntl(anchor.descriptor.get(), F_DUPFD_CLOEXEC, 0));
    if (current.get() < 0) {
        return {UniqueDescriptor{}, {}, DirectoryOpenError::OpenFailure};
    }

    const auto relative = target.native().substr(anchor.path.native().size() + 1U);
    std::vector<std::string> components;
    for (const auto& component : std::filesystem::path(relative)) {
        components.push_back(component.native());
    }
    for (std::size_t index = 0; index + 1U < components.size(); ++index) {
        const auto& component = components[index];
        int next = openat(current.get(), component.c_str(),
            O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
        if (next < 0 && errno == ENOENT && createMissing) {
            if (mkdirat(current.get(), component.c_str(), S_IRWXU) != 0 && errno != EEXIST) {
                return {UniqueDescriptor{}, {}, DirectoryOpenError::CreateFailure};
            }
            next = openat(current.get(), component.c_str(),
                O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
        }
        if (next < 0) {
            return {UniqueDescriptor{}, {}, classifyDirectoryOpenFailure(errno)};
        }
        UniqueDescriptor opened(next);
        struct stat status {};
        if (fstat(opened.get(), &status) != 0) {
            return {UniqueDescriptor{}, {}, DirectoryOpenError::OpenFailure};
        }
        // App descendants are strict private storage, not public ancestors.
        if (!isExactPrivateDirectory(status) || status.st_dev != anchor.device) {
            return {UniqueDescriptor{}, {}, DirectoryOpenError::UnsafePath};
        }
        current = std::move(opened);
    }
    return {std::move(current), components.back(), DirectoryOpenError::None};
}
#endif

OpenParentDirectory openParentDirectory(
    const std::filesystem::path& target,
    const bool createMissing)
{
#if defined(__ANDROID__) || defined(DEVOUR_ANDROID_PRIVATE_STORAGE_CONTRACT)
    return openAndroidParentDirectory(target, createMissing);
#else
    if (!target.is_absolute() || !target.root_name().empty() ||
        target.parent_path().empty() || target.filename().empty()) {
        return {UniqueDescriptor{}, {}, DirectoryOpenError::UnsafePath};
    }

    std::vector<std::string> components;
    for (const auto& component : target.relative_path()) {
        const std::string value = component.native();
        if (!posix_policy::isSafePathComponent(value)) {
            return {UniqueDescriptor{}, {}, DirectoryOpenError::UnsafePath};
        }
        components.push_back(value);
    }
    if (components.size() < 2U) {
        return {UniqueDescriptor{}, {}, DirectoryOpenError::UnsafePath};
    }

    UniqueDescriptor current(open("/", O_RDONLY | O_DIRECTORY | O_CLOEXEC));
    if (current.get() < 0) {
        return {UniqueDescriptor{}, {}, DirectoryOpenError::OpenFailure};
    }
    struct stat rootStatus {};
    if (fstat(current.get(), &rootStatus) != 0 ||
        !posix_policy::isSafeAncestorDirectory(
            metadataFrom(rootStatus))) {
        return {UniqueDescriptor{}, {}, DirectoryOpenError::UnsafePath};
    }

    const auto effectiveUserId = static_cast<std::uint64_t>(geteuid());
    for (std::size_t index = 0; index + 1U < components.size(); ++index) {
        const std::string& component = components[index];
        int next = openat(
            current.get(),
            component.c_str(),
            O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
        bool created = false;
        if (next < 0 && errno == ENOENT && createMissing) {
            const int createResult = mkdirat(
                current.get(), component.c_str(), S_IRWXU);
            if (createResult == 0) {
                created = true;
                if (fchmodat(
                        current.get(), component.c_str(),
                        S_IRWXU, 0) != 0) {
                    return {
                        UniqueDescriptor{}, {},
                        DirectoryOpenError::CreateFailure,
                    };
                }
            } else if (errno != EEXIST) {
                return {
                    UniqueDescriptor{}, {},
                    DirectoryOpenError::CreateFailure,
                };
            }
            next = openat(
                current.get(),
                component.c_str(),
                O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
        }
        if (next < 0) {
            return {
                UniqueDescriptor{}, {}, classifyDirectoryOpenFailure(errno),
            };
        }

        UniqueDescriptor opened(next);
        struct stat status {};
        if (fstat(opened.get(), &status) != 0) {
            return {UniqueDescriptor{}, {}, DirectoryOpenError::OpenFailure};
        }
        auto metadata = metadataFrom(status);
        const bool isPrivateParent = index + 2U == components.size();
        if (isPrivateParent) {
            if (!posix_policy::canHardenPrivateDirectory(
                    metadata, effectiveUserId)) {
                return {UniqueDescriptor{}, {}, DirectoryOpenError::UnsafePath};
            }
            if (!posix_policy::isPrivateDirectory(
                    metadata, effectiveUserId)) {
                if (fchmod(opened.get(), S_IRWXU) != 0 ||
                    fstat(opened.get(), &status) != 0) {
                    return {
                        UniqueDescriptor{}, {}, DirectoryOpenError::OpenFailure,
                    };
                }
                metadata = metadataFrom(status);
            }
            if (!posix_policy::isPrivateDirectory(
                    metadata, effectiveUserId)) {
                return {UniqueDescriptor{}, {}, DirectoryOpenError::UnsafePath};
            }
        } else if (!posix_policy::isSafeAncestorDirectory(metadata)) {
            return {UniqueDescriptor{}, {}, DirectoryOpenError::UnsafePath};
        }
        if (created && metadata.ownerId != effectiveUserId) {
            return {UniqueDescriptor{}, {}, DirectoryOpenError::UnsafePath};
        }
        current = std::move(opened);
    }

    return {
        std::move(current), components.back(), DirectoryOpenError::None,
    };
#endif
}

bool statPrivateFile(
    const int descriptor,
    struct stat& status) noexcept
{
    return fstat(descriptor, &status) == 0 &&
#if defined(__ANDROID__) || defined(DEVOUR_ANDROID_PRIVATE_STORAGE_CONTRACT)
        posix_policy::isExactAndroidPrivateFile(
            metadataFrom(status), static_cast<std::uint64_t>(geteuid())) &&
#endif
        posix_policy::isPrivateFile(
            metadataFrom(status), static_cast<std::uint64_t>(geteuid()));
}

enum class ExistingFileStatus {
    Missing,
    Safe,
    Unsafe,
    Failure,
};

ExistingFileStatus validateExistingFileForWrite(
    const int directory,
    const std::string& filename)
{
    struct stat pathStatus {};
    if (fstatat(
            directory, filename.c_str(), &pathStatus,
            AT_SYMLINK_NOFOLLOW) != 0) {
        if (errno == ENOENT) {
            return ExistingFileStatus::Missing;
        }
        return ExistingFileStatus::Failure;
    }
    auto pathMetadata = metadataFrom(pathStatus);
    const auto effectiveUserId = static_cast<std::uint64_t>(geteuid());
    if (!posix_policy::canHardenPrivateFile(
            pathMetadata, effectiveUserId)) {
        return ExistingFileStatus::Unsafe;
    }
#if defined(__ANDROID__) || defined(DEVOUR_ANDROID_PRIVATE_STORAGE_CONTRACT)
    if (!posix_policy::isExactAndroidPrivateFile(pathMetadata, effectiveUserId)) {
        return ExistingFileStatus::Unsafe;
    }
#endif
    if (!posix_policy::isPrivateFile(pathMetadata, effectiveUserId)) {
        if (fchmodat(
                directory, filename.c_str(),
                S_IRUSR | S_IWUSR, 0) != 0 ||
            fstatat(
                directory, filename.c_str(), &pathStatus,
                AT_SYMLINK_NOFOLLOW) != 0) {
            return ExistingFileStatus::Failure;
        }
        pathMetadata = metadataFrom(pathStatus);
        if (!posix_policy::isPrivateFile(
                pathMetadata, effectiveUserId)) {
            return ExistingFileStatus::Unsafe;
        }
    }

    const int rawDescriptor = openat(
        directory,
        filename.c_str(),
        O_RDONLY | O_NONBLOCK | O_NOFOLLOW | O_CLOEXEC);
    if (rawDescriptor < 0) {
        if (errno == ENOENT) {
            return ExistingFileStatus::Missing;
        }
        if (errno == ELOOP) {
            return ExistingFileStatus::Unsafe;
        }
        return ExistingFileStatus::Failure;
    }

    UniqueDescriptor descriptor(rawDescriptor);
    struct stat status {};
    if (fstat(descriptor.get(), &status) != 0) {
        return ExistingFileStatus::Failure;
    }
    auto metadata = metadataFrom(status);
    if (status.st_dev != pathStatus.st_dev ||
        status.st_ino != pathStatus.st_ino) {
        return ExistingFileStatus::Unsafe;
    }
    if (!posix_policy::canHardenPrivateFile(metadata, effectiveUserId)) {
        return ExistingFileStatus::Unsafe;
    }
#if defined(__ANDROID__) || defined(DEVOUR_ANDROID_PRIVATE_STORAGE_CONTRACT)
    if (!posix_policy::isExactAndroidPrivateFile(metadata, effectiveUserId)) {
        return ExistingFileStatus::Unsafe;
    }
#endif
    if (!posix_policy::isPrivateFile(metadata, effectiveUserId)) {
        if (fchmod(descriptor.get(), S_IRUSR | S_IWUSR) != 0 ||
            fstat(descriptor.get(), &status) != 0) {
            return ExistingFileStatus::Failure;
        }
        metadata = metadataFrom(status);
    }
    return posix_policy::isPrivateFile(metadata, effectiveUserId)
        ? ExistingFileStatus::Safe
        : ExistingFileStatus::Unsafe;
}

AtomicWriteError mapWriteDirectoryError(
    const DirectoryOpenError error) noexcept
{
    switch (error) {
    case DirectoryOpenError::None:
        return AtomicWriteError::None;
    case DirectoryOpenError::CreateFailure:
        return AtomicWriteError::CreateDirectoryFailure;
    case DirectoryOpenError::UnsafePath:
        return AtomicWriteError::UnsafePath;
    case DirectoryOpenError::NotFound:
    case DirectoryOpenError::OpenFailure:
        return AtomicWriteError::OpenFailure;
    }
    return AtomicWriteError::OpenFailure;
}

AtomicWriteError writePosixFile(
    const std::filesystem::path& target,
    const std::span<const std::uint8_t> bytes)
{
    auto parent = openParentDirectory(target, true);
    if (parent.error != DirectoryOpenError::None) {
        return mapWriteDirectoryError(parent.error);
    }

    const ExistingFileStatus initial = validateExistingFileForWrite(
        parent.descriptor.get(), parent.filename);
    if (initial == ExistingFileStatus::Unsafe) {
        return AtomicWriteError::UnsafePath;
    }
    if (initial == ExistingFileStatus::Failure) {
        return AtomicWriteError::OpenFailure;
    }

    std::string temporary;
    int rawDescriptor = -1;
    for (std::size_t attempt = 0; attempt < 128U; ++attempt) {
        temporary = ".devour-tmp-" +
            std::to_string(static_cast<std::uint64_t>(getpid())) + "-" +
            std::to_string(
                tempSequence.fetch_add(1U, std::memory_order_relaxed));
        rawDescriptor = openat(
            parent.descriptor.get(),
            temporary.c_str(),
            O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC,
            S_IRUSR | S_IWUSR);
        if (rawDescriptor >= 0) {
            break;
        }
        if (errno != EEXIST) {
            return AtomicWriteError::OpenFailure;
        }
    }
    if (rawDescriptor < 0) {
        return AtomicWriteError::OpenFailure;
    }

    UniqueDescriptor descriptor(rawDescriptor);
    if (fchmod(descriptor.get(), S_IRUSR | S_IWUSR) != 0) {
        unlinkat(parent.descriptor.get(), temporary.c_str(), 0);
        return AtomicWriteError::OpenFailure;
    }
    struct stat temporaryStatus {};
    if (!statPrivateFile(descriptor.get(), temporaryStatus)) {
        unlinkat(parent.descriptor.get(), temporary.c_str(), 0);
        return AtomicWriteError::UnsafePath;
    }

    AtomicWriteError result = AtomicWriteError::None;
    std::size_t offset = 0;
    while (offset < bytes.size()) {
        const std::size_t chunk = std::min(
            bytes.size() - offset,
            static_cast<std::size_t>((std::numeric_limits<ssize_t>::max)()));
        const auto written = write(
            descriptor.get(), bytes.data() + offset, chunk);
        if (written < 0) {
            if (errno == EINTR) {
                continue;
            }
            result = AtomicWriteError::WriteFailure;
            break;
        }
        if (written == 0) {
            result = AtomicWriteError::WriteFailure;
            break;
        }
        offset += static_cast<std::size_t>(written);
    }
    if (result == AtomicWriteError::None && fsync(descriptor.get()) != 0) {
        result = AtomicWriteError::FlushFailure;
    }
    if (result == AtomicWriteError::None && !descriptor.closeChecked()) {
        result = AtomicWriteError::FlushFailure;
    }

    if (result == AtomicWriteError::None) {
        const ExistingFileStatus final = validateExistingFileForWrite(
            parent.descriptor.get(), parent.filename);
        if (final == ExistingFileStatus::Unsafe) {
            result = AtomicWriteError::UnsafePath;
        } else if (final == ExistingFileStatus::Failure) {
            result = AtomicWriteError::OpenFailure;
        }
    }
    if (result == AtomicWriteError::None &&
        renameat(
            parent.descriptor.get(), temporary.c_str(),
            parent.descriptor.get(), parent.filename.c_str()) != 0) {
        result = AtomicWriteError::ReplaceFailure;
    }

    if (result == AtomicWriteError::None) {
        UniqueDescriptor installed(openat(
            parent.descriptor.get(),
            parent.filename.c_str(),
            O_RDONLY | O_NONBLOCK | O_NOFOLLOW | O_CLOEXEC));
        struct stat installedStatus {};
        if (installed.get() < 0 ||
            !statPrivateFile(installed.get(), installedStatus) ||
            installedStatus.st_dev != temporaryStatus.st_dev ||
            installedStatus.st_ino != temporaryStatus.st_ino) {
            result = AtomicWriteError::UnsafePath;
        } else if (fsync(parent.descriptor.get()) != 0) {
            result = AtomicWriteError::FlushFailure;
        }
    }

    if (result != AtomicWriteError::None) {
        unlinkat(parent.descriptor.get(), temporary.c_str(), 0);
    }
    return result;
}

BoundedFileRead readPosixFile(
    const std::filesystem::path& target,
    const std::size_t maximumBytes)
{
    auto parent = openParentDirectory(target, false);
    if (parent.error == DirectoryOpenError::NotFound) {
        return {{}, BoundedReadError::NotFound};
    }
    if (parent.error == DirectoryOpenError::UnsafePath) {
        return {{}, BoundedReadError::UnsafePath};
    }
    if (parent.error != DirectoryOpenError::None) {
        return {{}, BoundedReadError::OpenFailure};
    }

    struct stat pathStatus {};
    if (fstatat(
            parent.descriptor.get(), parent.filename.c_str(),
            &pathStatus, AT_SYMLINK_NOFOLLOW) != 0) {
        if (errno == ENOENT) {
            return {{}, BoundedReadError::NotFound};
        }
        return {{}, BoundedReadError::OpenFailure};
    }
    if (!posix_policy::isPrivateFile(
            metadataFrom(pathStatus),
            static_cast<std::uint64_t>(geteuid()))) {
        return {{}, BoundedReadError::UnsafePath};
    }

    UniqueDescriptor descriptor(openat(
        parent.descriptor.get(),
        parent.filename.c_str(),
        O_RDONLY | O_NONBLOCK | O_NOFOLLOW | O_CLOEXEC));
    if (descriptor.get() < 0) {
        if (errno == ENOENT) {
            return {{}, BoundedReadError::NotFound};
        }
        if (errno == ELOOP) {
            return {{}, BoundedReadError::UnsafePath};
        }
        return {{}, BoundedReadError::OpenFailure};
    }

    struct stat initialStatus {};
    if (!statPrivateFile(descriptor.get(), initialStatus) ||
        initialStatus.st_dev != pathStatus.st_dev ||
        initialStatus.st_ino != pathStatus.st_ino) {
        return {{}, BoundedReadError::UnsafePath};
    }
    if (initialStatus.st_size < 0 ||
        static_cast<std::uintmax_t>(initialStatus.st_size) > maximumBytes) {
        return {{}, BoundedReadError::TooLarge};
    }

    BoundedFileRead result;
    result.bytes.reserve(static_cast<std::size_t>(initialStatus.st_size));
    std::array<std::uint8_t, 8192U> buffer{};
    while (true) {
        const std::size_t remaining = maximumBytes - result.bytes.size();
        const std::size_t requested = remaining >= buffer.size()
            ? buffer.size()
            : remaining + 1U;
        const auto received = read(descriptor.get(), buffer.data(), requested);
        if (received < 0) {
            if (errno == EINTR) {
                continue;
            }
            return {{}, BoundedReadError::ReadFailure};
        }
        if (received == 0) {
            break;
        }
        if (static_cast<std::size_t>(received) > remaining) {
            return {{}, BoundedReadError::TooLarge};
        }
        result.bytes.insert(
            result.bytes.end(), buffer.begin(),
            buffer.begin() + received);
    }

    struct stat finalStatus {};
    if (!statPrivateFile(descriptor.get(), finalStatus) ||
        finalStatus.st_dev != initialStatus.st_dev ||
        finalStatus.st_ino != initialStatus.st_ino) {
        return {{}, BoundedReadError::UnsafePath};
    }
    return result;
}

RemoveFileError removePosixFile(const std::filesystem::path& target)
{
    auto parent = openParentDirectory(target, false);
    if (parent.error == DirectoryOpenError::NotFound) {
        return RemoveFileError::NotFound;
    }
    if (parent.error == DirectoryOpenError::UnsafePath) {
        return RemoveFileError::UnsafePath;
    }
    if (parent.error != DirectoryOpenError::None) {
        return RemoveFileError::RemoveFailure;
    }

    struct stat pathStatus {};
    if (fstatat(
            parent.descriptor.get(), parent.filename.c_str(),
            &pathStatus, AT_SYMLINK_NOFOLLOW) != 0) {
        if (errno == ENOENT) {
            return RemoveFileError::NotFound;
        }
        return RemoveFileError::RemoveFailure;
    }
    if (!posix_policy::isPrivateFile(
            metadataFrom(pathStatus),
            static_cast<std::uint64_t>(geteuid()))) {
        return RemoveFileError::UnsafePath;
    }

    UniqueDescriptor descriptor(openat(
        parent.descriptor.get(),
        parent.filename.c_str(),
        O_RDONLY | O_NONBLOCK | O_NOFOLLOW | O_CLOEXEC));
    if (descriptor.get() < 0) {
        if (errno == ENOENT) {
            return RemoveFileError::NotFound;
        }
        if (errno == ELOOP) {
            return RemoveFileError::UnsafePath;
        }
        return RemoveFileError::RemoveFailure;
    }
    struct stat status {};
    if (!statPrivateFile(descriptor.get(), status) ||
        status.st_dev != pathStatus.st_dev ||
        status.st_ino != pathStatus.st_ino) {
        return RemoveFileError::UnsafePath;
    }
    if (unlinkat(
            parent.descriptor.get(), parent.filename.c_str(), 0) != 0) {
        return RemoveFileError::RemoveFailure;
    }
    return fsync(parent.descriptor.get()) == 0
        ? RemoveFileError::None
        : RemoveFileError::FlushFailure;
}

#endif

} // namespace

#if defined(__ANDROID__) || defined(DEVOUR_ANDROID_PRIVATE_STORAGE_CONTRACT)
PrivateDirectoryError configureAndroidPrivateStorageRoot(
    const std::filesystem::path& canonicalFilesDirectory)
{
    auto& anchor = androidPrivateStorageAnchor();
    std::lock_guard lock(anchor.mutex);
    if (!hasCanonicalSpelling(canonicalFilesDirectory)) {
        return PrivateDirectoryError::UnsafePath;
    }
    UniqueDescriptor opened(open(canonicalFilesDirectory.c_str(),
        O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC));
    struct stat status {};
    if (opened.get() < 0 || fstat(opened.get(), &status) != 0) {
        return PrivateDirectoryError::OpenFailure;
    }
    if (!S_ISDIR(status.st_mode) || status.st_uid != geteuid()) {
        return PrivateDirectoryError::UnsafePath;
    }
    if (anchor.descriptor.get() >= 0) {
        return anchor.path == canonicalFilesDirectory &&
                status.st_dev == anchor.device && status.st_ino == anchor.inode &&
                isExactPrivateDirectory(status)
            ? PrivateDirectoryError::None : PrivateDirectoryError::UnsafePath;
    }
    // Android creates filesDir with platform-managed group permissions (on
    // some releases 0771). Only this Context-provided, own-UID root may be
    // tightened. Descendant modes are never repaired silently.
    if (fchmod(opened.get(), S_IRWXU) != 0 || fstat(opened.get(), &status) != 0) {
        return PrivateDirectoryError::OpenFailure;
    }
    UniqueDescriptor named(open(canonicalFilesDirectory.c_str(),
        O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC));
    struct stat namedStatus {};
    if (!hasCanonicalSpelling(canonicalFilesDirectory) ||
        !isExactPrivateDirectory(status) || named.get() < 0 ||
        fstat(named.get(), &namedStatus) != 0 ||
        !isExactPrivateDirectory(namedStatus) ||
        namedStatus.st_dev != status.st_dev || namedStatus.st_ino != status.st_ino) {
        return PrivateDirectoryError::UnsafePath;
    }
    anchor.path = canonicalFilesDirectory;
    anchor.device = status.st_dev;
    anchor.inode = status.st_ino;
    anchor.descriptor = std::move(opened);
    return PrivateDirectoryError::None;
}
#endif

bool isCanonicalUuid(const std::string_view value) noexcept
{
    if (value.size() != 36U) {
        return false;
    }
    for (std::size_t index = 0; index < value.size(); ++index) {
        if (index == 8U || index == 13U || index == 18U || index == 23U) {
            if (value[index] != '-') {
                return false;
            }
            continue;
        }
        const char character = value[index];
        const bool isHex =
            (character >= '0' && character <= '9') ||
            (character >= 'a' && character <= 'f') ||
            (character >= 'A' && character <= 'F');
        if (!isHex) {
            return false;
        }
    }
    return true;
}

std::optional<std::string> profileStorageKey(
    const std::string_view profileId)
{
    if (!isCanonicalUuid(profileId)) {
        return std::nullopt;
    }
    const auto digest = sha256(profileId);
    if (!digest) {
        return std::nullopt;
    }

    constexpr std::array<char, 16> Hex{
        '0', '1', '2', '3', '4', '5', '6', '7',
        '8', '9', 'a', 'b', 'c', 'd', 'e', 'f',
    };
    std::string encoded;
    encoded.reserve(digest->size() * 2U);
    for (const std::uint8_t byte : *digest) {
        encoded.push_back(Hex[(byte >> 4U) & 0x0fU]);
        encoded.push_back(Hex[byte & 0x0fU]);
    }
    return encoded;
}

AtomicWriteError atomicWriteFile(
    const std::filesystem::path& target,
    const std::span<const std::uint8_t> bytes)
{
#ifdef _WIN32
    // Generic user-profile storage is not a machine authority writer. Never
    // use its inherited temp/recursive mkdir path inside the protected agent
    // namespace, even if a future caller forgets the explicit private API.
    const auto admission=devour::agent::admitWindowsStateStoragePath(
        target,devour::agent::WindowsStateStorageUse::AtomicReplace);
    if(admission.route==devour::agent::WindowsStateStorageRoute::Refused)return AtomicWriteError::UnsafePath;
    if(admission.route==devour::agent::WindowsStateStorageRoute::Machine)
        return devour::agent::writeWindowsSystemPrivateBlobAtomic(target,bytes)
            ? AtomicWriteError::None : AtomicWriteError::UnsafePath;
    if (!prepareParentDirectory(target)) {
        return AtomicWriteError::CreateDirectoryFailure;
    }
    return writeWindowsFile(target, bytes);
#else
    return writePosixFile(target, bytes);
#endif
}

BoundedFileRead readFileBounded(
    const std::filesystem::path& target,
    const std::size_t maximumBytes)
{
#ifdef _WIN32
    return readWindowsFile(target, maximumBytes);
#else
    return readPosixFile(target, maximumBytes);
#endif
}

RemoveFileError removeFile(const std::filesystem::path& target)
{
#ifdef _WIN32
    return removeWindowsFile(target);
#else
    return removePosixFile(target);
#endif
}

PrivateDirectoryError ensurePrivateDirectory(
    const std::filesystem::path& directory)
{
    if (directory.empty() || !directory.is_absolute()) {
        return PrivateDirectoryError::UnsafePath;
    }
#ifdef _WIN32
    const auto admission=devour::agent::admitWindowsStateStoragePath(directory);
    if(admission.route==devour::agent::WindowsStateStorageRoute::Refused)return PrivateDirectoryError::UnsafePath;
    if(admission.route==devour::agent::WindowsStateStorageRoute::Machine)
        return devour::agent::ensureWindowsPrivateStateDirectory(directory)
            ? PrivateDirectoryError::None : PrivateDirectoryError::UnsafePath;
    std::error_code error;
    std::filesystem::create_directories(directory, error);
    if (error) {
        return PrivateDirectoryError::CreateFailure;
    }
    return std::filesystem::is_directory(directory, error) && !error
        ? PrivateDirectoryError::None
        : PrivateDirectoryError::OpenFailure;
#else
    // openParentDirectory validates and creates every component preceding its
    // filename. The validation filename is never opened or created.
    auto opened = openParentDirectory(
        directory / "directory.validation", true);
    switch (opened.error) {
    case DirectoryOpenError::None:
        return PrivateDirectoryError::None;
    case DirectoryOpenError::CreateFailure:
        return PrivateDirectoryError::CreateFailure;
    case DirectoryOpenError::UnsafePath:
        return PrivateDirectoryError::UnsafePath;
    case DirectoryOpenError::NotFound:
    case DirectoryOpenError::OpenFailure:
        return PrivateDirectoryError::OpenFailure;
    }
    return PrivateDirectoryError::OpenFailure;
#endif
}

} // namespace devour::profile::storage
