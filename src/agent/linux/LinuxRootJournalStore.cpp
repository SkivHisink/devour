#include "agent/linux/LinuxRootJournalStore.h"

#if defined(__linux__)

#include "agent/linux/LinuxEncryptedJournal.h"

#include <fcntl.h>
#include <linux/magic.h>
#include <sys/file.h>
#include <sys/random.h>
#include <sys/stat.h>
#include <sys/vfs.h>
#include <unistd.h>

#include <algorithm>
#include <array>
#include <cerrno>
#include <cstdio>
#include <cstring>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace devour::agent {
namespace {

constexpr char RootDirectory[] = "/var/lib/devour-vpn";
constexpr char LockName[] = ".journal.lock";
constexpr char KeyName[] = "journal-key-v1";
constexpr std::array<std::uint8_t, 8U> JournalMagic{
    'R', 'B', 'L', 'J', '0', '0', '0', '1'};
constexpr std::size_t JournalLengthBytes = 4U;
// Ubuntu 22.04's linux/magic.h predates the CIFS_SUPER_MAGIC symbol. The
// statfs(2) ABI value is stable and must still be rejected as a remote store.
constexpr unsigned long CifsSuperMagic = 0xFF534D42UL;

class OwnedFd final {
public:
    explicit OwnedFd(const int value = -1) noexcept : value_(value) {}
    OwnedFd(const OwnedFd&) = delete;
    OwnedFd& operator=(const OwnedFd&) = delete;
    OwnedFd(OwnedFd&& other) noexcept
        : value_(std::exchange(other.value_, -1))
    {
    }
    OwnedFd& operator=(OwnedFd&& other) noexcept
    {
        if (this != &other) {
            reset();
            value_ = std::exchange(other.value_, -1);
        }
        return *this;
    }
    ~OwnedFd() { reset(); }
    [[nodiscard]] int get() const noexcept { return value_; }
    [[nodiscard]] explicit operator bool() const noexcept
    {
        return value_ >= 0;
    }

private:
    void reset() noexcept
    {
        if (value_ >= 0) {
            close(value_);
            value_ = -1;
        }
    }
    int value_;
};

struct LockedRoot {
    OwnedFd directory;
    OwnedFd lock;
};

[[nodiscard]] bool isRemoteFilesystem(const long type) noexcept
{
    if (static_cast<unsigned long>(type) == CifsSuperMagic) {
        return true;
    }
    switch (type) {
    case NFS_SUPER_MAGIC:
    case NCP_SUPER_MAGIC:
    case CODA_SUPER_MAGIC:
    case AFS_SUPER_MAGIC:
    case V9FS_MAGIC:
        return true;
    default:
        return false;
    }
}

[[nodiscard]] bool privateDirectory(const struct stat& status) noexcept
{
    return S_ISDIR(status.st_mode) && status.st_uid == 0U &&
        (status.st_mode & 0777U) == 0700U;
}

[[nodiscard]] bool privateFile(const struct stat& status) noexcept
{
    return S_ISREG(status.st_mode) && status.st_uid == 0U &&
        status.st_nlink == 1 && (status.st_mode & 0777U) == 0600U;
}

[[nodiscard]] std::optional<LockedRoot> acquireRoot(const bool waitForLock = true)
{
    if (geteuid() != 0U) {
        return std::nullopt;
    }
    OwnedFd directory(open(
        RootDirectory,
        O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW));
    struct stat directoryStatus {};
    struct statfs filesystemStatus {};
    if (!directory ||
        fstat(directory.get(), &directoryStatus) != 0 ||
        !privateDirectory(directoryStatus) ||
        fstatfs(directory.get(), &filesystemStatus) != 0 ||
        isRemoteFilesystem(filesystemStatus.f_type)) {
        return std::nullopt;
    }
    OwnedFd lock(openat(
        directory.get(), LockName,
        O_RDWR | O_CREAT | O_CLOEXEC | O_NOFOLLOW, 0600));
    struct stat lockStatus {};
    if (!lock || fstat(lock.get(), &lockStatus) != 0 ||
        !privateFile(lockStatus)) {
        return std::nullopt;
    }
    const int lockMode = waitForLock ? LOCK_EX : LOCK_EX | LOCK_NB;
    while (flock(lock.get(), lockMode) != 0) {
        if (errno != EINTR) {
            return std::nullopt;
        }
    }
    return LockedRoot{
        .directory = std::move(directory),
        .lock = std::move(lock),
    };
}

[[nodiscard]] bool validSealedRecord(
    const std::span<const std::uint8_t> record) noexcept
{
    return record.size() >= JournalMagic.size() +
            LinuxJournalNonceBytes + JournalLengthBytes + 1U +
            LinuxJournalTagBytes &&
        record.size() <= MaximumLinuxRootJournalRecordBytes &&
        std::ranges::equal(
            JournalMagic, record.first(JournalMagic.size()));
}

[[nodiscard]] LinuxRootJournalRecordLoad loadLocked(
    const int directory,
    const std::string& name,
    const std::size_t maximumBytes)
{
    OwnedFd file(openat(
        directory, name.c_str(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW));
    if (!file) {
        return {
            .record = {},
            .error = errno == ENOENT
                ? LinuxRootJournalStoreError::NotFound
                : LinuxRootJournalStoreError::StorageFailure,
        };
    }
    struct stat status {};
    if (fstat(file.get(), &status) != 0 || !privateFile(status) ||
        status.st_size <= 0 ||
        static_cast<std::uint64_t>(status.st_size) > maximumBytes) {
        return {
            .record = {},
            .error = LinuxRootJournalStoreError::InvalidRecord,
        };
    }
    std::vector<std::uint8_t> bytes(
        static_cast<std::size_t>(status.st_size));
    std::size_t offset = 0U;
    while (offset < bytes.size()) {
        const ssize_t readBytes = read(
            file.get(), bytes.data() + offset, bytes.size() - offset);
        if (readBytes < 0 && errno == EINTR) {
            continue;
        }
        if (readBytes <= 0) {
            profile::secureWipe(bytes);
            return {
                .record = {},
                .error = LinuxRootJournalStoreError::StorageFailure,
            };
        }
        offset += static_cast<std::size_t>(readBytes);
    }
    std::uint8_t extra = 0U;
    ssize_t extraRead = -1;
    do {
        extraRead = read(file.get(), &extra, 1U);
    } while (extraRead < 0 && errno == EINTR);
    if (extraRead != 0) {
        profile::secureWipe(bytes);
        return {
            .record = {},
            .error = LinuxRootJournalStoreError::InvalidRecord,
        };
    }
    return {
        .record = std::move(bytes),
        .error = LinuxRootJournalStoreError::None,
    };
}

[[nodiscard]] bool writeAll(
    const int file, const std::span<const std::uint8_t> bytes) noexcept
{
    std::size_t offset = 0U;
    while (offset < bytes.size()) {
        const ssize_t written = write(
            file, bytes.data() + offset, bytes.size() - offset);
        if (written < 0 && errno == EINTR) {
            continue;
        }
        if (written <= 0) {
            return false;
        }
        offset += static_cast<std::size_t>(written);
    }
    return true;
}

[[nodiscard]] std::optional<std::string> temporaryName(
    const std::string& name)
{
    std::array<std::uint8_t, 8U> random{};
    std::size_t offset = 0U;
    while (offset < random.size()) {
        const ssize_t received = getrandom(
            random.data() + offset, random.size() - offset, 0U);
        if (received < 0 && errno == EINTR) {
            continue;
        }
        if (received <= 0) {
            return std::nullopt;
        }
        offset += static_cast<std::size_t>(received);
    }
    constexpr char Hex[] = "0123456789abcdef";
    std::string result = "." + name + ".tmp-";
    result.reserve(result.size() + random.size() * 2U);
    for (const std::uint8_t byte : random) {
        result.push_back(Hex[byte >> 4U]);
        result.push_back(Hex[byte & 0x0fU]);
    }
    return result;
}

[[nodiscard]] LinuxRootJournalStoreError validateExisting(
    const int directory, const std::string& name) noexcept
{
    struct stat status {};
    if (fstatat(
            directory, name.c_str(), &status,
            AT_SYMLINK_NOFOLLOW) == 0) {
        return privateFile(status)
            ? LinuxRootJournalStoreError::None
            : LinuxRootJournalStoreError::AccessDenied;
    }
    return errno == ENOENT
        ? LinuxRootJournalStoreError::NotFound
        : LinuxRootJournalStoreError::StorageFailure;
}

[[nodiscard]] LinuxRootJournalStoreError saveLocked(
    const int directory,
    const std::string& name,
    const std::span<const std::uint8_t> bytes)
{
    const auto existing = validateExisting(directory, name);
    if (existing != LinuxRootJournalStoreError::None &&
        existing != LinuxRootJournalStoreError::NotFound) {
        return existing;
    }
    const auto temporary = temporaryName(name);
    if (!temporary) {
        return LinuxRootJournalStoreError::RandomFailure;
    }
    OwnedFd file(openat(
        directory, temporary->c_str(),
        O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC | O_NOFOLLOW, 0600));
    struct stat status {};
    if (!file || fstat(file.get(), &status) != 0 ||
        !privateFile(status)) {
        if (file) {
            unlinkat(directory, temporary->c_str(), 0);
        }
        return LinuxRootJournalStoreError::StorageFailure;
    }
    if (!writeAll(file.get(), bytes) || fsync(file.get()) != 0 ||
        renameat(
            directory, temporary->c_str(),
            directory, name.c_str()) != 0 ||
        fsync(directory) != 0) {
        unlinkat(directory, temporary->c_str(), 0);
        return LinuxRootJournalStoreError::StorageFailure;
    }
    return LinuxRootJournalStoreError::None;
}

[[nodiscard]] bool fillRandom(
    const std::span<std::uint8_t> bytes) noexcept
{
    std::size_t offset = 0U;
    while (offset < bytes.size()) {
        const ssize_t received = getrandom(
            bytes.data() + offset, bytes.size() - offset, 0U);
        if (received < 0 && errno == EINTR) {
            continue;
        }
        if (received <= 0) {
            return false;
        }
        offset += static_cast<std::size_t>(received);
    }
    return true;
}

} // namespace

bool isCanonicalLinuxRootJournalName(
    const std::string_view value) noexcept
{
    return !value.empty() && value != KeyName &&
        value.size() <= MaximumLinuxRootJournalNameBytes &&
        std::ranges::all_of(value, [](const char character) {
            return (character >= 'a' && character <= 'z') ||
                (character >= '0' && character <= '9') ||
                character == '-';
        });
}

LinuxRootJournalRecordLoad LinuxRootJournalStore::load(
    const std::string& name, const bool waitForLock) const
{
    if (!isCanonicalLinuxRootJournalName(name)) {
        return {
            .record = {},
            .error = LinuxRootJournalStoreError::InvalidName,
        };
    }
    auto root = acquireRoot(waitForLock);
    if (!root) {
        return {
            .record = {},
            .error = LinuxRootJournalStoreError::AccessDenied,
        };
    }
    auto loaded = loadLocked(
        root->directory.get(), name,
        MaximumLinuxRootJournalRecordBytes);
    if (loaded.loaded() && !validSealedRecord(loaded.record)) {
        profile::secureWipe(loaded.record);
        return {
            .record = {},
            .error = LinuxRootJournalStoreError::InvalidRecord,
        };
    }
    return loaded;
}

LinuxRootJournalStoreError LinuxRootJournalStore::save(
    const std::string& name,
    const std::span<const std::uint8_t> sealedRecord, const bool waitForLock) const
{
    if (!isCanonicalLinuxRootJournalName(name)) {
        return LinuxRootJournalStoreError::InvalidName;
    }
    if (!validSealedRecord(sealedRecord)) {
        return LinuxRootJournalStoreError::InvalidRecord;
    }
    auto root = acquireRoot(waitForLock);
    if (!root) {
        return LinuxRootJournalStoreError::AccessDenied;
    }
    return saveLocked(root->directory.get(), name, sealedRecord);
}

LinuxRootJournalStoreError LinuxRootJournalStore::remove(
    const std::string& name, const bool waitForLock) const
{
    if (!isCanonicalLinuxRootJournalName(name)) {
        return LinuxRootJournalStoreError::InvalidName;
    }
    auto root = acquireRoot(waitForLock);
    if (!root) {
        return LinuxRootJournalStoreError::AccessDenied;
    }
    const auto existing = validateExisting(root->directory.get(), name);
    if (existing == LinuxRootJournalStoreError::NotFound) {
        return LinuxRootJournalStoreError::None;
    }
    if (existing != LinuxRootJournalStoreError::None) {
        return existing;
    }
    return unlinkat(root->directory.get(), name.c_str(), 0) == 0 &&
            fsync(root->directory.get()) == 0
        ? LinuxRootJournalStoreError::None
        : LinuxRootJournalStoreError::StorageFailure;
}

LinuxRootJournalKeyLoad LinuxRootJournalStore::loadOrCreateKey(const bool waitForLock) const
{
    auto root = acquireRoot(waitForLock);
    if (!root) {
        return {
            .key = profile::SecretBytes{},
            .error = LinuxRootJournalStoreError::AccessDenied,
        };
    }
    auto loaded = loadLocked(
        root->directory.get(), KeyName, LinuxJournalKeyBytes);
    if (loaded.loaded()) {
        if (loaded.record.size() != LinuxJournalKeyBytes) {
            profile::secureWipe(loaded.record);
            return {
                .key = profile::SecretBytes{},
                .error = LinuxRootJournalStoreError::InvalidRecord,
            };
        }
        return {
            .key = profile::SecretBytes(std::move(loaded.record)),
            .error = LinuxRootJournalStoreError::None,
        };
    }
    if (loaded.error != LinuxRootJournalStoreError::NotFound) {
        return {
            .key = profile::SecretBytes{},
            .error = loaded.error,
        };
    }
    std::vector<std::uint8_t> key(LinuxJournalKeyBytes);
    if (!fillRandom(key)) {
        profile::secureWipe(key);
        return {
            .key = profile::SecretBytes{},
            .error = LinuxRootJournalStoreError::RandomFailure,
        };
    }
    const auto saved = saveLocked(root->directory.get(), KeyName, key);
    if (saved != LinuxRootJournalStoreError::None) {
        profile::secureWipe(key);
        return {
            .key = profile::SecretBytes{},
            .error = saved,
        };
    }
    return {
        .key = profile::SecretBytes(std::move(key)),
        .error = LinuxRootJournalStoreError::None,
    };
}

std::string_view linuxRootJournalStoreErrorCode(
    const LinuxRootJournalStoreError error) noexcept
{
    switch (error) {
    case LinuxRootJournalStoreError::None:
        return "none";
    case LinuxRootJournalStoreError::NotFound:
        return "not-found";
    case LinuxRootJournalStoreError::AccessDenied:
        return "access-denied";
    case LinuxRootJournalStoreError::InvalidName:
        return "invalid-name";
    case LinuxRootJournalStoreError::InvalidRecord:
        return "invalid-record";
    case LinuxRootJournalStoreError::RandomFailure:
        return "random-failure";
    case LinuxRootJournalStoreError::StorageFailure:
        return "storage-failure";
    }
    return "storage-failure";
}

} // namespace devour::agent

#endif
