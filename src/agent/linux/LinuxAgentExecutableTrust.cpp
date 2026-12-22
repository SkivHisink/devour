#include "agent/linux/LinuxAgentIdentity.h"

#if defined(__linux__) && !defined(__ANDROID__)
#include <openssl/evp.h>

#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

#include <array>
#include <cerrno>
#include <ctime>
#include <memory>
#include <mutex>
#include <optional>
#include <utility>
#endif

namespace devour::agent {
#if defined(__linux__) && !defined(__ANDROID__)
namespace {

class OwnedDescriptor final {
public:
    explicit OwnedDescriptor(const int value = -1) noexcept : value_(value) {}
    ~OwnedDescriptor() { if (value_ >= 0) { static_cast<void>(close(value_)); } }
    OwnedDescriptor(const OwnedDescriptor&) = delete;
    OwnedDescriptor& operator=(const OwnedDescriptor&) = delete;
    [[nodiscard]] int get() const noexcept { return value_; }
    void reset(const int value) noexcept
    {
        if (value_ >= 0) { static_cast<void>(close(value_)); }
        value_ = value;
    }
private:
    int value_;
};

[[nodiscard]] bool safeDirectory(const struct stat& status) noexcept
{
    return S_ISDIR(status.st_mode) && status.st_uid == 0U &&
        (status.st_mode & (S_IWGRP | S_IWOTH)) == 0;
}

[[nodiscard]] LinuxAgentIdentityFailure openFailure(
    const int directory, const std::string& name,
    const LinuxAgentIdentityFailure fallback) noexcept
{
    struct stat status {};
    return fstatat(directory, name.c_str(), &status, AT_SYMLINK_NOFOLLOW) == 0 &&
        S_ISLNK(status.st_mode) ? LinuxAgentIdentityFailure::Symlink : fallback;
}

[[nodiscard]] bool unchanged(const struct stat& before, const struct stat& after) noexcept
{
    return before.st_dev == after.st_dev && before.st_ino == after.st_ino &&
        before.st_mode == after.st_mode && before.st_uid == after.st_uid &&
        before.st_gid == after.st_gid && before.st_size == after.st_size &&
        before.st_mtim.tv_sec == after.st_mtim.tv_sec &&
        before.st_mtim.tv_nsec == after.st_mtim.tv_nsec &&
        before.st_ctim.tv_sec == after.st_ctim.tv_sec &&
        before.st_ctim.tv_nsec == after.st_ctim.tv_nsec;
}

// The window proves the service on every exchange, several times a second. The
// file is root-owned and nobody else can write it, so the same inode with the
// same times still has the digest read before. A file that changed a moment
// ago is read again: its next change could fall on the same timestamp.
struct KnownExecutable {
    struct stat status {};
    std::string sha256;
};
std::mutex knownExecutableMutex;
std::optional<KnownExecutable> knownExecutable;

[[nodiscard]] bool settled(const struct stat& status) noexcept
{
    struct timespec now {};
    return clock_gettime(CLOCK_REALTIME, &now) == 0 && now.tv_sec - status.st_ctim.tv_sec >= 2;
}

} // namespace
#endif

LinuxAgentExecutableHashResult trustedLinuxAgentExecutableSha256(
    const std::string& installedPath)
{
#if defined(__linux__) && !defined(__ANDROID__)
    if (!isLinuxAgentAbsoluteInstallPath(installedPath)) {
        return {.failure = LinuxAgentIdentityFailure::UnsafePath};
    }
    OwnedDescriptor directory(open("/", O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC));
    struct stat directoryStatus {};
    if (directory.get() < 0 || fstat(directory.get(), &directoryStatus) != 0 ||
        !safeDirectory(directoryStatus)) {
        return {.failure = LinuxAgentIdentityFailure::UnsafeParent};
    }
    std::size_t begin = 1U;
    for (;;) {
        const auto end = installedPath.find('/', begin);
        if (end == std::string::npos) {
            break;
        }
        const std::string component = installedPath.substr(begin, end - begin);
        const int next = openat(directory.get(), component.c_str(),
            O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
        if (next < 0) {
            return {.failure = openFailure(directory.get(), component,
                LinuxAgentIdentityFailure::UnsafeParent)};
        }
        directory.reset(next);
        if (fstat(directory.get(), &directoryStatus) != 0 ||
            !safeDirectory(directoryStatus)) {
            return {.failure = LinuxAgentIdentityFailure::UnsafeParent};
        }
        begin = end + 1U;
    }
    const std::string filename = installedPath.substr(begin);
    OwnedDescriptor executable(openat(directory.get(), filename.c_str(),
        O_RDONLY | O_NONBLOCK | O_NOFOLLOW | O_CLOEXEC));
    if (executable.get() < 0) {
        return {.failure = openFailure(directory.get(), filename,
            LinuxAgentIdentityFailure::ExecutableReadFailed)};
    }
    struct stat before {};
    if (fstat(executable.get(), &before) != 0 || !S_ISREG(before.st_mode) ||
        before.st_uid != 0U || before.st_gid != 0U ||
        (before.st_mode & (S_IWGRP | S_IWOTH)) != 0 || before.st_size <= 0) {
        return {.failure = LinuxAgentIdentityFailure::UnsafeFile};
    }
    {
        const std::lock_guard lock(knownExecutableMutex);
        if (knownExecutable && unchanged(knownExecutable->status, before))
            return {.sha256 = knownExecutable->sha256, .failure = LinuxAgentIdentityFailure::None};
    }
    std::unique_ptr<EVP_MD_CTX, decltype(&EVP_MD_CTX_free)> digest(
        EVP_MD_CTX_new(), EVP_MD_CTX_free);
    if (!digest || EVP_DigestInit_ex(digest.get(), EVP_sha256(), nullptr) != 1) {
        return {.failure = LinuxAgentIdentityFailure::ExecutableReadFailed};
    }
    std::array<unsigned char, 64U * 1024U> buffer{};
    for (;;) {
        const auto count = read(executable.get(), buffer.data(), buffer.size());
        if (count < 0 && errno == EINTR) {
            continue;
        }
        if (count < 0) {
            return {.failure = LinuxAgentIdentityFailure::ExecutableReadFailed};
        }
        if (count == 0) {
            break;
        }
        if (EVP_DigestUpdate(digest.get(), buffer.data(),
                static_cast<std::size_t>(count)) != 1) {
            return {.failure = LinuxAgentIdentityFailure::ExecutableReadFailed};
        }
    }
    struct stat after {};
    if (fstat(executable.get(), &after) != 0 || !unchanged(before, after)) {
        return {.failure = LinuxAgentIdentityFailure::ExecutableChanged};
    }
    std::array<unsigned char, 32U> result{};
    unsigned int size = 0U;
    if (EVP_DigestFinal_ex(digest.get(), result.data(), &size) != 1 || size != result.size()) {
        return {.failure = LinuxAgentIdentityFailure::ExecutableReadFailed};
    }
    constexpr std::string_view hex = "0123456789abcdef";
    std::string encoded;
    encoded.reserve(64U);
    for (const unsigned char value : result) {
        encoded.push_back(hex[value >> 4U]);
        encoded.push_back(hex[value & 0x0fU]);
    }
    if (settled(after)) {
        const std::lock_guard lock(knownExecutableMutex);
        knownExecutable = KnownExecutable{after, encoded};
    }
    return {.sha256 = std::move(encoded), .failure = LinuxAgentIdentityFailure::None};
#else
    static_cast<void>(installedPath);
    return {.failure = LinuxAgentIdentityFailure::UnsupportedPlatform};
#endif
}

} // namespace devour::agent
