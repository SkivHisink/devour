#pragma once

#if defined(__linux__)

#include <dirent.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

#include <cerrno>
#include <cstdio>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace devour::agent::linux_ownership_detail {

[[nodiscard]] inline std::string receiptPrefix(const std::string_view purpose)
{
    struct stat netns {};
    if (stat("/proc/self/ns/net", &netns) != 0) return {};
    return std::string(purpose) + '-' + std::to_string(netns.st_ino) + '-';
}

[[nodiscard]] inline std::string receiptNameForLink(const std::string_view purpose, const std::string_view alias)
{
    const auto prefix = receiptPrefix(purpose);
    return prefix.empty() ? std::string{} : prefix + std::string(alias);
}

class ReceiptDescriptor final {
public:
    explicit ReceiptDescriptor(int fd) noexcept : fd_(fd) {}
    ReceiptDescriptor(const ReceiptDescriptor&) = delete;
    ReceiptDescriptor& operator=(const ReceiptDescriptor&) = delete;
    ~ReceiptDescriptor() { if (fd_ >= 0) static_cast<void>(close(fd_)); }
    [[nodiscard]] int get() const noexcept { return fd_; }

private:
    int fd_;
};

[[nodiscard]] inline bool trustedReceipt(int fd, bool directory) noexcept
{
    struct stat info {};
    return fd >= 0 && fstat(fd, &info) == 0 && info.st_uid == 0U && info.st_gid == 0U &&
        (directory ? S_ISDIR(info.st_mode) && (info.st_mode & 0777U) == 0700U
                   : S_ISREG(info.st_mode) && info.st_nlink == 1U && (info.st_mode & 0777U) == 0600U);
}

[[nodiscard]] inline ReceiptDescriptor receiptDirectory() noexcept
{
    return ReceiptDescriptor(open("/run/devour-network-ownership", O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC));
}

[[nodiscard]] inline bool hasReceipt(const std::string& entry)
{
    if (entry.empty()) return false;
    const auto directory = receiptDirectory();
    if (!trustedReceipt(directory.get(), true)) return false;
    const ReceiptDescriptor file(openat(directory.get(), entry.c_str(), O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC));
    return trustedReceipt(file.get(), false);
}

// The record is encoded in its filename, so O_EXCL publishes the whole
// record at once. The caller must not submit the kernel write until both
// fsyncs succeed. The record's lifetime follows this boot's /run and netns.
[[nodiscard]] inline bool recordIntent(const std::string& entry, bool existingAllowed = false)
{
    if (entry.empty()) return false;
    const auto directory = receiptDirectory();
    if (!trustedReceipt(directory.get(), true)) return false;
    const int access = existingAllowed ? 0 : O_EXCL;
    const ReceiptDescriptor file(openat(directory.get(), entry.c_str(),
        O_WRONLY | O_CREAT | access | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC, 0600));
    return trustedReceipt(file.get(), false) && fsync(file.get()) == 0 && fsync(directory.get()) == 0;
}

[[nodiscard]] inline bool finalizeReceipt(const std::string& intent, const std::string& final)
{
    if (intent.empty() || final.empty()) return false;
    const auto directory = receiptDirectory();
    if (!trustedReceipt(directory.get(), true)) return false;
    const ReceiptDescriptor file(openat(directory.get(), intent.c_str(), O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC));
    return trustedReceipt(file.get(), false) &&
        renameat(directory.get(), intent.c_str(), directory.get(), final.c_str()) == 0 && fsync(directory.get()) == 0;
}

inline bool forgetReceipt(const std::string& entry)
{
    if (entry.empty()) return false;
    const auto directory = receiptDirectory();
    if (!trustedReceipt(directory.get(), true)) return false;
    const ReceiptDescriptor file(openat(directory.get(), entry.c_str(), O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC));
    if (file.get() < 0) return errno == ENOENT;
    return trustedReceipt(file.get(), false) && unlinkat(directory.get(), entry.c_str(), 0) == 0 &&
        fsync(directory.get()) == 0;
}

[[nodiscard]] inline std::optional<std::vector<std::string>> listReceipts(const std::string_view prefix)
{
    if (prefix.empty()) return std::nullopt;
    const int fd = open("/run/devour-network-ownership", O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) return std::nullopt;
    const std::unique_ptr<DIR, decltype([](DIR* dir) { closedir(dir); })> directory(fdopendir(fd));
    if (!directory) {
        close(fd);
        return std::nullopt;
    }
    if (!trustedReceipt(fd, true)) return std::nullopt;
    std::vector<std::string> names;
    while (true) {
        errno = 0;
        const auto* entry = readdir(directory.get());
        if (!entry) return errno == 0 ? std::optional(std::move(names)) : std::nullopt;
        if (!std::string_view(entry->d_name).starts_with(prefix)) continue;
        const ReceiptDescriptor file(openat(fd, entry->d_name, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC));
        if (!trustedReceipt(file.get(), false)) return std::nullopt;
        names.emplace_back(entry->d_name);
    }
}

} // namespace devour::agent::linux_ownership_detail

#endif
