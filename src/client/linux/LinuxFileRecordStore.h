#pragma once

#if defined(__linux__)

#include "client/linux/LinuxSecretServiceRecordStore.h"
#include "profile/SecretBytes.h"

#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <optional>
#include <span>
#include <string>

namespace devour::client::linux_secure {

// The owner-approved store for a Linux computer without Secret Service (a
// server, a console-only login): one record per (service, account) in a file
// only its user can read, the way WireGuard keeps its configuration.
//   $XDG_DATA_HOME/Devour/secrets/   (default ~/.local/share/...), mode 0700
//   <sha256(service \n account)>.record                              mode 0600
// Same compare-and-set semantics as the Secret Service store. Writes are
// atomic (temporary file, fsync, rename, directory fsync) and serialized by
// flock on a lock file in the same directory. Every path is checked for the
// current user's ownership and private mode; symlinks are never followed.
class LinuxFileRecordStore final {
public:
    LinuxFileRecordStore(std::string service, std::string account, std::size_t maximumRecordSize);

    // The record file exists. Once it does, it stays the store for this
    // record even if a Secret Service appears later, so a key never splits
    // between two places.
    [[nodiscard]] bool exists() const;

    [[nodiscard]] LinuxSecretServiceRecordError save(
        std::span<const std::uint8_t> record, std::span<const std::uint8_t> binding) const;
    [[nodiscard]] LinuxSecretServiceRecordError addIfAbsent(
        std::span<const std::uint8_t> record, std::span<const std::uint8_t> binding) const;
    [[nodiscard]] LinuxSecretServiceRecordError replaceIfBindingMatches(std::span<const std::uint8_t> record,
        std::span<const std::uint8_t> expectedBinding, std::span<const std::uint8_t> replacementBinding) const;
    [[nodiscard]] LinuxSecretServiceRecordLoad load() const;
    [[nodiscard]] LinuxSecretServiceRecordError remove() const;
    [[nodiscard]] LinuxSecretServiceRecordError removeIfBindingMatches(
        std::span<const std::uint8_t> binding) const;

private:
    [[nodiscard]] std::optional<std::filesystem::path> directory() const;
    [[nodiscard]] LinuxSecretServiceRecordError write(std::span<const std::uint8_t> record,
        std::span<const std::uint8_t> binding, std::span<const std::uint8_t> expectedBinding,
        bool requireAbsent, bool requireBindingMatch) const;
    [[nodiscard]] LinuxSecretServiceRecordError erase(std::span<const std::uint8_t> binding) const;

    std::string fileName_;
    std::size_t maximumRecordSize_;
};

} // namespace devour::client::linux_secure

#endif
