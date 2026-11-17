#pragma once

#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace devour::agent {

// Fixed, non-sensitive codes only. Never put bus replies, paths or argv in an
// identity-rejection diagnostic.
enum class LinuxAgentIdentityFailure {
    None,
    BusUnavailable,
    ServiceAbsent,
    OwnerUnavailable,
    InvalidOwner,
    NonRootOwner,
    InvalidPid,
    SystemdUnavailable,
    UnitPropertiesUnavailable,
    WrongUnit,
    MainPidMismatch,
    ExecStartMismatch,
    UnsafePath,
    UnsafeParent,
    UnsafeFile,
    Symlink,
    ExecutableReadFailed,
    ExecutableChanged,
    HashMismatch,
    OwnerChanged,
    UnsupportedPlatform,
};

[[nodiscard]] std::string_view linuxAgentIdentityFailureCode(
    LinuxAgentIdentityFailure failure) noexcept;

struct LinuxSystemBusPeerIdentity {
    std::string uniqueOwner;
    std::uint32_t uid{0U};
    std::uint32_t pid{0U};
    std::string executableSha256;

    [[nodiscard]] bool operator==(
        const LinuxSystemBusPeerIdentity&) const noexcept = default;
};

struct LinuxAgentOwner {
    std::string uniqueOwner;
    std::uint32_t uid{0U};
    std::uint32_t pid{0U};

    [[nodiscard]] bool operator==(const LinuxAgentOwner&) const noexcept = default;
};

struct LinuxAgentOwnerResult {
    std::optional<LinuxAgentOwner> owner;
    LinuxAgentIdentityFailure failure{LinuxAgentIdentityFailure::OwnerUnavailable};
};

struct LinuxAgentSystemdUnit {
    std::string id;
    std::uint32_t mainPid{0U};
    std::vector<std::string> execStartPaths;
};

struct LinuxAgentSystemdUnitResult {
    std::optional<LinuxAgentSystemdUnit> unit;
    LinuxAgentIdentityFailure failure{LinuxAgentIdentityFailure::SystemdUnavailable};
};

struct LinuxAgentExecutableHashResult {
    std::optional<std::string> sha256;
    LinuxAgentIdentityFailure failure{LinuxAgentIdentityFailure::ExecutableReadFailed};
};

struct LinuxAgentIdentityResult {
    std::optional<LinuxSystemBusPeerIdentity> peer;
    LinuxAgentIdentityFailure failure{LinuxAgentIdentityFailure::OwnerUnavailable};
};

// The production implementation obtains owners from the bus daemon and units
// from PID 1. Fakes exercise the same verifier without a privileged system bus.
class ILinuxAgentIdentityBackend {
public:
    [[nodiscard]] virtual LinuxAgentOwnerResult owner(
        const std::string& serviceName) = 0;
    [[nodiscard]] virtual LinuxAgentSystemdUnitResult unitByPid(
        std::uint32_t pid) = 0;
    [[nodiscard]] virtual LinuxAgentExecutableHashResult executableHash(
        const std::string& installedPath) = 0;
    virtual ~ILinuxAgentIdentityBackend() = default;
};

[[nodiscard]] bool isLinuxAgentAbsoluteInstallPath(std::string_view path) noexcept;

// Returns a digest only for a descriptor-verified root:root regular file,
// reached through root-owned, non-writable, non-symlink parent directories.
// Non-Linux builds explicitly refuse instead of attempting a weaker fallback.
[[nodiscard]] LinuxAgentExecutableHashResult trustedLinuxAgentExecutableSha256(
    const std::string& installedPath);

[[nodiscard]] LinuxAgentIdentityResult verifyLinuxAgentIdentity(
    const std::string& serviceName,
    const std::string& installedPath,
    ILinuxAgentIdentityBackend& backend);

} // namespace devour::agent
