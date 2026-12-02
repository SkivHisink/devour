#include "agent/linux/LinuxAgentIdentity.h"

#include "agent/linux/LinuxAgentIpcContract.h"

#include <algorithm>
#include <utility>

namespace devour::agent {
namespace {

[[nodiscard]] bool validUniqueOwner(const std::string_view owner) noexcept
{
    if (owner.size() < 4U || owner.size() > 255U || owner.front() != ':') {
        return false;
    }
    bool separator = false;
    bool component = false;
    for (const char value : owner.substr(1U)) {
        if (value == '.') {
            if (!component) {
                return false;
            }
            separator = true;
            component = false;
        } else if (value >= '0' && value <= '9') {
            component = true;
        } else {
            return false;
        }
    }
    return separator && component;
}

[[nodiscard]] bool validDigest(const std::string_view digest) noexcept
{
    return digest.size() == 64U &&
        std::ranges::all_of(digest, [](const char value) {
            return (value >= '0' && value <= '9') ||
                (value >= 'a' && value <= 'f') ||
                (value >= 'A' && value <= 'F');
        });
}

} // namespace

std::string_view linuxAgentIdentityFailureCode(
    const LinuxAgentIdentityFailure failure) noexcept
{
    switch (failure) {
    case LinuxAgentIdentityFailure::None: return "none";
    case LinuxAgentIdentityFailure::BusUnavailable: return "bus_unavailable";
    case LinuxAgentIdentityFailure::ServiceAbsent: return "service_absent";
    case LinuxAgentIdentityFailure::OwnerUnavailable: return "owner_unavailable";
    case LinuxAgentIdentityFailure::InvalidOwner: return "invalid_owner";
    case LinuxAgentIdentityFailure::NonRootOwner: return "non_root_owner";
    case LinuxAgentIdentityFailure::InvalidPid: return "invalid_pid";
    case LinuxAgentIdentityFailure::SystemdUnavailable: return "systemd_unavailable";
    case LinuxAgentIdentityFailure::UnitPropertiesUnavailable: return "unit_properties_unavailable";
    case LinuxAgentIdentityFailure::WrongUnit: return "wrong_unit";
    case LinuxAgentIdentityFailure::MainPidMismatch: return "main_pid_mismatch";
    case LinuxAgentIdentityFailure::ExecStartMismatch: return "exec_start_mismatch";
    case LinuxAgentIdentityFailure::UnsafePath: return "unsafe_path";
    case LinuxAgentIdentityFailure::UnsafeParent: return "unsafe_parent";
    case LinuxAgentIdentityFailure::UnsafeFile: return "unsafe_file";
    case LinuxAgentIdentityFailure::Symlink: return "symlink";
    case LinuxAgentIdentityFailure::ExecutableReadFailed: return "executable_read_failed";
    case LinuxAgentIdentityFailure::ExecutableChanged: return "executable_changed";
    case LinuxAgentIdentityFailure::HashMismatch: return "hash_mismatch";
    case LinuxAgentIdentityFailure::OwnerChanged: return "owner_changed";
    case LinuxAgentIdentityFailure::UnsupportedPlatform: return "unsupported_platform";
    }
    return "identity_rejected";
}

bool isLinuxAgentAbsoluteInstallPath(const std::string_view path) noexcept
{
    if (path.size() < 2U || path.size() >= 4096U || path.front() != '/' ||
        path.back() == '/' || path.find('\0') != std::string_view::npos) {
        return false;
    }
    std::size_t begin = 1U;
    while (begin < path.size()) {
        const auto end = path.find('/', begin);
        const auto component = path.substr(begin,
            end == std::string_view::npos ? path.size() - begin : end - begin);
        if (component.empty() || component == "." || component == "..") {
            return false;
        }
        if (end == std::string_view::npos) {
            break;
        }
        begin = end + 1U;
    }
    return true;
}

LinuxAgentIdentityResult verifyLinuxAgentIdentity(
    const std::string& serviceName,
    const std::string& installedPath,
    ILinuxAgentIdentityBackend& backend)
{
    if (!isLinuxAgentAbsoluteInstallPath(installedPath)) {
        return {.failure = LinuxAgentIdentityFailure::UnsafePath};
    }
    std::string_view expectedUnit;
    if (serviceName == "app.devour.client.Agent1") {
        expectedUnit = "devour-vpn-agent.service";
    } else if (serviceName == LinuxNetworkRestoreService) {
        expectedUnit = "devour-network-restore.service";
    } else {
        return {.failure = LinuxAgentIdentityFailure::WrongUnit};
    }
    auto first = backend.owner(serviceName);
    if (!first.owner) {
        return {.failure = first.failure == LinuxAgentIdentityFailure::None
            ? LinuxAgentIdentityFailure::OwnerUnavailable : first.failure};
    }
    if (!validUniqueOwner(first.owner->uniqueOwner)) {
        return {.failure = LinuxAgentIdentityFailure::InvalidOwner};
    }
    if (first.owner->uid != 0U) {
        return {.failure = LinuxAgentIdentityFailure::NonRootOwner};
    }
    if (first.owner->pid == 0U) {
        return {.failure = LinuxAgentIdentityFailure::InvalidPid};
    }
    const auto systemd = backend.unitByPid(first.owner->pid);
    if (!systemd.unit) {
        return {.failure = systemd.failure == LinuxAgentIdentityFailure::SystemdUnavailable
            ? LinuxAgentIdentityFailure::SystemdUnavailable
            : LinuxAgentIdentityFailure::UnitPropertiesUnavailable};
    }
    if (systemd.unit->id != expectedUnit) {
        return {.failure = LinuxAgentIdentityFailure::WrongUnit};
    }
    if (systemd.unit->mainPid != first.owner->pid) {
        return {.failure = LinuxAgentIdentityFailure::MainPidMismatch};
    }
    if (systemd.unit->execStartPaths.size() != 1U ||
        systemd.unit->execStartPaths.front() != installedPath) {
        return {.failure = LinuxAgentIdentityFailure::ExecStartMismatch};
    }
    auto hash = backend.executableHash(installedPath);
    if (!hash.sha256) {
        switch (hash.failure) {
        case LinuxAgentIdentityFailure::UnsafePath:
        case LinuxAgentIdentityFailure::UnsafeParent:
        case LinuxAgentIdentityFailure::UnsafeFile:
        case LinuxAgentIdentityFailure::Symlink:
        case LinuxAgentIdentityFailure::ExecutableReadFailed:
        case LinuxAgentIdentityFailure::ExecutableChanged:
        case LinuxAgentIdentityFailure::UnsupportedPlatform:
            return {.failure = hash.failure};
        default:
            return {.failure = LinuxAgentIdentityFailure::ExecutableReadFailed};
        }
    }
    if (!validDigest(*hash.sha256)) {
        return {.failure = LinuxAgentIdentityFailure::ExecutableReadFailed};
    }
    const auto afterHash = backend.owner(serviceName);
    if (!afterHash.owner || *afterHash.owner != *first.owner) {
        return {.failure = LinuxAgentIdentityFailure::OwnerChanged};
    }
    return {
        .peer = LinuxSystemBusPeerIdentity{
            .uniqueOwner = std::move(first.owner->uniqueOwner),
            .uid = first.owner->uid,
            .pid = first.owner->pid,
            .executableSha256 = std::move(*hash.sha256),
        },
        .failure = LinuxAgentIdentityFailure::None,
    };
}

} // namespace devour::agent
