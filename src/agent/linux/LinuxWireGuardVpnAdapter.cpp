#include "agent/linux/LinuxWireGuardVpnAdapter.h"

#include "agent/ProtocolConfiguration.h"

#include <chrono>
#include <limits>
#include <stdexcept>
#include <utility>

namespace devour::agent {
namespace {

[[nodiscard]] std::int64_t unixSeconds()
{
    return std::chrono::duration_cast<std::chrono::seconds>(
               std::chrono::system_clock::now().time_since_epoch())
        .count();
}

} // namespace

LinuxWireGuardVpnAdapter::LinuxWireGuardVpnAdapter(
    LinuxWireGuardVpnAdapterConfiguration configuration,
    std::shared_ptr<ILinuxWireGuardRuntime> runtime)
    : configuration_(std::move(configuration))
    , runtime_(std::move(runtime))
{
    if (!isCanonicalLinuxWireGuardInterfaceName(
            configuration_.interfaceName) ||
        configuration_.firewallMark == 0U ||
        configuration_.routingTable < 256U ||
        configuration_.maximumHandshakeAge <=
            std::chrono::seconds::zero() ||
        configuration_.maximumHandshakeAge > std::chrono::minutes(5) ||
        !runtime_) {
        throw std::invalid_argument(
            "invalid Linux WireGuard VPN adapter configuration");
    }
    if (!configuration_.nowUnixSeconds) {
        configuration_.nowUnixSeconds = unixSeconds;
    }
}

std::size_t LinuxWireGuardVpnAdapter::capacity() const noexcept
{
    return 1U;
}

VpnInstanceResult LinuxWireGuardVpnAdapter::create(
    const AgentProfileCandidate& candidate,
    profile::SecretBytes plaintext)
{
    auto parsed = validateProtocolConfiguration(candidate, plaintext);
    if (!parsed.validated() || !parsed.wireGuard.has_value() ||
        parsed.wireGuard->peer.endpointHostname.has_value()) {
        return {
            .error = parsed.wireGuard.has_value()
                ? VpnAdapterError::EndpointResolutionFailure
                : VpnAdapterError::InvalidConfiguration,
        };
    }

    std::scoped_lock lock(mutex_);
    if (active_.has_value()) {
        return {.error = VpnAdapterError::AlreadyActive};
    }
    if (!runtime_->journalHealthy() || runtime_->recoveryRequired()) {
        return {.error = VpnAdapterError::CleanupFailure};
    }
    if (!configuration_.interfaceIndex) {
        return {.error = VpnAdapterError::BackendUnavailable};
    }
    if (!runtime_->prepare(
            candidate.id,
            *parsed.wireGuard,
            configuration_.interfaceName,
            configuration_.firewallMark,
            configuration_.routingTable)) {
        return {
            .error = runtime_->recoveryRequired()
                ? VpnAdapterError::CleanupFailure
                : VpnAdapterError::AdapterCreationFailure,
        };
    }
    if (!runtime_->commit(configuration_.interfaceName)) {
        const bool cleaned = runtime_->abandon(configuration_.interfaceName);
        return {
            .error = cleaned
                ? VpnAdapterError::NetworkCommitFailure
                : VpnAdapterError::CleanupFailure,
        };
    }

    std::optional<std::uint64_t> index;
    try {
        index = configuration_.interfaceIndex(configuration_.interfaceName);
    } catch (...) {
    }
    if (!index || *index == 0U || *index > static_cast<std::uint64_t>(std::numeric_limits<int>::max())) {
        const bool cleaned = runtime_->disconnect(configuration_.interfaceName);
        return {.error = cleaned ? VpnAdapterError::ObservationFailure : VpnAdapterError::CleanupFailure};
    }
    const VpnInstanceHandle handle = nextHandle_++;
    if (nextHandle_ == InvalidVpnInstanceHandle) {
        nextHandle_ = 1U;
    }
    active_ = VpnInstanceDescriptor{
        .handle = handle,
        .candidateId = candidate.id,
        // On Linux the shared field carries the actual OS interface index.
        .interfaceLuid = *index,
    };
    return {.handle = handle};
}

VpnAdapterResult LinuxWireGuardVpnAdapter::destroy(
    const VpnInstanceHandle handle) noexcept
{
    std::scoped_lock lock(mutex_);
    if (!active_.has_value() || active_->handle != handle) {
        return {};
    }
    return destroyLocked();
}

VpnAdapterResult LinuxWireGuardVpnAdapter::destroyAll() noexcept
{
    std::scoped_lock lock(mutex_);
    if (active_ && !runtime_->reloadRecoveryJournal()) {
        return {.error = VpnAdapterError::CleanupFailure};
    }
    return destroyLocked();
}

VpnAdapterResult LinuxWireGuardVpnAdapter::releaseProtection() noexcept
{
    std::scoped_lock lock(mutex_);
    if (active_.has_value() || !runtime_->releaseProtection()) {
        return {.error = VpnAdapterError::CleanupFailure};
    }
    return {};
}

VpnAdapterResult LinuxWireGuardVpnAdapter::recover() noexcept
{
    try {
        std::scoped_lock lock(mutex_);
        if (!runtime_->reloadRecoveryJournal()) {
            return {.error = VpnAdapterError::CleanupFailure};
        }
        for (const auto& interfaceName : runtime_->pendingInterfaces()) {
            if (!runtime_->disconnect(interfaceName)) {
                return {.error = VpnAdapterError::CleanupFailure};
            }
        }
        if (!runtime_->journalHealthy() || runtime_->recoveryRequired() || !runtime_->pendingInterfaces().empty()) {
            return {.error = VpnAdapterError::CleanupFailure};
        }
        active_.reset();
        return {};
    } catch (...) {
        return {.error = VpnAdapterError::CleanupFailure};
    }
}

std::vector<VpnInstanceDescriptor>
LinuxWireGuardVpnAdapter::instances() const
{
    std::scoped_lock lock(mutex_);
    return active_.has_value()
        ? std::vector<VpnInstanceDescriptor>{*active_}
        : std::vector<VpnInstanceDescriptor>{};
}

std::optional<std::string> LinuxWireGuardVpnAdapter::candidateId(
    const VpnInstanceHandle handle) const noexcept
{
    try {
        std::scoped_lock lock(mutex_);
        return active_.has_value() && active_->handle == handle
            ? std::optional<std::string>{active_->candidateId}
            : std::nullopt;
    } catch (...) {
        return std::nullopt;
    }
}

std::optional<std::uint64_t> LinuxWireGuardVpnAdapter::interfaceLuid(
    const VpnInstanceHandle handle) const noexcept
{
    try {
        std::scoped_lock lock(mutex_);
        return active_.has_value() && active_->handle == handle && configuration_.interfaceIndex &&
                configuration_.interfaceIndex(configuration_.interfaceName) == active_->interfaceLuid
            ? std::optional<std::uint64_t>{active_->interfaceLuid}
            : std::nullopt;
    } catch (...) {
        return std::nullopt;
    }
}

VpnAdapterHealth LinuxWireGuardVpnAdapter::health(
    const VpnInstanceHandle handle) noexcept
{
    try {
        std::unique_lock lock(mutex_);
        if (!active_.has_value() || active_->handle != handle || !configuration_.interfaceIndex ||
            configuration_.interfaceIndex(configuration_.interfaceName) != active_->interfaceLuid) {
            return {.hardFailure = true};
        }
        const auto binding = *active_;
        lock.unlock();
        const auto native = runtime_->health(
            configuration_.interfaceName,
            configuration_.nowUnixSeconds(),
            configuration_.maximumHandshakeAge);
        lock.lock();
        if (!active_ || active_->handle != binding.handle ||
            active_->candidateId != binding.candidateId || active_->interfaceLuid != binding.interfaceLuid ||
            configuration_.interfaceIndex(configuration_.interfaceName) != binding.interfaceLuid) {
            return {.hardFailure = true};
        }
        return {
            .engineHealthy = native.deviceExact && native.networkExact &&
                native.leakGuardExact,
            .nativeAuthenticated = native.handshakeFresh,
            .rxObserved = native.receiveBytes > 0U,
            .hardFailure = native.hardFailure,
            .rxBytes = native.receiveBytes,
            .txBytes = native.transmitBytes,
        };
    } catch (...) {
        return {.hardFailure = true};
    }
}

VpnAdapterResult LinuxWireGuardVpnAdapter::destroyLocked() noexcept
{
    try {
        if (!active_.has_value()) {
            return {};
        }
        if (!runtime_->disconnect(configuration_.interfaceName)) {
            return {.error = VpnAdapterError::CleanupFailure};
        }
        active_.reset();
        return {};
    } catch (...) {
        return {.error = VpnAdapterError::CleanupFailure};
    }
}

} // namespace devour::agent
