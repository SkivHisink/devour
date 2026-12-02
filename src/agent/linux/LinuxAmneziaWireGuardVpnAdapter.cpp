#include "agent/linux/LinuxAmneziaWireGuardVpnAdapter.h"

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

[[nodiscard]] bool validUnderlay(
    const LinuxXrayEndpointUnderlay& value,
    const std::uint16_t expectedPort) noexcept
{
    return value.endpoint.port == expectedPort &&
        isValidWireGuardEndpointAddress(value.endpoint.address) &&
        value.interfaceIndex != 0U &&
        isCanonicalLinuxTunnelInterfaceName(value.interfaceName) &&
        !isCanonicalLinuxManagedTunnelInterfaceName(value.interfaceName);
}

} // namespace

LinuxAmneziaWireGuardVpnAdapter::LinuxAmneziaWireGuardVpnAdapter(
    LinuxAmneziaWireGuardVpnAdapterConfiguration configuration,
    std::shared_ptr<ILinuxAmneziaWireGuardRuntime> runtime,
    std::shared_ptr<ILinuxXrayEndpointUnderlayApi> endpointUnderlay)
    : configuration_(std::move(configuration))
    , runtime_(std::move(runtime))
    , endpointUnderlay_(std::move(endpointUnderlay))
{
    if (configuration_.interfaceName !=
            LinuxAmneziaWireGuardInterfaceName ||
        configuration_.firewallMark !=
            LinuxAmneziaWireGuardFirewallMark ||
        configuration_.routingTable !=
            LinuxAmneziaWireGuardRoutingTable ||
        configuration_.maximumHandshakeAge <=
            std::chrono::seconds::zero() ||
        configuration_.maximumHandshakeAge > std::chrono::minutes(5) ||
        !runtime_ || !endpointUnderlay_) {
        throw std::invalid_argument(
            "invalid Linux AmneziaWG VPN adapter configuration");
    }
    if (!configuration_.nowUnixSeconds) {
        configuration_.nowUnixSeconds = unixSeconds;
    }
}

std::size_t LinuxAmneziaWireGuardVpnAdapter::capacity() const noexcept
{
    return 1U;
}

VpnInstanceResult LinuxAmneziaWireGuardVpnAdapter::create(
    const AgentProfileCandidate& candidate,
    profile::SecretBytes plaintext)
{
    auto parsed = validateProtocolConfiguration(candidate, plaintext);
    if (!parsed.validated() || !parsed.amneziaWireGuard.has_value()) {
        return {.error = VpnAdapterError::InvalidConfiguration};
    }
    auto configuration = std::move(*parsed.amneziaWireGuard);
    ProtocolEndpoint endpoint{
        .address = configuration.wireGuard.peer.endpoint,
        .hostname = configuration.wireGuard.peer.endpointHostname,
    };
    const auto underlay = endpointUnderlay_->resolve(endpoint);
    if (!underlay ||
        !validUnderlay(*underlay, endpoint.address.port)) {
        return {.error = VpnAdapterError::EndpointResolutionFailure};
    }
    configuration.wireGuard.peer.endpoint = underlay->endpoint;
    configuration.wireGuard.peer.endpointHostname.reset();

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
            candidate.id, configuration, configuration_.interfaceName,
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
        .interfaceLuid = *index,
    };
    return {.handle = handle};
}

VpnAdapterResult LinuxAmneziaWireGuardVpnAdapter::destroy(
    const VpnInstanceHandle handle) noexcept
{
    std::scoped_lock lock(mutex_);
    if (!active_.has_value() || active_->handle != handle) {
        return {};
    }
    return destroyLocked();
}

VpnAdapterResult LinuxAmneziaWireGuardVpnAdapter::destroyAll() noexcept
{
    std::scoped_lock lock(mutex_);
    if (active_ && !runtime_->reloadRecoveryJournal()) {
        return {.error = VpnAdapterError::CleanupFailure};
    }
    return destroyLocked();
}

VpnAdapterResult LinuxAmneziaWireGuardVpnAdapter::releaseProtection() noexcept
{
    std::scoped_lock lock(mutex_);
    if (active_.has_value() || !runtime_->releaseProtection()) {
        return {.error = VpnAdapterError::CleanupFailure};
    }
    return {};
}

VpnAdapterResult LinuxAmneziaWireGuardVpnAdapter::recover() noexcept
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
LinuxAmneziaWireGuardVpnAdapter::instances() const
{
    std::scoped_lock lock(mutex_);
    return active_.has_value()
        ? std::vector<VpnInstanceDescriptor>{*active_}
        : std::vector<VpnInstanceDescriptor>{};
}

std::optional<std::string> LinuxAmneziaWireGuardVpnAdapter::candidateId(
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

std::optional<std::uint64_t>
LinuxAmneziaWireGuardVpnAdapter::interfaceLuid(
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

VpnAdapterHealth LinuxAmneziaWireGuardVpnAdapter::health(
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

VpnAdapterResult LinuxAmneziaWireGuardVpnAdapter::destroyLocked() noexcept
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
