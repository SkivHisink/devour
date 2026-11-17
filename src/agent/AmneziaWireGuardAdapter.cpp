#include "agent/AmneziaWireGuardAdapter.h"

#include "agent/AmneziaWireGuardQuickConfig.h"
#include "agent/TypedProtocolConfigurations.h"

#include <stdexcept>
#include <utility>

namespace devour::agent {

AmneziaWireGuardAdapter::AmneziaWireGuardAdapter(
    std::shared_ptr<IAmneziaWireGuardRuntime> runtime,
    EndpointResolver endpointResolver)
    : runtime_(std::move(runtime)), endpointResolver_(std::move(endpointResolver))
{
    if (!runtime_ || runtime_->capacity() == 0U) {
        throw std::invalid_argument(
            "invalid AmneziaWireGuard runtime");
    }
}

std::size_t AmneziaWireGuardAdapter::capacity() const noexcept
{
    return runtime_->capacity();
}
void AmneziaWireGuardAdapter::resetConnectCancellation() noexcept { runtime_->resetConnectCancellation(); }
void AmneziaWireGuardAdapter::requestConnectCancellation() noexcept { runtime_->requestConnectCancellation(); }

bool AmneziaWireGuardAdapter::credentialAdmissionAvailable() const noexcept
{
    return !runtime_->requiresAgentManagedFirewall() || runtime_->agentManagedAvailable();
}
bool AmneziaWireGuardAdapter::agentManagedProtectionAvailable() const noexcept
{
    return runtime_->requiresAgentManagedFirewall() && runtime_->agentManagedAvailable();
}

VpnInstanceResult AmneziaWireGuardAdapter::create(
    const AgentProfileCandidate& candidate,
    profile::SecretBytes plaintext)
{
    return createInternal(candidate, std::move(plaintext), false);
}

bool AmneziaWireGuardAdapter::supportsStandby() const noexcept
{
    return credentialAdmissionAvailable() && runtime_->supportsStandby();
}

VpnAdapterCapabilitySnapshot AmneziaWireGuardAdapter::capabilitySnapshot() const noexcept
{
    return runtime_->capabilitySnapshot();
}

VpnInstanceResult AmneziaWireGuardAdapter::createStandby(
    const AgentProfileCandidate& candidate, profile::SecretBytes plaintext)
{
    if (!supportsStandby()) return {.error = VpnAdapterError::BackendUnavailable};
    return createInternal(candidate, std::move(plaintext), true);
}

VpnAdapterResult AmneziaWireGuardAdapter::promoteStandby(VpnInstanceHandle handle) noexcept { return runtime_->promoteStandby(handle); }
VpnAdapterResult AmneziaWireGuardAdapter::suspendActive(VpnInstanceHandle handle) noexcept { return runtime_->suspendActive(handle); }
VpnAdapterResult AmneziaWireGuardAdapter::resumeActive(VpnInstanceHandle handle) noexcept { return runtime_->resumeActive(handle); }

VpnInstanceResult AmneziaWireGuardAdapter::createInternal(
    const AgentProfileCandidate& candidate, profile::SecretBytes plaintext, const bool standby)
{
    if (!credentialAdmissionAvailable()) return {.error = VpnAdapterError::BackendUnavailable};
    const ProtocolDescriptor* const descriptor =
        findProtocolDescriptor(candidate.protocol);
    if (descriptor == nullptr ||
        descriptor->engine != ProtocolEngineKind::AmneziaWireGuard ||
        !protocolSupportsTransport(*descriptor, candidate.transport)) {
        return {.error = VpnAdapterError::InvalidConfiguration};
    }

    auto parsed = parseAmneziaWireGuardConfiguration(plaintext);
    if (!parsed.parsed()) {
        return {.error = VpnAdapterError::InvalidConfiguration};
    }

    if (runtime_->requiresAgentManagedFirewall() && parsed.configuration->wireGuard.peer.endpointHostname) {
        // Use the service's existing guarded resolver. The managed runtime and
        // sealed quick configuration must receive the same literal endpoint;
        // the helper may never resolve a hostname outside the guard model.
        try {
            const auto resolved = endpointResolver_
                ? endpointResolver_(*parsed.configuration->wireGuard.peer.endpointHostname) : std::nullopt;
            if (!resolved || !isValidWireGuardEndpointAddress(*resolved))
                return {.error = VpnAdapterError::EndpointResolutionFailure};
            parsed.configuration->wireGuard.peer.endpoint.address = *resolved;
            parsed.configuration->wireGuard.peer.endpointHostname.reset();
        } catch (...) {
            return {.error = VpnAdapterError::EndpointResolutionFailure};
        }
    }

    try {
        profile::SecretBytes quickConfiguration =
            renderAmneziaWireGuardQuickConfig(*parsed.configuration);
        VpnInstanceResult started = standby
            ? runtime_->startManagedStandby(candidate, parsed.configuration->wireGuard, std::move(quickConfiguration))
            : runtime_->requiresAgentManagedFirewall()
                ? runtime_->startManaged(candidate, parsed.configuration->wireGuard, std::move(quickConfiguration))
                : runtime_->start(candidate.id, std::move(quickConfiguration));
        if (started.created() ||
            (started.handle == InvalidVpnInstanceHandle &&
             started.error != VpnAdapterError::None)) {
            return started;
        }
        const VpnAdapterResult cleaned = standby ?
            (started.handle == InvalidVpnInstanceHandle ? VpnAdapterResult{} : runtime_->stop(started.handle)) : runtime_->stopAll();
        return {
            .error = cleaned.succeeded()
                ? VpnAdapterError::AdapterCreationFailure
                : VpnAdapterError::CleanupFailure,
        };
    } catch (...) {
        // A failed reserve attempt must not tear down the live slot. Managed
        // runtime start owns cleanup of its exact selected helper.
        if (standby) return {.error = VpnAdapterError::AdapterCreationFailure};
        const VpnAdapterResult cleaned = runtime_->stopAll();
        return {
            .error = cleaned.succeeded()
                ? VpnAdapterError::AdapterCreationFailure
                : VpnAdapterError::CleanupFailure,
        };
    }
}

VpnAdapterResult AmneziaWireGuardAdapter::destroy(
    const VpnInstanceHandle handle) noexcept
{
    return runtime_->stop(handle);
}

VpnAdapterResult AmneziaWireGuardAdapter::destroyAll() noexcept
{
    return runtime_->stopAll();
}

VpnAdapterResult AmneziaWireGuardAdapter::recover() noexcept
{
    return runtime_->recover();
}

std::vector<VpnInstanceDescriptor>
AmneziaWireGuardAdapter::instances() const
{
    return runtime_->instances();
}

std::optional<std::string> AmneziaWireGuardAdapter::candidateId(
    const VpnInstanceHandle handle) const noexcept
{
    return runtime_->candidateId(handle);
}

std::optional<std::uint64_t> AmneziaWireGuardAdapter::interfaceLuid(
    const VpnInstanceHandle handle) const noexcept
{
    return runtime_->interfaceLuid(handle);
}

VpnAdapterHealth AmneziaWireGuardAdapter::health(
    const VpnInstanceHandle handle) noexcept
{
    return runtime_->health(handle);
}

} // namespace devour::agent
