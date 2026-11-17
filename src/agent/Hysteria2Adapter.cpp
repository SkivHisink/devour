#include "agent/Hysteria2Adapter.h"

#include "agent/Hysteria2ClientConfig.h"
#include "agent/ProtocolConfiguration.h"

#include <stdexcept>
#include <utility>

namespace devour::agent {

VpnInstanceResult IHysteria2Runtime::startConfigured(
    const std::string_view candidateId, Hysteria2Configuration configuration)
{
    auto yaml = renderHysteria2ClientYaml(configuration);
    return start(candidateId, configuration.endpoint.address,
                 configuration.mtu, std::move(yaml));
}

Hysteria2Adapter::Hysteria2Adapter(
    std::shared_ptr<IHysteria2Runtime> runtime)
    : runtime_(std::move(runtime))
{
    if (!runtime_ || runtime_->capacity() == 0U) {
        throw std::invalid_argument("invalid Hysteria2 runtime");
    }
}

std::size_t Hysteria2Adapter::capacity() const noexcept
{
    return runtime_->capacity();
}

bool Hysteria2Adapter::agentManagedProtectionAvailable() const noexcept
{ return runtime_->agentManagedProtectionAvailable(); }

bool Hysteria2Adapter::supportsStandby() const noexcept
{ return runtime_->supportsStandby(); }

VpnInstanceResult Hysteria2Adapter::create(
    const AgentProfileCandidate& candidate,
    profile::SecretBytes plaintext)
{
    return createInternal(candidate, std::move(plaintext), false);
}

VpnInstanceResult Hysteria2Adapter::createStandby(
    const AgentProfileCandidate& candidate, profile::SecretBytes plaintext)
{
    if (!supportsStandby()) return {.error = VpnAdapterError::BackendUnavailable};
    return createInternal(candidate, std::move(plaintext), true);
}

VpnInstanceResult Hysteria2Adapter::createInternal(
    const AgentProfileCandidate& candidate,
    profile::SecretBytes plaintext, const bool standby)
{
    auto validated = validateProtocolConfiguration(candidate, plaintext);
    if (!validated.validated() || !validated.hysteria2.has_value()) {
        return {.error = VpnAdapterError::InvalidConfiguration};
    }
    // The Hy2 runtime accepts a resolved literal endpoint so that its WFP
    // exception and engine destination are the same authenticated address.
    // The API supplies the ENTRY address from the registry. Do not silently
    // discard a hostname and render its default, unspecified address.
    if (validated.hysteria2->endpoint.hostname.has_value() ||
        !isValidWireGuardEndpointAddress(
            validated.hysteria2->endpoint.address.address)) {
        return {.error = VpnAdapterError::EndpointResolutionFailure};
    }
    // Key-pool sources (imported links) are staged with entry "local".
    validated.hysteria2->serviceIssued = candidate.entryCode != "local";

    try {
        VpnInstanceResult started = standby
            ? runtime_->startConfiguredStandby(candidate.id, std::move(*validated.hysteria2))
            : runtime_->startConfigured(candidate.id, std::move(*validated.hysteria2));
        if (started.created() ||
            (started.handle == InvalidVpnInstanceHandle &&
             started.error != VpnAdapterError::None)) {
            return started;
        }
        const auto cleaned = runtime_->stop(started.handle);
        return {
            .error = cleaned.succeeded()
                ? VpnAdapterError::AdapterCreationFailure
                : VpnAdapterError::CleanupFailure,
        };
    } catch (...) {
        // Runtime start owns cleanup of its attempted slot. A broad stopAll
        // here would tear down the independent, still-active connection.
        return {.error = VpnAdapterError::AdapterCreationFailure};
    }
}

VpnAdapterResult Hysteria2Adapter::armStandbyReadiness(
    const VpnInstanceHandle handle, const VpnStandbyProbeContext& context) noexcept
{ return runtime_->armStandbyReadiness(handle, context); }

VpnAdapterResult Hysteria2Adapter::promoteStandby(const VpnInstanceHandle handle) noexcept
{ return runtime_->promoteStandby(handle); }

VpnAdapterResult Hysteria2Adapter::suspendActive(const VpnInstanceHandle handle) noexcept
{ return runtime_->suspendActive(handle); }

VpnAdapterResult Hysteria2Adapter::resumeActive(const VpnInstanceHandle handle) noexcept
{ return runtime_->resumeActive(handle); }

VpnAdapterResult Hysteria2Adapter::destroy(
    const VpnInstanceHandle handle) noexcept
{
    return runtime_->stop(handle);
}

VpnAdapterResult Hysteria2Adapter::destroyAll() noexcept
{
    return runtime_->stopAll();
}

VpnAdapterResult Hysteria2Adapter::releaseProtection() noexcept
{
    return runtime_->releaseProtection();
}

VpnAdapterResult Hysteria2Adapter::recover() noexcept
{
    return runtime_->recover();
}

std::vector<VpnInstanceDescriptor> Hysteria2Adapter::instances() const
{
    return runtime_->instances();
}

std::optional<std::string> Hysteria2Adapter::candidateId(
    const VpnInstanceHandle handle) const noexcept
{
    return runtime_->candidateId(handle);
}

std::optional<std::uint64_t> Hysteria2Adapter::interfaceLuid(
    const VpnInstanceHandle handle) const noexcept
{
    return runtime_->interfaceLuid(handle);
}

VpnAdapterHealth Hysteria2Adapter::health(
    const VpnInstanceHandle handle) noexcept
{
    return runtime_->health(handle);
}

} // namespace devour::agent
