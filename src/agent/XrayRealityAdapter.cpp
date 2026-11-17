#include "agent/XrayRealityAdapter.h"

#include "agent/ProtocolConfiguration.h"

#include <stdexcept>
#include <utility>

namespace devour::agent {

XrayRealityAdapter::XrayRealityAdapter(
    std::shared_ptr<IXrayRealityRuntime> runtime)
    : runtime_(std::move(runtime))
{
    if (!runtime_ || runtime_->capacity() == 0U) {
        throw std::invalid_argument("invalid Xray/Reality runtime");
    }
}

std::size_t XrayRealityAdapter::capacity() const noexcept
{
    return runtime_->capacity();
}

VpnInstanceResult XrayRealityAdapter::create(
    const AgentProfileCandidate& candidate,
    profile::SecretBytes plaintext)
{
    auto validated = validateProtocolConfiguration(candidate, plaintext);
    if (!validated.validated() || !validated.xrayReality.has_value()) {
        return {.error = VpnAdapterError::InvalidConfiguration};
    }
    try {
        auto started = runtime_->start(
            candidate.id, std::move(*validated.xrayReality));
        if (started.created() ||
            (started.handle == InvalidVpnInstanceHandle &&
             started.error != VpnAdapterError::None)) {
            return started;
        }
        const auto cleaned = started.handle != InvalidVpnInstanceHandle
            ? runtime_->stop(started.handle) : VpnAdapterResult{};
        return {
            .handle = cleaned.succeeded() ? InvalidVpnInstanceHandle : started.handle,
            .error = cleaned.succeeded()
                ? VpnAdapterError::AdapterCreationFailure
                : VpnAdapterError::CleanupFailure,
        };
    } catch (...) {
        // A pool owns other live slots. The runtime must contain/retain its
        // own failed start; a generic adapter must never destroyAll here.
        return {.error = VpnAdapterError::AdapterCreationFailure};
    }
}

bool XrayRealityAdapter::agentManagedProtectionAvailable() const noexcept
{
    return runtime_->supportsStandby();
}

bool XrayRealityAdapter::supportsStandby() const noexcept
{
    return runtime_->supportsStandby();
}

VpnInstanceResult XrayRealityAdapter::createStandby(
    const AgentProfileCandidate& candidate, profile::SecretBytes plaintext)
{
    if (!runtime_->supportsStandby()) {
        return {.error = VpnAdapterError::BackendUnavailable};
    }
    auto validated = validateProtocolConfiguration(candidate, plaintext);
    if (!validated.validated() || !validated.xrayReality.has_value()) {
        return {.error = VpnAdapterError::InvalidConfiguration};
    }
    try {
        auto result = runtime_->startStandby(candidate.id, std::move(*validated.xrayReality));
        if (!result.created() && result.handle != InvalidVpnInstanceHandle) {
            if (!runtime_->stop(result.handle).succeeded()) {
                result.error = VpnAdapterError::CleanupFailure;
            } else {
                result.handle = InvalidVpnInstanceHandle;
            }
        }
        return result.handle == InvalidVpnInstanceHandle && result.error == VpnAdapterError::None
            ? VpnInstanceResult{.error = VpnAdapterError::AdapterCreationFailure} : result;
    } catch (...) {
        return {.error = VpnAdapterError::AdapterCreationFailure};
    }
}

VpnAdapterResult XrayRealityAdapter::armStandbyReadiness(
    const VpnInstanceHandle handle, const VpnStandbyProbeContext& context) noexcept
{
    return runtime_->armStandbyReadiness(handle, context);
}

VpnAdapterResult XrayRealityAdapter::promoteStandby(const VpnInstanceHandle handle) noexcept
{
    return runtime_->promoteStandby(handle);
}

VpnAdapterResult XrayRealityAdapter::suspendActive(const VpnInstanceHandle handle) noexcept
{
    return runtime_->suspendActive(handle);
}

VpnAdapterResult XrayRealityAdapter::resumeActive(const VpnInstanceHandle handle) noexcept
{
    return runtime_->resumeActive(handle);
}

VpnAdapterResult XrayRealityAdapter::destroy(
    const VpnInstanceHandle handle) noexcept
{
    return runtime_->stop(handle);
}

VpnAdapterResult XrayRealityAdapter::destroyAll() noexcept
{
    return runtime_->stopAll();
}

VpnAdapterResult XrayRealityAdapter::releaseProtection() noexcept
{
    return runtime_->releaseProtection();
}

VpnAdapterResult XrayRealityAdapter::recover() noexcept
{
    return runtime_->recover();
}

std::vector<VpnInstanceDescriptor> XrayRealityAdapter::instances() const
{
    return runtime_->instances();
}

std::optional<std::string> XrayRealityAdapter::candidateId(
    const VpnInstanceHandle handle) const noexcept
{
    return runtime_->candidateId(handle);
}

std::optional<std::uint64_t> XrayRealityAdapter::interfaceLuid(
    const VpnInstanceHandle handle) const noexcept
{
    return runtime_->interfaceLuid(handle);
}

VpnAdapterHealth XrayRealityAdapter::health(
    const VpnInstanceHandle handle) noexcept
{
    return runtime_->health(handle);
}

} // namespace devour::agent
