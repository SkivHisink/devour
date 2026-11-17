#include "agent/OpenVpnAdapter.h"

#include "agent/ProtocolConfiguration.h"

#include <stdexcept>
#include <utility>

namespace devour::agent {

OpenVpnAdapter::OpenVpnAdapter(std::shared_ptr<IOpenVpnRuntime> runtime)
    : runtime_(std::move(runtime))
{
    if (!runtime_ || runtime_->capacity() == 0U) {
        throw std::invalid_argument("invalid OpenVPN runtime");
    }
}

std::size_t OpenVpnAdapter::capacity() const noexcept
{
    return runtime_->capacity();
}

bool OpenVpnAdapter::supportsActiveHandover() const noexcept
{
    return runtime_->supportsActiveHandover();
}

VpnAdapterResult OpenVpnAdapter::suspendActive(
    const VpnInstanceHandle handle) noexcept
{
    return runtime_->suspendActive(handle);
}

VpnAdapterResult OpenVpnAdapter::resumeActive(
    const VpnInstanceHandle handle) noexcept
{
    return runtime_->resumeActive(handle);
}

VpnInstanceResult OpenVpnAdapter::create(
    const AgentProfileCandidate& candidate,
    profile::SecretBytes plaintext)
{
    auto validated = validateProtocolConfiguration(candidate, plaintext);
    if (!validated.validated() || !validated.openVpn.has_value()) {
        return {.error = VpnAdapterError::InvalidConfiguration};
    }
    try {
        auto started = runtime_->start(
            candidate.id, std::move(*validated.openVpn));
        if (started.created() ||
            (started.handle == InvalidVpnInstanceHandle &&
             started.error != VpnAdapterError::None)) {
            return started;
        }
        const auto cleaned = runtime_->stopAll();
        return {
            .error = cleaned.succeeded()
                ? VpnAdapterError::AdapterCreationFailure
                : VpnAdapterError::CleanupFailure,
        };
    } catch (...) {
        const auto cleaned = runtime_->stopAll();
        return {
            .error = cleaned.succeeded()
                ? VpnAdapterError::AdapterCreationFailure
                : VpnAdapterError::CleanupFailure,
        };
    }
}

VpnAdapterResult OpenVpnAdapter::destroy(
    const VpnInstanceHandle handle) noexcept
{
    return runtime_->stop(handle);
}

VpnAdapterResult OpenVpnAdapter::destroyAll() noexcept
{
    return runtime_->stopAll();
}

VpnAdapterResult OpenVpnAdapter::releaseProtection() noexcept
{
    return runtime_->releaseProtection();
}

VpnAdapterResult OpenVpnAdapter::recover() noexcept
{
    return runtime_->recover();
}

std::vector<VpnInstanceDescriptor> OpenVpnAdapter::instances() const
{
    return runtime_->instances();
}

std::optional<std::string> OpenVpnAdapter::candidateId(
    const VpnInstanceHandle handle) const noexcept
{
    return runtime_->candidateId(handle);
}

std::optional<std::uint64_t> OpenVpnAdapter::interfaceLuid(
    const VpnInstanceHandle handle) const noexcept
{
    return runtime_->interfaceLuid(handle);
}

VpnAdapterHealth OpenVpnAdapter::health(
    const VpnInstanceHandle handle) noexcept
{
    return runtime_->health(handle);
}

} // namespace devour::agent
