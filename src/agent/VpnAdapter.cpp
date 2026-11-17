#include "agent/VpnAdapter.h"
#include "diagnostics/DiagnosticSpan.h"

#include <algorithm>
#include <ranges>
#include <stdexcept>

namespace devour::agent {

VpnAdapterRegistry::VpnAdapterRegistry(
    std::vector<VpnAdapterRegistration> registrations)
    : registrations_(std::move(registrations))
{
    for (const VpnAdapterRegistration& registration :
         registrations_) {
        if (!registration.adapter ||
            std::ranges::none_of(
                protocolDescriptors(),
                [&registration](
                    const ProtocolDescriptor& descriptor) {
                    return descriptor.engine == registration.engine;
                })) {
            throw std::invalid_argument(
                "invalid VPN adapter registration");
        }
    }

    std::ranges::sort(
        registrations_, {}, &VpnAdapterRegistration::engine);
    const auto duplicateEngine = std::ranges::adjacent_find(
        registrations_,
        [](const VpnAdapterRegistration& left,
           const VpnAdapterRegistration& right) {
            return left.engine == right.engine;
        });
    if (duplicateEngine != registrations_.end()) {
        throw std::invalid_argument(
            "duplicate VPN adapter engine registration");
    }

    for (std::size_t left = 0U; left < registrations_.size(); ++left) {
        for (std::size_t right = left + 1U;
             right < registrations_.size(); ++right) {
            if (registrations_[left].adapter ==
                registrations_[right].adapter) {
                throw std::invalid_argument(
                    "VPN adapter instance registered for multiple engines");
            }
        }
    }
}

std::shared_ptr<IVpnAdapter> VpnAdapterRegistry::adapterFor(
    const std::string_view executableProtocolCode) const noexcept
{
#if !defined(__ANDROID__)
    // Mobile signed profiles use this executable alias. Desktop keeps its
    // existing capability registry even though the shared codec recognizes it.
    if (executableProtocolCode == "hy2_client") {
        return {};
    }
#endif
    const ProtocolDescriptor* const descriptor =
        findProtocolDescriptor(executableProtocolCode);
    if (descriptor == nullptr) {
        return {};
    }
    const auto registration = std::ranges::find(
        registrations_, descriptor->engine,
        &VpnAdapterRegistration::engine);
    return registration == registrations_.end()
        ? std::shared_ptr<IVpnAdapter>{}
        : registration->adapter;
}

std::vector<std::string>
VpnAdapterRegistry::supportedProtocolCodes() const
{
    std::vector<std::string> protocols;
    for (const ProtocolDescriptor& descriptor : protocolDescriptors()) {
        if (adapterFor(descriptor.code)) {
            protocols.emplace_back(descriptor.code);
        }
    }
    return protocols;
}

VpnAdapterResult VpnAdapterRegistry::destroyAll() noexcept
{
    diagnostics::DiagnosticSpan span(diagnostics::SpanPhase::RegistryDestroy);
    VpnAdapterResult firstFailure;
    for (const VpnAdapterRegistration& registration : registrations_) {
        try {
            const VpnAdapterResult result =
                registration.adapter->destroyAll();
            if (!result.succeeded() && firstFailure.succeeded()) {
                firstFailure = result;
            }
        } catch (...) {
            if (firstFailure.succeeded()) {
                firstFailure.error = VpnAdapterError::CleanupFailure;
            }
        }
    }
    return firstFailure;
}

VpnAdapterResult VpnAdapterRegistry::recoverAll() noexcept
{
    VpnAdapterResult firstFailure;
    for (const VpnAdapterRegistration& registration : registrations_) {
        try {
            const VpnAdapterResult result =
                registration.adapter->recover();
            if (!result.succeeded() && firstFailure.succeeded()) {
                firstFailure = result;
            }
        } catch (...) {
            if (firstFailure.succeeded()) {
                firstFailure.error = VpnAdapterError::CleanupFailure;
            }
        }
    }
    return firstFailure;
}

bool VpnAdapterRegistry::hasInstances() const noexcept
{
    for (const VpnAdapterRegistration& registration : registrations_) {
        try {
            if (!registration.adapter->instances().empty()) {
                return true;
            }
        } catch (...) {
            return true;
        }
    }
    return false;
}

VpnAdapterResult VpnAdapterRegistry::releaseProtection() noexcept
{
    if (hasInstances()) {
        return {.error = VpnAdapterError::AlreadyActive};
    }
    for (const auto& registration : registrations_) {
        const auto result = registration.adapter->releaseProtection();
        if (!result.succeeded()) {
            return result;
        }
    }
    return {};
}

std::span<const VpnAdapterRegistration>
VpnAdapterRegistry::registrations() const noexcept
{
    return registrations_;
}

} // namespace devour::agent
