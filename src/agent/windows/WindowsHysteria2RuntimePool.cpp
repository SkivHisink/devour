#include "agent/windows/WindowsHysteria2RuntimePool.h"

#ifdef _WIN32

#include <algorithm>
#include <stdexcept>
#include <utility>

namespace devour::agent {

WindowsHysteria2RuntimePool::WindowsHysteria2RuntimePool(
    std::shared_ptr<WindowsHysteria2Runtime> primary,
    std::shared_ptr<WindowsHysteria2Runtime> reserve)
    : slots_{std::move(primary), std::move(reserve)}
{
    if (!slots_[0] || !slots_[1] ||
        slots_[0]->configuration().slot != WindowsUserspaceSlot::Primary ||
        slots_[1]->configuration().slot != WindowsUserspaceSlot::Reserve ||
        !slots_[0]->independentSlotFrom(*slots_[1])) {
        throw std::invalid_argument("Hysteria pool requires two independent fixed managed slots");
    }
}

bool WindowsHysteria2RuntimePool::ownedRetirementPending() const noexcept
{
    for (const auto& child : slots_) if (child->ownedRetirementPending()) return true;
    return false;
}

std::vector<std::uint64_t> WindowsHysteria2RuntimePool::ownedRetirementLeaseKeys() const
{
    std::vector<std::uint64_t> keys;
    for (const auto& child : slots_)
        if (const auto key = child->ownedRetirementLeaseKey()) keys.push_back(*key);
    return keys;
}

bool WindowsHysteria2RuntimePool::retirementPayloadsDetached() const noexcept
{
    for (const auto& child : slots_) {
        if (!child->retirementPayloadDetached()) return false;
        if (!child->ownedRetirementLeaseKey() && child->cleanupDebt()) return false;
    }
    return true;
}

std::size_t WindowsHysteria2RuntimePool::capacity() const noexcept
{ return slots_[0]->capacity() != 0U && slots_[1]->capacity() != 0U ? 2U : 0U; }

bool WindowsHysteria2RuntimePool::agentManagedProtectionAvailable() const noexcept
{ return slots_[0]->agentManagedProtectionAvailable() && slots_[1]->agentManagedProtectionAvailable(); }

bool WindowsHysteria2RuntimePool::supportsStandby() const noexcept
{ return capacity() == 2U && agentManagedProtectionAvailable(); }

VpnInstanceResult WindowsHysteria2RuntimePool::start(
    std::string_view, const WireGuardEndpoint&, std::uint16_t, profile::SecretBytes)
{ return {.error = VpnAdapterError::InvalidConfiguration}; }

VpnInstanceResult WindowsHysteria2RuntimePool::startConfigured(
    const std::string_view candidateId, Hysteria2Configuration configuration)
{ return startInternal(candidateId, std::move(configuration), false); }

VpnInstanceResult WindowsHysteria2RuntimePool::startConfiguredStandby(
    const std::string_view candidateId, Hysteria2Configuration configuration)
{ return startInternal(candidateId, std::move(configuration), true); }

VpnInstanceResult WindowsHysteria2RuntimePool::startInternal(
    const std::string_view candidateId, Hysteria2Configuration configuration, const bool standby)
{
    std::scoped_lock lock(mutex_);
    if (!supportsStandby()) return {.error = VpnAdapterError::BackendUnavailable};
    if ((!standby && !bindings_.empty()) ||
        (standby && std::ranges::any_of(bindings_, [](const auto& entry) { return !entry.second.active; }))) {
        return {.error = VpnAdapterError::AlreadyActive};
    }
    for (const auto& slot : slots_) {
        for (const auto& instance : slot->instances()) {
            if (instance.candidateId == candidateId) return {.error = VpnAdapterError::AlreadyActive};
        }
    }
    const std::array<std::size_t, 2U> order = standby
        ? std::array<std::size_t, 2U>{1U, 0U} : std::array<std::size_t, 2U>{0U, 1U};
    bool quarantined = false;
    for (const auto index : order) {
        if (slots_[index]->retirementQuarantined()) { quarantined = true; continue; }
        if (!slots_[index]->instances().empty()) continue;
        auto result = standby
            ? slots_[index]->startConfiguredStandby(candidateId, std::move(configuration))
            : slots_[index]->startConfigured(candidateId, std::move(configuration));
        if (result.handle == InvalidVpnInstanceHandle) return result;
        const auto luid = slots_[index]->interfaceLuid(result.handle);
        const auto boundCandidate = slots_[index]->candidateId(result.handle);
        const auto other = 1U - index;
        const auto otherInstances = slots_[other]->instances();
        auto outer = nextHandle_++;
        if (outer == InvalidVpnInstanceHandle) outer = nextHandle_++;
        try {
            bindings_.emplace(outer, Binding{index, result.handle, !standby,
                std::string(candidateId), luid.value_or(0U)});
        } catch (...) {
            const auto cleaned = slots_[index]->stop(result.handle);
            return {.error = cleaned.succeeded() ? VpnAdapterError::AdapterCreationFailure : VpnAdapterError::CleanupFailure};
        }
        if (!luid || !boundCandidate || *boundCandidate != candidateId ||
            std::ranges::any_of(otherInstances, [luid](const auto& instance) {
                return instance.interfaceLuid == *luid;
            })) {
            const auto cleaned = slots_[index]->stop(result.handle);
            if (cleaned.succeeded()) bindings_.erase(outer);
            return {.handle = cleaned.succeeded() ? InvalidVpnInstanceHandle : outer,
                .error = cleaned.succeeded() ? VpnAdapterError::ObservationFailure : VpnAdapterError::CleanupFailure};
        }
        result.handle = outer;
        return result;
    }
    return {.error = quarantined ? VpnAdapterError::RetirementDebt : VpnAdapterError::AlreadyActive};
}

VpnAdapterResult WindowsHysteria2RuntimePool::armStandbyReadiness(
    const VpnInstanceHandle handle, const VpnStandbyProbeContext& context) noexcept
{
    try {
        std::scoped_lock lock(mutex_);
        const auto found = bindings_.find(handle);
        return found == bindings_.end() ? VpnAdapterResult{VpnAdapterError::InvalidConfiguration}
            : slots_[found->second.slot]->armStandbyReadiness(found->second.inner, context);
    } catch (...) { return {.error = VpnAdapterError::ObservationFailure}; }
}

VpnAdapterResult WindowsHysteria2RuntimePool::promoteStandby(const VpnInstanceHandle handle) noexcept
{
    try {
        std::scoped_lock lock(mutex_);
        const auto found = bindings_.find(handle);
        if (found == bindings_.end()) return {.error = VpnAdapterError::InvalidConfiguration};
        const auto result = slots_[found->second.slot]->promoteStandby(found->second.inner);
        if (result.succeeded()) found->second.active = true;
        return result;
    } catch (...) { return {.error = VpnAdapterError::NetworkCommitFailure}; }
}

VpnAdapterResult WindowsHysteria2RuntimePool::suspendActive(const VpnInstanceHandle handle) noexcept
{
    try {
        std::scoped_lock lock(mutex_);
        const auto found = bindings_.find(handle);
        return found == bindings_.end() ? VpnAdapterResult{VpnAdapterError::InvalidConfiguration}
            : slots_[found->second.slot]->suspendActive(found->second.inner);
    } catch (...) { return {.error = VpnAdapterError::NetworkCommitFailure}; }
}

VpnAdapterResult WindowsHysteria2RuntimePool::resumeActive(const VpnInstanceHandle handle) noexcept
{
    try {
        std::scoped_lock lock(mutex_);
        const auto found = bindings_.find(handle);
        return found == bindings_.end() ? VpnAdapterResult{VpnAdapterError::InvalidConfiguration}
            : slots_[found->second.slot]->resumeActive(found->second.inner);
    } catch (...) { return {.error = VpnAdapterError::NetworkCommitFailure}; }
}

VpnAdapterResult WindowsHysteria2RuntimePool::stop(const VpnInstanceHandle handle) noexcept
{
    try {
        std::scoped_lock lock(mutex_);
        const auto found = bindings_.find(handle);
        if (found == bindings_.end()) return {};
        const auto result = slots_[found->second.slot]->stop(found->second.inner);
        if (result.succeeded()) bindings_.erase(found);
        return result;
    } catch (...) { return {.error = VpnAdapterError::CleanupFailure}; }
}

VpnAdapterResult WindowsHysteria2RuntimePool::stopAllLocked(const bool recover) noexcept
{
    bool clean = true;
    for (std::size_t index = 0U; index < slots_.size(); ++index) {
        const auto result = recover ? slots_[index]->recover() : slots_[index]->stopAll();
        if (result.succeeded()) {
            std::erase_if(bindings_, [index](const auto& entry) { return entry.second.slot == index; });
        } else clean = false;
    }
    return clean ? VpnAdapterResult{} : VpnAdapterResult{VpnAdapterError::CleanupFailure};
}

VpnAdapterResult WindowsHysteria2RuntimePool::stopAll() noexcept
{
    try { std::scoped_lock lock(mutex_); return stopAllLocked(false); }
    catch (...) { return {.error = VpnAdapterError::CleanupFailure}; }
}

VpnAdapterResult WindowsHysteria2RuntimePool::recover() noexcept
{
    try { std::scoped_lock lock(mutex_); return stopAllLocked(true); }
    catch (...) { return {.error = VpnAdapterError::CleanupFailure}; }
}

VpnAdapterResult WindowsHysteria2RuntimePool::releaseProtection() noexcept
{
    try {
        std::scoped_lock lock(mutex_);
        if (!bindings_.empty()) return {.error = VpnAdapterError::CleanupFailure};
        const auto primary = slots_[0]->releaseProtection();
        const auto reserve = slots_[1]->releaseProtection();
        return primary.succeeded() && reserve.succeeded() ? VpnAdapterResult{}
            : VpnAdapterResult{VpnAdapterError::CleanupFailure};
    } catch (...) { return {.error = VpnAdapterError::CleanupFailure}; }
}

std::vector<VpnInstanceDescriptor> WindowsHysteria2RuntimePool::instances() const
{
    std::scoped_lock lock(mutex_);
    std::vector<VpnInstanceDescriptor> result;
    for (const auto& [outer, binding] : bindings_) {
        // Frozen identity also exposes failed-cleanup debt if a child cannot
        // currently supply live metadata. It must not disappear from hasInstances.
        result.push_back({outer, binding.candidateId, binding.interfaceLuid});
    }
    return result;
}

std::optional<std::string> WindowsHysteria2RuntimePool::candidateId(const VpnInstanceHandle handle) const noexcept
{
    try {
        std::scoped_lock lock(mutex_);
        const auto found = bindings_.find(handle);
        if (found == bindings_.end()) return std::nullopt;
        const auto value = slots_[found->second.slot]->candidateId(found->second.inner);
        return value && *value == found->second.candidateId ? value : std::nullopt;
    } catch (...) { return std::nullopt; }
}

std::optional<std::uint64_t> WindowsHysteria2RuntimePool::interfaceLuid(const VpnInstanceHandle handle) const noexcept
{
    try {
        std::scoped_lock lock(mutex_);
        const auto found = bindings_.find(handle);
        if (found == bindings_.end()) return std::nullopt;
        const auto value = slots_[found->second.slot]->interfaceLuid(found->second.inner);
        return value && *value == found->second.interfaceLuid && *value != 0U ? value : std::nullopt;
    } catch (...) { return std::nullopt; }
}

VpnAdapterHealth WindowsHysteria2RuntimePool::health(const VpnInstanceHandle handle) noexcept
{
    try {
        std::scoped_lock lock(mutex_);
        const auto found = bindings_.find(handle);
        if (found == bindings_.end()) return {.hardFailure = true};
        const auto& binding = found->second;
        const auto candidate = slots_[binding.slot]->candidateId(binding.inner);
        const auto luid = slots_[binding.slot]->interfaceLuid(binding.inner);
        if (!candidate || !luid || *candidate != binding.candidateId ||
            *luid != binding.interfaceLuid) return {.hardFailure = true};
        return slots_[binding.slot]->health(binding.inner);
    } catch (...) { return {.hardFailure = true}; }
}

} // namespace devour::agent

#endif
