#include "agent/windows/WindowsXrayRealityRuntimePool.h"

#ifdef _WIN32

#include <algorithm>
#include <ranges>
#include <stdexcept>
#include <utility>

namespace devour::agent {

WindowsXrayRealityRuntimePool::WindowsXrayRealityRuntimePool(
    std::shared_ptr<WindowsXrayRealityRuntime> primary,
    std::shared_ptr<WindowsXrayRealityRuntime> reserve)
    : children_{std::move(primary), std::move(reserve)}
{
    if (!children_[0] || !children_[1] || children_[0] == children_[1] ||
        children_[0]->slotIdentity().slot != WindowsUserspaceSlot::Primary ||
        children_[1]->slotIdentity().slot != WindowsUserspaceSlot::Reserve ||
        !children_[0]->sharesProtectionWith(*children_[1]) ||
        !((children_[0]->capacity() == 1U && children_[1]->capacity() == 1U &&
           children_[0]->supportsStandby() && children_[1]->supportsStandby()) ||
          (children_[0]->capacity() == 0U && children_[1]->capacity() == 0U))) {
        throw std::invalid_argument("invalid fixed Xray runtime pair");
    }
}

WindowsXrayRealityRuntimePool::~WindowsXrayRealityRuntimePool()
{
    static_cast<void>(stopAll());
}

bool WindowsXrayRealityRuntimePool::ownedRetirementPending() const noexcept
{
    for (const auto& child : children_) if (child->ownedRetirementPending()) return true;
    return false;
}

std::vector<std::uint64_t> WindowsXrayRealityRuntimePool::ownedRetirementLeaseKeys() const
{
    std::vector<std::uint64_t> keys;
    for (const auto& child : children_)
        if (const auto key = child->ownedRetirementLeaseKey()) keys.push_back(*key);
    return keys;
}

bool WindowsXrayRealityRuntimePool::retirementPayloadsDetached() const noexcept
{
    for (const auto& child : children_) {
        if (!child->retirementPayloadDetached()) return false;
        if (!child->ownedRetirementLeaseKey() && child->cleanupDebt()) return false;
    }
    return true;
}

std::size_t WindowsXrayRealityRuntimePool::capacity() const noexcept
{
    return children_[0]->capacity() == 1U && children_[1]->capacity() == 1U &&
        children_[0]->supportsStandby() && children_[1]->supportsStandby() ? 2U : 0U;
}

bool WindowsXrayRealityRuntimePool::supportsStandby() const noexcept { return capacity() == 2U; }

bool WindowsXrayRealityRuntimePool::liveApplicationPolicyAvailable() noexcept
{
    try {
        std::scoped_lock lock(mutex_);
        bool active = false;
        for (const auto& [handle, instance] : instances_) {
            (void)handle;
            if ((instance.role != Role::Active && instance.role != Role::Standby) || !bound(instance) ||
                !children_[instance.slot]->liveApplicationPolicyAvailable()) return false;
            active = active || instance.role == Role::Active;
        }
        return active;
    } catch (...) { return false; }
}

LocalAgentError WindowsXrayRealityRuntimePool::applyApplicationPolicy(const SplitTunnelPolicy& policy,
    const LiveApplicationPolicyTransition& transition) noexcept
{
    using Error = LocalAgentError;
    using Update = WindowsXrayRoutingUpdate;
    try {
        std::scoped_lock lock(mutex_);
        WindowsXrayRealityRuntime* active = nullptr;
        WindowsXrayRealityRuntime* reserve = nullptr;
        for (const auto& [handle, instance] : instances_) {
            (void)handle;
            if (!bound(instance)) return Error::RoutingRulesApplyFailed;
            auto* child = children_[instance.slot].get();
            if (instance.role == Role::Active) active = child;
            else if (instance.role == Role::Standby) reserve = child;
            else return Error::RoutingRulesApplyFailed;
        }
        if (!transition || !active || !active->liveApplicationPolicyAvailable() ||
            (reserve && !reserve->liveApplicationPolicyAvailable())) return Error::CapabilityUnavailable;
        const std::function<bool()> publish = [&] {
            return (!reserve || reserve->publishApplicationPolicy()) && active->publishApplicationPolicy();
        };
        const std::function<bool()> hold = [&] {
            const auto activeHeld = active->holdApplicationPolicy();
            return (!reserve || reserve->holdApplicationPolicy()) && activeHeld;
        };
        const std::function<bool()> rollback = [&] {
            const auto activeRestored = active->rollbackApplicationPolicy();
            return (!reserve || reserve->rollbackApplicationPolicy()) && activeRestored;
        };
        if ((reserve && reserve->prepareApplicationPolicy(policy) != Update::Applied) ||
            active->prepareApplicationPolicy(policy) != Update::Applied)
            return rollback() ? Error::RoutingRulesApplyFailed : Error::RoutingRulesRollbackFailed;

        Error result;
        try { result = transition(publish, hold, rollback); }
        catch (...) { result = Error::RoutingRulesRollbackFailed; }
        if (result == Error::None) {
            active->acceptApplicationPolicy();
            if (reserve) reserve->acceptApplicationPolicy();
            return result;
        }
        if (result == Error::RoutingRulesRollbackFailed) return result;
        return rollback() ? result : Error::RoutingRulesRollbackFailed;
    } catch (...) { return Error::RoutingRulesApplyFailed; }
}

VpnAdapterResult WindowsXrayRealityRuntimePool::applyRoutingRules(const SplitTunnelPolicy& policy,
    const std::function<bool()>& publish) noexcept
{
    try {
        std::scoped_lock lock(mutex_);
        const Instance* active = nullptr;
        const Instance* reserve = nullptr;
        for (const auto& [handle, instance] : instances_) {
            (void)handle;
            if (instance.role == Role::Active) active = &instance;
            if (instance.role == Role::Standby) reserve = &instance;
            if (instance.role == Role::Suspended) return {.error = VpnAdapterError::ObservationFailure};
        }
        if ((active && !bound(*active)) || (reserve && !bound(*reserve)))
            return {.error = VpnAdapterError::ObservationFailure};
        // The non-capturing reserve goes first. A rejected reserve policy
        // leaves the active child untouched, and promotion is locked out.
        std::optional<SplitTunnelPolicy> previousActive;
        std::optional<SplitTunnelPolicy> previousReserve;
        if (active) previousActive = children_[active->slot]->appliedRoutingRules();
        if (reserve) {
            previousReserve = children_[reserve->slot]->appliedRoutingRules();
            const auto updated = children_[reserve->slot]->applyRoutingRules(policy);
            if (!updated.succeeded()) return updated;
        }
        if (active) {
            const auto updated = children_[active->slot]->applyRoutingRules(policy);
            if (!updated.succeeded()) {
                return !reserve || children_[reserve->slot]->applyRoutingRules(*previousReserve).succeeded()
                    ? updated : VpnAdapterResult{.error = VpnAdapterError::CleanupFailure};
            }
        }
        bool published = !publish;
        try {
            if (publish) published = publish();
        } catch (...) { }
        if (published) return {};
        const bool activeRestored = !active || children_[active->slot]->applyRoutingRules(*previousActive).succeeded();
        const bool reserveRestored = !reserve || children_[reserve->slot]->applyRoutingRules(*previousReserve).succeeded();
        return {.error = activeRestored && reserveRestored ? VpnAdapterError::ConfigurationFailure
                                                           : VpnAdapterError::CleanupFailure};
    } catch (...) { return {.error = VpnAdapterError::ConfigurationFailure}; }
}

bool WindowsXrayRealityRuntimePool::bound(const Instance& instance) const noexcept
{
    if (instance.childHandle == InvalidVpnInstanceHandle || instance.interfaceLuid == 0U) return false;
    const auto candidate = children_[instance.slot]->candidateId(instance.childHandle);
    const auto luid = children_[instance.slot]->interfaceLuid(instance.childHandle);
    return candidate && *candidate == instance.candidateId && luid && *luid == instance.interfaceLuid;
}

VpnInstanceResult WindowsXrayRealityRuntimePool::start(
    const std::string_view candidateId, XrayRealityConfiguration configuration)
{
    return startInternal(candidateId, std::move(configuration), false);
}

VpnInstanceResult WindowsXrayRealityRuntimePool::startStandby(
    const std::string_view candidateId, XrayRealityConfiguration configuration)
{
    return startInternal(candidateId, std::move(configuration), true);
}

VpnInstanceResult WindowsXrayRealityRuntimePool::startWireGuard(
    const std::string_view candidateId, WireGuardConfiguration configuration)
{
    return startInternal(candidateId, std::move(configuration), false);
}

VpnInstanceResult WindowsXrayRealityRuntimePool::startWireGuardStandby(
    const std::string_view candidateId, WireGuardConfiguration configuration)
{
    return startInternal(candidateId, std::move(configuration), true);
}

VpnInstanceResult WindowsXrayRealityRuntimePool::startHysteria2(const std::string_view candidateId,
    Hysteria2Configuration configuration, const bool standby)
{
    return startInternal(candidateId, std::move(configuration), standby);
}

VpnInstanceResult WindowsXrayRealityRuntimePool::startAmneziaWireGuard(const std::string_view candidateId,
    AmneziaWireGuardConfiguration configuration, const bool standby)
{
    return startInternal(candidateId, std::move(configuration), standby);
}

VpnInstanceResult WindowsXrayRealityRuntimePool::startInternal(
    const std::string_view candidateId, WindowsXrayEntry configuration, const bool standby)
{
    std::scoped_lock lock(mutex_);
    if (!supportsStandby()) return {.error = VpnAdapterError::BackendUnavailable};
    if (candidateId.empty()) return {.error = VpnAdapterError::InvalidConfiguration};
    for (const auto& [handle, instance] : instances_) {
        (void)handle;
        if (instance.candidateId == candidateId || (!standby && instance.role == Role::Active)) {
            return {.error = VpnAdapterError::AlreadyActive};
        }
    }
    const std::array<std::size_t, 2U> order = standby
        ? std::array<std::size_t, 2U>{1U, 0U} : std::array<std::size_t, 2U>{0U, 1U};
    bool quarantined = false;
    for (const auto slot : order) {
        if (children_[slot]->retirementQuarantined()) { quarantined = true; continue; }
        const bool owned = std::ranges::any_of(instances_, [slot](const auto& item) {
            return item.second.slot == slot;
        });
        if (owned) continue;
        // The chosen child owns its release worker and waits under the same
        // pre-start budget as native slot readiness. Do not skip that wait.
        VpnInstanceHandle outer = nextHandle_++;
        if (outer == InvalidVpnInstanceHandle) outer = nextHandle_++;
        auto [position, inserted] = instances_.emplace(
            outer, Instance{slot, InvalidVpnInstanceHandle, std::string(candidateId)});
        if (!inserted) return {.error = VpnAdapterError::AlreadyActive};
        VpnInstanceResult started;
        try {
            const auto excludedEndpoint = std::holds_alternative<XrayRealityConfiguration>(configuration)
                ? std::nullopt : children_[1U - slot]->endpointAddress();
            started = children_[slot]->startInternal(
                candidateId, std::move(configuration), standby, excludedEndpoint);
        } catch (...) { started.error = VpnAdapterError::AdapterCreationFailure; }
        auto& instance = position->second;
        instance.childHandle = started.handle;
        instance.interfaceLuid = children_[slot]->interfaceLuid(started.handle).value_or(0U);
        if (started.created() && bound(instance)) {
            instance.role = standby ? Role::Standby : Role::Active;
            return {.handle = outer};
        }
        // A failed start is contained to the chosen single child. Keep its
        // outer identity if any cleanup obligation remains; never touch peer.
        const auto cleaned = children_[slot]->stopAll();
        if (cleaned.succeeded() && !children_[slot]->cleanupDebt()) {
            instances_.erase(position);
            return {.error = started.error == VpnAdapterError::None
                ? VpnAdapterError::AdapterCreationFailure : started.error};
        }
        return {.handle = outer, .error = started.error == VpnAdapterError::RetirementDebt
            ? VpnAdapterError::RetirementDebt : VpnAdapterError::CleanupFailure};
    }
    return {.error = quarantined ? VpnAdapterError::RetirementDebt : VpnAdapterError::AlreadyActive};
}

VpnAdapterResult WindowsXrayRealityRuntimePool::armStandbyReadiness(
    const VpnInstanceHandle handle, const VpnStandbyProbeContext& context) noexcept
{
    try {
        std::scoped_lock lock(mutex_);
        const auto found = instances_.find(handle);
        if (found == instances_.end() ||
            (found->second.role != Role::Standby && found->second.role != Role::Active) ||
            !bound(found->second) || context.selection.candidateId != found->second.candidateId) {
            return {.error = VpnAdapterError::InvalidConfiguration};
        }
        return children_[found->second.slot]->armStandbyReadiness(found->second.childHandle, context);
    } catch (...) { return {.error = VpnAdapterError::ObservationFailure}; }
}

VpnAdapterResult WindowsXrayRealityRuntimePool::promoteStandby(const VpnInstanceHandle handle) noexcept
{
    try {
        std::scoped_lock lock(mutex_);
        const auto found = instances_.find(handle);
        if (found == instances_.end() || found->second.role != Role::Standby || !bound(found->second)) {
            return {.error = VpnAdapterError::InvalidConfiguration};
        }
        for (const auto& [other, instance] : instances_) {
            if (other != handle && instance.role == Role::Active) return {.error = VpnAdapterError::AlreadyActive};
        }
        const auto promoted = children_[found->second.slot]->promoteStandby(found->second.childHandle);
        found->second.role = promoted.succeeded() ? Role::Active : Role::FailedPromotion;
        return promoted;
    } catch (...) { return {.error = VpnAdapterError::NetworkCommitFailure}; }
}

VpnAdapterResult WindowsXrayRealityRuntimePool::suspendActive(const VpnInstanceHandle handle) noexcept
{
    try {
        std::scoped_lock lock(mutex_);
        const auto found = instances_.find(handle);
        if (found == instances_.end() || found->second.role != Role::Active || !bound(found->second)) {
            return {.error = VpnAdapterError::InvalidConfiguration};
        }
        const auto suspended = children_[found->second.slot]->suspendActive(found->second.childHandle);
        if (suspended.succeeded()) found->second.role = Role::Suspended;
        return suspended;
    } catch (...) { return {.error = VpnAdapterError::NetworkCommitFailure}; }
}

VpnAdapterResult WindowsXrayRealityRuntimePool::resumeActive(const VpnInstanceHandle handle) noexcept
{
    try {
        std::scoped_lock lock(mutex_);
        const auto found = instances_.find(handle);
        if (found == instances_.end() ||
            (found->second.role != Role::Suspended && found->second.role != Role::Active) || !bound(found->second)) {
            return {.error = VpnAdapterError::InvalidConfiguration};
        }
        for (const auto& [other, instance] : instances_) {
            if (other != handle && instance.role == Role::Active) return {.error = VpnAdapterError::AlreadyActive};
        }
        const auto resumed = children_[found->second.slot]->resumeActive(found->second.childHandle);
        if (resumed.succeeded()) found->second.role = Role::Active;
        return resumed;
    } catch (...) { return {.error = VpnAdapterError::NetworkCommitFailure}; }
}

VpnAdapterResult WindowsXrayRealityRuntimePool::stopLocked(const VpnInstanceHandle handle) noexcept
{
    const auto found = instances_.find(handle);
    if (found == instances_.end()) return {};
    const auto& instance = found->second;
    if (instance.role != Role::Starting && !bound(instance)) {
        const auto& child = children_[instance.slot];
        // The fixed child's retirement worker may have completed since the
        // last pending Stop. Only clear this exact outer binding after both
        // native ownership and its journal debt have positively disappeared.
        if (!child->candidateId(instance.childHandle) &&
            !child->interfaceLuid(instance.childHandle) && child->instances().empty() &&
            !child->cleanupDebt()) {
            instances_.erase(found);
            return {};
        }
        return {.error = VpnAdapterError::CleanupFailure};
    }
    const auto cleaned = instance.role == Role::Starting
        ? children_[instance.slot]->stopAll()
        : children_[instance.slot]->stop(instance.childHandle);
    if (!cleaned.succeeded()) {
        return {.error = VpnAdapterError::CleanupFailure};
    }
    instances_.erase(found);
    return {};
}

VpnAdapterResult WindowsXrayRealityRuntimePool::stop(const VpnInstanceHandle handle) noexcept
{
    try { std::scoped_lock lock(mutex_); return stopLocked(handle); }
    catch (...) { return {.error = VpnAdapterError::CleanupFailure}; }
}

VpnAdapterResult WindowsXrayRealityRuntimePool::stopAll() noexcept
{
    try {
        std::scoped_lock lock(mutex_);
        bool cleaned = true;
        for (auto iterator = instances_.begin(); iterator != instances_.end();) {
            const auto handle = (iterator++)->first;
            if (!stopLocked(handle).succeeded()) cleaned = false;
        }
        for (std::size_t slot = 0U; slot < children_.size(); ++slot) {
            const bool stillOwned = std::ranges::any_of(instances_, [slot](const auto& item) {
                return item.second.slot == slot;
            });
            if (!stillOwned && !children_[slot]->stopAll().succeeded()) cleaned = false;
        }
        return cleaned ? VpnAdapterResult{} : VpnAdapterResult{.error = VpnAdapterError::CleanupFailure};
    } catch (...) { return {.error = VpnAdapterError::CleanupFailure}; }
}

VpnAdapterResult WindowsXrayRealityRuntimePool::recover() noexcept
{
    if (!stopAll().succeeded()) return {.error = VpnAdapterError::CleanupFailure};
    try {
        std::scoped_lock lock(mutex_);
        for (const auto& child : children_) {
            const auto recovered = child->recover();
            if (!recovered.succeeded()) return recovered;
        }
        return {};
    } catch (...) { return {.error = VpnAdapterError::CleanupFailure}; }
}

VpnAdapterResult WindowsXrayRealityRuntimePool::releaseProtection() noexcept
{
    try {
        std::scoped_lock lock(mutex_);
        if (!instances_.empty()) return {.error = VpnAdapterError::CleanupFailure};
        for (const auto& child : children_) {
            if (!child->releaseProtection().succeeded()) return {.error = VpnAdapterError::CleanupFailure};
        }
        return {}; // The common route owner alone may release shared WFP.
    } catch (...) { return {.error = VpnAdapterError::CleanupFailure}; }
}

std::vector<VpnInstanceDescriptor> WindowsXrayRealityRuntimePool::instances() const
{
    std::scoped_lock lock(mutex_);
    std::vector<VpnInstanceDescriptor> result;
    for (const auto& [handle, instance] : instances_) {
        result.push_back({handle, instance.candidateId, instance.interfaceLuid});
    }
    return result;
}

std::optional<std::string> WindowsXrayRealityRuntimePool::candidateId(const VpnInstanceHandle handle) const noexcept
{
    try {
        std::scoped_lock lock(mutex_);
        const auto found = instances_.find(handle);
        return found != instances_.end() && bound(found->second)
            ? std::optional<std::string>{found->second.candidateId} : std::nullopt;
    } catch (...) { return std::nullopt; }
}

std::optional<std::uint64_t> WindowsXrayRealityRuntimePool::interfaceLuid(const VpnInstanceHandle handle) const noexcept
{
    try {
        std::scoped_lock lock(mutex_);
        const auto found = instances_.find(handle);
        return found != instances_.end() && bound(found->second)
            ? std::optional<std::uint64_t>{found->second.interfaceLuid} : std::nullopt;
    } catch (...) { return std::nullopt; }
}

VpnAdapterHealth WindowsXrayRealityRuntimePool::health(const VpnInstanceHandle handle) noexcept
{
    try {
        std::scoped_lock lock(mutex_);
        const auto found = instances_.find(handle);
        return found != instances_.end() && bound(found->second)
            ? children_[found->second.slot]->health(found->second.childHandle)
            : VpnAdapterHealth{.hardFailure = true};
    } catch (...) { return {.hardFailure = true}; }
}

} // namespace devour::agent

#endif
