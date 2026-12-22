#include "agent/linux/LinuxAmneziaWireGuardRuntime.h"
#include "agent/linux/LinuxConnectProtection.h"

#include "agent/linux/LinuxProfileIdentifier.h"

#include <algorithm>
#include <cstdio>
#include <ranges>
#include <stdexcept>
#include <utility>

namespace devour::agent {
namespace {

[[nodiscard]] bool deviceMatches(
    const LinuxWireGuardNetworkPlan& expected,
    const LinuxWireGuardDeviceSnapshot& observed) noexcept
{
    return observed.interfaceName == expected.interfaceName &&
        observed.firewallMark == expected.firewallMark &&
        observed.listenPort == expected.listenPort &&
        observed.peerPublicKey == expected.peerPublicKey &&
        observed.endpoint == expected.endpoint &&
        observed.allowedNetworks == expected.routes;
}

} // namespace

LinuxAmneziaWireGuardRuntime::LinuxAmneziaWireGuardRuntime(
    std::shared_ptr<ILinuxAmneziaWireGuardDeviceApi> device,
    std::shared_ptr<ILinuxNftablesLeakGuardApi> leakGuard,
    std::shared_ptr<ILinuxNetworkConfigurationApi> network,
    std::shared_ptr<ILinuxWireGuardRuntimeJournal> journal)
    : device_(std::move(device))
    , leakGuard_(std::move(leakGuard))
    , network_(std::move(network))
    , journal_(std::move(journal))
{
    if (!device_ || !leakGuard_ || !network_ || !journal_) {
        throw std::invalid_argument(
            "Linux AmneziaWG runtime requires every dependency");
    }
    static_cast<void>(reloadRecoveryJournalUnlocked());
}

bool LinuxAmneziaWireGuardRuntime::reloadRecoveryJournal() noexcept
{
    std::scoped_lock lock(mutex_);
    return reloadRecoveryJournalUnlocked();
}

bool LinuxAmneziaWireGuardRuntime::reloadRecoveryJournalUnlocked() noexcept
{
    journalHealthy_ = false;
    auto records = readLinuxWireGuardRecoveryJournal(*journal_, LinuxAmneziaWireGuardInterfaceName);
    if (!records) return false;
    try {
        auto pending = legs_;
        for (auto& record : *records) {
            const auto existing = std::ranges::find_if(pending, [&](const Leg& leg) {
                return leg.record.plan.interfaceName == record.plan.interfaceName;
            });
            if (existing != pending.end()) {
                if (existing->record.sessionId != record.sessionId ||
                    existing->record.plan != record.plan) return false;
            } else if (std::ranges::find(retainedGuards_, record) == retainedGuards_.end()) {
                pending.push_back({.record = std::move(record), .recovered = true});
            }
        }
        legs_ = std::move(pending);
        journalHealthy_ = true;
        return true;
    } catch (...) {
        return false;
    }
}

bool LinuxAmneziaWireGuardRuntime::prepare(
    std::string sessionId,
    const AmneziaWireGuardConfiguration& configuration,
    std::string interfaceName,
    const std::uint32_t firewallMark,
    const std::uint32_t routingTable)
{
    std::scoped_lock lock(mutex_);
    auto plan = makeLinuxWireGuardNetworkPlan(
        configuration.wireGuard, std::move(interfaceName), firewallMark,
        routingTable);
    if (!journalHealthy_ || !isCanonicalLinuxProfileIdentifier(sessionId) || !plan ||
        plan->interfaceName != LinuxAmneziaWireGuardInterfaceName ||
        plan->firewallMark != LinuxAmneziaWireGuardFirewallMark ||
        plan->routingTable != LinuxAmneziaWireGuardRoutingTable ||
        legs_.size() >= 1U ||
        std::ranges::any_of(legs_, [&](const Leg& leg) {
            return leg.recovered || leg.cleanupRequired ||
                leg.record.sessionId == sessionId ||
                leg.record.plan.interfaceName == plan->interfaceName;
        })) {
        return false;
    }

    plan->killSwitchRequested = LinuxConnectProtection::requested();
    LinuxWireGuardRuntimeJournalRecord prepared{
        .sessionId = std::move(sessionId),
        .phase = LinuxWireGuardRuntimePhase::Prepared,
        .plan = std::move(*plan),
    };
    try {
        if (journal_->save(prepared) !=
            LinuxWireGuardRuntimeJournalError::None) {
            return false;
        }
    } catch (...) {
        return false;
    }
    const std::string preparedName = prepared.plan.interfaceName;
    try {
        legs_.push_back({.record = std::move(prepared)});
        ++mutationGeneration_;
    } catch (...) {
        try {
            if (journal_->clear(preparedName) !=
                LinuxWireGuardRuntimeJournalError::None) {
                journalHealthy_ = false;
            }
        } catch (...) {
            journalHealthy_ = false;
        }
        return false;
    }

    const std::string name = legs_.back().record.plan.interfaceName;
    Leg& leg = legs_.back();
    leg.readiness = LinuxReadinessAdmission::current();
    const bool guarded = leg.record.plan.killSwitchRequested;
    // Start the peer even when its profile disables persistent keepalive.
    leg.bootstrapKeepalive = !guarded && configuration.wireGuard.peer.persistentKeepaliveSeconds == 0U;
    const auto fail = [&]() {
        const bool cleaned = cleanup(leg);
        if (cleaned) {
            legs_.erase(std::ranges::find_if(
                legs_, [&](const Leg& candidate) {
                    return candidate.record.plan.interfaceName == name;
                }));
        } else {
            leg.cleanupRequired = true;
        }
        return false;
    };
    try {
        if ((leg.record.plan.killSwitchRequested && !leakGuard_->install(leg.record.plan)) ||
            !persistPhase(leg, LinuxWireGuardRuntimePhase::GuardInstalled) ||
            !device_->createInterface(name) ||
            !persistPhase(leg, LinuxWireGuardRuntimePhase::InterfaceCreated) ||
            !device_->applyConfiguration(
                name, firewallMark, leg.record.plan.endpoint,
                configuration) ||
            !persistPhase(leg, LinuxWireGuardRuntimePhase::DeviceConfigured)) {
            return fail();
        }
        if (guarded) {
            if (!network_->apply(leg.record.plan)) return fail();
            leg.networkAdmitted = true;
            if (!persistPhase(leg, LinuxWireGuardRuntimePhase::NetworkConfigured)) return fail();
        } else if ((leg.bootstrapKeepalive &&
                    !device_->setPeerKeepalive(name, leg.record.plan.peerPublicKey, 5U)) ||
                   !network_->prepareLink(leg.record.plan)) {
            return fail();
        }
        if (!topologyExact(leg, true) ||
            !persistPhase(leg, LinuxWireGuardRuntimePhase::Verified)) {
            return fail();
        }
        return true;
    } catch (...) {
        return fail();
    }
}

bool LinuxAmneziaWireGuardRuntime::commit(
    const std::string& interfaceName)
{
    std::scoped_lock lock(mutex_);
    Leg* leg = findLeg(interfaceName);
    if (!journalHealthy_ || leg == nullptr || leg->recovered ||
        (leg->record.phase != LinuxWireGuardRuntimePhase::Verified &&
         leg->record.phase != LinuxWireGuardRuntimePhase::Committed) ||
        !topologyExact(*leg)) {
        return false;
    }
    return leg->record.phase == LinuxWireGuardRuntimePhase::Committed ||
        persistPhase(*leg, LinuxWireGuardRuntimePhase::Committed);
}

bool LinuxAmneziaWireGuardRuntime::abandon(
    const std::string& interfaceName)
{
    std::scoped_lock lock(mutex_);
    Leg* leg = findLeg(interfaceName);
    if (leg == nullptr ||
        leg->record.phase == LinuxWireGuardRuntimePhase::Committed) {
        return false;
    }
    if (!cleanup(*leg)) {
        return false;
    }
    legs_.erase(std::ranges::find_if(
        legs_, [&](const Leg& candidate) {
            return candidate.record.plan.interfaceName == interfaceName;
        }));
    return true;
}

bool LinuxAmneziaWireGuardRuntime::disconnect(
    const std::string& interfaceName)
{
    std::scoped_lock lock(mutex_);
    Leg* leg = findLeg(interfaceName);
    if (leg == nullptr || !cleanup(*leg)) {
        return false;
    }
    legs_.erase(std::ranges::find_if(
        legs_, [&](const Leg& candidate) {
            return candidate.record.plan.interfaceName == interfaceName;
        }));
    return true;
}

std::optional<LinuxJournalUnderlay> LinuxAmneziaWireGuardRuntime::trafficJournalUnderlay() const noexcept
{
    std::scoped_lock lock(mutex_);
    if (!journalHealthy_ || legs_.size() != 1U) return std::nullopt;
    const auto& leg = legs_.front();
    if (leg.recovered || leg.cleanupRequired || leg.record.phase != LinuxWireGuardRuntimePhase::Committed)
        return std::nullopt;
    const auto& plan = leg.record.plan;
    return LinuxJournalUnderlay{.endpoint = plan.endpoint, .mark = plan.firewallMark};
}

LinuxWireGuardNativeHealth LinuxAmneziaWireGuardRuntime::health(
    const std::string& interfaceName,
    const std::int64_t nowUnixSeconds,
    const std::chrono::seconds maximumHandshakeAge) noexcept
{
    try {
        std::unique_lock lock(mutex_);
        Leg* leg = findLeg(interfaceName);
        if (!journalHealthy_ || leg == nullptr || leg->recovered || leg->cleanupRequired ||
            leg->record.phase != LinuxWireGuardRuntimePhase::Committed) {
            return {.hardFailure = true};
        }
        const auto record = leg->record;
        const auto boundListenPort = leg->boundListenPort;
        const auto generation = mutationGeneration_;
        const bool networkAdmitted = leg->networkAdmitted;
        lock.unlock();
        const auto device = device_->observe(interfaceName);
        const bool networkExact = !networkAdmitted || network_->observe(record.plan);
        const bool guardExact = !record.plan.killSwitchRequested || leakGuard_->observe(record.plan);
        auto expectedDevice = record.plan;
        if (expectedDevice.listenPort == 0U) {
            expectedDevice.listenPort = boundListenPort;
        }
        auto result = evaluateLinuxWireGuardNativeHealth(
            expectedDevice, device, networkExact, guardExact, nowUnixSeconds,
            maximumHandshakeAge);
        if (record.plan.listenPort == 0U && boundListenPort == 0U) {
            result.deviceExact = false;
            result.ready = false;
            result.hardFailure = true;
        }
        lock.lock();
        leg = findLeg(interfaceName);
        if (generation != mutationGeneration_ || !journalHealthy_ || leg == nullptr ||
            leg->recovered || leg->cleanupRequired || leg->record != record ||
            leg->boundListenPort != boundListenPort) {
            return {.hardFailure = true};
        }
        if (result.ready && !LinuxReadinessAdmission::publish(leg->readiness, [&] {
            if (leg->networkAdmitted) return true;
            if (leg->bootstrapKeepalive &&
                !device_->setPeerKeepalive(interfaceName, record.plan.peerPublicKey, 0U)) return false;
            leg->bootstrapKeepalive = false;
            leg->networkAdmitted = network_->apply(record.plan);
            return leg->networkAdmitted;
        })) {
            return {.hardFailure = true};
        }
        return result;
    } catch (...) {
        return {.hardFailure = true};
    }
}

bool LinuxAmneziaWireGuardRuntime::journalHealthy() const noexcept
{
    std::scoped_lock lock(mutex_);
    return journalHealthy_;
}

bool LinuxAmneziaWireGuardRuntime::recoveryRequired() const noexcept
{
    std::scoped_lock lock(mutex_);
    return std::ranges::any_of(legs_, [](const Leg& leg) {
        return leg.recovered || leg.cleanupRequired;
    });
}

std::vector<std::string>
LinuxAmneziaWireGuardRuntime::pendingInterfaces() const
{
    std::scoped_lock lock(mutex_);
    std::vector<std::string> names;
    names.reserve(legs_.size());
    std::ranges::transform(
        legs_, std::back_inserter(names), [](const Leg& leg) {
            return leg.record.plan.interfaceName;
        });
    return names;
}

LinuxAmneziaWireGuardRuntime::Leg*
LinuxAmneziaWireGuardRuntime::findLeg(
    const std::string& interfaceName) noexcept
{
    const auto found = std::ranges::find_if(
        legs_, [&](const Leg& leg) {
            return leg.record.plan.interfaceName == interfaceName;
        });
    return found == legs_.end() ? nullptr : &*found;
}

const LinuxAmneziaWireGuardRuntime::Leg*
LinuxAmneziaWireGuardRuntime::findLeg(
    const std::string& interfaceName) const noexcept
{
    const auto found = std::ranges::find_if(
        legs_, [&](const Leg& leg) {
            return leg.record.plan.interfaceName == interfaceName;
        });
    return found == legs_.end() ? nullptr : &*found;
}

bool LinuxAmneziaWireGuardRuntime::persistPhase(
    Leg& leg, const LinuxWireGuardRuntimePhase phase) noexcept
{
    try {
        LinuxWireGuardRuntimeJournalRecord next = leg.record;
        next.phase = phase;
        if (journal_->save(next) !=
            LinuxWireGuardRuntimeJournalError::None) {
            return false;
        }
        leg.record = std::move(next);
        return true;
    } catch (...) {
        return false;
    }
}

bool LinuxAmneziaWireGuardRuntime::topologyExact(
    Leg& leg, const bool bindListenPort) noexcept
{
    try {
        const auto observed = device_->observe(
            leg.record.plan.interfaceName);
        const auto& requested = leg.record.plan;
        const bool dynamicPort = requested.listenPort == 0U;
        const bool binding = bindListenPort && dynamicPort &&
            leg.boundListenPort == 0U && !leg.recovered &&
            !leg.cleanupRequired &&
            (leg.record.phase == LinuxWireGuardRuntimePhase::NetworkConfigured ||
             leg.record.phase == LinuxWireGuardRuntimePhase::DeviceConfigured);
        auto expectedDevice = requested;
        if (dynamicPort) {
            expectedDevice.listenPort = binding && observed
                ? observed->listenPort : leg.boundListenPort;
        }
        if (!observed || (dynamicPort && expectedDevice.listenPort == 0U) ||
            !deviceMatches(expectedDevice, *observed)) {
            std::fprintf(stderr,
                "Devour Linux AmneziaWG topology device refused: "
                "observed=%d name=%d mark=%d requested_zero=%d bound=%d "
                "listen_nonzero=%d listen=%d peer=%d endpoint=%d routes=%d\n",
                observed.has_value() ? 1 : 0,
                observed && observed->interfaceName == requested.interfaceName ? 1 : 0,
                observed && observed->firewallMark == requested.firewallMark ? 1 : 0,
                dynamicPort ? 1 : 0, leg.boundListenPort != 0U ? 1 : 0,
                observed && observed->listenPort != 0U ? 1 : 0,
                observed && observed->listenPort == expectedDevice.listenPort ? 1 : 0,
                observed && observed->peerPublicKey == requested.peerPublicKey ? 1 : 0,
                observed && observed->endpoint == requested.endpoint ? 1 : 0,
                observed && observed->allowedNetworks == requested.routes ? 1 : 0);
            return false;
        }
        const bool networkExact = !leg.networkAdmitted || network_->observe(requested);
        const bool guardExact = !requested.killSwitchRequested || (networkExact && leakGuard_->observe(requested));
        if (!networkExact || !guardExact) {
            std::fprintf(stderr,
                "Devour Linux AmneziaWG topology network refused: "
                "network=%d guard_checked=%d guard=%d\n",
                networkExact ? 1 : 0, networkExact ? 1 : 0,
                guardExact ? 1 : 0);
            return false;
        }
        if (binding) {
            leg.boundListenPort = observed->listenPort;
            std::fprintf(stderr,
                "Devour Linux AmneziaWG dynamic listen port bound: "
                "requested_zero=1 observed_nonzero=1\n");
        }
        return true;
    } catch (...) {
        return false;
    }
}

bool LinuxAmneziaWireGuardRuntime::cleanup(Leg& leg) noexcept
{
    ++mutationGeneration_;
    leg.cleanupRequired = true;
    const bool mayRepairGuard = LinuxConnectProtection::requested();
    bool protectedOutput = !leg.record.plan.killSwitchRequested;
    try {
        protectedOutput = protectedOutput || leakGuard_->observe(leg.record.plan) ||
            (mayRepairGuard && leakGuard_->repair(leg.record.plan));
    } catch (...) {
    }
    if (!protectedOutput && !leg.recovered && mayRepairGuard) {
        // Stop authenticated transport without withdrawing the blackholed
        // interface/routes when native protection itself cannot be restored.
        bool configurationCleared = false;
        try {
            configurationCleared = device_->clearConfiguration(leg.record.plan.interfaceName);
        } catch (...) {
        }
        std::fprintf(stderr, "Devour Linux AmneziaWG guard repair failed: active_cleanup_pending configuration_cleared=%d\n",
            configurationCleared ? 1 : 0);
        return false;
    }
    if (!protectedOutput && mayRepairGuard)
        std::fprintf(stderr, "Devour Linux AmneziaWG guard repair failed: retiring recovered native state\n");
    bool succeeded = true;
    try {
        succeeded = device_->clearConfiguration(
            leg.record.plan.interfaceName) && succeeded;
    } catch (...) {
        succeeded = false;
    }
    try {
        succeeded = network_->remove(leg.record.plan) && succeeded;
    } catch (...) {
        succeeded = false;
    }
    try {
        succeeded = device_->removeInterface(
            leg.record.plan.interfaceName) && succeeded;
    } catch (...) {
        succeeded = false;
    }
    if (!succeeded) {
        return false;
    }
    try {
        if (!leg.record.plan.killSwitchRequested) {
            return journal_->clear(leg.record.plan.interfaceName) == LinuxWireGuardRuntimeJournalError::None;
        }
        auto retained = leg.record;
        retained.phase = LinuxWireGuardRuntimePhase::ProtectedIdle;
        if (journal_->save(retained) != LinuxWireGuardRuntimeJournalError::None) {
            return false;
        }
        std::erase_if(retainedGuards_, [&](const auto& value) {
            return value.plan.interfaceName == retained.plan.interfaceName;
        });
        retainedGuards_.push_back(std::move(retained));
        return true;
    } catch (...) {
        return false;
    }
}

bool LinuxAmneziaWireGuardRuntime::releaseProtection() noexcept
{
    try {
        std::scoped_lock lock(mutex_);
        if (!reloadRecoveryJournalUnlocked() || !legs_.empty()) {
            return false;
        }
        for (auto iterator = retainedGuards_.begin(); iterator != retainedGuards_.end();) {
            if (!leakGuard_->remove(iterator->plan) ||
                journal_->clear(iterator->plan.interfaceName) !=
                    LinuxWireGuardRuntimeJournalError::None) {
                return false;
            }
            iterator = retainedGuards_.erase(iterator);
        }
        return true;
    } catch (...) {
        return false;
    }
}

} // namespace devour::agent
