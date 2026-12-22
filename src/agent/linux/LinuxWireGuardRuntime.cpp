#include "agent/linux/LinuxWireGuardRuntime.h"
#include "agent/linux/LinuxConnectProtection.h"

#include "agent/linux/LinuxProfileIdentifier.h"

#include <algorithm>
#include <cstdio>
#include <ranges>
#include <stdexcept>
#include <utility>

namespace devour::agent {
namespace {

[[nodiscard]] bool knownFamily(
    const WireGuardAddressFamily family) noexcept
{
    return family == WireGuardAddressFamily::Ipv4 ||
        family == WireGuardAddressFamily::Ipv6;
}

[[nodiscard]] std::size_t familyBytes(
    const WireGuardAddressFamily family) noexcept
{
    return family == WireGuardAddressFamily::Ipv4 ? 4U : 16U;
}

[[nodiscard]] std::uint8_t maximumPrefix(
    const WireGuardAddressFamily family) noexcept
{
    return family == WireGuardAddressFamily::Ipv4 ? 32U : 128U;
}

[[nodiscard]] bool canonicalAddressStorage(
    const WireGuardIpAddress& value) noexcept
{
    if (!knownFamily(value.family)) {
        return false;
    }
    return std::ranges::all_of(
        std::span(value.bytes).subspan(familyBytes(value.family)),
        [](const std::uint8_t byte) { return byte == 0U; });
}

[[nodiscard]] bool validAddressPrefix(
    const WireGuardIpPrefix& value) noexcept
{
    return canonicalAddressStorage(value.address) &&
        value.prefixLength <= maximumPrefix(value.address.family) &&
        isValidWireGuardUnicastAddress(value.address);
}

[[nodiscard]] bool canonicalRoute(
    const WireGuardIpPrefix& value) noexcept
{
    if (!canonicalAddressStorage(value.address) ||
        value.prefixLength > maximumPrefix(value.address.family)) {
        return false;
    }
    const std::size_t count = familyBytes(value.address.family);
    const std::size_t whole = value.prefixLength / 8U;
    const std::uint8_t remaining = value.prefixLength % 8U;
    if (remaining != 0U) {
        const std::uint8_t hostMask = static_cast<std::uint8_t>(
            (1U << (8U - remaining)) - 1U);
        if ((value.address.bytes[whole] & hostMask) != 0U) {
            return false;
        }
    }
    const std::size_t firstHostByte =
        whole + (remaining == 0U ? 0U : 1U);
    return std::ranges::all_of(
        std::span(value.address.bytes).subspan(
            firstHostByte, count - firstHostByte),
        [](const std::uint8_t byte) { return byte == 0U; });
}

template <typename Value>
[[nodiscard]] bool hasDuplicates(
    const std::vector<Value>& values) noexcept
{
    for (std::size_t first = 0U; first < values.size(); ++first) {
        for (std::size_t second = first + 1U;
             second < values.size(); ++second) {
            if (values[first] == values[second]) {
                return true;
            }
        }
    }
    return false;
}

[[nodiscard]] bool nonzeroKey(
    const std::array<std::uint8_t, WireGuardKeyBytes>& key) noexcept
{
    return std::ranges::any_of(
        key, [](const std::uint8_t byte) { return byte != 0U; });
}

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

[[nodiscard]] bool validPhase(
    const LinuxWireGuardRuntimePhase phase) noexcept
{
    return phase >= LinuxWireGuardRuntimePhase::Prepared &&
        phase <= LinuxWireGuardRuntimePhase::ProtectedIdle;
}

} // namespace

bool isCanonicalLinuxWireGuardInterfaceName(
    const std::string_view value) noexcept
{
    const std::string_view suffix = value.size() >= 4U
        ? value.substr(4U)
        : std::string_view{};
    return value.starts_with("rbwg") && suffix.size() >= 1U &&
        suffix.size() <= 2U &&
        (suffix.size() == 1U || suffix.front() != '0') &&
        std::ranges::all_of(suffix, [](const char character) {
            return character >= '0' && character <= '9';
        });
}

bool isCanonicalLinuxManagedTunnelInterfaceName(
    const std::string_view value) noexcept
{
    return isCanonicalLinuxWireGuardInterfaceName(value) ||
        value == "rbaw0" || value == "rbxr0" || value == "rbov0";
}

bool isValidLinuxWireGuardNetworkPlan(
    const LinuxWireGuardNetworkPlan& plan) noexcept
{
    return isCanonicalLinuxManagedTunnelInterfaceName(plan.interfaceName) &&
        plan.firewallMark != 0U && plan.routingTable >= 256U &&
        plan.mtu >= 576U && plan.mtu <= 9000U &&
        nonzeroKey(plan.peerPublicKey) && plan.endpoint.port != 0U &&
        canonicalAddressStorage(plan.endpoint.address) &&
        isValidWireGuardEndpointAddress(plan.endpoint.address) &&
        plan.configureInterfaceAddresses ==
            !plan.interfaceAddresses.empty() &&
        plan.interfaceAddresses.size() <=
            MaximumWireGuardInterfaceAddresses &&
        plan.dnsServers.size() <= MaximumWireGuardDnsServers &&
        !plan.routes.empty() &&
        plan.routes.size() <= MaximumWireGuardAllowedNetworks &&
        std::ranges::all_of(
            plan.interfaceAddresses, validAddressPrefix) &&
        std::ranges::all_of(
            plan.dnsServers, [](const WireGuardIpAddress& address) {
                return canonicalAddressStorage(address) &&
                    isValidWireGuardUnicastAddress(address);
            }) &&
        std::ranges::all_of(plan.routes, canonicalRoute) &&
        !hasDuplicates(plan.interfaceAddresses) &&
        !hasDuplicates(plan.dnsServers) && !hasDuplicates(plan.routes);
}

std::optional<LinuxWireGuardNetworkPlan>
makeLinuxWireGuardNetworkPlan(
    const WireGuardConfiguration& configuration,
    std::string interfaceName,
    const std::uint32_t firewallMark,
    const std::uint32_t routingTable) noexcept
{
    try {
        if (!isCanonicalLinuxManagedTunnelInterfaceName(interfaceName)) {
            return std::nullopt;
        }
        LinuxWireGuardNetworkPlan plan{
            .interfaceName = std::move(interfaceName),
            .firewallMark = firewallMark,
            .routingTable = routingTable,
            .listenPort =
                configuration.interfaceConfiguration.listenPort,
            .mtu = configuration.interfaceConfiguration.mtu,
            .peerPublicKey = configuration.peer.publicKey,
            .endpoint = configuration.peer.endpoint,
            .configureInterfaceAddresses = true,
            .interfaceAddresses =
                configuration.interfaceConfiguration.addresses,
            .dnsServers =
                configuration.interfaceConfiguration.dnsServers,
            .routes = configuration.peer.allowedNetworks,
        };
        if (!isValidLinuxWireGuardNetworkPlan(plan)) {
            return std::nullopt;
        }
        return plan;
    } catch (...) {
        return std::nullopt;
    }
}

bool isValidLinuxWireGuardRuntimeJournalRecord(
    const LinuxWireGuardRuntimeJournalRecord& record) noexcept
{
    return isCanonicalLinuxProfileIdentifier(record.sessionId) &&
        validPhase(record.phase) &&
        (record.phase != LinuxWireGuardRuntimePhase::ProtectedIdle || record.plan.killSwitchRequested) &&
        isValidLinuxWireGuardNetworkPlan(record.plan);
}

LinuxWireGuardNativeHealth evaluateLinuxWireGuardNativeHealth(
    const LinuxWireGuardNetworkPlan& expected,
    const std::optional<LinuxWireGuardDeviceSnapshot>& device,
    const bool networkExact,
    const bool leakGuardExact,
    const std::int64_t nowUnixSeconds,
    const std::chrono::seconds maximumHandshakeAge) noexcept
{
    LinuxWireGuardNativeHealth health{
        .networkExact = networkExact,
        .leakGuardExact = leakGuardExact,
    };
    if (!isValidLinuxWireGuardNetworkPlan(expected) ||
        nowUnixSeconds <= 0 ||
        maximumHandshakeAge <= std::chrono::seconds::zero() ||
        maximumHandshakeAge > std::chrono::minutes(5) ||
        !device.has_value()) {
        health.hardFailure = true;
        return health;
    }
    health.deviceExact = deviceMatches(expected, *device);
    health.receiveBytes = device->receiveBytes;
    health.transmitBytes = device->transmitBytes;
    const bool futureHandshake =
        device->latestHandshakeUnixSeconds > nowUnixSeconds + 5;
    if (device->latestHandshakeUnixSeconds > 0 && !futureHandshake) {
        health.handshakeFresh =
            nowUnixSeconds - device->latestHandshakeUnixSeconds <=
            maximumHandshakeAge.count();
    }
    health.hardFailure = !health.deviceExact || !networkExact ||
        !leakGuardExact || futureHandshake;
    health.ready = !health.hardFailure && health.handshakeFresh;
    return health;
}

std::optional<std::vector<LinuxWireGuardRuntimeJournalRecord>>
readLinuxWireGuardRecoveryJournal(ILinuxWireGuardRuntimeJournal& journal,
    const std::string_view requiredInterface) noexcept
{
    try {
        auto loaded = journal.load();
        if (loaded.error == LinuxWireGuardRuntimeJournalError::NotFound) {
            return std::vector<LinuxWireGuardRuntimeJournalRecord>{};
        }
        if (!loaded.loaded() || loaded.records.size() > MaximumWireGuardTunnelLegs) {
            return std::nullopt;
        }
        for (auto record = loaded.records.cbegin(); record != loaded.records.cend(); ++record) {
            if (!isValidLinuxWireGuardRuntimeJournalRecord(*record) ||
                (!requiredInterface.empty() && record->plan.interfaceName != requiredInterface) ||
                std::any_of(loaded.records.cbegin(), record, [&](const auto& earlier) {
                    return earlier.plan.interfaceName == record->plan.interfaceName ||
                        earlier.sessionId == record->sessionId;
                })) {
                return std::nullopt;
            }
        }
        return std::move(loaded.records);
    } catch (...) {
        return std::nullopt;
    }
}

LinuxWireGuardRuntime::LinuxWireGuardRuntime(
    std::shared_ptr<ILinuxWireGuardNetlinkApi> netlink,
    std::shared_ptr<ILinuxNftablesLeakGuardApi> leakGuard,
    std::shared_ptr<ILinuxNetworkConfigurationApi> network,
    std::shared_ptr<ILinuxWireGuardRuntimeJournal> journal)
    : netlink_(std::move(netlink))
    , leakGuard_(std::move(leakGuard))
    , network_(std::move(network))
    , journal_(std::move(journal))
{
    if (!netlink_ || !leakGuard_ || !network_ || !journal_) {
        throw std::invalid_argument(
            "Linux WireGuard runtime requires every dependency");
    }
    static_cast<void>(reloadRecoveryJournalUnlocked());
}

bool LinuxWireGuardRuntime::reloadRecoveryJournal() noexcept
{
    std::scoped_lock lock(mutex_);
    return reloadRecoveryJournalUnlocked();
}

bool LinuxWireGuardRuntime::reloadRecoveryJournalUnlocked() noexcept
{
    journalHealthy_ = false;
    auto records = readLinuxWireGuardRecoveryJournal(*journal_);
    if (!records) return false;
    try {
        // Preserve live cleanup metadata and same-process proof of native
        // absence for retained guards. Add any newly readable predecessor legs.
        auto pending = legs_;
        for (auto& record : *records) {
            const auto existing = std::ranges::find_if(pending, [&](const Leg& leg) {
                return leg.record.plan.interfaceName == record.plan.interfaceName ||
                    leg.record.sessionId == record.sessionId;
            });
            if (existing != pending.end()) {
                if (existing->record.sessionId != record.sessionId ||
                    existing->record.plan != record.plan) return false;
            } else if (std::ranges::find(retainedGuards_, record) == retainedGuards_.end()) {
                pending.push_back({.record = std::move(record), .recovered = true});
            }
        }
        if (pending.size() > MaximumWireGuardTunnelLegs) return false;
        legs_ = std::move(pending);
        journalHealthy_ = true;
        return true;
    } catch (...) {
        return false;
    }
}

bool LinuxWireGuardRuntime::prepare(
    std::string sessionId,
    const WireGuardConfiguration& configuration,
    std::string interfaceName,
    const std::uint32_t firewallMark,
    const std::uint32_t routingTable)
{
    std::scoped_lock lock(mutex_);
    auto plan = makeLinuxWireGuardNetworkPlan(
        configuration, std::move(interfaceName), firewallMark,
        routingTable);
    if (!journalHealthy_ || !isCanonicalLinuxProfileIdentifier(sessionId) || !plan ||
        legs_.size() >= MaximumWireGuardTunnelLegs ||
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
    // Kick a handshake through the owned link without routing host traffic
    // through it. Restore the profile's disabled keepalive after the proof.
    leg.bootstrapKeepalive = !guarded && configuration.peer.persistentKeepaliveSeconds == 0U;
    const auto fail = [&](const char* step) {
        std::fprintf(
            stderr,
            "Devour Linux WireGuard preparation failed: step=%s\n",
            step);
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
        if (leg.record.plan.killSwitchRequested && !leakGuard_->install(leg.record.plan)) {
            return fail("guard_install");
        }
        if (!persistPhase(
                leg, LinuxWireGuardRuntimePhase::GuardInstalled)) {
            return fail("guard_journal");
        }
        if (!netlink_->createInterface(name)) {
            return fail("interface_create");
        }
        if (!persistPhase(
                leg, LinuxWireGuardRuntimePhase::InterfaceCreated)) {
            return fail("interface_journal");
        }
        if (!netlink_->applyConfiguration(
                name, firewallMark, configuration)) {
            return fail("device_configure");
        }
        if (!persistPhase(
                leg, LinuxWireGuardRuntimePhase::DeviceConfigured)) {
            return fail("device_journal");
        }
        if (guarded) {
            if (!network_->apply(leg.record.plan)) return fail("network_apply");
            leg.networkAdmitted = true;
            if (!persistPhase(leg, LinuxWireGuardRuntimePhase::NetworkConfigured)) {
                return fail("network_journal");
            }
        } else if ((leg.bootstrapKeepalive &&
                    !netlink_->setPeerKeepalive(name, leg.record.plan.peerPublicKey, 5U)) ||
                   !network_->prepareLink(leg.record.plan)) {
            return fail("link_bootstrap");
        }
        if (!topologyExact(leg, true)) {
            return fail("topology_verify");
        }
        if (!persistPhase(leg, LinuxWireGuardRuntimePhase::Verified)) {
            return fail("verified_journal");
        }
        return true;
    } catch (...) {
        return fail("exception");
    }
}

bool LinuxWireGuardRuntime::commit(const std::string& interfaceName)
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

bool LinuxWireGuardRuntime::abandon(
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

bool LinuxWireGuardRuntime::disconnect(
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

std::optional<LinuxJournalUnderlay> LinuxWireGuardRuntime::trafficJournalUnderlay() const noexcept
{
    std::scoped_lock lock(mutex_);
    if (!journalHealthy_ || legs_.size() != 1U) return std::nullopt;
    const auto& leg = legs_.front();
    if (leg.recovered || leg.cleanupRequired || leg.record.phase != LinuxWireGuardRuntimePhase::Committed)
        return std::nullopt;
    const auto& plan = leg.record.plan;
    return LinuxJournalUnderlay{.endpoint = plan.endpoint, .mark = plan.firewallMark};
}

LinuxWireGuardNativeHealth LinuxWireGuardRuntime::health(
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
        // DNS and other native observations must not prevent deadline cleanup.
        // The copied journal record contains no credentials and outlives the leg.
        lock.unlock();
        const auto device = netlink_->observe(interfaceName);
        const bool networkExact = !networkAdmitted || network_->observe(record.plan);
        const bool guardExact = !record.plan.killSwitchRequested || leakGuard_->observe(record.plan);
        auto expectedDevice = record.plan;
        if (expectedDevice.listenPort == 0U) {
            expectedDevice.listenPort = boundListenPort;
        }
        auto result = evaluateLinuxWireGuardNativeHealth(
            expectedDevice, device, networkExact, guardExact,
            nowUnixSeconds, maximumHandshakeAge);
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
                !netlink_->setPeerKeepalive(interfaceName, record.plan.peerPublicKey, 0U)) return false;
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

bool LinuxWireGuardRuntime::journalHealthy() const noexcept
{
    std::scoped_lock lock(mutex_);
    return journalHealthy_;
}

bool LinuxWireGuardRuntime::recoveryRequired() const noexcept
{
    std::scoped_lock lock(mutex_);
    return std::ranges::any_of(
        legs_, [](const Leg& leg) {
            return leg.recovered || leg.cleanupRequired;
        });
}

std::vector<std::string> LinuxWireGuardRuntime::pendingInterfaces() const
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

LinuxWireGuardRuntime::Leg* LinuxWireGuardRuntime::findLeg(
    const std::string& interfaceName) noexcept
{
    const auto found = std::ranges::find_if(
        legs_, [&](const Leg& leg) {
            return leg.record.plan.interfaceName == interfaceName;
        });
    return found == legs_.end() ? nullptr : &*found;
}

const LinuxWireGuardRuntime::Leg* LinuxWireGuardRuntime::findLeg(
    const std::string& interfaceName) const noexcept
{
    const auto found = std::ranges::find_if(
        legs_, [&](const Leg& leg) {
            return leg.record.plan.interfaceName == interfaceName;
        });
    return found == legs_.end() ? nullptr : &*found;
}

bool LinuxWireGuardRuntime::persistPhase(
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

bool LinuxWireGuardRuntime::topologyExact(
    Leg& leg, const bool bindListenPort) noexcept
{
    try {
        const auto device = netlink_->observe(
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
            expectedDevice.listenPort = binding && device
                ? device->listenPort : leg.boundListenPort;
        }
        if (!device || (dynamicPort && expectedDevice.listenPort == 0U) ||
            !deviceMatches(expectedDevice, *device)) {
            std::fprintf(stderr,
                "Devour Linux WireGuard topology device refused: "
                "observed=%d name=%d mark=%d requested_zero=%d bound=%d "
                "listen_nonzero=%d listen=%d peer=%d endpoint=%d routes=%d\n",
                device.has_value() ? 1 : 0,
                device && device->interfaceName == requested.interfaceName ? 1 : 0,
                device && device->firewallMark == requested.firewallMark ? 1 : 0,
                dynamicPort ? 1 : 0, leg.boundListenPort != 0U ? 1 : 0,
                device && device->listenPort != 0U ? 1 : 0,
                device && device->listenPort == expectedDevice.listenPort ? 1 : 0,
                device && device->peerPublicKey == requested.peerPublicKey ? 1 : 0,
                device && device->endpoint == requested.endpoint ? 1 : 0,
                device && device->allowedNetworks == requested.routes ? 1 : 0);
            return false;
        }
        const bool networkExact = !leg.networkAdmitted || network_->observe(requested);
        const bool guardExact = !requested.killSwitchRequested || (networkExact && leakGuard_->observe(requested));
        if (!networkExact || !guardExact) {
            std::fprintf(stderr,
                "Devour Linux WireGuard topology network refused: "
                "network=%d guard_checked=%d guard=%d\n",
                networkExact ? 1 : 0, networkExact ? 1 : 0,
                guardExact ? 1 : 0);
            return false;
        }
        if (binding) {
            leg.boundListenPort = device->listenPort;
            std::fprintf(stderr,
                "Devour Linux WireGuard dynamic listen port bound: "
                "requested_zero=1 observed_nonzero=1\n");
        }
        return true;
    } catch (...) {
        return false;
    }
}

bool LinuxWireGuardRuntime::cleanup(Leg& leg) noexcept
{
    ++mutationGeneration_;
    leg.cleanupRequired = true;
    // Establish/verify the output barrier before restoring physical routes.
    // It survives normal disconnect, expiry and process recovery.
    const bool mayRepairGuard = LinuxConnectProtection::requested();
    bool protectedOutput = !leg.record.plan.killSwitchRequested;
    try {
        protectedOutput = protectedOutput || leakGuard_->observe(leg.record.plan) ||
            (mayRepairGuard && leakGuard_->repair(leg.record.plan));
    } catch (...) {
    }
    if (!protectedOutput && !leg.recovered && mayRepairGuard) {
        // Revoke transport credentials even if the native barrier cannot be
        // repaired. Keep the interface and policy routes to avoid opening the
        // physical underlay while the watchdog retries fail-closed cleanup.
        bool configurationCleared = false;
        try {
            configurationCleared = netlink_->clearConfiguration(leg.record.plan.interfaceName);
        } catch (...) {
        }
        std::fprintf(stderr, "Devour Linux WireGuard guard repair failed: active_cleanup_pending configuration_cleared=%d\n",
            configurationCleared ? 1 : 0);
        return false;
    }
    if (!protectedOutput && mayRepairGuard)
        std::fprintf(stderr, "Devour Linux WireGuard guard repair failed: retiring recovered native state\n");
    bool networkRemoved = false;
    bool configurationCleared = false;
    bool interfaceRemoved = false;
    try {
        configurationCleared = netlink_->clearConfiguration(
            leg.record.plan.interfaceName);
    } catch (...) {
    }
    // Revoke credentials before a potentially slow resolver cleanup.
    try {
        networkRemoved = network_->remove(leg.record.plan);
    } catch (...) {
    }
    try {
        interfaceRemoved = netlink_->removeInterface(
            leg.record.plan.interfaceName);
    } catch (...) {
    }
    if (!networkRemoved || !configurationCleared || !interfaceRemoved) {
        std::fprintf(
            stderr,
            "Devour Linux WireGuard cleanup failed: network=%d "
            "configuration=%d interface=%d\n",
            networkRemoved ? 1 : 0,
            configurationCleared ? 1 : 0,
            interfaceRemoved ? 1 : 0);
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

bool LinuxWireGuardRuntime::releaseProtection() noexcept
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
