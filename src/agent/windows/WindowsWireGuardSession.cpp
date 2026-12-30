#include "agent/windows/WindowsWireGuardSession.h"
#include "agent/windows/WindowsTrafficJournalObserver.h"
#include "agent/windows/WindowsRouteDiagnostics.h"

#ifdef _WIN32

#include "agent/CredentialEnvelope.h"
#include "agent/ProfileValidityProof.h"
#include "agent/ProtocolDescriptor.h"
#include "agent/ProtocolConfiguration.h"
#include "agent/SplitTunnelPolicyStore.h"
#include "agent/windows/WindowsWireGuardSessionJournal.h"
#include "agent/windows/WindowsWireGuardStandbyJournal.h"
#include "diagnostics/DiagnosticLog.h"
#include "diagnostics/DiagnosticSpan.h"
#include "failover/FailoverStateStore.h"
#include "profile/OpenSslCrypto.h"

#define NOMINMAX
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <iphlpapi.h>

#include <openssl/evp.h>

#include <algorithm>
#include <array>
#include <chrono>
#include <initializer_list>
#include <limits>
#include <random>
#include <stdexcept>
#include <string_view>
#include <thread>
#include <utility>

namespace devour::agent {
namespace {
constexpr std::chrono::seconds UnavailableUnderlayGrace{20};
constexpr std::chrono::seconds NativeReadbackConfirmation{4};
constexpr std::chrono::seconds EgressReceiveVeto{5};
constexpr std::chrono::seconds PeerNoReceiveTimeout{60};
constexpr std::chrono::seconds XrayCaptureReceiveVeto{30};
}

bool WindowsWireGuardSession::rebindCredentialScope(
    std::shared_ptr<const AgentEncryptionIdentityMaterial> identity,
    std::shared_ptr<IStageProfileJournal> journal,
    std::shared_ptr<IProfileValidityClock> clock) noexcept
{
    try {
        std::scoped_lock lock(lifecycleMutex_, stateMutex_);
        if (!identity || !journal || !clock || !isValidAgentEncryptionIdentityMaterial(*identity) ||
            adapters_->hasInstances() || activeSelection_ || activeInstance_ != InvalidWindowsWireGuardInstanceHandle ||
            reserveIdentity_ || reservePreparing_ || reserveInstance_ != InvalidWindowsWireGuardInstanceHandle ||
            retiredActiveInstance_ != InvalidWindowsWireGuardInstanceHandle || standbyProtectedTerminal_ || connectWatchdogPending_)
            return false;
        const auto session = sessionJournal_->load();
        if ((!session.loaded() && session.error != WindowsWireGuardSessionJournalError::NotFound) ||
            (session.loaded() && (session.record->state != LocalAgentConnectionState::Disconnected ||
                session.record->phase == WindowsWireGuardSessionJournalPhase::Prepared))) return false;
        if (standbyJournal_) {
            const auto standby = standbyJournal_->load();
            if ((!standby.loaded() && standby.error != WindowsWireGuardStandbyJournalError::NotFound) ||
                (standby.loaded() && (!standby.record->acknowledged || standby.record->protectedTerminal ||
                    standby.record->reserve || standby.record->active))) return false;
        }
        identity_ = std::move(identity); stageJournal_ = std::move(journal);
        ownLocalNetworkClock_ = clock;
        ownLocalNetworkLease_.reset();
        validityLease_ = ProfileValidityLease(std::move(clock)); validityProfile_.reset();
        retireRecoveredOwnLocalNetworkStageLocked();
        return true;
    } catch (...) { return false; }
}

bool WindowsWireGuardSession::setDirectLanEndpointResolver(
    std::shared_ptr<IWindowsWireGuardEndpointResolver> resolver) noexcept
{
    try {
        const std::scoped_lock lock(lifecycleMutex_,stateMutex_);
        if (!resolver || directLanEndpointResolver_ || adapters_->hasInstances() || activeSelection_ || reserveIdentity_)
            return false;
        directLanEndpointResolver_ = std::move(resolver);
        return true;
    } catch (...) { return false; }
}

bool WindowsWireGuardSession::setInverseTunnelDnsReader(WindowsInverseTunnelDnsReader reader) noexcept
{
    try {
        const std::scoped_lock lock(lifecycleMutex_, stateMutex_);
        if (!reader || inverseTunnelDnsReader_ || recoveryCompleted_ || adapters_->hasInstances() ||
            activeSelection_ || reserveIdentity_) return false;
        inverseTunnelDnsReader_ = std::move(reader);
        return true;
    } catch (...) { return false; }
}

bool WindowsWireGuardSession::setInverseTunnelRouteReader(WindowsInverseTunnelRouteReader reader) noexcept
{
    try {
        const std::scoped_lock lock(lifecycleMutex_, stateMutex_);
        if (!reader || inverseTunnelRouteReader_ || recoveryCompleted_ || adapters_->hasInstances() ||
            activeSelection_ || reserveIdentity_) return false;
        inverseTunnelRouteReader_ = std::move(reader);
        return true;
    } catch (...) { return false; }
}

bool WindowsWireGuardSession::setWarmStandbyHandoverCheck(
    std::function<WindowsWarmStandbyHandover()> check) noexcept
{
    const std::scoped_lock lock(lifecycleMutex_, stateMutex_);
    if (!check || warmStandbyHandoverCheck_ || recoveryCompleted_) return false;
    warmStandbyHandoverCheck_ = std::move(check);
    return true;
}

bool WindowsWireGuardSession::setCaptureRoutingPolicy(
    std::shared_ptr<const SplitTunnelPolicyStore> policy, const bool captureHysteriaForLiveRules) noexcept
{
    const std::scoped_lock lock(lifecycleMutex_, stateMutex_);
    if (!policy || captureRoutingPolicy_ || recoveryCompleted_) return false;
    captureRoutingPolicy_ = std::move(policy);
    captureHysteriaForLiveRules_ = captureHysteriaForLiveRules;
    return true;
}

bool WindowsWireGuardSession::setRoutingRulesDnsHandover(std::function<bool(bool native)> switchDns) noexcept
{
    const std::scoped_lock lock(lifecycleMutex_, stateMutex_);
    if (!switchDns || routingRulesDnsHandover_ || recoveryCompleted_) return false;
    routingRulesDnsHandover_ = std::move(switchDns);
    return true;
}

std::shared_ptr<IVpnAdapter> WindowsWireGuardSession::adapterForCandidate(const std::string_view protocol) const noexcept
{
    try {
        const auto adapter = adapters_->adapterFor(protocol);
        if (adapter && captureRoutingPolicy_) {
            const auto [applications, routingRules] = captureRoutingPolicy_->captureRoutingModes();
            const auto* descriptor = findProtocolDescriptor(protocol);
            if (applications != SplitTunnelMode::Off) {
                if (!applicationSplitTunnelProtocolSupported(protocol, true)) return {};
                return adapters_->adapterFor("xray_client");
            }
            if ((routingRules || captureHysteriaForLiveRules_) &&
                descriptor && descriptor->engine == ProtocolEngineKind::Hysteria2)
                return adapters_->adapterFor("xray_client");
        }
        return adapter;
    } catch (...) { return {}; }
}

bool WindowsWireGuardSession::usesXray(const std::shared_ptr<IVpnAdapter>& adapter) const noexcept
{
    return adapter && adapter == adapters_->adapterFor("xray_client");
}

std::optional<LocalAgentError> WindowsWireGuardSession::withLiveRoutingRulesRoles(
    const std::function<LocalAgentError(const WindowsLiveRoutingRulesRoles&)>& apply) noexcept
{
    try {
        const std::scoped_lock lock(lifecycleMutex_, stateMutex_);
        if (!activeSelection_) return std::nullopt;
        if (activeInstance_ == InvalidWindowsWireGuardInstanceHandle || !apply || standbyProtectedTerminal_)
            return LocalAgentError::RoutingRulesApplyFailed;
        const auto isNative = [](std::string_view protocol) {
            return protocol == "wg_adaptive" || protocol == "amneziawg";
        };
        auto roles = WindowsLiveRoutingRulesRoles{
            .nativeActive = !usesXray(adapter_) && isNative(activeProtocol_),
            .nativeReserve = reserveIdentity_.has_value() && !usesXray(reserveAdapter_) && isNative(reserveProtocol_),
            .captureActive = usesXray(adapter_),
            .captureReserve = reserveIdentity_.has_value() && usesXray(reserveAdapter_),
        };
        if ((!roles.nativeActive && !roles.captureActive) ||
            (reserveIdentity_ && !roles.nativeReserve && !roles.captureReserve))
            return LocalAgentError::CapabilityUnavailable;
        if (!roles.nativeActive || !activeProbeRequest_) return apply(roles);
        const auto before = healthProbe_->sample(*activeProbeRequest_);
        bool checked = false;
        bool validated = false;
        roles.validateNativeHealth = [&] {
            checked = true;
            if (!before.ready || !before.egressHealthy || !before.dnsHealthy ||
                before.hardFailure || before.inconclusive) return true;
            validated = healthProbe_->validatePolicyChange(*activeProbeRequest_);
            return validated;
        };
        const auto result = apply(roles);
        if ((checked && !validated) || result != LocalAgentError::None) {
            // Never feed a failed speculative sample into candidate selection.
            healthProbe_->stop();
            static_cast<void>(healthProbe_->arm(*activeProbeRequest_));
        }
        return result;
    } catch (...) { return LocalAgentError::RoutingRulesApplyFailed; }
}

WindowsWarmStandbyHandover WindowsWireGuardSession::warmStandbyHandoverLocked() const noexcept
{
    if (warmStandbyPolicy_ == WindowsWarmStandbyPolicy::IsolatedTestsOnly)
        return WindowsWarmStandbyHandover::Guarded;
    if (!warmStandbyHandoverCheck_) return WindowsWarmStandbyHandover::Unavailable;
    try { return warmStandbyHandoverCheck_(); }
    catch (...) { return WindowsWarmStandbyHandover::Unavailable; }
}

WindowsForeignVpnRoutePlan WindowsWireGuardSession::inverseForeignRoutePlan(WindowsForeignVpnRoutePlan plan,
    const std::string_view candidateProtocol) const
{
    if (inverseTunnelRouteReader_) {
        if (const auto routes = inverseTunnelRouteReader_()) {
            plan.proposedRoutes = *routes;
            auto dns = plan.dnsServers;
            const auto* protocol = findProtocolDescriptor(candidateProtocol);
            if (dns.empty() && protocol && (protocol->engine == ProtocolEngineKind::Hysteria2 ||
                    protocol->engine == ProtocolEngineKind::XrayReality)) {
                // Mirror the agent-private managed payload renderers. These
                // resolvers are host routes, never globally advertised DNS.
                WireGuardIpAddress ipv4;
                ipv4.bytes = {1U, 1U, 1U, 1U};
                dns.push_back(ipv4);
                if (protocol->engine == ProtocolEngineKind::XrayReality) {
                    WireGuardIpAddress ipv6{.family = WireGuardAddressFamily::Ipv6};
                    ipv6.bytes = {0x26U, 0x06U, 0x47U, 0U, 0x47U, 0U, 0U, 0U,
                                  0U, 0U, 0U, 0U, 0U, 0U, 0x11U, 0x11U};
                    dns.push_back(ipv6);
                }
            }
            for (const auto& server : dns) {
                const WireGuardIpPrefix host{server, static_cast<std::uint8_t>(
                    server.family == WireGuardAddressFamily::Ipv4 ? 32U : 128U)};
                if (std::ranges::find(plan.proposedRoutes, host) == plan.proposedRoutes.end())
                    plan.proposedRoutes.push_back(host);
            }
            // Include keeps the ordinary physical resolver configuration;
            // only admitted suffixes use the local tunnel DNS proxy.
            plan.dnsServers.clear();
        }
    }
    return plan;
}

std::optional<WindowsTunnelRouteAddresses> WindowsWireGuardSession::readTunnelRouteSnapshot(
    const std::uint64_t interfaceLuid) const
{
    auto snapshot = tunnelRouteReader_(interfaceLuid);
    if (!snapshot || snapshot->interfaceLuid != interfaceLuid || snapshot->sourceAddresses.empty()) return std::nullopt;
    if (inverseTunnelDnsReader_) {
        if (const auto dns = inverseTunnelDnsReader_(interfaceLuid)) {
            // The native owner supplies the profile upstreams when Windows
            // DNS settings are controlled by the agent resolver.
            snapshot->dnsServers = *dns;
        }
    }
    if (snapshot->dnsServers.empty() || snapshot->dnsServers.size() > MaximumTunnelRouteAddresses)
        return std::nullopt;
    return snapshot;
}

WindowsSelectedDirectLanChoice WindowsWireGuardSession::selectedDirectLanChoice(
    const std::optional<WindowsWireGuardSessionSelection>& selection,
    const std::shared_ptr<IProfileValidityClock>& clock) const noexcept
{
    try {
        const std::scoped_lock lock(lifecycleMutex_, stateMutex_);
        if (!selection) return {.error = WindowsDirectLanChoiceError::SelectionUnavailable};
        const auto staged = stageJournal_->load();
        if (!staged.loaded() || staged.record->legacyRetired ||
            staged.record->phase == StageProfileJournalPhase::Prepared ||
            staged.record->result != LocalAgentError::None ||
            staged.record->request.profileId != selection->profileId ||
            staged.record->request.deviceId != selection->deviceId ||
            staged.record->request.manifestVersion != selection->manifestVersion)
            return {.error = WindowsDirectLanChoiceError::StageMismatch};
        const auto& record = *staged.record;
        const auto candidate = std::ranges::find(record.request.candidates, selection->candidateId,
            &AgentProfileCandidate::id);
        if (candidate == record.request.candidates.end()) return {.error = WindowsDirectLanChoiceError::StageMismatch};
        if (!clock || record.validityFailure != LocalAgentSessionError::None ||
            !record.request.validity || !record.validityAnchor)
            return {.error = WindowsDirectLanChoiceError::ValidityUnavailable};
        ProfileValidityLease validity(clock);
        if (validity.restore(record.request.validity, *record.validityAnchor, record.validityAcceptancePolicy) !=
                LocalAgentSessionError::None || validity.checkNewConnection() != LocalAgentSessionError::None)
            return {.error = WindowsDirectLanChoiceError::ValidityUnavailable};
        const auto* descriptor = findProtocolDescriptor(candidate->protocol);
        if (!descriptor) return {.error = WindowsDirectLanChoiceError::InvalidConfiguration};
        if (!identity_) return {.error = WindowsDirectLanChoiceError::DecryptionFailure};
        auto opened = openCredentialEnvelope(*identity_, credentialEnvelopeContext(record.request, *candidate),
            candidate->encryptedConfiguration);
        if (!opened.opened()) return {.error = WindowsDirectLanChoiceError::DecryptionFailure};
        const auto parsed = validateProtocolConfiguration(*candidate, *opened.plaintext);
        if (!parsed.validated()) return {.error = WindowsDirectLanChoiceError::InvalidConfiguration};
        const auto choice = [&](const bool enabled, WireGuardEndpoint endpoint,
                                const std::optional<std::string>& hostname) -> WindowsSelectedDirectLanChoice {
            if (!enabled) return {};
            if (hostname) {
                const auto resolved = directLanEndpointResolver_ ? directLanEndpointResolver_->resolve(*hostname) : std::nullopt;
                if (!resolved || !isValidWireGuardEndpointAddress(*resolved))
                    return {.error = WindowsDirectLanChoiceError::InvalidConfiguration};
                endpoint.address = *resolved;
            }
            if (!isValidWireGuardEndpointAddress(endpoint.address) || !endpoint.port)
                return {.error = WindowsDirectLanChoiceError::InvalidConfiguration};
            return {.enabled = true, .endpoint = endpoint};
        };
        if (parsed.hysteria2)
            return choice(parsed.hysteria2->excludeLan, parsed.hysteria2->endpoint.address, parsed.hysteria2->endpoint.hostname);
        if (parsed.xrayReality)
            return choice(parsed.xrayReality->excludeLan, parsed.xrayReality->endpoint.address, parsed.xrayReality->endpoint.hostname);
        const auto* wireGuard = parsed.wireGuard ? &*parsed.wireGuard :
            parsed.amneziaWireGuard ? &parsed.amneziaWireGuard->wireGuard : nullptr;
        if (wireGuard)
            return choice(wireGuardAllowedNetworksExcludeLan(wireGuard->peer.allowedNetworks,
                    wireGuard->interfaceConfiguration.dnsServers, wireGuard->localNetworkMemberAddresses),
                wireGuard->peer.endpoint,wireGuard->peer.endpointHostname);
        return {};
    } catch (...) { return {.error = WindowsDirectLanChoiceError::StageMismatch}; }
}

struct WindowsWireGuardStandbyAsyncState final {
    std::mutex mutex;
    std::uint64_t generation{0U};
    std::string idempotencyKey;
    bool canceled{false};
    bool inFlight{false};
    bool completed{false};
    bool stale{false};
    bool cleanupAmbiguous{false};
    WindowsWireGuardInstanceResult created;
    std::optional<std::uint64_t> interfaceLuid;
    WindowsWireGuardAdapterHealth health;
    WindowsWireGuardAdapterResult staleCleanup;
};

namespace {

// std::mutex::try_lock is not defined for its owning thread. A primary guard
// callback may re-enter the LAN runtime and ask for this same primary binding,
// so reject same-thread recursion before attempting either nonrecursive mutex.
struct PrimaryOperationScope {
    explicit PrimaryOperationScope(const WindowsWireGuardSession* value) noexcept
        : session(value), previous(current)
    {
        current = this;
    }
    ~PrimaryOperationScope() { current = previous; }
    PrimaryOperationScope(const PrimaryOperationScope&) = delete;
    PrimaryOperationScope& operator=(const PrimaryOperationScope&) = delete;

    static bool contains(const WindowsWireGuardSession* value) noexcept
    {
        for (const auto* scope = current; scope != nullptr; scope = scope->previous) {
            if (scope->session == value) return true;
        }
        return false;
    }

    const WindowsWireGuardSession* session;
    const PrimaryOperationScope* previous;
    static thread_local const PrimaryOperationScope* current;
};

thread_local const PrimaryOperationScope* PrimaryOperationScope::current = nullptr;

[[nodiscard]] bool sameOwnLeaseStageMetadata(
    const StageProfileRequest& current, const StageProfileRequest& next) noexcept
{
    if (current.protocolVersion != next.protocolVersion || current.profileId != next.profileId ||
        current.deviceId != next.deviceId || current.manifestVersion != next.manifestVersion ||
        current.expectedExitRegion != next.expectedExitRegion || current.connectGraceSeconds != next.connectGraceSeconds ||
        current.validity != next.validity || current.operatorEgressProbe != next.operatorEgressProbe ||
        current.localKeySource != next.localKeySource || current.candidates.size() != 1U || next.candidates.size() != 1U)
        return false;
    const auto& left = current.candidates.front();
    const auto& right = next.candidates.front();
    return left.id == right.id && left.entryCode == right.entryCode && left.faultDomain == right.faultDomain &&
        left.protocol == right.protocol && left.priority == right.priority && left.transport == right.transport &&
        left.probePolicy == right.probePolicy && left.envelopeVersion == right.envelopeVersion &&
        left.recipientKeyId == right.recipientKeyId;
}

[[nodiscard]] bool sameOwnConfigurationExceptLease(
    const WireGuardConfiguration& left, const WireGuardConfiguration& right) noexcept
{
    const auto& li = left.interfaceConfiguration;
    const auto& ri = right.interfaceConfiguration;
    const auto& lp = left.peer;
    const auto& rp = right.peer;
    return left.version == right.version && li.listenPort == ri.listenPort && li.addresses == ri.addresses &&
        li.dnsServers == ri.dnsServers && li.mtu == ri.mtu &&
        std::ranges::equal(li.privateKey.bytes(), ri.privateKey.bytes()) && lp.publicKey == rp.publicKey &&
        lp.presharedKey.has_value() == rp.presharedKey.has_value() &&
        (!lp.presharedKey || std::ranges::equal(lp.presharedKey->bytes(), rp.presharedKey->bytes())) &&
        lp.endpoint == rp.endpoint && lp.endpointHostname == rp.endpointHostname &&
        lp.allowedNetworks == rp.allowedNetworks && lp.persistentKeepaliveSeconds == rp.persistentKeepaliveSeconds &&
        left.localNetworkMemberAddresses == right.localNetworkMemberAddresses &&
        left.ownLocalNetwork && right.ownLocalNetwork &&
        left.ownLocalNetwork->controlAddress == right.ownLocalNetwork->controlAddress;
}

[[nodiscard]] std::optional<std::string> numericAddress(const SOCKET_ADDRESS& address)
{
    if (address.lpSockaddr == nullptr) return std::nullopt;
    const auto family = address.lpSockaddr->sa_family;
    const void* bytes = nullptr;
    if (family == AF_INET && address.iSockaddrLength >= static_cast<int>(sizeof(sockaddr_in))) {
        bytes = &reinterpret_cast<const sockaddr_in*>(address.lpSockaddr)->sin_addr;
    } else if (family == AF_INET6 && address.iSockaddrLength >= static_cast<int>(sizeof(sockaddr_in6))) {
        bytes = &reinterpret_cast<const sockaddr_in6*>(address.lpSockaddr)->sin6_addr;
    } else {
        return std::nullopt;
    }
    std::array<char, INET6_ADDRSTRLEN> text{};
    return InetNtopA(family, const_cast<void*>(bytes), text.data(), static_cast<DWORD>(text.size())) != nullptr
        ? std::optional<std::string>{text.data()} : std::nullopt;
}

[[nodiscard]] std::optional<std::string> candidateEndpointAddress(
    const AgentProfileCandidate& candidate, const profile::SecretBytes& plaintext,
    const bool wireGuardViaXray)
{
    const auto parsed = wireGuardViaXray
        ? validateProtocolConfiguration(candidate, plaintext, WireGuardReservedPolicy::Allow)
        : validateProtocolConfiguration(candidate, plaintext);
    if (!parsed.validated()) return std::nullopt;
    const WireGuardIpAddress* address = nullptr;
    if (parsed.wireGuard && !parsed.wireGuard->peer.endpointHostname)
        address = &parsed.wireGuard->peer.endpoint.address;
    if (parsed.amneziaWireGuard && !parsed.amneziaWireGuard->wireGuard.peer.endpointHostname)
        address = &parsed.amneziaWireGuard->wireGuard.peer.endpoint.address;
    if (parsed.xrayReality && !parsed.xrayReality->endpoint.hostname)
        address = &parsed.xrayReality->endpoint.address.address;
    if (parsed.hysteria2 && !parsed.hysteria2->endpoint.hostname)
        address = &parsed.hysteria2->endpoint.address.address;
    if (parsed.openVpn && !parsed.openVpn->endpoint.hostname)
        address = &parsed.openVpn->endpoint.address.address;
    if (!address || !isValidWireGuardEndpointAddress(*address)) return std::nullopt;
    std::array<char, INET6_ADDRSTRLEN> text{};
    return InetNtopA(address->family == WireGuardAddressFamily::Ipv4 ? AF_INET : AF_INET6,
        const_cast<std::uint8_t*>(address->bytes.data()), text.data(), static_cast<DWORD>(text.size()))
        ? std::optional<std::string>{text.data()} : std::nullopt;
}

void recordForeignRouteAssessment(const WindowsForeignVpnRouteAssessment& assessment,
    const WindowsForeignVpnRoutePlan& plan, const std::string_view protocol,
    const bool environment, const std::uint64_t generation = 0U,
    const failover::NetworkChangeEvents& events = {}) noexcept
{
    const auto* descriptor = findProtocolDescriptor(protocol);
    // Operation: 1 before activation, 2 on an environment notification.
    // Flags: bit 0 network change, bit 1 suspend, bit 2 resume. Verdict:
    // WindowsForeignVpnRouteStatus (0 clear, 1 unavailable, 2 foreign full).
    // InterfaceLuid is the classified foreign interface; OwnedInterfaceLuid
    // is the exact active payload whose native routes participate, if any.
    diagnostics::record(diagnostics::Event::ForeignRouteAssessment, {
        {diagnostics::Field::Operation, environment ? 2U : 1U},
        {diagnostics::Field::Protocol, descriptor ? static_cast<std::uint64_t>(descriptor->engine) + 1U : 0U},
        {diagnostics::Field::RouteAssessment, static_cast<std::uint64_t>(assessment.status)},
        {diagnostics::Field::Success, assessment.status == WindowsForeignVpnRouteStatus::Clear ? 1U : 0U},
        {diagnostics::Field::InterfaceLuid, assessment.interfaceLuid},
        {diagnostics::Field::OwnedInterfaceLuid, plan.activeInterfaceLuid},
        {diagnostics::Field::AddressFamily, assessment.addressFamily},
        {diagnostics::Field::NetworkChangeFlags, (events.networkChanged ? 1U : 0U) |
            (events.suspended ? 2U : 0U) | (events.resumed ? 4U : 0U)},
        {diagnostics::Field::ProposedRouteCount, plan.proposedRoutes.size()},
        {diagnostics::Field::BypassPrefixCount, plan.bypassPrefixes.size()},
        {diagnostics::Field::DnsServerCount, plan.dnsServers.size()},
        {diagnostics::Field::ProbeTargetCount, plan.probeTargets.size()},
        {diagnostics::Field::RoleGeneration, generation},
        {diagnostics::Field::RouteReason, environment ?
            static_cast<std::uint64_t>(WindowsRouteReason::EnvironmentChange) : 0U},
    });
    if (assessment.routeWitness.available) {
        // Operation 3 explains one rejected representative route, without
        // addresses. ProbeTarget is an index in RepresentativePublicIpv[46]
        // Destinations; Ready means an active owned comparator was present.
        const auto& witness = assessment.routeWitness;
        diagnostics::record(diagnostics::Event::ForeignRouteAssessment, {
            {diagnostics::Field::Operation, 3U},
            {diagnostics::Field::Protocol, descriptor ? static_cast<std::uint64_t>(descriptor->engine) + 1U : 0U},
            {diagnostics::Field::InterfaceLuid, assessment.interfaceLuid},
            {diagnostics::Field::OwnedInterfaceLuid, plan.activeInterfaceLuid},
            {diagnostics::Field::AddressFamily, assessment.addressFamily},
            {diagnostics::Field::ProbeTarget, witness.controlIndex},
            {diagnostics::Field::PrefixLength, witness.prefixLength},
            {diagnostics::Field::RouteMetric, witness.metric},
            {diagnostics::Field::Ready, witness.ownedPresent ? 1U : 0U},
            {diagnostics::Field::OwnedPrefixLength, witness.ownedPrefixLength},
            {diagnostics::Field::OwnedRouteMetric, witness.ownedMetric},
            {diagnostics::Field::RoleGeneration, generation},
        });
    }
}

[[nodiscard]] WindowsForeignVpnRoutePlan candidateForeignRoutePlan(
    const AgentProfileCandidate& candidate, const profile::SecretBytes& plaintext,
    const bool wireGuardViaXray)
{
    WindowsForeignVpnRoutePlan plan;
    const auto parsed = wireGuardViaXray
        ? validateProtocolConfiguration(candidate, plaintext, WireGuardReservedPolicy::Allow)
        : validateProtocolConfiguration(candidate, plaintext);
    if (!parsed.validated()) return plan;
    const auto* wireGuard = parsed.wireGuard ? &*parsed.wireGuard :
        parsed.amneziaWireGuard ? &parsed.amneziaWireGuard->wireGuard : nullptr;
    if (wireGuard && !wireGuardViaXray) {
        plan.proposedRoutes = wireGuard->peer.allowedNetworks;
        plan.dnsServers = wireGuard->interfaceConfiguration.dnsServers;
        if (!wireGuard->peer.endpointHostname) plan.entryEndpoint = wireGuard->peer.endpoint.address;
    } else {
        if (parsed.hysteria2 || parsed.xrayReality || wireGuard) {
            // Match the managed userspace payload renderers: both capture
            // halves outrank a foreign default independently of its metric.
            // Replacing them with /0 here invents a foreign /1 takeover after
            // the exact owned adapter routes have been excluded from readback.
            const bool excludeLan = parsed.hysteria2 ? parsed.hysteria2->excludeLan
                : parsed.xrayReality ? parsed.xrayReality->excludeLan
                : wireGuardAllowedNetworksExcludeLan(wireGuard->peer.allowedNetworks,
                    wireGuard->interfaceConfiguration.dnsServers, wireGuard->localNetworkMemberAddresses);
            if (excludeLan) {
                const auto routes = wireGuardLanAllowedNetworks();
                plan.proposedRoutes.assign(routes.begin(), routes.end());
            } else {
                plan.proposedRoutes = {
                    {.address = {.family = WireGuardAddressFamily::Ipv4}, .prefixLength = 1U},
                    {.address = {.family = WireGuardAddressFamily::Ipv4, .bytes = {128U}}, .prefixLength = 1U},
                    {.address = {.family = WireGuardAddressFamily::Ipv6}, .prefixLength = 1U},
                    {.address = {.family = WireGuardAddressFamily::Ipv6, .bytes = {0x80U}}, .prefixLength = 1U},
                };
            }
        } else {
            // OpenVPN retains its independent IPv4 default payload.
            plan.proposedRoutes = {{.address = {.family = WireGuardAddressFamily::Ipv4}, .prefixLength = 0U}};
        }
        const ProtocolEndpoint* endpoint = parsed.hysteria2 ? &parsed.hysteria2->endpoint :
            parsed.xrayReality ? &parsed.xrayReality->endpoint : parsed.openVpn ? &parsed.openVpn->endpoint : nullptr;
        if (endpoint && !endpoint->hostname) plan.entryEndpoint = endpoint->address.address;
        if (wireGuard && !wireGuard->peer.endpointHostname) plan.entryEndpoint = wireGuard->peer.endpoint.address;
    }
    return plan;
}

[[nodiscard]] std::optional<WindowsTunnelRouteAddresses> readTunnelRouteAddresses(
    const std::uint64_t interfaceLuid)
{
    if (interfaceLuid == 0U) return std::nullopt;
    constexpr ULONG MaximumBufferBytes = 1024U * 1024U;
    ULONG bufferBytes = 16U * 1024U;
    for (unsigned int attempt = 0U; attempt < 3U; ++attempt) {
        if (bufferBytes == 0U || bufferBytes > MaximumBufferBytes) return std::nullopt;
        std::vector<std::uint8_t> buffer(bufferBytes);
        auto* adapters = reinterpret_cast<IP_ADAPTER_ADDRESSES*>(buffer.data());
        const ULONG result = GetAdaptersAddresses(AF_UNSPEC,
            GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_FRIENDLY_NAME,
            nullptr, adapters, &bufferBytes);
        if (result == ERROR_BUFFER_OVERFLOW) continue;
        if (result != NO_ERROR) return std::nullopt;
        for (const auto* adapter = adapters; adapter != nullptr; adapter = adapter->Next) {
            if (adapter->Luid.Value != interfaceLuid) continue;
            if (adapter->OperStatus != IfOperStatusUp) return std::nullopt;
            WindowsTunnelRouteAddresses snapshot{.interfaceLuid = interfaceLuid};
            snapshot.interfaceIndex = adapter->IfIndex != 0U ? adapter->IfIndex : adapter->Ipv6IfIndex;
            const auto append = [](std::vector<std::string>& destination,
                const SOCKET_ADDRESS& address) {
                const auto text = numericAddress(address);
                if (!text.has_value()) return false;
                if (std::find(destination.begin(), destination.end(), *text) == destination.end()) {
                    destination.push_back(*text);
                }
                return destination.size() <= MaximumTunnelRouteAddresses;
            };
            for (const auto* source = adapter->FirstUnicastAddress; source != nullptr; source = source->Next) {
                if (source->DadState != IpDadStatePreferred) continue;
                if (!append(snapshot.sourceAddresses, source->Address)) return std::nullopt;
                const auto address = numericAddress(source->Address);
                if (!address || snapshot.tunnelPrefixes.size() >= 8U) return std::nullopt;
                const auto family = source->Address.lpSockaddr->sa_family;
                const auto prefix = source->OnLinkPrefixLength;
                if ((family == AF_INET && prefix > 32U) || (family == AF_INET6 && prefix > 128U)) return std::nullopt;
                snapshot.tunnelPrefixes.push_back(*address + "/" + std::to_string(prefix));
            }
            for (const auto* dns = adapter->FirstDnsServerAddress; dns != nullptr; dns = dns->Next) {
                if (!append(snapshot.dnsServers, dns->Address)) return std::nullopt;
            }
            // Source ownership always comes from current exact-interface OS
            // readback. readTunnelRouteSnapshot separately enforces ordinary
            // DNS readback or the explicit admitted inverse DNS owner.
            if (snapshot.sourceAddresses.empty()) return std::nullopt;
            return snapshot;
        }
        return std::nullopt;
    }
    return std::nullopt;
}

[[nodiscard]] bool canonicalUuid(
    const std::string_view value)
    noexcept
{
    if (value.size() != 36U ||
        value[8] != '-' || value[13] != '-' ||
        value[18] != '-' || value[23] != '-') {
        return false;
    }
    for (std::size_t index = 0U;
         index < value.size();
         ++index) {
        if (index == 8U || index == 13U ||
            index == 18U || index == 23U) {
            continue;
        }
        const char character = value[index];
        if (!((character >= '0' && character <= '9') ||
              (character >= 'a' && character <= 'f'))) {
            return false;
        }
    }
    return value[14] >= '1' && value[14] <= '8' &&
        (value[19] == '8' || value[19] == '9' ||
         value[19] == 'a' || value[19] == 'b');
}

[[nodiscard]] WindowsWireGuardSessionResult
adapterFailure(
    const WindowsWireGuardAdapterResult result,
    const WindowsWireGuardSessionError fallback) noexcept
{
    return {
        .error = result.succeeded()
            ? WindowsWireGuardSessionError::None
            : fallback,
        .adapterError = result.error,
    };
}

constexpr std::string_view WireGuardProtocolCode = "wg_adaptive";
constexpr std::string_view AmneziaWireGuardProtocolCode = "amneziawg";
constexpr std::string_view PrepareStandbyPrefix = "prepare-standby:";
constexpr std::string_view PromoteStandbyPrefix = "promote-standby:";
constexpr std::string_view DropStandbyPrefix = "drop-standby:";

[[nodiscard]] bool validStandbyIdempotencyKey(
    const std::string_view prefix,
    const std::string& idempotencyKey) noexcept
{
    return idempotencyKey.starts_with(prefix) &&
        idempotencyKey.size() <= 128U &&
        std::ranges::all_of(idempotencyKey, [](const char character) {
            return (character >= 'a' && character <= 'z') ||
                (character >= '0' && character <= '9') ||
                character == '.' || character == '_' ||
                character == ':' || character == '-';
        });
}

[[nodiscard]] std::uint64_t saturatingElapsedMilliseconds(
    const std::chrono::steady_clock::time_point start) noexcept
{
    const auto elapsed = std::chrono::duration_cast<std::chrono::milliseconds>(
        std::chrono::steady_clock::now() - start).count();
    return elapsed > 0 ? static_cast<std::uint64_t>(elapsed) : 0U;
}

void recordStandbyTransition(
    const WindowsWireGuardStandbyOperation operation,
    const WindowsWireGuardStandbyJournalPhase phase,
    const std::uint64_t generation,
    const std::chrono::steady_clock::time_point start,
    const LocalAgentSessionError error =
        LocalAgentSessionError::None,
    const WindowsWireGuardAdapterError adapterError =
        WindowsWireGuardAdapterError::None,
    const std::optional<std::uint32_t> proofAge = std::nullopt,
    const std::uint32_t lastProofError = 0U) noexcept
{
    diagnostics::record(diagnostics::Event::StandbyTransition, {
        {diagnostics::Field::Operation, static_cast<std::uint64_t>(operation)},
        {diagnostics::Field::WalPhase, static_cast<std::uint64_t>(phase)},
        {diagnostics::Field::RoleGeneration, generation},
        {diagnostics::Field::DurationMilliseconds,
            saturatingElapsedMilliseconds(start)},
        {diagnostics::Field::AgentError, static_cast<std::uint64_t>(error)},
        {diagnostics::Field::AdapterError, static_cast<std::uint64_t>(adapterError)},
        {diagnostics::Field::ProbeAgeMilliseconds, proofAge.value_or(UINT32_MAX)},
        {diagnostics::Field::LastProofError, lastProofError},
        {diagnostics::Field::ProofKind, static_cast<std::uint64_t>(EgressProofKind::None)},
    });
}

void recordStandbyProfileBinding(
    const diagnostics::StandbyPhase phase, const diagnostics::StandbyReason reason,
    const std::uint64_t active, const std::uint64_t reserve, const std::uint64_t staged,
    const LocalAgentSessionError error = LocalAgentSessionError::None,
    const std::uint64_t requestedActive = 0U) noexcept
{
    const auto trace = diagnostics::currentRequestTrace;
    diagnostics::record(diagnostics::Event::StandbyTransition, {
        {diagnostics::Field::StandbyPhase, static_cast<std::uint64_t>(phase)},
        {diagnostics::Field::StandbyReason, static_cast<std::uint64_t>(reason)},
        {diagnostics::Field::SessionError, static_cast<std::uint64_t>(error)},
        {diagnostics::Field::ActiveManifestVersion, active},
        {diagnostics::Field::ReserveManifestVersion, reserve},
        {diagnostics::Field::StagedManifestVersion, staged},
        {diagnostics::Field::ManifestVersion, requestedActive},
        {diagnostics::Field::RequestCorrelation, trace.correlation},
        {diagnostics::Field::RequestCorrelationHigh, trace.correlationHigh},
        {diagnostics::Field::ProbeAgeMilliseconds, UINT32_MAX},
        {diagnostics::Field::LastProofError, 0U},
        {diagnostics::Field::ProofKind, static_cast<std::uint64_t>(EgressProofKind::None)},
    });
}

[[nodiscard]] auto configurationDigest(const profile::SecretBytes& configuration) noexcept
{
    const auto bytes = configuration.bytes();
    return profile::sha256({reinterpret_cast<const char*>(bytes.data()), bytes.size()});
}

[[nodiscard]] bool sameCandidateScope(const LocalAgentSessionSelection& left,
    const LocalAgentSessionSelection& right) noexcept
{
    return left.profileId == right.profileId && left.deviceId == right.deviceId &&
        left.candidateId == right.candidateId;
}

// A profile refresh only raises the version of a reserve it keeps. The
// generation and the interface still name that exact tunnel, so a client that
// has not read the new version yet can retire it.
[[nodiscard]] bool namesReserve(const LocalAgentTunnelIdentity& reserve,
    const LocalAgentTunnelIdentity& requested) noexcept
{
    return sameCandidateScope(reserve.selection, requested.selection) &&
        requested.selection.manifestVersion <= reserve.selection.manifestVersion &&
        reserve.generation == requested.generation &&
        (requested.interfaceId == 0U || reserve.interfaceId == requested.interfaceId);
}

[[nodiscard]] std::uint64_t subtractCounter(
    const std::uint64_t value,
    const std::uint64_t baseline) noexcept
{
    return value >= baseline ? value - baseline : 0U;
}

[[nodiscard]] bool armDiagnosticProbe(IWindowsTunnelHealthProbe& probe,
    const WindowsTunnelHealthProbeRequest& request) noexcept
{
    bool armed = false;
    try { armed = probe.arm(request); } catch (...) { }
    if (!armed) diagnostics::record(diagnostics::Event::TunnelProbe, {
        {diagnostics::Field::ProbeStage, 0U},
        {diagnostics::Field::InterfaceLuid, request.interfaceLuid},
        {diagnostics::Field::StandbyPhase, request.interfaceBoundStandby ?
            static_cast<std::uint64_t>(diagnostics::StandbyPhase::Proof) : 0U},
        {diagnostics::Field::SystemError, ERROR_NOT_SUPPORTED},
        {diagnostics::Field::Ready, 0U},
        {diagnostics::Field::Success, 0U},
    });
    return armed;
}

[[nodiscard]] bool standbyFresh(
    const WindowsWireGuardAdapterHealth& health) noexcept
{
    return health.entryLiveness != EntryLiveness::Dead && health.engineHealthy &&
        health.nativeAuthenticated &&
        !health.hardFailure && !health.entryProbeUnanswered && health.error == WindowsWireGuardAdapterError::None;
}

[[nodiscard]] bool windowsStandbyPairAllowed(const WindowsWarmStandbyPolicy policy,
    const std::string_view active, const std::string_view reserve, const bool routingRules) noexcept
{
    const auto* activeProtocol = findProtocolDescriptor(active);
    const auto* reserveProtocol = findProtocolDescriptor(reserve);
    const bool activeHy2 = activeProtocol && activeProtocol->engine == ProtocolEngineKind::Hysteria2;
    const bool reserveHy2 = reserveProtocol && reserveProtocol->engine == ProtocolEngineKind::Hysteria2;
    const bool activeNative = active == WireGuardProtocolCode || active == AmneziaWireGuardProtocolCode;
    const bool reserveNative = reserve == WireGuardProtocolCode || reserve == AmneziaWireGuardProtocolCode;
    // Device rules hold either the native DNS projection or the capture
    // engine's router. Prepare cannot change that owner under an active tunnel.
    return policy == WindowsWarmStandbyPolicy::IsolatedTestsOnly ||
        (policy == WindowsWarmStandbyPolicy::Production && (activeNative || activeHy2) &&
            (reserveNative || reserveHy2) && (!routingRules || activeHy2 == reserveHy2));
}

[[nodiscard]] bool standbyPairSupported(const std::shared_ptr<IVpnAdapter>& active,
    const std::shared_ptr<IVpnAdapter>& reserve) noexcept
{
    return active && reserve && active->supportsActiveHandover() && reserve->supportsStandby() &&
        active->credentialAdmissionAvailable() && reserve->credentialAdmissionAvailable() &&
        active->capacity() != 0U && reserve->capacity() != 0U &&
        (active != reserve || active->capacity() >= 2U);
}

[[nodiscard]] traffic::TrafficCounterEpoch trafficEpochDigest(
    const std::string_view domain,
    const traffic::TrafficCounterEpoch& nativeEpoch,
    const std::initializer_list<std::uint64_t> values) noexcept
{
    traffic::TrafficCounterEpoch epoch{};
    EVP_MD_CTX* context = EVP_MD_CTX_new();
    if (context == nullptr) return epoch;
    const auto cleanup = [&]() noexcept { EVP_MD_CTX_free(context); };
    if (EVP_DigestInit_ex(context, EVP_sha256(), nullptr) != 1 ||
        EVP_DigestUpdate(context, domain.data(), domain.size()) != 1 ||
        EVP_DigestUpdate(
            context, nativeEpoch.data(), nativeEpoch.size()) != 1) {
        cleanup();
        return {};
    }
    for (const std::uint64_t value : values) {
        std::array<unsigned char, sizeof(value)> encoded{};
        for (std::size_t index = 0U; index < encoded.size(); ++index) {
            encoded[index] = static_cast<unsigned char>(
                value >> (index * 8U));
        }
        if (EVP_DigestUpdate(
                context, encoded.data(), encoded.size()) != 1) {
            cleanup();
            return {};
        }
    }
    unsigned int size = 0U;
    if (EVP_DigestFinal_ex(context, epoch.data(), &size) != 1 ||
        size != epoch.size()) {
        cleanup();
        return {};
    }
    cleanup();
    return epoch;
}

[[nodiscard]] traffic::TrafficCounterIdentity sessionCounterIdentity(
    const WindowsWireGuardAdapterHealth& native,
    const std::uint64_t generation,
    const VpnInstanceHandle instance,
    const std::uint64_t interfaceLuid) noexcept
{
    if (!native.counterIdentity.isPeer() || generation == 0U ||
        instance == InvalidVpnInstanceHandle || interfaceLuid == 0U) {
        return {};
    }
    return {
        .provenance = native.counterIdentity.provenance,
        .epoch = trafficEpochDigest(
            "devour.session.counter.v1",
            native.counterIdentity.epoch,
            {generation, instance, interfaceLuid}),
    };
}

} // namespace

bool isValidWindowsWireGuardSessionSelection(
    const WindowsWireGuardSessionSelection& selection)
    noexcept
{
    return canonicalUuid(selection.profileId) &&
        canonicalUuid(selection.deviceId) &&
        selection.manifestVersion != 0U &&
        canonicalUuid(selection.candidateId);
}

WindowsWireGuardSession::WindowsWireGuardSession(
    std::shared_ptr<const AgentEncryptionIdentityMaterial>
        identity,
    std::shared_ptr<IStageProfileJournal> stageJournal,
    std::shared_ptr<IWindowsWireGuardSessionJournal>
        sessionJournal,
    std::shared_ptr<IWindowsWireGuardAdapter> adapter,
    std::shared_ptr<IWindowsTunnelHealthProbe>
        healthProbe,
    std::shared_ptr<IWindowsWireGuardConnectWatchdog>
        connectWatchdog,
    std::shared_ptr<failover::INetworkScopeProvider>
        networkScopeProvider,
    std::shared_ptr<IProfileValidityClock> validityClock,
    std::function<bool()> releaseGlobalGuard,
    WindowsTunnelRouteReader tunnelRouteReader,
    std::shared_ptr<IWindowsWireGuardStandbyJournal>
        standbyJournal,
    WindowsWireGuardStandbyExecutor standbyExecutor,
    std::shared_ptr<IWindowsDiagnosticSteadyClock> diagnosticClock,
    WindowsForeignVpnRouteChecker foreignVpnRouteChecker,
    std::shared_ptr<IWindowsTunnelHealthProbe> standbyProbe,
    std::function<std::chrono::steady_clock::time_point()> connectMonotonicNow,
    const WindowsWarmStandbyPolicy warmStandbyPolicy)
    : WindowsWireGuardSession(
          std::move(identity),
          std::move(stageJournal),
          std::move(sessionJournal),
          std::make_shared<VpnAdapterRegistry>(
              std::vector<VpnAdapterRegistration>{
                  {
                      .engine = ProtocolEngineKind::WireGuard,
                      .adapter = std::move(adapter),
                  },
              }),
          std::move(healthProbe),
          std::move(connectWatchdog),
          std::move(networkScopeProvider),
          std::move(validityClock),
          std::move(releaseGlobalGuard),
          std::move(tunnelRouteReader),
          std::move(standbyJournal),
          std::move(standbyExecutor),
          std::move(diagnosticClock), std::move(foreignVpnRouteChecker), std::move(standbyProbe),
          std::move(connectMonotonicNow), warmStandbyPolicy)
{
}

WindowsWireGuardSession::WindowsWireGuardSession(
    std::shared_ptr<const AgentEncryptionIdentityMaterial>
        identity,
    std::shared_ptr<IStageProfileJournal> stageJournal,
    std::shared_ptr<IWindowsWireGuardSessionJournal>
        sessionJournal,
    std::shared_ptr<VpnAdapterRegistry> adapters,
    std::shared_ptr<IWindowsTunnelHealthProbe>
        healthProbe,
    std::shared_ptr<IWindowsWireGuardConnectWatchdog>
        connectWatchdog,
    std::shared_ptr<failover::INetworkScopeProvider>
        networkScopeProvider,
    std::shared_ptr<IProfileValidityClock> validityClock,
    std::function<bool()> releaseGlobalGuard,
    WindowsTunnelRouteReader tunnelRouteReader,
    std::shared_ptr<IWindowsWireGuardStandbyJournal>
        standbyJournal,
    WindowsWireGuardStandbyExecutor standbyExecutor,
    std::shared_ptr<IWindowsDiagnosticSteadyClock> diagnosticClock,
    WindowsForeignVpnRouteChecker foreignVpnRouteChecker,
    std::shared_ptr<IWindowsTunnelHealthProbe> standbyProbe,
    std::function<std::chrono::steady_clock::time_point()> connectMonotonicNow,
    const WindowsWarmStandbyPolicy warmStandbyPolicy)
    : identity_(std::move(identity)),
      stageJournal_(std::move(stageJournal)),
      sessionJournal_(std::move(sessionJournal)),
      adapters_(std::move(adapters)),
      healthProbe_(std::move(healthProbe)),
      standbyProbe_(std::move(standbyProbe)),
      connectWatchdog_(
          connectWatchdog
              ? std::move(connectWatchdog)
              : std::make_shared<
                    WindowsWireGuardConnectWatchdog>()),
      connectMonotonicNow_(connectMonotonicNow ? std::move(connectMonotonicNow) :
          [] { return std::chrono::steady_clock::now(); }),
      networkScopeProvider_(std::move(networkScopeProvider)),
      foreignVpnRouteChecker_(std::move(foreignVpnRouteChecker)),
      ownLocalNetworkClock_(validityClock ? std::move(validityClock) :
          identity_ ? std::shared_ptr<IProfileValidityClock>{
              std::make_shared<AuthenticatedProfileValidityClock>(
                  std::make_shared<SystemProfileValidityClock>(), *identity_)}
                    : std::shared_ptr<IProfileValidityClock>{}),
      validityLease_(ownLocalNetworkClock_),
      releaseGlobalGuard_(std::move(releaseGlobalGuard)),
      tunnelRouteReader_(tunnelRouteReader ? std::move(tunnelRouteReader) : readTunnelRouteAddresses),
      standbyJournal_(std::move(standbyJournal)),
      standbyExecutor_(std::move(standbyExecutor)),
      warmStandbyPolicy_(warmStandbyPolicy),
      standbyAsyncState_(
          std::make_shared<WindowsWireGuardStandbyAsyncState>()),
      diagnosticClock_(diagnosticClock ? std::move(diagnosticClock) :
          std::make_shared<WindowsDiagnosticSystemSteadyClock>())
{
    if (!identity_ ||
        !isValidAgentEncryptionIdentityMaterial(*identity_) ||
        !stageJournal_ || !sessionJournal_ || !adapters_ ||
        adapters_->registrations().empty() ||
        !healthProbe_ || !connectWatchdog_) {
        throw std::invalid_argument(
            "invalid Windows VPN session dependencies");
    }
    try {
        std::random_device random;
        roleGeneration_ =
            (static_cast<std::uint64_t>(random()) << 32U) ^
            static_cast<std::uint64_t>(random());
    } catch (...) {
        roleGeneration_ =
            ((static_cast<std::uint64_t>(GetCurrentProcessId()) & 0xffffU)
                << 40U) ^
            ((GetTickCount64() & 0xffffffU) << 16U) ^
            (reinterpret_cast<std::uintptr_t>(this) & 0xffffU);
    }
    if (roleGeneration_ == 0U ||
        roleGeneration_ == (std::numeric_limits<std::uint64_t>::max)()) {
        roleGeneration_ = 1U;
    }
    diagnosticSessionEpoch_ = roleGeneration_;
    if (standbyJournal_ && !standbyExecutor_) {
        standbyExecutor_ = [](std::function<void()> work) {
            std::thread([work = std::move(work)]() mutable {
                try {
                    work();
                } catch (...) {
                    // The worker owns only shared state and native handles.
                    // Any unclassified failure must not terminate the service.
                }
            }).detach();
        };
    }
}

WindowsWireGuardSession::~WindowsWireGuardSession()
{
    const PrimaryOperationScope operationScope(this);
    std::scoped_lock lifecycleLock(lifecycleMutex_);
    {
        std::scoped_lock stateLock(stateMutex_);
        invalidateConnectWatchdogLocked();
        if (standbyAsyncState_) {
            std::scoped_lock asyncLock(standbyAsyncState_->mutex);
            standbyAsyncState_->canceled = true;
            standbyAsyncState_->generation = reserveWorkerGeneration_;
            standbyAsyncState_->idempotencyKey = reserveOperationKey_;
        }
    }
    connectWatchdog_->stop();
    std::scoped_lock stateLock(stateMutex_);
    reconcileStandbyWorkerLocked();
    if (reserveInstance_ !=
            InvalidWindowsWireGuardInstanceHandle ||
        reservePreparing_) {
        static_cast<void>(dropReserveInstanceLocked());
    }
    healthProbe_->stop();
    if (standbyProbe_) standbyProbe_->stop();
    activeProbeRequest_.reset();
}

WindowsWireGuardAdapterResult
WindowsWireGuardSession::releaseActiveInstanceLocked() noexcept
{
    const WindowsRouteDiagnosticScope routeScope(windowsRouteDiagnosticContext.reason == WindowsRouteReason::Unbound
        ? WindowsRouteReason::AdapterDestroy : windowsRouteDiagnosticContext.reason,
        activeInstance_, activeGeneration_);
    windowsRouteDiagnosticContext.roleGeneration = activeGeneration_;
    const auto result =
        activeInstance_ !=
            InvalidWindowsWireGuardInstanceHandle
        ? (adapter_
               ? adapter_->destroy(activeInstance_)
               : WindowsWireGuardAdapterResult{
                     .error = WindowsWireGuardAdapterError::
                         CleanupFailure})
        : adapters_->destroyAll();
    if (result.succeeded()) {
        activeInstance_ =
            InvalidWindowsWireGuardInstanceHandle;
        activeEndpointAddress_.reset();
        adapter_.reset();
        activeGeneration_ = 0U;
        activeRxBaseline_ = 0U;
        activeTxBaseline_ = 0U;
    }
    diagnostics::record(diagnostics::Event::CleanupResult, {
        {diagnostics::Field::Error, static_cast<std::uint64_t>(result.error)},
        {diagnostics::Field::Success, result.succeeded()},
    });
    return result;
}

void WindowsWireGuardSession::reconcileStandbyWorkerLocked() noexcept
{
    // Drop owns superseded worker completion and its exact WAL identity.
    if (!standbyAsyncState_ || !reservePreparing_ ||
        !reserveIdentity_.has_value() || reserveProfileSupersededLocked()) {
        return;
    }
    if (reserveInstance_ !=
            InvalidWindowsWireGuardInstanceHandle &&
        reserveAdapter_) {
        auto current = reserveAdapter_->health(reserveInstance_);
        if (!reserveInstanceBoundLocked() || current.entryLiveness == EntryLiveness::Dead) current.hardFailure = true;
        if (!standbyFresh(current)) {
            if (!current.hardFailure && current.error == WindowsWireGuardAdapterError::None) {
                return;
            }
            const auto operationKey = reserveOperationKey_;
            const auto roleGeneration = reserveWorkerGeneration_;
            const auto cleaned =
                reserveAdapter_->destroy(reserveInstance_);
            reservePreparing_ = false;
            // Keep the exact failed role until DropReserve finishes its WAL.
            // A successful native destroy alone cannot make ProtectedTerminal
            // reusable for the next prepare operation.
            standbyProtectedTerminal_ = true;
            const auto sessionError = cleaned.succeeded()
                ? current.error == WindowsWireGuardAdapterError::None
                    ? LocalAgentSessionError::HealthUnavailable : LocalAgentSessionError::AdapterFailure
                : LocalAgentSessionError::CleanupFailure;
            const auto adapterError = cleaned.succeeded()
                ? current.error
                : cleaned.error;
            if (cleaned.succeeded()) {
                reserveInstance_ =
                    InvalidWindowsWireGuardInstanceHandle;
                if (standbyProbe_) standbyProbe_->stop();
                reserveProbeRequest_.reset();
            }
            if (standbyJournal_) {
                static_cast<void>(standbyJournal_->markProtectedTerminal(
                    operationKey,
                    sessionError,
                    adapterError));
            }
            recordStandbyTransition(
                WindowsWireGuardStandbyOperation::PrepareReserve,
                WindowsWireGuardStandbyJournalPhase::ProtectedTerminal,
                roleGeneration,
                std::chrono::steady_clock::now(),
                sessionError,
                adapterError);
            return;
        }
        const auto validity = enforceContinuationLocked();
        if (!validity.succeeded()) {
            return;
        }
        if (standbyJournal_ &&
            standbyJournal_->markReserveReady(
                reserveOperationKey_,
                *reserveIdentity_) ==
                WindowsWireGuardStandbyJournalError::None) {
            reservePreparing_ = false;
            standbyProtectedTerminal_ = false;
            recordStandbyTransition(
                WindowsWireGuardStandbyOperation::PrepareReserve,
                WindowsWireGuardStandbyJournalPhase::ReserveReady,
                reserveIdentity_->generation,
                std::chrono::steady_clock::now());
        } else {
            standbyProtectedTerminal_ = true;
            if (standbyJournal_) {
                static_cast<void>(standbyJournal_->markProtectedTerminal(
                    reserveOperationKey_,
                    LocalAgentSessionError::JournalFailure,
                    WindowsWireGuardAdapterError::None));
            }
        }
        return;
    }
    WindowsWireGuardInstanceResult created;
    std::optional<std::uint64_t> interfaceLuid;
    WindowsWireGuardAdapterHealth health;
    WindowsWireGuardAdapterResult staleCleanup;
    bool staleCompletion = false;
    bool cleanupAmbiguous = false;
    {
        std::scoped_lock asyncLock(standbyAsyncState_->mutex);
        if (!standbyAsyncState_->completed ||
            standbyAsyncState_->generation !=
                reserveIdentity_->generation ||
            standbyAsyncState_->idempotencyKey !=
                reserveOperationKey_) {
            return;
        }
        created = standbyAsyncState_->created;
        interfaceLuid = standbyAsyncState_->interfaceLuid;
        health = standbyAsyncState_->health;
        staleCleanup = standbyAsyncState_->staleCleanup;
        staleCompletion = standbyAsyncState_->stale;
        cleanupAmbiguous = standbyAsyncState_->cleanupAmbiguous;
        standbyAsyncState_->completed = false;
    }
    if (staleCompletion) {
        if ((created.handle == InvalidWindowsWireGuardInstanceHandle && !cleanupAmbiguous) ||
            (created.handle != InvalidWindowsWireGuardInstanceHandle && staleCleanup.succeeded())) {
            reserveIdentity_.reset();
            reserveAdapter_.reset();
            reserveInstance_ = InvalidWindowsWireGuardInstanceHandle;
            if (standbyProbe_) standbyProbe_->stop();
            reserveProbeRequest_.reset();
            reserveOperationKey_.clear();
            reservePreparing_ = false;
            return;
        }
        reserveInstance_ = created.handle;
        if (reserveIdentity_.has_value()) {
            reserveIdentity_->interfaceId =
                interfaceLuid.value_or(0U);
        }
        reservePreparing_ = false;
        standbyProtectedTerminal_ = true;
        if (standbyJournal_) {
            static_cast<void>(standbyJournal_->markProtectedTerminal(
                reserveOperationKey_,
                LocalAgentSessionError::CleanupFailure,
                cleanupAmbiguous ? created.error : staleCleanup.error));
        }
        return;
    }
    const auto started = std::chrono::steady_clock::now();
    if (!created.created() || !interfaceLuid.has_value() ||
        *interfaceLuid == 0U || health.hardFailure || health.error != WindowsWireGuardAdapterError::None) {
        const auto operationKey = reserveOperationKey_;
        const auto roleGeneration = reserveWorkerGeneration_;
        // A failed create may return a quarantined handle whose exact cleanup
        // still belongs to this reserve. It is never readiness evidence.
        if (created.handle != InvalidWindowsWireGuardInstanceHandle) {
            reserveInstance_ = created.handle;
            if (reserveIdentity_.has_value()) {
                reserveIdentity_->interfaceId =
                    interfaceLuid.value_or(0U);
            }
            if (reserveProbeRequest_.has_value()) {
                reserveProbeRequest_->interfaceLuid =
                    interfaceLuid.value_or(0U);
            }
        }
        WindowsWireGuardAdapterResult cleaned{};
        if (created.handle != InvalidWindowsWireGuardInstanceHandle && reserveAdapter_) {
            cleaned = reserveAdapter_->destroy(created.handle);
        }
        reservePreparing_ = false;
        standbyProtectedTerminal_ = true;
        const auto sessionError = created.handle != InvalidWindowsWireGuardInstanceHandle &&
                !cleaned.succeeded()
            ? LocalAgentSessionError::CleanupFailure
            : created.created() && (health.hardFailure || health.error != WindowsWireGuardAdapterError::None)
                ? health.error == WindowsWireGuardAdapterError::None
                    ? LocalAgentSessionError::HealthUnavailable : LocalAgentSessionError::AdapterFailure
                : LocalAgentSessionError::AdapterFailure;
        const auto adapterError = created.handle != InvalidWindowsWireGuardInstanceHandle &&
                !cleaned.succeeded()
            ? cleaned.error
            : health.error != WindowsWireGuardAdapterError::None ? health.error : created.error;
        if (cleaned.succeeded()) {
            reserveInstance_ =
                InvalidWindowsWireGuardInstanceHandle;
            if (standbyProbe_) standbyProbe_->stop();
            reserveProbeRequest_.reset();
        }
        if (standbyJournal_) {
            static_cast<void>(standbyJournal_->markProtectedTerminal(
                operationKey,
                sessionError,
                adapterError));
        }
        recordStandbyTransition(
            WindowsWireGuardStandbyOperation::PrepareReserve,
            WindowsWireGuardStandbyJournalPhase::ProtectedTerminal,
            roleGeneration,
            started,
            sessionError,
            adapterError);
        return;
    }

    LocalAgentTunnelIdentity readyReserve = *reserveIdentity_;
    readyReserve.interfaceId = *interfaceLuid;
    reserveIdentity_ = readyReserve;
    reserveInstance_ = created.handle;
    if (reserveProbeRequest_.has_value()) {
        reserveProbeRequest_->interfaceLuid = *interfaceLuid;
    }
    if (!standbyFresh(health)) {
        return;
    }
    const auto validity = enforceContinuationLocked();
    if (!validity.succeeded()) {
        return;
    }
    if (!reserveInstanceBoundLocked() ||
        !standbyJournal_ ||
        standbyJournal_->markReserveReady(
            reserveOperationKey_,
            readyReserve) !=
            WindowsWireGuardStandbyJournalError::None) {
        if (reserveAdapter_) {
            static_cast<void>(reserveAdapter_->destroy(created.handle));
        }
        reservePreparing_ = false;
        standbyProtectedTerminal_ = true;
        if (standbyJournal_) {
            static_cast<void>(standbyJournal_->markProtectedTerminal(
                reserveOperationKey_,
                LocalAgentSessionError::JournalFailure,
                WindowsWireGuardAdapterError::None));
        }
        recordStandbyTransition(
            WindowsWireGuardStandbyOperation::PrepareReserve,
            WindowsWireGuardStandbyJournalPhase::ProtectedTerminal,
            readyReserve.generation,
            started,
            LocalAgentSessionError::JournalFailure);
        return;
    }

    reserveIdentity_ = readyReserve;
    reserveInstance_ = created.handle;
    if (reserveProbeRequest_.has_value()) {
        reserveProbeRequest_->interfaceLuid = *interfaceLuid;
    }
    reservePreparing_ = false;
    standbyProtectedTerminal_ = false;
    recordStandbyTransition(
        WindowsWireGuardStandbyOperation::PrepareReserve,
        WindowsWireGuardStandbyJournalPhase::ReserveReady,
        readyReserve.generation,
        started);
}

bool WindowsWireGuardSession::standbyMutationOrDebtLocked()
    const noexcept
{
    if (reserveIdentity_.has_value() ||
        reserveInstance_ != InvalidWindowsWireGuardInstanceHandle ||
        retiredActiveIdentity_.has_value() ||
        retiredActiveInstance_ != InvalidWindowsWireGuardInstanceHandle ||
        reservePreparing_ || standbyProtectedTerminal_) {
        return true;
    }
    if (!standbyAsyncState_) {
        return false;
    }
    std::scoped_lock asyncLock(standbyAsyncState_->mutex);
    if (standbyAsyncState_->inFlight) {
        return true;
    }
    if (!standbyAsyncState_->completed ||
        standbyAsyncState_->created.handle == InvalidWindowsWireGuardInstanceHandle) {
        return false;
    }
    return !standbyAsyncState_->stale ||
        !standbyAsyncState_->staleCleanup.succeeded();
}

LocalAgentStandbyStatus
WindowsWireGuardSession::standbyStatusLocked(
    const LocalAgentStandbyState state) const noexcept
{
    LocalAgentStandbyStatus status{.state = state};
    if (activeSelection_.has_value() &&
        activeProbeRequest_.has_value() &&
        activeGeneration_ != 0U) {
        status.active = LocalAgentTunnelIdentity{
            .selection = *activeSelection_,
            .generation = activeGeneration_,
            .interfaceId = activeProbeRequest_->interfaceLuid,
        };
    }
    if (reserveIdentity_.has_value()) {
        status.reserve = reserveIdentity_;
    }
    if (reserveProfileSupersededLocked() && state != LocalAgentStandbyState::ProtectedTerminal) {
        status.state = LocalAgentStandbyState::Dropping;
        status.detailCode = StandbyProfileSuperseded;
    } else if (state == LocalAgentStandbyState::Unavailable) {
        status.detailCode = "standby_unavailable";
    } else if (state == LocalAgentStandbyState::ProtectedTerminal) {
        status.detailCode = "standby_protected_terminal";
    }
    return status;
}

bool WindowsWireGuardSession::reserveProfileSupersededLocked() const noexcept
{
    return reserveIdentity_ && reserveIdentity_->selection.manifestVersion != stagedManifestVersion_;
}

void WindowsWireGuardSession::stagedProfileChanged() noexcept
{
    try {
        const PrimaryOperationScope operationScope(this);
        std::scoped_lock lifecycleLock(lifecycleMutex_);
        std::scoped_lock stateLock(stateMutex_);
        const auto staged = stageJournal_->load();
        if (staged.loaded()) reconcileProfileRefreshLocked(*staged.record);
    } catch (...) {
        // Prepare and promotion independently read and verify the durable stage.
    }
}

WindowsWireGuardSessionError WindowsWireGuardSession::admitStandbyProfileLocked(
    const StageProfileJournalRecord& stage, const WindowsWireGuardSessionSelection& selection,
    ProfileValidityLease& lease) noexcept
{
    if (stage.request.validity && !stage.validityAnchor)
        return WindowsWireGuardSessionError::ClockUntrusted;
    if (!validityProfile_ || validityProfile_->manifestVersion != selection.manifestVersion) {
        lease.clear();
        const auto restored = stage.validityAnchor
            ? lease.restore(stage.request.validity, *stage.validityAnchor, stage.validityAcceptancePolicy)
            : lease.begin(stage.request.validity);
        if (restored != WindowsWireGuardSessionError::None) return restored;
    }
    const auto admitted = lease.checkNewConnection();
    const auto checkpoint = lease.checkpoint();
    if (admitted == WindowsWireGuardSessionError::None && checkpoint) {
        try {
            if (stageJournal_->checkpointValidity(selection, *checkpoint) == StageProfileJournalError::None)
                return admitted;
        } catch (...) {
        }
        return WindowsWireGuardSessionError::JournalFailure;
    }
    return admitted;
}

void WindowsWireGuardSession::reconcileProfileRefreshLocked(const StageProfileJournalRecord& stage)
{
    const auto& request = stage.request;
    const auto previousStage = stagedManifestVersion_;
    stagedManifestVersion_ = request.manifestVersion;
    if (!activeSelection_ || !activeProbeRequest_ || request.localKeySource ||
        stage.legacyRetired || stage.phase == StageProfileJournalPhase::Prepared ||
        stage.result != LocalAgentError::None || stage.validityFailure != LocalAgentSessionError::None ||
        activeSelection_->profileId != request.profileId || activeSelection_->deviceId != request.deviceId ||
        activeSelection_->manifestVersion >= request.manifestVersion) return;

    const auto oldVersion = activeSelection_->manifestVersion;
    const auto reserveVersion = reserveIdentity_ ? reserveIdentity_->selection.manifestVersion : 0U;
    using Phase = diagnostics::StandbyPhase;
    using Reason = diagnostics::StandbyReason;
    // A reserve that an earlier refresh already superseded has been reported
    // for retirement and must not come back.
    if (previousStage != request.manifestVersion && reserveVersion == previousStage && rebindReserveLocked(stage)) {
        recordStandbyProfileBinding(Phase::ProfileRefresh, Reason::ReserveRebound,
            oldVersion, reserveVersion, request.manifestVersion);
    } else if (previousStage != request.manifestVersion && reserveProfileSupersededLocked()) {
        if (standbyAsyncState_) {
            std::scoped_lock asyncLock(standbyAsyncState_->mutex);
            if (standbyAsyncState_->generation == reserveWorkerGeneration_ &&
                standbyAsyncState_->idempotencyKey == reserveOperationKey_) standbyAsyncState_->canceled = true;
        }
        recordStandbyProfileBinding(Phase::ProfileRefresh, Reason::ProfileSuperseded,
            oldVersion, reserveVersion, request.manifestVersion);
    }
    const auto candidate = std::ranges::find(request.candidates, activeSelection_->candidateId,
        &AgentProfileCandidate::id);
    if (candidate != request.candidates.end() && candidate->protocol == activeProtocol_ &&
        candidate->entryCode == activeBinding_.entryCode && candidate->faultDomain == activeBinding_.faultDomain &&
        candidate->transport == activeBinding_.transport &&
        request.expectedExitRegion == activeProbeRequest_->expectedExitRegion && activeBinding_.configurationDigest) {
        const auto opened = openCredentialEnvelope(*identity_, credentialEnvelopeContext(request, *candidate),
            candidate->encryptedConfiguration);
        auto lease = validityLease_;
        auto selection = *activeSelection_;
        selection.manifestVersion = request.manifestVersion;
        if (opened.opened() && configurationDigest(*opened.plaintext) == activeBinding_.configurationDigest &&
            admitStandbyProfileLocked(stage, selection, lease) == WindowsWireGuardSessionError::None) {
            activeSelection_ = selection;
            validityProfile_ = selection;
            validityLease_ = std::move(lease);
            activeProbeRequest_->selection = std::move(selection);
            activeProbeRequest_->policy = candidate->probePolicy;
            activeProbeRequest_->operatorEgressProbe = request.operatorEgressProbe;
            static_cast<void>(armDiagnosticProbe(*healthProbe_, *activeProbeRequest_));
            recordStandbyProfileBinding(Phase::ProfileRefresh, Reason::ActiveRebound,
                oldVersion, reserveVersion, request.manifestVersion);
            return;
        }
    }
    if (previousStage != request.manifestVersion) {
        recordStandbyProfileBinding(Phase::ProfileRefresh, Reason::ActiveRetained,
            oldVersion, reserveVersion, request.manifestVersion);
    }
}

// Keeps a Ready reserve whose server and credentials the new profile repeats.
// Everything else stays superseded: a revoked or changed key must never reach
// promotion, and a reserve still being created belongs to its worker.
bool WindowsWireGuardSession::rebindReserveLocked(const StageProfileJournalRecord& stage)
{
    const auto& request = stage.request;
    if (!reserveProfileSupersededLocked() || reservePreparing_ || standbyProtectedTerminal_ ||
        retiredActiveIdentity_ || !standbyJournal_ || !reserveInstanceBoundLocked() ||
        !reserveBinding_.configurationDigest ||
        reserveIdentity_->selection.manifestVersion >= request.manifestVersion ||
        request.expectedExitRegion != reserveProbeRequest_->expectedExitRegion ||
        request.operatorEgressProbe != reserveProbeRequest_->operatorEgressProbe) return false;
    const auto candidate = std::ranges::find(request.candidates, reserveIdentity_->selection.candidateId,
        &AgentProfileCandidate::id);
    if (candidate == request.candidates.end() || candidate->protocol != reserveProtocol_ ||
        candidate->entryCode != reserveBinding_.entryCode ||
        candidate->faultDomain != reserveBinding_.faultDomain ||
        candidate->transport != reserveBinding_.transport ||
        candidate->probePolicy != reserveProbeRequest_->policy) return false;
    const auto opened = openCredentialEnvelope(*identity_, credentialEnvelopeContext(request, *candidate),
        candidate->encryptedConfiguration);
    if (!opened.opened() || configurationDigest(*opened.plaintext) != reserveBinding_.configurationDigest) return false;
    auto selection = reserveIdentity_->selection;
    selection.manifestVersion = request.manifestVersion;
    auto lease = validityLease_;
    if (admitStandbyProfileLocked(stage, selection, lease) != WindowsWireGuardSessionError::None ||
        standbyJournal_->rebindReadyReserve(reserveOperationKey_, *reserveIdentity_, request.manifestVersion) !=
            WindowsWireGuardStandbyJournalError::None) return false;
    reserveIdentity_->selection = selection;
    reserveProbeRequest_->selection = std::move(selection);
    return true;
}

void WindowsWireGuardSession::settleAbandonedStandbyCreationLocked() noexcept
{
    if (!standbyAsyncState_ || !reserveAdapter_ || reserveInstance_ != InvalidWindowsWireGuardInstanceHandle) return;
    const auto ambiguous = [this] {
        return standbyAsyncState_->cleanupAmbiguous && !standbyAsyncState_->inFlight &&
            standbyAsyncState_->created.handle == InvalidWindowsWireGuardInstanceHandle &&
            standbyAsyncState_->generation == reserveWorkerGeneration_ &&
            standbyAsyncState_->idempotencyKey == reserveOperationKey_;
    };
    {
        std::scoped_lock asyncLock(standbyAsyncState_->mutex);
        if (!ambiguous()) return;
    }
    // The engine finished the abandoned create and removed its result. The
    // reserve can be cleaned on its own, without stopping the active tunnel.
    if (!reserveAdapter_->abandonedCreationSettled()) return;
    std::scoped_lock asyncLock(standbyAsyncState_->mutex);
    if (ambiguous()) standbyAsyncState_->cleanupAmbiguous = false;
}

WindowsWireGuardAdapterResult
WindowsWireGuardSession::dropReserveInstanceLocked() noexcept
{
    const WindowsRouteDiagnosticScope routeScope(windowsRouteDiagnosticContext.reason == WindowsRouteReason::Unbound
        ? WindowsRouteReason::AdapterDestroy : windowsRouteDiagnosticContext.reason,
        reserveInstance_, reserveIdentity_ ? reserveIdentity_->generation : 0U);
    windowsRouteDiagnosticContext.roleGeneration = reserveIdentity_ ? reserveIdentity_->generation : 0U;
    bool createInFlight = false;
    bool cleanupAmbiguous = false;
    settleAbandonedStandbyCreationLocked();
    if (standbyAsyncState_) {
        std::scoped_lock asyncLock(standbyAsyncState_->mutex);
        if (reservePreparing_ &&
            reserveInstance_ ==
                InvalidWindowsWireGuardInstanceHandle &&
            standbyAsyncState_->completed &&
            standbyAsyncState_->generation ==
                reserveWorkerGeneration_ &&
            standbyAsyncState_->idempotencyKey ==
                reserveOperationKey_) {
            if (standbyAsyncState_->created.handle != InvalidWindowsWireGuardInstanceHandle &&
                (!standbyAsyncState_->stale ||
                    !standbyAsyncState_->staleCleanup.succeeded())) {
                reserveInstance_ =
                    standbyAsyncState_->created.handle;
                if (reserveIdentity_.has_value()) {
                    reserveIdentity_->interfaceId =
                        standbyAsyncState_->interfaceLuid.value_or(0U);
                }
                if (reserveProbeRequest_.has_value()) {
                    reserveProbeRequest_->interfaceLuid =
                        standbyAsyncState_->interfaceLuid.value_or(0U);
                }
            } else if (standbyAsyncState_->stale &&
                standbyAsyncState_->staleCleanup.succeeded() &&
                !standbyAsyncState_->cleanupAmbiguous) {
                reserveIdentity_.reset();
                reserveAdapter_.reset();
                if (standbyProbe_) standbyProbe_->stop();
                reserveProbeRequest_.reset();
                reserveOperationKey_.clear();
                reservePreparing_ = false;
            }
            standbyAsyncState_->completed = false;
        }
        cleanupAmbiguous = standbyAsyncState_->generation == reserveWorkerGeneration_ &&
            standbyAsyncState_->idempotencyKey == reserveOperationKey_ &&
            standbyAsyncState_->cleanupAmbiguous;
        standbyAsyncState_->canceled = true;
        standbyAsyncState_->generation = reserveWorkerGeneration_;
        standbyAsyncState_->idempotencyKey = reserveOperationKey_;
        createInFlight = standbyAsyncState_->inFlight;
    }
    WindowsWireGuardAdapterResult result{};
    if (reserveInstance_ !=
        InvalidWindowsWireGuardInstanceHandle) {
        result = reserveAdapter_
            ? reserveAdapter_->destroy(reserveInstance_)
            : WindowsWireGuardAdapterResult{
                  .error =
                      WindowsWireGuardAdapterError::CleanupFailure};
    } else if (!createInFlight && cleanupAmbiguous) {
        // Sentinel destroy cannot prove absence of an operation whose create
        // timed out without a handle. Preserve its role until Stop has removed
        // active and the registry proves cleanup of every owned role/debt.
        if (activeSelection_ || activeInstance_ != InvalidWindowsWireGuardInstanceHandle) {
            result.error = WindowsWireGuardAdapterError::CleanupFailure;
        } else {
            result = adapters_->destroyAll();
            if (result.succeeded() && adapters_->hasInstances())
                result.error = WindowsWireGuardAdapterError::CleanupFailure;
        }
    } else if (!createInFlight && reserveAdapter_ && standbyProtectedTerminal_) {
        // Native create returns a quarantine handle for retained network debt.
        // For a no-handle failure, sentinel destroy validates its readable
        // journal without sweeping the shared active. Native creation preflight
        // still refuses a pending driver operation on a later prepare.
        result = reserveAdapter_->destroy(InvalidWindowsWireGuardInstanceHandle);
    }
    if (result.succeeded() && !createInFlight) {
        reserveIdentity_.reset();
        reserveAdapter_.reset();
        reserveInstance_ = InvalidWindowsWireGuardInstanceHandle;
        if (standbyProbe_) standbyProbe_->stop();
        reserveProbeRequest_.reset();
        reserveOperationKey_.clear();
        reservePreparing_ = false;
    } else if (result.succeeded()) {
        reservePreparing_ = true;
        result.error = WindowsWireGuardAdapterError::CleanupFailure;
    }
    return result;
}

WindowsWireGuardSessionResult
WindowsWireGuardSession::finishStandbyStopLocked(
    const bool finalizeJournal) noexcept
{
    try {
    if (!standbyJournal_ && !retiredActiveIdentity_.has_value()) {
        if (finalizeJournal) {
            standbyProtectedTerminal_ = false;
        }
        return {};
    }
    if (activeSelection_.has_value() ||
        activeInstance_ != InvalidWindowsWireGuardInstanceHandle) {
        return {.error = WindowsWireGuardSessionError::CleanupFailure};
    }
    const auto reserveReleased = dropReserveInstanceLocked();
    if (!reserveReleased.succeeded()) {
        standbyProtectedTerminal_ = true;
        return adapterFailure(
            reserveReleased, WindowsWireGuardSessionError::CleanupFailure);
    }
    if (retiredActiveInstance_ != InvalidWindowsWireGuardInstanceHandle) {
        const auto retiredReleased = retiredActiveAdapter_
            ? retiredActiveAdapter_->destroy(retiredActiveInstance_)
            : WindowsWireGuardAdapterResult{
                  .error = WindowsWireGuardAdapterError::CleanupFailure};
        if (!retiredReleased.succeeded()) {
            standbyProtectedTerminal_ = true;
            return adapterFailure(
                retiredReleased, WindowsWireGuardSessionError::CleanupFailure);
        }
        retiredActiveIdentity_.reset();
        retiredActiveAdapter_.reset();
        retiredActiveInstance_ = InvalidWindowsWireGuardInstanceHandle;
    }
    // This also checks adapter-owned cleanup debt from a failed create or a
    // partially published promotion. Empty instance enumeration alone cannot
    // prove that the network journal and exact endpoint permits were cleaned.
    const auto allReleased = adapters_->destroyAll();
    if (!allReleased.succeeded() || adapters_->hasInstances()) {
        standbyProtectedTerminal_ = true;
        return adapterFailure(
            allReleased.succeeded()
                ? WindowsWireGuardAdapterResult{
                      .error = WindowsWireGuardAdapterError::CleanupFailure}
                : allReleased,
            WindowsWireGuardSessionError::CleanupFailure);
    }
    if (!finalizeJournal) {
        return {};
    }
    if (standbyJournal_ &&
        standbyJournal_->markRecoveredAfterCleanup() !=
            WindowsWireGuardStandbyJournalError::None) {
        standbyProtectedTerminal_ = true;
        return {.error = WindowsWireGuardSessionError::JournalFailure};
    }
    standbyProtectedTerminal_ = false;
    return {};
    } catch (...) {
        standbyProtectedTerminal_ = true;
        return {.error = WindowsWireGuardSessionError::JournalFailure};
    }
}

WindowsWireGuardSessionResult
WindowsWireGuardSession::finishUnpreparedStopLocked(
    const std::string& idempotencyKey) noexcept
{
    try {
    standbyProtectedTerminal_ = true;
    healthProbe_->stop();
    activeProbeRequest_.reset();
    const auto released = releaseActiveInstanceLocked();
    if (!released.succeeded()) {
        return adapterFailure(released, WindowsWireGuardSessionError::CleanupFailure);
    }
    activeSelection_.reset();
    activeNetworkScopeId_.reset();
    const auto nativeCleaned = finishStandbyStopLocked(false);
    if (!nativeCleaned.succeeded()) {
        return nativeCleaned;
    }
    // A failed mirror may already have stored B while memory still names A.
    // Neither journal conflict nor unreadable durable state prevents removal
    // of these owned roles. It does prevent completing their WAL or releasing
    // global protection until this authoritative receipt can be reconciled.
    const auto durable = sessionJournal_->load();
    if (!durable.loaded()) {
        return {.error = WindowsWireGuardSessionError::JournalFailure};
    }
    const auto selection = durable.record->selection;
    const bool durableDisconnect = durable.record->operation ==
            WindowsWireGuardSessionOperation::Disconnect;
    const bool sameDisconnect = durableDisconnect &&
        durable.record->idempotencyKey == idempotencyKey;
    const auto cleanupReceiptKey = durableDisconnect
        ? durable.record->idempotencyKey : idempotencyKey;
    if (durableDisconnect) {
        // Stop can be retried with a different operation key after a failed
        // receipt write left the old Disconnect Prepared. ACK cannot advance
        // Prepared; proven cleanup must recover that old receipt first.
        if (sessionJournal_->markRecovered(cleanupReceiptKey) !=
                WindowsWireGuardSessionJournalError::None ||
            sessionJournal_->markAcknowledged(cleanupReceiptKey) !=
                WindowsWireGuardSessionJournalError::None) {
            return {.error = WindowsWireGuardSessionError::JournalFailure};
        }
    } else if (durable.record->state !=
            WindowsWireGuardConnectionState::Disconnected) {
        if ((!sameDisconnect &&
                sessionJournal_->markAcknowledged(durable.record->idempotencyKey) !=
                    WindowsWireGuardSessionJournalError::None) ||
            sessionJournal_->prepare(
                WindowsWireGuardSessionOperation::Disconnect,
                idempotencyKey, selection) !=
                WindowsWireGuardSessionJournalError::None ||
            sessionJournal_->markApplied(
                idempotencyKey, WindowsWireGuardSessionError::None,
                WindowsWireGuardAdapterError::None,
                WindowsWireGuardConnectionState::Disconnected) !=
                WindowsWireGuardSessionJournalError::None) {
            return {.error = WindowsWireGuardSessionError::JournalFailure};
        }
    } else if (sessionJournal_->markRecovered(durable.record->idempotencyKey) !=
            WindowsWireGuardSessionJournalError::None ||
        sessionJournal_->markAcknowledged(durable.record->idempotencyKey) !=
            WindowsWireGuardSessionJournalError::None) {
        return {.error = WindowsWireGuardSessionError::JournalFailure};
    }
    const auto reconciled = sessionJournal_->load();
    if (!reconciled.loaded() ||
        reconciled.record->state != WindowsWireGuardConnectionState::Disconnected ||
        reconciled.record->selection != selection ||
        ((durableDisconnect || durable.record->state !=
                WindowsWireGuardConnectionState::Disconnected) &&
            (reconciled.record->operation != WindowsWireGuardSessionOperation::Disconnect ||
                reconciled.record->idempotencyKey != cleanupReceiptKey ||
                reconciled.record->result != WindowsWireGuardSessionError::None))) {
        return {.error = WindowsWireGuardSessionError::JournalFailure};
    }
    return finishStandbyStopLocked();
    } catch (...) {
        standbyProtectedTerminal_ = true;
        return {.error = WindowsWireGuardSessionError::JournalFailure};
    }
}

bool WindowsWireGuardSession::instanceBoundLocked(
    const WindowsWireGuardSessionSelection& selection)
    const noexcept
{
    return adapter_ &&
        adapterForCandidate(activeProtocol_) == adapter_ &&
        activeInstance_ !=
            InvalidWindowsWireGuardInstanceHandle &&
        activeProbeRequest_.has_value() &&
        adapter_->candidateId(activeInstance_) ==
            std::optional<std::string>{
                selection.candidateId} &&
        activeProbeRequest_->selection == selection &&
        adapter_->interfaceLuid(activeInstance_) ==
            std::optional<std::uint64_t>{
                activeProbeRequest_->interfaceLuid};
}

bool WindowsWireGuardSession::reserveInstanceBoundLocked() const noexcept
{
    return reserveAdapter_ && reserveIdentity_ && reserveProbeRequest_ &&
        adapterForCandidate(reserveProtocol_) == reserveAdapter_ &&
        reserveInstance_ != InvalidWindowsWireGuardInstanceHandle &&
        isValidLocalAgentTunnelIdentity(*reserveIdentity_, true) &&
        reserveProbeRequest_->selection == reserveIdentity_->selection &&
        reserveProbeRequest_->interfaceLuid == reserveIdentity_->interfaceId &&
        reserveAdapter_->candidateId(reserveInstance_) ==
            std::optional<std::string>{reserveIdentity_->selection.candidateId} &&
        reserveAdapter_->interfaceLuid(reserveInstance_) ==
            std::optional<std::uint64_t>{reserveIdentity_->interfaceId} &&
        (!activeProbeRequest_ || activeProbeRequest_->interfaceLuid != reserveIdentity_->interfaceId);
}

void WindowsWireGuardSession::
    invalidateConnectWatchdogLocked() noexcept
{
    ++connectWatchdogGeneration_;
    connectWatchdogPending_ = false;
    connectHealthEstablished_ = false;
    retirementRetry_.reset();
    unavailableUnderlayDeadline_.reset();
    nativeReadbackFailures_.reset();
    activeConnectIdempotencyKey_.clear();
    primaryTransportEligible_ = false;
    primaryTransportAcknowledged_ = false;
    primaryTransportConnectKey_.clear();
    diagnosticOwnerObservation_.reset();
}

void WindowsWireGuardSession::resetConnectCancellation() noexcept
{
    for (const auto& registration : adapters_->registrations())
        registration.adapter->resetConnectCancellation();
    connectCancellationRequested_.store(false, std::memory_order_release);
}

void WindowsWireGuardSession::requestConnectCancellation() noexcept
{
    connectCancellationRequested_.store(true, std::memory_order_release);
    for (const auto& registration : adapters_->registrations())
        registration.adapter->requestConnectCancellation();
}

WindowsWireGuardSessionResult
WindowsWireGuardSession::enforceContinuationLocked() noexcept
{
    if (retirementRetry_) return {.error = WindowsWireGuardSessionError::CleanupFailure};
    if (!activeSelection_.has_value()) {
        return {};
    }
    const auto error = checkProfileValidityLocked(!connectHealthEstablished_);
    return error == WindowsWireGuardSessionError::None
        ? WindowsWireGuardSessionResult{}
        : terminateConnectLocked(
              activeConnectIdempotencyKey_, error);
}

WindowsWireGuardSessionError
WindowsWireGuardSession::beginOwnLocalNetworkLeaseLocked(
    const std::optional<OwnWireGuardLocalNetwork>& own) noexcept
{
    if (!own || !own->rosterExpiresAtUnixSeconds) {
        ownLocalNetworkLease_.reset();
        return WindowsWireGuardSessionError::None;
    }
    const auto sample = ownLocalNetworkClock_ ? ownLocalNetworkClock_->sample() : std::nullopt;
    if (!sample || !isValidProfileValidityClockSample(*sample)) return WindowsWireGuardSessionError::ClockUntrusted;
    const auto expiry = *own->rosterExpiresAtUnixSeconds;
    if (expiry <= sample->wallUnixSeconds) return WindowsWireGuardSessionError::ProfileExpired;
    const auto remaining = expiry - sample->wallUnixSeconds;
    if (remaining > MaximumOwnLocalNetworkLeaseSeconds || sample->elapsedMilliseconds >
            (std::numeric_limits<std::uint64_t>::max)() - remaining * 1000U)
        return WindowsWireGuardSessionError::ClockUntrusted;
    ownLocalNetworkLease_ = OwnLocalNetworkLease{.expiresAtUnixSeconds = expiry,
        .deadlineElapsedMilliseconds = sample->elapsedMilliseconds + remaining * 1000U, .lastSample = *sample};
    return WindowsWireGuardSessionError::None;
}

void WindowsWireGuardSession::retireRecoveredOwnLocalNetworkStageLocked() noexcept
{
    recoveredOwnLocalNetworkStage_.reset();
    ownLocalNetworkRecoveryUncertain_ = true;
    try {
        const auto saved = stageJournal_->load();
        if (saved.error == StageProfileJournalError::NotFound) { ownLocalNetworkRecoveryUncertain_ = false; return; }
        if (!saved.loaded()) return;
        ownLocalNetworkRecoveryUncertain_ = false;
        if (!saved.record->request.localKeySource) return;
        const auto& request = saved.record->request;
        for (const auto& candidate : request.candidates) {
            const auto* descriptor = findProtocolDescriptor(candidate.protocol);
            if (!descriptor || descriptor->engine != ProtocolEngineKind::WireGuard) continue;
            // Retire recovered native authority without decrypting it. The
            // activation fence applies only if its actual validated payload
            // has dynamic members; control-only bootstrap remains usable.
            recoveredOwnLocalNetworkStage_ = WindowsWireGuardSessionSelection{.profileId = request.profileId,
                .deviceId = request.deviceId,.manifestVersion = request.manifestVersion};
            return;
        }
    } catch (...) {
        ownLocalNetworkRecoveryUncertain_ = true;
        // An unreadable recovery state never authorizes dynamic activation.
    }
}

WindowsWireGuardSessionError
WindowsWireGuardSession::checkOwnLocalNetworkLeaseLocked() noexcept
{
    if (!ownLocalNetworkLease_) return WindowsWireGuardSessionError::None;
    const auto sample = ownLocalNetworkClock_ ? ownLocalNetworkClock_->sample() : std::nullopt;
    auto& lease = *ownLocalNetworkLease_;
    if (!sample || !isValidProfileValidityClockSample(*sample) || sample->bootId != lease.lastSample.bootId ||
        sample->elapsedMilliseconds < lease.lastSample.elapsedMilliseconds ||
        sample->wallUnixSeconds < lease.lastSample.wallUnixSeconds)
        return WindowsWireGuardSessionError::ClockUntrusted;
    lease.lastSample = *sample;
    return sample->elapsedMilliseconds >= lease.deadlineElapsedMilliseconds ||
            sample->wallUnixSeconds >= lease.expiresAtUnixSeconds
        ? WindowsWireGuardSessionError::ProfileExpired : WindowsWireGuardSessionError::None;
}

WindowsWireGuardSessionError
WindowsWireGuardSession::checkProfileValidityLocked(const bool newConnection) noexcept
{
    const auto own = checkOwnLocalNetworkLeaseLocked();
    if (own != WindowsWireGuardSessionError::None) return own;
    const auto result = newConnection ? validityLease_.checkNewConnection()
                                      : validityLease_.checkContinuation();
    if (result != WindowsWireGuardSessionError::None) {
        return result;
    }
    const auto checkpoint = validityLease_.checkpoint();
    if (!checkpoint.has_value()) {
        return result;
    }
    // The signed deadlines above are checked on every call. An established
    // tunnel revisits the protected journal only after its high water moved.
    if (!newConnection && validityProfile_.has_value() && journalledValidity_.has_value() &&
        journalledValidity_->covers(*validityProfile_, *checkpoint)) {
        return result;
    }
    journalledValidity_.reset();
    try {
        if (validityProfile_.has_value() &&
            stageJournal_->checkpointValidity(*validityProfile_, *checkpoint) ==
                StageProfileJournalError::None) {
            journalledValidity_ = JournalledValidity{*validityProfile_, *checkpoint};
            return result;
        }
    } catch (...) {
    }
    return WindowsWireGuardSessionError::JournalFailure;
}

WindowsWireGuardSessionError
WindowsWireGuardSession::recordValidityFailureLocked(
    const WindowsWireGuardSessionSelection& selection,
    const WindowsWireGuardSessionError failure) noexcept
{
    if (failure != WindowsWireGuardSessionError::ProfileExpired &&
        failure != WindowsWireGuardSessionError::ClockUntrusted) {
        return failure;
    }
    try {
        if (stageJournal_->invalidateValidity(selection, failure) ==
            StageProfileJournalError::None) {
            return failure;
        }
    } catch (...) {
    }
    recoveryCompleted_ = false;
    return WindowsWireGuardSessionError::JournalFailure;
}

WindowsWireGuardSessionResult
WindowsWireGuardSession::terminateConnectLocked(
    std::string idempotencyKey,
    const WindowsWireGuardSessionError reason,
    const bool prepared,
    const std::uint64_t readinessMissing,
    const WindowsWireGuardAdapterError nativeError) noexcept
{
    const WindowsRouteDiagnosticScope routeScope(WindowsRouteReason::SessionFailure,
        activeInstance_, activeGeneration_);
    if (nativeError != WindowsWireGuardAdapterError::None)
        terminalAdapterError_ = nativeError;
    terminalSessionError_ = reason;
    // This path also runs with the GUI absent. Enqueue only public enum values;
    // the diagnostic writer must never join the deadline/cleanup critical path.
    const auto event =
        reason == WindowsWireGuardSessionError::ProfileExpired ||
                reason == WindowsWireGuardSessionError::ConnectDeadlineExceeded
            ? diagnostics::Event::DeadlineExpired : diagnostics::Event::RuntimeFailure;
    if (readinessMissing != 0U) {
        diagnostics::record(event, {
            {diagnostics::Field::AgentError, static_cast<std::uint64_t>(reason)},
            {diagnostics::Field::ReadinessMissing, readinessMissing},
        });
    } else {
        diagnostics::record(event,
            {{diagnostics::Field::AgentError, static_cast<std::uint64_t>(reason)}});
    }
    const bool validityRecorded = !validityProfile_.has_value() ||
        recordValidityFailureLocked(*validityProfile_, reason) == reason;
    healthProbe_->stop();
    activeProbeRequest_.reset();
    WindowsWireGuardAdapterResult reserveCleaned{};
    bool standbyCleanupCheckpointed = true;
    if (reserveIdentity_.has_value() || reservePreparing_ ||
        reserveInstance_ != InvalidWindowsWireGuardInstanceHandle) {
        const auto reserveKey = reserveOperationKey_;
        reserveCleaned = dropReserveInstanceLocked();
        if (!reserveCleaned.succeeded()) {
            standbyProtectedTerminal_ = true;
            if (standbyJournal_ && !reserveKey.empty()) {
                static_cast<void>(
                    standbyJournal_->markProtectedTerminal(
                        reserveKey,
                        WindowsWireGuardSessionError::CleanupFailure,
                        reserveCleaned.error));
            }
        } else {
            if (standbyJournal_ && !reserveKey.empty() &&
                standbyJournal_->markRecoveredAfterCleanup() != WindowsWireGuardStandbyJournalError::None) {
                standbyCleanupCheckpointed = false;
            }
            standbyProtectedTerminal_ = !standbyCleanupCheckpointed;
        }
    }
    const auto cleaned = releaseActiveInstanceLocked();
    const auto terminalError = !standbyCleanupCheckpointed
        ? WindowsWireGuardSessionError::JournalFailure
        : reserveCleaned.succeeded() && cleaned.succeeded()
            ? reason
            : WindowsWireGuardSessionError::CleanupFailure;
    const auto cleanupAdapterError = reserveCleaned.succeeded() ? cleaned.error : reserveCleaned.error;
    const WindowsWireGuardSessionResult result{
        .error = terminalError,
        .adapterError = terminalError == WindowsWireGuardSessionError::AdapterFailure &&
                cleanupAdapterError == WindowsWireGuardAdapterError::None
            ? nativeError : cleanupAdapterError,
    };
    const auto state = result.error !=
            WindowsWireGuardSessionError::CleanupFailure
        ? WindowsWireGuardConnectionState::Disconnected
        : WindowsWireGuardConnectionState::CleanupRequired;
    const auto finish = [state](const WindowsWireGuardSessionResult outcome) noexcept {
        diagnostics::record(diagnostics::Event::SessionStateChanged, {
            {diagnostics::Field::AgentError, static_cast<std::uint64_t>(outcome.error)},
            {diagnostics::Field::Error, static_cast<std::uint64_t>(outcome.adapterError)},
            {diagnostics::Field::ConnectionState, static_cast<std::uint64_t>(state)},
        });
        return outcome;
    };
    const bool nativeCleanupRequired = !cleaned.succeeded() || !reserveCleaned.succeeded();
    const bool lostEstablishedEntry = connectHealthEstablished_ &&
        (reason == WindowsWireGuardSessionError::HealthUnavailable || reason == WindowsWireGuardSessionError::AdapterFailure);
    if (!prepared && connectWatchdogPending_ && (lostEstablishedEntry || retirementRetry_) && nativeCleanupRequired) {
        retirementRetry_ = RetirementRetry{reason, nativeError, diagnosticClock_->now() + WireGuardOnlineNativePollInterval};
    } else {
        retirementRetry_.reset();
        connectWatchdogPending_ = false;
        activeConnectIdempotencyKey_.clear();
    }
    connectHealthEstablished_ = false;
    unavailableUnderlayDeadline_.reset();
    nativeReadbackFailures_.reset();
    primaryTransportEligible_ = false;
    primaryTransportAcknowledged_ = false;
    primaryTransportConnectKey_.clear();
    if (cleaned.succeeded()) {
        activeSelection_.reset();
        activeNetworkScopeId_.reset();
    }
    try {
        const auto persisted = prepared
            ? sessionJournal_->markApplied(
                  idempotencyKey, result.error,
                  result.adapterError, state)
            : sessionJournal_->markConnectTerminated(
                  idempotencyKey, result.error,
                  result.adapterError, state);
        if (persisted !=
            WindowsWireGuardSessionJournalError::None) {
            recoveryCompleted_ = false;
            return finish({
                .error =
                    WindowsWireGuardSessionError::JournalFailure,
                .adapterError = result.adapterError,
            });
        }
        if (!validityRecorded) {
            recoveryCompleted_ = false;
            return finish({.error = WindowsWireGuardSessionError::JournalFailure,
                .adapterError = result.adapterError});
        }
    } catch (...) {
        recoveryCompleted_ = false;
        return finish({
            .error =
                WindowsWireGuardSessionError::JournalFailure,
            .adapterError = result.adapterError,
        });
    }
    if (cleaned.succeeded() && reserveCleaned.succeeded()) {
        const auto releaseError =
            releaseGlobalGuardAfterDisconnectedFailureLocked(
                GlobalGuardReleaseReason::FailedConnectTerminal);
        if (releaseError != WindowsWireGuardSessionError::None &&
            releaseError != WindowsWireGuardSessionError::HealthUnavailable) {
            return finish({.error = releaseError});
        }
        // Coordinator authorization may deliberately defer this release.
        // Its protected diagnostic/status retains that separate obligation;
        // the failed connection must retain its actual native cause.
    }
    return finish(result);
}

WindowsWireGuardSessionError
WindowsWireGuardSession::
    releaseGlobalGuardAfterDisconnectedFailureLocked(
        const GlobalGuardReleaseReason reason,
        const bool skipSuccessfulReleaseProtection,
        const bool standbyCleanupProven,
        const std::function<bool()>* const startupProtectionCleanup) noexcept
{
    const auto& protectionCleanup = startupProtectionCleanup ? *startupProtectionCleanup : releaseGlobalGuard_;
    if (!protectionCleanup) return startupProtectionCleanup ? WindowsWireGuardSessionError::HealthUnavailable
                                                           : WindowsWireGuardSessionError::None;
    try {
        if (!recoveryCompleted_ || activeSelection_.has_value() ||
            standbyMutationOrDebtLocked() ||
            activeInstance_ != InvalidWindowsWireGuardInstanceHandle) {
            return WindowsWireGuardSessionError::HealthUnavailable;
        }
        for (const auto& registration : adapters_->registrations()) {
            if (!registration.adapter->instances().empty()) {
                return WindowsWireGuardSessionError::HealthUnavailable;
            }
        }
    } catch (...) {
        return WindowsWireGuardSessionError::HealthUnavailable;
    }
    WindowsWireGuardSessionJournalLoad durable;
    try {
        durable = sessionJournal_->load();
    } catch (...) {
        return WindowsWireGuardSessionError::JournalFailure;
    }
    const auto operation = reason == GlobalGuardReleaseReason::FailedConnectTerminal
        ? 3U : 4U;
    const bool missingCleanRecoveryJournal =
        reason == GlobalGuardReleaseReason::RecoveryCleanDisconnected &&
        durable.error == WindowsWireGuardSessionJournalError::NotFound &&
        (!standbyJournal_ || standbyCleanupProven);
    if (durable.error == WindowsWireGuardSessionJournalError::NotFound &&
        !missingCleanRecoveryJournal) {
        return WindowsWireGuardSessionError::None;
    }
    if (!missingCleanRecoveryJournal) {
        if (!durable.loaded()) {
            return WindowsWireGuardSessionError::JournalFailure;
        }
        const bool failedConnectTerminal =
            durable.record->operation == WindowsWireGuardSessionOperation::Connect &&
            durable.record->state == WindowsWireGuardConnectionState::Disconnected &&
            durable.record->result != WindowsWireGuardSessionError::None &&
            durable.record->result != WindowsWireGuardSessionError::CleanupFailure;
        const bool cleanRecoveryDisconnected =
            reason == GlobalGuardReleaseReason::RecoveryCleanDisconnected &&
            durable.record->phase != WindowsWireGuardSessionJournalPhase::Prepared &&
            durable.record->state == WindowsWireGuardConnectionState::Disconnected &&
            (startupProtectionCleanup || !(skipSuccessfulReleaseProtection ||
              (durable.record->operation ==
                      WindowsWireGuardSessionOperation::ReleaseProtection &&
                   durable.record->result == WindowsWireGuardSessionError::None)));
        if (reason == GlobalGuardReleaseReason::FailedConnectTerminal
                ? !failedConnectTerminal : !cleanRecoveryDisconnected) {
            return startupProtectionCleanup ? WindowsWireGuardSessionError::HealthUnavailable
                                            : WindowsWireGuardSessionError::None;
        }
    }
    if (standbyJournal_) {
        WindowsWireGuardStandbyJournalLoad standby;
        try {
            standby = standbyJournal_->load();
        } catch (...) {
            return WindowsWireGuardSessionError::JournalFailure;
        }
        if (standby.error != WindowsWireGuardStandbyJournalError::NotFound) {
            if (!standby.loaded()) {
                return WindowsWireGuardSessionError::JournalFailure;
            }
            const auto& record = *standby.record;
            const bool protectedStandbyDebt =
                record.protectedTerminal ||
                record.phase ==
                    WindowsWireGuardStandbyJournalPhase::ProtectedTerminal;
            const bool receiptOnly = record.acknowledged ||
                record.phase ==
                    WindowsWireGuardStandbyJournalPhase::DropApplied;
            if (protectedStandbyDebt || !receiptOnly) {
                return WindowsWireGuardSessionError::HealthUnavailable;
            }
        }
    }
    try {
        const bool released = protectionCleanup();
        diagnostics::record(diagnostics::Event::ProtectionRelease, {
            {diagnostics::Field::Operation, operation},
            {diagnostics::Field::Success, released ? 1U : 0U},
            {diagnostics::Field::AgentError,
                static_cast<std::uint64_t>(
                    released ? WindowsWireGuardSessionError::None
                             : WindowsWireGuardSessionError::HealthUnavailable)},
        });
        return released ? WindowsWireGuardSessionError::None
                        : WindowsWireGuardSessionError::HealthUnavailable;
    } catch (...) {
        diagnostics::record(diagnostics::Event::ProtectionRelease, {
            {diagnostics::Field::Operation, operation},
            {diagnostics::Field::Success, 0U},
            {diagnostics::Field::AgentError,
                static_cast<std::uint64_t>(
                    WindowsWireGuardSessionError::HealthUnavailable)},
        });
        return WindowsWireGuardSessionError::HealthUnavailable;
    }
}

WindowsWireGuardSessionResult
WindowsWireGuardSession::armConnectWatchdogLocked(
    const StageProfileRequest& request,
    const WindowsWireGuardSessionSelection& selection,
    const std::string& idempotencyKey) noexcept
{
    const auto validity = checkProfileValidityLocked(true);
    if (validity != WindowsWireGuardSessionError::None) {
        return terminateConnectLocked(idempotencyKey, validity);
    }
    if (request.connectGraceSeconds <
            MinimumConnectGraceSeconds ||
        request.connectGraceSeconds >
            MaximumConnectGraceSeconds) {
        return terminateConnectLocked(
            idempotencyKey,
            WindowsWireGuardSessionError::HealthUnavailable);
    }
    ++connectWatchdogGeneration_;
    const std::uint64_t generation =
        connectWatchdogGeneration_;
    connectWatchdogPending_ = true;
    connectWatchdogArmedAt_ = connectMonotonicNow_();
    standbyHandoverDeadline_.reset();
    activeConnectGrace_ = std::max<std::chrono::steady_clock::duration>(
        ConnectLinkDeadline, std::chrono::seconds(request.connectGraceSeconds));
    connectHealthEstablished_ = false;
    activeConnectIdempotencyKey_ = idempotencyKey;
    primaryTransportEligible_ = false;
    primaryTransportAcknowledged_ = false;
    primaryTransportConnectKey_ = idempotencyKey;
    const bool armed = connectWatchdog_->arm(
        activeConnectGrace_,
        [this,
         generation,
         idempotencyKey,
         selection](const bool deadlineReached) {
            return evaluateConnectWatchdog(
                generation,
                idempotencyKey,
                selection,
                deadlineReached);
        });
    if (!armed) {
        ++connectWatchdogGeneration_;
        return terminateConnectLocked(
            idempotencyKey,
            WindowsWireGuardSessionError::HealthUnavailable);
    }
    const auto candidate = std::ranges::find_if(request.candidates,
        [&selection](const auto& value) { return value.id == selection.candidateId; });
    const auto* protocol = candidate == request.candidates.end()
        ? nullptr : findProtocolDescriptor(candidate->protocol);
    primaryTransportEligible_ = protocol != nullptr;
    diagnostics::record(diagnostics::Event::SessionStateChanged, {
        {diagnostics::Field::ConnectionState,
            static_cast<std::uint64_t>(WindowsWireGuardConnectionState::Connected)},
        {diagnostics::Field::Ready, 0U},
        {diagnostics::Field::Protocol, protocol ? static_cast<std::uint64_t>(protocol->engine) + 1U : 0U},
    });
    return {};
}

WindowsWireGuardConnectWatchdogDecision
WindowsWireGuardSession::evaluateConnectWatchdog(
    const std::uint64_t generation,
    std::string idempotencyKey,
    WindowsWireGuardSessionSelection selection,
    const bool deadlineReached) noexcept
{
    const PrimaryOperationScope operationScope(this);
    try {
        std::scoped_lock stateLock(stateMutex_);
        if (!connectWatchdogPending_ || generation != connectWatchdogGeneration_ ||
            activeConnectIdempotencyKey_ != idempotencyKey) {
            return WindowsWireGuardConnectWatchdogDecision::Stop;
        }
        const auto retirementDecision = [this] {
            return retirementRetry_ ? WindowsWireGuardConnectWatchdogDecision::Continue
                                    : WindowsWireGuardConnectWatchdogDecision::Stop;
        };
        if (retirementRetry_) {
            const auto retry = *retirementRetry_;
            if (diagnosticClock_->now() >= retry.nextAttempt) {
                static_cast<void>(terminateConnectLocked(idempotencyKey, retry.reason, false, 0U, retry.nativeError));
            }
            return retirementDecision();
        }
        if (!activeSelection_ || activeSelection_->candidateId != selection.candidateId) {
            return WindowsWireGuardConnectWatchdogDecision::Stop;
        }

        if (connectCancellationRequested_.load(std::memory_order_acquire)) {
            static_cast<void>(terminateConnectLocked(idempotencyKey,
                WindowsWireGuardSessionError::ConnectDeadlineExceeded));
            return retirementDecision();
        }

        const auto validity = checkProfileValidityLocked(!connectHealthEstablished_);
        if (validity != WindowsWireGuardSessionError::None) {
            static_cast<void>(terminateConnectLocked(
                idempotencyKey, validity));
            return retirementDecision();
        }

        if (unavailableUnderlayDeadline_ && diagnosticClock_->now() >= *unavailableUnderlayDeadline_) {
            unavailableUnderlayDeadline_.reset();
            const auto scope = activeEndpointAddress_
                ? networkScopeProvider_->currentScopeForEndpoint(*activeEndpointAddress_)
                : networkScopeProvider_->currentScope();
            const bool recoveredScope = scope.status == failover::NetworkScopeStatus::Available &&
                failover::isValidNetworkScopeId(scope.scopeId);
            if (!recoveredScope || scope.scopeId != activeNetworkScopeId_) {
                if (instanceBoundLocked(*activeSelection_)) {
                    const auto native = observeOwnerNativeHealthLocked();
                    const auto now = diagnosticClock_->now();
                    const bool recentReceive = activePeerRxProofAt_ && now >= *activePeerRxProofAt_ &&
                        now - *activePeerRxProofAt_ <= WireGuardOnlineNativePollInterval;
                    const bool userspaceAlive = activeProbeRequest_->requireTcpEgress &&
                        native.entryLiveness == EntryLiveness::Alive;
                    // A recovered endpoint route does not need an idle peer
                    // to send traffic. Exact ownership and health still apply.
                    if (ownerEntryReadyLocked(native) && !native.entryProbeUnanswered &&
                        (recoveredScope || recentReceive || userspaceAlive)) {
                        if (recoveredScope) {
                            activeNetworkScopeId_ = scope.scopeId;
                        } else {
                            unavailableUnderlayDeadline_ = now + WireGuardOnlineNativePollInterval;
                        }
                        return WindowsWireGuardConnectWatchdogDecision::Continue;
                    }
                }
                static_cast<void>(terminateConnectLocked(idempotencyKey, WindowsWireGuardSessionError::HealthUnavailable));
                return retirementDecision();
            }
        }

        // Cancellation and signed validity retain the 250 ms timer above.
        // Only Online native/IP Helper readback is slower; a current exact
        // instance observation from another health owner serves it as well.
        if (connectHealthEstablished_ && diagnosticOwnerObservation_) {
            const auto& observed = *diagnosticOwnerObservation_;
            const auto now = windowsDiagnosticSteadyNanoseconds(diagnosticClock_->now());
            const auto then = windowsDiagnosticSteadyNanoseconds(observed.observedAt);
            constexpr auto interval = std::chrono::duration_cast<std::chrono::nanoseconds>(
                WireGuardOnlineNativePollInterval).count();
            if (observed.instanceHandle == activeInstance_ &&
                observed.activeGeneration == activeGeneration_ &&
                observed.watchdogGeneration == connectWatchdogGeneration_ &&
                !observed.health.entryProbeUnanswered && ownerEntryReadyLocked(observed.health) &&
                then >= 0 && now >= then &&
                static_cast<std::uint64_t>(now) - static_cast<std::uint64_t>(then) <
                    static_cast<std::uint64_t>(interval)) {
                // Keep native observations current even for local/unsigned
                // profiles when the GUI is absent; protection uses this cache.
                standbyHandoverDeadline_.reset();
                return WindowsWireGuardConnectWatchdogDecision::Continue;
            }
        }

        const bool exactBinding = instanceBoundLocked(*activeSelection_);
        WindowsWireGuardAdapterHealth native;
        WindowsTunnelHealthProbeSnapshot probe;
        if (exactBinding) {
            native = observeOwnerNativeHealthLocked();
            probe = healthProbe_->sample(
                *activeProbeRequest_);
        }
        // Confirmed silence through the exact engine's private proxy remains
        // visible as a diagnostic to the client so it can promote the reserve.
        // The service watchdog also acts on it when there is no client.
        const bool stalledEntry = connectHealthEstablished_ &&
            (native.entryProbeUnanswered || (native.counterIdentity.isPeer() && activePeerRxStalled_));
        const bool hardFailure =
            !exactBinding || native.hardFailure || native.entryLiveness == EntryLiveness::Dead ||
                native.error != WindowsWireGuardAdapterError::None || stalledEntry;
        const bool complete =
            !hardFailure && ownerEntryReadyLocked(native);
        if (complete) {
            standbyHandoverDeadline_.reset();
            if (!connectHealthEstablished_) {
                diagnostics::record(diagnostics::Event::SessionStateChanged, {
                    {diagnostics::Field::ConnectionState,
                        static_cast<std::uint64_t>(WindowsWireGuardConnectionState::Connected)},
                    {diagnostics::Field::Ready, 1U},
                    {diagnostics::Field::Success, 1U},
                });
            }
            connectHealthEstablished_ = true;
            return WindowsWireGuardConnectWatchdogDecision::Continue;
        }
        // Preserve the admitted signed link grace for userspace entries. The
        // engine's TCP dial alone may take 16 seconds; an eight-second cap
        // cancelled a pending entry before either native success or failure.
        // WG/AWG retain their independent authenticated-peer deadline below.
        const auto elapsed = connectMonotonicNow_() - connectWatchdogArmedAt_;
        const auto* protocol = findProtocolDescriptor(activeProtocol_);
        const bool wireGuardFamily = !usesXray(adapter_) && protocol &&
            (protocol->engine == ProtocolEngineKind::WireGuard ||
             protocol->engine == ProtocolEngineKind::AmneziaWireGuard);
        const bool overdue = connectAttemptOverdue(elapsed, deadlineReached, activeConnectGrace_) ||
            (!connectHealthEstablished_ && wireGuardHandshakeOverdue(elapsed, wireGuardFamily, native.nativeAuthenticated));
        if (!hardFailure &&
            (connectHealthEstablished_ || !overdue)) {
            return WindowsWireGuardConnectWatchdogDecision::
                Continue;
        }

        // Give the connection owner one bounded chance to promote. Destroying
        // both roles in the watchdog first would turn a native failure into
        // cold failover before the owner could issue the promotion command.
        if (hardFailure && exactBinding && connectHealthEstablished_ &&
            warmStandbyPolicy_ == WindowsWarmStandbyPolicy::Production && !reservePreparing_ &&
            !standbyProtectedTerminal_ && !reserveProfileSupersededLocked() && reserveInstanceBoundLocked()) {
            const auto now = connectMonotonicNow_();
            if (!standbyHandoverDeadline_) standbyHandoverDeadline_ = now + std::chrono::seconds{8};
            if (now < *standbyHandoverDeadline_ && (!stalledEntry || reserveReadyForHandoverLocked()))
                return WindowsWireGuardConnectWatchdogDecision::Continue;
        }

        // Which readiness checks were still failing, so a log says why the
        // attempt ended: bit 0 engine, 1 native authentication (handshake),
        // 2 received data, 3 probe ready, 4 DNS, 5 egress, 6 no exact
        // instance binding, 7 native hard failure, 8 probe hard failure,
        // 9 established entry stalled.
        const auto bit = [](const bool missing, const unsigned position) {
            return missing ? (std::uint64_t{1U} << position) : std::uint64_t{0U};
        };
        const std::uint64_t readinessMissing =
            bit(!native.engineHealthy, 0U) |
            bit(!native.nativeAuthenticated, 1U) |
            bit(!native.rxObserved && native.receiveRequired, 2U) |
            bit(!probe.ready, 3U) |
            bit(!probe.dnsHealthy, 4U) |
            bit(!probe.egressHealthy, 5U) |
            bit(!exactBinding, 6U) |
            bit(native.hardFailure, 7U) |
            bit(probe.hardFailure, 8U) |
            bit(stalledEntry, 9U);
        static_cast<void>(terminateConnectLocked(
            idempotencyKey,
            native.error != WindowsWireGuardAdapterError::None
                ? WindowsWireGuardSessionError::AdapterFailure : hardFailure
                ? WindowsWireGuardSessionError::
                      HealthUnavailable
                : WindowsWireGuardSessionError::
                      ConnectDeadlineExceeded,
            false,
            readinessMissing,
            native.error));
        return retirementDecision();
    } catch (...) {
        std::scoped_lock stateLock(stateMutex_);
        if (generation != connectWatchdogGeneration_ || activeConnectIdempotencyKey_ != idempotencyKey)
            return WindowsWireGuardConnectWatchdogDecision::Stop;
        static_cast<void>(terminateConnectLocked(
            idempotencyKey,
            WindowsWireGuardSessionError::HealthUnavailable));
        return retirementRetry_ ? WindowsWireGuardConnectWatchdogDecision::Continue
                                : WindowsWireGuardConnectWatchdogDecision::Stop;
    }
}

WindowsWireGuardSessionResult
WindowsWireGuardSession::recover() noexcept
{
    return recoverWithProtectionCleanup(nullptr);
}

WindowsWireGuardSessionResult
WindowsWireGuardSession::recoverForStartup(const std::function<bool()>& proveProtectionCleanup) noexcept
{
    return recoverWithProtectionCleanup(&proveProtectionCleanup);
}

WindowsWireGuardSessionResult
WindowsWireGuardSession::recoverWithProtectionCleanup(const std::function<bool()>* const startupProtectionCleanup) noexcept
{
    const PrimaryOperationScope operationScope(this);
    diagnostics::record(diagnostics::Event::RecoveryStarted);
    const auto finish = [](const WindowsWireGuardSessionResult outcome) noexcept {
        diagnostics::record(diagnostics::Event::RecoveryResult, {
            {diagnostics::Field::AgentError, static_cast<std::uint64_t>(outcome.error)},
            {diagnostics::Field::Error, static_cast<std::uint64_t>(outcome.adapterError)},
            {diagnostics::Field::Success, outcome.succeeded()},
        });
        return outcome;
    };
    std::scoped_lock lifecycleLock(lifecycleMutex_);
    {
        std::scoped_lock stateLock(stateMutex_);
        invalidateConnectWatchdogLocked();
    }
    connectWatchdog_->stop();
    std::scoped_lock stateLock(stateMutex_);
    try {
        ownLocalNetworkLease_.reset();
        retireRecoveredOwnLocalNetworkStageLocked();
        healthProbe_->stop();
        activeProbeRequest_.reset();
        if (reserveInstance_ !=
            InvalidWindowsWireGuardInstanceHandle &&
            reserveAdapter_) {
            const auto reserveReleased =
                reserveAdapter_->destroy(reserveInstance_);
            if (!reserveReleased.succeeded()) {
                recoveryCompleted_ = false;
                activeSelection_.reset();
                activeNetworkScopeId_.reset();
                reserveIdentity_.reset();
                return finish(adapterFailure(
                    reserveReleased,
                    WindowsWireGuardSessionError::RecoveryFailure));
            }
            reserveInstance_ =
                InvalidWindowsWireGuardInstanceHandle;
        }
        // Release what this session named before asking the adapter to reclaim
        // what nobody named. Recovery refuses while any instance is live, so
        // recovering an active session without this would drop the handle and
        // leave the tunnel running with no owner able to address it. Only the
        // named instance is touched: at startup there is none, and the sweep
        // that follows is exactly the operation for everything else.
        if (activeInstance_ !=
            InvalidWindowsWireGuardInstanceHandle) {
            const auto released =
                adapter_->destroy(activeInstance_);
            if (!released.succeeded()) {
                recoveryCompleted_ = false;
                activeSelection_.reset();
                activeNetworkScopeId_.reset();
                return finish(adapterFailure(
                    released,
                    WindowsWireGuardSessionError::RecoveryFailure));
            }
            activeInstance_ =
                InvalidWindowsWireGuardInstanceHandle;
        }
        if (retiredActiveInstance_ != InvalidWindowsWireGuardInstanceHandle) {
            const auto released = retiredActiveAdapter_
                ? retiredActiveAdapter_->destroy(retiredActiveInstance_)
                : WindowsWireGuardAdapterResult{
                      .error = WindowsWireGuardAdapterError::CleanupFailure};
            if (!released.succeeded()) {
                recoveryCompleted_ = false;
                return finish(adapterFailure(
                    released, WindowsWireGuardSessionError::RecoveryFailure));
            }
            retiredActiveIdentity_.reset();
            retiredActiveAdapter_.reset();
            retiredActiveInstance_ = InvalidWindowsWireGuardInstanceHandle;
        }
        if (standbyJournal_) {
            const auto standbyDurable = standbyJournal_->load();
            if (!standbyDurable.loaded() &&
                standbyDurable.error != WindowsWireGuardStandbyJournalError::NotFound) {
                recoveryCompleted_ = false;
                return finish({.error = WindowsWireGuardSessionError::JournalFailure});
            }
            if (standbyDurable.loaded()) {
                for (const auto& role : {
                         std::pair{standbyDurable.record->active.has_value() ||
                                 standbyDurable.record->operation == WindowsWireGuardStandbyOperation::PrepareReserve ||
                                 standbyDurable.record->operation == WindowsWireGuardStandbyOperation::DropReserve,
                             std::string_view(standbyDurable.record->activeProtocol)},
                         std::pair{standbyDurable.record->reserve.has_value(),
                             std::string_view(standbyDurable.record->reserveProtocol)}}) {
                    if (role.first && !adapters_->adapterFor(role.second)) {
                        recoveryCompleted_ = false;
                        return finish({.error = WindowsWireGuardSessionError::RecoveryFailure,
                            .adapterError = WindowsWireGuardAdapterError::BackendUnavailable});
                    }
                }
            }
        }
        const auto recovered = adapters_->recoverAll();
        if (!recovered.succeeded()) {
            recoveryCompleted_ = false;
            activeSelection_.reset();
            activeNetworkScopeId_.reset();
            return finish(adapterFailure(
                recovered,
                WindowsWireGuardSessionError::RecoveryFailure));
        }
        const auto durable = sessionJournal_->load();
        const bool skipSuccessfulReleaseProtection =
            durable.loaded() &&
            durable.record->operation ==
                WindowsWireGuardSessionOperation::ReleaseProtection &&
            durable.record->result == WindowsWireGuardSessionError::None;
        if (durable.loaded() &&
            recordValidityFailureLocked(durable.record->selection,
                durable.record->result) == WindowsWireGuardSessionError::JournalFailure &&
            (durable.record->result == WindowsWireGuardSessionError::ProfileExpired ||
                durable.record->result == WindowsWireGuardSessionError::ClockUntrusted)) {
            return finish({.error = WindowsWireGuardSessionError::JournalFailure});
        }
        if (durable.error !=
                WindowsWireGuardSessionJournalError::NotFound &&
            (!durable.loaded() ||
             sessionJournal_->markRecovered(
                 durable.record->idempotencyKey) !=
                 WindowsWireGuardSessionJournalError::None)) {
            recoveryCompleted_ = false;
            activeSelection_.reset();
            activeNetworkScopeId_.reset();
            return finish({
                .error =
                    WindowsWireGuardSessionError::JournalFailure,
            });
        }
        bool standbyCleanupProven = !standbyJournal_;
        if (standbyJournal_ &&
            standbyJournal_->markRecoveredAfterCleanup() !=
                WindowsWireGuardStandbyJournalError::None) {
            recoveryCompleted_ = false;
            activeSelection_.reset();
            activeNetworkScopeId_.reset();
            reserveIdentity_.reset();
            reserveAdapter_.reset();
            if (standbyProbe_) standbyProbe_->stop();
            reserveProbeRequest_.reset();
            reservePreparing_ = false;
            return finish({
                .error =
                    WindowsWireGuardSessionError::JournalFailure,
            });
        }
        if (standbyJournal_) {
            standbyCleanupProven = true;
        }
        recoveryCompleted_ = true;
        adapter_.reset();
        activeEndpointAddress_.reset();
        reserveEndpointAddress_.reset();
        activeSelection_.reset();
        activeNetworkScopeId_.reset();
        activeGeneration_ = 0U;
        activeRxBaseline_ = 0U;
        activeTxBaseline_ = 0U;
        reserveIdentity_.reset();
        reserveAdapter_.reset();
        if (standbyProbe_) standbyProbe_->stop();
        reserveProbeRequest_.reset();
        reserveOperationKey_.clear();
        reserveWorkerGeneration_ = 0U;
        reservePreparing_ = false;
        standbyProtectedTerminal_ = false;
        const auto releaseError =
            releaseGlobalGuardAfterDisconnectedFailureLocked(
                GlobalGuardReleaseReason::RecoveryCleanDisconnected,
                skipSuccessfulReleaseProtection,
                standbyCleanupProven,
                startupProtectionCleanup);
        if (releaseError != WindowsWireGuardSessionError::None) {
            return finish({.error = releaseError});
        }
        return finish({});
    } catch (...) {
        recoveryCompleted_ = false;
        activeSelection_.reset();
        activeNetworkScopeId_.reset();
        activeProbeRequest_.reset();
        healthProbe_->stop();
        return finish({
            .error =
                WindowsWireGuardSessionError::JournalFailure,
        });
    }
}

WindowsWireGuardSessionResult
WindowsWireGuardSession::connect(
    const WindowsWireGuardSessionSelection& selection,
    const std::string& idempotencyKey)
{
    diagnostics::DiagnosticSpan admissionSpan(diagnostics::SpanPhase::SessionAdmission);
    diagnostics::DiagnosticSpan lockWaitSpan(diagnostics::SpanPhase::SessionLockWait);
    const PrimaryOperationScope operationScope(this);
    std::scoped_lock lifecycleLock(lifecycleMutex_);
    std::scoped_lock stateLock(stateMutex_);
    lockWaitSpan.finish();
    diagnostics::DiagnosticSpan lockHoldSpan(diagnostics::SpanPhase::SessionLockHold);
    try {
    if (connectCancellationRequested_.load(std::memory_order_acquire))
        return {.error = WindowsWireGuardSessionError::ConnectDeadlineExceeded};
    if (!recoveryCompleted_) {
        return {
            .error =
                WindowsWireGuardSessionError::RecoveryRequired,
        };
    }
    if (!isValidWindowsWireGuardSessionSelection(selection)) {
        return {
            .error =
                WindowsWireGuardSessionError::SelectionMismatch,
        };
    }
    if (!isValidWindowsWireGuardSessionIdempotencyKey(
            WindowsWireGuardSessionOperation::Connect,
            idempotencyKey)) {
        return {
            .error =
                WindowsWireGuardSessionError::SelectionMismatch,
        };
    }
    if (activeSelection_.has_value()) {
        const auto validity = enforceContinuationLocked();
        if (!validity.succeeded()) {
            return validity;
        }
        const auto durable = sessionJournal_->load();
        if (durable.loaded() && durable.record->result == WindowsWireGuardSessionError::None &&
            durable.record->state == WindowsWireGuardConnectionState::Connected &&
            instanceBoundLocked(*activeSelection_)) {
            if (durable.record->idempotencyKey != idempotencyKey && *activeSelection_ == selection)
                return {};
            if (durable.record->idempotencyKey == idempotencyKey && durable.record->selection == selection &&
                sameCandidateScope(*activeSelection_, selection)) {
                static_cast<void>(armDiagnosticProbe(*healthProbe_, *activeProbeRequest_));
                return {};
            }
        }
        return {
            .error =
                WindowsWireGuardSessionError::AdapterFailure,
            .adapterError =
                WindowsWireGuardAdapterError::AlreadyActive,
        };
    }

    // A disconnected/recovered stage has no in-memory renewal authority.
    // It must pass the original absolute expiry again before any activation.
    ownLocalNetworkLease_.reset();

    StageProfileJournalLoad loaded;
    try {
        loaded = stageJournal_->load();
    } catch (...) {
        return {
            .error =
                WindowsWireGuardSessionError::ProfileUnavailable,
        };
    }
    if (loaded.error == StageProfileJournalError::NotFound) {
        return {
            .error =
                WindowsWireGuardSessionError::ProfileUnavailable,
        };
    }
    if (!loaded.loaded()) {
        return {
            .error =
                WindowsWireGuardSessionError::ProfileUnavailable,
        };
    }
    StageProfileJournalRecord& record = *loaded.record;
    if (record.request.localKeySource && !isValidLocalKeyStage(record.request))
        return {.error = WindowsWireGuardSessionError::SelectionMismatch};
    if (record.legacyRetired) {
        return {.error = WindowsWireGuardSessionError::ProfileExpired};
    }
    if (record.validityFailure != WindowsWireGuardSessionError::None &&
        record.validityFailure != WindowsWireGuardSessionError::ClockUntrusted) {
        return {.error = record.validityFailure};
    }
    if (record.phase == StageProfileJournalPhase::Prepared ||
        record.result != LocalAgentError::None) {
        return {
            .error =
                WindowsWireGuardSessionError::ProfileNotApplied,
        };
    }
    if (record.request.profileId != selection.profileId ||
        record.request.deviceId != selection.deviceId ||
        record.request.manifestVersion !=
            selection.manifestVersion) {
        return {
            .error =
                WindowsWireGuardSessionError::SelectionMismatch,
        };
    }

    if (record.validityFailure == WindowsWireGuardSessionError::ClockUntrusted) {
        if (record.phase != StageProfileJournalPhase::Acknowledged ||
            !record.request.validity || !record.validityAnchor || record.validityAcceptancePolicy)
            return {.error = WindowsWireGuardSessionError::ClockUntrusted};
        const auto restored = validityLease_.revalidateClockFailure(record.request.validity, *record.validityAnchor);
        if (restored != WindowsWireGuardSessionError::None) return {.error = restored};
        const auto checkpoint = validityLease_.checkpoint();
        if (!checkpoint || stageJournal_->revalidateClockFailure(selection, *checkpoint) != StageProfileJournalError::None)
            return {.error = WindowsWireGuardSessionError::JournalFailure};
        record.validityFailure = WindowsWireGuardSessionError::None;
        record.validityAnchor = *checkpoint;
        validityProfile_ = selection;
    }

    if (record.request.validity.has_value() &&
        !record.validityAnchor.has_value()) {
        return {.error = recordValidityFailureLocked(selection,
            WindowsWireGuardSessionError::ClockUntrusted)};
    }
    if (record.request.localKeySource || (validityProfile_.has_value() &&
        (validityProfile_->profileId != selection.profileId ||
         validityProfile_->deviceId != selection.deviceId ||
         validityProfile_->manifestVersion < selection.manifestVersion))) {
        // Only a successfully applied durable successor can replace a failed
        // clock lease. Replays and candidate switches retain the same anchor.
        validityLease_.clear();
    }
    validityProfile_ = selection;
    const auto anchored = record.validityAnchor.has_value()
        ? validityLease_.restore(record.request.validity, *record.validityAnchor, record.validityAcceptancePolicy)
        : validityLease_.begin(record.request.validity);
    if (anchored != WindowsWireGuardSessionError::None) {
        return {.error = recordValidityFailureLocked(selection, anchored)};
    }
    const auto validity = checkProfileValidityLocked(true);
    if (validity != WindowsWireGuardSessionError::None) {
        return {.error = recordValidityFailureLocked(selection, validity)};
    }

    const auto candidate = std::ranges::find(
        record.request.candidates,
        selection.candidateId,
        &AgentProfileCandidate::id);
    if (candidate == record.request.candidates.end()) {
        return {
            .error =
                WindowsWireGuardSessionError::
                    CandidateUnavailable,
        };
    }
    std::shared_ptr<IWindowsWireGuardAdapter>
        selectedAdapter =
            adapterForCandidate(candidate->protocol);
    if (!selectedAdapter || !selectedAdapter->credentialAdmissionAvailable()) {
        return {
            .error =
                WindowsWireGuardSessionError::
                    UnsupportedProtocol,
        };
    }

    auto opened = openCredentialEnvelope(
        *identity_,
        credentialEnvelopeContext(record.request, *candidate),
        candidate->encryptedConfiguration);
    if (!opened.opened()) {
        return {
            .error =
                WindowsWireGuardSessionError::
                    DecryptionFailure,
        };
    }

    const auto* selectedProtocol = findProtocolDescriptor(candidate->protocol);
    const bool wireGuardViaXray = candidate->protocol == WireGuardProtocolCode && usesXray(selectedAdapter);
    if (selectedProtocol && selectedProtocol->engine == ProtocolEngineKind::WireGuard) {
        auto parsed = wireGuardViaXray
            ? parseWireGuardConfiguration(*opened.plaintext, WireGuardReservedPolicy::Allow)
            : parseWireGuardConfiguration(*opened.plaintext);
        if (record.request.localKeySource && (!parsed.parsed() ||
                (!isValidLocalWireGuardConfiguration(*parsed.configuration) &&
                 !isValidSavedWireGuardConfiguration(*parsed.configuration))))
            return {.error = WindowsWireGuardSessionError::DecryptionFailure};
        if (parsed.parsed() && parsed.configuration->ownLocalNetwork) {
            if (!record.request.localKeySource) return {.error = WindowsWireGuardSessionError::SelectionMismatch};
            if (parsed.configuration->ownLocalNetwork->rosterExpiresAtUnixSeconds && (ownLocalNetworkRecoveryUncertain_ ||
                (recoveredOwnLocalNetworkStage_ && recoveredOwnLocalNetworkStage_->profileId == selection.profileId &&
                 recoveredOwnLocalNetworkStage_->deviceId == selection.deviceId &&
                 selection.manifestVersion <= recoveredOwnLocalNetworkStage_->manifestVersion)))
                return {.error = WindowsWireGuardSessionError::ProfileExpired};
            const auto ownLease = beginOwnLocalNetworkLeaseLocked(parsed.configuration->ownLocalNetwork);
            if (ownLease != WindowsWireGuardSessionError::None) return {.error = ownLease};
            // A dynamic stage authorizes one activation. Stop/pause/recovery
            // must use a new staged revision instead of re-anchoring it.
            if (ownLocalNetworkLease_) recoveredOwnLocalNetworkStage_ = selection;
        }
    }
    if (selectedProtocol && selectedProtocol->engine == ProtocolEngineKind::AmneziaWireGuard &&
        record.request.localKeySource) {
        auto parsed = parseAmneziaWireGuardConfiguration(*opened.plaintext);
        if (!parsed.parsed() || !isValidSavedWireGuardConfiguration(parsed.configuration->wireGuard))
            return {.error = WindowsWireGuardSessionError::DecryptionFailure};
    }

    const auto activationEndpointAddress = candidateEndpointAddress(*candidate, *opened.plaintext, wireGuardViaXray);
    auto foreignRoutePlan = inverseForeignRoutePlan(
        candidateForeignRoutePlan(*candidate, *opened.plaintext, wireGuardViaXray),
        usesXray(selectedAdapter) ? std::string_view{"xray_client"} : candidate->protocol);
    if (foreignVpnRouteChecker_) {
        const auto assessment = foreignVpnRouteChecker_(foreignRoutePlan);
        recordForeignRouteAssessment(assessment, foreignRoutePlan, candidate->protocol, false);
        if (assessment.status != WindowsForeignVpnRouteStatus::Clear) {
            terminalAdapterError_ = assessment.status == WindowsForeignVpnRouteStatus::ForeignFullTunnel
                ? WindowsWireGuardAdapterError::ForeignVpnFullTunnel : WindowsWireGuardAdapterError::ForeignVpnInventoryUnavailable;
            terminalSessionError_ = WindowsWireGuardSessionError::AdapterFailure;
            return {.error = terminalSessionError_, .adapterError = terminalAdapterError_};
        }
    }
    activeForeignVpnRoutePlan_ = std::move(foreignRoutePlan);
    std::optional<std::string> activationNetworkScopeId;
    if (networkScopeProvider_) {
        try {
            const auto scope = activationEndpointAddress
                ? networkScopeProvider_->currentScopeForEndpoint(*activationEndpointAddress)
                : networkScopeProvider_->currentScope();
            if (scope.status == failover::NetworkScopeStatus::Available &&
                failover::isValidNetworkScopeId(scope.scopeId))
                activationNetworkScopeId = scope.scopeId;
        } catch (...) {
            // Scope is only a positive proof for preserving a live path on a
            // later event. Native adapter/route validation owns activation.
        }
    }

    adapter_ = std::move(selectedAdapter);
    activeProtocol_ = candidate->protocol;
    activeBinding_ = {candidate->entryCode, candidate->faultDomain, candidate->transport,
        configurationDigest(*opened.plaintext)};
    activeReceiptManifestVersion_ = selection.manifestVersion;
    stagedManifestVersion_ = selection.manifestVersion;
    terminalAdapterError_ = WindowsWireGuardAdapterError::None;
    terminalSessionError_ = WindowsWireGuardSessionError::None;

    admissionSpan.finish();
    diagnostics::DiagnosticSpan journalSpan(diagnostics::SpanPhase::JournalPrepare);
    const auto prepared = sessionJournal_->prepare(
        WindowsWireGuardSessionOperation::Connect,
        idempotencyKey,
        selection);
    if (prepared !=
        WindowsWireGuardSessionJournalError::None) {
        return {
            .error =
                WindowsWireGuardSessionError::JournalFailure,
        };
    }
    const auto existing = sessionJournal_->load();
    journalSpan.finish();
    if (!existing.loaded() ||
        existing.record->idempotencyKey != idempotencyKey ||
        existing.record->selection != selection) {
        return {
            .error =
                WindowsWireGuardSessionError::JournalFailure,
        };
    }
    if (existing.record->phase !=
        WindowsWireGuardSessionJournalPhase::Prepared) {
        // The journal says this operation already applied. Adopting what the
        // adapter holds is only sound when there is exactly one instance and
        // it carries this candidate: with a pool, "the adapter is active" no
        // longer identifies which tunnel the record was about.
        const auto live = adapter_->instances();
        if (existing.record->result ==
                WindowsWireGuardSessionError::None &&
            existing.record->state ==
                WindowsWireGuardConnectionState::Connected &&
            live.size() == 1U &&
            live.front().candidateId == selection.candidateId) {
            if (live.front().interfaceLuid == 0U) {
                return {
                    .error =
                        WindowsWireGuardSessionError::
                            HealthUnavailable,
                };
            }
            WindowsTunnelHealthProbeRequest probeRequest{
                .selection = selection,
                .interfaceLuid = live.front().interfaceLuid,
                .expectedExitRegion =
                    record.request.expectedExitRegion,
                .policy = candidate->probePolicy,
                .operatorEgressProbe = record.request.operatorEgressProbe,
                .fastOutageDetection = warmStandbyPolicy_ != WindowsWarmStandbyPolicy::IsolatedTestsOnly,
            };
            const auto* protocol = findProtocolDescriptor(candidate->protocol);
            probeRequest.requireTcpEgress = usesXray(adapter_) ||
                (protocol && protocol->engine == ProtocolEngineKind::Hysteria2);
            const bool engineProbeArmed = !probeRequest.requireTcpEgress ||
                adapter_->armStandbyReadiness(live.front().handle, {
                    .selection = selection,
                    .expectedExitRegion = record.request.expectedExitRegion,
                    .policy = candidate->probePolicy,
                    .operatorEgressProbe = record.request.operatorEgressProbe,
                }).succeeded();
            // Diagnostic workers cannot veto an exactly owned native instance.
            if (!engineProbeArmed) diagnostics::record(diagnostics::Event::TunnelProbe, {
                {diagnostics::Field::ProbeStage, 0U}, {diagnostics::Field::Ready, 0U},
                {diagnostics::Field::Success, 0U},
            });
            static_cast<void>(armDiagnosticProbe(*healthProbe_, probeRequest));
            activeSelection_ = selection;
            activeInstance_ = live.front().handle;
            activeGeneration_ = ++roleGeneration_;
            activeConnectTrace_ = diagnostics::currentRequestTrace;
            activeRxBaseline_ = 0U;
            activeTxBaseline_ = 0U;
            activeNetworkScopeId_ =
                activationNetworkScopeId;
            activeEndpointAddress_ = activationEndpointAddress;
            activeProbeRequest_ = std::move(probeRequest);
            return armConnectWatchdogLocked(
                record.request,
                selection,
                idempotencyKey);
        }
        return {
            .error = existing.record->result,
            .adapterError = existing.record->adapterError,
        };
    }

    const auto beforeActivation = checkProfileValidityLocked(true);
    if (connectCancellationRequested_.load(std::memory_order_acquire))
        return terminateConnectLocked(idempotencyKey, WindowsWireGuardSessionError::ConnectDeadlineExceeded, true);
    if (beforeActivation != WindowsWireGuardSessionError::None) {
        return terminateConnectLocked(idempotencyKey, beforeActivation, true);
    }
    const auto* activationProtocol = findProtocolDescriptor(candidate->protocol);
    const auto activationProtocolValue = activationProtocol
        ? static_cast<std::uint64_t>(activationProtocol->engine) + 1U
        : 0U;
    WindowsWireGuardAdapterResult activated;
    try {
        diagnostics::DiagnosticSpan nativeSpan(diagnostics::SpanPhase::NativeAdapterCreate);
        const auto created = adapter_->create(
            *candidate, std::move(*opened.plaintext));
        activated = {.error = created.error};
        if (created.created()) {
            activeInstance_ = created.handle;
        }
    } catch (...) {
        diagnostics::record(diagnostics::Event::RuntimeFailure, {
            {diagnostics::Field::AgentError,
                static_cast<std::uint64_t>(WindowsWireGuardSessionError::AdapterFailure)},
            {diagnostics::Field::AdapterError,
                static_cast<std::uint64_t>(
                    WindowsWireGuardAdapterError::AdapterCreationFailure)},
            {diagnostics::Field::Protocol, activationProtocolValue},
        });
        const auto cleaned = releaseActiveInstanceLocked();
        const WindowsWireGuardSessionResult result{
            .error = cleaned.succeeded()
                ? WindowsWireGuardSessionError::AdapterFailure
                : WindowsWireGuardSessionError::CleanupFailure,
            .adapterError = cleaned.succeeded()
                ? WindowsWireGuardAdapterError::
                      AdapterCreationFailure
                : cleaned.error,
        };
        const auto state = cleaned.succeeded()
            ? WindowsWireGuardConnectionState::Disconnected
            : WindowsWireGuardConnectionState::
                  CleanupRequired;
        if (sessionJournal_->markApplied(
                idempotencyKey,
                result.error,
                result.adapterError,
                state) !=
            WindowsWireGuardSessionJournalError::None) {
            return {
                .error =
                    WindowsWireGuardSessionError::
                        JournalFailure,
            };
        }
        if (cleaned.succeeded()) {
            const auto releaseError =
                releaseGlobalGuardAfterDisconnectedFailureLocked(
                    GlobalGuardReleaseReason::FailedConnectTerminal);
            if (releaseError != WindowsWireGuardSessionError::None &&
                releaseError != WindowsWireGuardSessionError::HealthUnavailable) {
                return {.error = releaseError};
            }
        }
        return result;
    }
    if (!activated.succeeded()) {
        diagnostics::record(diagnostics::Event::RuntimeFailure, {
            {diagnostics::Field::AgentError,
                static_cast<std::uint64_t>(WindowsWireGuardSessionError::AdapterFailure)},
            {diagnostics::Field::AdapterError,
                static_cast<std::uint64_t>(activated.error)},
            {diagnostics::Field::Protocol, activationProtocolValue},
        });
        const auto result = adapterFailure(
            activated,
            WindowsWireGuardSessionError::AdapterFailure);
        const auto state =
            activated.error ==
                WindowsWireGuardAdapterError::CleanupFailure
            ? WindowsWireGuardConnectionState::
                  CleanupRequired
            : WindowsWireGuardConnectionState::Disconnected;
        if (sessionJournal_->markApplied(
                idempotencyKey,
                result.error,
                result.adapterError,
                state) !=
            WindowsWireGuardSessionJournalError::None) {
            return {
                .error =
                    WindowsWireGuardSessionError::
                        JournalFailure,
            };
        }
        if (state == WindowsWireGuardConnectionState::Disconnected) {
            const auto releaseError =
                releaseGlobalGuardAfterDisconnectedFailureLocked(
                    GlobalGuardReleaseReason::FailedConnectTerminal);
            if (releaseError != WindowsWireGuardSessionError::None &&
                releaseError != WindowsWireGuardSessionError::HealthUnavailable) {
                return {.error = releaseError};
            }
        }
        return result;
    }
    diagnostics::DiagnosticSpan publicationSpan(diagnostics::SpanPhase::Publication);
    const auto afterActivation = checkProfileValidityLocked(true);
    if (connectCancellationRequested_.load(std::memory_order_acquire))
        return terminateConnectLocked(idempotencyKey, WindowsWireGuardSessionError::ConnectDeadlineExceeded, true);
    if (afterActivation != WindowsWireGuardSessionError::None) {
        return terminateConnectLocked(
            idempotencyKey, afterActivation, true);
    }
    const auto interfaceLuid =
        adapter_->interfaceLuid(activeInstance_);
    diagnostics::DiagnosticSpan probePublicationSpan(diagnostics::SpanPhase::SessionPublicationProbe);
    WindowsTunnelHealthProbeRequest probeRequest{
        .selection = selection,
        .interfaceLuid =
            interfaceLuid.value_or(0U),
        .expectedExitRegion =
            record.request.expectedExitRegion,
        .policy = candidate->probePolicy,
        .operatorEgressProbe = record.request.operatorEgressProbe,
        .fastOutageDetection = warmStandbyPolicy_ != WindowsWarmStandbyPolicy::IsolatedTestsOnly,
    };
    // Keep the independent bound TCP check as diagnostics for userspace engines.
    probeRequest.requireTcpEgress = usesXray(adapter_) ||
        (activationProtocol && activationProtocol->engine == ProtocolEngineKind::Hysteria2);
    const bool engineProbeArmed = !probeRequest.requireTcpEgress ||
        adapter_->armStandbyReadiness(activeInstance_, {
            .selection = selection,
            .expectedExitRegion = record.request.expectedExitRegion,
            .policy = candidate->probePolicy,
            .operatorEgressProbe = record.request.operatorEgressProbe,
        }).succeeded();
    // Missing native interface ownership is authoritative; a worker arm failure
    // is diagnostic only. The native connect watchdog is armed below.
    if (!engineProbeArmed) diagnostics::record(diagnostics::Event::TunnelProbe, {
        {diagnostics::Field::ProbeStage, 0U}, {diagnostics::Field::Ready, 0U},
        {diagnostics::Field::Success, 0U},
    });
    static_cast<void>(armDiagnosticProbe(*healthProbe_, probeRequest));
    probePublicationSpan.finish();
    if (!interfaceLuid.has_value() || *interfaceLuid == 0U) {
        healthProbe_->stop();
        const auto cleaned = releaseActiveInstanceLocked();
        const WindowsWireGuardSessionResult result{
            .error = cleaned.succeeded()
                ? WindowsWireGuardSessionError::
                      HealthUnavailable
                : WindowsWireGuardSessionError::
                      CleanupFailure,
            .adapterError = cleaned.error,
        };
        const auto state = cleaned.succeeded()
            ? WindowsWireGuardConnectionState::Disconnected
            : WindowsWireGuardConnectionState::
                  CleanupRequired;
        if (sessionJournal_->markApplied(
                idempotencyKey,
                result.error,
                result.adapterError,
                state) !=
            WindowsWireGuardSessionJournalError::None) {
            return {
                .error =
                    WindowsWireGuardSessionError::
                        JournalFailure,
            };
        }
        if (cleaned.succeeded()) {
            const auto releaseError =
                releaseGlobalGuardAfterDisconnectedFailureLocked(
                    GlobalGuardReleaseReason::FailedConnectTerminal);
            if (releaseError != WindowsWireGuardSessionError::None &&
                releaseError != WindowsWireGuardSessionError::HealthUnavailable) {
                return {.error = releaseError};
            }
        }
        return result;
    }
    const auto publicationSaved = [&] {
        diagnostics::DiagnosticSpan span(diagnostics::SpanPhase::SessionPublicationJournal);
        return sessionJournal_->markApplied(idempotencyKey,
            WindowsWireGuardSessionError::None, WindowsWireGuardAdapterError::None,
            WindowsWireGuardConnectionState::Connected);
    }();
    if (publicationSaved != WindowsWireGuardSessionJournalError::None) {
        healthProbe_->stop();
        const auto cleaned = releaseActiveInstanceLocked();
        return {
            .error = cleaned.succeeded()
                ? WindowsWireGuardSessionError::JournalFailure
                : WindowsWireGuardSessionError::CleanupFailure,
            .adapterError = cleaned.error,
        };
    }
    activeSelection_ = selection;
    activeGeneration_ = ++roleGeneration_;
    activeConnectTrace_ = diagnostics::currentRequestTrace;
    activeRxBaseline_ = 0U;
    activeTxBaseline_ = 0U;
    activeNetworkScopeId_ = activationNetworkScopeId;
    activeEndpointAddress_ = activationEndpointAddress;
    activeProbeRequest_ = std::move(probeRequest);
    return armConnectWatchdogLocked(
        record.request,
        selection,
        idempotencyKey);
    } catch (...) {
        invalidateConnectWatchdogLocked();
        healthProbe_->stop();
        activeProbeRequest_.reset();
        const auto cleaned = releaseActiveInstanceLocked();
        if (cleaned.succeeded()) {
            activeSelection_.reset();
            activeNetworkScopeId_.reset();
        }
        recoveryCompleted_ = false;
        return {
            .error =
                WindowsWireGuardSessionError::JournalFailure,
            .adapterError = cleaned.error,
        };
    }
}

WindowsWireGuardSessionResult
WindowsWireGuardSession::disconnect(
    const std::string& idempotencyKey) noexcept
{
    if (!isValidWindowsWireGuardSessionIdempotencyKey(
            WindowsWireGuardSessionOperation::Disconnect, idempotencyKey)) {
        return {.error = WindowsWireGuardSessionError::SelectionMismatch};
    }
    // A failed recovery/checkpoint must keep Start gated, but cannot turn Stop
    // into a permanently rejected command. Retry owned cleanup and journal
    // reconciliation before taking this operation's locks.
    if (!recoveryCompleted()) {
        const auto recovered = recover();
        if (!recovered.succeeded()) return recovered;
    }
    const PrimaryOperationScope operationScope(this);
    std::scoped_lock lifecycleLock(lifecycleMutex_);
    struct JournalDisconnectScope {
        std::atomic<bool>& disconnecting;
        ~JournalDisconnectScope() { disconnecting.store(false, std::memory_order_release); }
    } journalScope{journalDisconnecting_};
    journalDisconnecting_.store(true, std::memory_order_release);
    {
        std::scoped_lock stateLock(stateMutex_);
        if (!recoveryCompleted_) {
            return {
                .error =
                    WindowsWireGuardSessionError::
                        RecoveryRequired,
            };
        }
        if (!isValidWindowsWireGuardSessionIdempotencyKey(
                WindowsWireGuardSessionOperation::Disconnect,
                idempotencyKey)) {
            return {
                .error =
                    WindowsWireGuardSessionError::
                        SelectionMismatch,
            };
        }
        invalidateConnectWatchdogLocked();
    }
    connectWatchdog_->stop();
    std::scoped_lock stateLock(stateMutex_);
    try {
    reconcileStandbyWorkerLocked();
    if (reserveIdentity_.has_value()) {
        constexpr auto stopDropKey =
            "drop-standby:00000000-0000-4000-8000-000000000000";
        const bool dropPrepared = standbyJournal_ &&
            standbyJournal_->prepareDrop(stopDropKey, *reserveIdentity_) ==
                WindowsWireGuardStandbyJournalError::None;
        const auto droppedReserve = dropReserveInstanceLocked();
        if (!droppedReserve.succeeded()) {
            standbyProtectedTerminal_ = true;
            if (dropPrepared) {
                static_cast<void>(standbyJournal_->markProtectedTerminal(
                    stopDropKey, WindowsWireGuardSessionError::CleanupFailure,
                    droppedReserve.error));
            }
        }
        // Canceling a worker or cleaning a reserve must never bypass active
        // teardown. finishStandbyStopLocked retains the block and WAL while
        // either operation still owes native/network cleanup.
    }
    if (!activeSelection_.has_value()) {
        healthProbe_->stop();
        activeProbeRequest_.reset();
        activeNetworkScopeId_.reset();
        // No selection does not mean nothing is held. A connect whose cleanup
        // failed leaves the work owed — sometimes under a handle this session
        // named, sometimes under none at all, because the handle is only
        // issued once activation has fully succeeded. So the adapter is always
        // asked, never just the handle: reporting a clean disconnect without
        // trying would be an answer over unfinished work.
        const auto released = releaseActiveInstanceLocked();
        if (!released.succeeded()) {
            return {
                .error =
                    WindowsWireGuardSessionError::CleanupFailure,
                .adapterError = released.error,
            };
        }
        const auto standbyStopped = finishStandbyStopLocked(false);
        if (!standbyStopped.succeeded()) {
            return standbyStopped;
        }
        const auto durable = sessionJournal_->load();
        if (durable.loaded() &&
            (durable.record->state !=
                 WindowsWireGuardConnectionState::Disconnected ||
             durable.record->phase ==
                 WindowsWireGuardSessionJournalPhase::Prepared ||
             (durable.record->operation == WindowsWireGuardSessionOperation::Disconnect &&
                 (durable.record->phase !=
                      WindowsWireGuardSessionJournalPhase::Acknowledged ||
                  durable.record->result != WindowsWireGuardSessionError::None ||
                  durable.record->adapterError != WindowsWireGuardAdapterError::None)))) {
            return finishUnpreparedStopLocked(idempotencyKey);
        }
        if (durable.loaded() &&
            durable.record->operation ==
                WindowsWireGuardSessionOperation::Disconnect &&
            durable.record->idempotencyKey ==
                idempotencyKey &&
            durable.record->phase !=
                WindowsWireGuardSessionJournalPhase::Prepared) {
            const auto finalized = finishStandbyStopLocked();
            if (!finalized.succeeded()) {
                return finalized;
            }
            return {
                .error = durable.record->result,
                .adapterError =
                    durable.record->adapterError,
            };
        }
        // Nothing is selected, so there is nothing to tear down — but only a
        // readable journal can say that nothing is owed. An unreadable or
        // conflicting record answered as success would report a clean
        // disconnect over durable state nobody reconciled.
        if (durable.error !=
                WindowsWireGuardSessionJournalError::None &&
            durable.error !=
                WindowsWireGuardSessionJournalError::NotFound) {
            return {
                .error =
                    WindowsWireGuardSessionError::JournalFailure,
            };
        }
        return finishStandbyStopLocked();
    }
    auto disconnectPrepared = sessionJournal_->prepare(
        WindowsWireGuardSessionOperation::Disconnect,
        idempotencyKey,
        *activeSelection_);
    if (disconnectPrepared ==
        WindowsWireGuardSessionJournalError::Conflict) {
        const auto durable = sessionJournal_->load();
        if (durable.loaded() &&
            durable.record->operation ==
                WindowsWireGuardSessionOperation::Connect &&
            durable.record->phase ==
                WindowsWireGuardSessionJournalPhase::Applied &&
            durable.record->state ==
                WindowsWireGuardConnectionState::Connected &&
            sameCandidateScope(durable.record->selection, *activeSelection_) &&
            durable.record->selection.manifestVersion == activeReceiptManifestVersion_ &&
            sessionJournal_->markAcknowledged(
                durable.record->idempotencyKey) ==
                WindowsWireGuardSessionJournalError::None) {
            disconnectPrepared = sessionJournal_->prepare(
                WindowsWireGuardSessionOperation::Disconnect,
                idempotencyKey,
                *activeSelection_);
        }
    }
    if (disconnectPrepared !=
        WindowsWireGuardSessionJournalError::None) {
        return finishUnpreparedStopLocked(idempotencyKey);
    }
    healthProbe_->stop();
    activeProbeRequest_.reset();
    const auto disconnected = releaseActiveInstanceLocked();
    if (disconnected.succeeded()) {
        activeSelection_.reset();
        activeNetworkScopeId_.reset();
    }
    const auto result = disconnected.succeeded()
        ? finishStandbyStopLocked(false)
        : adapterFailure(
            disconnected,
            WindowsWireGuardSessionError::CleanupFailure);
    const auto state = result.succeeded()
        ? WindowsWireGuardConnectionState::Disconnected
        : WindowsWireGuardConnectionState::CleanupRequired;
    if (result.succeeded()) {
        const auto previous = sessionJournal_->load();
        if (previous.loaded() && previous.record->operation == WindowsWireGuardSessionOperation::Disconnect &&
            previous.record->idempotencyKey == idempotencyKey &&
            previous.record->phase != WindowsWireGuardSessionJournalPhase::Prepared &&
            (previous.record->result != WindowsWireGuardSessionError::None ||
                previous.record->adapterError != WindowsWireGuardAdapterError::None ||
                previous.record->state != WindowsWireGuardConnectionState::Disconnected)) {
            // The coordinator retries a generation-stable Stop key. Only the
            // just-completed all-role native cleanup may finish its old failed
            // receipt; ordinary Applied error replays remain immutable.
            if (sessionJournal_->markRecovered(idempotencyKey) != WindowsWireGuardSessionJournalError::None)
                return {.error = WindowsWireGuardSessionError::JournalFailure};
        }
    }
    if (sessionJournal_->markApplied(
            idempotencyKey,
            result.error,
            result.adapterError,
            state) !=
        WindowsWireGuardSessionJournalError::None) {
        standbyProtectedTerminal_ = true;
        return {
            .error =
                WindowsWireGuardSessionError::JournalFailure,
        };
    }
    return result.succeeded() ? finishStandbyStopLocked() : result;
    } catch (...) {
        recoveryCompleted_ = false;
        healthProbe_->stop();
        activeProbeRequest_.reset();
        return {
            .error =
                WindowsWireGuardSessionError::JournalFailure,
        };
    }
}

WindowsWireGuardSessionResult
WindowsWireGuardSession::releaseProtection(
    const std::string& idempotencyKey) noexcept
{
    const PrimaryOperationScope operationScope(this);
    std::scoped_lock lifecycleLock(lifecycleMutex_);
    std::scoped_lock stateLock(stateMutex_);
    try {
        if (!recoveryCompleted_) {
            return {.error = WindowsWireGuardSessionError::RecoveryRequired};
        }
        if (!isValidWindowsWireGuardSessionIdempotencyKey(
                WindowsWireGuardSessionOperation::ReleaseProtection, idempotencyKey)) {
            return {.error = WindowsWireGuardSessionError::SelectionMismatch};
        }
        if (activeSelection_.has_value() ||
            standbyMutationOrDebtLocked() ||
            activeInstance_ != InvalidWindowsWireGuardInstanceHandle) {
            return {.error = WindowsWireGuardSessionError::HealthUnavailable};
        }
        for (const auto& registration : adapters_->registrations()) {
            if (!registration.adapter->instances().empty()) {
                return {.error = WindowsWireGuardSessionError::HealthUnavailable};
            }
        }
        const auto previous = sessionJournal_->load();
        if (previous.loaded() &&
            previous.record->state != WindowsWireGuardConnectionState::Disconnected) {
            return {.error = WindowsWireGuardSessionError::HealthUnavailable};
        }
        if (!releaseGlobalGuard_) {
            return {.error = WindowsWireGuardSessionError::HealthUnavailable};
        }
        if (sessionJournal_->prepare(
                WindowsWireGuardSessionOperation::ReleaseProtection,
                idempotencyKey, {}) != WindowsWireGuardSessionJournalError::None) {
            return {.error = WindowsWireGuardSessionError::JournalFailure};
        }
        const auto prepared = sessionJournal_->load();
        if (!prepared.loaded() ||
            prepared.record->idempotencyKey != idempotencyKey ||
            prepared.record->operation != WindowsWireGuardSessionOperation::ReleaseProtection) {
            return {.error = WindowsWireGuardSessionError::JournalFailure};
        }
        if (prepared.record->phase != WindowsWireGuardSessionJournalPhase::Prepared) {
            return {.error = prepared.record->result,
                .adapterError = prepared.record->adapterError};
        }
        const auto result = releaseGlobalGuard_()
            ? WindowsWireGuardSessionError::None
            : WindowsWireGuardSessionError::HealthUnavailable;
        if (sessionJournal_->markApplied(idempotencyKey, result,
                WindowsWireGuardAdapterError::None,
                WindowsWireGuardConnectionState::Disconnected) !=
            WindowsWireGuardSessionJournalError::None) {
            recoveryCompleted_ = false;
            return {.error = WindowsWireGuardSessionError::JournalFailure};
        }
        return {.error = result};
    } catch (...) {
        recoveryCompleted_ = false;
        return {.error = WindowsWireGuardSessionError::JournalFailure};
    }
}

WindowsWireGuardSessionResult
WindowsWireGuardSession::handleEnvironmentEvents(
    const failover::NetworkChangeEvents& events) noexcept
{
    const PrimaryOperationScope operationScope(this);
    const WindowsRouteDiagnosticScope routeScope(WindowsRouteReason::EnvironmentChange);
    if (!events.any()) {
        return {};
    }

    std::scoped_lock lifecycleLock(lifecycleMutex_);
    std::optional<std::string> boundNetworkScopeId;
    std::optional<std::string> boundEndpointAddress;
    WindowsWireGuardAdapterError environmentNativeError{WindowsWireGuardAdapterError::None};
    bool canIgnoreStableNetworkEvent = false;
    {
        std::scoped_lock stateLock(stateMutex_);
        const auto validity = enforceContinuationLocked();
        if (!validity.succeeded()) {
            return validity;
        }
        boundNetworkScopeId = activeNetworkScopeId_;
        boundEndpointAddress = activeEndpointAddress_;
        canIgnoreStableNetworkEvent =
            recoveryCompleted_ &&
            activeSelection_.has_value() &&
            activeProbeRequest_.has_value() &&
            boundNetworkScopeId.has_value();
        // The entry's /32 pin and its unchanged underlay cannot conceal a
        // newly active foreign VPN taking public payload routes.
        if (activeSelection_ && activeForeignVpnRoutePlan_ && foreignVpnRouteChecker_) {
            diagnostics::DiagnosticSpan foreignSpan(diagnostics::SpanPhase::EnvironmentForeignRoute);
            *activeForeignVpnRoutePlan_ = inverseForeignRoutePlan(std::move(*activeForeignVpnRoutePlan_));
            const auto* protocol = findProtocolDescriptor(activeProtocol_);
            if (usesXray(adapter_) || (protocol && protocol->engine == ProtocolEngineKind::Hysteria2))
                activeForeignVpnRoutePlan_->activeInterfaceLuid = activeProbeRequest_
                    ? activeProbeRequest_->interfaceLuid : 0U;
            const auto assessment = foreignVpnRouteChecker_(*activeForeignVpnRoutePlan_);
            recordForeignRouteAssessment(assessment, *activeForeignVpnRoutePlan_, activeProtocol_, true,
                activeGeneration_, events);
            if (assessment.status != WindowsForeignVpnRouteStatus::Clear) {
                environmentNativeError = assessment.status == WindowsForeignVpnRouteStatus::ForeignFullTunnel
                    ? WindowsWireGuardAdapterError::ForeignVpnFullTunnel : WindowsWireGuardAdapterError::ForeignVpnInventoryUnavailable;
                canIgnoreStableNetworkEvent = false;
            }
        }
    }
    if (events.any() &&
        networkScopeProvider_ &&
        canIgnoreStableNetworkEvent) {
        try {
            diagnostics::DiagnosticSpan scopeSpan(diagnostics::SpanPhase::EnvironmentNetworkScope);
            const auto current = boundEndpointAddress
                ? networkScopeProvider_->currentScopeForEndpoint(*boundEndpointAddress)
                : networkScopeProvider_->currentScope();
            scopeSpan.finish();
            if (current.status == failover::NetworkScopeStatus::Unavailable) {
                std::scoped_lock stateLock(stateMutex_);
                if (activeNetworkScopeId_ == boundNetworkScopeId && connectHealthEstablished_ && connectWatchdogPending_) {
                    if (!unavailableUnderlayDeadline_) unavailableUnderlayDeadline_ = diagnosticClock_->now() + UnavailableUnderlayGrace;
                    return {};
                }
            }
            if (current.status ==
                    failover::NetworkScopeStatus::Available &&
                current.scopeId == *boundNetworkScopeId &&
                failover::isValidNetworkScopeId(
                    current.scopeId)) {
                std::scoped_lock stateLock(stateMutex_);
                if (recoveryCompleted_ &&
                    activeSelection_.has_value() &&
                    activeProbeRequest_.has_value() &&
                    activeNetworkScopeId_ ==
                        boundNetworkScopeId) {
                    unavailableUnderlayDeadline_.reset();
                    diagnostics::DiagnosticSpan nativeSpan(diagnostics::SpanPhase::EnvironmentNativeProof);
                    const auto native =
                        observeOwnerNativeHealthLocked();
                    environmentNativeError = native.error;
                    const bool pendingNativeLink = connectWatchdogPending_ && !connectHealthEstablished_;
                    if (native.engineHealthy && !native.hardFailure && native.error == WindowsWireGuardAdapterError::None &&
                        (ownerEntryReadyLocked(native) || pendingNativeLink)) {
                        return {};
                    }
                }
            } else if (current.status == failover::NetworkScopeStatus::Available && failover::isValidNetworkScopeId(current.scopeId)) {
                std::scoped_lock stateLock(stateMutex_);
                if (connectHealthEstablished_ && activeNetworkScopeId_ == boundNetworkScopeId && activeSelection_ &&
                    instanceBoundLocked(*activeSelection_)) {
                    const auto previousReceive = activePeerRxProofAt_;
                    const auto native = observeOwnerNativeHealthLocked();
                    const bool positiveReceive = activePeerRxProofAt_ && activePeerRxProofAt_ != previousReceive;
                    const bool userspaceAlive = activeProbeRequest_->requireTcpEgress &&
                        native.entryLiveness == EntryLiveness::Alive;
                    if (ownerEntryReadyLocked(native) && (positiveReceive || userspaceAlive)) {
                        activeNetworkScopeId_ = current.scopeId;
                        unavailableUnderlayDeadline_.reset();
                        return {};
                    }
                    // The new network can appear before the old peer has had
                    // time to reply. Give it the remainder of the same window.
                    if (unavailableUnderlayDeadline_ && native.engineHealthy && !native.hardFailure &&
                        native.error == WindowsWireGuardAdapterError::None) return {};
                }
            }
        } catch (...) {
        }
    }
    {
        std::scoped_lock stateLock(stateMutex_);
        if (!recoveryCompleted_) {
            return {
                .error =
                    WindowsWireGuardSessionError::
                        RecoveryRequired,
            };
        }
        invalidateConnectWatchdogLocked();
    }
    connectWatchdog_->stop();
    std::scoped_lock stateLock(stateMutex_);
    try {
        if (!activeSelection_.has_value()) {
            healthProbe_->stop();
            activeProbeRequest_.reset();
            activeNetworkScopeId_.reset();
            // Nothing is selected, so nothing may be held. Cleanup still owed
            // from a failed activation is not the same thing as a tunnel
            // carrying traffic with nobody watching it: the first is finished
            // here quietly, the second is a lost invariant and says so.
            const bool carriedTraffic = adapters_->hasInstances();
            const auto cleaned = releaseActiveInstanceLocked();
            if (cleaned.succeeded() && !carriedTraffic) {
                return {};
            }
            recoveryCompleted_ = false;
            return {
                .error = cleaned.succeeded()
                    ? WindowsWireGuardSessionError::
                          JournalFailure
                    : WindowsWireGuardSessionError::
                          CleanupFailure,
                .adapterError = cleaned.error,
            };
        }

        const auto durable = sessionJournal_->load();
        if (!durable.loaded() ||
            durable.record->operation !=
                WindowsWireGuardSessionOperation::Connect ||
            !sameCandidateScope(durable.record->selection, *activeSelection_) ||
            durable.record->selection.manifestVersion != activeReceiptManifestVersion_ ||
            durable.record->result !=
                WindowsWireGuardSessionError::None ||
            durable.record->state !=
                WindowsWireGuardConnectionState::Connected ||
            (durable.record->phase !=
                 WindowsWireGuardSessionJournalPhase::Applied &&
             durable.record->phase !=
                 WindowsWireGuardSessionJournalPhase::
                     Acknowledged)) {
            healthProbe_->stop();
            activeProbeRequest_.reset();
            const auto cleaned = releaseActiveInstanceLocked();
            if (cleaned.succeeded()) {
                activeSelection_.reset();
                activeNetworkScopeId_.reset();
            }
            recoveryCompleted_ = false;
            return {
                .error = cleaned.succeeded()
                    ? WindowsWireGuardSessionError::
                          JournalFailure
                    : WindowsWireGuardSessionError::
                          CleanupFailure,
                .adapterError = cleaned.error,
            };
        }

        return terminateConnectLocked(
            durable.record->idempotencyKey,
            environmentNativeError == WindowsWireGuardAdapterError::None
                ? WindowsWireGuardSessionError::HealthUnavailable : WindowsWireGuardSessionError::AdapterFailure,
            false, 0U, environmentNativeError);
    } catch (...) {
        healthProbe_->stop();
        activeProbeRequest_.reset();
        const auto cleaned = releaseActiveInstanceLocked();
        if (cleaned.succeeded()) {
            activeSelection_.reset();
            activeNetworkScopeId_.reset();
        }
        recoveryCompleted_ = false;
        return {
            .error = cleaned.succeeded()
                ? WindowsWireGuardSessionError::JournalFailure
                : WindowsWireGuardSessionError::CleanupFailure,
            .adapterError = cleaned.error,
        };
    }
}

bool WindowsWireGuardSession::isDuplicateActiveConnect(
    const WindowsWireGuardSessionSelection& selection, const std::string& idempotencyKey) noexcept
{
    const PrimaryOperationScope operationScope(this);
    std::scoped_lock lifecycleLock(lifecycleMutex_);
    std::scoped_lock stateLock(stateMutex_);
    try {
        if (!recoveryCompleted_ || connectCancellationRequested_.load(std::memory_order_acquire) ||
            !isValidWindowsWireGuardSessionIdempotencyKey(WindowsWireGuardSessionOperation::Connect, idempotencyKey) ||
            activeSelection_ != selection || !instanceBoundLocked(selection) ||
            checkProfileValidityLocked(!connectHealthEstablished_) != WindowsWireGuardSessionError::None) return false;
        const auto durable = sessionJournal_->load();
        return durable.loaded() && durable.record->idempotencyKey != idempotencyKey &&
            durable.record->result == WindowsWireGuardSessionError::None &&
            durable.record->state == WindowsWireGuardConnectionState::Connected &&
            !connectCancellationRequested_.load(std::memory_order_acquire);
    } catch (...) {
        return false;
    }
}

bool WindowsWireGuardSession::acknowledge(
    const std::string& idempotencyKey) noexcept
{
    const PrimaryOperationScope operationScope(this);
    std::scoped_lock lifecycleLock(lifecycleMutex_);
    std::scoped_lock stateLock(stateMutex_);
    try {
        const bool acknowledged = sessionJournal_->markAcknowledged(idempotencyKey) ==
            WindowsWireGuardSessionJournalError::None;
        if (acknowledged && primaryTransportConnectKey_ == idempotencyKey &&
            activeSelection_ && instanceBoundLocked(*activeSelection_)) {
            primaryTransportAcknowledged_ = true;
        }
        return acknowledged;
    } catch (...) {
        return false;
    }
}

bool WindowsWireGuardSession::
    acknowledgeDisconnectedCleanup(
    const std::string& idempotencyKey) noexcept
{
    const PrimaryOperationScope operationScope(this);
    std::scoped_lock lifecycleLock(lifecycleMutex_);
    std::scoped_lock stateLock(stateMutex_);
    try {
        if (!isValidWindowsWireGuardSessionIdempotencyKey(
                WindowsWireGuardSessionOperation::Disconnect, idempotencyKey) ||
            !recoveryCompleted_ || activeSelection_ ||
            activeInstance_ != InvalidWindowsWireGuardInstanceHandle ||
            standbyMutationOrDebtLocked() || adapters_->hasInstances()) {
            return false;
        }
        const auto durable = sessionJournal_->load();
        if (durable.error == WindowsWireGuardSessionJournalError::NotFound) {
            return true;
        }
        if (!durable.loaded() ||
            durable.record->state != WindowsWireGuardConnectionState::Disconnected ||
            durable.record->phase == WindowsWireGuardSessionJournalPhase::Prepared) {
            return false;
        }
        return sessionJournal_->markAcknowledged(durable.record->idempotencyKey) ==
            WindowsWireGuardSessionJournalError::None;
    } catch (...) {
        return false;
    }
}

bool WindowsWireGuardSession::
    operationAwaitingAcknowledgement(
    const std::string& idempotencyKey) noexcept
{
    const PrimaryOperationScope operationScope(this);
    std::scoped_lock lifecycleLock(lifecycleMutex_);
    std::scoped_lock stateLock(stateMutex_);
    try {
        const auto durable = sessionJournal_->load();
        return durable.loaded() &&
            durable.record->idempotencyKey ==
                idempotencyKey &&
            (durable.record->phase ==
                 WindowsWireGuardSessionJournalPhase::Applied ||
             durable.record->phase ==
                 WindowsWireGuardSessionJournalPhase::
                     Recovered);
    } catch (...) {
        return false;
    }
}

WindowsWireGuardSessionStatus
WindowsWireGuardSession::status() noexcept
{
    const PrimaryOperationScope operationScope(this);
    std::scoped_lock lifecycleLock(lifecycleMutex_);
    std::scoped_lock stateLock(stateMutex_);
    if (!recoveryCompleted_) {
        return {
            .result = {
                .error =
                    WindowsWireGuardSessionError::
                        RecoveryRequired,
            },
        };
    }
    try {
        const auto validity = enforceContinuationLocked();
        if (!validity.succeeded() && !recoveryCompleted_) {
            return {.result = validity};
        }
        const auto durable = sessionJournal_->load();
        if (durable.error ==
            WindowsWireGuardSessionJournalError::NotFound) {
            return {};
        }
        if (!durable.loaded() ||
            durable.record->phase ==
                WindowsWireGuardSessionJournalPhase::Prepared) {
            return {
                .result = {
                    .error =
                        WindowsWireGuardSessionError::
                            JournalFailure,
                },
            };
        }
        WindowsWireGuardSessionStatus status{
            .result = {
                .error = durable.record->result,
                .adapterError =
                    durable.record->adapterError,
            },
            .state = durable.record->state,
        };
        if (status.state !=
            LocalAgentConnectionState::Disconnected) {
            status.selection = activeSelection_ ? *activeSelection_ : durable.record->selection;
        } else if (durable.record->phase ==
                       WindowsWireGuardSessionJournalPhase::Recovered &&
                   !activeSelection_ &&
                   activeInstance_ == InvalidWindowsWireGuardInstanceHandle) {
            status.recoveredOperationIdempotencyKey = durable.record->idempotencyKey;
        }
        return status;
    } catch (...) {
        return {
            .result = {
                .error =
                    WindowsWireGuardSessionError::
                        JournalFailure,
            },
        };
    }
}

LocalAgentHealthResult WindowsWireGuardSession::health()
    noexcept
{
    const PrimaryOperationScope operationScope(this);
    std::scoped_lock lifecycleLock(lifecycleMutex_);
    std::scoped_lock stateLock(stateMutex_);
    try {
        if (!recoveryCompleted_) {
            return {
                .sessionError =
                    LocalAgentSessionError::
                        RecoveryRequired,
            };
        }
        const auto validity = enforceContinuationLocked();
        if (!validity.succeeded()) {
            return {.sessionError = validity.error};
        }
        if (!activeSelection_.has_value() ||
            !instanceBoundLocked(*activeSelection_)) {
            if (terminalAdapterError_ != WindowsWireGuardAdapterError::None) {
                return {.sessionError = LocalAgentSessionError::AdapterFailure,
                    .adapterErrorCode = std::string(windowsWireGuardAdapterErrorCode(terminalAdapterError_))};
            }
            if (terminalSessionError_ != WindowsWireGuardSessionError::None)
                return {.sessionError = terminalSessionError_};
            return {
                .sessionError =
                    LocalAgentSessionError::
                        HealthUnavailable,
            };
        }
        const auto native = observeOwnerNativeHealthLocked();
        if (native.error != WindowsWireGuardAdapterError::None) {
            return {.sessionError = LocalAgentSessionError::AdapterFailure,
                .adapterErrorCode = std::string(windowsWireGuardAdapterErrorCode(native.error))};
        }
        const auto probe = healthProbe_->sample(
            *activeProbeRequest_);
        // Keep native health alongside failed diagnostic checks. A completed
        // failure uses the existing bounded diagnostic category, without
        // discarding ownership or turning a probe verdict into entry death.
        const bool hardFailure = native.hardFailure || native.entryLiveness == EntryLiveness::Dead;
        const auto now = diagnosticClock_->now();
        const bool recentPeerReceive = activePeerRxProofAt_ && now >= *activePeerRxProofAt_ &&
            now - *activePeerRxProofAt_ <= EgressReceiveVeto;
        const auto* protocol = findProtocolDescriptor(activeProtocol_);
        const bool usesNativeUserspaceProof = usesXray(adapter_) || (protocol && protocol->engine == ProtocolEngineKind::Hysteria2);
        const bool recentCaptureReceive = untrackedXrayReceiveAt_ && now >= *untrackedXrayReceiveAt_ &&
            now - *untrackedXrayReceiveAt_ < XrayCaptureReceiveVeto;
        const bool nativeForwarding = recentPeerReceive || recentCaptureReceive ||
            (usesNativeUserspaceProof && native.entryLiveness == EntryLiveness::Alive);
        const bool egressProofAllowed = nativeForwarding ||
            (!native.entryProbeUnanswered && !native.confirmedEgressFailure);
        const bool boundProbeFailed = probe.ready && probe.sequence != 0U && !probe.inconclusive &&
            (!probe.dnsHealthy || !probe.egressHealthy || probe.hardFailure);
        // Entry traffic, including locally generated TUN RX, cannot answer
        // for the exit. A sustained failure also counts when bound DNS could
        // not resolve either HTTPS origin.
        const bool sustainedBoundFailure = boundProbeFailed && probe.sustainedFailure && !probe.hardFailure;
        const bool credibleObservation = native.peerStatisticsAvailable || native.nativeAuthenticated ||
            native.confirmedEgressFailure || native.entryProbeUnanswered || nativeForwarding;
        const bool egressFailed = credibleObservation && native.engineHealthy && !hardFailure &&
            (sustainedBoundFailure || (!nativeForwarding &&
                (native.confirmedEgressFailure || native.entryProbeUnanswered ||
                    (boundProbeFailed && (!activeProbeRequest_->fastOutageDetection || probe.sustainedFailure)))));
        return {
            .adapterErrorCode = egressFailed ? "egress_probe_failed" : "",
            .snapshot =
                LocalAgentHealthSnapshot{
                    .selection = *activeSelection_,
                    .engineHealthy =
                        native.engineHealthy && !hardFailure,
                    .nativeAuthenticated =
                        native.nativeAuthenticated,
                    .rxObserved = subtractCounter(native.rxBytes, activeRxBaseline_) != 0U,
                    .dnsHealthy =
                        probe.ready &&
                        probe.dnsHealthy,
                    .egressProbeHealthy =
                        egressProofAllowed && probe.ready && probe.egressHealthy,
                    .hardFailure = hardFailure,
                    .rxBytes = subtractCounter(
                        native.rxBytes,
                        activeRxBaseline_),
                    .txBytes = subtractCounter(
                        native.txBytes,
                        activeTxBaseline_),
                    .counterIdentity = sessionCounterIdentity(
                        native,
                        activeGeneration_,
                        activeInstance_,
                        activeProbeRequest_
                            ? activeProbeRequest_->interfaceLuid
                            : 0U),
                    .peerStatisticsAvailable = native.peerStatisticsAvailable,
                    .handshakeAgeBucket = native.handshakeAgeBucket,
                    .probeFresh = egressProofAllowed && probe.ready && probe.sequence != 0U &&
                        probe.dnsHealthy && probe.egressHealthy &&
                        !probe.hardFailure && !probe.inconclusive,
                    .actualExitRegion = egressProofAllowed && probe.ready && probe.sequence != 0U && probe.dnsHealthy &&
                        probe.egressHealthy && !probe.hardFailure && !probe.inconclusive
                            ? probe.actualExitRegion : std::string{},
                },
        };
    } catch (...) {
        return {
            .sessionError =
                LocalAgentSessionError::HealthUnavailable,
        };
    }
}

WindowsTrafficJournalBindingObservation WindowsWireGuardSession::trafficJournalBinding() const noexcept
{
    if (journalDisconnecting_.load(std::memory_order_acquire)) return {};
    const std::unique_lock lifecycleLock(lifecycleMutex_, std::try_to_lock);
    if (!lifecycleLock.owns_lock()) return {.busy = true};
    const std::unique_lock stateLock(stateMutex_, std::try_to_lock);
    if (!stateLock.owns_lock()) return {.busy = true};
    if (!recoveryCompleted_ || !activeSelection_ || !activeProbeRequest_ || activeGeneration_ == 0U ||
        activeInstance_ == InvalidVpnInstanceHandle || activeProbeRequest_->interfaceLuid == 0U ||
        activeProbeRequest_->selection != *activeSelection_) return {};
    const auto* protocol = findProtocolDescriptor(activeProtocol_);
    if (!protocol) return {};
    return {.binding = WindowsTrafficJournalBinding{
        .engine = usesXray(adapter_) ? ProtocolEngineKind::XrayReality : protocol->engine,
        .generation = activeGeneration_,
        .interfaceLuid = activeProbeRequest_->interfaceLuid}};
}

LocalAgentTunnelRouteResult WindowsWireGuardSession::tunnelRoute() noexcept
{
    const PrimaryOperationScope operationScope(this);
    std::scoped_lock lifecycleLock(lifecycleMutex_);
    std::scoped_lock stateLock(stateMutex_);
    try {
        if (!recoveryCompleted_) return {.error = LocalAgentError::Unavailable};
        const auto validity = enforceContinuationLocked();
        if (!validity.succeeded()) return {.error = localAgentStageValidityError(validity.error)};
        const auto healthy = [this] {
            if (!activeSelection_ || !instanceBoundLocked(*activeSelection_)) return false;
            const auto native = observeOwnerNativeHealthLocked();
            return ownerEntryReadyLocked(native);
        };
        if (!healthy()) return {.error = LocalAgentError::Unavailable};
        const auto interfaceLuid = activeProbeRequest_->interfaceLuid;
        const auto snapshot = readTunnelRouteSnapshot(interfaceLuid);
        if (!snapshot || snapshot->interfaceLuid != interfaceLuid || !healthy()) {
            return {.error = LocalAgentError::Unavailable};
        }
        const auto afterReadback = enforceContinuationLocked();
        if (!afterReadback.succeeded()) return {.error = localAgentStageValidityError(afterReadback.error)};
        LocalAgentTunnelRoute route{
            .selection = *activeSelection_, .interfaceId = interfaceLuid,
            .sourceAddresses = snapshot->sourceAddresses, .dnsServers = snapshot->dnsServers,
        };
        if (!isValidLocalAgentTunnelRoute(route)) return {.error = LocalAgentError::Unavailable};
        return {.route = std::move(route)};
    } catch (...) {
        return {.error = LocalAgentError::Unavailable};
    }
}

LocalAgentStandbyCapabilities
WindowsWireGuardSession::extensionCapabilities() noexcept
{
    const PrimaryOperationScope operationScope(this);
    std::scoped_lock lifecycleLock(lifecycleMutex_);
    std::scoped_lock stateLock(stateMutex_);
    std::vector<LocalAgentStandbyProtocolPair> pairs;
    if (warmStandbyEnabled() && standbyJournal_ && standbyExecutor_ &&
        (warmStandbyPolicy_ != WindowsWarmStandbyPolicy::Production || warmStandbyHandoverCheck_)) {
        struct EngineSnapshot {
            std::shared_ptr<IVpnAdapter> adapter;
            VpnAdapterCapabilitySnapshot support;
        };
        std::vector<EngineSnapshot> engines;
        for (const auto& registration : adapters_->registrations()) {
            engines.push_back({registration.adapter, registration.adapter->capabilitySnapshot()});
        }
        const auto snapshot = [&](const std::string_view protocol) -> const EngineSnapshot* {
            const auto adapter = adapterForCandidate(protocol);
            const auto found = std::ranges::find(engines, adapter, &EngineSnapshot::adapter);
            return found == engines.end() ? nullptr : &*found;
        };
        const auto protocols = adapters_->supportedProtocolCodes();
        const bool routingRulesFence = !routingRulesDnsHandover_ &&
            captureRoutingPolicy_ && captureRoutingPolicy_->captureRoutingModes().second;
        for (const auto& active : protocols) {
            const auto* const activeEngine = snapshot(active);
            for (const auto& reserve : protocols) {
                const auto* const reserveEngine = snapshot(reserve);
                if (windowsStandbyPairAllowed(warmStandbyPolicy_, active, reserve, routingRulesFence) &&
                    activeEngine && reserveEngine && activeEngine->support.supportsActiveHandover &&
                    reserveEngine->support.supportsStandby && activeEngine->support.credentialAdmissionAvailable &&
                    reserveEngine->support.credentialAdmissionAvailable && activeEngine->support.capacity != 0U &&
                    reserveEngine->support.capacity != 0U &&
                    (activeEngine != reserveEngine || activeEngine->support.capacity >= 2U))
                    pairs.push_back({.activeProtocol = active, .reserveProtocol = reserve});
            }
        }
    }
    const bool available = !pairs.empty();
    const auto supportsPair = [&](const std::string_view active, const std::string_view reserve) {
        return std::ranges::any_of(pairs, [&](const auto& pair) {
            return pair.activeProtocol == active && pair.reserveProtocol == reserve;
        });
    };
    return {
        .available = available,
        .extensionVersion = 2U,
        .prepareCommandAvailable = available,
        .healthCommandAvailable = available,
        .promoteCommandAvailable = available,
        .dropCommandAvailable = available,
        .asynchronousPrepare = true,
        .wireGuardReserveAvailable = supportsPair(WireGuardProtocolCode, WireGuardProtocolCode),
        .activeAwgWireGuardReserveAvailable = supportsPair(AmneziaWireGuardProtocolCode, WireGuardProtocolCode),
        .maximumReserveTunnels = available ? 1U : 0U,
        .protocolPairs = std::move(pairs),
    };
}

LocalAgentStandbyResult WindowsWireGuardSession::prepareStandby(
    const WindowsWireGuardSessionSelection& selection,
    const std::string& idempotencyKey) noexcept
{
    const PrimaryOperationScope operationScope(this);
    // Refuse even an old client with cached warm capabilities before taking
    // locks, reconciling workers, enforcing continuation or touching an engine.
    if (!warmStandbyEnabled()) {
        return {.error = LocalAgentError::CapabilityUnavailable,
            .sessionError = WindowsWireGuardSessionError::UnsupportedProtocol,
            .status = {.state = LocalAgentStandbyState::Unavailable}};
    }
    const auto started = std::chrono::steady_clock::now();
    std::shared_ptr<IWindowsWireGuardAdapter> standbyAdapter;
    AgentProfileCandidate standbyCandidate;
    profile::SecretBytes plaintext;
    LocalAgentTunnelIdentity preparedReserve;
    VpnStandbyProbeContext standbyProbeContext;
    {
        std::scoped_lock lifecycleLock(lifecycleMutex_);
        std::scoped_lock stateLock(stateMutex_);
        reconcileStandbyWorkerLocked();
        if (!standbyJournal_ || !standbyExecutor_ ||
            warmStandbyHandoverLocked() == WindowsWarmStandbyHandover::Unavailable) {
            return {
                .error = LocalAgentError::CapabilityUnavailable,
                .sessionError =
                    WindowsWireGuardSessionError::UnsupportedProtocol,
                .status =
                    standbyStatusLocked(LocalAgentStandbyState::Unavailable),
            };
        }
        if (!recoveryCompleted_) {
            return {
                .sessionError =
                    WindowsWireGuardSessionError::RecoveryRequired,
                .status =
                    standbyStatusLocked(LocalAgentStandbyState::Unavailable),
            };
        }
        const auto validity = enforceContinuationLocked();
        if (!validity.succeeded()) {
            return {
                .sessionError = validity.error,
                .adapterErrorCode =
                    validity.adapterError ==
                            WindowsWireGuardAdapterError::None
                        ? std::string{}
                        : std::string(windowsWireGuardAdapterErrorCode(
                              validity.adapterError)),
                .status =
                    standbyStatusLocked(LocalAgentStandbyState::Unavailable),
            };
        }
        if (!validStandbyIdempotencyKey(
                PrepareStandbyPrefix,
                idempotencyKey) ||
            !isValidWindowsWireGuardSessionSelection(selection)) {
            return {
                .error = LocalAgentError::InvalidRequest,
                .sessionError =
                    WindowsWireGuardSessionError::SelectionMismatch,
                .status =
                    standbyStatusLocked(LocalAgentStandbyState::Unavailable),
            };
        }
        if (!activeSelection_.has_value() ||
            !activeProbeRequest_.has_value() ||
            activeGeneration_ == 0U ||
            !instanceBoundLocked(*activeSelection_)) {
            return {
                .sessionError =
                    WindowsWireGuardSessionError::HealthUnavailable,
                .status =
                    standbyStatusLocked(LocalAgentStandbyState::Empty),
            };
        }
        const auto loaded = stageJournal_->load();
        if (!loaded.loaded() || loaded.record->legacyRetired ||
            loaded.record->phase == StageProfileJournalPhase::Prepared ||
            loaded.record->result != LocalAgentError::None ||
            loaded.record->validityFailure != WindowsWireGuardSessionError::None) {
            return {.sessionError = WindowsWireGuardSessionError::ProfileNotApplied,
                .status = standbyStatusLocked(reserveIdentity_
                    ? LocalAgentStandbyState::Dropping : LocalAgentStandbyState::Empty)};
        }
        reconcileProfileRefreshLocked(*loaded.record);
        const auto& request = loaded.record->request;
        const auto mismatch = [&] {
            const bool superseded = request.profileId == selection.profileId && request.deviceId == selection.deviceId &&
                request.manifestVersion > selection.manifestVersion;
            recordStandbyProfileBinding(diagnostics::StandbyPhase::Prepare,
                superseded ? diagnostics::StandbyReason::ProfileSuperseded : diagnostics::StandbyReason::SessionFailure,
                activeSelection_->manifestVersion, selection.manifestVersion, request.manifestVersion,
                WindowsWireGuardSessionError::SelectionMismatch);
            auto status = standbyStatusLocked(reserveIdentity_
                ? LocalAgentStandbyState::Dropping : LocalAgentStandbyState::Empty);
            if (superseded) status.detailCode = StandbyProfileSuperseded;
            return LocalAgentStandbyResult{.sessionError = WindowsWireGuardSessionError::SelectionMismatch,
                .status = std::move(status)};
        };
        if ((request.localKeySource && (!isValidLocalKeyStage(request) ||
                request.manifestVersion != activeSelection_->manifestVersion)) ||
            request.profileId != activeSelection_->profileId ||
            request.deviceId != activeSelection_->deviceId ||
            request.manifestVersion < activeSelection_->manifestVersion ||
            request.profileId != selection.profileId ||
            request.deviceId != selection.deviceId ||
            request.manifestVersion != selection.manifestVersion) return mismatch();
        if (reserveProfileSupersededLocked()) {
            return {.sessionError = WindowsWireGuardSessionError::ProfileNotApplied,
                .status = standbyStatusLocked(LocalAgentStandbyState::Dropping)};
        }
        if (reserveIdentity_.has_value()) {
            if (reserveOperationKey_ == idempotencyKey &&
                reserveIdentity_->selection == selection) {
                if (standbyProtectedTerminal_) {
                    const auto failed = standbyJournal_->load();
                    return {
                        .sessionError = failed.loaded() &&
                                failed.record->idempotencyKey == idempotencyKey &&
                                failed.record->result != LocalAgentSessionError::None
                            ? failed.record->result : LocalAgentSessionError::CleanupFailure,
                        .adapterErrorCode = failed.loaded()
                            ? std::string(windowsWireGuardAdapterErrorCode(failed.record->adapterError))
                            : std::string{},
                        .status = standbyStatusLocked(LocalAgentStandbyState::ProtectedTerminal),
                    };
                }
                return {
                    .status = standbyStatusLocked(reservePreparing_
                        ? LocalAgentStandbyState::Preparing
                        : LocalAgentStandbyState::Ready),
                };
            }
            return {
                .sessionError = reservePreparing_
                    ? WindowsWireGuardSessionError::HealthUnavailable
                    : WindowsWireGuardSessionError::AdapterFailure,
                .adapterErrorCode =
                    std::string(windowsWireGuardAdapterErrorCode(
                        WindowsWireGuardAdapterError::AlreadyActive)),
                .status = standbyStatusLocked(standbyProtectedTerminal_
                    ? LocalAgentStandbyState::ProtectedTerminal : reservePreparing_
                    ? LocalAgentStandbyState::Preparing
                    : LocalAgentStandbyState::Ready),
            };
        }
        auto lease = validityLease_;
        const auto admitted = admitStandbyProfileLocked(*loaded.record, selection, lease);
        if (admitted != WindowsWireGuardSessionError::None) {
            return {.sessionError = admitted, .status = standbyStatusLocked(LocalAgentStandbyState::Empty)};
        }
        const auto reserveCandidate = std::ranges::find(
            request.candidates,
            selection.candidateId,
            &AgentProfileCandidate::id);
        if (reserveCandidate == request.candidates.end()) {
            return {
                .sessionError =
                    WindowsWireGuardSessionError::CandidateUnavailable,
                .status =
                    standbyStatusLocked(LocalAgentStandbyState::Empty),
            };
        }
        standbyAdapter = adapterForCandidate(reserveCandidate->protocol);
        if (!windowsStandbyPairAllowed(warmStandbyPolicy_, activeProtocol_, reserveCandidate->protocol,
                !routingRulesDnsHandover_ && captureRoutingPolicy_ && captureRoutingPolicy_->captureRoutingModes().second) ||
            adapterForCandidate(activeProtocol_) != adapter_ ||
            !standbyPairSupported(adapter_, standbyAdapter)) {
            return {
                .error = LocalAgentError::CapabilityUnavailable,
                .sessionError =
                    WindowsWireGuardSessionError::UnsupportedProtocol,
                .status =
                    standbyStatusLocked(LocalAgentStandbyState::Unavailable),
            };
        }
        if (activeSelection_->candidateId == reserveCandidate->id ||
            activeProbeRequest_->expectedExitRegion != request.expectedExitRegion ||
            activeBinding_.entryCode == reserveCandidate->entryCode ||
            activeBinding_.faultDomain.empty() ||
            reserveCandidate->faultDomain.empty() ||
            activeBinding_.faultDomain ==
                reserveCandidate->faultDomain) {
            return mismatch();
        }
        auto opened = openCredentialEnvelope(
            *identity_,
            credentialEnvelopeContext(request, *reserveCandidate),
            reserveCandidate->encryptedConfiguration);
        if (!opened.opened()) {
            return {
                .sessionError =
                    WindowsWireGuardSessionError::DecryptionFailure,
                .status =
                    standbyStatusLocked(LocalAgentStandbyState::Empty),
            };
        }
        const bool wireGuardViaXray = reserveCandidate->protocol == WireGuardProtocolCode && usesXray(standbyAdapter);
        const auto reserveEndpointAddress = candidateEndpointAddress(*reserveCandidate, *opened.plaintext, wireGuardViaXray);
        if (warmStandbyPolicy_ == WindowsWarmStandbyPolicy::Production && reserveEndpointAddress &&
            reserveEndpointAddress == activeEndpointAddress_) {
            return {.error = LocalAgentError::Rejected,
                .sessionError = WindowsWireGuardSessionError::SelectionMismatch,
                .status = standbyStatusLocked(LocalAgentStandbyState::Empty)};
        }
        std::vector<WireGuardIpAddress> reserveDnsServers;
        if (const auto parsed = validateProtocolConfiguration(*reserveCandidate, *opened.plaintext);
            !wireGuardViaXray && parsed.validated()) {
            if (parsed.wireGuard) reserveDnsServers = parsed.wireGuard->interfaceConfiguration.dnsServers;
            if (parsed.amneziaWireGuard)
                reserveDnsServers = parsed.amneziaWireGuard->wireGuard.interfaceConfiguration.dnsServers;
        }
        plaintext = std::move(*opened.plaintext);
        const LocalAgentTunnelIdentity activeIdentity{
            .selection = *activeSelection_,
            .generation = activeGeneration_,
            .interfaceId = activeProbeRequest_->interfaceLuid,
        };
        if (roleGeneration_ ==
            (std::numeric_limits<std::uint64_t>::max)()) {
            return {
                .sessionError =
                    WindowsWireGuardSessionError::AdapterFailure,
                .status =
                    standbyStatusLocked(LocalAgentStandbyState::Empty),
            };
        }
        preparedReserve = LocalAgentTunnelIdentity{
            .selection = selection,
            .generation = ++roleGeneration_,
            .interfaceId = activeProbeRequest_->interfaceLuid + 1U,
        };
        if (!isCompatibleLocalAgentPromotionIdentityPair(
                activeIdentity,
                preparedReserve)) {
            return {
                .error = LocalAgentError::Rejected,
                .sessionError =
                    WindowsWireGuardSessionError::SelectionMismatch,
                .status =
                    standbyStatusLocked(LocalAgentStandbyState::Empty),
            };
        }
        preparedReserve.interfaceId = 0U;
        const auto prepared = standbyJournal_->prepareReserveForProtocols(
            idempotencyKey,
            preparedReserve, activeProtocol_, reserveCandidate->protocol);
        if (prepared != WindowsWireGuardStandbyJournalError::None) {
            return {
                .sessionError =
                    WindowsWireGuardSessionError::JournalFailure,
                .status =
                    standbyStatusLocked(LocalAgentStandbyState::Empty),
            };
        }
        reserveIdentity_ = preparedReserve;
        reserveAdapter_ = standbyAdapter;
        reserveProtocol_ = reserveCandidate->protocol;
        reserveBinding_ = {reserveCandidate->entryCode, reserveCandidate->faultDomain, reserveCandidate->transport,
            configurationDigest(plaintext)};
        reserveEndpointAddress_ = reserveEndpointAddress;
        reserveInstance_ = InvalidWindowsWireGuardInstanceHandle;
        reserveProbeRequest_ = WindowsTunnelHealthProbeRequest{
            .selection = selection,
            .interfaceLuid = 0U,
            .expectedExitRegion = request.expectedExitRegion,
            .policy = reserveCandidate->probePolicy,
            .requireTcpEgress = true,
            .interfaceBoundStandby =
                (reserveCandidate->protocol == WireGuardProtocolCode || reserveCandidate->protocol == AmneziaWireGuardProtocolCode),
            .dnsServers = std::move(reserveDnsServers),
            .operatorEgressProbe = request.operatorEgressProbe,
        };
        standbyProbeContext = {
            .selection = selection,
            .expectedExitRegion = request.expectedExitRegion,
            .policy = reserveCandidate->probePolicy,
            .operatorEgressProbe = request.operatorEgressProbe,
        };
        reserveOperationKey_ = idempotencyKey;
        reserveWorkerGeneration_ = preparedReserve.generation;
        reservePreparing_ = true;
        standbyProtectedTerminal_ = false;
        if (standbyAsyncState_) {
            std::scoped_lock asyncLock(standbyAsyncState_->mutex);
            standbyAsyncState_->generation = preparedReserve.generation;
            standbyAsyncState_->idempotencyKey = idempotencyKey;
            standbyAsyncState_->canceled = false;
            standbyAsyncState_->inFlight = false;
            standbyAsyncState_->completed = false;
            standbyAsyncState_->stale = false;
            standbyAsyncState_->cleanupAmbiguous = false;
            standbyAsyncState_->created = {};
            standbyAsyncState_->interfaceLuid.reset();
            standbyAsyncState_->health = {};
            standbyAsyncState_->staleCleanup = {};
        }
        standbyCandidate = AgentProfileCandidate{
            .id = reserveCandidate->id,
            .entryCode = reserveCandidate->entryCode,
            .faultDomain = reserveCandidate->faultDomain,
            .protocol = reserveCandidate->protocol,
            .priority = reserveCandidate->priority,
            .transport = reserveCandidate->transport,
            .probePolicy = reserveCandidate->probePolicy,
            .envelopeVersion = reserveCandidate->envelopeVersion,
            .recipientKeyId = reserveCandidate->recipientKeyId,
            .encryptedConfiguration = profile::SecretBytes({reserveCandidate->encryptedConfiguration.bytes().begin(),
                reserveCandidate->encryptedConfiguration.bytes().end()}),
        };
    }

    try {
        auto asyncState = standbyAsyncState_;
        auto plaintextState =
            std::make_shared<profile::SecretBytes>(
                std::move(plaintext));
        auto standbyCandidateState =
            std::make_shared<AgentProfileCandidate>(
                std::move(standbyCandidate));
        standbyExecutor_([
            asyncState,
            standbyAdapter = std::move(standbyAdapter),
            standbyJournal = standbyJournal_,
            standbyCandidateState,
            plaintextState,
            probeContext = std::move(standbyProbeContext),
            generation = preparedReserve.generation,
            idempotencyKey
        ]() mutable {
            try {
            if (asyncState) {
                std::scoped_lock asyncLock(asyncState->mutex);
                if (asyncState->canceled ||
                    asyncState->generation != generation ||
                    asyncState->idempotencyKey != idempotencyKey) {
                    return;
                }
                asyncState->inFlight = true;
            }
            WindowsWireGuardInstanceResult created{
                .error =
                    WindowsWireGuardAdapterError::BackendUnavailable};
            std::optional<std::uint64_t> luid;
            WindowsWireGuardAdapterHealth health;
            bool cleanupAmbiguous = false;
            try {
                created = standbyAdapter
                    ? standbyAdapter->createStandby(
                          *standbyCandidateState,
                          std::move(*plaintextState))
                    : WindowsWireGuardInstanceResult{
                          .error = WindowsWireGuardAdapterError::
                              BackendUnavailable};
                cleanupAmbiguous = created.handle == InvalidWindowsWireGuardInstanceHandle &&
                    (created.error == WindowsWireGuardAdapterError::AdapterOperationTimedOut ||
                     created.error == WindowsWireGuardAdapterError::CleanupFailure ||
                     created.error == WindowsWireGuardAdapterError::RetirementDebt);
                if (created.created() && standbyAdapter) {
                    luid = standbyAdapter->interfaceLuid(created.handle);
                    const bool bound = luid && *luid != 0U &&
                        standbyAdapter->candidateId(created.handle) ==
                            std::optional<std::string>{standbyCandidateState->id};
                    const bool armed = bound && standbyAdapter->armStandbyReadiness(
                        created.handle, probeContext).succeeded();
                    health = standbyAdapter->health(created.handle);
                    if (!armed) diagnostics::record(diagnostics::Event::TunnelProbe, {
                        {diagnostics::Field::ProbeStage, 0U},
                        {diagnostics::Field::Ready, 0U},
                        {diagnostics::Field::Success, 0U},
                    });
                }
            } catch (...) {
                if (!created.created()) {
                    cleanupAmbiguous = created.handle == InvalidWindowsWireGuardInstanceHandle;
                    created.error =
                        WindowsWireGuardAdapterError::
                            AdapterCreationFailure;
                }
                health.hardFailure = true;
            }
            bool stale = true;
            if (asyncState) {
                std::scoped_lock asyncLock(asyncState->mutex);
                stale = asyncState->canceled ||
                    asyncState->generation != generation ||
                    asyncState->idempotencyKey != idempotencyKey;
                if (!stale) {
                    asyncState->created = created;
                    asyncState->cleanupAmbiguous = cleanupAmbiguous;
                    asyncState->interfaceLuid = luid;
                    asyncState->health = health;
                    asyncState->completed = true;
                    asyncState->inFlight = false;
                    asyncState->stale = false;
                }
            }
            if (stale && created.handle != InvalidWindowsWireGuardInstanceHandle && standbyAdapter) {
                const auto cleaned = standbyAdapter->destroy(
                    created.handle);
                if (!cleaned.succeeded() && standbyJournal) {
                    static_cast<void>(
                        standbyJournal->markProtectedTerminal(
                            idempotencyKey,
                            WindowsWireGuardSessionError::
                                CleanupFailure,
                            cleaned.error));
                }
                if (asyncState) {
                    std::scoped_lock asyncLock(asyncState->mutex);
                    asyncState->created = created;
                    asyncState->interfaceLuid = luid;
                    asyncState->health = health;
                    asyncState->staleCleanup = cleaned;
                    asyncState->cleanupAmbiguous = cleanupAmbiguous;
                    asyncState->completed = true;
                    asyncState->inFlight = false;
                    asyncState->stale = true;
                }
            } else if (stale && asyncState) {
                // No returned handle does not prove absence after timeout,
                // retirement debt, or an exception. Preserve durable debt even
                // if the session has gone away before worker reconciliation.
                if (cleanupAmbiguous && standbyJournal) {
                    static_cast<void>(standbyJournal->markProtectedTerminal(
                        idempotencyKey,
                        WindowsWireGuardSessionError::CleanupFailure,
                        created.error));
                }
                std::scoped_lock asyncLock(asyncState->mutex);
                asyncState->created = created;
                asyncState->interfaceLuid = luid;
                asyncState->health = health;
                asyncState->cleanupAmbiguous = cleanupAmbiguous;
                asyncState->completed = true;
                asyncState->inFlight = false;
                asyncState->stale = true;
            }
            } catch (...) {
                if (asyncState) {
                    std::scoped_lock asyncLock(asyncState->mutex);
                    asyncState->created =
                        WindowsWireGuardInstanceResult{
                            .error = WindowsWireGuardAdapterError::
                                AdapterCreationFailure};
                    asyncState->cleanupAmbiguous = true;
                    asyncState->interfaceLuid.reset();
                    asyncState->health =
                        WindowsWireGuardAdapterHealth{
                            .hardFailure = true};
                    asyncState->completed = true;
                    asyncState->inFlight = false;
                    asyncState->stale = false;
                }
            }
        });
    } catch (...) {
        std::scoped_lock lifecycleLock(lifecycleMutex_);
        std::scoped_lock stateLock(stateMutex_);
        reservePreparing_ = false;
        standbyProtectedTerminal_ = true;
        if (standbyJournal_) {
            static_cast<void>(
                standbyJournal_->markProtectedTerminal(
                    idempotencyKey,
                    WindowsWireGuardSessionError::AdapterFailure,
                    WindowsWireGuardAdapterError::BackendUnavailable));
        }
        return {
            .sessionError =
                WindowsWireGuardSessionError::AdapterFailure,
            .adapterErrorCode =
                std::string(windowsWireGuardAdapterErrorCode(
                    WindowsWireGuardAdapterError::BackendUnavailable)),
            .status =
                standbyStatusLocked(
                    LocalAgentStandbyState::ProtectedTerminal),
        };
    }

    recordStandbyTransition(
        WindowsWireGuardStandbyOperation::PrepareReserve,
        WindowsWireGuardStandbyJournalPhase::ReservePreparing,
        preparedReserve.generation,
        started);
    std::scoped_lock lifecycleLock(lifecycleMutex_);
    std::scoped_lock stateLock(stateMutex_);
    return {
        .status =
            standbyStatusLocked(LocalAgentStandbyState::Preparing),
    };
}

LocalAgentStandbyHealthResult
WindowsWireGuardSession::standbyHealth(
    const std::optional<LocalAgentTunnelIdentity>& refreshIdentity) noexcept
{
    const PrimaryOperationScope operationScope(this);
    std::scoped_lock lifecycleLock(lifecycleMutex_);
    std::scoped_lock stateLock(stateMutex_);
    reconcileStandbyWorkerLocked();
    if (!warmStandbyEnabled() || !standbyJournal_ || !standbyExecutor_) {
        return {
            .error = LocalAgentError::CapabilityUnavailable,
            .sessionError =
                WindowsWireGuardSessionError::HealthUnavailable,
            .status =
                standbyStatusLocked(LocalAgentStandbyState::Unavailable),
        };
    }
    if (!recoveryCompleted_) {
        return {
            .sessionError =
                WindowsWireGuardSessionError::RecoveryRequired,
            .status =
                standbyStatusLocked(LocalAgentStandbyState::Unavailable),
        };
    }
    const auto validity = enforceContinuationLocked();
    if (!validity.succeeded()) {
        return {
            .sessionError = validity.error,
            .status =
                standbyStatusLocked(LocalAgentStandbyState::Unavailable),
        };
    }
    if (reserveProfileSupersededLocked() && !standbyProtectedTerminal_) {
        return {.status = standbyStatusLocked(LocalAgentStandbyState::Dropping)};
    }
    // Command 35 is often the only GUI poll during a hold. A healthy reserve
    // does not prove the primary's payload routes still exist. The native
    // primary health read includes the exact IP Helper plan, independent of
    // diagnostic DNS/egress probes; only a proven native failure terminates it.
    if (connectHealthEstablished_ && activeSelection_ && activeProbeRequest_ &&
        (warmStandbyPolicy_ != WindowsWarmStandbyPolicy::Production ||
            reserveInstance_ == InvalidWindowsWireGuardInstanceHandle)) {
        const WindowsRouteDiagnosticScope routeScope(WindowsRouteReason::StandbyPrimaryObservation,
            activeInstance_, activeGeneration_);
        const auto primary = observeOwnerNativeHealthLocked();
        if (primary.hardFailure || primary.entryLiveness == EntryLiveness::Dead ||
            primary.error != WindowsWireGuardAdapterError::None) {
            const auto failure = terminateConnectLocked(activeConnectIdempotencyKey_,
                primary.error == WindowsWireGuardAdapterError::None
                    ? WindowsWireGuardSessionError::HealthUnavailable
                    : WindowsWireGuardSessionError::AdapterFailure,
                false, 1U << 7U, primary.error);
            return {.sessionError = failure.error,
                .status = standbyStatusLocked(LocalAgentStandbyState::Unavailable)};
        }
    }
    if (standbyProtectedTerminal_) {
        const auto failed = standbyJournal_->load();
        const auto* record = failed.loaded() && failed.record->idempotencyKey == reserveOperationKey_
            ? &*failed.record : nullptr;
        return {
            .sessionError = record && record->result != LocalAgentSessionError::None
                ? record->result : LocalAgentSessionError::CleanupFailure,
            .adapterErrorCode = record && record->adapterError != WindowsWireGuardAdapterError::None
                ? std::string(windowsWireGuardAdapterErrorCode(record->adapterError)) : std::string{},
            .status =
                standbyStatusLocked(
                    LocalAgentStandbyState::ProtectedTerminal),
        };
    }
    if (reservePreparing_) {
        return {
            .status =
                standbyStatusLocked(LocalAgentStandbyState::Preparing),
        };
    }
    if (!reserveIdentity_.has_value() ||
        reserveInstance_ == InvalidWindowsWireGuardInstanceHandle ||
        !reserveAdapter_) {
        return {
            .status = standbyStatusLocked(LocalAgentStandbyState::Empty),
        };
    }
    if (warmStandbyHandoverLocked() == WindowsWarmStandbyHandover::Unavailable) {
        // An occupied slot must remain addressable for exact retirement.
        // The wire contract uses Unavailable only for an empty reserve slot.
        return {.error = LocalAgentError::CapabilityUnavailable,
            .sessionError = WindowsWireGuardSessionError::UnsupportedProtocol,
            .status = standbyStatusLocked(LocalAgentStandbyState::Dropping)};
    }
    const auto native = reserveAdapter_->health(reserveInstance_);
    const auto bound = reserveInstanceBoundLocked();
    const bool hardFailure = !bound || native.hardFailure || native.entryLiveness == EntryLiveness::Dead ||
        native.error != WindowsWireGuardAdapterError::None ||
        (warmStandbyPolicy_ == WindowsWarmStandbyPolicy::Production && native.peerStatisticsAvailable &&
            (native.handshakeAgeBucket == 3U || native.handshakeAgeBucket == 4U));
    const auto ready = !hardFailure && standbyFresh(native);
    WindowsTunnelHealthProbeSnapshot path;
    const auto* reserveDescriptor = findProtocolDescriptor(reserveProtocol_);
    const bool userspaceProof = usesXray(reserveAdapter_) ||
        (reserveDescriptor && reserveDescriptor->engine == ProtocolEngineKind::Hysteria2);
    const bool refresh = refreshIdentity && bound && namesReserve(*reserveIdentity_, *refreshIdentity);
    if (refresh && userspaceProof && reserveProbeRequest_) {
        (void)reserveAdapter_->armStandbyReadiness(reserveInstance_, {
            .selection = reserveProbeRequest_->selection,
            .expectedExitRegion = reserveProbeRequest_->expectedExitRegion,
            .policy = reserveProbeRequest_->policy,
            .operatorEgressProbe = reserveProbeRequest_->operatorEgressProbe,
            .refreshStandbyProof = true,
        });
    }
    if (!userspaceProof) {
        path.lastProofError = ERROR_NOT_SUPPORTED;
        if (bound && standbyProbe_ && reserveProbeRequest_ && reserveProbeRequest_->interfaceBoundStandby &&
            armDiagnosticProbe(*standbyProbe_, *reserveProbeRequest_)) {
            if (refresh) standbyProbe_->refresh(*reserveProbeRequest_);
            path = standbyProbe_->sample(*reserveProbeRequest_);
        }
    }
    const auto proofAge = userspaceProof ? native.probeAgeMilliseconds : path.probeAgeMilliseconds;
    const bool freshProof = ready && (userspaceProof ? native.probeFresh :
        path.ready && path.sequence != 0U && path.dnsHealthy && path.egressHealthy &&
            !path.hardFailure && !path.inconclusive) &&
        (!proofAge || *proofAge <= std::chrono::duration_cast<std::chrono::milliseconds>(
            WindowsStandbyProofMaxAge).count());
    LocalAgentHealthSnapshot snapshot{
        .selection = reserveIdentity_->selection,
        .engineHealthy = native.engineHealthy && !hardFailure,
        .nativeAuthenticated = native.nativeAuthenticated,
        .rxObserved = native.rxObserved,
        .dnsHealthy = ready && (userspaceProof ? native.dnsHealthy : path.ready && path.dnsHealthy),
        .egressProbeHealthy = ready && (userspaceProof ? native.egressProbeHealthy : path.ready && path.egressHealthy),
        .hardFailure = hardFailure,
        .rxBytes = native.rxBytes,
        .txBytes = native.txBytes,
        .counterIdentity = sessionCounterIdentity(
            native,
            reserveIdentity_->generation,
            reserveInstance_,
            reserveIdentity_->interfaceId),
        .peerStatisticsAvailable = native.peerStatisticsAvailable,
        .handshakeAgeBucket = native.handshakeAgeBucket,
        .probeFresh = freshProof,
        .probeAgeMilliseconds = proofAge,
        .lastProofError = userspaceProof ? native.lastProofError : path.lastProofError,
        .proofKind = !proofAge ? EgressProofKind::None : userspaceProof ? native.proofKind : path.proofKind,
        .actualExitRegion = freshProof ? (userspaceProof ? native.actualExitRegion : path.actualExitRegion) : std::string{},
    };
    return {
        .sessionError = ready
            ? WindowsWireGuardSessionError::None
            : native.error != WindowsWireGuardAdapterError::None ? WindowsWireGuardSessionError::AdapterFailure
                                                               : WindowsWireGuardSessionError::HealthUnavailable,
        .adapterErrorCode = native.error == WindowsWireGuardAdapterError::None ? std::string{}
            : std::string(windowsWireGuardAdapterErrorCode(native.error)),
        .status = standbyStatusLocked(ready
            ? LocalAgentStandbyState::Ready
            : LocalAgentStandbyState::Preparing),
        .reserveHealth = std::move(snapshot),
    };
}

LocalAgentPromotionResult WindowsWireGuardSession::promoteStandby(
    const LocalAgentTunnelIdentity& expectedActive,
    const LocalAgentTunnelIdentity& expectedReserve,
    const std::string& idempotencyKey) noexcept
{
    const PrimaryOperationScope operationScope(this);
    if (!warmStandbyEnabled()) {
        return {.error = LocalAgentError::CapabilityUnavailable,
            .sessionError = WindowsWireGuardSessionError::UnsupportedProtocol,
            .status = {.state = LocalAgentStandbyState::Unavailable}};
    }
    const auto started = std::chrono::steady_clock::now();
    std::scoped_lock lifecycleLock(lifecycleMutex_);
    std::scoped_lock stateLock(stateMutex_);
    reconcileStandbyWorkerLocked();
    const auto fail = [this, &expectedActive, &expectedReserve](
        const LocalAgentError error,
        const LocalAgentSessionError sessionError,
        const WindowsWireGuardAdapterError adapterError =
            WindowsWireGuardAdapterError::None,
        const bool protectedTerminal = false,
        const bool rollbackAttempted = false,
        const bool rollbackSucceeded = false,
        const bool oldActiveRetained = false) noexcept {
        if (sessionError == WindowsWireGuardSessionError::SelectionMismatch ||
            sessionError == WindowsWireGuardSessionError::ProfileNotApplied) {
            recordStandbyProfileBinding(diagnostics::StandbyPhase::Promote,
                reserveProfileSupersededLocked() ? diagnostics::StandbyReason::ProfileSuperseded
                    : diagnostics::StandbyReason::SessionFailure,
                activeSelection_ ? activeSelection_->manifestVersion : expectedActive.selection.manifestVersion,
                expectedReserve.selection.manifestVersion, stagedManifestVersion_, sessionError,
                expectedActive.selection.manifestVersion);
        }
        return LocalAgentPromotionResult{
            .error = error,
            .sessionError = sessionError,
            .adapterErrorCode =
                adapterError == WindowsWireGuardAdapterError::None
                    ? std::string{}
                    : std::string(
                          windowsWireGuardAdapterErrorCode(adapterError)),
            .status = standbyStatusLocked(protectedTerminal
                ? LocalAgentStandbyState::ProtectedTerminal
                : !reserveIdentity_ ? LocalAgentStandbyState::Empty
                : reservePreparing_ ? LocalAgentStandbyState::Preparing
                : LocalAgentStandbyState::Ready),
            .promoted = false,
            .oldActiveRetained = oldActiveRetained,
            .protectedTerminal = protectedTerminal,
            .rollbackAttempted = rollbackAttempted,
            .rollbackSucceeded = rollbackSucceeded,
        };
    };
    if (!standbyJournal_ || !standbyExecutor_) {
        return fail(
            LocalAgentError::CapabilityUnavailable,
            WindowsWireGuardSessionError::UnsupportedProtocol);
    }
    if (!recoveryCompleted_) {
        return fail(
            LocalAgentError::None,
            WindowsWireGuardSessionError::RecoveryRequired);
    }
    if (!validStandbyIdempotencyKey(
            PromoteStandbyPrefix,
            idempotencyKey) ||
        !isCompatibleLocalAgentPromotionIdentityPair(
            expectedActive,
            expectedReserve)) {
        return fail(
            LocalAgentError::InvalidRequest,
            WindowsWireGuardSessionError::SelectionMismatch);
    }
    const auto replayed = standbyJournal_->load();
    if (replayed.loaded() &&
        replayed.record->idempotencyKey == idempotencyKey) {
        if (replayed.record->operation !=
                WindowsWireGuardStandbyOperation::Promote ||
            !replayed.record->active.has_value() ||
            !replayed.record->reserve.has_value() ||
            *replayed.record->active != expectedActive ||
            *replayed.record->reserve != expectedReserve) {
            return fail(
                LocalAgentError::Rejected,
                WindowsWireGuardSessionError::SelectionMismatch);
        }
        if (replayed.record->phase ==
                WindowsWireGuardStandbyJournalPhase::OldDestroyed ||
            replayed.record->phase ==
                WindowsWireGuardStandbyJournalPhase::Acknowledged) {
            const bool currentPromoted =
                activeSelection_.has_value() &&
                activeProbeRequest_.has_value() &&
                activeGeneration_ == expectedReserve.generation &&
                activeProbeRequest_->interfaceLuid ==
                    expectedReserve.interfaceId &&
                sameCandidateScope(*activeSelection_, expectedReserve.selection) &&
                activeReceiptManifestVersion_ == expectedReserve.selection.manifestVersion &&
                instanceBoundLocked(*activeSelection_);
            return {
                .sessionError = currentPromoted
                    ? WindowsWireGuardSessionError::None
                    : WindowsWireGuardSessionError::HealthUnavailable,
                .status = standbyStatusLocked(
                    currentPromoted
                        ? LocalAgentStandbyState::Empty
                        : LocalAgentStandbyState::ProtectedTerminal),
                .promoted = currentPromoted,
                .protectedTerminal = !currentPromoted,
            };
        }
        if (replayed.record->phase ==
            WindowsWireGuardStandbyJournalPhase::RolledBack) {
            return fail(
                LocalAgentError::None,
                replayed.record->result ==
                        WindowsWireGuardSessionError::None
                    ? WindowsWireGuardSessionError::AdapterFailure
                    : replayed.record->result,
                replayed.record->adapterError,
                false,
                true,
                true,
                replayed.record->oldActiveRetained);
        }
        if (replayed.record->phase ==
            WindowsWireGuardStandbyJournalPhase::ProtectedTerminal) {
            standbyProtectedTerminal_ = true;
            return fail(
                LocalAgentError::None,
                replayed.record->result ==
                        WindowsWireGuardSessionError::None
                    ? WindowsWireGuardSessionError::CleanupFailure
                    : replayed.record->result,
                replayed.record->adapterError,
                true,
                true,
                false,
                replayed.record->oldActiveRetained);
        }
    }
    const auto validity = enforceContinuationLocked();
    if (!validity.succeeded()) {
        return fail(
            LocalAgentError::None,
            validity.error,
            validity.adapterError);
    }
    if (!activeSelection_ || !activeProbeRequest_ || !instanceBoundLocked(*activeSelection_)) {
        return fail(
            LocalAgentError::None,
            WindowsWireGuardSessionError::HealthUnavailable);
    }
    const auto loaded = stageJournal_->load();
    if (!loaded.loaded() || loaded.record->legacyRetired ||
        loaded.record->result != LocalAgentError::None ||
        loaded.record->validityFailure != LocalAgentSessionError::None ||
        loaded.record->phase == StageProfileJournalPhase::Prepared) {
        return fail(LocalAgentError::None, WindowsWireGuardSessionError::ProfileNotApplied,
            WindowsWireGuardAdapterError::None, false, false, false, true);
    }
    reconcileProfileRefreshLocked(*loaded.record);
    const auto& request = loaded.record->request;
    if (!standbyProtectedTerminal_ && expectedReserve.selection.manifestVersion < request.manifestVersion &&
        request.profileId == activeSelection_->profileId && request.deviceId == activeSelection_->deviceId &&
        sameCandidateScope(*activeSelection_, expectedActive.selection) &&
        expectedActive.generation == activeGeneration_ && expectedActive.interfaceId == activeProbeRequest_->interfaceLuid) {
        auto superseded = fail(LocalAgentError::None, WindowsWireGuardSessionError::ProfileNotApplied,
            WindowsWireGuardAdapterError::None, false, false, false, true);
        superseded.status.detailCode = StandbyProfileSuperseded;
        return superseded;
    }
    if (!reserveIdentity_ || reservePreparing_ || standbyProtectedTerminal_ || !reserveAdapter_ ||
        reserveInstance_ == InvalidWindowsWireGuardInstanceHandle) {
        return fail(LocalAgentError::None, WindowsWireGuardSessionError::HealthUnavailable);
    }
    if (reserveProfileSupersededLocked() ||
        (request.localKeySource && (!isValidLocalKeyStage(request) ||
            request.manifestVersion != activeSelection_->manifestVersion)) ||
        request.profileId != reserveIdentity_->selection.profileId ||
        request.deviceId != reserveIdentity_->selection.deviceId) {
        return fail(LocalAgentError::None, WindowsWireGuardSessionError::ProfileNotApplied,
            WindowsWireGuardAdapterError::None, false, false, false, true);
    }
    const LocalAgentTunnelIdentity currentActive{
        .selection = *activeSelection_,
        .generation = activeGeneration_,
        .interfaceId = activeProbeRequest_->interfaceLuid,
    };
    if (currentActive != expectedActive ||
        *reserveIdentity_ != expectedReserve ||
        !instanceBoundLocked(*activeSelection_) ||
        !isCompatibleLocalAgentPromotionIdentityPair(
            currentActive,
            *reserveIdentity_)) {
        return fail(
            LocalAgentError::Rejected,
            WindowsWireGuardSessionError::SelectionMismatch);
    }
    const auto handover = warmStandbyHandoverLocked();
    if (handover == WindowsWarmStandbyHandover::Unavailable) {
        return fail(LocalAgentError::CapabilityUnavailable, WindowsWireGuardSessionError::UnsupportedProtocol);
    }
    const auto reserveCandidate = std::ranges::find(
        request.candidates,
        reserveIdentity_->selection.candidateId,
        &AgentProfileCandidate::id);
    if (reserveCandidate == request.candidates.end() ||
        reserveCandidate->protocol != reserveProtocol_ ||
        adapterForCandidate(activeProtocol_) != adapter_ ||
        adapterForCandidate(reserveCandidate->protocol) != reserveAdapter_ ||
        !windowsStandbyPairAllowed(warmStandbyPolicy_, activeProtocol_, reserveCandidate->protocol,
            !routingRulesDnsHandover_ && captureRoutingPolicy_ && captureRoutingPolicy_->captureRoutingModes().second) ||
        !standbyPairSupported(adapter_, reserveAdapter_) ||
        !reserveInstanceBoundLocked() ||
        !reserveProbeRequest_ ||
        activeProbeRequest_->expectedExitRegion != request.expectedExitRegion ||
        reserveProbeRequest_->expectedExitRegion != request.expectedExitRegion ||
        reserveCandidate->entryCode != reserveBinding_.entryCode ||
        reserveCandidate->faultDomain != reserveBinding_.faultDomain ||
        reserveCandidate->transport != reserveBinding_.transport ||
        reserveCandidate->probePolicy != reserveProbeRequest_->policy ||
        activeBinding_.entryCode == reserveCandidate->entryCode ||
        activeBinding_.faultDomain.empty() || reserveCandidate->faultDomain.empty() ||
        activeBinding_.faultDomain ==
            reserveCandidate->faultDomain) {
        return fail(
            LocalAgentError::Rejected,
            WindowsWireGuardSessionError::SelectionMismatch);
    }
    auto promotedLease = validityLease_;
    const auto admitted = admitStandbyProfileLocked(*loaded.record, reserveIdentity_->selection, promotedLease);
    if (admitted != WindowsWireGuardSessionError::None) {
        return fail(LocalAgentError::None, admitted, WindowsWireGuardAdapterError::None, false, false, false, true);
    }
    const auto native = reserveAdapter_->health(reserveInstance_);
    if (standbyJournal_->preparePromotionForProtocols(
            idempotencyKey,
            currentActive,
            *reserveIdentity_, activeProtocol_, reserveProtocol_) !=
        WindowsWireGuardStandbyJournalError::None) {
        return fail(
            LocalAgentError::None,
            WindowsWireGuardSessionError::JournalFailure);
    }
    if (!standbyFresh(native)) {
        const auto cleanedReserve =
            reserveAdapter_->destroy(reserveInstance_);
        if (cleanedReserve.succeeded() &&
            standbyJournal_->markRolledBack(idempotencyKey, true,
                WindowsWireGuardSessionError::HealthUnavailable) ==
                WindowsWireGuardStandbyJournalError::None) {
            reserveIdentity_.reset();
            reserveAdapter_.reset();
            reserveInstance_ = InvalidWindowsWireGuardInstanceHandle;
            if (standbyProbe_) standbyProbe_->stop();
            reserveProbeRequest_.reset();
            reserveOperationKey_.clear();
            reservePreparing_ = false;
            return fail(
                LocalAgentError::None,
                WindowsWireGuardSessionError::HealthUnavailable,
                WindowsWireGuardAdapterError::None,
                false,
                true,
                true,
                true);
        }
        standbyProtectedTerminal_ = true;
        static_cast<void>(standbyJournal_->markProtectedTerminal(
            idempotencyKey,
            cleanedReserve.succeeded()
                ? WindowsWireGuardSessionError::JournalFailure
                : WindowsWireGuardSessionError::CleanupFailure,
            cleanedReserve.error));
        return fail(
            LocalAgentError::None,
            cleanedReserve.succeeded()
                ? WindowsWireGuardSessionError::JournalFailure
                : WindowsWireGuardSessionError::CleanupFailure,
            cleanedReserve.error,
            true,
            true,
            false,
            true);
    }
    if (standbyJournal_->markFreshnessVerified(idempotencyKey) !=
        WindowsWireGuardStandbyJournalError::None) {
        const auto cleanedReserve =
            reserveAdapter_->destroy(reserveInstance_);
        if (cleanedReserve.succeeded() &&
            standbyJournal_->markRolledBack(idempotencyKey, true,
                WindowsWireGuardSessionError::JournalFailure) ==
                WindowsWireGuardStandbyJournalError::None) {
            reserveIdentity_.reset();
            reserveAdapter_.reset();
            reserveInstance_ = InvalidWindowsWireGuardInstanceHandle;
            if (standbyProbe_) standbyProbe_->stop();
            reserveProbeRequest_.reset();
            reserveOperationKey_.clear();
            reservePreparing_ = false;
            return fail(
                LocalAgentError::None,
                WindowsWireGuardSessionError::JournalFailure,
                WindowsWireGuardAdapterError::None,
                false,
                true,
                true,
                true);
        }
        standbyProtectedTerminal_ = true;
        static_cast<void>(standbyJournal_->markProtectedTerminal(
            idempotencyKey,
            cleanedReserve.succeeded()
                ? WindowsWireGuardSessionError::JournalFailure
                : WindowsWireGuardSessionError::CleanupFailure,
            cleanedReserve.error));
        return fail(
            LocalAgentError::None,
            cleanedReserve.succeeded()
                ? WindowsWireGuardSessionError::JournalFailure
                : WindowsWireGuardSessionError::CleanupFailure,
            cleanedReserve.error,
            true,
            true,
            false,
            true);
    }
    recordStandbyTransition(
        WindowsWireGuardStandbyOperation::Promote,
        WindowsWireGuardStandbyJournalPhase::FreshnessVerified,
        reserveIdentity_->generation,
        started);

    const auto oldAdapter = adapter_;
    const auto oldHandle = activeInstance_;
    const bool oldCapture = usesXray(oldAdapter);
    const bool reserveCapture = usesXray(reserveAdapter_);
    const bool switchRulesDns = routingRulesDnsHandover_ && oldCapture != reserveCapture &&
        captureRoutingPolicy_ && captureRoutingPolicy_->captureRoutingModes().second;
    const auto selectRulesDns = [&](const bool capture) {
        try { return !switchRulesDns || routingRulesDnsHandover_(!capture); }
        catch (...) { return false; }
    };
    const auto resumeOld = [&] {
        return selectRulesDns(oldCapture) ? oldAdapter->resumeActive(oldHandle)
            : WindowsWireGuardAdapterResult{.error = WindowsWireGuardAdapterError::NetworkGuardFailure};
    };
    const auto suspended = oldAdapter->suspendActive(oldHandle);
    if (!suspended.succeeded() ||
        standbyJournal_->markOldSuspended(idempotencyKey) !=
            WindowsWireGuardStandbyJournalError::None) {
        const auto cleanedReserve =
            reserveAdapter_->destroy(reserveInstance_);
        // A failed suspend can have removed some payload state before its
        // journal write failed. Only a successful native resume proves that
        // the old active configuration was retained or restored.
        const auto resumedOld = cleanedReserve.succeeded()
            ? resumeOld()
            : WindowsWireGuardAdapterResult{
                  .error = WindowsWireGuardAdapterError::CleanupFailure};
        if (cleanedReserve.succeeded() &&
            resumedOld.succeeded() &&
            standbyJournal_->markRolledBack(idempotencyKey, true,
                suspended.succeeded() ? WindowsWireGuardSessionError::JournalFailure
                    : WindowsWireGuardSessionError::AdapterFailure,
                suspended.error) ==
                WindowsWireGuardStandbyJournalError::None) {
            reserveIdentity_.reset();
            reserveAdapter_.reset();
            reserveInstance_ = InvalidWindowsWireGuardInstanceHandle;
            if (standbyProbe_) standbyProbe_->stop();
            reserveProbeRequest_.reset();
            reserveOperationKey_.clear();
            reservePreparing_ = false;
            return fail(
                LocalAgentError::None,
                suspended.succeeded()
                    ? WindowsWireGuardSessionError::JournalFailure
                    : WindowsWireGuardSessionError::AdapterFailure,
                suspended.error,
                false,
                true,
                true,
                true);
        }
        standbyProtectedTerminal_ = true;
        static_cast<void>(standbyJournal_->markProtectedTerminal(
            idempotencyKey,
            !cleanedReserve.succeeded() || !resumedOld.succeeded()
                ? WindowsWireGuardSessionError::CleanupFailure
                : suspended.succeeded()
                    ? WindowsWireGuardSessionError::JournalFailure
                    : WindowsWireGuardSessionError::AdapterFailure,
            !cleanedReserve.succeeded()
                ? cleanedReserve.error
                : resumedOld.error));
        return fail(
            LocalAgentError::None,
            !cleanedReserve.succeeded() || !resumedOld.succeeded()
                ? WindowsWireGuardSessionError::CleanupFailure
                : suspended.succeeded()
                    ? WindowsWireGuardSessionError::JournalFailure
                    : WindowsWireGuardSessionError::AdapterFailure,
            !cleanedReserve.succeeded()
                ? cleanedReserve.error
                : resumedOld.error,
            true,
            true,
            false,
            false);
    }
    recordStandbyTransition(
        WindowsWireGuardStandbyOperation::Promote,
        WindowsWireGuardStandbyJournalPhase::OldSuspended,
        reserveIdentity_->generation,
        started);

    const auto nativeAfterSuspend =
        reserveAdapter_->health(reserveInstance_);
    if (!reserveInstanceBoundLocked() || !standbyFresh(nativeAfterSuspend)) {
        const auto destroyedReserve =
            reserveAdapter_->destroy(reserveInstance_);
        const auto resumedOld = destroyedReserve.succeeded()
            ? resumeOld()
            : WindowsWireGuardAdapterResult{
                  .error = WindowsWireGuardAdapterError::CleanupFailure};
        if (destroyedReserve.succeeded() && resumedOld.succeeded() &&
            standbyJournal_->markRolledBack(idempotencyKey, true,
                WindowsWireGuardSessionError::HealthUnavailable) ==
                WindowsWireGuardStandbyJournalError::None) {
            reserveIdentity_.reset();
            reserveAdapter_.reset();
            reserveInstance_ = InvalidWindowsWireGuardInstanceHandle;
            if (standbyProbe_) standbyProbe_->stop();
            reserveProbeRequest_.reset();
            reserveOperationKey_.clear();
            reservePreparing_ = false;
            return fail(
                LocalAgentError::None,
                WindowsWireGuardSessionError::HealthUnavailable,
                WindowsWireGuardAdapterError::None,
                false,
                true,
                true,
                true);
        }
        standbyProtectedTerminal_ = true;
        static_cast<void>(standbyJournal_->markProtectedTerminal(
            idempotencyKey,
            !destroyedReserve.succeeded() ||
                    !resumedOld.succeeded()
                ? WindowsWireGuardSessionError::CleanupFailure
                : WindowsWireGuardSessionError::HealthUnavailable,
            !destroyedReserve.succeeded()
                ? destroyedReserve.error
                : resumedOld.error));
        return fail(
            LocalAgentError::None,
            !destroyedReserve.succeeded() || !resumedOld.succeeded()
                ? WindowsWireGuardSessionError::CleanupFailure
                : WindowsWireGuardSessionError::HealthUnavailable,
            !destroyedReserve.succeeded()
                ? destroyedReserve.error
                : resumedOld.error,
            true,
            true,
            false,
            false);
    }

    auto promoted = selectRulesDns(reserveCapture) ? reserveAdapter_->promoteStandby(reserveInstance_)
        : WindowsWireGuardAdapterResult{.error = WindowsWireGuardAdapterError::NetworkGuardFailure};
    if (promoted.succeeded() && !reserveInstanceBoundLocked())
        promoted.error = WindowsWireGuardAdapterError::ObservationFailure;
    if (!promoted.succeeded()) {
        const auto destroyedReserve =
            reserveAdapter_->destroy(reserveInstance_);
        const auto resumedOld = destroyedReserve.succeeded()
            ? resumeOld()
            : WindowsWireGuardAdapterResult{
                  .error = WindowsWireGuardAdapterError::CleanupFailure};
        const bool rolledBack =
            destroyedReserve.succeeded() && resumedOld.succeeded();
        if (rolledBack && standbyJournal_->markRolledBack(idempotencyKey, true,
                WindowsWireGuardSessionError::AdapterFailure, promoted.error) ==
                WindowsWireGuardStandbyJournalError::None) {
            reserveIdentity_.reset();
            reserveAdapter_.reset();
            reserveInstance_ = InvalidWindowsWireGuardInstanceHandle;
            if (standbyProbe_) standbyProbe_->stop();
            reserveProbeRequest_.reset();
            reserveOperationKey_.clear();
            reservePreparing_ = false;
            return fail(
                LocalAgentError::None,
                WindowsWireGuardSessionError::AdapterFailure,
                promoted.error,
                false,
                true,
                true,
                true);
        }
        standbyProtectedTerminal_ = true;
        static_cast<void>(standbyJournal_->markProtectedTerminal(
            idempotencyKey,
            rolledBack ? WindowsWireGuardSessionError::JournalFailure
                : WindowsWireGuardSessionError::CleanupFailure,
            !destroyedReserve.succeeded()
                ? destroyedReserve.error
                : resumedOld.error));
        return fail(
            LocalAgentError::None,
            rolledBack ? WindowsWireGuardSessionError::JournalFailure
                : WindowsWireGuardSessionError::CleanupFailure,
            !destroyedReserve.succeeded()
                ? destroyedReserve.error
                : resumedOld.error,
            true,
            true,
            false,
            rolledBack);
    }
    if (standbyJournal_->markReserveCommitted(idempotencyKey) !=
        WindowsWireGuardStandbyJournalError::None) {
        const auto destroyedReserve =
            reserveAdapter_->destroy(reserveInstance_);
        const auto resumedOld = destroyedReserve.succeeded()
            ? resumeOld()
            : WindowsWireGuardAdapterResult{
                  .error = WindowsWireGuardAdapterError::CleanupFailure};
        if (destroyedReserve.succeeded() && resumedOld.succeeded() &&
            standbyJournal_->markRolledBack(idempotencyKey, true,
                WindowsWireGuardSessionError::JournalFailure) ==
                WindowsWireGuardStandbyJournalError::None) {
            reserveIdentity_.reset();
            reserveAdapter_.reset();
            reserveInstance_ = InvalidWindowsWireGuardInstanceHandle;
            if (standbyProbe_) standbyProbe_->stop();
            reserveProbeRequest_.reset();
            reserveOperationKey_.clear();
            reservePreparing_ = false;
            return fail(
                LocalAgentError::None,
                WindowsWireGuardSessionError::JournalFailure,
                WindowsWireGuardAdapterError::None,
                false,
                true,
                true,
                true);
        }
        standbyProtectedTerminal_ = true;
        static_cast<void>(standbyJournal_->markProtectedTerminal(
            idempotencyKey,
            !destroyedReserve.succeeded() ||
                    !resumedOld.succeeded()
                ? WindowsWireGuardSessionError::CleanupFailure
                : WindowsWireGuardSessionError::JournalFailure,
            !destroyedReserve.succeeded()
                ? destroyedReserve.error
                : resumedOld.error));
        return fail(
            LocalAgentError::None,
            !destroyedReserve.succeeded() || !resumedOld.succeeded()
                ? WindowsWireGuardSessionError::CleanupFailure
                : WindowsWireGuardSessionError::JournalFailure,
            !destroyedReserve.succeeded()
                ? destroyedReserve.error
                : resumedOld.error,
            true,
            true,
            false,
            false);
    }
    recordStandbyTransition(
        WindowsWireGuardStandbyOperation::Promote,
        WindowsWireGuardStandbyJournalPhase::ReserveCommitted,
        reserveIdentity_->generation,
        started);

    const auto promotedSelection = reserveIdentity_->selection;
    const auto promotedGeneration = reserveIdentity_->generation;
    const auto promotedHandle = reserveInstance_;
    auto promotedProbe = *reserveProbeRequest_;
    promotedProbe.interfaceBoundStandby = false;
    promotedProbe.fastOutageDetection = warmStandbyPolicy_ != WindowsWarmStandbyPolicy::IsolatedTestsOnly;
    if (standbyProbe_) standbyProbe_->stop();
    promotedProbe.interfaceLuid = reserveIdentity_->interfaceId;
    // Rebind diagnostics to the committed owner. Public reachability is not
    // a commit condition; native identity, routes/guard and WAL remain so.
    static_cast<void>(armDiagnosticProbe(*healthProbe_, promotedProbe));
    const auto promotedNative = reserveAdapter_->health(promotedHandle);
    const auto promotionValidity = promotedLease.checkNewConnection();
    const bool nativeCommitted = reserveInstanceBoundLocked() &&
        vpnAdapterEntryReady(promotedNative, true) &&
        !connectCancellationRequested_.load(std::memory_order_acquire) &&
        promotionValidity == WindowsWireGuardSessionError::None &&
        warmStandbyHandoverLocked() == handover;
    if (!nativeCommitted) {
        healthProbe_->stop();
        const auto destroyedReserve = reserveAdapter_->destroy(promotedHandle);
        const auto resumedOld = destroyedReserve.succeeded()
            ? resumeOld()
            : WindowsWireGuardAdapterResult{.error = WindowsWireGuardAdapterError::CleanupFailure};
        const bool restored = destroyedReserve.succeeded() && resumedOld.succeeded();
        if (restored) static_cast<void>(armDiagnosticProbe(*healthProbe_, *activeProbeRequest_));
        const auto commitError = promotedNative.error != WindowsWireGuardAdapterError::None
            ? promotedNative.error : WindowsWireGuardAdapterError::ObservationFailure;
        const auto sessionError = promotionValidity != WindowsWireGuardSessionError::None
            ? promotionValidity : WindowsWireGuardSessionError::HealthUnavailable;
        if (restored && standbyJournal_->markRolledBack(idempotencyKey, true,
                sessionError, commitError) == WindowsWireGuardStandbyJournalError::None) {
            reserveIdentity_.reset();
            reserveAdapter_.reset();
            reserveInstance_ = InvalidWindowsWireGuardInstanceHandle;
            if (standbyProbe_) standbyProbe_->stop();
            reserveProbeRequest_.reset();
            reserveEndpointAddress_.reset();
            reserveOperationKey_.clear();
            reservePreparing_ = false;
            return fail(LocalAgentError::None, sessionError,
                commitError, false, true, true, true);
        }
        standbyProtectedTerminal_ = true;
        const auto cleanupError = !destroyedReserve.succeeded() ? destroyedReserve.error : resumedOld.error;
        static_cast<void>(standbyJournal_->markProtectedTerminal(idempotencyKey,
            WindowsWireGuardSessionError::CleanupFailure, cleanupError));
        return fail(LocalAgentError::None, WindowsWireGuardSessionError::CleanupFailure,
            cleanupError, true, true, false, resumedOld.succeeded());
    }
    const auto mirrorKey = idempotencyKey;
    if (!isValidWindowsWireGuardSessionIdempotencyKey(
            WindowsWireGuardSessionOperation::Connect,
            mirrorKey) ||
        sessionJournal_->mirrorPromotedActive(
            mirrorKey,
            promotedSelection) !=
            WindowsWireGuardSessionJournalError::None) {
        standbyProtectedTerminal_ = true;
        static_cast<void>(standbyJournal_->markProtectedTerminal(
            idempotencyKey,
            WindowsWireGuardSessionError::JournalFailure,
            WindowsWireGuardAdapterError::None));
        return fail(
            LocalAgentError::None,
            WindowsWireGuardSessionError::JournalFailure,
            WindowsWireGuardAdapterError::None,
            true);
    }
    const auto publishedNative = reserveAdapter_->health(promotedHandle);
    // Publication transfers the active role, but not the old role's cleanup
    // ownership. Keep its exact identity and handle through every late WAL or
    // watchdog failure so ordinary Stop can complete the transition.
    retiredActiveIdentity_ = currentActive;
    retiredActiveAdapter_ = oldAdapter;
    retiredActiveInstance_ = oldHandle;
    adapter_ = reserveAdapter_;
    activeProtocol_ = reserveProtocol_;
    activeBinding_ = std::move(reserveBinding_);
    activeInstance_ = promotedHandle;
    activeSelection_ = promotedSelection;
    activeReceiptManifestVersion_ = promotedSelection.manifestVersion;
    activeGeneration_ = promotedGeneration;
    activeRxBaseline_ = publishedNative.rxBytes;
    activeTxBaseline_ = publishedNative.txBytes;
    activeProbeRequest_ = promotedProbe;
    activeNetworkScopeId_.reset();
    activeEndpointAddress_ = reserveEndpointAddress_;
    if (networkScopeProvider_) {
        try {
            const auto scope = activeEndpointAddress_
                ? networkScopeProvider_->currentScopeForEndpoint(*activeEndpointAddress_)
                : networkScopeProvider_->currentScope();
            activeNetworkScopeId_ = scope.status == failover::NetworkScopeStatus::Available &&
                    failover::isValidNetworkScopeId(scope.scopeId)
                ? std::optional<std::string>{scope.scopeId} : std::nullopt;
        } catch (...) { activeNetworkScopeId_.reset(); }
    }
    validityProfile_ = promotedSelection;
    validityLease_ = std::move(promotedLease);
    ++connectWatchdogGeneration_;
    const std::uint64_t promotedWatchdogGeneration =
        connectWatchdogGeneration_;
    connectHealthEstablished_ = true;
    activeConnectIdempotencyKey_ = idempotencyKey;
    primaryTransportEligible_ = true;
    primaryTransportAcknowledged_ = false;
    primaryTransportConnectKey_ = idempotencyKey;
    // The promoted native result was read before ownership publication; retain
    // no stale observation under the new active/watchdog generation.
    diagnosticOwnerObservation_.reset();
    connectWatchdogPending_ = true;
    connectWatchdogArmedAt_ = connectMonotonicNow_();
    standbyHandoverDeadline_.reset();
    unavailableUnderlayDeadline_.reset();
    nativeReadbackFailures_.reset();
    activeConnectGrace_ = std::max<std::chrono::steady_clock::duration>(
        ConnectLinkDeadline, std::chrono::seconds(loaded.record->request.connectGraceSeconds));
    const bool watchdogArmed = connectWatchdog_->arm(
        activeConnectGrace_,
        [this,
         promotedWatchdogGeneration,
         idempotencyKey,
         promotedSelection](const bool deadlineReached) {
            return evaluateConnectWatchdog(
                promotedWatchdogGeneration,
                idempotencyKey,
                promotedSelection,
                deadlineReached);
        });
    if (!watchdogArmed) {
        standbyProtectedTerminal_ = true;
        static_cast<void>(standbyJournal_->markProtectedTerminal(
            idempotencyKey,
            WindowsWireGuardSessionError::HealthUnavailable,
            WindowsWireGuardAdapterError::None));
        return fail(
            LocalAgentError::None,
            WindowsWireGuardSessionError::HealthUnavailable,
            WindowsWireGuardAdapterError::None,
            true);
    }
    reserveIdentity_.reset();
    reserveAdapter_.reset();
    reserveInstance_ = InvalidWindowsWireGuardInstanceHandle;
    if (standbyProbe_) standbyProbe_->stop();
    reserveProbeRequest_.reset();
    reserveEndpointAddress_.reset();
    reserveOperationKey_.clear();
    reservePreparing_ = false;
    if (standbyJournal_->markActivePublished(idempotencyKey) !=
        WindowsWireGuardStandbyJournalError::None) {
        standbyProtectedTerminal_ = true;
        static_cast<void>(standbyJournal_->markProtectedTerminal(
            idempotencyKey,
            WindowsWireGuardSessionError::JournalFailure,
            WindowsWireGuardAdapterError::None));
        return fail(
            LocalAgentError::None,
            WindowsWireGuardSessionError::JournalFailure,
            WindowsWireGuardAdapterError::None,
            true);
    }
    recordStandbyTransition(
        WindowsWireGuardStandbyOperation::Promote,
        WindowsWireGuardStandbyJournalPhase::ActivePublished,
        activeGeneration_,
        started);

    const auto oldDestroyed = oldAdapter->destroy(oldHandle);
    if (oldDestroyed.succeeded()) {
        retiredActiveIdentity_.reset();
        retiredActiveAdapter_.reset();
        retiredActiveInstance_ = InvalidWindowsWireGuardInstanceHandle;
    }
    if (!oldDestroyed.succeeded() ||
        standbyJournal_->markOldDestroyed(idempotencyKey) !=
            WindowsWireGuardStandbyJournalError::None) {
        standbyProtectedTerminal_ = true;
        static_cast<void>(standbyJournal_->markProtectedTerminal(
            idempotencyKey,
            !oldDestroyed.succeeded()
                ? WindowsWireGuardSessionError::CleanupFailure
                : WindowsWireGuardSessionError::JournalFailure,
            oldDestroyed.error));
        return {
            .sessionError = !oldDestroyed.succeeded()
                ? WindowsWireGuardSessionError::CleanupFailure
                : WindowsWireGuardSessionError::JournalFailure,
            .adapterErrorCode =
                oldDestroyed.error == WindowsWireGuardAdapterError::None
                    ? std::string{}
                    : std::string(windowsWireGuardAdapterErrorCode(
                          oldDestroyed.error)),
            .status =
                standbyStatusLocked(
                    LocalAgentStandbyState::ProtectedTerminal),
            .promoted = false,
            .oldActiveRetained = !oldDestroyed.succeeded(),
            .protectedTerminal = true,
        };
    }
    recordStandbyTransition(
        WindowsWireGuardStandbyOperation::Promote,
        WindowsWireGuardStandbyJournalPhase::OldDestroyed,
        activeGeneration_,
        started);
    return {
        .status = standbyStatusLocked(LocalAgentStandbyState::Empty),
        .promoted = true,
    };
}

LocalAgentStandbyResult WindowsWireGuardSession::dropStandby(
    const LocalAgentTunnelIdentity& expectedReserve,
    const std::string& idempotencyKey) noexcept
{
    const PrimaryOperationScope operationScope(this);
    const auto started = std::chrono::steady_clock::now();
    std::scoped_lock lifecycleLock(lifecycleMutex_);
    std::scoped_lock stateLock(stateMutex_);
    reconcileStandbyWorkerLocked();
    if (!standbyJournal_ || !standbyExecutor_) {
        return {
            .error = LocalAgentError::CapabilityUnavailable,
            .sessionError =
                WindowsWireGuardSessionError::UnsupportedProtocol,
            .status =
                standbyStatusLocked(LocalAgentStandbyState::Unavailable),
        };
    }
    if (!validStandbyIdempotencyKey(DropStandbyPrefix, idempotencyKey) ||
        !isValidLocalAgentTunnelIdentity(expectedReserve, false)) {
        return {
            .error = LocalAgentError::InvalidRequest,
            .sessionError =
                WindowsWireGuardSessionError::SelectionMismatch,
            .status = standbyStatusLocked(LocalAgentStandbyState::Empty),
        };
    }
    bool cleanupAmbiguous = false;
    settleAbandonedStandbyCreationLocked();
    if (reserveInstance_ == InvalidWindowsWireGuardInstanceHandle && standbyAsyncState_) {
        std::scoped_lock asyncLock(standbyAsyncState_->mutex);
        cleanupAmbiguous = standbyAsyncState_->generation == reserveWorkerGeneration_ &&
            standbyAsyncState_->idempotencyKey == reserveOperationKey_ &&
            standbyAsyncState_->cleanupAmbiguous;
    }
    if (standbyJournal_) {
        const auto replayed = standbyJournal_->load();
        const bool cleanupRetry = replayed.loaded() && replayed.record->acknowledged &&
            replayed.record->operation == WindowsWireGuardStandbyOperation::DropReserve &&
            replayed.record->phase == WindowsWireGuardStandbyJournalPhase::ProtectedTerminal &&
            replayed.record->reserve && namesReserve(*replayed.record->reserve, expectedReserve);
        if (replayed.loaded() &&
            (replayed.record->idempotencyKey == idempotencyKey || cleanupRetry)) {
            if (replayed.record->operation !=
                    WindowsWireGuardStandbyOperation::DropReserve ||
                !replayed.record->reserve.has_value() ||
                !namesReserve(*replayed.record->reserve, expectedReserve)) {
                return {
                    .error = LocalAgentError::Rejected,
                    .sessionError =
                        WindowsWireGuardSessionError::SelectionMismatch,
                    .status =
                        standbyStatusLocked(LocalAgentStandbyState::Empty),
                };
            }
            if (cleanupAmbiguous) {
                // An old receipt cannot certify cleanup over an unaddressable
                // canceled create. Keep the same WAL terminal on every replay.
                return {
                    .sessionError = WindowsWireGuardSessionError::CleanupFailure,
                    .status = standbyStatusLocked(LocalAgentStandbyState::ProtectedTerminal),
                };
            }
            if (replayed.record->phase ==
                    WindowsWireGuardStandbyJournalPhase::DropApplied ||
                replayed.record->phase ==
                    WindowsWireGuardStandbyJournalPhase::Acknowledged) {
                return {
                    .status =
                        standbyStatusLocked(LocalAgentStandbyState::Empty),
                };
            }
            if (replayed.record->phase ==
                    WindowsWireGuardStandbyJournalPhase::DropPrepared &&
                !reserveIdentity_.has_value() &&
                reserveInstance_ ==
                    InvalidWindowsWireGuardInstanceHandle) {
                if (standbyJournal_->markDropApplied(idempotencyKey) ==
                    WindowsWireGuardStandbyJournalError::None) {
                    return {
                        .status =
                            standbyStatusLocked(
                                LocalAgentStandbyState::Empty),
                    };
                }
                return {
                    .sessionError =
                        WindowsWireGuardSessionError::JournalFailure,
                    .status =
                        standbyStatusLocked(LocalAgentStandbyState::Empty),
                };
            }
            if (replayed.record->phase ==
                    WindowsWireGuardStandbyJournalPhase::ProtectedTerminal &&
                !reserveIdentity_.has_value() &&
                reserveInstance_ == InvalidWindowsWireGuardInstanceHandle &&
                !reservePreparing_ && !retiredActiveIdentity_.has_value()) {
                // Reconciliation can prove late canceled-worker cleanup after
                // the failed drop. Finish its receipt instead of caching the
                // error or returning Empty over an unfinished WAL.
                if (standbyJournal_->prepareDropForProtocol(
                        idempotencyKey, *replayed.record->reserve,
                        replayed.record->reserveProtocol) ==
                        WindowsWireGuardStandbyJournalError::None &&
                    standbyJournal_->markDropApplied(idempotencyKey) ==
                        WindowsWireGuardStandbyJournalError::None) {
                    standbyProtectedTerminal_ = false;
                    return {.status = standbyStatusLocked(LocalAgentStandbyState::Empty)};
                }
                return {
                    .sessionError = WindowsWireGuardSessionError::JournalFailure,
                    .status = standbyStatusLocked(LocalAgentStandbyState::ProtectedTerminal),
                };
            }
            // A protected DropReserve receipt is cleanup debt, not a cached
            // terminal answer. Retry this same role under a new DropPrepared
            // checkpoint while keeping global protection installed.
        }
    }
    if (!reserveIdentity_.has_value()) {
        if (standbyProtectedTerminal_ || cleanupAmbiguous || retiredActiveIdentity_.has_value()) {
            return {
                .sessionError = WindowsWireGuardSessionError::CleanupFailure,
                .status = standbyStatusLocked(LocalAgentStandbyState::ProtectedTerminal),
            };
        }
        if (standbyJournal_) {
            const auto pending = standbyJournal_->load();
            if (pending.loaded() &&
                pending.record->operation ==
                    WindowsWireGuardStandbyOperation::DropReserve &&
                !pending.record->acknowledged &&
                pending.record->idempotencyKey != idempotencyKey) {
                return {
                    .error = LocalAgentError::Rejected,
                    .sessionError =
                        WindowsWireGuardSessionError::SelectionMismatch,
                    .status =
                        standbyStatusLocked(LocalAgentStandbyState::Empty),
                };
            }
        }
        return {
            .status = standbyStatusLocked(LocalAgentStandbyState::Empty),
        };
    }
    if (!namesReserve(*reserveIdentity_, expectedReserve)) {
        return {
            .error = LocalAgentError::Rejected,
            .sessionError =
                WindowsWireGuardSessionError::SelectionMismatch,
            .status = standbyStatusLocked(reservePreparing_
                ? LocalAgentStandbyState::Preparing
                : LocalAgentStandbyState::Ready),
        };
    }
    if (cleanupAmbiguous) {
        // A thrown/timed-out create without an addressable handle cannot
        // prove scoped absence. Only all-role Stop/recovery may settle it.
        return {
            .sessionError = WindowsWireGuardSessionError::CleanupFailure,
            .status = standbyStatusLocked(LocalAgentStandbyState::ProtectedTerminal),
        };
    }
    if (standbyJournal_->prepareDropForProtocol(
            idempotencyKey,
            *reserveIdentity_, reserveProtocol_) !=
        WindowsWireGuardStandbyJournalError::None) {
        return {
            .sessionError =
                WindowsWireGuardSessionError::JournalFailure,
            .status =
                standbyStatusLocked(LocalAgentStandbyState::Dropping),
        };
    }
    const auto dropped = dropReserveInstanceLocked();
    if (!dropped.succeeded()) {
        standbyProtectedTerminal_ = true;
        static_cast<void>(standbyJournal_->markProtectedTerminal(
            idempotencyKey,
            WindowsWireGuardSessionError::CleanupFailure,
            dropped.error));
        return {
            .sessionError =
                WindowsWireGuardSessionError::CleanupFailure,
            .adapterErrorCode =
                std::string(windowsWireGuardAdapterErrorCode(
                    dropped.error)),
            .status =
                standbyStatusLocked(
                    LocalAgentStandbyState::ProtectedTerminal),
        };
    }
    if (standbyJournal_->markDropApplied(idempotencyKey) !=
        WindowsWireGuardStandbyJournalError::None) {
        return {
            .sessionError =
                WindowsWireGuardSessionError::JournalFailure,
            .status = standbyStatusLocked(LocalAgentStandbyState::Empty),
        };
    }
    if (!retiredActiveIdentity_.has_value()) {
        standbyProtectedTerminal_ = false;
    }
    recordStandbyTransition(
        WindowsWireGuardStandbyOperation::DropReserve,
        WindowsWireGuardStandbyJournalPhase::DropApplied,
        expectedReserve.generation,
        started);
    return {
        .status = standbyStatusLocked(LocalAgentStandbyState::Empty),
    };
}

bool WindowsWireGuardSession::acknowledgeStandby(
    const std::string& idempotencyKey) noexcept
{
    const PrimaryOperationScope operationScope(this);
    std::scoped_lock lifecycleLock(lifecycleMutex_);
    std::scoped_lock stateLock(stateMutex_);
    const bool acknowledged = standbyJournal_ &&
        standbyJournal_->markAcknowledged(idempotencyKey) ==
            WindowsWireGuardStandbyJournalError::None;
    if (acknowledged &&
        idempotencyKey.starts_with(PromoteStandbyPrefix)) {
        static_cast<void>(
            sessionJournal_->markAcknowledged(idempotencyKey));
        if (primaryTransportConnectKey_ == idempotencyKey &&
            activeSelection_ && instanceBoundLocked(*activeSelection_)) {
            primaryTransportAcknowledged_ = true;
        }
    }
    return acknowledged;
}

bool WindowsWireGuardSession::standbyOperationAwaitingAcknowledgement(
    const std::string& idempotencyKey) noexcept
{
    const PrimaryOperationScope operationScope(this);
    std::scoped_lock lifecycleLock(lifecycleMutex_);
    std::scoped_lock stateLock(stateMutex_);
    if (!standbyJournal_) return false;
    const auto loaded = standbyJournal_->load();
    return loaded.loaded() &&
        loaded.record->idempotencyKey == idempotencyKey &&
        !loaded.record->acknowledged;
}

std::optional<WindowsPrimaryVpnTransport>
WindowsWireGuardSession::primaryVpnTransport(bool* const busy) noexcept
{
    if (busy) *busy = false;
    if (PrimaryOperationScope::contains(this)) return std::nullopt;
    const PrimaryOperationScope operationScope(this);
    try {
        // Never wait behind a primary operation that may be waiting for the
        // caller's LAN lock. Both locks must cover identity+health+readback.
        std::unique_lock lifecycleLock(lifecycleMutex_, std::try_to_lock);
        std::unique_lock stateLock(stateMutex_, std::defer_lock);
        if (!lifecycleLock.owns_lock() || !stateLock.try_lock()) {
            if (busy) *busy = true;
            return std::nullopt;
        }
        const auto eligible = [this] {
            return recoveryCompleted_ && primaryTransportEligible_ &&
                primaryTransportAcknowledged_ && !primaryTransportConnectKey_.empty() &&
                connectWatchdogGeneration_ != 0U &&
                (!connectWatchdogPending_ || connectHealthEstablished_) &&
                activeSelection_ && validityProfile_ == activeSelection_ &&
                instanceBoundLocked(*activeSelection_);
        };
        if (!eligible()) return std::nullopt;
        // Keep the protected high-water checkpoint, but do not run continuation
        // teardown here: it may acquire locks belonging to the caller's LAN.
        const auto validLease = [this] {
            const auto error = checkProfileValidityLocked(false);
            if (error == WindowsWireGuardSessionError::None) return true;
            // Do not lose a terminal observation if the process exits before
            // its watchdog runs. This only checkpoints protected metadata;
            // engine/route/guard teardown remains the primary owner's work.
            if (validityProfile_) (void)recordValidityFailureLocked(*validityProfile_, error);
            return false;
        };
        if (!validLease()) return std::nullopt;
        const auto healthy = [this, &eligible] {
            if (!eligible()) return false;
            const auto native = observeOwnerNativeHealthLocked();
            return ownerEntryReadyLocked(native);
        };
        if (!healthy()) return std::nullopt;
        const auto selected = *activeSelection_;
        const auto handle = activeInstance_;
        const auto generation = connectWatchdogGeneration_;
        const auto luid = activeProbeRequest_->interfaceLuid;
        const auto snapshot = readTunnelRouteSnapshot(luid);
        if (!snapshot || snapshot->interfaceLuid != luid || !healthy() ||
            activeSelection_ != std::optional<WindowsWireGuardSessionSelection>(selected) ||
            activeInstance_ != handle || connectWatchdogGeneration_ != generation ||
            !validLease()) {
            return std::nullopt;
        }
        LocalAgentTunnelRoute route{
            .selection = selected, .interfaceId = luid,
            .sourceAddresses = snapshot->sourceAddresses, .dnsServers = snapshot->dnsServers,
        };
        // The nested LAN runtime transports IPv4. IPv6-only evidence is not a
        // reason to choose a physical IPv4 source or use the process resolver.
        if (!isValidLocalAgentTunnelRoute(route) ||
            std::none_of(route.sourceAddresses.begin(), route.sourceAddresses.end(), [](const auto& address) {
                return address.find(':') == std::string::npos;
            })) return std::nullopt;
        return WindowsPrimaryVpnTransport{
            .route = std::move(route), .instanceHandle = handle, .generation = generation};
    } catch (...) {
        return std::nullopt;
    }
}

bool WindowsWireGuardSession::ownerEntryReadyLocked(
    const WindowsWireGuardAdapterHealth& native) const noexcept
{
    return activeSelection_ && instanceBoundLocked(*activeSelection_) &&
        vpnAdapterEntryReady(native, connectHealthEstablished_);
}

bool WindowsWireGuardSession::reserveReadyForHandoverLocked() const noexcept
{
    // The caller has proved that the reserve is still the exact staged role.
    // A prepared handle without current native readiness cannot take over.
    if (warmStandbyHandoverLocked() == WindowsWarmStandbyHandover::Unavailable) return false;
    const auto reserve = reserveAdapter_->health(reserveInstance_);
    return standbyFresh(reserve) && (!reserve.peerStatisticsAvailable ||
        (reserve.handshakeAgeBucket != 3U && reserve.handshakeAgeBucket != 4U));
}

WindowsWireGuardAdapterHealth WindowsWireGuardSession::observeOwnerNativeHealthLocked() noexcept
{
    const WindowsRouteDiagnosticScope routeScope(WindowsRouteReason::NativeObservation,
        activeInstance_, activeGeneration_);
    const auto proofStarted = diagnostics::SpanClock::now();
    const auto observedAt = diagnosticClock_->now();
    auto native = adapter_->health(activeInstance_);
    const auto& previous = diagnosticOwnerObservation_;
    const bool sameOwner = previous && previous->instanceHandle == activeInstance_ &&
        previous->activeGeneration == activeGeneration_ &&
        previous->watchdogGeneration == connectWatchdogGeneration_;
    const auto* protocol = findProtocolDescriptor(activeProtocol_);
    const bool xray = usesXray(adapter_);
    if (!xray || native.tracksVpnOutboundLiveness || !sameOwner || observedAt < previous->observedAt ||
        native.rxBytes < previous->health.rxBytes) untrackedXrayReceiveAt_.reset();
    if (!xray && protocol && (protocol->engine == ProtocolEngineKind::WireGuard ||
            protocol->engine == ProtocolEngineKind::AmneziaWireGuard) && activeProbeRequest_) {
        const bool sameBinding = sameOwner &&
            previous->health.counterIdentity == native.counterIdentity;
        const auto nowTicks = windowsDiagnosticSteadyNanoseconds(observedAt);
        if (!sameBinding) {
            activePeerRxProofAt_.reset();
            // A different native peer epoch cannot inherit authentication.
            if (previous && previous->health.counterIdentity.isPeer() && native.counterIdentity.isPeer() &&
                previous->health.counterIdentity != native.counterIdentity) connectHealthEstablished_ = false;
        }
        if (native.peerStatisticsAvailable && native.counterIdentity.isPeer() && nowTicks >= 0 &&
            ((sameBinding && native.rxBytes > previous->health.rxBytes &&
                native.txBytes >= previous->health.txBytes) ||
             (!sameBinding && vpnAdapterReady(native)))) {
            activePeerRxProofAt_ = observedAt;
        }
        const auto rxTicks = activePeerRxProofAt_
            ? windowsDiagnosticSteadyNanoseconds(*activePeerRxProofAt_) : -1;
        const bool recentRx = rxTicks >= 0 && nowTicks >= rxTicks &&
            static_cast<std::uint64_t>(nowTicks) - static_cast<std::uint64_t>(rxTicks) <
                60000000000ULL;
        // A soft incomplete first observation is still inside native startup
        // grace. Loss of an engine that was already established is death.
        if (native.hardFailure || (!native.engineHealthy && connectHealthEstablished_) ||
            native.error != WindowsWireGuardAdapterError::None) {
            native.entryLiveness = EntryLiveness::Dead;
        } else if (native.entryLiveness != EntryLiveness::Dead &&
            (vpnAdapterReady(native) || (sameBinding && recentRx))) {
            native.entryLiveness = EntryLiveness::Alive;
        }
        const bool trustworthyPeerCounters = native.peerStatisticsAvailable && native.counterIdentity.isPeer() &&
            native.peerHandshakeTimestamp != 0U;
        const bool sameHandshake = trustworthyPeerCounters && sameBinding && previous->health.peerStatisticsAvailable &&
            previous->health.peerHandshakeTimestamp == native.peerHandshakeTimestamp && observedAt >= previous->observedAt &&
            native.rxBytes >= previous->health.rxBytes && native.txBytes >= previous->health.txBytes;
        if (!sameHandshake) {
            activePeerRxStall_.reset();
            activePeerRxStalled_ = false;
        } else {
            if (native.rxBytes > previous->health.rxBytes) activePeerRxStalled_ = false;
        }
        // The last handshake can remain in the driver's freshness bucket
        // until its session key expires and payload TX stops. Count demand
        // during sustained silence, and reset on every actual new handshake.
        if (activePeerRxStall_.observe(failover::FailoverPolicy{}, activeGeneration_, activeInstance_,
                true, {.engineHealthy = native.engineHealthy,
                    .nativeAuthenticated = connectHealthEstablished_,
                    .rxObserved = native.rxObserved,
                    .hardFailure = native.entryLiveness == EntryLiveness::Dead,
                    .rxBytes = native.rxBytes,
                    .txBytes = native.txBytes,
                    .counterIdentity = native.counterIdentity,
                    .peerStatisticsAvailable = trustworthyPeerCounters},
                observedAt) == failover::PeerRxStallEvidence::SustainedDemand) {
            activePeerRxStalled_ = true;
        }
        // Sparse TX can stop growing when the last session key expires. A
        // missed statistics read does not erase its established handshake or
        // demand, and supplies no fresh evidence for a retirement decision.
        if (!sameOwner) activePeerHandshake_.reset();
        bool staleHandshakeWithDemand = false;
        if (trustworthyPeerCounters) {
            if (!activePeerHandshake_ || activePeerHandshake_->identity != native.counterIdentity ||
                activePeerHandshake_->timestamp != native.peerHandshakeTimestamp ||
                native.rxBytes < activePeerHandshake_->rx || native.txBytes < activePeerHandshake_->tx ||
                observedAt < activePeerHandshake_->lastReceiveAt ||
                (activePeerHandshake_->noReceiveSince && observedAt < *activePeerHandshake_->noReceiveSince)) {
                activePeerHandshake_ = PeerHandshakeObservation{native.counterIdentity, native.peerHandshakeTimestamp,
                    native.rxBytes, native.txBytes, observedAt, observedAt};
            } else {
                auto& handshake = *activePeerHandshake_;
                if (native.rxBytes > handshake.rx) {
                    handshake.lastReceiveAt = observedAt;
                    handshake.noReceiveSince.reset();
                } else if (native.txBytes > handshake.tx && !handshake.noReceiveSince) {
                    // Recent RX bounds an ongoing exchange. The first send
                    // after an idle period starts its own response window.
                    handshake.noReceiveSince = observedAt - handshake.lastReceiveAt >= PeerNoReceiveTimeout
                        ? observedAt : handshake.lastReceiveAt;
                }
                handshake.rx = native.rxBytes;
                handshake.tx = native.txBytes;
                staleHandshakeWithDemand = connectHealthEstablished_ && handshake.noReceiveSince &&
                    observedAt - handshake.firstObservedAt >= std::chrono::seconds(180) &&
                    observedAt - *handshake.noReceiveSince >= PeerNoReceiveTimeout;
            }
        } else if (native.peerStatisticsAvailable) {
            activePeerHandshake_.reset();
        }
        activePeerRxStalled_ = activePeerRxStalled_ || staleHandshakeWithDemand;
        if (activePeerRxStalled_) native.entryLiveness = EntryLiveness::Dead;
    } else if (xray || (protocol && protocol->engine == ProtocolEngineKind::Hysteria2)) {
        // Native QUIC and REALITY liveness attribute traffic to the outbound.
        // Xray capture modes without that signal require both private HTTPS
        // silence and lack of receive progress on the exact owned TUN.
        activePeerRxProofAt_.reset();
        if (xray && !native.tracksVpnOutboundLiveness && sameOwner && observedAt >= previous->observedAt &&
            native.rxBytes > previous->health.rxBytes) untrackedXrayReceiveAt_ = observedAt;
        const bool recentCaptureReceive = untrackedXrayReceiveAt_ &&
            observedAt - *untrackedXrayReceiveAt_ < XrayCaptureReceiveVeto;
        if (native.entryLiveness == EntryLiveness::Alive || recentCaptureReceive) {
            native.entryProbeUnanswered = false;
        }
        // A QUIC close can outlive its own grace while the underlay is still
        // roaming. Keep verified ownership until the original roam deadline.
        if (!xray && unavailableUnderlayDeadline_ && native.entryLiveness == EntryLiveness::Dead &&
            native.engineHealthy && !native.hardFailure && native.error == WindowsWireGuardAdapterError::None) {
            native.entryLiveness = EntryLiveness::Unknown;
            native.entryProbeUnanswered = false;
        }
        if (native.entryProbeUnanswered && (!sameOwner || !previous->health.entryProbeUnanswered)) {
            diagnostics::record(diagnostics::Event::RuntimeFailure, {
                {diagnostics::Field::Operation, 121U},
                {diagnostics::Field::RoleGeneration, activeGeneration_},
                {diagnostics::Field::Protocol, static_cast<std::uint64_t>(
                    xray ? ProtocolEngineKind::XrayReality : ProtocolEngineKind::Hysteria2) + 1U},
                {diagnostics::Field::Count, 5U},
            });
        }
    }
    if (native.entryLiveness == EntryLiveness::Dead) native.hardFailure = true;
    if (connectHealthEstablished_ && native.error == WindowsWireGuardAdapterError::ObservationFailure) {
        if (!sameOwner || !nativeReadbackFailures_ || observedAt < nativeReadbackFailures_->last) {
            nativeReadbackFailures_ = NativeReadbackFailures{observedAt, observedAt};
        } else if (observedAt - nativeReadbackFailures_->last >= WireGuardOnlineNativePollInterval) {
            nativeReadbackFailures_->last = observedAt;
            ++nativeReadbackFailures_->samples;
        }
        if (unavailableUnderlayDeadline_ || nativeReadbackFailures_->samples < 3U ||
            observedAt - nativeReadbackFailures_->first < NativeReadbackConfirmation) {
            native.engineHealthy = true;
            native.hardFailure = false;
            native.nativeAuthenticated = false;
            native.peerStatisticsAvailable = false;
            native.entryLiveness = EntryLiveness::Unknown;
            native.error = WindowsWireGuardAdapterError::None;
        }
    } else {
        nativeReadbackFailures_.reset();
    }
    // Only actual native authentication establishes a new owned generation.
    // Unknown liveness can retain it later without manufacturing fresh auth.
    if (vpnAdapterReady(native) && !connectHealthEstablished_) {
        connectHealthEstablished_ = true;
        const auto trace = diagnostics::currentRequestTrace.correlation != 0U ||
                diagnostics::currentRequestTrace.correlationHigh != 0U
            ? diagnostics::currentRequestTrace : activeConnectTrace_;
        // This is the first native authentication/RX predicate for this owned
        // role. A diagnostic probe or an old peer epoch cannot emit it.
        if (activeSelection_ && instanceBoundLocked(*activeSelection_)) {
            diagnostics::recordSpan(diagnostics::Event::ConnectPhase, diagnostics::SpanPhase::FirstNativeProof,
                trace, proofStarted, diagnostics::SpanClock::now());
        }
        diagnostics::record(diagnostics::Event::SessionStateChanged, {
            {diagnostics::Field::ConnectionState,
                static_cast<std::uint64_t>(WindowsWireGuardConnectionState::Connected)},
            {diagnostics::Field::Ready, 1U}, {diagnostics::Field::Success, 1U},
            {diagnostics::Field::RoleGeneration, activeGeneration_},
            {diagnostics::Field::NativeAuthenticated, native.nativeAuthenticated},
            {diagnostics::Field::PeerRxDelta, subtractCounter(native.rxBytes, activeRxBaseline_)},
            {diagnostics::Field::RequestCorrelation, trace.correlation},
            {diagnostics::Field::RequestCorrelationHigh, trace.correlationHigh},
        });
    }
    diagnosticOwnerObservation_ = WindowsDiagnosticOwnerObservation{
        .health = native, .observedAt = observedAt,
        .instanceHandle = activeInstance_, .activeGeneration = activeGeneration_,
        .watchdogGeneration = connectWatchdogGeneration_};
    return native;
}

bool WindowsWireGuardSession::diagnosticEligibleLocked() const noexcept
{
    return recoveryCompleted_ && primaryTransportEligible_ && primaryTransportAcknowledged_ &&
        !primaryTransportConnectKey_.empty() && connectWatchdogGeneration_ != 0U &&
        (!connectWatchdogPending_ || connectHealthEstablished_) && activeSelection_ &&
        validityProfile_ == activeSelection_ && activeProbeRequest_ && adapter_ &&
        activeInstance_ != InvalidVpnInstanceHandle && activeGeneration_ != 0U &&
        activeProbeRequest_->selection == *activeSelection_ &&
        activeProbeRequest_->interfaceLuid != 0U;
}

WindowsDiagnosticSessionCaptureResult WindowsWireGuardSession::captureConnectionDiagnosticBinding(
    const AuthenticatedDiagnosticActor& actor) noexcept
{
    if (!actor.alive()) return {.error = WindowsDiagnosticSessionCaptureError::OwnerMismatch};
    if (PrimaryOperationScope::contains(this)) return {.error = WindowsDiagnosticSessionCaptureError::Busy};
    const PrimaryOperationScope operationScope(this);
    try {
        std::unique_lock lifecycleLock(lifecycleMutex_, std::try_to_lock);
        if (!lifecycleLock.owns_lock()) return {.error = WindowsDiagnosticSessionCaptureError::Busy};
        std::unique_lock stateLock(stateMutex_, std::try_to_lock);
        if (!stateLock.owns_lock()) return {.error = WindowsDiagnosticSessionCaptureError::Busy};
        if (!diagnosticEligibleLocked() || !diagnosticOwnerObservation_) return {};
        const auto& observation = *diagnosticOwnerObservation_;
        const auto now = diagnosticClock_->now();
        const auto nowTicks = windowsDiagnosticSteadyNanoseconds(now);
        const auto observedTicks = windowsDiagnosticSteadyNanoseconds(observation.observedAt);
        if (observation.instanceHandle != activeInstance_ || observation.activeGeneration != activeGeneration_ ||
            observation.watchdogGeneration != connectWatchdogGeneration_ || observedTicks < 0 || nowTicks < observedTicks ||
            static_cast<std::uint64_t>(nowTicks) - static_cast<std::uint64_t>(observedTicks) > 3000000000ULL) return {};
        DiagnosticProtocol protocol = DiagnosticProtocol::Unsupported;
        for (const auto& registration : adapters_->registrations()) {
            if (registration.adapter != adapter_) continue;
            if (registration.engine == ProtocolEngineKind::WireGuard) protocol = DiagnosticProtocol::WireGuard;
            else if (registration.engine == ProtocolEngineKind::AmneziaWireGuard) protocol = DiagnosticProtocol::AmneziaWireGuard;
            break;
        }
        return {.error = WindowsDiagnosticSessionCaptureError::None,
            .binding = WindowsConnectionDiagnosticBinding{
                .actorOwner = actor.ownerKey(), .authorizationEpoch = actor.authorizationEpoch(),
                .sessionEpoch = diagnosticSessionEpoch_, .selection = *activeSelection_,
                .instanceHandle = activeInstance_, .interfaceLuid = activeProbeRequest_->interfaceLuid,
                .activeGeneration = activeGeneration_, .watchdogGeneration = connectWatchdogGeneration_,
                .ownerObservation = observation, .protocol = protocol}};
    } catch (...) { return {}; }
}

WindowsDiagnosticSessionCaptureError WindowsWireGuardSession::connectionDiagnosticBindingCurrent(
    const AuthenticatedDiagnosticActor& actor, const WindowsConnectionDiagnosticBinding& binding) noexcept
{
    if (!actor.alive() || actor.ownerKey() != binding.actorOwner ||
        actor.authorizationEpoch() != binding.authorizationEpoch)
        return WindowsDiagnosticSessionCaptureError::OwnerMismatch;
    if (PrimaryOperationScope::contains(this)) return WindowsDiagnosticSessionCaptureError::Busy;
    const PrimaryOperationScope operationScope(this);
    try {
        std::unique_lock lifecycleLock(lifecycleMutex_, std::try_to_lock);
        if (!lifecycleLock.owns_lock()) return WindowsDiagnosticSessionCaptureError::Busy;
        std::unique_lock stateLock(stateMutex_, std::try_to_lock);
        if (!stateLock.owns_lock()) return WindowsDiagnosticSessionCaptureError::Busy;
        return diagnosticEligibleLocked() && binding.sessionEpoch == diagnosticSessionEpoch_ &&
            binding.selection == *activeSelection_ && binding.instanceHandle == activeInstance_ &&
            binding.activeGeneration == activeGeneration_ && binding.watchdogGeneration == connectWatchdogGeneration_ &&
            binding.interfaceLuid == activeProbeRequest_->interfaceLuid
            ? WindowsDiagnosticSessionCaptureError::None : WindowsDiagnosticSessionCaptureError::SessionChanged;
    } catch (...) { return WindowsDiagnosticSessionCaptureError::Unavailable; }
}

WindowsDiagnosticSessionRouteResult WindowsWireGuardSession::readConnectionDiagnosticRoute(
    const AuthenticatedDiagnosticActor& actor, const WindowsConnectionDiagnosticBinding& binding) noexcept
{
    const auto before = connectionDiagnosticBindingCurrent(actor, binding);
    if (before != WindowsDiagnosticSessionCaptureError::None) return {.error = before};
    try {
        // No session/adapter/coordinator lock is held across OS readback.
        const auto observedAt = diagnosticClock_->now();
        const auto snapshot = readTunnelRouteSnapshot(binding.interfaceLuid);
        const auto after = connectionDiagnosticBindingCurrent(actor, binding);
        if (after != WindowsDiagnosticSessionCaptureError::None) return {.error = after};
        if (!snapshot || snapshot->interfaceLuid != binding.interfaceLuid) return {};
        LocalAgentTunnelRoute route{.selection = binding.selection, .interfaceId = binding.interfaceLuid,
            .sourceAddresses = snapshot->sourceAddresses, .dnsServers = snapshot->dnsServers};
        if (!isValidLocalAgentTunnelRoute(route) || snapshot->dnsServers.size() > 4U ||
            snapshot->tunnelPrefixes.size() > 8U) return {};
        WindowsDiagnosticBoundNetwork network{.interfaceLuid = binding.interfaceLuid,
            .interfaceIndex = snapshot->interfaceIndex,
            .preferredLocalAddresses = snapshot->sourceAddresses, .approvedTunnelDns = snapshot->dnsServers,
            .tunnelPrefixes = snapshot->tunnelPrefixes, .bindingEpoch = binding.activeGeneration,
            .observedAt = observedAt};
        return {.error = WindowsDiagnosticSessionCaptureError::None,
            .route = std::move(route), .network = std::move(network)};
    } catch (...) { return {}; }
}

bool WindowsWireGuardSession::recoveryCompleted()
    const noexcept
{
    const PrimaryOperationScope operationScope(this);
    std::scoped_lock lifecycleLock(lifecycleMutex_);
    std::scoped_lock stateLock(stateMutex_);
    return recoveryCompleted_;
}

bool WindowsWireGuardSession::canReplaceLocalSourceStage() const noexcept
{
    const PrimaryOperationScope operationScope(this);
    std::scoped_lock lifecycleLock(lifecycleMutex_);
    std::scoped_lock stateLock(stateMutex_);
    try {
        if (!recoveryCompleted_ || activeSelection_ || activeInstance_ != InvalidWindowsWireGuardInstanceHandle ||
            standbyMutationOrDebtLocked() || adapters_->hasInstances()) return false;
        const auto saved = sessionJournal_->load();
        return saved.error == WindowsWireGuardSessionJournalError::NotFound ||
            (saved.loaded() && saved.record->state == LocalAgentConnectionState::Disconnected &&
                saved.record->phase == WindowsWireGuardSessionJournalPhase::Acknowledged);
    } catch (...) { return false; }
}

std::optional<OwnWireGuardLocalNetwork> WindowsWireGuardSession::ownLocalNetworkRenewalLocked(
    const StageProfileRequest& request) const noexcept
{
    try {
        if (!request.localKeySource || !isValidLocalKeyStage(request) || !recoveryCompleted_ ||
            !activeSelection_ || !ownLocalNetworkLease_ || (activeProtocol_ != "wg_adaptive" && activeProtocol_ != "wg_adaptive_lan") ||
            standbyMutationOrDebtLocked() || !instanceBoundLocked(*activeSelection_))
            return std::nullopt;
        const auto sample = ownLocalNetworkClock_ ? ownLocalNetworkClock_->sample() : std::nullopt;
        if (!sample || !isValidProfileValidityClockSample(*sample) || sample->bootId != ownLocalNetworkLease_->lastSample.bootId ||
            sample->elapsedMilliseconds < ownLocalNetworkLease_->lastSample.elapsedMilliseconds ||
            sample->wallUnixSeconds < ownLocalNetworkLease_->lastSample.wallUnixSeconds ||
            sample->elapsedMilliseconds >= ownLocalNetworkLease_->deadlineElapsedMilliseconds ||
            sample->wallUnixSeconds >= ownLocalNetworkLease_->expiresAtUnixSeconds) return std::nullopt;
        if (request.profileId != activeSelection_->profileId || request.deviceId != activeSelection_->deviceId ||
            request.manifestVersion != activeSelection_->manifestVersion)
            return std::nullopt;
        const auto saved = stageJournal_->load();
        if (!saved.loaded() || saved.record->phase == StageProfileJournalPhase::Prepared ||
            saved.record->result != LocalAgentError::None || !saved.record->request.localKeySource ||
            !sameOwnLeaseStageMetadata(saved.record->request, request) ||
            request.candidates.front().id != activeSelection_->candidateId)
            return std::nullopt;
        const auto& original = saved.record->request.candidates.front();
        const auto& candidate = request.candidates.front();
        auto oldPlaintext = openCredentialEnvelope(*identity_, credentialEnvelopeContext(saved.record->request, original),
            original.encryptedConfiguration);
        auto newPlaintext = openCredentialEnvelope(*identity_, credentialEnvelopeContext(request, candidate),
            candidate.encryptedConfiguration);
        if (!oldPlaintext.opened() || !newPlaintext.opened()) return std::nullopt;
        auto oldConfig = validateProtocolConfiguration(original, *oldPlaintext.plaintext);
        auto newConfig = validateProtocolConfiguration(candidate, *newPlaintext.plaintext);
        if (!oldConfig.validated() || !newConfig.validated() || !oldConfig.wireGuard || !newConfig.wireGuard ||
            !sameOwnConfigurationExceptLease(*oldConfig.wireGuard, *newConfig.wireGuard) ||
            !newConfig.wireGuard->ownLocalNetwork->rosterExpiresAtUnixSeconds)
            return std::nullopt;
        const auto expiry = *newConfig.wireGuard->ownLocalNetwork->rosterExpiresAtUnixSeconds;
        if (expiry < ownLocalNetworkLease_->expiresAtUnixSeconds || expiry <= sample->wallUnixSeconds ||
            expiry - sample->wallUnixSeconds > MaximumOwnLocalNetworkLeaseSeconds) return std::nullopt;
        return newConfig.wireGuard->ownLocalNetwork;
    } catch (...) { return std::nullopt; }
}

bool WindowsWireGuardSession::canRenewOwnLocalNetworkLease(const StageProfileRequest& request) const noexcept
{
    const PrimaryOperationScope operationScope(this);
    std::scoped_lock lock(lifecycleMutex_, stateMutex_);
    return ownLocalNetworkRenewalLocked(request).has_value();
}

LocalAgentResult WindowsWireGuardSession::renewOwnLocalNetworkLease(const StageProfileRequest& request) noexcept
{
    const PrimaryOperationScope operationScope(this);
    std::scoped_lock lifecycleLock(lifecycleMutex_);
    std::scoped_lock stateLock(stateMutex_);
    try {
        const auto own = ownLocalNetworkRenewalLocked(request);
        if (!own || !enforceContinuationLocked().succeeded()) return {.error = LocalAgentError::Rejected};
        const auto expiry = *own->rosterExpiresAtUnixSeconds;
        // An exact replay is an acknowledgement, never a new anchor/deadline.
        if (expiry == ownLocalNetworkLease_->expiresAtUnixSeconds) return {};
        const auto renewed = beginOwnLocalNetworkLeaseLocked(own);
        return {.error = renewed == WindowsWireGuardSessionError::None ? LocalAgentError::None : LocalAgentError::Rejected};
    } catch (...) { return {.error = LocalAgentError::Rejected}; }
}

std::optional<WindowsWireGuardSessionSelection>
WindowsWireGuardSession::activeSelection() const noexcept
{
    const PrimaryOperationScope operationScope(this);
    std::scoped_lock lifecycleLock(lifecycleMutex_);
    std::scoped_lock stateLock(stateMutex_);
    return activeSelection_;
}

bool WindowsWireGuardSession::protectionPayloadRetired() noexcept
{
    const PrimaryOperationScope operationScope(this);
    std::unique_lock lifecycleLock(lifecycleMutex_, std::try_to_lock);
    if (!lifecycleLock.owns_lock()) return false;
    std::unique_lock stateLock(stateMutex_, std::try_to_lock);
    return stateLock.owns_lock() && !retirementRetry_ && !activeSelection_ &&
        activeInstance_ == InvalidWindowsWireGuardInstanceHandle && !standbyMutationOrDebtLocked();
}

protection::ConnectionReadinessEvidence WindowsWireGuardSession::protectionReadiness() noexcept
{
    const PrimaryOperationScope operationScope(this);
    // A health read holds these locks for a few hundred milliseconds every
    // second; missing it is unknown, not an unready path.
    std::unique_lock lifecycleLock(lifecycleMutex_, std::try_to_lock);
    if (!lifecycleLock.owns_lock()) return {.unknown = true};
    std::unique_lock stateLock(stateMutex_, std::try_to_lock);
    if (!stateLock.owns_lock()) return {.unknown = true};
    if (!recoveryCompleted_ || !activeSelection_ || !adapter_ ||
        activeInstance_ == InvalidWindowsWireGuardInstanceHandle || !activeProbeRequest_ ||
        activeProbeRequest_->selection != *activeSelection_ || activeGeneration_ == 0U) return {};
    try {
        // The protection timer must not itself enter a driver/engine wait:
        // that would prevent its 45-second open-only deadline from firing.
        // The independent session watchdog/normal health observations publish
        // this exact-instance cache; a missing/stale sample means unknown.
        if (!diagnosticOwnerObservation_) return {};
        const auto& observation = *diagnosticOwnerObservation_;
        const auto now = windowsDiagnosticSteadyNanoseconds(diagnosticClock_->now());
        const auto observed = windowsDiagnosticSteadyNanoseconds(observation.observedAt);
        if (observation.instanceHandle != activeInstance_ || observation.activeGeneration != activeGeneration_ ||
            observation.watchdogGeneration != connectWatchdogGeneration_ || observed < 0 || now < observed ||
            static_cast<std::uint64_t>(now) - static_cast<std::uint64_t>(observed) > 3000000000ULL) return {};
        const auto& native = observation.health;
        // The legacy readiness field names describe acceptance here, not a
        // fabricated fresh authentication sample. Only the exact cached owner
        // is read; this protection timer never enters an adapter/engine wait.
        const bool entryReady = vpnAdapterEntryReady(native, connectHealthEstablished_);
        return {.engineAccepted = entryReady,
            .nativeHandshakeFresh = entryReady,
            .peerRxObserved = native.rxObserved, .peerRxRequired = native.receiveRequired && !entryReady};
    } catch (...) { return {}; }
}

std::string_view windowsWireGuardSessionErrorCode(
    const WindowsWireGuardSessionError error) noexcept
{
    switch (error) {
    case WindowsWireGuardSessionError::None:
        return "none";
    case WindowsWireGuardSessionError::RecoveryRequired:
        return "recovery_required";
    case WindowsWireGuardSessionError::RecoveryFailure:
        return "recovery_failure";
    case WindowsWireGuardSessionError::ProfileUnavailable:
        return "profile_unavailable";
    case WindowsWireGuardSessionError::ProfileNotApplied:
        return "profile_not_applied";
    case WindowsWireGuardSessionError::SelectionMismatch:
        return "selection_mismatch";
    case WindowsWireGuardSessionError::CandidateUnavailable:
        return "candidate_unavailable";
    case WindowsWireGuardSessionError::UnsupportedProtocol:
        return "unsupported_protocol";
    case WindowsWireGuardSessionError::DecryptionFailure:
        return "decryption_failure";
    case WindowsWireGuardSessionError::AdapterFailure:
        return "adapter_failure";
    case WindowsWireGuardSessionError::CleanupFailure:
        return "cleanup_failure";
    case WindowsWireGuardSessionError::JournalFailure:
        return "journal_failure";
    case WindowsWireGuardSessionError::HealthUnavailable:
        return "health_unavailable";
    case WindowsWireGuardSessionError::ConnectDeadlineExceeded:
        return "connect_deadline_exceeded";
    case WindowsWireGuardSessionError::ProfileNotYetValid:
        return "profile_not_yet_valid";
    case WindowsWireGuardSessionError::ProfileExpired:
        return "profile_expired";
    case WindowsWireGuardSessionError::ClockUntrusted:
        return "clock_untrusted";
    }
    return "unknown";
}

} // namespace devour::agent

#endif
