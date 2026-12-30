#include "agent/windows/WindowsAgentManagedAwgRuntime.h"
#ifdef _WIN32
#include "agent/windows/WindowsProcessIdentity.h"
#include "agent/windows/WindowsManagedAwgDiagnostics.h"
#include "diagnostics/DiagnosticLog.h"
#include "diagnostics/DiagnosticSpan.h"
#include "profile/OpenSslCrypto.h"
#define NOMINMAX
#include <windows.h>
#include <objbase.h>
#include <chrono>
#include <algorithm>
#include <limits>
#include <nlohmann/json.hpp>
#include <stdexcept>
#include <thread>

namespace devour::agent {
namespace {
constexpr std::string_view LegacyUnownedRoutePrefix = "legacy_unowned_route:";
bool managedAwgAdapterAbsent(IWindowsManagedAwgNetworkObserver& network,
    const std::array<std::uint8_t, 16U>& guid) noexcept
{
    const auto exists = network.adapterExists(guid);
    if (!exists) return windowsManagedAwgDiagnosticFailure(WindowsManagedAwgDiagnosticStep::AdapterPresenceUnknown);
    if (*exists) return windowsManagedAwgDiagnosticFailure(WindowsManagedAwgDiagnosticStep::AdapterStillPresent);
    return true;
}
// Post-helper cleanup shares one two-second budget across every independent
// absence/release proof. Healthy calls execute once without a wait.
class ManagedAwgCleanupBudget final {
public:
    template <class Effect>
    bool run(const std::uint64_t stage, const AgentManagedAwgJournalPhase phase, Effect&& effect) const
    {
        for (std::uint64_t attempt = 1U;; ++attempt) {
            WindowsManagedAwgDiagnosticScope diagnosticScope;
            const bool clean = effect();
            const auto now = std::chrono::steady_clock::now();
            if (!clean || attempt > 1U) {
                const auto detail = windowsManagedAwgDiagnosticDetail();
                diagnostics::record(diagnostics::Event::CleanupResult, {
                    {diagnostics::Field::Protocol, static_cast<std::uint64_t>(ProtocolEngineKind::AmneziaWireGuard) + 1U},
                    {diagnostics::Field::Operation, 129U},
                    {diagnostics::Field::ProbeStage, stage},
                    {diagnostics::Field::RetryAttempt, attempt},
                    {diagnostics::Field::WalPhase, static_cast<std::uint64_t>(phase)},
                    {diagnostics::Field::NativeSubstep, static_cast<std::uint64_t>(detail.step)},
                    {diagnostics::Field::SystemError, detail.status},
                    {diagnostics::Field::DurationMilliseconds, static_cast<std::uint64_t>(
                        std::chrono::duration_cast<std::chrono::milliseconds>(now - started_).count())},
                    {diagnostics::Field::Success, clean},
                });
            }
            if (clean) return true;
            if (now >= deadline_) return false;
            std::this_thread::sleep_until(std::min(deadline_, now + std::chrono::milliseconds(20)));
        }
    }
private:
    const std::chrono::steady_clock::time_point started_{std::chrono::steady_clock::now()};
    const std::chrono::steady_clock::time_point deadline_{started_ + std::chrono::seconds(2)};
};
void recordManagedAwgStartFailure(const std::uint64_t stage, const std::uint64_t error,
    const AgentManagedAwgJournalPhase phase = AgentManagedAwgJournalPhase::Empty) noexcept
{
    const auto detail = windowsManagedAwgDiagnosticDetail();
    diagnostics::record(diagnostics::Event::RuntimeFailure, {
        {diagnostics::Field::Protocol, static_cast<std::uint64_t>(ProtocolEngineKind::AmneziaWireGuard) + 1U},
        {diagnostics::Field::Operation, 114U},
        {diagnostics::Field::ProbeStage, stage},
        {diagnostics::Field::Error, error},
        {diagnostics::Field::WalPhase, static_cast<std::uint64_t>(phase)},
        {diagnostics::Field::NativeSubstep, static_cast<std::uint64_t>(detail.step)},
        {diagnostics::Field::SystemError, detail.status},
    });
}
std::string hex(std::span<const std::uint8_t> bytes)
{
    constexpr char digits[] = "0123456789abcdef"; std::string result;
    for (const auto byte : bytes) { result += digits[byte >> 4U]; result += digits[byte & 15U]; }
    return result;
}
std::string digest(std::string_view text)
{
    const auto hash = profile::sha256(text); return hash ? hex(*hash) : std::string{};
}
std::string canonicalNativeSha256(std::string value)
{
    if (!isCanonicalSha256(value)) return {};
    for (auto& c : value) if (c >= 'A' && c <= 'F') c = static_cast<char>(c + ('a'-'A'));
    return value;
}
std::string operationId()
{
    GUID guid{}; std::array<wchar_t, 40U> text{};
    if (FAILED(CoCreateGuid(&guid)) || StringFromGUID2(guid, text.data(), static_cast<int>(text.size())) != 39) return {};
    std::string result;
    for (std::size_t i = 1U; i < 37U; ++i) {
        auto c = text[i]; if (c >= L'A' && c <= L'F') c += L'a' - L'A'; result += static_cast<char>(c);
    }
    return result;
}
std::uint64_t nowUnix()
{
    return static_cast<std::uint64_t>(std::chrono::duration_cast<std::chrono::seconds>(
        std::chrono::system_clock::now().time_since_epoch()).count());
}
WindowsWireGuardNetworkPlan plan(const AgentManagedAwgStartRequest& request, const bool payloadActive = true)
{
    auto value = WindowsWireGuardNetworkPlan{.interfaceAddresses = request.expectedInterfaceAddresses, .dnsServers = request.expectedDnsServers,
        .mtu = request.expectedMtu, .endpoint = request.candidateEndpoint.endpoint, .routes = request.expectedAllowedRoutes};
    if (request.agentOwnsPayload && !payloadActive) {
        value.interfaceAddresses.clear(); value.routes.clear(); value.dnsServers.clear();
    }
    return value;
}
WireGuardConfiguration payloadConfiguration(const AgentManagedAwgStartRequest& request)
{
    WireGuardConfiguration value;
    value.interfaceConfiguration.addresses = request.expectedInterfaceAddresses;
    value.interfaceConfiguration.dnsServers = request.expectedDnsServers;
    value.interfaceConfiguration.mtu = request.expectedMtu;
    value.peer.endpoint = request.candidateEndpoint.endpoint;
    value.peer.allowedNetworks = request.expectedAllowedRoutes;
    return value;
}
std::optional<WindowsWireGuardNetworkPlan> committedObservationPlan(
    const IWindowsWireGuardNetworkPolicy& policy, const std::uint64_t luid)
{
    const auto committed = policy.currentPayloadPlan(luid);
    if (!committed) return std::nullopt;
    auto value = *committed;
    if (value.endpointOnly) {
        value.interfaceAddresses.clear(); value.routes.clear(); value.dnsServers.clear();
        value.endpointOnly = false;
    }
    return windowsManagedAwgObservationPlan(value, false);
}
profile::SecretBytes neutralQuickConfiguration(const profile::SecretBytes& quick)
{
    const auto bytes = quick.bytes();
    const std::string_view text(reinterpret_cast<const char*>(bytes.data()), bytes.size());
    std::vector<std::uint8_t> out;
    out.reserve(bytes.size() + 48U);
    const auto append = [&](std::string_view value) { out.insert(out.end(), value.begin(), value.end()); };
    bool peer = false;
    for (std::size_t offset = 0U; offset < text.size();) {
        const auto end = text.find('\n', offset);
        auto line = text.substr(offset, end == std::string_view::npos ? text.size() - offset : end - offset);
        offset = end == std::string_view::npos ? text.size() : end + 1U;
        if (line.ends_with('\r')) line.remove_suffix(1U);
        if (line == "[Peer]") { append("Table = off\n\n"); peer = true; }
        if (line.starts_with("Address =") || line.starts_with("DNS =") || line.starts_with("Table =") ||
            line.starts_with("PersistentKeepalive =")) continue;
        append(line); append("\n");
    }
    if (!peer) throw std::invalid_argument("AWG helper requires a peer section");
    // A real peer handshake is initiated independently of user payload routes.
    append("PersistentKeepalive = 1\n");
    return profile::SecretBytes(std::move(out));
}
AgentManagedAwgNativeObservation observation(const AgentManagedAwgStartRequest& request,
    const WindowsAmneziaWireGuardNativeObservation& startup, const WindowsManagedAwgNetworkProof& proof,
    const VpnAdapterHealth& health, const bool payloadActive = true,
    const WindowsWireGuardNetworkPlan* payloadPlan = nullptr)
{
    AgentManagedAwgNativeObservation value;
    value.operationId = request.operationId; value.sessionId = request.sessionId;
    value.generation = request.generation; value.candidateDigest = request.candidateDigest;
    value.helperPid = startup.helperPid; value.helperProcessCreationTime = startup.helperCreationTime;
    value.helperServiceName = request.helperServiceName; value.helperSha256 = canonicalNativeSha256(startup.helperImageSha256);
    value.network.adapterGuidNativeHex = hex(startup.adapterGuid); value.network.interfaceLuid = startup.interfaceLuid;
    value.network.ifIndex = proof.ifIndex; value.network.mtu = proof.mtu; value.network.metric = proof.metric;
    value.network.interfaceAddresses = request.expectedInterfaceAddresses; value.network.ownedRoutes = request.expectedAllowedRoutes;
    value.network.dnsServers = request.expectedDnsServers;
    if (payloadPlan) {
        value.network.interfaceAddresses = payloadPlan->interfaceAddresses;
        value.network.ownedRoutes = payloadPlan->routes;
        value.network.dnsServers = payloadPlan->dnsServers;
    }
    value.payloadActive = payloadActive;
    if (request.agentOwnsPayload && !payloadActive) {
        value.network.interfaceAddresses.clear(); value.network.ownedRoutes.clear(); value.network.dnsServers.clear();
    }
    value.network.networkStateDocument = proof.observedStateCanonical; value.network.networkStateSha256 = proof.observedStateSha256;
    value.engineHealthy = health.engineHealthy; value.nativeAuthenticated = health.nativeAuthenticated;
    value.rxObserved = health.rxObserved; value.rxBytes = health.rxBytes; value.txBytes = health.txBytes;
    value.counterIdentity = hex(health.counterIdentity.epoch);
    value.observedUnixSeconds = nowUnix(); value.observationDigest = digestAgentManagedAwgNativeObservation(value);
    return value;
}
AgentManagedAwgNetworkReceipt receipt(const AgentManagedAwgStartRequest& request,
    const AgentManagedAwgNativeObservation& observed)
{
    const AgentManagedAwgEndpointPermitSpec spec{.operationId = request.operationId, .generation = request.generation,
        .candidateDigest = request.candidateDigest, .helperAppIdDigest = request.helperAppIdDigest,
        .endpoint = request.candidateEndpoint, .dynamicOnly = true};
    const auto proof = [&](const std::string_view kind) { return AgentManagedAwgPermitReceipt{
        .receiptId = std::string(kind) + ":" + request.operationId,
        .receiptDigest = digest(nlohmann::json::array({"managed-awg-permit-v1", kind, request.operationId,
            request.generation, request.helperAppIdDigest, observed.network.networkStateSha256}).dump()), .spec = spec, .observed = true}; };
    AgentManagedAwgNetworkReceipt result;
    result.operationId = request.operationId; result.generation = request.generation; result.candidateDigest = request.candidateDigest;
    result.globalBlockGeneration = request.generation; result.endpointPermitReceipt = proof("endpoint");
    if (!request.agentOwnsPayload || observed.payloadActive) {
        result.tunnelPermitReceipts = {proof("tunnel")};
        if (!observed.network.dnsServers.empty()) result.dnsPermitReceipts = {proof("dns")};
    }
    result.observedNetworkStateSha256 = observed.network.networkStateSha256;
    result.publishedUnixSeconds = nowUnix();
    // Cleanup is never inferred from a start receipt; only the cleanup flow
    // supplies that digest after native absence and permit removal.
    return result;
}
}
std::optional<WindowsManagedAwgOwnerContext> windowsManagedAwgOwnerContext(
    const StageProfileJournalRecord& stage, const protection::JournalRecord& lease, const std::string_view candidateId) noexcept
{
    try {
        const auto nonzero = [](const auto& bytes) { return std::any_of(bytes.begin(), bytes.end(), [](auto b) { return b != 0U; }); };
        if (stage.legacyRetired || stage.phase == StageProfileJournalPhase::Prepared ||
            stage.result != LocalAgentError::None || lease.legacyUnmanagedSession ||
            !nonzero(lease.generation.machineSessionId) || !lease.generation.value ||
            !nonzero(lease.owner.principalDigest) || !nonzero(lease.owner.logonDigest) || !lease.owner.authorizationEpoch ||
            !nonzero(stage.payloadDigest) ||
            (lease.phase != protection::ProtectionPhase::ConnectingProtected &&
             lease.phase != protection::ProtectionPhase::ResumePreparing && lease.phase != protection::ProtectionPhase::OnlineProtected) ||
            std::none_of(stage.request.candidates.begin(), stage.request.candidates.end(),
                [candidateId](const auto& candidate) { return candidate.id == candidateId; })) return std::nullopt;
        const auto uuid = [](std::string_view raw) {
            if (raw.size() < 32U) return std::string{};
            return std::string(raw.substr(0, 8)) + "-" + std::string(raw.substr(8, 4)) + "-" +
                std::string(raw.substr(12, 4)) + "-" + std::string(raw.substr(16, 4)) + "-" + std::string(raw.substr(20, 12));
        };
        WindowsManagedAwgOwnerContext result;
        result.machineSessionId = uuid(hex(lease.generation.machineSessionId));
        result.principalDigest = hex(lease.owner.principalDigest); result.logonDigest = hex(lease.owner.logonDigest);
        result.authorizationEpoch = lease.owner.authorizationEpoch; result.profileDigest = hex(stage.payloadDigest);
        result.leaseId = uuid(digest(nlohmann::json::array({"devour.managed-awg.lease.v1", result.machineSessionId,
            lease.generation.value, result.principalDigest, result.logonDigest, result.authorizationEpoch}).dump()));
        result.sessionId = uuid(digest(nlohmann::json::array({"devour.managed-awg.session.v1", result.leaseId,
            result.profileDigest, candidateId}).dump()));
        return result;
    } catch (...) { return std::nullopt; }
}
WindowsAgentManagedAwgRuntime::WindowsAgentManagedAwgRuntime(WindowsAgentManagedAwgRuntimeConfiguration config,
    std::shared_ptr<WindowsAmneziaWireGuardRuntime> inner, std::shared_ptr<WindowsWireGuardWfpLeakGuard> guard,
    std::shared_ptr<IWindowsManagedAwgEndpointPermit> endpoint, std::shared_ptr<IWindowsManagedAwgNetworkObserver> network,
    std::shared_ptr<IWindowsManagedAwgPhaseStore> journal, std::function<bool()> capabilityVerification)
    : config_(std::move(config)), inner_(std::move(inner)), guard_(std::move(guard)), endpoint_(std::move(endpoint)),
      network_(std::move(network)), journal_(std::move(journal)), capabilityVerification_(std::move(capabilityVerification))
{
    if (!inner_ || !guard_ || !endpoint_ || !network_ || !journal_ || !config_.ownerContext)
        throw std::invalid_argument("managed AWG dependencies required");
    config_.helperExecutableSha256 = canonicalNativeSha256(config_.helperExecutableSha256);
}
bool WindowsAgentManagedAwgRuntime::agentManagedAvailable() const noexcept
{
    try {
        return config_.library.requireAgentManagedFirewall &&
            (capabilityVerification_ ? verifyCapability(false) : availabilityCache_.available(config_.library)) &&
            isCanonicalSha256(config_.helperExecutableSha256);
    } catch (...) { return false; }
}
bool WindowsAgentManagedAwgRuntime::verifyCapability(const bool activation) const noexcept
{
    const auto started = std::chrono::steady_clock::now();
    bool verified = false;
    try {
        verified = capabilityVerification_ ? capabilityVerification_() :
            isValidWindowsAmneziaWireGuardTunnelLibraryConfiguration(config_.library);
    } catch (...) { }
    diagnostics::record(diagnostics::Event::CapabilityVerification, {
        {diagnostics::Field::RequestCorrelation, diagnostics::currentRequestTrace.correlation},
        {diagnostics::Field::RequestCorrelationHigh, diagnostics::currentRequestTrace.correlationHigh},
        {diagnostics::Field::Command, diagnostics::currentRequestTrace.command},
        {diagnostics::Field::Operation, activation ? 1U : 0U},
        {diagnostics::Field::Count, 1U},
        {diagnostics::Field::DurationMilliseconds, static_cast<std::uint64_t>(
            std::chrono::duration_cast<std::chrono::milliseconds>(
                std::chrono::steady_clock::now() - started).count())},
    });
    return verified;
}
bool WindowsAgentManagedAwgRuntime::supportsStandby() const noexcept
{
    return config_.networkPolicy && isFixedWindowsAmneziaWireGuardServiceName(inner_->serviceName()) && agentManagedAvailable();
}
VpnAdapterCapabilitySnapshot WindowsAgentManagedAwgRuntime::capabilitySnapshot() const noexcept
{
    const bool admission = agentManagedAvailable();
    const bool standby = admission && config_.networkPolicy &&
        isFixedWindowsAmneziaWireGuardServiceName(inner_->serviceName());
    return {.capacity = 1U, .credentialAdmissionAvailable = admission,
        .supportsStandby = standby, .supportsActiveHandover = standby};
}
VpnInstanceResult WindowsAgentManagedAwgRuntime::start(std::string_view, profile::SecretBytes)
{
    return {.error = VpnAdapterError::BackendUnavailable};
}
bool WindowsAgentManagedAwgRuntime::transitionLocked(AgentManagedAwgJournalRecord& current, const AgentManagedAwgJournalPhase next,
    std::optional<AgentManagedAwgNativeObservation> observed, std::optional<AgentManagedAwgNetworkReceipt> permits)
{
    auto target = current; target.phase = next;
    target.terminalReason = next == AgentManagedAwgJournalPhase::ProtectedTerminal
        ? VpnAdapterError::CleanupFailure : VpnAdapterError::None;
    if (observed) target.observation = std::move(observed);
    if (permits) target.networkReceipt = std::move(permits);
    const auto replaced = journal_->replace(current, std::move(target));
    if (replaced != WindowsManagedAwgStoreError::None) {
        windowsManagedAwgDiagnosticFailure(WindowsManagedAwgDiagnosticStep::JournalReplace);
        recordManagedAwgStartFailure(5U, static_cast<std::uint64_t>(replaced), next);
        return false;
    }
    const auto check = journal_->load();
    if (!check.loaded() || check.interruptedWrite || check.record->phase != next) {
        windowsManagedAwgDiagnosticFailure(WindowsManagedAwgDiagnosticStep::JournalReadback);
        recordManagedAwgStartFailure(6U, static_cast<std::uint64_t>(check.error), next);
        return false;
    }
    current = *check.record; return true;
}
VpnInstanceResult WindowsAgentManagedAwgRuntime::startManaged(const AgentProfileCandidate& candidate,
    const WireGuardConfiguration& wireGuard, profile::SecretBytes quick)
{
    return startManagedInternal(candidate, wireGuard, std::move(quick), false);
}
VpnInstanceResult WindowsAgentManagedAwgRuntime::startManagedStandby(const AgentProfileCandidate& candidate,
    const WireGuardConfiguration& wireGuard, profile::SecretBytes quick)
{
    if (!supportsStandby()) return {.error = VpnAdapterError::BackendUnavailable};
    return startManagedInternal(candidate, wireGuard, std::move(quick), true);
}
VpnInstanceResult WindowsAgentManagedAwgRuntime::startManagedInternal(const AgentProfileCandidate& candidate,
    const WireGuardConfiguration& wireGuard, profile::SecretBytes quick, const bool standby)
{
    std::scoped_lock lock(mutex_);
    WindowsManagedAwgDiagnosticScope diagnosticScope;
    const auto refusedByDebt = [this]() -> VpnInstanceResult {
        failedStartDebt_ = true;
        return {.error = VpnAdapterError::CleanupFailure};
    };
    try {
        if (inner_->connectCancelled()) return {.error = VpnAdapterError::AdapterCreationFailure};
        if (active_ != InvalidVpnInstanceHandle) return {.error = VpnAdapterError::AlreadyActive};
        if (config_.networkPolicy && !config_.networkPolicy->nativePayloadPolicySupported())
            return {.error = VpnAdapterError::BackendUnavailable};
        if (!config_.library.requireAgentManagedFirewall ||
            !isCanonicalSha256(config_.helperExecutableSha256) || !verifyCapability(true) ||
            wireGuard.peer.endpointHostname) return {.error = VpnAdapterError::BackendUnavailable};
        if (inner_->cleanupDebtPresent()) return refusedByDebt();
        const auto previous = journal_->load();
        if (previous.error != WindowsManagedAwgStoreError::NotFound &&
            (!previous.loaded() || previous.interruptedWrite || agentManagedAwgReleaseBlocked(*previous.record)))
            return refusedByDebt();
        const auto owner = config_.ownerContext(candidate.id);
        const auto guid = windowsAmneziaWireGuardAdapterGuid(inner_->serviceName());
        const auto appId = endpoint_->inspectApplicationId(config_.helperExecutablePath, config_.helperExecutableSha256);
        if (!owner || !guid || !appId || previous.generationFloor == (std::numeric_limits<std::uint64_t>::max)())
            return {.error = VpnAdapterError::BackendUnavailable};
        const auto exists = network_->adapterExists(*guid);
        if (!exists || *exists) return refusedByDebt();
        AgentManagedAwgStartRequest request;
        request.agentOwnsPayload = config_.networkPolicy != nullptr;
        if (request.agentOwnsPayload) quick = neutralQuickConfiguration(quick);
        request.operationId = operationId(); request.machineSessionId = owner->machineSessionId;
        request.sessionId = owner->sessionId; request.leaseId = owner->leaseId;
        request.principalDigest = owner->principalDigest; request.logonDigest = owner->logonDigest;
        request.authorizationEpoch = owner->authorizationEpoch;
        request.generation = previous.generationFloor + 1U; request.candidateId = candidate.id;
        request.profileDigest = owner->profileDigest;
        const auto sealedCandidate = candidate.encryptedConfiguration.bytes();
        request.candidateDigest = digest(std::string_view(reinterpret_cast<const char*>(sealedCandidate.data()), sealedCandidate.size()));
        const auto quickBytes = quick.bytes();
        request.quickConfigurationSha256 = digest(std::string_view(reinterpret_cast<const char*>(quickBytes.data()), quickBytes.size()));
        request.candidateEndpoint.endpoint = wireGuard.peer.endpoint; request.candidateEndpoint.protocol = "udp";
        request.candidateEndpoint.resolutionDigest = digest(nlohmann::json::array({"managed-awg-endpoint-v1",
            hex(wireGuard.peer.endpoint.address.bytes), static_cast<unsigned>(wireGuard.peer.endpoint.address.family), wireGuard.peer.endpoint.port}).dump());
        request.expectedAdapterGuidNative = *guid; request.expectedInterfaceAddresses = wireGuard.interfaceConfiguration.addresses;
        request.expectedAllowedRoutes = wireGuard.peer.allowedNetworks; request.expectedDnsServers = wireGuard.interfaceConfiguration.dnsServers;
        request.expectedMtu = wireGuard.interfaceConfiguration.mtu;
        request.helperServiceName = std::string(inner_->serviceName().begin(), inner_->serviceName().end());
        request.helperSha256 = config_.helperExecutableSha256; request.helperAppIdDigest = canonicalNativeSha256(*appId);
        request.createdUnixSeconds = nowUnix(); request.createdMonotonicMs = static_cast<std::uint64_t>(std::chrono::duration_cast<std::chrono::milliseconds>(
            std::chrono::steady_clock::now().time_since_epoch()).count());
        const auto sealedDigest = inner_->sealManagedConfiguration(std::move(quick));
        if (!sealedDigest) {
            recordManagedAwgStartFailure(1U, static_cast<std::uint64_t>(VpnAdapterError::ConfigurationFailure));
            return {.error = VpnAdapterError::ConfigurationFailure};
        }
        request.sealedConfigRecordDigest = canonicalNativeSha256(*sealedDigest);
        const auto validation = validateAgentManagedAwgStartRequest(request);
        if (validation != AgentManagedAwgValidationError::None) {
            recordManagedAwgStartFailure(2U, static_cast<std::uint64_t>(validation));
        }
        const auto prepared = journal_->prepare(request);
        if (prepared != WindowsManagedAwgStoreError::None) {
            recordManagedAwgStartFailure(3U, static_cast<std::uint64_t>(prepared));
            return failStartLocked(VpnAdapterError::ConfigurationFailure);
        }
        auto state = journal_->load();
        if (!state.loaded() || state.interruptedWrite) {
            recordManagedAwgStartFailure(4U, static_cast<std::uint64_t>(state.error));
            return failStartLocked(VpnAdapterError::ConfigurationFailure);
        }
        auto record = *state.record;
        if (inner_->connectCancelled()) return failStartLocked(VpnAdapterError::AdapterCreationFailure);
        // Stages 20-23 name the exact guard step: "network guard failure" alone
        // did not tell a foreign WFP policy from a permit or route proof.
        windowsManagedAwgDiagnosticReset();
        if (!guard_->armAndObserveGlobalGuard()) {
            windowsManagedAwgDiagnosticFailure(WindowsManagedAwgDiagnosticStep::GlobalGuard);
            recordManagedAwgStartFailure(20U, 1U, record.phase);
            return failStartLocked(VpnAdapterError::NetworkGuardFailure);
        }
        windowsManagedAwgDiagnosticReset();
        if (!transitionLocked(record, AgentManagedAwgJournalPhase::GlobalBlockArmed)) {
            windowsManagedAwgDiagnosticFailure(WindowsManagedAwgDiagnosticStep::GlobalGuardJournal);
            recordManagedAwgStartFailure(20U, 2U, record.phase);
            return failStartLocked(VpnAdapterError::NetworkGuardFailure);
        }
        {
            const bool routingRules = config_.routingRulesSelected && config_.routingRulesSelected();
            const bool armed = routingRules
                ? endpoint_->armForRoutingRules(config_.helperExecutablePath, config_.helperExecutableSha256,
                    wireGuard.peer.endpoint, request.generation, request.operationId)
                : endpoint_->arm(config_.helperExecutablePath, config_.helperExecutableSha256,
                    wireGuard.peer.endpoint, request.generation, request.operationId);
            const std::uint64_t endpointFailure = !armed ? 1U
                : endpoint_->applicationIdDigest() != appId ? 2U
                : !endpoint_->observe() ? 4U
                : !transitionLocked(record, AgentManagedAwgJournalPhase::EndpointPermitArmed) ? 8U : 0U;
            if (endpointFailure != 0U) {
                windowsManagedAwgDiagnosticFailure(endpointFailure == 1U ? WindowsManagedAwgDiagnosticStep::EndpointArm
                    : endpointFailure == 2U ? WindowsManagedAwgDiagnosticStep::EndpointDigest
                    : endpointFailure == 4U ? WindowsManagedAwgDiagnosticStep::EndpointObserve
                    : WindowsManagedAwgDiagnosticStep::EndpointJournal);
                recordManagedAwgStartFailure(21U, endpointFailure, record.phase);
                return failStartLocked(VpnAdapterError::NetworkGuardFailure);
            }
        }
        windowsManagedAwgDiagnosticReset();
        if (!transitionLocked(record, AgentManagedAwgJournalPhase::HelperStartRequested)) return failStartLocked(VpnAdapterError::ConfigurationFailure);
        if (inner_->connectCancelled()) return failStartLocked(VpnAdapterError::AdapterCreationFailure);
        const auto started = inner_->startSealedManaged(candidate.id, *sealedDigest);
        if (!started.created()) {
            recordManagedAwgStartFailure(10U, static_cast<std::uint64_t>(started.error), record.phase);
            return failStartLocked(started.error);
        }
        active_ = started.handle;
        failedStartDebt_ = false;
        if (inner_->connectCancelled()) return failStartLocked(VpnAdapterError::AdapterCreationFailure);
        payloadRole_ = standby ? WindowsWireGuardNetworkPlanRole::Standby : WindowsWireGuardNetworkPlanRole::Active;
        payloadTransitionDebt_ = false;
        if (!transitionLocked(record, AgentManagedAwgJournalPhase::HelperStarted)) return failStartLocked(VpnAdapterError::ConfigurationFailure);
        const auto startup = inner_->startupObservation(active_);
        std::uint64_t identityMissing = !startup ? 1U : 0U;
        if (startup) {
            if (!startup->helperIdentityVerified) identityMissing |= 2U;
            if (!startup->heldHelper) identityMissing |= 4U;
            else if (!startup->heldHelper->alive()) identityMissing |= 8U;
            if (startup->adapterGuid != *guid) identityMissing |= 16U;
            if (!sha256Equals(startup->helperImageSha256, config_.helperExecutableSha256)) identityMissing |= 32U;
        }
        if (identityMissing != 0U) {
            recordManagedAwgStartFailure(11U, identityMissing, record.phase);
            return failStartLocked(VpnAdapterError::ObservationFailure);
        }
        if (!capabilityVerification_) {
            journalProcess_.attach(startup->helperPid, startup->helperCreationTime);
            journalProcess_.bindEndpoint(wireGuard.peer.endpoint);
            journalProcess_.bindInterface(startup->interfaceLuid);
        }
        const auto network = network_->observe(*guid, startup->interfaceLuid, plan(request, !request.agentOwnsPayload));
        if (!network.exact) {
            recordManagedAwgStartFailure(12U, 0U, record.phase);
            return failStartLocked(VpnAdapterError::ObservationFailure);
        }
        const auto native = inner_->health(active_);
        auto observed = observation(request, *startup, network, native, !request.agentOwnsPayload);
        const auto observationValidation = validateAgentManagedAwgNativeObservation(observed, request);
        if (observationValidation != AgentManagedAwgValidationError::None) {
            recordManagedAwgStartFailure(13U, static_cast<std::uint64_t>(observationValidation), record.phase);
            return failStartLocked(VpnAdapterError::ObservationFailure);
        }
        if (!transitionLocked(record, AgentManagedAwgJournalPhase::NativeObservationAccepted, observed))
            return failStartLocked(VpnAdapterError::ObservationFailure);
        windowsManagedAwgDiagnosticReset();
        bool permitsReady = false;
        if (request.agentOwnsPayload) {
            const auto payload = payloadConfiguration(request);
            if (!config_.networkPolicy->registerAgentManagedEndpoint(startup->interfaceLuid, wireGuard.peer.endpoint)) {
                windowsManagedAwgDiagnosticFailure(WindowsManagedAwgDiagnosticStep::EndpointRegister);
                recordManagedAwgStartFailure(22U, 1U, record.phase);
                return failStartLocked(VpnAdapterError::NetworkGuardFailure);
            }
            windowsManagedAwgDiagnosticReset();
            if (standby) {
                permitsReady = config_.networkPolicy->prepareOwnedStandby(startup->interfaceLuid, payload, config_.excludedAdapterGuids);
                if (!permitsReady) windowsManagedAwgDiagnosticFailure(WindowsManagedAwgDiagnosticStep::PayloadStandbyPrepare);
            } else {
                permitsReady = config_.networkPolicy->prepare(startup->interfaceLuid, payload);
                if (!permitsReady) windowsManagedAwgDiagnosticFailure(WindowsManagedAwgDiagnosticStep::PayloadPrepare);
                if (permitsReady) {
                    windowsManagedAwgDiagnosticReset();
                    permitsReady = config_.networkPolicy->commit(startup->interfaceLuid, payload);
                    if (!permitsReady) windowsManagedAwgDiagnosticFailure(WindowsManagedAwgDiagnosticStep::PayloadCommit);
                }
            }
            if (permitsReady) {
                // IP Helper and DNS publication may trail the completed route
                // writes briefly. Retry the complete exact proof, never accept
                // a partial one and never recreate an adapter to wait for it.
                bool retryable = true;
                const auto observePreparedPayload = [&] {
                    // A prior failed read may recover. Preserve the decisive
                    // attempt only; rollback/cleanup cannot replace its error.
                    windowsManagedAwgDiagnosticReset();
                    if (!startup->heldHelper || !startup->heldHelper->alive()) {
                        windowsManagedAwgDiagnosticFailure(WindowsManagedAwgDiagnosticStep::PayloadHelperAlive);
                        retryable = false;
                        return false;
                    }
                    if (!endpoint_->observe()) {
                        windowsManagedAwgDiagnosticFailure(WindowsManagedAwgDiagnosticStep::PayloadEndpointObserve);
                        retryable = false;
                        return false;
                    }
                    const auto payloadPlan = committedObservationPlan(*config_.networkPolicy, startup->interfaceLuid);
                    if (!payloadPlan) {
                        windowsManagedAwgDiagnosticFailure(WindowsManagedAwgDiagnosticStep::PayloadPlan);
                        retryable = false;
                        return false;
                    }
                    const auto payloadProof = network_->observe(*guid, startup->interfaceLuid, *payloadPlan);
                    if (!payloadProof.exact) windowsManagedAwgDiagnosticFailure(WindowsManagedAwgDiagnosticStep::PayloadNetworkProof);
                    if (!payloadProof.exact) return false;
                    if (!config_.networkPolicy->observeCurrent(startup->interfaceLuid)) {
                        windowsManagedAwgDiagnosticFailure(WindowsManagedAwgDiagnosticStep::PayloadPolicyObserve);
                        return false;
                    }
                    windowsManagedAwgDiagnosticReset();
                    observed = observation(request, *startup, payloadProof, native, !standby, &*payloadPlan);
                    return true;
                };
                permitsReady = false;
                for (unsigned attempt = 0U; attempt < 4U && !permitsReady && retryable; ++attempt) {
                    if (attempt != 0U) std::this_thread::sleep_for(std::chrono::milliseconds{250});
                    permitsReady = observePreparedPayload();
                }
                if (!permitsReady && retryable && standby && config_.networkPolicy->retireStandbyProbePayload(
                        startup->interfaceLuid, payload, config_.excludedAdapterGuids))
                    permitsReady = observePreparedPayload();
            }
        } else {
            permitsReady = guard_->installAgentManagedTunnel(startup->interfaceLuid, wireGuard.peer.endpoint);
            if (!permitsReady) windowsManagedAwgDiagnosticFailure(WindowsManagedAwgDiagnosticStep::TunnelInstall);
            if (permitsReady) {
                permitsReady = guard_->observeAgentManagedTunnel(startup->interfaceLuid, wireGuard.peer.endpoint);
                if (!permitsReady) windowsManagedAwgDiagnosticFailure(WindowsManagedAwgDiagnosticStep::TunnelObserve);
            }
        }
        const std::uint64_t permitFailure = !endpoint_->observe() ? 1U : !permitsReady ? 2U
            : !transitionLocked(record, AgentManagedAwgJournalPhase::TunnelPermitsCommitted, observed, receipt(request, observed)) ? 4U : 0U;
        if (permitFailure != 0U) {
            windowsManagedAwgDiagnosticFailure(permitFailure == 1U ? WindowsManagedAwgDiagnosticStep::FinalEndpointObserve
                : permitFailure == 4U ? WindowsManagedAwgDiagnosticStep::TunnelJournal
                : WindowsManagedAwgDiagnosticStep::PayloadPolicyObserve);
            recordManagedAwgStartFailure(23U, permitFailure | (request.agentOwnsPayload ? 16U : 0U), record.phase);
            return failStartLocked(VpnAdapterError::NetworkGuardFailure);
        }
        return {.handle = active_};
    } catch (...) { return failStartLocked(VpnAdapterError::AdapterCreationFailure); }
}
VpnInstanceResult WindowsAgentManagedAwgRuntime::failStartLocked(const VpnAdapterError reason) noexcept
{
    failedStartDebt_ = !cleanupLocked().succeeded();
    return {.error = failedStartDebt_ ? VpnAdapterError::CleanupFailure : reason};
}
bool WindowsAgentManagedAwgRuntime::failedStartSettled() noexcept
{
    try {
        std::scoped_lock lock(mutex_);
        if (!failedStartDebt_) return true;
        // The caller holds the session. Finish the cleanup only when the
        // helper and its adapter are already gone, so that nothing waits here.
        const WindowsManagedAwgDiagnosticScope diagnosticScope;
        const auto guid = windowsAmneziaWireGuardAdapterGuid(inner_->serviceName());
        if (!guid || !inner_->helperIdle() || !managedAwgAdapterAbsent(*network_, *guid) ||
            !cleanupLocked().succeeded()) return false;
        failedStartDebt_ = false;
        return true;
    } catch (...) { return false; }
}
VpnAdapterResult WindowsAgentManagedAwgRuntime::cleanupLocked() noexcept
{
    try {
        auto state = journal_->load();
        if (state.error == WindowsManagedAwgStoreError::NotFound) {
            if (inner_->cleanupDebtPresent() && !guard_->armAndObserveGlobalGuard()) return {.error = VpnAdapterError::NetworkGuardFailure};
            if (!inner_->recover().succeeded()) return {.error = VpnAdapterError::CleanupFailure};
            journalProcess_.reset();
            const auto guid = windowsAmneziaWireGuardAdapterGuid(inner_->serviceName());
            if (!guid) return {.error = VpnAdapterError::CleanupFailure};
            const ManagedAwgCleanupBudget budget;
            if (!budget.run(2U, AgentManagedAwgJournalPhase::Empty, [&] {
                return managedAwgAdapterAbsent(*network_, *guid);
            }) || !budget.run(5U, AgentManagedAwgJournalPhase::Empty, [&] { return endpoint_->remove(); }))
                return {.error = VpnAdapterError::CleanupFailure};
            active_ = InvalidVpnInstanceHandle; return {};
        }
        if (!state.loaded()) {
            (void)guard_->armAndObserveGlobalGuard();
            return {.error = VpnAdapterError::CleanupFailure};
        }
        if (!agentManagedAwgReleaseBlocked(*state.record) && !state.interruptedWrite) {
            // Even completed metadata does not authorize a running leftover helper.
            if (inner_->cleanupDebtPresent() && !guard_->armAndObserveGlobalGuard()) return {.error = VpnAdapterError::NetworkGuardFailure};
            const auto stopped = inner_->recover();
            const auto luid = state.record->observation ? state.record->observation->network.interfaceLuid : 0U;
            if (!stopped.succeeded()) return {.error = VpnAdapterError::CleanupFailure};
            journalProcess_.reset();
            const ManagedAwgCleanupBudget budget;
            if (!budget.run(2U, state.record->phase, [&] {
                return managedAwgAdapterAbsent(*network_, state.record->request.expectedAdapterGuidNative);
            }) || !budget.run(4U, state.record->phase, [&] {
                return !config_.networkPolicy || !luid || config_.networkPolicy->release(luid);
            }) || !budget.run(5U, state.record->phase, [&] { return endpoint_->remove(); }))
                return {.error = VpnAdapterError::CleanupFailure};
            active_ = InvalidVpnInstanceHandle; return {};
        }
        if (!guard_->armAndObserveGlobalGuard()) return {.error = VpnAdapterError::NetworkGuardFailure};
        auto record = *state.record;
        if ((record.phase < AgentManagedAwgJournalPhase::StopRequested || record.phase == AgentManagedAwgJournalPhase::ProtectedTerminal) &&
            !transitionLocked(record, AgentManagedAwgJournalPhase::StopRequested)) return {.error = VpnAdapterError::CleanupFailure};
        const auto startup = active_ == InvalidVpnInstanceHandle ? std::nullopt : inner_->startupObservation(active_);
        const auto luid = record.observation ? record.observation->network.interfaceLuid : startup ? startup->interfaceLuid : 0U;
        if (config_.networkPolicy && luid &&
            !config_.networkPolicy->registerAgentManagedRecoveryEndpoint(luid, payloadConfiguration(record.request),
                record.networkReceipt.has_value(), record.request.expectedAdapterGuidNative)) return {.error = VpnAdapterError::CleanupFailure};
        std::string preservedRoute = record.observation && record.observation->errorCode.starts_with(LegacyUnownedRoutePrefix)
            ? record.observation->errorCode : std::string{};
        if (config_.networkPolicy && luid) {
            const auto unowned = config_.networkPolicy->unownedLegacyManagedRoute(luid);
            if (unowned) {
                if (!record.observation) return {.error = VpnAdapterError::CleanupFailure};
                preservedRoute = std::string(LegacyUnownedRoutePrefix) + std::to_string(unowned->interfaceLuid) + ":" +
                    std::to_string(static_cast<unsigned>(unowned->destination.family)) + ":" + hex(unowned->destination.bytes) + ":" +
                    hex(unowned->source.bytes) + ":" + hex(unowned->nextHop.bytes) + ":" + std::to_string(unowned->metric);
            }
        }
        // A crash between CreateIpForwardEntry2 and its durable Created
        // receipt cannot authorize route deletion. Still stop our exact
        // helper: adapter absence is the proof that retires Pending intents.
        const bool payloadRolledBack = [&] {
            WindowsManagedAwgDiagnosticScope diagnosticScope;
            const bool clean = !config_.networkPolicy || !luid || config_.networkPolicy->rollback(luid);
            if (!clean) {
                const auto detail = windowsManagedAwgDiagnosticDetail();
                diagnostics::record(diagnostics::Event::CleanupResult, {
                    {diagnostics::Field::Protocol, static_cast<std::uint64_t>(ProtocolEngineKind::AmneziaWireGuard) + 1U},
                    {diagnostics::Field::Operation, 129U},
                    {diagnostics::Field::ProbeStage, 0U},
                    {diagnostics::Field::WalPhase, static_cast<std::uint64_t>(record.phase)},
                    {diagnostics::Field::NativeSubstep, static_cast<std::uint64_t>(detail.step)},
                    {diagnostics::Field::SystemError, detail.status},
                    {diagnostics::Field::Success, false},
                });
            }
            return clean;
        }();
        if (!inner_->recover().succeeded()) return {.error = VpnAdapterError::CleanupFailure};
        // SCM/process exit, interface removal and IP Helper/WFP readback are
        // independently observed. A transient failure after our helper stopped
        // used to retain its permits until a second user Stop. Keep the guard
        // and exact journal authority throughout one shared, bounded retry
        // budget; a failed observation never becomes absence or ownership.
        const ManagedAwgCleanupBudget budget;
        const auto retryCleanup = [&](const std::uint64_t stage, auto&& effect) {
            return budget.run(stage, record.phase, effect);
        };
        if (!retryCleanup(1U, [&] {
            return !(startup && startup->heldHelper && startup->heldHelper->alive()) &&
                (!record.observation || network_->helperProcessExited(record.observation->helperPid,
                    record.observation->helperProcessCreationTime));
        })) return {.error = VpnAdapterError::CleanupFailure};
        journalProcess_.reset();
        if (record.phase == AgentManagedAwgJournalPhase::StopRequested) {
            auto observed = record.observation;
            if (!preservedRoute.empty() && observed) {
                observed->errorCode = preservedRoute;
                observed->observationDigest = digestAgentManagedAwgNativeObservation(*observed);
            }
            if (!transitionLocked(record, AgentManagedAwgJournalPhase::HelperStopped, observed))
                return {.error = VpnAdapterError::CleanupFailure};
        }
        // The dynamic endpoint exemption is bound to this exact helper. Once
        // its exit and owned payload rollback are proved, it has no remaining
        // lifetime to protect. PnP/IP Helper may still report the retired
        // adapter (or an unknown observation); that independent debt must not
        // leave an unneeded WFP permit behind on the first owner Stop.
        // Keep the phase, adapter/policy debt and machine guard until their
        // separate proofs succeed; failed payload rollback keeps the old order.
        const bool endpointRemoved = config_.networkPolicy && luid && payloadRolledBack;
        if (endpointRemoved && !retryCleanup(5U, [&] { return endpoint_->remove(); }))
            return {.error = VpnAdapterError::CleanupFailure};
        if (!retryCleanup(2U, [&] {
            return managedAwgAdapterAbsent(*network_, record.request.expectedAdapterGuidNative);
        })) return {.error = VpnAdapterError::CleanupFailure};
        if (!payloadRolledBack && config_.networkPolicy && luid &&
            !retryCleanup(3U, [&] { return config_.networkPolicy->rollback(luid); }))
            return {.error = VpnAdapterError::CleanupFailure};
        if (!preservedRoute.empty()) {
            // The tuple remains durable evidence, not deletion authority on a
            // foreign interface. Our exact helper and adapter are gone, so this
            // historical row cannot keep a new AWG generation blocked forever.
            diagnostics::record(diagnostics::Event::CleanupResult, {
                {diagnostics::Field::Operation, 125U},
                {diagnostics::Field::Success, true},
            });
        }
        if (record.phase == AgentManagedAwgJournalPhase::HelperStopped &&
            !transitionLocked(record, AgentManagedAwgJournalPhase::NetworkCleanupProved)) return {.error = VpnAdapterError::CleanupFailure};
        if (!retryCleanup(4U, [&] {
            return config_.networkPolicy ? !luid || config_.networkPolicy->release(luid) :
                !record.observation || guard_->remove(record.observation->network.interfaceLuid);
        }) || (!endpointRemoved && !retryCleanup(5U, [&] { return endpoint_->remove(); })))
            return {.error = VpnAdapterError::CleanupFailure};
        if (record.networkReceipt) {
            record.networkReceipt->cleanupReceiptDigest = digest(nlohmann::json::array({"managed-awg-cleanup-v1",
                record.request.operationId, record.request.generation, "helper-exited", "adapter-absent", "permits-removed"}).dump());
        }
        if (record.phase == AgentManagedAwgJournalPhase::NetworkCleanupProved &&
            !transitionLocked(record, AgentManagedAwgJournalPhase::PermitsRemoved)) return {.error = VpnAdapterError::CleanupFailure};
        if (record.phase == AgentManagedAwgJournalPhase::PermitsRemoved &&
            !transitionLocked(record, AgentManagedAwgJournalPhase::Completed)) return {.error = VpnAdapterError::CleanupFailure};
        diagnostics::record(diagnostics::Event::CleanupResult, {
            {diagnostics::Field::Protocol, static_cast<std::uint64_t>(ProtocolEngineKind::AmneziaWireGuard) + 1U},
            {diagnostics::Field::Operation, 129U},
            {diagnostics::Field::ProbeStage, 6U},
            {diagnostics::Field::WalPhase, static_cast<std::uint64_t>(record.phase)},
            {diagnostics::Field::Success, true},
        });
        active_ = InvalidVpnInstanceHandle; payloadTransitionDebt_ = false; return {};
    } catch (...) { return {.error = VpnAdapterError::CleanupFailure}; }
}
VpnAdapterResult WindowsAgentManagedAwgRuntime::stop(const VpnInstanceHandle handle) noexcept
{
    std::scoped_lock lock(mutex_); return active_ != InvalidVpnInstanceHandle && active_ != handle ? VpnAdapterResult{} : cleanupLocked();
}
VpnAdapterResult WindowsAgentManagedAwgRuntime::stopAll() noexcept { std::scoped_lock lock(mutex_); return cleanupLocked(); }
VpnAdapterResult WindowsAgentManagedAwgRuntime::recover() noexcept { return stopAll(); }
std::vector<VpnInstanceDescriptor> WindowsAgentManagedAwgRuntime::instances() const
{
    std::scoped_lock lock(mutex_); return active_ == InvalidVpnInstanceHandle ? std::vector<VpnInstanceDescriptor>{} : inner_->instances();
}
std::optional<std::string> WindowsAgentManagedAwgRuntime::candidateId(VpnInstanceHandle handle) const noexcept
{
    std::scoped_lock lock(mutex_); return active_ == handle && handle != InvalidVpnInstanceHandle ? inner_->candidateId(handle) : std::nullopt;
}
std::optional<std::uint64_t> WindowsAgentManagedAwgRuntime::interfaceLuid(VpnInstanceHandle handle) const noexcept
{
    std::scoped_lock lock(mutex_); return active_ == handle && handle != InvalidVpnInstanceHandle ? inner_->interfaceLuid(handle) : std::nullopt;
}
VpnAdapterHealth WindowsAgentManagedAwgRuntime::health(const VpnInstanceHandle handle) noexcept
{
    std::scoped_lock lock(mutex_);
    try {
        if (handle != active_ || handle == InvalidVpnInstanceHandle || payloadTransitionDebt_) return {.hardFailure = true};
        auto state = journal_->load();
        if (!state.loaded() || state.interruptedWrite || !state.record->observation ||
            (state.record->phase != AgentManagedAwgJournalPhase::TunnelPermitsCommitted &&
             state.record->phase != AgentManagedAwgJournalPhase::PublishedOnline)) return {.hardFailure = true};
        auto record = *state.record; const auto& request = record.request;
        const auto startup = inner_->startupObservation(handle);
        const bool payloadActive = !request.agentOwnsPayload || payloadRole_ == WindowsWireGuardNetworkPlanRole::Active;
        const auto payloadPlan = config_.networkPolicy
            ? committedObservationPlan(*config_.networkPolicy, record.observation->network.interfaceLuid)
            : std::optional{plan(request, payloadActive)};
        if (!payloadPlan) return {.hardFailure = true};
        const auto observedNetwork = network_->observe(request.expectedAdapterGuidNative, record.observation->network.interfaceLuid, *payloadPlan);
        const auto appId = endpoint_->applicationIdDigest();
        if (!startup || !startup->heldHelper || !startup->heldHelper->alive() || !observedNetwork.exact || !endpoint_->observe() ||
            !appId || !sha256Equals(*appId, request.helperAppIdDigest) ||
            (config_.networkPolicy ? !config_.networkPolicy->observeCurrent(record.observation->network.interfaceLuid) :
                !guard_->observeAgentManagedTunnel(record.observation->network.interfaceLuid, request.candidateEndpoint.endpoint))) return {.hardFailure = true};
        auto value = inner_->health(handle);
        if (value.hardFailure || !value.engineHealthy) return {.hardFailure = true};
        if (value.nativeAuthenticated && value.rxObserved &&
            (!traffic::hasUsableTrafficCounterIdentity(value.counterIdentity) ||
             value.counterIdentity.provenance != traffic::TrafficCounterProvenance::AmneziaWireGuardPeer ||
             (traffic::hasUsableTrafficCounterIdentity(startup->counterIdentity) && value.counterIdentity != startup->counterIdentity)))
            return {.hardFailure = true};
        if (payloadActive && record.phase == AgentManagedAwgJournalPhase::TunnelPermitsCommitted && value.nativeAuthenticated && value.rxObserved) {
            auto observed = observation(request, *startup, observedNetwork, value, payloadActive, &*payloadPlan);
            auto permits = receipt(request, observed);
            if (validateAgentManagedAwgNetworkReceipt(permits, request, observed) != AgentManagedAwgValidationError::None ||
                !transitionLocked(record, AgentManagedAwgJournalPhase::PublishedOnline, observed, permits)) return {.hardFailure = true};
        }
        return value;
    } catch (...) { return {.hardFailure = true}; }
}
VpnAdapterResult WindowsAgentManagedAwgRuntime::promoteStandby(const VpnInstanceHandle handle) noexcept
{
    // The native peer handshake is mandatory before any payload is installed.
    if (!vpnAdapterReady(health(handle))) return {.error = VpnAdapterError::ObservationFailure};
    return changePayload(handle, true, false);
}
VpnAdapterResult WindowsAgentManagedAwgRuntime::suspendActive(const VpnInstanceHandle handle) noexcept
{
    return changePayload(handle, false, true);
}
VpnAdapterResult WindowsAgentManagedAwgRuntime::resumeActive(const VpnInstanceHandle handle) noexcept
{
    return changePayload(handle, false, false);
}
VpnAdapterResult WindowsAgentManagedAwgRuntime::changePayload(const VpnInstanceHandle handle,
    const bool promote, const bool suspend) noexcept
{
    std::scoped_lock lock(mutex_);
    try {
        if (!config_.networkPolicy || handle == InvalidVpnInstanceHandle || handle != active_) return {.error = VpnAdapterError::BackendUnavailable};
        if (!suspend && !config_.networkPolicy->nativePayloadPolicySupported())
            return {.error = VpnAdapterError::BackendUnavailable};
        if ((promote && payloadRole_ != WindowsWireGuardNetworkPlanRole::Standby) ||
            (suspend && payloadRole_ != WindowsWireGuardNetworkPlanRole::Active) ||
            (!promote && !suspend && payloadRole_ != WindowsWireGuardNetworkPlanRole::SuspendedActive && !payloadTransitionDebt_))
            return {.error = VpnAdapterError::AdapterStateFailure};
        const auto state = journal_->load();
        if (!state.loaded() || state.interruptedWrite || !state.record->observation ||
            (state.record->phase != AgentManagedAwgJournalPhase::TunnelPermitsCommitted && state.record->phase != AgentManagedAwgJournalPhase::PublishedOnline))
            return {.error = VpnAdapterError::CleanupFailure};
        auto record = *state.record;
        const auto& request = record.request;
        const auto startup = inner_->startupObservation(handle);
        const auto native = inner_->health(handle);
        // A dead helper cannot be retained for rollback. Positively clean its
        // exact slot so a healthy reserve can still promote; a later resume
        // correctly fails and keeps a failed promotion protected.
        if (suspend && startup && (!startup->heldHelper || !startup->heldHelper->alive() || native.hardFailure || !native.engineHealthy))
            return cleanupLocked();
        if (!startup || !startup->heldHelper || !startup->heldHelper->alive() || native.hardFailure || !native.engineHealthy ||
            (promote && !vpnAdapterReady(native)) || !endpoint_->observe()) return {.error = VpnAdapterError::ObservationFailure};
        const auto configuration = payloadConfiguration(request);
        payloadTransitionDebt_ = true;
        const bool changed = suspend ? config_.networkPolicy->suspendActive(startup->interfaceLuid) :
            promote ? config_.networkPolicy->promoteStandby(startup->interfaceLuid, configuration) :
                config_.networkPolicy->resumeActive(startup->interfaceLuid, configuration);
        if (!changed) return {.error = VpnAdapterError::NetworkCommitFailure};
        const auto payloadPlan = committedObservationPlan(*config_.networkPolicy, startup->interfaceLuid);
        if (!payloadPlan) return {.error = VpnAdapterError::ObservationFailure};
        const auto proof = network_->observe(request.expectedAdapterGuidNative, startup->interfaceLuid, *payloadPlan);
        if (!proof.exact || !config_.networkPolicy->observeCurrent(startup->interfaceLuid)) return {.error = VpnAdapterError::ObservationFailure};
        auto observed = observation(request, *startup, proof, native, !suspend, &*payloadPlan);
        const auto next = !suspend && vpnAdapterReady(native) ? AgentManagedAwgJournalPhase::PublishedOnline : record.phase;
        if (!transitionLocked(record, next, observed, receipt(request, observed))) return {.error = VpnAdapterError::ConfigurationFailure};
        payloadRole_ = suspend ? WindowsWireGuardNetworkPlanRole::SuspendedActive : WindowsWireGuardNetworkPlanRole::Active;
        payloadTransitionDebt_ = false;
        return {};
    } catch (...) { return {.error = VpnAdapterError::NetworkCommitFailure}; }
}
bool WindowsAgentManagedAwgRuntime::debtClean() noexcept
{
    std::scoped_lock lock(mutex_);
    const auto state = journal_->load();
    return active_ == InvalidVpnInstanceHandle && (state.error == WindowsManagedAwgStoreError::NotFound ||
        (state.loaded() && !state.interruptedWrite && !agentManagedAwgReleaseBlocked(*state.record))) && !inner_->cleanupDebtPresent();
}
bool WindowsAgentManagedAwgRuntime::recoveryDebtIsolatedToUnownedLegacyRoutes() noexcept
{
    try {
        const std::scoped_lock lock(mutex_);
        const auto state = journal_->load();
        if (active_ != InvalidVpnInstanceHandle || !state.loaded() || state.interruptedWrite ||
            state.record->phase != AgentManagedAwgJournalPhase::ProtectedTerminal || !state.record->observation ||
            !state.record->observation->errorCode.starts_with(LegacyUnownedRoutePrefix) || inner_->cleanupDebtPresent()) return false;
        const auto exists = network_->adapterExists(state.record->request.expectedAdapterGuidNative);
        if (!exists || *exists || !config_.networkPolicy || !config_.networkPolicy->journalHealthy()) return false;
        const auto pending = config_.networkPolicy->pendingInterfaceLuids();
        return std::ranges::find(pending, state.record->observation->network.interfaceLuid) == pending.end();
    } catch (...) { return false; }
}
WindowsAgentManagedAwgRuntimePool::WindowsAgentManagedAwgRuntimePool(
    std::shared_ptr<WindowsAgentManagedAwgRuntime> primary, std::shared_ptr<WindowsAgentManagedAwgRuntime> reserve)
    : slots_{{{std::move(primary)}, {std::move(reserve)}}}
{
    const auto& first = slots_[0].runtime;
    const auto& second = slots_[1].runtime;
    if (!first || !second || first == second || first->serviceName() != WindowsAmneziaWireGuardServiceName ||
        second->serviceName() != WindowsAmneziaWireGuardReserveServiceName ||
        first->stateDirectory().lexically_normal() == second->stateDirectory().lexically_normal() ||
        !first->payloadPolicy() || first->payloadPolicy() != second->payloadPolicy() || first->globalGuard() != second->globalGuard() ||
        first->endpointPermit() == second->endpointPermit())
        throw std::invalid_argument("AWG reserve requires two isolated fixed helpers and one payload/global guard owner");
}
bool WindowsAgentManagedAwgRuntimePool::agentManagedAvailable() const noexcept
{
    return slots_[0].runtime->agentManagedAvailable() && slots_[1].runtime->agentManagedAvailable();
}
bool WindowsAgentManagedAwgRuntimePool::supportsStandby() const noexcept
{
    return slots_[0].runtime->supportsStandby() && slots_[1].runtime->supportsStandby();
}
VpnAdapterCapabilitySnapshot WindowsAgentManagedAwgRuntimePool::capabilitySnapshot() const noexcept
{
    const auto primary = slots_[0].runtime->capabilitySnapshot();
    const auto reserve = slots_[1].runtime->capabilitySnapshot();
    const bool standby = primary.supportsStandby && reserve.supportsStandby;
    return {.capacity = standby ? 2U : 1U,
        .credentialAdmissionAvailable = primary.credentialAdmissionAvailable && reserve.credentialAdmissionAvailable,
        .supportsStandby = standby, .supportsActiveHandover = standby};
}
VpnInstanceResult WindowsAgentManagedAwgRuntimePool::start(std::string_view, profile::SecretBytes)
{
    return {.error = VpnAdapterError::BackendUnavailable};
}
VpnInstanceResult WindowsAgentManagedAwgRuntimePool::startManaged(const AgentProfileCandidate& candidate,
    const WireGuardConfiguration& configuration, profile::SecretBytes quick)
{
    return startInternal(candidate, configuration, std::move(quick), false);
}
VpnInstanceResult WindowsAgentManagedAwgRuntimePool::startManagedStandby(const AgentProfileCandidate& candidate,
    const WireGuardConfiguration& configuration, profile::SecretBytes quick)
{
    return startInternal(candidate, configuration, std::move(quick), true);
}
VpnInstanceResult WindowsAgentManagedAwgRuntimePool::startInternal(const AgentProfileCandidate& candidate,
    const WireGuardConfiguration& configuration, profile::SecretBytes quick, const bool standby)
{
    std::scoped_lock lock(mutex_);
    if (!supportsStandby()) return {.error = VpnAdapterError::BackendUnavailable};
    if (!standby && std::any_of(slots_.begin(), slots_.end(), [](const auto& slot) { return slot.handle != 0U; }))
        return {.error = VpnAdapterError::AlreadyActive};
    // A WG-active mixed pair uses the fixed reserve helper first.
    Slot* selected = nullptr;
    for (std::size_t n = 0U; n < slots_.size(); ++n) {
        auto& slot = slots_[standby ? slots_.size() - n - 1U : n];
        if (slot.handle == 0U) { selected = &slot; break; }
    }
    if (!selected) return {.error = VpnAdapterError::AlreadyActive};
    auto result = standby ? selected->runtime->startManagedStandby(candidate, configuration, std::move(quick)) :
        selected->runtime->startManaged(candidate, configuration, std::move(quick));
    if (!result.created()) return result;
    do { selected->handle = nextHandle_++; } while (selected->handle == 0U ||
        std::any_of(slots_.begin(), slots_.end(), [&](const auto& slot) { return &slot != selected && slot.handle == selected->handle; }));
    selected->innerHandle = result.handle;
    return {.handle = selected->handle};
}
WindowsAgentManagedAwgRuntimePool::Slot* WindowsAgentManagedAwgRuntimePool::find(const VpnInstanceHandle handle) noexcept
{
    if (handle == 0U) return nullptr;
    const auto value = std::find_if(slots_.begin(), slots_.end(), [handle](const auto& slot) { return slot.handle == handle; });
    return value == slots_.end() ? nullptr : &*value;
}
const WindowsAgentManagedAwgRuntimePool::Slot* WindowsAgentManagedAwgRuntimePool::find(const VpnInstanceHandle handle) const noexcept
{
    if (handle == 0U) return nullptr;
    const auto value = std::find_if(slots_.begin(), slots_.end(), [handle](const auto& slot) { return slot.handle == handle; });
    return value == slots_.end() ? nullptr : &*value;
}
VpnAdapterResult WindowsAgentManagedAwgRuntimePool::promoteStandby(const VpnInstanceHandle handle) noexcept
{
    std::scoped_lock lock(mutex_); auto* slot = find(handle);
    return slot ? slot->runtime->promoteStandby(slot->innerHandle) : VpnAdapterResult{.error = VpnAdapterError::AdapterStateFailure};
}
VpnAdapterResult WindowsAgentManagedAwgRuntimePool::suspendActive(const VpnInstanceHandle handle) noexcept
{
    std::scoped_lock lock(mutex_); auto* slot = find(handle);
    return slot ? slot->runtime->suspendActive(slot->innerHandle) : VpnAdapterResult{.error = VpnAdapterError::AdapterStateFailure};
}
VpnAdapterResult WindowsAgentManagedAwgRuntimePool::resumeActive(const VpnInstanceHandle handle) noexcept
{
    std::scoped_lock lock(mutex_); auto* slot = find(handle);
    return slot ? slot->runtime->resumeActive(slot->innerHandle) : VpnAdapterResult{.error = VpnAdapterError::AdapterStateFailure};
}
VpnAdapterResult WindowsAgentManagedAwgRuntimePool::stop(const VpnInstanceHandle handle) noexcept
{
    std::scoped_lock lock(mutex_); auto* slot = find(handle);
    if (!slot) return {};
    const auto result = slot->runtime->stop(slot->innerHandle);
    if (result.succeeded()) { slot->handle = 0U; slot->innerHandle = 0U; }
    return result;
}
VpnAdapterResult WindowsAgentManagedAwgRuntimePool::stopAll() noexcept
{
    std::scoped_lock lock(mutex_); VpnAdapterResult result;
    for (auto& slot : slots_) {
        const auto stopped = slot.runtime->stopAll();
        if (stopped.succeeded()) { slot.handle = 0U; slot.innerHandle = 0U; }
        else result = stopped;
    }
    return result;
}
VpnAdapterResult WindowsAgentManagedAwgRuntimePool::recover() noexcept { return stopAll(); }
void WindowsAgentManagedAwgRuntimePool::resetConnectCancellation() noexcept
{
    for (const auto& slot : slots_) slot.runtime->resetConnectCancellation();
}
void WindowsAgentManagedAwgRuntimePool::requestConnectCancellation() noexcept
{
    for (const auto& slot : slots_) slot.runtime->requestConnectCancellation();
}
std::vector<VpnInstanceDescriptor> WindowsAgentManagedAwgRuntimePool::instances() const
{
    std::scoped_lock lock(mutex_); std::vector<VpnInstanceDescriptor> result;
    for (const auto& slot : slots_) if (slot.handle != 0U) {
        const auto candidate = slot.runtime->candidateId(slot.innerHandle);
        const auto luid = slot.runtime->interfaceLuid(slot.innerHandle);
        if (candidate && luid) result.push_back({slot.handle, *candidate, *luid});
    }
    return result;
}
std::optional<std::string> WindowsAgentManagedAwgRuntimePool::candidateId(const VpnInstanceHandle handle) const noexcept
{
    std::scoped_lock lock(mutex_); const auto* slot = find(handle);
    return slot ? slot->runtime->candidateId(slot->innerHandle) : std::nullopt;
}
std::optional<std::uint64_t> WindowsAgentManagedAwgRuntimePool::interfaceLuid(const VpnInstanceHandle handle) const noexcept
{
    std::scoped_lock lock(mutex_); const auto* slot = find(handle);
    return slot ? slot->runtime->interfaceLuid(slot->innerHandle) : std::nullopt;
}
VpnAdapterHealth WindowsAgentManagedAwgRuntimePool::health(const VpnInstanceHandle handle) noexcept
{
    std::scoped_lock lock(mutex_); auto* slot = find(handle);
    return slot ? slot->runtime->health(slot->innerHandle) : VpnAdapterHealth{.hardFailure = true};
}
bool WindowsAgentManagedAwgRuntimePool::debtClean() noexcept
{
    std::scoped_lock lock(mutex_);
    const bool primary = slots_[0].runtime->debtClean();
    const bool reserve = slots_[1].runtime->debtClean();
    return primary && reserve;
}
bool WindowsAgentManagedAwgRuntimePool::failedStartSettled() noexcept
{
    std::scoped_lock lock(mutex_);
    return std::all_of(slots_.begin(), slots_.end(), [](const auto& slot) { return slot.runtime->failedStartSettled(); });
}
bool WindowsAgentManagedAwgRuntimePool::recoveryDebtIsolatedToUnownedLegacyRoutes() noexcept
{
    const std::scoped_lock lock(mutex_);
    bool isolated = false;
    for (const auto& slot : slots_) {
        if (slot.runtime->debtClean()) continue;
        if (!slot.runtime->recoveryDebtIsolatedToUnownedLegacyRoutes()) return false;
        isolated = true;
    }
    return isolated;
}
bool windowsManagedAwgDebtClean(const std::filesystem::path& identity) noexcept
{
    const auto state = WindowsManagedAwgPhaseStore::readOnlySnapshot(identity);
    return state.error == WindowsManagedAwgStoreError::NotFound ||
        (state.loaded() && !state.interruptedWrite && !agentManagedAwgReleaseBlocked(*state.record));
}
} // namespace devour::agent
#endif
