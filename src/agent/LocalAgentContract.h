#pragma once

#include "agent/EgressProofKind.h"
#include "agent/NameRulesDnsState.h"
#include "agent/TrafficJournal.h"
#include "agent/AgentEncryptionIdentity.h"
#include "agent/ConnectionDiagnosticContract.h"
#include "agent/ProtectionControl.h"
#include "profile/ProfileManifest.h"
#include "profile/SecretBytes.h"
#include "traffic/TrafficCounterIdentity.h"

#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace devour::agent {

struct OpenVpnLanConnectRequest;
struct OpenVpnLanStatus;

inline constexpr std::uint32_t LocalAgentProtocolVersion = 6U;
inline constexpr std::size_t MaximumAgentCandidates = 40U;
inline constexpr std::size_t MaximumEnvelopeBytes = 196608U;
inline constexpr std::size_t MaximumExitRegionBytes = 32U;
inline constexpr std::uint32_t MinimumConnectGraceSeconds = 5U;
inline constexpr std::uint32_t MaximumConnectGraceSeconds = 120U;
inline constexpr std::uint32_t DefaultConnectGraceSeconds = 30U;
inline constexpr std::size_t MaximumAgentRequestBytes =
    5U * 1024U * 1024U;
inline constexpr std::uint32_t LocalAgentStandbyKeepaliveSeconds = 25U;
inline constexpr std::uint32_t LocalAgentStandbyFreshHandshakeSeconds = 150U;

enum class LocalAgentError {
    None,
    Unavailable,
    ProtocolVersionMismatch,
    AuthenticationRequired,
    InvalidRequest,
    CapabilityUnavailable,
    Rejected,
    ProfileExpired,
    ClockUntrusted,
    ProfileNotYetValid,
    // Read-only pre-intent admission: retained same-principal split policy
    // requires one explicit Off update before an otherwise unchanged Connect.
    SplitPolicyRecoveryRequired,
    // Windows WireGuard routes cannot select a transport protocol.
    RoutingRuleNetworkUnsupported,
    ApplicationSplitAmneziaWireGuardUnsupported,
    RoutingRulesApplyFailed,
    RoutingRulesRollbackFailed,
};

inline constexpr std::size_t MaximumAgentUnavailableReasonBytes = 32U;
struct LocalAgentUnavailableProtocol {
    std::string protocol;
    // Fixed nonsecret classification; never registry text, paths or commands.
    std::string reasonCode;
    [[nodiscard]] bool operator==(const LocalAgentUnavailableProtocol&) const noexcept = default;
};

struct LocalAgentCapabilities {
    bool available{false};
    std::uint32_t protocolVersion{0};
    std::size_t maximumRequestBytes{0};
    std::vector<std::string> supportedProtocols;
    bool sessionCommandsAvailable{false};
    bool healthCommandAvailable{false};
    std::optional<std::string> profileBootId;
    std::optional<std::uint64_t> profileBootElapsedMilliseconds;
    std::vector<LocalAgentUnavailableProtocol> unavailableProtocols;
    // Client observation only; deliberately absent from the wire capability
    // payload. Preserve why IPC admission failed without trusting server text.
    LocalAgentError admissionError{LocalAgentError::None};
    // Negotiated through the optional proof capability command, never added
    // to the legacy capability payload.
    bool egressProofAvailable{false};
    // Optional capability command; absent/old agents refuse inverse policy.
    bool inverseSplitTunnelAvailable{false};
    // Separate optional negotiation; older services never grant process routing.
    bool applicationSplitTunnelAvailable{false};
    // Absent with legacy agents. A present empty list grants no protocols.
    std::optional<std::vector<std::string>> applicationSplitTunnelProtocols;
    bool liveRoutingRulesAvailable{false};
    LocalAgentError liveRoutingRulesAdmissionError{LocalAgentError::None};
    bool liveApplicationPolicyAvailable{false};
};

struct OperatorEgressProbe {
    std::string origin;
    std::string leafSha256;
    std::string spkiSha256;
    [[nodiscard]] bool operator==(const OperatorEgressProbe&) const noexcept = default;
};

[[nodiscard]] bool isValidOperatorEgressProbe(const OperatorEgressProbe&) noexcept;

// Unknown/raw diagnostic material is reduced to component_unavailable.
[[nodiscard]] std::string_view localAgentUnavailableReasonCode(std::string_view raw) noexcept;
[[nodiscard]] bool isValidLocalAgentUnavailableProtocols(const LocalAgentCapabilities&) noexcept;

enum class AgentHealthProbePolicy : std::uint8_t {
    TunnelNativeHttps204 = 0U,
    // Same probe, minus the exit-region assertion. Deployments that do not
    // run their own region-announcing HTTPS endpoints have no way to satisfy
    // TunnelNativeHttps204: without it the egress signal can never go healthy
    // and the privileged watchdog tears down every tunnel at the connect
    // grace. Every tunnel-binding check still applies -- DNS resolved on the
    // tunnel interface, the remote answered from a tunnel-resolved address,
    // the local source owned by the exact adapter LUID, the route selecting
    // that same LUID, and full TLS validation with revocation. Only the
    // "which exit answered" evidence is dropped, so this cannot detect an
    // otherwise correctly bound tunnel leaving through the wrong exit.
    TunnelNativeHttps204ConnectivityOnly = 1U,
};

[[nodiscard]] constexpr bool isKnownAgentHealthProbePolicy(
    const std::uint8_t code) noexcept
{
    return code ==
        static_cast<std::uint8_t>(
               AgentHealthProbePolicy::TunnelNativeHttps204) ||
        code ==
        static_cast<std::uint8_t>(
               AgentHealthProbePolicy::
                   TunnelNativeHttps204ConnectivityOnly);
}

[[nodiscard]] constexpr bool agentHealthProbePolicyAssertsExitRegion(
    const AgentHealthProbePolicy policy) noexcept
{
    return policy == AgentHealthProbePolicy::TunnelNativeHttps204;
}

struct AgentProfileCandidate {
    std::string id;
    std::string entryCode;
    std::string faultDomain;
    std::string protocol;
    std::uint32_t priority{0};
    profile::CandidateTransport transport{
        profile::CandidateTransport::Udp};
    AgentHealthProbePolicy probePolicy{
        AgentHealthProbePolicy::TunnelNativeHttps204};
    std::uint32_t envelopeVersion{1};
    std::string recipientKeyId;
    profile::SecretBytes encryptedConfiguration;
};

struct AgentProfileValidity {
    std::uint64_t issuedAtUnixSeconds{0U};
    std::uint64_t refreshAfterUnixSeconds{0U};
    std::uint64_t notBeforeUnixSeconds{0U};
    std::uint64_t offlineUsableUntilUnixSeconds{0U};
    std::uint64_t continueExistingUntilUnixSeconds{0U};
    std::uint64_t notAfterUnixSeconds{0U};
    std::uint64_t epoch{0U};
    std::string bootSessionId;
    std::uint64_t bootElapsedMilliseconds{0U};

    [[nodiscard]] bool operator==(
        const AgentProfileValidity&) const noexcept = default;
};

// Explicit local consent is admitted through StageLocalKeys only. The stable
// server identity binds every candidate to one user-owned/provider server.
struct LocalKeySource {
    std::string serverId;
    [[nodiscard]] bool operator==(const LocalKeySource&) const noexcept = default;
};

[[nodiscard]] bool isValidAgentProfileValidity(
    const AgentProfileValidity& validity) noexcept;

[[nodiscard]] bool isValidProfileBootSessionId(
    std::string_view bootSessionId) noexcept;

struct StageProfileRequest {
    std::uint32_t protocolVersion{LocalAgentProtocolVersion};
    std::string profileId;
    std::string deviceId;
    std::uint64_t manifestVersion{0};
    std::string expectedExitRegion;
    std::uint32_t connectGraceSeconds{
        DefaultConnectGraceSeconds};
    std::optional<AgentProfileValidity> validity;
    std::vector<AgentProfileCandidate> candidates;
    // Optional authorized API origin; no user credentials accompany the probe.
    std::optional<OperatorEgressProbe> operatorEgressProbe;
    std::optional<LocalKeySource> localKeySource;
};

[[nodiscard]] bool isValidLocalKeyStage(const StageProfileRequest&) noexcept;

struct LocalAgentResult {
    LocalAgentError error{LocalAgentError::None};
    // In-process mobile replay may retain the exact pre-upgrade candidate
    // subset of an unchanged signed version. Empty means the full request.
    // This is local response metadata; it does not extend the IPC wire.
    std::vector<std::string> effectiveStagedCandidateIds;
    // The local transport sent a live policy mutation without confirming its outcome.
    bool policyOutcomeUnknown{false};

    [[nodiscard]] bool succeeded() const noexcept
    {
        return error == LocalAgentError::None;
    }
};

// Local split tunnelling: Exclude bypasses selected IPv4 ranges; Include
// sends selected domains and IPv4/IPv6 ranges through VPN, with other traffic
// direct. Include is independent of account tier. A policy carries one mode.
enum class SplitTunnelMode : std::uint8_t {
    Off = 0,
    Exclude = 1,
    Include = 2,
};

inline constexpr std::size_t MaximumSplitTunnelPrefixes = 256U;
inline constexpr std::size_t MaximumSplitTunnelDomains = 128U;
inline constexpr std::size_t MaximumSplitTunnelDomainBytes = 253U;
inline constexpr std::size_t MaximumSplitTunnelExecutables = 100U;
inline constexpr std::size_t MaximumSplitTunnelExecutableBytes = 4096U;
inline constexpr std::size_t MaximumSplitTunnelExecutableUtf16Units = 1024U;

struct SplitTunnelPrefix {
    // Host byte order.
    std::uint32_t address{0U};
    std::uint8_t length{0U};

    [[nodiscard]] bool operator==(const SplitTunnelPrefix&) const noexcept = default;
};

struct SplitTunnelIpv6Prefix {
    // Network byte order, canonical prefix without host bits.
    std::array<std::uint8_t, 16> address{};
    std::uint8_t length{0U};
    [[nodiscard]] bool operator==(const SplitTunnelIpv6Prefix&) const noexcept = default;
};

// Device routing rules (ROADMAP 18/19, "rules mode"): an ordered, first-match
// list in the Xray routing vocabulary. Xray applies it in-process. On Windows,
// WireGuard and AmneziaWG enforce it through routes, WFP, and agent DNS.
enum class RoutingRuleAction : std::uint8_t {
    Direct = 1,
    Proxy = 2,
    Block = 3,
};

enum class RoutingRuleNetwork : std::uint8_t {
    Any = 0,
    Tcp = 1,
    Udp = 2,
};

inline constexpr std::size_t MaximumRoutingRules = 1024U;
inline constexpr std::size_t MaximumRoutingRuleMatchers = 4096U;
inline constexpr std::size_t MaximumRoutingMatchersTotal = 16384U;
inline constexpr std::size_t MaximumRoutingMatcherBytes = 260U;

struct RoutingRule {
    RoutingRuleAction action{RoutingRuleAction::Proxy};
    // Xray domain matchers: "domain:", "full:", "keyword:", "regexp:",
    // "geosite:<category>[@<attribute>]". Lowercase; no bare substrings.
    std::vector<std::string> domains;
    // Xray IP matchers: canonical IPv4/IPv6 address or CIDR, "geoip:<code>".
    std::vector<std::string> ips;
    RoutingRuleNetwork network{RoutingRuleNetwork::Any};

    [[nodiscard]] bool operator==(const RoutingRule&) const noexcept = default;
};

struct SplitTunnelPolicy {
    SplitTunnelMode mode{SplitTunnelMode::Off};
    std::vector<SplitTunnelPrefix> prefixes;
    std::vector<SplitTunnelIpv6Prefix> ipv6Prefixes;
    // Lowercase ASCII/ACE domain suffix; includes apex and all subdomains.
    std::vector<std::string> domains;
    // Canonical drive-absolute Windows exe paths, UTF-8. The selector lists
    // share one Include/Exclude meaning; an application match OR a site match
    // selects the corresponding outbound.
    SplitTunnelMode applicationsMode{SplitTunnelMode::Off};
    std::vector<std::string> executables;
    // Rules mode excludes site selectors. Windows capture can retain an
    // application-only policy so disabling rules restores those selectors.
    // `routingFinal` handles traffic no rule matched: Proxy or Direct.
    bool routingRulesEnabled{false};
    RoutingRuleAction routingFinal{RoutingRuleAction::Proxy};
    std::vector<RoutingRule> routingRules;

    [[nodiscard]] bool operator==(const SplitTunnelPolicy&) const noexcept = default;
};

[[nodiscard]] bool isValidRoutingDomainMatcher(std::string_view matcher) noexcept;
[[nodiscard]] bool isValidRoutingIpMatcher(std::string_view matcher) noexcept;
[[nodiscard]] bool isValidRoutingRules(const SplitTunnelPolicy& policy) noexcept;
// Rules mode needs a destination-routing backend on the target platform.
[[nodiscard]] bool routingRulesProtocolSupported(std::string_view protocol) noexcept;

// Canonical selectors, no duplicates or overlaps. Exclude ranges are IPv4-only;
// domain answers are steered through agent DNS and acknowledged after bypass
// publication. Application selectors are supported by Xray in both modes.
// An empty Include intentionally leaves all PC traffic direct.
[[nodiscard]] bool isValidSplitTunnelPolicy(const SplitTunnelPolicy& policy) noexcept;
// /1../32 without host bits, private LANs included; refuses only prefixes
// entirely inside this-network, loopback, link-local, multicast or reserved.
[[nodiscard]] bool isValidSplitTunnelPrefix(const SplitTunnelPrefix& prefix) noexcept;
// Public unicast only; used for addresses a site name resolves to.
[[nodiscard]] bool isPublicSplitTunnelPrefix(const SplitTunnelPrefix& prefix) noexcept;
[[nodiscard]] bool isValidSplitTunnelIpv6Prefix(const SplitTunnelIpv6Prefix& prefix) noexcept;
[[nodiscard]] bool isPublicSplitTunnelIpv6Prefix(const SplitTunnelIpv6Prefix& prefix) noexcept;
[[nodiscard]] bool isValidSplitTunnelDomain(std::string_view domain) noexcept;
[[nodiscard]] bool inverseSplitTunnelProtocolSupported(std::string_view protocol) noexcept;
[[nodiscard]] bool applicationSplitTunnelProtocolSupported(std::string_view protocol) noexcept;
[[nodiscard]] bool applicationSplitTunnelProtocolSupported(
    std::string_view protocol, bool captureExtensions) noexcept;
[[nodiscard]] bool applicationSplitTunnelProtocolAdvertised(
    const LocalAgentCapabilities& capabilities, std::string_view protocol) noexcept;
[[nodiscard]] bool isValidSplitTunnelExecutable(std::string_view path) noexcept;

struct LocalAgentSessionSelection {
    std::string profileId;
    std::string deviceId;
    std::uint64_t manifestVersion{0U};
    std::string candidateId;

    [[nodiscard]] bool operator==(
        const LocalAgentSessionSelection&) const noexcept = default;
};

inline constexpr std::size_t MaximumTunnelRouteAddresses = 8U;
inline constexpr std::size_t MaximumTunnelRouteAddressBytes = 45U;

// Privileged, current tunnel evidence only. Windows interfaceId is NET_LUID;
// Linux uses a positive native interface index. Never an underlay fallback.
struct LocalAgentTunnelRoute {
    LocalAgentSessionSelection selection;
    std::uint64_t interfaceId{0U};
    std::vector<std::string> sourceAddresses;
    std::vector<std::string> dnsServers;

    [[nodiscard]] bool operator==(const LocalAgentTunnelRoute&) const noexcept = default;
};

[[nodiscard]] bool isValidLocalAgentTunnelRoute(
    const LocalAgentTunnelRoute& route) noexcept;

struct LocalAgentTunnelRouteResult {
    std::optional<LocalAgentTunnelRoute> route;
    LocalAgentError error{LocalAgentError::None};

    [[nodiscard]] bool succeeded() const noexcept
    {
        return error == LocalAgentError::None && route.has_value();
    }
};

// Identity for a tunnel role that survived a process boundary. The generation
// is owned by the privileged session and is independent from watchdog tokens.
struct LocalAgentTunnelIdentity {
    LocalAgentSessionSelection selection;
    std::uint64_t generation{0U};
    std::uint64_t interfaceId{0U};

    [[nodiscard]] bool operator==(
        const LocalAgentTunnelIdentity&) const noexcept = default;
};

[[nodiscard]] bool isValidLocalAgentTunnelIdentity(
    const LocalAgentTunnelIdentity& identity,
    bool requireInterfaceId = false) noexcept;
[[nodiscard]] bool isCompatibleLocalAgentPromotionIdentityPair(
    const LocalAgentTunnelIdentity& active,
    const LocalAgentTunnelIdentity& reserve) noexcept;

enum class LocalAgentSessionError {
    None,
    RecoveryRequired,
    RecoveryFailure,
    ProfileUnavailable,
    ProfileNotApplied,
    SelectionMismatch,
    CandidateUnavailable,
    UnsupportedProtocol,
    DecryptionFailure,
    AdapterFailure,
    CleanupFailure,
    JournalFailure,
    HealthUnavailable,
    ConnectDeadlineExceeded,
    ProfileNotYetValid,
    ProfileExpired,
    ClockUntrusted,
};

enum class LocalAgentConnectionState {
    Disconnected = 1,
    Connected = 2,
    CleanupRequired = 3,
};

enum class LocalAgentStandbyState : std::uint8_t {
    Unavailable = 0,
    Empty = 1,
    Preparing = 2,
    Ready = 3,
    Promoting = 4,
    Dropping = 5,
    ProtectedTerminal = 6,
};

[[nodiscard]] constexpr bool isKnownLocalAgentStandbyState(
    const std::uint8_t code) noexcept
{
    return code <= static_cast<std::uint8_t>(
        LocalAgentStandbyState::ProtectedTerminal);
}

struct LocalAgentSessionResult {
    LocalAgentError error{LocalAgentError::None};
    LocalAgentSessionError sessionError{
        LocalAgentSessionError::None};
    std::string adapterErrorCode;
    LocalAgentConnectionState state{
        LocalAgentConnectionState::Disconnected};
    std::optional<LocalAgentSessionSelection> selection;

    [[nodiscard]] bool succeeded() const noexcept
    {
        return error == LocalAgentError::None &&
            sessionError == LocalAgentSessionError::None;
    }
};

struct LocalAgentHealthSnapshot {
    LocalAgentSessionSelection selection;
    bool engineHealthy{false};
    bool nativeAuthenticated{false};
    bool rxObserved{false};
    bool dnsHealthy{false};
    bool egressProbeHealthy{false};
    bool hardFailure{false};
    std::uint64_t rxBytes{0U};
    std::uint64_t txBytes{0U};
    traffic::TrafficCounterIdentity counterIdentity{};
    bool peerStatisticsAvailable{true};
    // 0 unknown, 1 missing, 2 fresh, 3 stale, 4 future (invalid clock).
    std::uint8_t handshakeAgeBucket{0U};
    // sample() already checks the exact interface/request and freshness.
    bool probeFresh{false};
    std::optional<std::uint32_t> probeAgeMilliseconds;
    std::uint32_t lastProofError{0U};
    EgressProofKind proofKind{EgressProofKind::None};
    // Only a fresh, bound, authenticated operator response can announce this.
    std::string actualExitRegion;
    LocalAgentNameRulesDnsState nameRulesDnsState{LocalAgentNameRulesDnsState::Unavailable};

    [[nodiscard]] bool operator==(
        const LocalAgentHealthSnapshot&) const noexcept = default;
};

struct LocalAgentHealthResult {
    LocalAgentError error{LocalAgentError::None};
    LocalAgentSessionError sessionError{
        LocalAgentSessionError::None};
    std::string adapterErrorCode;
    std::optional<LocalAgentHealthSnapshot> snapshot;
    // No reply arrived. An answered Unavailable is the service's own verdict.
    bool unanswered{false};

    [[nodiscard]] bool succeeded() const noexcept
    {
        return error == LocalAgentError::None &&
            sessionError == LocalAgentSessionError::None &&
            snapshot.has_value();
    }
};

struct LocalAgentStandbyProtocolPair {
    std::string activeProtocol;
    std::string reserveProtocol;
    [[nodiscard]] bool operator==(const LocalAgentStandbyProtocolPair&) const noexcept = default;
};

struct LocalAgentStandbyCapabilities {
    bool available{false};
    std::uint32_t extensionVersion{1U};
    bool prepareCommandAvailable{false};
    bool healthCommandAvailable{false};
    bool promoteCommandAvailable{false};
    bool dropCommandAvailable{false};
    bool asynchronousPrepare{true};
    bool wireGuardReserveAvailable{false};
    bool activeAwgWireGuardReserveAvailable{false};
    std::uint8_t maximumReserveTunnels{0U};
    // Version 2 names the actual supported handovers. An absent pair never
    // grants permission, even if one of the engines can run on its own.
    std::vector<LocalAgentStandbyProtocolPair> protocolPairs;
    // Local transport metadata only. A successful negative capability answer
    // is different from being unable to ask the running service.
    LocalAgentError admissionError{LocalAgentError::None};
};

[[nodiscard]] bool localAgentStandbyPairSupported(
    const LocalAgentStandbyCapabilities& capabilities,
    std::string_view activeProtocol, std::string_view reserveProtocol) noexcept;

inline constexpr std::string_view StandbyProfileSuperseded = "standby_profile_superseded";

struct LocalAgentStandbyStatus {
    LocalAgentStandbyState state{
        LocalAgentStandbyState::Unavailable};
    std::optional<LocalAgentTunnelIdentity> active;
    std::optional<LocalAgentTunnelIdentity> reserve;
    std::string detailCode;

    [[nodiscard]] bool operator==(
        const LocalAgentStandbyStatus&) const noexcept = default;
};

struct LocalAgentStandbyResult {
    LocalAgentError error{LocalAgentError::None};
    LocalAgentSessionError sessionError{
        LocalAgentSessionError::None};
    std::string adapterErrorCode;
    LocalAgentStandbyStatus status;

    [[nodiscard]] bool succeeded() const noexcept
    {
        return error == LocalAgentError::None &&
            sessionError == LocalAgentSessionError::None;
    }
};

struct LocalAgentStandbyHealthResult {
    LocalAgentError error{LocalAgentError::None};
    LocalAgentSessionError sessionError{
        LocalAgentSessionError::None};
    std::string adapterErrorCode;
    LocalAgentStandbyStatus status;
    std::optional<LocalAgentHealthSnapshot> reserveHealth;
    bool unanswered{false};

    [[nodiscard]] bool succeeded() const noexcept
    {
        return error == LocalAgentError::None &&
            sessionError == LocalAgentSessionError::None;
    }
};

struct LocalAgentPromotionResult {
    LocalAgentError error{LocalAgentError::None};
    LocalAgentSessionError sessionError{
        LocalAgentSessionError::None};
    std::string adapterErrorCode;
    LocalAgentStandbyStatus status;
    bool promoted{false};
    bool oldActiveRetained{false};
    bool protectedTerminal{false};
    bool rollbackAttempted{false};
    bool rollbackSucceeded{false};

    [[nodiscard]] bool succeeded() const noexcept
    {
        return error == LocalAgentError::None &&
            sessionError == LocalAgentSessionError::None &&
            promoted;
    }
};

struct AgentEncryptionIdentityResult {
    std::optional<AgentEncryptionIdentity> identity;
    LocalAgentError error{LocalAgentError::None};

    [[nodiscard]] bool succeeded() const noexcept
    {
        return identity.has_value() &&
            error == LocalAgentError::None;
    }
};

class ILocalAgentClient {
public:
    [[nodiscard]] virtual LocalAgentCapabilities capabilities() = 0;

    // The verified service process seen a moment ago, zero if none. After a
    // request without an answer the same process means a slow service; another
    // one or none means a restart or an outage.
    [[nodiscard]] virtual std::uint64_t serviceProcess() const { return 0U; }

    // Owner-only RAM traffic journal (ROADMAP 18). Older agents and
    // platforms without it report nothing.
    [[nodiscard]] virtual std::optional<TrafficJournalSnapshot> trafficJournal(const TrafficJournalQuery&)
    {
        return std::nullopt;
    }

    // The user's diagnostic log switch. The agent stores the choice, so it
    // also holds before the next sign-in. Older agents report no capability.
    [[nodiscard]] virtual LocalAgentError setDiagnosticsLogging(bool)
    {
        return LocalAgentError::CapabilityUnavailable;
    }

    // Deletes the agent's own log files; the switch above stays as it is.
    [[nodiscard]] virtual LocalAgentError eraseDiagnosticLog()
    {
        return LocalAgentError::CapabilityUnavailable;
    }

    [[nodiscard]] virtual AgentEncryptionIdentityResult
    encryptionIdentity();

    [[nodiscard]] virtual LocalAgentResult stageProfile(
        StageProfileRequest request) = 0;

    // Unknown/older implementations refuse this source instead of accepting
    // an unsigned request on the operator-profile lane.
    [[nodiscard]] virtual LocalAgentResult stageLocalKeys(StageProfileRequest request);

    [[nodiscard]] virtual LocalAgentSessionResult
    connectSession(
        LocalAgentSessionSelection selection,
        std::string idempotencyKey);
    [[nodiscard]] virtual LocalAgentSessionResult connectSession(
        LocalAgentSessionSelection selection, std::string idempotencyKey,
        SplitTunnelPolicy policy);
    // Automatic reconnects retain the service generation captured by their
    // original explicit Start. Production transports must not replace it with
    // a newer status generation when retrying an admission.
    [[nodiscard]] virtual LocalAgentSessionResult connectSession(
        LocalAgentSessionSelection selection, std::string idempotencyKey,
        SplitTunnelPolicy policy, std::optional<protection::Generation> connectAuthority);

    [[nodiscard]] virtual LocalAgentSessionResult
    disconnectSession(std::string idempotencyKey);

    // Independent authenticated lane; may be called while connectSession is
    // blocked. Success acknowledges the signal, not completed native cleanup.
    [[nodiscard]] virtual LocalAgentResult cancelConnect();

    [[nodiscard]] virtual LocalAgentSessionResult
    releaseProtection(std::string idempotencyKey);

    [[nodiscard]] virtual LocalAgentSessionResult
    sessionStatus();

    [[nodiscard]] virtual LocalAgentHealthResult
    sessionHealth();

    [[nodiscard]] virtual LocalAgentHealthResult
    counterHealth();

    [[nodiscard]] virtual LocalAgentTunnelRouteResult tunnelRoute();

    // Independent read-only diagnostic extension; defaults never call legacy
    // health/tunnelRoute, which may enforce continuation and clean up VPN.
    [[nodiscard]] virtual ConnectionDiagnosticCapabilities diagnosticCapabilities();
    [[nodiscard]] virtual DiagnosticStartResult startConnectionDiagnostic(OpaqueOperationId operation);
    [[nodiscard]] virtual DiagnosticPollResult pollConnectionDiagnostic(OpaqueJobId job);
    [[nodiscard]] virtual DiagnosticCancelResult cancelConnectionDiagnostic(OpaqueJobId job);
    [[nodiscard]] virtual LocalAgentTunnelRouteResult diagnosticTunnelRoute();

    [[nodiscard]] virtual ProtectionSnapshot protectionStatus();
    // Only a new explicit Start may request a clean owner-handoff grant.
    // Automatic reconnect/discovery continues using ordinary status.
    [[nodiscard]] virtual ProtectionSnapshot protectionStatusForExplicitStart() { return protectionStatus(); }
    // Explicit Stop reads through the independent authenticated protection
    // lane when supported, even while a native connection/cleanup owns IPC.
    [[nodiscard]] virtual ProtectionSnapshot protectionStatusForOwnerRelease() { return protectionStatus(); }
    [[nodiscard]] virtual ProtectionSnapshot protectionStatusForReconnect(protection::Generation) { return {}; }
    // Client-local result of the independent Status request. A transport
    // failure never grants permission to fall back to serial legacy Stop.
    [[nodiscard]] virtual bool ownerReleaseStatusCapabilityRefused() const noexcept { return false; }
    [[nodiscard]] virtual ProtectionSnapshot mutateProtection(
        ProtectionOperation operation, ProtectionMutation request, std::string idempotencyKey);
    // Explicit authenticated wire refusal differs from a lost mutation reply.
    // Older service compatibility must not create a retained reconnect gate.
    [[nodiscard]] virtual bool protectionMutationCapabilityRefused() const noexcept { return false; }

    [[nodiscard]] virtual LocalAgentStandbyCapabilities
    extensionCapabilities();

    [[nodiscard]] virtual LocalAgentStandbyResult prepareStandby(
        LocalAgentSessionSelection selection,
        std::string idempotencyKey);
    [[nodiscard]] virtual LocalAgentStandbyResult prepareStandby(
        LocalAgentSessionSelection selection, std::string idempotencyKey,
        SplitTunnelPolicy policy);

    [[nodiscard]] virtual LocalAgentStandbyHealthResult standbyHealth();
    virtual void refreshStandbyEgressProof(const LocalAgentTunnelIdentity&) {}

    [[nodiscard]] virtual LocalAgentPromotionResult promoteStandby(
        LocalAgentTunnelIdentity expectedActive,
        LocalAgentTunnelIdentity expectedReserve,
        std::string idempotencyKey);

    [[nodiscard]] virtual LocalAgentStandbyResult dropStandby(
        LocalAgentTunnelIdentity expectedReserve,
        std::string idempotencyKey);

    // Replaces the split-tunnel policy for tunnels brought up from now on.
    [[nodiscard]] virtual LocalAgentResult setSplitTunnelPolicy(SplitTunnelPolicy policy);

    [[nodiscard]] virtual OpenVpnLanStatus openVpnLanStatus();
    [[nodiscard]] virtual OpenVpnLanStatus connectOpenVpnLan(OpenVpnLanConnectRequest request, std::string idempotencyKey);
    [[nodiscard]] virtual OpenVpnLanStatus disconnectOpenVpnLan(std::string idempotencyKey);
    [[nodiscard]] virtual OpenVpnLanStatus releaseOpenVpnLanProtection(std::string idempotencyKey);

    virtual ~ILocalAgentClient() = default;
};

class UnavailableLocalAgentClient final : public ILocalAgentClient {
public:
    [[nodiscard]] LocalAgentCapabilities capabilities() override;

    [[nodiscard]] LocalAgentResult stageProfile(
        StageProfileRequest request) override;
};

[[nodiscard]] std::string_view localAgentErrorCode(
    LocalAgentError error) noexcept;

[[nodiscard]] std::string_view localAgentSessionErrorCode(
    LocalAgentSessionError error) noexcept;

[[nodiscard]] LocalAgentError localAgentStageValidityError(
    LocalAgentSessionError error) noexcept;

[[nodiscard]] std::string stageProfileIdempotencyKey(
    const StageProfileRequest& request);

} // namespace devour::agent
