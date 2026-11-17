#pragma once

#include "agent/VpnAdapter.h"
#include "agent/WireGuardConfiguration.h"

#include <array>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace devour::agent {

inline constexpr std::string_view AgentManagedAwgContractId = "RAWG0005";
inline constexpr std::string_view AgentManagedAwgCapability = "agent_managed_firewall_v1";
inline constexpr std::string_view AgentManagedAwgMode = "agent_managed_firewall";
inline constexpr std::string_view AgentManagedAwgLegacyExport = "WireGuardTunnelService";
inline constexpr std::string_view AgentManagedAwgManagedExport = "DevourAgentManagedAwgTunnelServiceV2";
inline constexpr std::string_view AgentManagedAwgCapabilityExport = "DevourAgentManagedAwgCapabilityV2";
inline constexpr std::string_view AgentManagedAwgFixedHelperServiceName = "DevourAmneziaWireGuardTunnel";
inline constexpr std::string_view AgentManagedAwgReserveHelperServiceName = "DevourAmneziaWireGuardReserveTunnel";
inline constexpr std::uint32_t AgentManagedAwgAbiVersion = 2U;
// Durable native-observation schema is independent of the DLL start ABI.
// Existing v1 journal debt remains readable for exact cleanup after update.
inline constexpr std::uint32_t AgentManagedAwgObservationVersion = 1U;
inline constexpr std::uint32_t AgentManagedAwgFirewallMode = 1U;
inline constexpr std::uint32_t AgentManagedAwgAbiStructSize = 40U;
inline constexpr std::uint64_t AgentManagedAwgExpectedCapabilityWord =
    (static_cast<std::uint64_t>(AgentManagedAwgAbiStructSize) << 32U) |
    (static_cast<std::uint64_t>(AgentManagedAwgAbiVersion) << 16U) |
    static_cast<std::uint64_t>(AgentManagedAwgFirewallMode);
// Bound inverse payload evidence separately from the immutable peer's
// AllowedIPs. No serialized field or journal framing changes are required.
inline constexpr std::size_t MaximumAgentManagedAwgJournalBytes = 512U * 1024U;
inline constexpr std::size_t MaximumAgentManagedAwgNetworkStateDocumentBytes = 128U * 1024U;
inline constexpr std::size_t MaximumAgentManagedAwgStringBytes = 256U;
inline constexpr std::size_t MaximumAgentManagedAwgNetworkItems = MaximumWireGuardAllowedNetworks;
inline constexpr std::size_t MaximumAgentManagedAwgPayloadRoutes = 1024U;
inline constexpr std::size_t MaximumAgentManagedAwgNetworkFacts =
    MaximumAgentManagedAwgPayloadRoutes + 2U * MaximumAgentManagedAwgNetworkItems + 16U;

using AgentManagedAwgDigest = std::string;

struct AgentManagedAwgEngineManifest {
    std::string contractId{std::string(AgentManagedAwgContractId)};
    std::string capability{std::string(AgentManagedAwgCapability)};
    std::uint32_t abiVersion{AgentManagedAwgAbiVersion};
    std::uint32_t abiStructSize{AgentManagedAwgAbiStructSize};
    std::uint32_t firewallMode{AgentManagedAwgFirewallMode};
    std::uint64_t capabilityWord{AgentManagedAwgExpectedCapabilityWord};
    std::string mode{std::string(AgentManagedAwgMode)};
    std::string legacyExport{std::string(AgentManagedAwgLegacyExport)};
    std::string managedExport{std::string(AgentManagedAwgManagedExport)};
    bool helperFirewallDisabledByAbi{true};
    std::string dllSha256;
    std::string wintunSha256;
    std::string sourceTreeDigest;
    std::string patchDigest;
    std::string manifestDigest;
};

struct AgentManagedAwgEndpoint {
    WireGuardEndpoint endpoint{};
    std::string protocol{"udp"};
    std::string resolutionDigest;
    [[nodiscard]] bool operator==(const AgentManagedAwgEndpoint&) const noexcept = default;
};

struct AgentManagedAwgStartRequest {
    std::string operationId;
    std::string machineSessionId;
    std::string sessionId;
    std::uint64_t generation{0U};
    std::string leaseId;
    AgentManagedAwgDigest principalDigest;
    AgentManagedAwgDigest logonDigest;
    std::uint64_t authorizationEpoch{0U};
    std::string candidateId;
    AgentManagedAwgDigest candidateDigest;
    AgentManagedAwgDigest profileDigest;
    AgentManagedAwgEndpoint candidateEndpoint;
    // Native Windows GUID memory bytes. The portable canonical string is raw lower hex, not UUID text.
    std::array<std::uint8_t, 16> expectedAdapterGuidNative{};
    std::vector<WireGuardIpPrefix> expectedInterfaceAddresses;
    std::vector<WireGuardIpPrefix> expectedAllowedRoutes;
    std::vector<WireGuardIpAddress> expectedDnsServers;
    std::uint16_t expectedMtu{0U};
    AgentManagedAwgDigest quickConfigurationSha256;
    AgentManagedAwgDigest sealedConfigRecordDigest;
    std::string helperServiceName{std::string(AgentManagedAwgFixedHelperServiceName)};
    std::string helperSha256;
    AgentManagedAwgDigest helperAppIdDigest;
    std::uint64_t createdMonotonicMs{0U};
    std::uint64_t createdUnixSeconds{0U};
    // Private helper boundary: the agent journals payload separately; the
    // helper starts with no addresses, routes or DNS and Table=off.
    bool agentOwnsPayload{false};
};

struct AgentManagedAwgEndpointPermitSpec {
    std::string operationId;
    std::uint64_t generation{0U};
    AgentManagedAwgDigest candidateDigest;
    AgentManagedAwgDigest helperAppIdDigest;
    AgentManagedAwgEndpoint endpoint;
    bool dynamicOnly{true};
};

struct AgentManagedAwgPermitReceipt {
    std::string receiptId;
    AgentManagedAwgDigest receiptDigest;
    AgentManagedAwgEndpointPermitSpec spec;
    bool observed{false};
};

struct AgentManagedAwgObservedNetwork {
    std::string adapterGuidNativeHex;
    std::uint64_t interfaceLuid{0U};
    std::uint32_t ifIndex{0U};
    std::uint32_t mtu{0U};
    std::uint32_t metric{0U};
    std::vector<WireGuardIpPrefix> interfaceAddresses;
    std::vector<WireGuardIpPrefix> ownedRoutes;
    std::vector<WireGuardIpAddress> dnsServers;
    std::string networkStateDocument;
    AgentManagedAwgDigest networkStateSha256;
};

struct AgentManagedAwgNativeObservation {
    std::string contractId{std::string(AgentManagedAwgContractId)};
    std::string capability{std::string(AgentManagedAwgCapability)};
    std::uint32_t abiVersion{AgentManagedAwgObservationVersion};
    std::string operationId;
    std::string sessionId;
    std::uint64_t generation{0U};
    AgentManagedAwgDigest candidateDigest;
    std::uint32_t helperPid{0U};
    std::uint64_t helperProcessCreationTime{0U};
    std::string helperServiceName{std::string(AgentManagedAwgFixedHelperServiceName)};
    std::string helperSha256;
    AgentManagedAwgObservedNetwork network;
    bool engineHealthy{false};
    bool nativeAuthenticated{false};
    bool rxObserved{false};
    std::uint64_t rxBytes{0U};
    std::uint64_t txBytes{0U};
    std::string counterIdentity;
    std::string errorCode;
    std::uint64_t observedUnixSeconds{0U};
    AgentManagedAwgDigest observationDigest;
    // False denotes a positively observed neutral helper. Legacy helpers
    // always have payload active and retain their existing wire encoding.
    bool payloadActive{true};
};

struct AgentManagedAwgNetworkReceipt {
    std::string operationId;
    std::uint64_t generation{0U};
    AgentManagedAwgDigest candidateDigest;
    std::uint64_t globalBlockGeneration{0U};
    AgentManagedAwgPermitReceipt endpointPermitReceipt;
    std::vector<AgentManagedAwgPermitReceipt> tunnelPermitReceipts;
    std::vector<AgentManagedAwgPermitReceipt> dnsPermitReceipts;
    AgentManagedAwgDigest observedNetworkStateSha256;
    AgentManagedAwgDigest cleanupReceiptDigest;
    std::uint64_t publishedUnixSeconds{0U};
};

enum class AgentManagedAwgJournalPhase : std::uint8_t {
    Empty = 0U,
    Prepared = 1U,
    GlobalBlockArmed = 2U,
    EndpointPermitArmed = 3U,
    HelperStartRequested = 4U,
    HelperStarted = 5U,
    NativeObservationAccepted = 6U,
    TunnelPermitsCommitted = 7U,
    PublishedOnline = 8U,
    StopRequested = 9U,
    HelperStopped = 10U,
    NetworkCleanupProved = 11U,
    PermitsRemoved = 12U,
    Completed = 13U,
    ProtectedTerminal = 14U,
};

enum class AgentManagedAwgValidationError : std::uint8_t {
    None = 0U,
    MissingField,
    OversizedField,
    InvalidContract,
    LegacyContract,
    InvalidCapability,
    InvalidAbi,
    InvalidMode,
    InvalidDigest,
    InvalidIdentifier,
    InvalidGeneration,
    InvalidEndpoint,
    InvalidHelperIdentity,
    InvalidNetworkObservation,
    InvalidPermit,
    InvalidPhase,
    ImmutableMismatch,
    NotReady,
    CodecInvalid,
    OversizedRecord,
    DuplicateValue,
};

struct AgentManagedAwgJournalRecord {
    AgentManagedAwgJournalPhase phase{AgentManagedAwgJournalPhase::Empty};
    AgentManagedAwgStartRequest request;
    std::optional<AgentManagedAwgNativeObservation> observation;
    std::optional<AgentManagedAwgNetworkReceipt> networkReceipt;
    VpnAdapterError terminalReason{VpnAdapterError::None};
    std::uint64_t revision{0U};
    AgentManagedAwgDigest recordDigest;
};

struct AgentManagedAwgCodecResult {
    std::vector<std::uint8_t> bytes;
    AgentManagedAwgValidationError error{AgentManagedAwgValidationError::None};
    [[nodiscard]] bool encoded() const noexcept;
};

struct AgentManagedAwgJournalLoad {
    std::optional<AgentManagedAwgJournalRecord> record;
    AgentManagedAwgValidationError error{AgentManagedAwgValidationError::None};
    [[nodiscard]] bool loaded() const noexcept;
};

struct AgentManagedAwgLifecycleResult {
    AgentManagedAwgJournalRecord record;
    AgentManagedAwgValidationError error{AgentManagedAwgValidationError::None};
    AgentManagedAwgJournalPhase failedAt{AgentManagedAwgJournalPhase::Empty};
    [[nodiscard]] bool succeeded() const noexcept;
};

// Pure fake model only: no durability is implied here. Root-owned store persists each phase before native effects.
struct AgentManagedAwgLifecycleCallbacks {
    std::function<bool(const AgentManagedAwgStartRequest&)> armGlobalBlock;
    std::function<std::optional<AgentManagedAwgPermitReceipt>(const AgentManagedAwgEndpointPermitSpec&)> installEndpointPermit;
    std::function<bool(const AgentManagedAwgEndpointPermitSpec&, const AgentManagedAwgPermitReceipt&)> observeEndpointPermit;
    std::function<bool(const AgentManagedAwgStartRequest&)> startHelper;
    std::function<std::optional<AgentManagedAwgNativeObservation>(const AgentManagedAwgStartRequest&)> observeNative;
    std::function<std::optional<AgentManagedAwgNetworkReceipt>(const AgentManagedAwgNativeObservation&)> installTunnelPermits;
    std::function<bool(const AgentManagedAwgJournalRecord&)> publishOnline;
    std::function<bool(const AgentManagedAwgJournalRecord&)> stopHelper;
    std::function<bool(const AgentManagedAwgJournalRecord&)> proveNetworkCleanup;
    std::function<bool(const AgentManagedAwgJournalRecord&)> removePermits;
};

[[nodiscard]] std::string_view agentManagedAwgValidationErrorCode(AgentManagedAwgValidationError error) noexcept;
[[nodiscard]] std::string_view agentManagedAwgJournalPhaseCode(AgentManagedAwgJournalPhase phase) noexcept;

[[nodiscard]] AgentManagedAwgValidationError validateAgentManagedAwgEngineManifest(
    const AgentManagedAwgEngineManifest& manifest,
    std::string_view expectedDllSha256,
    std::string_view expectedWintunSha256) noexcept;
[[nodiscard]] AgentManagedAwgValidationError validateAgentManagedAwgStartRequest(const AgentManagedAwgStartRequest& request) noexcept;
[[nodiscard]] AgentManagedAwgValidationError validateAgentManagedAwgEndpointPermitSpec(
    const AgentManagedAwgEndpointPermitSpec& spec,
    const AgentManagedAwgStartRequest& request) noexcept;
[[nodiscard]] AgentManagedAwgValidationError validateAgentManagedAwgNativeObservation(
    const AgentManagedAwgNativeObservation& observation,
    const AgentManagedAwgStartRequest& request) noexcept;
[[nodiscard]] AgentManagedAwgValidationError validateAgentManagedAwgNetworkReceipt(
    const AgentManagedAwgNetworkReceipt& receipt,
    const AgentManagedAwgStartRequest& request,
    const AgentManagedAwgNativeObservation& observation) noexcept;
[[nodiscard]] AgentManagedAwgValidationError validateAgentManagedAwgJournalRecord(const AgentManagedAwgJournalRecord& record) noexcept;

[[nodiscard]] AgentManagedAwgDigest digestAgentManagedAwgStartRequest(const AgentManagedAwgStartRequest& request);
[[nodiscard]] AgentManagedAwgDigest digestAgentManagedAwgNativeObservation(const AgentManagedAwgNativeObservation& observation);
[[nodiscard]] AgentManagedAwgDigest digestAgentManagedAwgObservedNetwork(const AgentManagedAwgObservedNetwork& network);
[[nodiscard]] AgentManagedAwgDigest digestAgentManagedAwgJournalRecord(const AgentManagedAwgJournalRecord& record);
[[nodiscard]] std::string agentManagedAwgNativeGuidHex(const std::array<std::uint8_t, 16>& nativeGuidBytes);

[[nodiscard]] AgentManagedAwgCodecResult encodeAgentManagedAwgJournal(const AgentManagedAwgJournalRecord& record);
[[nodiscard]] AgentManagedAwgJournalLoad decodeAgentManagedAwgJournal(std::span<const std::uint8_t> bytes) noexcept;

[[nodiscard]] AgentManagedAwgValidationError advanceAgentManagedAwgJournalRecord(
    AgentManagedAwgJournalRecord& record,
    AgentManagedAwgJournalPhase next) noexcept;
[[nodiscard]] bool agentManagedAwgReleaseBlocked(const AgentManagedAwgJournalRecord& record) noexcept;
[[nodiscard]] bool agentManagedAwgOnlineReady(const AgentManagedAwgJournalRecord& record) noexcept;
[[nodiscard]] AgentManagedAwgLifecycleResult runAgentManagedAwgStartLifecycle(
    const AgentManagedAwgStartRequest& request,
    const AgentManagedAwgLifecycleCallbacks& callbacks) noexcept;
[[nodiscard]] AgentManagedAwgLifecycleResult runAgentManagedAwgStopLifecycle(
    const AgentManagedAwgJournalRecord& current,
    const AgentManagedAwgLifecycleCallbacks& callbacks) noexcept;

} // namespace devour::agent
