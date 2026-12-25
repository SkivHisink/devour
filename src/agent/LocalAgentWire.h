#pragma once

#include "agent/LocalAgentContract.h"
#include "agent/OpenVpnLanContract.h"
#include "agent/TrafficJournal.h"
#include "agent/UpdateControl.h"

#include <array>
#include <cstdint>
#include <optional>
#include <string>
#include <vector>

namespace devour::agent {

inline constexpr std::size_t LocalAgentNonceBytes = 32U;

using LocalAgentNonce =
    std::array<std::uint8_t, LocalAgentNonceBytes>;
using LocalAgentWireBytes = std::vector<std::uint8_t>;
using LocalAgentPayloadDigest = std::array<std::uint8_t, 32>;

enum class LocalAgentCommand {
    Capabilities = 0,
    StageProfile = 1,
    EncryptionIdentity = 2,
    ConnectSession = 3,
    DisconnectSession = 4,
    SessionStatus = 5,
    SessionHealth = 6,
    ReleaseProtection = 7,
    GetTunnelRoute = 8,
    ConnectOpenVpnLan = 9,
    DisconnectOpenVpnLan = 10,
    OpenVpnLanStatus = 11,
    ReleaseOpenVpnLanProtection = 12,
    SetSplitTunnelPolicy = 13,
    ExtensionCapabilities = 14,
    PrepareStandby = 15,
    StandbyHealth = 16,
    PromoteStandby = 17,
    DropStandby = 18,
    DiagnosticCapabilities = 19,
    StartConnectionDiagnostic = 20,
    PollConnectionDiagnostic = 21,
    CancelConnectionDiagnostic = 22,
    DiagnosticTunnelRoute = 23,
    ProtectionStatus = 24,
    SetProtectionMode = 25,
    PauseProtection = 26,
    ResumeProtection = 27,
    ReleaseOwnedProtection = 28,
    ReattachProtectionOwner = 29,
    CounterHealth = 30,
    UpdatePrepare = 31,
    CancelConnect = 32,
    EgressProofCapabilities = 33,
    EgressHealth = 34,
    StandbyHealthProof = 35,
    SplitTunnelCapabilities = 36,
    ApplicationSplitTunnelCapabilities = 37,
    StageLocalKeys = 38,
    // Appended without changing the v1 protocol or existing command values.
    DisconnectProtected = 39,
    ReconnectProtectionStatus = 40,
    // Owner-only read of the RAM traffic journal (ROADMAP 18).
    TrafficJournal = 41,
    LiveRoutingRulesCapabilities = 42,
    LiveApplicationPolicyCapabilities = 43,
    // The user's diagnostic log switch; the agent remembers it.
    SetDiagnosticsLogging = 44,
};
inline constexpr auto LastLocalAgentCommand = LocalAgentCommand::SetDiagnosticsLogging;

struct LocalAgentRequestContext {
    std::string requestId;
    std::int64_t deadlineUnixMilliseconds{0};
    std::string idempotencyKey;
};

enum class LocalAgentStandbyProofDetails {
    None,
    Age,
    Diagnostics,
    Kind,
};

struct LocalAgentWireRequest {
    LocalAgentCommand command{LocalAgentCommand::Capabilities};
    LocalAgentRequestContext context;
    std::optional<StageProfileRequest> stageProfile;
    std::optional<LocalAgentSessionSelection>
        sessionSelection;
    std::optional<OpenVpnLanConnectRequest> openVpnLanConnect;
    std::optional<SplitTunnelPolicy> splitTunnelPolicy;
    bool linuxKillSwitchRequested{false};
    // Explicit modern application-policy mutation, including owner Off.
    bool applicationPolicyUpdate{false};
    bool includeApplicationSplitTunnelProtocols{false};
    LocalAgentStandbyProofDetails standbyProofDetails{LocalAgentStandbyProofDetails::None};
    bool includeNameRulesDnsState{false};
    std::optional<LocalAgentTunnelIdentity> activeIdentity;
    std::optional<LocalAgentTunnelIdentity> reserveIdentity;
    std::optional<OpaqueOperationId> diagnosticOperationId;
    std::optional<OpaqueJobId> diagnosticJobId;
    std::optional<ProtectionMutation> protectionMutation;
    std::optional<UpdatePrepareRequest> updatePrepare;
    std::optional<protection::Generation> reconnectEpoch;
    std::optional<TrafficJournalQuery> trafficJournalQuery;
    // SetDiagnosticsLogging carries either the choice or the order to erase.
    std::optional<bool> diagnosticsLogging;
    bool eraseDiagnosticLog{false};
    std::optional<protection::Generation> connectAuthority;
    // A legacy null-payload status request must retain the old reply shape.
    bool includeConnectAuthority{false};
    bool explicitStartAuthorityRequest{false};
};

struct LocalAgentWireResponse {
    std::string requestId;
    LocalAgentError error{LocalAgentError::None};
    std::optional<LocalAgentCapabilities> capabilities;
    std::optional<AgentEncryptionIdentity> encryptionIdentity;
    std::optional<LocalAgentSessionResult> session;
    std::optional<LocalAgentHealthResult> health;
    std::optional<LocalAgentHealthResult> counterHealth;
    std::optional<LocalAgentTunnelRoute> tunnelRoute;
    std::optional<OpenVpnLanStatus> openVpnLanStatus;
    std::optional<LocalAgentStandbyCapabilities>
        extensionCapabilities;
    std::optional<LocalAgentStandbyResult> standby;
    std::optional<LocalAgentStandbyHealthResult> standbyHealth;
    std::optional<LocalAgentPromotionResult> promotion;
    std::optional<ConnectionDiagnosticCapabilities> diagnosticCapabilities;
    std::optional<ConnectionDiagnosticJobResult> diagnosticJob;
    std::optional<ProtectionSnapshot> protection;
    std::optional<UpdatePrepareResult> updatePrepare;
    std::optional<bool> egressProofCapabilities;
    std::optional<bool> inverseSplitTunnelCapabilities;
    std::optional<bool> applicationSplitTunnelCapabilities;
    std::optional<std::vector<std::string>> applicationSplitTunnelProtocols;
    std::optional<TrafficJournalSnapshot> trafficJournal;
    std::optional<bool> liveRoutingRulesCapabilities;
    std::optional<bool> liveApplicationPolicyCapabilities;
    // Echoes the stored choice.
    std::optional<bool> diagnosticsLogging;
    // Presentation/proof extensions are sent only for negotiated commands.
    bool includeEgressProof{false};
    LocalAgentStandbyProofDetails standbyProofDetails{LocalAgentStandbyProofDetails::None};
    bool includeNameRulesDnsState{false};
};

struct LocalAgentServerHello {
    LocalAgentNonce echoedClientNonce{};
    LocalAgentNonce serverNonce{};
};
[[nodiscard]] LocalAgentWireBytes encodeUpdatePrepareRequest(const LocalAgentRequestContext&,const UpdatePrepareRequest&);

template <typename Value>
struct LocalAgentDecodeResult {
    std::optional<Value> value;
    LocalAgentError error{LocalAgentError::InvalidRequest};

    [[nodiscard]] bool decoded() const noexcept
    {
        return value.has_value() &&
            error == LocalAgentError::None;
    }
};

[[nodiscard]] LocalAgentWireBytes encodeClientHello(
    const LocalAgentNonce& nonce);

[[nodiscard]] LocalAgentDecodeResult<LocalAgentNonce>
decodeClientHello(const LocalAgentWireBytes& frame);

[[nodiscard]] LocalAgentWireBytes encodeServerHello(
    const LocalAgentNonce& clientNonce,
    const LocalAgentNonce& serverNonce);

[[nodiscard]] LocalAgentDecodeResult<LocalAgentServerHello>
decodeServerHello(const LocalAgentWireBytes& frame);

[[nodiscard]] LocalAgentWireBytes encodeClientFinish(
    const LocalAgentNonce& serverNonce);

[[nodiscard]] LocalAgentDecodeResult<LocalAgentNonce>
decodeClientFinish(const LocalAgentWireBytes& frame);

[[nodiscard]] LocalAgentWireBytes encodeCapabilitiesRequest(
    const LocalAgentRequestContext& context);

[[nodiscard]] LocalAgentWireBytes
encodeEncryptionIdentityRequest(
    const LocalAgentRequestContext& context);

[[nodiscard]] LocalAgentWireBytes encodeStageProfileRequest(
    const LocalAgentRequestContext& context,
    const StageProfileRequest& request);

[[nodiscard]] LocalAgentWireBytes encodeStageLocalKeysRequest(
    const LocalAgentRequestContext& context, const StageProfileRequest& request);

[[nodiscard]] LocalAgentWireBytes encodeConnectSessionRequest(
    const LocalAgentRequestContext& context,
    const LocalAgentSessionSelection& selection);
[[nodiscard]] LocalAgentWireBytes encodeConnectSessionRequest(
    const LocalAgentRequestContext&, const LocalAgentSessionSelection&, const SplitTunnelPolicy&,
    std::optional<protection::Generation> connectAuthority = std::nullopt);
[[nodiscard]] LocalAgentWireBytes encodeLinuxProtectedConnectSessionRequest(
    const LocalAgentRequestContext&, const LocalAgentSessionSelection&, const SplitTunnelPolicy&);

// The idempotency key identifies the exact in-flight ConnectSession to stop.
[[nodiscard]] LocalAgentWireBytes encodeCancelConnectRequest(
    const LocalAgentRequestContext& context);

[[nodiscard]] LocalAgentWireBytes
encodeDisconnectSessionRequest(
    const LocalAgentRequestContext& context);

[[nodiscard]] LocalAgentWireBytes encodeReleaseProtectionRequest(
    const LocalAgentRequestContext& context);

[[nodiscard]] LocalAgentWireBytes encodeSessionStatusRequest(
    const LocalAgentRequestContext& context);

[[nodiscard]] LocalAgentWireBytes encodeSessionHealthRequest(
    const LocalAgentRequestContext& context);

[[nodiscard]] LocalAgentWireBytes encodeCounterHealthRequest(
    const LocalAgentRequestContext& context);

[[nodiscard]] LocalAgentWireBytes encodeEgressProofRequest(
    const LocalAgentRequestContext& context, LocalAgentCommand command);
[[nodiscard]] LocalAgentWireBytes encodeEgressHealthWithNameRulesDnsRequest(
    const LocalAgentRequestContext& context);
[[nodiscard]] LocalAgentWireBytes encodeStandbyProofRequest(
    const LocalAgentRequestContext& context,
    const LocalAgentTunnelIdentity* refreshIdentity = nullptr,
    LocalAgentStandbyProofDetails details = LocalAgentStandbyProofDetails::Age);

[[nodiscard]] LocalAgentWireBytes encodeSplitTunnelCapabilitiesRequest(
    const LocalAgentRequestContext& context);
[[nodiscard]] LocalAgentWireBytes encodeLiveRoutingRulesCapabilitiesRequest(
    const LocalAgentRequestContext& context);
[[nodiscard]] LocalAgentWireBytes encodeLiveApplicationPolicyCapabilitiesRequest(
    const LocalAgentRequestContext& context);
[[nodiscard]] LocalAgentWireBytes encodeApplicationSplitTunnelCapabilitiesRequest(
    const LocalAgentRequestContext& context);
[[nodiscard]] LocalAgentWireBytes encodeApplicationSplitTunnelCapabilitiesRequest(
    const LocalAgentRequestContext& context, bool includeProtocols);
[[nodiscard]] LocalAgentWireBytes encodeTrafficJournalRequest(
    const LocalAgentRequestContext& context, const TrafficJournalQuery& query);
[[nodiscard]] LocalAgentWireBytes encodeEraseDiagnosticLogRequest(const LocalAgentRequestContext& context);
[[nodiscard]] LocalAgentWireBytes encodeSetDiagnosticsLoggingRequest(
    const LocalAgentRequestContext& context, bool enabled);

[[nodiscard]] LocalAgentWireBytes encodeGetTunnelRouteRequest(
    const LocalAgentRequestContext& context);

[[nodiscard]] LocalAgentWireBytes encodeConnectOpenVpnLanRequest(
    const LocalAgentRequestContext& context, const OpenVpnLanConnectRequest& request);
[[nodiscard]] LocalAgentWireBytes encodeDisconnectOpenVpnLanRequest(const LocalAgentRequestContext& context);
[[nodiscard]] LocalAgentWireBytes encodeOpenVpnLanStatusRequest(const LocalAgentRequestContext& context);
[[nodiscard]] LocalAgentWireBytes encodeReleaseOpenVpnLanProtectionRequest(const LocalAgentRequestContext& context);
[[nodiscard]] LocalAgentWireBytes encodeSetSplitTunnelPolicyRequest(
    const LocalAgentRequestContext& context, const SplitTunnelPolicy& policy,
    bool applicationPolicyUpdate = false);

[[nodiscard]] LocalAgentWireBytes encodeExtensionCapabilitiesRequest(
    const LocalAgentRequestContext& context);

[[nodiscard]] LocalAgentWireBytes encodePrepareStandbyRequest(
    const LocalAgentRequestContext& context,
    const LocalAgentSessionSelection& selection);
[[nodiscard]] LocalAgentWireBytes encodePrepareStandbyRequest(
    const LocalAgentRequestContext&, const LocalAgentSessionSelection&, const SplitTunnelPolicy&);

[[nodiscard]] LocalAgentWireBytes encodeStandbyHealthRequest(
    const LocalAgentRequestContext& context);

[[nodiscard]] LocalAgentWireBytes encodePromoteStandbyRequest(
    const LocalAgentRequestContext& context,
    const LocalAgentTunnelIdentity& expectedActive,
    const LocalAgentTunnelIdentity& expectedReserve);

[[nodiscard]] LocalAgentWireBytes encodeDropStandbyRequest(
    const LocalAgentRequestContext& context,
    const LocalAgentTunnelIdentity& expectedReserve);

[[nodiscard]] LocalAgentWireBytes encodeDiagnosticCapabilitiesRequest(const LocalAgentRequestContext&);
[[nodiscard]] LocalAgentWireBytes encodeStartConnectionDiagnosticRequest(const LocalAgentRequestContext&, const OpaqueOperationId&);
[[nodiscard]] LocalAgentWireBytes encodePollConnectionDiagnosticRequest(const LocalAgentRequestContext&, const OpaqueJobId&);
[[nodiscard]] LocalAgentWireBytes encodeCancelConnectionDiagnosticRequest(const LocalAgentRequestContext&, const OpaqueJobId&);
[[nodiscard]] LocalAgentWireBytes encodeDiagnosticTunnelRouteRequest(const LocalAgentRequestContext&);
[[nodiscard]] LocalAgentWireBytes encodeProtectionStatusRequest(
    const LocalAgentRequestContext&, bool includeConnectAuthority = false);
[[nodiscard]] LocalAgentWireBytes encodeExplicitStartProtectionStatusRequest(const LocalAgentRequestContext&);
[[nodiscard]] LocalAgentWireBytes encodeProtectionReconnectStatusRequest(
    const LocalAgentRequestContext&, const protection::Generation&);
[[nodiscard]] LocalAgentWireBytes encodeProtectionMutationRequest(
    const LocalAgentRequestContext&, ProtectionOperation, const ProtectionMutation&);

[[nodiscard]] LocalAgentWireBytes encodeStageProfilePayload(
    const StageProfileRequest& request);

[[nodiscard]] LocalAgentDecodeResult<StageProfileRequest>
decodeStageProfilePayload(const LocalAgentWireBytes& frame);

[[nodiscard]] LocalAgentDecodeResult<LocalAgentWireRequest>
decodeLocalAgentRequest(const LocalAgentWireBytes& frame, bool allowLinuxProtectedConnect = false);

[[nodiscard]] LocalAgentWireBytes encodeLocalAgentResponse(
    const LocalAgentWireResponse& response);

[[nodiscard]] LocalAgentDecodeResult<LocalAgentWireResponse>
decodeLocalAgentResponse(const LocalAgentWireBytes& frame);

[[nodiscard]] LocalAgentWireBytes encodeResponseAcknowledgement(
    const std::string& requestId);

[[nodiscard]] LocalAgentDecodeResult<std::string>
decodeResponseAcknowledgement(
    const LocalAgentWireBytes& frame);

[[nodiscard]] LocalAgentWireBytes
encodeResponseAcknowledgementReceipt(
    const std::string& requestId);

[[nodiscard]] LocalAgentDecodeResult<std::string>
decodeResponseAcknowledgementReceipt(
    const LocalAgentWireBytes& frame);

[[nodiscard]] std::optional<LocalAgentPayloadDigest>
stageProfilePayloadDigest(const StageProfileRequest& request);

// A replay retains the durable probe hint; every other staging field is exact.
[[nodiscard]] bool sameStageProfileAuthority(
    const StageProfileRequest& first, const StageProfileRequest& second);

[[nodiscard]] bool isCanonicalRequestId(
    const std::string& value) noexcept;

} // namespace devour::agent
