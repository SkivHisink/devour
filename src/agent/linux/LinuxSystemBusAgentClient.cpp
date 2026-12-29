#include "agent/linux/LinuxSystemBusAgentClient.h"
#include "agent/linux/LinuxNetworkRestoreReceipt.h"

#include <openssl/crypto.h>

#include <algorithm>
#include <chrono>
#include <cctype>
#include <limits>
#include <stdexcept>
#include <string_view>
#include <thread>
#include <utility>

namespace devour::agent {
namespace {

constexpr std::size_t MaximumBusNameBytes = 255U;

// The held process shares Qt's system-bus connection across its Connect
// and Stop clients, including while the Connect handler is stalled.
struct HeldConnectAdmission {
    std::mutex mutex;
    std::string requestId;
    std::string nonce;
};
HeldConnectAdmission heldConnectAdmission;

[[nodiscard]] bool isStartupRecoveryStatus(const LocalAgentSessionError error, const std::string_view code)
{
    return (error == LocalAgentSessionError::RecoveryFailure && code == LinuxStartupRecoveryFailedCode) ||
        (error == LocalAgentSessionError::RecoveryRequired && code == LinuxStartupRecoveryPendingCode);
}

void clearWireBytes(LocalAgentWireBytes& bytes) noexcept
{
    if (!bytes.empty()) {
        OPENSSL_cleanse(bytes.data(), bytes.size());
        bytes.clear();
    }
}

[[nodiscard]] bool isHexDigest(const std::string_view value) noexcept
{
    return value.size() == 64U &&
        std::ranges::all_of(value, [](const char character) {
            return (character >= '0' && character <= '9') ||
                (character >= 'a' && character <= 'f') ||
                (character >= 'A' && character <= 'F');
        });
}

[[nodiscard]] bool equalDigest(
    const std::string_view left,
    const std::string_view right) noexcept
{
    if (left.size() != right.size()) {
        return false;
    }
    return std::ranges::equal(
        left,
        right,
        [](const char lhs, const char rhs) {
            return std::tolower(static_cast<unsigned char>(lhs)) ==
                std::tolower(static_cast<unsigned char>(rhs));
        });
}

[[nodiscard]] bool isBusComponent(
    const std::string_view component) noexcept
{
    if (component.empty() ||
        !((component.front() >= 'a' && component.front() <= 'z') ||
          (component.front() >= 'A' && component.front() <= 'Z') ||
          component.front() == '_')) {
        return false;
    }
    return std::ranges::all_of(component, [](const char character) {
        return (character >= 'a' && character <= 'z') ||
            (character >= 'A' && character <= 'Z') ||
            (character >= '0' && character <= '9') ||
            character == '_';
    });
}

[[nodiscard]] bool isWellKnownBusName(
    const std::string_view value) noexcept
{
    if (value.empty() || value.size() > MaximumBusNameBytes ||
        value.front() == ':' || value.find('.') == std::string_view::npos) {
        return false;
    }
    std::size_t start = 0U;
    while (start < value.size()) {
        const std::size_t end = value.find('.', start);
        const std::string_view component = value.substr(
            start,
            end == std::string_view::npos
                ? value.size() - start
                : end - start);
        if (!isBusComponent(component)) {
            return false;
        }
        if (end == std::string_view::npos) {
            return true;
        }
        start = end + 1U;
    }
    return false;
}

[[nodiscard]] bool isObjectPath(const std::string_view value) noexcept
{
    if (value.size() < 2U || value.size() > MaximumBusNameBytes ||
        value.front() != '/' || value.back() == '/') {
        return false;
    }
    std::size_t start = 1U;
    while (start < value.size()) {
        const std::size_t end = value.find('/', start);
        const std::string_view component = value.substr(
            start,
            end == std::string_view::npos
                ? value.size() - start
                : end - start);
        if (!isBusComponent(component)) {
            return false;
        }
        if (end == std::string_view::npos) {
            return true;
        }
        start = end + 1U;
    }
    return false;
}

[[nodiscard]] bool isUniqueOwner(
    const std::string_view value) noexcept
{
    if (value.size() < 3U || value.size() > MaximumBusNameBytes ||
        value.front() != ':') {
        return false;
    }
    return std::ranges::all_of(
        value.substr(1U),
        [](const char character) {
            return (character >= 'a' && character <= 'z') ||
                (character >= 'A' && character <= 'Z') ||
                (character >= '0' && character <= '9') ||
                character == '_' || character == '-' || character == '.';
        });
}

[[nodiscard]] std::int64_t unixMilliseconds()
{
    return std::chrono::duration_cast<std::chrono::milliseconds>(
               std::chrono::system_clock::now().time_since_epoch())
        .count();
}

} // namespace

LinuxSystemBusAgentClient::LinuxSystemBusAgentClient(
    LinuxSystemBusAgentClientConfiguration configuration,
    std::shared_ptr<ILinuxSystemBusAgentTransport> transport)
    : configuration_(std::move(configuration))
    , transport_(std::move(transport))
{
    if (!isWellKnownBusName(configuration_.serviceName) ||
        !isObjectPath(configuration_.objectPath) ||
        !isWellKnownBusName(configuration_.interfaceName) ||
        !isHexDigest(
            configuration_.expectedServerExecutableSha256) ||
        configuration_.expectedServerExecutableSha256 == std::string(64U, '0') ||
        configuration_.requestTimeout <=
            std::chrono::milliseconds::zero() ||
        configuration_.requestTimeout >
            LinuxAgentMaximumDeadlineHorizon ||
        transport_ == nullptr) {
        throw std::invalid_argument(
            "invalid Linux system-bus agent configuration");
    }
}

LocalAgentCapabilities LinuxSystemBusAgentClient::capabilities()
{
    try {
        auto context = requestContext({});
        const std::string requestId = context.requestId;
        auto response = call(
            encodeCapabilitiesRequest(context), requestId);
        if (!response) {
            switch (lastError_) {
            case LinuxSystemBusAgentClientError::BusUnavailable:
            case LinuxSystemBusAgentClientError::ServiceUnavailable:
            case LinuxSystemBusAgentClientError::CallFailure:
                return {.admissionError = LocalAgentError::Unavailable};
            case LinuxSystemBusAgentClientError::ServerIdentityRejected:
            case LinuxSystemBusAgentClientError::PeerChanged:
                return {.admissionError = LocalAgentError::AuthenticationRequired};
            case LinuxSystemBusAgentClientError::InvalidResponse:
            case LinuxSystemBusAgentClientError::MismatchedResponse:
                return {.admissionError = LocalAgentError::InvalidRequest};
            default:
                return {.admissionError = LocalAgentError::Rejected};
            }
        }
        if (response->error != LocalAgentError::None) return {.admissionError = response->error};
        if (!response->capabilities) return {.admissionError = LocalAgentError::InvalidRequest};
        auto result = std::move(*response->capabilities);
        result.admissionError = result.available ? LocalAgentError::None : LocalAgentError::Unavailable;
        return result;
    } catch (...) {
        return {.admissionError = LocalAgentError::Unavailable};
    }
}

AgentEncryptionIdentityResult
LinuxSystemBusAgentClient::encryptionIdentity()
{
    try {
        auto context = requestContext({});
        const std::string requestId = context.requestId;
        auto response = call(
            encodeEncryptionIdentityRequest(context), requestId);
        if (!response.has_value()) {
            return {.error = LocalAgentError::Unavailable};
        }
        if (response->error != LocalAgentError::None ||
            !response->encryptionIdentity.has_value()) {
            return {.error = response->error};
        }
        return {
            .identity = std::move(*response->encryptionIdentity),
            .error = LocalAgentError::None,
        };
    } catch (...) {
        return {.error = LocalAgentError::Unavailable};
    }
}

LocalAgentResult LinuxSystemBusAgentClient::stageProfile(
    StageProfileRequest request)
{
    try {
        auto context = requestContext(
            stageProfileIdempotencyKey(request));
        const std::string requestId = context.requestId;
        auto response = call(
            encodeStageProfileRequest(context, request), requestId);
        if (!response.has_value()) {
            return {.error = LocalAgentError::Unavailable};
        }
        return {.error = response->error};
    } catch (...) {
        return {.error = LocalAgentError::Unavailable};
    }
}

LocalAgentSessionResult LinuxSystemBusAgentClient::connectSession(
    LocalAgentSessionSelection selection,
    std::string idempotencyKey)
{
    return connectSession(std::move(selection), std::move(idempotencyKey), {});
}

LocalAgentSessionResult LinuxSystemBusAgentClient::connectSession(
    LocalAgentSessionSelection selection,
    std::string idempotencyKey,
    SplitTunnelPolicy policy)
{
    if (!isValidSplitTunnelPolicy(policy)) {
        return {.error = LocalAgentError::InvalidRequest};
    }
    if (!policy.routingRulesEnabled && policy != SplitTunnelPolicy{}) {
        return {.error = LocalAgentError::CapabilityUnavailable};
    }
    try {
        if (connectOperation_ != idempotencyKey) {
            connectOperation_ = idempotencyKey;
            connectKillSwitch_ = killSwitchRequested_;
        }
        auto context = requestContext(std::move(idempotencyKey));
        const std::string requestId = context.requestId;
        auto frame = connectKillSwitch_ ? encodeLinuxProtectedConnectSessionRequest(context, selection, policy)
            : policy.routingRulesEnabled ? encodeConnectSessionRequest(context, selection, policy)
                                         : encodeConnectSessionRequest(context, selection);
        auto response = call(std::move(frame), requestId, std::chrono::milliseconds::max(), false, true, true);
        if (!response.has_value()) {
            return {.error = LocalAgentError::Unavailable};
        }
        if (response->error != LocalAgentError::None ||
            !response->session.has_value()) {
            return {.error = response->error};
        }
        return std::move(*response->session);
    } catch (...) {
        return {.error = LocalAgentError::Unavailable};
    }
}

std::optional<TrafficJournalSnapshot> LinuxSystemBusAgentClient::trafficJournal(
    const TrafficJournalQuery& query)
{
    try {
        auto context = requestContext({});
        const std::string requestId = context.requestId;
        auto response = call(
            encodeTrafficJournalRequest(context, query), requestId);
        if (!response.has_value() ||
            response->error != LocalAgentError::None ||
            !response->trafficJournal.has_value()) {
            return std::nullopt;
        }
        return std::move(*response->trafficJournal);
    } catch (...) {
        return std::nullopt;
    }
}

LocalAgentError LinuxSystemBusAgentClient::setDiagnosticsLogging(const bool enabled)
{
    try {
        const auto context = requestContext({});
        // Quitting the window waits for this call, so it does not queue behind
        // a long Connect; the window asks again later.
        const auto response = call(encodeSetDiagnosticsLoggingRequest(context, enabled), context.requestId,
            std::chrono::seconds(3));
        if (!response) return LocalAgentError::Unavailable;
        if (response->error != LocalAgentError::None) return response->error;
        return response->diagnosticsLogging == enabled ? LocalAgentError::None : LocalAgentError::InvalidRequest;
    } catch (...) {
        return LocalAgentError::Unavailable;
    }
}

LocalAgentError LinuxSystemBusAgentClient::eraseDiagnosticLog()
{
    try {
        const auto context = requestContext({});
        const auto response = call(encodeEraseDiagnosticLogRequest(context), context.requestId,
            std::chrono::seconds(3));
        if (!response) return LocalAgentError::Unavailable;
        if (response->error != LocalAgentError::None) return response->error;
        return response->diagnosticsLogging ? LocalAgentError::None : LocalAgentError::InvalidRequest;
    } catch (...) {
        return LocalAgentError::Unavailable;
    }
}

ProtectionSnapshot LinuxSystemBusAgentClient::protectionStatusForOwnerRelease()
{
    ownerReleaseStatusCapabilityRefused_ = false;
    try {
        auto context = requestContext({});
        const std::string requestId = context.requestId;
        auto response = call(encodeProtectionStatusRequest(context, true), requestId, LinuxOwnerReleaseExchange, false, true);
        // Only the pinned agent's own refusal counts; a lost reply never
        // selects the legacy lane.
        ownerReleaseStatusCapabilityRefused_ = response.has_value() &&
            (response->error == LocalAgentError::CapabilityUnavailable ||
                (response->session && isStartupRecoveryStatus(response->session->sessionError,
                    response->session->adapterErrorCode)));
        if (!response.has_value() || response->error != LocalAgentError::None ||
            !response->protection.has_value()) {
            return {};
        }
        return std::move(*response->protection);
    } catch (...) {
        return {};
    }
}

LocalAgentSessionResult LinuxSystemBusAgentClient::disconnectSession(
    std::string idempotencyKey)
{
    try {
        if (linuxHeldConnectProcess.load(std::memory_order_acquire)) {
            for (const auto prefix : {LinuxDisconnectKeyPrefix, LinuxExplicitRecoveryDisconnectKeyPrefix}) {
                if (idempotencyKey.starts_with(prefix)) {
                    idempotencyKey.replace(0U, prefix.size(), LinuxHeldDisconnectKeyPrefix);
                    break;
                }
            }
        }
        const bool ownerRelease = idempotencyKey.starts_with(LinuxOwnerDisconnectKeyPrefix);
        const bool explicitRecoveryRetry = ownerRelease || idempotencyKey.starts_with(LinuxExplicitRecoveryDisconnectKeyPrefix);
        auto context = requestContext(std::move(idempotencyKey));
        const std::string requestId = context.requestId;
        if (ownerRelease) {
            if (ownerReleaseOperation_ != requestId) {
                const std::scoped_lock lock(heldConnectAdmission.mutex);
                ownerReleaseOperation_ = requestId;
                ownerReleaseConnectRequest_ = heldConnectAdmission.requestId;
                ownerReleaseAdmission_ = heldConnectAdmission.nonce;
            }
            if (!ownerReleaseConnectRequest_.empty()) {
                if (const auto peer = acceptedPeer()) {
                    auto nonce = connectAdmission(*peer, ownerReleaseConnectRequest_);
                    if (!nonce.empty()) {
                        ownerReleaseAdmission_ = std::move(nonce);
                        ownerReleaseConnectRequest_.clear();
                    }
                }
            }
            if (!ownerReleaseAdmission_.empty()) context.idempotencyKey += ':' + ownerReleaseAdmission_;
        }
        std::optional<LinuxSystemBusPeerIdentity> respondingPeer;
        auto response = call(
            encodeDisconnectSessionRequest(context), requestId, std::chrono::milliseconds::max(), ownerRelease, true,
            false, &respondingPeer);
        if (!response.has_value()) {
            if (ownerRelease && !ownerReleaseAdmission_.empty() && lastError_ == LinuxSystemBusAgentClientError::CallFailure) {
                // Independent PolicyKit authorization can release an idle
                // guard after ordinary teardown revoked this admission. The
                // backend refuses this operation while native work is owned.
                const auto idle = releaseProtection("release-protection:" + requestId);
                if (idle.succeeded() && idle.state == LocalAgentConnectionState::Disconnected &&
                    !idle.selection && idle.adapterErrorCode.empty()) return idle;
            }
            return {.error = LocalAgentError::Unavailable};
        }
        if (response->error != LocalAgentError::None) {
            return {.error = response->error};
        }
        if (!response->session) {
            lastError_ = LinuxSystemBusAgentClientError::InvalidResponse;
            return {.error = LocalAgentError::InvalidRequest};
        }
        if (explicitRecoveryRetry && isStartupRecoveryStatus(response->session->sessionError, response->session->adapterErrorCode) &&
            (!ownerRelease || response->session->adapterErrorCode == LinuxStartupRecoveryFailedCode))
            return retryStartupRecovery(context, *response->session, std::move(respondingPeer), ownerRelease);
        return std::move(*response->session);
    } catch (...) {
        return {.error = LocalAgentError::Unavailable};
    }
}

LocalAgentSessionResult LinuxSystemBusAgentClient::sessionStatus()
{
    try {
        auto context = requestContext({});
        const std::string requestId = context.requestId;
        auto response = call(
            encodeSessionStatusRequest(context), requestId, std::chrono::milliseconds::max(), false, true);
        if (!response.has_value()) {
            return {.error = LocalAgentError::Unavailable};
        }
        if (response->error != LocalAgentError::None) {
            return {.error = response->error};
        }
        if (!response->session) {
            lastError_ = LinuxSystemBusAgentClientError::InvalidResponse;
            return {.error = LocalAgentError::InvalidRequest};
        }
        return std::move(*response->session);
    } catch (...) {
        return {.error = LocalAgentError::Unavailable};
    }
}

LocalAgentSessionResult LinuxSystemBusAgentClient::releaseProtection(
    std::string idempotencyKey)
{
    try {
        auto context = requestContext(std::move(idempotencyKey));
        const std::string requestId = context.requestId;
        auto response = call(encodeReleaseProtectionRequest(context), requestId, std::chrono::milliseconds::max(), false, true);
        if (!response.has_value()) {
            return {.error = LocalAgentError::Unavailable};
        }
        if (response->error != LocalAgentError::None) {
            return {.error = response->error};
        }
        if (!response->session.has_value()) {
            lastError_ = LinuxSystemBusAgentClientError::InvalidResponse;
            return {.error = LocalAgentError::InvalidRequest};
        }
        return std::move(*response->session);
    } catch (...) {
        return {.error = LocalAgentError::Unavailable};
    }
}

LinuxExplicitStopResult LinuxSystemBusAgentClient::stopAndRestoreNetwork(const std::string& operationId)
{
    if (linuxHeldConnectProcess.load(std::memory_order_acquire)) return {};
    LinuxExplicitStopResult result;
    const auto native = [&] {
        struct RestoreDeadline {
            LinuxAgentClock::time_point previous;
            ~RestoreDeadline() { linuxOwnerReleaseDeadline = previous; }
        } restore{linuxOwnerReleaseDeadline};
        linuxOwnerReleaseDeadline = (std::min)(restore.previous, LinuxAgentClock::now() + LinuxExplicitStopNativeBudget);
        const auto clean = [](const LocalAgentSessionResult& value) {
            return value.succeeded() && value.adapterErrorCode.empty() &&
                value.state == LocalAgentConnectionState::Disconnected && !value.selection;
        };
        result.stage = 1U;
        result.session = disconnectSession(std::string(LinuxExplicitRecoveryDisconnectKeyPrefix) + operationId);
        if (!clean(result.session)) return false;
        result.stage = 2U;
        result.session = releaseProtection("release-protection:" + operationId);
        if (!clean(result.session)) return false;
        result.stage = 3U;
        result.session = sessionStatus();
        return clean(result.session);
    };
    result.confirmed = native();
    if (!result.confirmed) {
        result.stage = 5U;
        result.restore = restoreNetwork();
        result.confirmed = result.restore->status == LinuxNetworkRestoreStatus::Restored;
        if (result.confirmed) result.session = {};
    }
    return result;
}

LinuxNetworkRestoreResult LinuxSystemBusAgentClient::restoreNetwork()
{
    try {
        // Only the explicit Stop/Restore lane can activate the separate unit.
        if (linuxHeldConnectProcess.load(std::memory_order_acquire) ||
            !transport_->activateNetworkRestore(LinuxNetworkRestoreActivationWait)) return {};
        const auto peer = acceptedPeer(LinuxNetworkRestoreService);
        if (!peer) return {};
        const auto id = requestIds_.nextUuid();
        const LocalAgentWireBytes request(id.begin(), id.end());
        const auto reply = transport_->invoke(*peer, LinuxNetworkRestorePath, LinuxNetworkRestoreService,
            LinuxNetworkRestoreMethod, request, LinuxNetworkRestoreCallWait);
        if (!reply || reply->empty() || acceptedPeer(LinuxNetworkRestoreService) != peer) return {};
        return decodeLinuxNetworkRestoreReply({reinterpret_cast<const char*>(reply->data()), reply->size()});
    } catch (...) {
    }
    return {};
}

LocalAgentHealthResult LinuxSystemBusAgentClient::sessionHealth()
{
    return readSessionHealth(false);
}

LocalAgentHealthResult LinuxSystemBusAgentClient::counterHealth()
{
    return readSessionHealth(true);
}

LocalAgentHealthResult LinuxSystemBusAgentClient::readSessionHealth(const bool includeEgress)
{
    try {
        auto context = requestContext({});
        const std::string requestId = context.requestId;
        auto response = call(includeEgress ? encodeEgressProofRequest(context, LocalAgentCommand::EgressHealth)
                                          : encodeSessionHealthRequest(context), requestId);
        if (!response.has_value()) {
            return {.error = LocalAgentError::Unavailable};
        }
        if (response->error != LocalAgentError::None) return {.error = response->error};
        if (includeEgress && response->counterHealth) return std::move(*response->counterHealth);
        // Earlier Linux agents return plain health to the same read.
        return response->health ? std::move(*response->health)
                                : LocalAgentHealthResult{.error = LocalAgentError::Unavailable};
    } catch (...) {
        return {.error = LocalAgentError::Unavailable};
    }
}

LocalAgentTunnelRouteResult LinuxSystemBusAgentClient::tunnelRoute()
{
    try {
        const auto context = requestContext({});
        auto response = call(encodeGetTunnelRouteRequest(context), context.requestId);
        if (!response) return {.error = LocalAgentError::Unavailable};
        if (response->error != LocalAgentError::None) return {.error = response->error};
        if (!response->tunnelRoute) {
            lastError_ = LinuxSystemBusAgentClientError::InvalidResponse;
            return {.error = LocalAgentError::InvalidRequest};
        }
        return {.route = std::move(response->tunnelRoute)};
    } catch (...) {
        return {.error = LocalAgentError::Unavailable};
    }
}

std::optional<LocalAgentWireResponse>
LinuxSystemBusAgentClient::call(
    LocalAgentWireBytes frame,
    const std::string& requestId,
    const std::chrono::milliseconds maximumWait, const bool ownerRelease,
    const bool reportStartupRecovery, const bool connect,
    std::optional<LinuxSystemBusPeerIdentity>* const respondingPeer)
{
    lastError_ = LinuxSystemBusAgentClientError::None;
    lastIdentityFailure_ = LinuxAgentIdentityFailure::None;
    if (frame.empty() || frame.size() > MaximumAgentRequestBytes) {
        lastError_ = LinuxSystemBusAgentClientError::InvalidResponse;
        clearWireBytes(frame);
        return std::nullopt;
    }
    const auto exchangeTimeout = [&] {
        const auto ordinaryTimeout = (std::min)(configuration_.requestTimeout, maximumWait);
        if (linuxOwnerReleaseDeadline == LinuxAgentClock::time_point::max()) return ordinaryTimeout;
        const auto scopedTimeout = maximumWait == std::chrono::milliseconds::max() &&
            (ownerRelease || linuxHeldConnectProcess.load(std::memory_order_acquire))
            ? (std::min)(ordinaryTimeout, LinuxOwnerReleaseExchange) : ordinaryTimeout;
        return (std::min)({scopedTimeout,
            std::chrono::ceil<std::chrono::milliseconds>(linuxOwnerReleaseDeadline - LinuxAgentClock::now())});
    };
    const auto peer = linuxAgentCallCancelled() ? std::nullopt : acceptedPeer();
    if (!peer.has_value()) {
        clearWireBytes(frame);
        return std::nullopt;
    }
    const bool trackAdmission = connect && linuxHeldConnectProcess.load(std::memory_order_acquire);
    if (trackAdmission) {
        const std::scoped_lock lock(heldConnectAdmission.mutex);
        heldConnectAdmission.requestId = requestId;
    }
    auto responseFrame = transport_->invoke(
        *peer,
        configuration_.objectPath,
        configuration_.interfaceName,
        std::string(LinuxAgentExchangeMethod),
        frame,
        exchangeTimeout());
    clearWireBytes(frame);
    if (!responseFrame.has_value()) {
        lastError_ = LinuxSystemBusAgentClientError::CallFailure;
        return std::nullopt;
    }
    if (!peerStillAccepted(*peer)) {
        clearWireBytes(*responseFrame);
        return std::nullopt;
    }
    auto decoded = decodeLocalAgentResponse(*responseFrame);
    clearWireBytes(*responseFrame);
    if (!decoded.decoded()) {
        lastError_ = LinuxSystemBusAgentClientError::InvalidResponse;
        return std::nullopt;
    }
    if (decoded.value->requestId != requestId) {
        lastError_ = LinuxSystemBusAgentClientError::MismatchedResponse;
        return std::nullopt;
    }
    if (respondingPeer) *respondingPeer = peer;
    if (decoded.value->health && !decoded.value->health->snapshot &&
        isStartupRecoveryStatus(decoded.value->health->sessionError, decoded.value->health->adapterErrorCode)) {
        // The pinned peer can report a stateless refusal when its normal
        // acknowledgement lane cannot run.
        if (reportStartupRecovery)
            return LocalAgentWireResponse{.requestId = requestId, .session = LocalAgentSessionResult{
                .sessionError = decoded.value->health->sessionError,
                .adapterErrorCode = std::move(decoded.value->health->adapterErrorCode),
                .state = LocalAgentConnectionState::CleanupRequired}};
        return LocalAgentWireResponse{.requestId = requestId, .error = LocalAgentError::Unavailable};
    }
    if (!ownerRelease && linuxAgentReplyIsStateless(*decoded.value))
        return std::move(*decoded.value);
    if (trackAdmission && decoded.value->session && decoded.value->session->succeeded()) {
        auto nonce = connectAdmission(*peer, requestId);
        if (!nonce.empty()) {
            const std::scoped_lock lock(heldConnectAdmission.mutex);
            if (heldConnectAdmission.requestId == requestId) heldConnectAdmission.nonce = std::move(nonce);
        }
    }

    auto acknowledgement = encodeResponseAcknowledgement(requestId);
    auto receiptFrame = transport_->invoke(
        *peer,
        configuration_.objectPath,
        configuration_.interfaceName,
        std::string(LinuxAgentAcknowledgeMethod),
        acknowledgement,
        exchangeTimeout());
    clearWireBytes(acknowledgement);
    if (!receiptFrame.has_value()) {
        lastError_ =
            LinuxSystemBusAgentClientError::AcknowledgementFailure;
        return std::nullopt;
    }
    if (!peerStillAccepted(*peer)) {
        clearWireBytes(*receiptFrame);
        return std::nullopt;
    }
    if (ownerRelease) {
        auto snapshot = decodeLocalAgentResponse(*receiptFrame);
        clearWireBytes(*receiptFrame);
        if (snapshot.decoded() && snapshot.value->requestId == requestId) {
            if (snapshot.value->session) return std::move(*snapshot.value);
            if (snapshot.value->health && !snapshot.value->health->snapshot &&
                snapshot.value->health->sessionError == LocalAgentSessionError::RecoveryRequired)
                return LocalAgentWireResponse{.requestId = requestId, .session = LocalAgentSessionResult{
                    .sessionError = LocalAgentSessionError::RecoveryRequired,
                    .adapterErrorCode = std::move(snapshot.value->health->adapterErrorCode),
                    .state = LocalAgentConnectionState::CleanupRequired}};
        }
        lastError_ = LinuxSystemBusAgentClientError::AcknowledgementFailure;
        return std::nullopt;
    }
    const auto receipt =
        decodeResponseAcknowledgementReceipt(*receiptFrame);
    clearWireBytes(*receiptFrame);
    if (!receipt.decoded() || *receipt.value != requestId) {
        lastError_ =
            LinuxSystemBusAgentClientError::AcknowledgementFailure;
        return std::nullopt;
    }
    return std::move(*decoded.value);
}

std::string LinuxSystemBusAgentClient::connectAdmission(const LinuxSystemBusPeerIdentity& peer,
    const std::string& requestId)
{
    const LocalAgentWireBytes frame(requestId.begin(), requestId.end());
    const auto reply = transport_->invoke(peer, configuration_.objectPath, configuration_.interfaceName,
        std::string(LinuxConnectAdmissionMethod), frame, LinuxOwnerReleaseExchange);
    if (!reply || reply->size() != LinuxAdmissionNonceBytes ||
        !std::ranges::all_of(*reply, [](const std::uint8_t digit) {
            return (digit >= '0' && digit <= '9') || (digit >= 'a' && digit <= 'f');
        }) || !peerStillAccepted(peer)) return {};
    return std::string(reply->begin(), reply->end());
}

LocalAgentSessionResult LinuxSystemBusAgentClient::retryStartupRecovery(const LocalAgentRequestContext& context,
    const LocalAgentSessionResult& failure, std::optional<LinuxSystemBusPeerIdentity> respondingPeer, const bool ownerRelease)
{
    struct RestoreDeadline {
        LinuxAgentClock::time_point previous;
        ~RestoreDeadline() { linuxOwnerReleaseDeadline = previous; }
    } restore{linuxOwnerReleaseDeadline};
    linuxOwnerReleaseDeadline = (std::min)(restore.previous, LinuxAgentClock::now() + LinuxStartupRecoveryRetryWait);
    auto status = failure;
    std::optional<LinuxSystemBusPeerIdentity> predecessor;
    while (!linuxAgentCallCancelled()) {
        if (status.adapterErrorCode == LinuxStartupRecoveryFailedCode && respondingPeer && !predecessor) {
            predecessor = std::move(respondingPeer);
            auto retry = requestContext(context.idempotencyKey);
            retry.requestId = context.requestId;
            const auto reply = transport_->invoke(*predecessor, configuration_.objectPath, configuration_.interfaceName,
                std::string(LinuxRetryStartupRecoveryMethod), encodeDisconnectSessionRequest(retry), LinuxAuthorizedExchange);
            if (reply == LocalAgentWireBytes{'0'} && peerStillAccepted(*predecessor))
                return {.error = LocalAgentError::AuthenticationRequired};
            // The reply can be lost to automatic or authorized retirement.
            // The superseded generation cannot supply this Stop's outcome.
            status = {.error = LocalAgentError::Unavailable};
        }
        std::this_thread::sleep_until((std::min)(linuxOwnerReleaseDeadline, LinuxAgentClock::now() + LinuxOwnerLossPoll));
        const auto replacement = acceptedPeer();
        if (!replacement || (predecessor && *replacement == *predecessor)) continue;
        auto disconnect = requestContext(context.idempotencyKey);
        disconnect.requestId = context.requestId;
        respondingPeer.reset();
        const auto response = call(encodeDisconnectSessionRequest(disconnect), disconnect.requestId,
            LinuxAuthorizedExchange, ownerRelease, true, false, &respondingPeer);
        if (response && response->session && (!predecessor || respondingPeer != predecessor)) {
            status = *response->session;
            if (status.adapterErrorCode == LinuxStartupRecoveryPendingCode) continue;
            if (status.adapterErrorCode != LinuxStartupRecoveryFailedCode || predecessor) return status;
        }
        if (response && response->error != LocalAgentError::None) return {.error = response->error};
    }
    return status;
}

std::optional<LinuxSystemBusPeerIdentity>
LinuxSystemBusAgentClient::acceptedPeer(const std::string& serviceName)
{
    if (!transport_->connected()) {
        lastError_ = LinuxSystemBusAgentClientError::BusUnavailable;
        lastIdentityFailure_ = LinuxAgentIdentityFailure::BusUnavailable;
        return std::nullopt;
    }
    auto resolved = transport_->resolvePeer(serviceName);
    if (!resolved.peer.has_value()) {
        lastIdentityFailure_ = resolved.failure == LinuxAgentIdentityFailure::None
            ? LinuxAgentIdentityFailure::OwnerUnavailable : resolved.failure;
        lastError_ = lastIdentityFailure_ == LinuxAgentIdentityFailure::ServiceAbsent
            ? LinuxSystemBusAgentClientError::ServiceUnavailable
            : lastIdentityFailure_ == LinuxAgentIdentityFailure::BusUnavailable
                ? LinuxSystemBusAgentClientError::BusUnavailable
                : LinuxSystemBusAgentClientError::ServerIdentityRejected;
        return std::nullopt;
    }
    auto peer = std::move(resolved.peer);
    if (!isUniqueOwner(peer->uniqueOwner) || peer->uid != 0U ||
        peer->pid == 0U || !isHexDigest(peer->executableSha256) ||
        !equalDigest(
            peer->executableSha256,
            configuration_.expectedServerExecutableSha256)) {
        lastError_ = LinuxSystemBusAgentClientError::ServerIdentityRejected;
        lastIdentityFailure_ = peer->uid != 0U ? LinuxAgentIdentityFailure::NonRootOwner
            : peer->pid == 0U ? LinuxAgentIdentityFailure::InvalidPid
            : !isUniqueOwner(peer->uniqueOwner) ? LinuxAgentIdentityFailure::InvalidOwner
            : LinuxAgentIdentityFailure::HashMismatch;
        transport_->identityRejected(lastIdentityFailure_);
        return std::nullopt;
    }
    return peer;
}

bool LinuxSystemBusAgentClient::peerStillAccepted(
    const LinuxSystemBusPeerIdentity& expected)
{
    const auto current = acceptedPeer();
    if (!current.has_value()) {
        return false;
    }
    if (*current != expected) {
        lastError_ = LinuxSystemBusAgentClientError::PeerChanged;
        lastIdentityFailure_ = LinuxAgentIdentityFailure::OwnerChanged;
        transport_->identityRejected(lastIdentityFailure_);
        return false;
    }
    return true;
}

LocalAgentRequestContext LinuxSystemBusAgentClient::requestContext(
    std::string idempotencyKey)
{
    auto budget = configuration_.requestTimeout;
    if (linuxOwnerReleaseDeadline != LinuxAgentClock::time_point::max()) {
        // If service dispatch is delayed, obsolete retries must expire
        // before they can occupy the service's mutation lane.
        budget = (std::min)({budget, LinuxOwnerReleaseRequestLifetime,
            std::chrono::ceil<std::chrono::milliseconds>(linuxOwnerReleaseDeadline - LinuxAgentClock::now())});
    }
    const auto timeout = budget.count();
    const auto now = unixMilliseconds();
    if (timeout <= 0 || now < 0 ||
        timeout >
            (std::numeric_limits<std::int64_t>::max)() - now) {
        throw std::runtime_error("invalid request deadline");
    }
    // The acknowledgement carries only a request ID. Keep it bound to the
    // same release nonce when issuing a fresh request deadline after loss.
    auto requestId = idempotencyKey.starts_with(LinuxOwnerDisconnectKeyPrefix)
        ? idempotencyKey.substr(LinuxOwnerDisconnectKeyPrefix.size())
        : requestIds_.nextUuid();
    return {
        .requestId = std::move(requestId),
        .deadlineUnixMilliseconds = now + timeout,
        .idempotencyKey = std::move(idempotencyKey),
    };
}

LinuxSystemBusAgentClientError
LinuxSystemBusAgentClient::lastError() const noexcept
{
    return lastError_;
}

LinuxAgentIdentityFailure LinuxSystemBusAgentClient::lastIdentityFailure() const noexcept
{
    return lastIdentityFailure_;
}

} // namespace devour::agent
