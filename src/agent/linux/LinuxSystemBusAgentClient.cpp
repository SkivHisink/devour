#include "agent/linux/LinuxSystemBusAgentClient.h"

#include <openssl/crypto.h>

#include <algorithm>
#include <chrono>
#include <cctype>
#include <limits>
#include <stdexcept>
#include <string_view>
#include <utility>

namespace devour::agent {
namespace {

constexpr std::size_t MaximumBusNameBytes = 255U;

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
    try {
        auto context = requestContext(std::move(idempotencyKey));
        const std::string requestId = context.requestId;
        auto response = call(
            encodeConnectSessionRequest(context, selection), requestId);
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

LocalAgentSessionResult LinuxSystemBusAgentClient::connectSession(
    LocalAgentSessionSelection selection,
    std::string idempotencyKey,
    SplitTunnelPolicy policy)
{
    if (!isValidSplitTunnelPolicy(policy)) {
        return {.error = LocalAgentError::InvalidRequest};
    }
    if (!policy.routingRulesEnabled) {
        if (policy != SplitTunnelPolicy{}) {
            return {.error = LocalAgentError::CapabilityUnavailable};
        }
        return connectSession(std::move(selection), std::move(idempotencyKey));
    }
    try {
        auto context = requestContext(std::move(idempotencyKey));
        const std::string requestId = context.requestId;
        auto response = call(
            encodeConnectSessionRequest(context, selection, policy), requestId);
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

ProtectionSnapshot LinuxSystemBusAgentClient::protectionStatusForOwnerRelease()
{
    ownerReleaseStatusCapabilityRefused_ = false;
    try {
        auto context = requestContext({});
        const std::string requestId = context.requestId;
        auto response = call(encodeProtectionStatusRequest(context, true), requestId);
        // Only the pinned agent's own refusal counts; a lost reply never
        // selects the legacy lane.
        ownerReleaseStatusCapabilityRefused_ = response.has_value() &&
            response->error == LocalAgentError::CapabilityUnavailable;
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
        auto context = requestContext(std::move(idempotencyKey));
        const std::string requestId = context.requestId;
        auto response = call(
            encodeDisconnectSessionRequest(context), requestId);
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

LocalAgentSessionResult LinuxSystemBusAgentClient::sessionStatus()
{
    try {
        auto context = requestContext({});
        const std::string requestId = context.requestId;
        auto response = call(
            encodeSessionStatusRequest(context), requestId);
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

LocalAgentSessionResult LinuxSystemBusAgentClient::releaseProtection(
    std::string idempotencyKey)
{
    try {
        auto context = requestContext(std::move(idempotencyKey));
        const std::string requestId = context.requestId;
        auto response = call(encodeReleaseProtectionRequest(context), requestId);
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

LocalAgentHealthResult LinuxSystemBusAgentClient::sessionHealth()
{
    try {
        auto context = requestContext({});
        const std::string requestId = context.requestId;
        auto response = call(
            encodeSessionHealthRequest(context), requestId);
        if (!response.has_value()) {
            return {.error = LocalAgentError::Unavailable};
        }
        if (response->error != LocalAgentError::None ||
            !response->health.has_value()) {
            return {.error = response->error};
        }
        return std::move(*response->health);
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
    const std::string& requestId)
{
    lastError_ = LinuxSystemBusAgentClientError::None;
    lastIdentityFailure_ = LinuxAgentIdentityFailure::None;
    if (frame.empty() || frame.size() > MaximumAgentRequestBytes) {
        lastError_ = LinuxSystemBusAgentClientError::InvalidResponse;
        clearWireBytes(frame);
        return std::nullopt;
    }
    const auto peer = acceptedPeer();
    if (!peer.has_value()) {
        clearWireBytes(frame);
        return std::nullopt;
    }
    auto responseFrame = transport_->invoke(
        *peer,
        configuration_.objectPath,
        configuration_.interfaceName,
        std::string(LinuxAgentExchangeMethod),
        frame,
        configuration_.requestTimeout);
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

    auto acknowledgement = encodeResponseAcknowledgement(requestId);
    auto receiptFrame = transport_->invoke(
        *peer,
        configuration_.objectPath,
        configuration_.interfaceName,
        std::string(LinuxAgentAcknowledgeMethod),
        acknowledgement,
        configuration_.requestTimeout);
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

std::optional<LinuxSystemBusPeerIdentity>
LinuxSystemBusAgentClient::acceptedPeer()
{
    if (!transport_->connected()) {
        lastError_ = LinuxSystemBusAgentClientError::BusUnavailable;
        lastIdentityFailure_ = LinuxAgentIdentityFailure::BusUnavailable;
        return std::nullopt;
    }
    auto resolved = transport_->resolvePeer(configuration_.serviceName);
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
    const auto timeout = configuration_.requestTimeout.count();
    const auto now = unixMilliseconds();
    if (timeout <= 0 || now < 0 ||
        timeout >
            (std::numeric_limits<std::int64_t>::max)() - now) {
        throw std::runtime_error("invalid request deadline");
    }
    return {
        .requestId = requestIds_.nextUuid(),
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
