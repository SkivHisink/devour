#include "agent/linux/LinuxPrivilegedAgentService.h"

#include <openssl/crypto.h>
#include <openssl/evp.h>

#include <algorithm>
#include <chrono>
#include <limits>
#include <stdexcept>
#include <string_view>
#include <utility>

namespace devour::agent {
namespace {

constexpr std::size_t MaximumUniqueSenderBytes = 255U;

void clearWireBytes(LocalAgentWireBytes& bytes) noexcept
{
    if (!bytes.empty()) {
        OPENSSL_cleanse(bytes.data(), bytes.size());
        bytes.clear();
    }
}

[[nodiscard]] std::optional<LocalAgentPayloadDigest> frameDigest(
    const LocalAgentWireBytes& frame) noexcept
{
    if (frame.empty() || frame.size() > MaximumAgentRequestBytes) {
        return std::nullopt;
    }
    LocalAgentPayloadDigest digest{};
    unsigned int digestLength = 0U;
    if (EVP_Digest(
            frame.data(),
            frame.size(),
            digest.data(),
            &digestLength,
            EVP_sha256(),
            nullptr) != 1 ||
        digestLength != digest.size()) {
        return std::nullopt;
    }
    return digest;
}

[[nodiscard]] bool equalDigest(
    const LocalAgentPayloadDigest& left,
    const LocalAgentPayloadDigest& right) noexcept
{
    return CRYPTO_memcmp(left.data(), right.data(), left.size()) == 0;
}

[[nodiscard]] std::int64_t systemUnixMilliseconds()
{
    return std::chrono::duration_cast<std::chrono::milliseconds>(
               std::chrono::system_clock::now().time_since_epoch())
        .count();
}

[[nodiscard]] LinuxAgentAuthorizationAction actionFor(
    const LocalAgentCommand command) noexcept
{
    switch (command) {
    case LocalAgentCommand::Capabilities:
        return LinuxAgentAuthorizationAction::None;
    case LocalAgentCommand::EncryptionIdentity:
    case LocalAgentCommand::StageProfile:
        return LinuxAgentAuthorizationAction::StageProfile;
    case LocalAgentCommand::ConnectSession:
    case LocalAgentCommand::SessionStatus:
    case LocalAgentCommand::SessionHealth:
    case LocalAgentCommand::GetTunnelRoute:
    case LocalAgentCommand::ConnectOpenVpnLan:
    case LocalAgentCommand::OpenVpnLanStatus:
    case LocalAgentCommand::TrafficJournal:
        return LinuxAgentAuthorizationAction::Connect;
    case LocalAgentCommand::DisconnectSession:
    case LocalAgentCommand::ReleaseProtection:
    case LocalAgentCommand::DisconnectOpenVpnLan:
    case LocalAgentCommand::ReleaseOpenVpnLanProtection:
        return LinuxAgentAuthorizationAction::Disconnect;
    }
    return LinuxAgentAuthorizationAction::Connect;
}

[[nodiscard]] LocalAgentError authorizationError(
    const LinuxAgentAuthorizationResult result) noexcept
{
    switch (result) {
    case LinuxAgentAuthorizationResult::Authorized:
        return LocalAgentError::None;
    case LinuxAgentAuthorizationResult::AuthenticationRequired:
        return LocalAgentError::AuthenticationRequired;
    case LinuxAgentAuthorizationResult::Denied:
        return LocalAgentError::Rejected;
    case LinuxAgentAuthorizationResult::Unavailable:
        return LocalAgentError::Unavailable;
    }
    return LocalAgentError::Unavailable;
}

} // namespace

bool isCanonicalLinuxUniqueSender(
    const std::string_view value) noexcept
{
    return value.size() >= 3U &&
        value.size() <= MaximumUniqueSenderBytes &&
        value.front() == ':' &&
        std::ranges::all_of(
            value.substr(1U),
            [](const char character) {
                return (character >= 'a' && character <= 'z') ||
                    (character >= 'A' && character <= 'Z') ||
                    (character >= '0' && character <= '9') ||
                    character == '_' || character == '-' ||
                    character == '.';
            });
}

LinuxPrivilegedAgentService::LinuxPrivilegedAgentService(
    LinuxPrivilegedAgentServiceConfiguration configuration,
    std::shared_ptr<ILinuxAgentAuthorizer> authorizer,
    std::shared_ptr<ILinuxPrivilegedAgentBackend> backend)
    : configuration_(std::move(configuration))
    , authorizer_(std::move(authorizer))
    , backend_(std::move(backend))
{
    if (configuration_.maximumDeadlineHorizon <=
            std::chrono::milliseconds::zero() ||
        configuration_.maximumDeadlineHorizon >
            LinuxAgentMaximumDeadlineHorizon ||
        configuration_.maximumPendingCallers == 0U ||
        configuration_.maximumPendingCallers > 64U ||
        authorizer_ == nullptr || backend_ == nullptr) {
        throw std::invalid_argument(
            "invalid Linux privileged-agent service configuration");
    }
    if (!configuration_.nowUnixMilliseconds) {
        configuration_.nowUnixMilliseconds = systemUnixMilliseconds;
    }
}

LinuxPrivilegedAgentService::~LinuxPrivilegedAgentService()
{
    std::scoped_lock lock(mutex_);
    for (auto& [sender, pending] : pending_) {
        if (pending.backendInvoked) {
            backend_->abandon(sender, pending.requestId);
        }
        clearWireBytes(pending.responseFrame);
    }
}

LinuxPrivilegedAgentServiceReply
LinuxPrivilegedAgentService::exchange(
    std::string uniqueSender,
    LocalAgentWireBytes frame)
{
    if (!isCanonicalLinuxUniqueSender(uniqueSender)) {
        clearWireBytes(frame);
        return {
            .error =
                LinuxPrivilegedAgentServiceError::InvalidSender};
    }
    const auto digest = frameDigest(frame);
    if (!digest.has_value()) {
        clearWireBytes(frame);
        return {
            .error = LinuxPrivilegedAgentServiceError::InvalidFrame};
    }
    auto decoded = decodeLocalAgentRequest(frame);
    clearWireBytes(frame);
    if (!decoded.decoded()) {
        return {
            .error = LinuxPrivilegedAgentServiceError::InvalidFrame};
    }

    std::scoped_lock lock(mutex_);
    std::int64_t now = -1;
    try {
        now = configuration_.nowUnixMilliseconds();
    } catch (...) {
        return {
            .error = LinuxPrivilegedAgentServiceError::BackendFailure};
    }
    pruneExpired(now);
    const std::int64_t horizon =
        configuration_.maximumDeadlineHorizon.count();
    if (now < 0 || horizon <= 0 ||
        decoded.value->context.deadlineUnixMilliseconds <= now ||
        decoded.value->context.deadlineUnixMilliseconds - now >
            horizon) {
        return {
            .error =
                LinuxPrivilegedAgentServiceError::DeadlineRejected};
    }

    const auto existing = pending_.find(uniqueSender);
    if (existing != pending_.end()) {
        if (!equalDigest(existing->second.requestDigest, *digest) ||
            existing->second.requestId != decoded.value->context.requestId) {
            return {.error = LinuxPrivilegedAgentServiceError::Conflict};
        }
        if (decoded.value->command != LocalAgentCommand::GetTunnelRoute) {
            return {
                .frame = existing->second.responseFrame,
                .error = LinuxPrivilegedAgentServiceError::None,
            };
        }
        // Route tuples are current native evidence, not replayable mutation
        // results. Reauthorize and inspect again if the response is retried.
        clearWireBytes(existing->second.responseFrame);
        pending_.erase(existing);
    }
    if (pending_.size() >= configuration_.maximumPendingCallers) {
        return {
            .error =
                LinuxPrivilegedAgentServiceError::CapacityExceeded};
    }

    const std::string requestId = decoded.value->context.requestId;
    const std::int64_t deadline =
        decoded.value->context.deadlineUnixMilliseconds;
    const LinuxAgentAuthorizationAction action =
        actionFor(decoded.value->command);
    LocalAgentWireResponse response{.requestId = requestId};
    bool backendInvoked = false;
    if (action != LinuxAgentAuthorizationAction::None) {
        try {
            const LinuxAgentAuthorizationResult authorization =
                authorizer_->authorize(uniqueSender, action, false);
            response.error = authorizationError(authorization);
        } catch (...) {
            response.error = LocalAgentError::Unavailable;
        }
    }
    if (response.error == LocalAgentError::None) {
        try {
            response = backend_->handle(
                uniqueSender, std::move(*decoded.value));
            backendInvoked = true;
        } catch (...) {
            backend_->abandon(uniqueSender, requestId);
            return {
                .error =
                    LinuxPrivilegedAgentServiceError::BackendFailure};
        }
        if (response.requestId != requestId) {
            backend_->abandon(uniqueSender, requestId);
            return {
                .error =
                    LinuxPrivilegedAgentServiceError::BackendFailure};
        }
    }
    LocalAgentWireBytes responseFrame;
    try {
        responseFrame = encodeLocalAgentResponse(response);
    } catch (...) {
        if (backendInvoked) {
            backend_->abandon(uniqueSender, requestId);
        }
        return {
            .error = LinuxPrivilegedAgentServiceError::BackendFailure};
    }
    if (responseFrame.empty() ||
        responseFrame.size() > MaximumAgentRequestBytes) {
        if (backendInvoked) {
            backend_->abandon(uniqueSender, requestId);
        }
        clearWireBytes(responseFrame);
        return {
            .error = LinuxPrivilegedAgentServiceError::BackendFailure};
    }
    try {
        pending_.emplace(
            uniqueSender,
            PendingResponse{
                .requestDigest = *digest,
                .requestId = requestId,
                .action = action,
                .deadlineUnixMilliseconds = deadline,
                .responseFrame = responseFrame,
                .backendInvoked = backendInvoked,
            });
    } catch (...) {
        if (backendInvoked) {
            backend_->abandon(uniqueSender, requestId);
        }
        clearWireBytes(responseFrame);
        return {
            .error = LinuxPrivilegedAgentServiceError::BackendFailure};
    }
    return {
        .frame = std::move(responseFrame),
        .error = LinuxPrivilegedAgentServiceError::None,
    };
}

LinuxPrivilegedAgentServiceReply
LinuxPrivilegedAgentService::acknowledge(
    std::string uniqueSender,
    LocalAgentWireBytes frame)
{
    if (!isCanonicalLinuxUniqueSender(uniqueSender)) {
        clearWireBytes(frame);
        return {
            .error =
                LinuxPrivilegedAgentServiceError::InvalidSender};
    }
    const auto decoded = decodeResponseAcknowledgement(frame);
    clearWireBytes(frame);
    if (!decoded.decoded()) {
        return {
            .error = LinuxPrivilegedAgentServiceError::InvalidFrame};
    }

    std::scoped_lock lock(mutex_);
    std::int64_t now = -1;
    try {
        now = configuration_.nowUnixMilliseconds();
    } catch (...) {
        return {
            .error = LinuxPrivilegedAgentServiceError::BackendFailure};
    }
    pruneExpired(now);
    const auto pending = pending_.find(uniqueSender);
    if (pending == pending_.end() ||
        pending->second.requestId != *decoded.value ||
        pending->second.deadlineUnixMilliseconds <= now) {
        return {
            .error = LinuxPrivilegedAgentServiceError::
                AcknowledgementRejected};
    }
    if (pending->second.backendInvoked &&
        pending->second.action !=
            LinuxAgentAuthorizationAction::None) {
        LinuxAgentAuthorizationResult authorization{
            LinuxAgentAuthorizationResult::Unavailable};
        try {
            authorization = authorizer_->authorize(
                uniqueSender, pending->second.action, false);
        } catch (...) {
        }
        if (authorization !=
            LinuxAgentAuthorizationResult::Authorized) {
            return {
                .error = LinuxPrivilegedAgentServiceError::
                    AuthorizationFailure};
        }
    }
    if (pending->second.backendInvoked) {
        try {
            if (!backend_->acknowledge(
                    uniqueSender, *decoded.value)) {
                return {
                    .error = LinuxPrivilegedAgentServiceError::
                        BackendFailure};
            }
        } catch (...) {
            return {
                .error =
                    LinuxPrivilegedAgentServiceError::BackendFailure};
        }
    }
    auto receipt = encodeResponseAcknowledgementReceipt(
        *decoded.value);
    clearWireBytes(pending->second.responseFrame);
    pending_.erase(pending);
    return {
        .frame = std::move(receipt),
        .error = LinuxPrivilegedAgentServiceError::None,
    };
}

std::size_t
LinuxPrivilegedAgentService::pendingCallerCount() const noexcept
{
    std::scoped_lock lock(mutex_);
    return pending_.size();
}

void LinuxPrivilegedAgentService::pruneExpired(
    const std::int64_t now) noexcept
{
    for (auto iterator = pending_.begin();
         iterator != pending_.end();) {
        if (iterator->second.deadlineUnixMilliseconds > now) {
            ++iterator;
            continue;
        }
        if (iterator->second.backendInvoked) {
            backend_->abandon(
                iterator->first, iterator->second.requestId);
        }
        clearWireBytes(iterator->second.responseFrame);
        iterator = pending_.erase(iterator);
    }
}

std::string_view linuxAgentPolkitActionId(
    const LinuxAgentAuthorizationAction action) noexcept
{
    switch (action) {
    case LinuxAgentAuthorizationAction::None:
        return {};
    case LinuxAgentAuthorizationAction::StageProfile:
        return "app.devour.client.agent.stage-profile";
    case LinuxAgentAuthorizationAction::Connect:
        return "app.devour.client.agent.connect";
    case LinuxAgentAuthorizationAction::Disconnect:
        return "app.devour.client.agent.disconnect";
    }
    return {};
}

} // namespace devour::agent
