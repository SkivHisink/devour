#pragma once

#include "agent/LocalAgentWire.h"
#include "agent/linux/LinuxAgentIpcContract.h"

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <string_view>
#include <unordered_map>

namespace devour::agent {

[[nodiscard]] bool isCanonicalLinuxUniqueSender(
    std::string_view value) noexcept;

enum class LinuxAgentAuthorizationAction {
    None,
    StageProfile,
    Connect,
    Disconnect,
};

enum class LinuxAgentAuthorizationResult {
    Authorized,
    AuthenticationRequired,
    Denied,
    Unavailable,
};

class ILinuxAgentAuthorizer {
public:
    [[nodiscard]] virtual LinuxAgentAuthorizationResult authorize(
        const std::string& uniqueSender,
        LinuxAgentAuthorizationAction action,
        bool allowUserInteraction) = 0;

    virtual ~ILinuxAgentAuthorizer() = default;
};

class ILinuxPrivilegedAgentBackend {
public:
    [[nodiscard]] virtual LocalAgentWireResponse handle(
        const std::string& uniqueSender,
        LocalAgentWireRequest request) = 0;

    [[nodiscard]] virtual bool acknowledge(
        const std::string& uniqueSender,
        const std::string& requestId) = 0;

    virtual void abandon(
        const std::string& uniqueSender,
        const std::string& requestId) noexcept = 0;

    virtual ~ILinuxPrivilegedAgentBackend() = default;
};

enum class LinuxPrivilegedAgentServiceError {
    None,
    InvalidSender,
    InvalidFrame,
    DeadlineRejected,
    Conflict,
    CapacityExceeded,
    AuthorizationFailure,
    BackendFailure,
    AcknowledgementRejected,
};

struct LinuxPrivilegedAgentServiceReply {
    std::optional<LocalAgentWireBytes> frame;
    LinuxPrivilegedAgentServiceError error{
        LinuxPrivilegedAgentServiceError::None};

    [[nodiscard]] bool succeeded() const noexcept
    {
        return frame.has_value() &&
            error == LinuxPrivilegedAgentServiceError::None;
    }
};

struct LinuxPrivilegedAgentServiceConfiguration {
    std::chrono::milliseconds maximumDeadlineHorizon{
        LinuxAgentMaximumDeadlineHorizon};
    std::size_t maximumPendingCallers{64U};
    std::function<std::int64_t()> nowUnixMilliseconds;
};

class LinuxPrivilegedAgentService final {
public:
    LinuxPrivilegedAgentService(
        LinuxPrivilegedAgentServiceConfiguration configuration,
        std::shared_ptr<ILinuxAgentAuthorizer> authorizer,
        std::shared_ptr<ILinuxPrivilegedAgentBackend> backend);

    ~LinuxPrivilegedAgentService();

    [[nodiscard]] LinuxPrivilegedAgentServiceReply exchange(
        std::string uniqueSender,
        LocalAgentWireBytes frame);

    [[nodiscard]] LinuxPrivilegedAgentServiceReply acknowledge(
        std::string uniqueSender,
        LocalAgentWireBytes frame);

    [[nodiscard]] std::size_t pendingCallerCount() const noexcept;

private:
    struct PendingResponse {
        LocalAgentPayloadDigest requestDigest{};
        std::string requestId;
        LinuxAgentAuthorizationAction action{
            LinuxAgentAuthorizationAction::None};
        std::int64_t deadlineUnixMilliseconds{0};
        LocalAgentWireBytes responseFrame;
        bool backendInvoked{false};
    };

    void pruneExpired(std::int64_t now) noexcept;

    LinuxPrivilegedAgentServiceConfiguration configuration_;
    std::shared_ptr<ILinuxAgentAuthorizer> authorizer_;
    std::shared_ptr<ILinuxPrivilegedAgentBackend> backend_;
    mutable std::mutex mutex_;
    std::unordered_map<std::string, PendingResponse> pending_;
};

[[nodiscard]] std::string_view linuxAgentPolkitActionId(
    LinuxAgentAuthorizationAction action) noexcept;

} // namespace devour::agent
