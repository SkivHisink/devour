#pragma once

#include "agent/LocalAgentWire.h"
#include "agent/linux/LinuxAgentIpcContract.h"

#include <chrono>
#include <array>
#include <atomic>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <string_view>
#include <unordered_map>
#include <utility>

namespace devour::agent {

[[nodiscard]] bool isCanonicalLinuxUniqueSender(
    std::string_view value) noexcept;

// Shared by the normal worker and the owner-release lane. Once retirement
// wins, the old worker cannot publish a response or admit another request.
class LinuxPrivilegedAgentCall final {
public:
    [[nodiscard]] bool busy() const noexcept;
    [[nodiscard]] bool finish() noexcept;
    [[nodiscard]] bool retireIfRunning() noexcept;

private:
    enum class State { Running, Finished, Retiring };
    std::atomic<State> state_{State::Running};
};

enum class LinuxAgentAuthorizationAction {
    None,
    StageProfile,
    Connect,
    Disconnect,
    ManageOtherOwner,
    RestoreNetwork,
    RestoreNetworkInteractive,
};

enum class LinuxAgentAuthorizationResult {
    Authorized,
    AuthenticationRequired,
    Denied,
    Unavailable,
};

class ILinuxAgentAuthorizer {
public:
    [[nodiscard]] virtual std::optional<std::uint32_t> senderUid(const std::string& uniqueSender) = 0;

    [[nodiscard]] virtual LinuxAgentAuthorizationResult authorize(
        const std::string& uniqueSender,
        LinuxAgentAuthorizationAction action,
        bool allowUserInteraction) = 0;

    virtual ~ILinuxAgentAuthorizer() = default;
};

class ILinuxPrivilegedAgentBackend {
public:
    using AdmitConnect = std::function<std::optional<std::uint32_t>()>;

    [[nodiscard]] virtual LocalAgentWireResponse handle(
        const std::string& uniqueSender,
        LocalAgentWireRequest request) = 0;

    // Backends supporting owner release call admit immediately before
    // creating new native state. An idempotent replay keeps the old owner.
    [[nodiscard]] virtual LocalAgentWireResponse connect(
        const std::string& uniqueSender, LocalAgentWireRequest request,
        const AdmitConnect& admit);

    [[nodiscard]] virtual LocalAgentSessionResult releaseOwnerResources(bool begin);
    [[nodiscard]] virtual LocalAgentSessionResult releaseUnownedProtection();
    virtual void setConnectRetired(std::function<void()>) {}

    [[nodiscard]] virtual bool acknowledge(
        const std::string& uniqueSender,
        const std::string& requestId) = 0;

    virtual void abandon(
        const std::string& uniqueSender,
        const std::string& requestId) noexcept = 0;

    virtual ~ILinuxPrivilegedAgentBackend() = default;
};

struct LinuxSessionReleaseOwner {
    std::string sender;
    std::array<std::uint8_t, 16> nonce{};
    bool operator==(const LinuxSessionReleaseOwner&) const = default;
};

[[nodiscard]] std::string linuxAdmissionNonce(const LinuxSessionReleaseOwner& owner);

struct LinuxAgentReleaseFence {
    LinuxSessionReleaseOwner owner;
    LinuxAgentClock::time_point expires;
};

using LinuxCompletedReleaseReceipts =
    std::map<std::pair<std::string, std::string>, LinuxAgentClock::time_point>;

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
    std::optional<LinuxAgentReleaseFence> restoredFence;
    LinuxCompletedReleaseReceipts restoredReceipts;
    std::function<bool(const std::optional<LinuxAgentReleaseFence>&,
        const LinuxCompletedReleaseReceipts&)> saveReleaseState;
};

class ILinuxSealedRecordStore;
[[nodiscard]] bool configureLinuxOwnerReleaseFenceStore(
    LinuxPrivilegedAgentServiceConfiguration& configuration,
    std::shared_ptr<ILinuxSealedRecordStore> store,
    std::shared_ptr<const profile::SecretBytes> key, std::string busId);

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

    // Runs without the service or backend mutex. The caller must restart the
    // process on success so recovery never races the retired native handler.
    [[nodiscard]] bool retireForOwnerRelease(const std::string& uniqueSender,
        LocalAgentWireBytes frame, LinuxPrivilegedAgentCall& call);

    [[nodiscard]] std::string connectAdmission(const std::string& sender, const std::string& requestId);
    [[nodiscard]] bool authorizeStartupRecoveryRetry(const std::string& sender, LocalAgentWireBytes frame);
    [[nodiscard]] LinuxPrivilegedAgentServiceReply startupRecoveryStatus(
        const std::string& sender, LocalAgentWireBytes frame, LinuxStartupRecoveryPhase phase,
        bool previousFailure = false) const;

    // Historical proof can be replayed even while a later call owns the
    // mutation worker. This path never queries or changes native state.
    [[nodiscard]] std::optional<LinuxPrivilegedAgentServiceReply> replayOwnerRelease(
        const std::string& uniqueSender, LocalAgentWireBytes frame, bool acknowledgement);

    [[nodiscard]] std::size_t pendingCallerCount() const noexcept;
    // The bus thread only marks departure. The request worker retires native work.
    [[nodiscard]] bool markSenderDisconnected(const std::string& sender);
    void pruneDisconnectedSenders();

private:
    using SenderPresence = std::shared_ptr<std::atomic_bool>;
    struct SenderIdentity {
        std::string name;
        std::uint32_t uid;
        SenderPresence departed;
    };

    struct PendingResponse {
        SenderIdentity sender;
        LocalAgentPayloadDigest requestDigest{};
        std::string requestId;
        LinuxAgentAuthorizationAction action{
            LinuxAgentAuthorizationAction::None};
        std::int64_t deadlineUnixMilliseconds{0};
        LocalAgentWireBytes responseFrame;
        bool allowedUnderReleaseFence{false};
    };

    void pruneExpired(std::int64_t now) noexcept;
    [[nodiscard]] SenderPresence watchSender(const std::string& sender);
    [[nodiscard]] bool admitConnect(const SenderIdentity& sender, const std::string& requestId);
    [[nodiscard]] LinuxAgentAuthorizationAction ownerAction(LocalAgentCommand command,
        const SenderIdentity& sender);
    void adoptDepartedOwner(const SenderIdentity& sender);
    void clearConnectOwner();
    [[nodiscard]] bool matchesReleaseAdmission(const std::optional<LinuxSessionReleaseOwner>& owner,
        const std::string& sender, const LocalAgentRequestContext& context) const;
    [[nodiscard]] bool freshRelease(const LocalAgentRequestContext& context,
        std::chrono::milliseconds remaining = {}) const;
    [[nodiscard]] bool openReleaseFence(const LinuxSessionReleaseOwner& owner);
    [[nodiscard]] bool hasCompletedRelease(const std::string& sender, const std::string& nonce);
    [[nodiscard]] LinuxCompletedReleaseReceipts completedReleaseReceipts();
    [[nodiscard]] LinuxPrivilegedAgentServiceReply exchangeOwnerRelease(
        const SenderIdentity& caller, const LocalAgentRequestContext& context);
    [[nodiscard]] LinuxPrivilegedAgentServiceReply acknowledgeOwnerRelease(
        const std::string& sender, const std::string& requestId);

    LinuxPrivilegedAgentServiceConfiguration configuration_;
    std::shared_ptr<ILinuxAgentAuthorizer> authorizer_;
    std::shared_ptr<ILinuxPrivilegedAgentBackend> backend_;
    mutable std::mutex mutex_;
    std::unordered_map<std::string, PendingResponse> pending_;
    std::mutex senderMutex_;
    std::unordered_map<std::string, std::weak_ptr<std::atomic_bool>> watchedSenders_;
    // This lock is independent of the normal worker and never held across
    // a backend call. The retirement lane can use it during a native stall.
    std::mutex ownerMutex_;
    std::optional<LinuxSessionReleaseOwner> owner_;
    // Guard ownership extends through the Disconnect/ReleaseProtection pair.
    std::optional<SenderIdentity> protectionOwner_;
    std::string ownerConnectRequest_;
    std::optional<LinuxAgentReleaseFence> releaseFence_;
    std::optional<LocalAgentRequestContext> releaseRequest_;
    std::string releaseSender_;
    SenderPresence releaseDeparted_;
    LinuxAgentAuthorizationAction releaseAction_{LinuxAgentAuthorizationAction::Disconnect};
    bool releaseStarted_{false};
    std::mutex receiptMutex_;
    LinuxCompletedReleaseReceipts completedReleases_;
};

[[nodiscard]] std::string_view linuxAgentPolkitActionId(
    LinuxAgentAuthorizationAction action) noexcept;

} // namespace devour::agent
