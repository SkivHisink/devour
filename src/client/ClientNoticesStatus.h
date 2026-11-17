#pragma once

#include "client/SignedPolicy.h"

#include <array>
#include <chrono>
#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <unordered_set>
#include <vector>

namespace devour::client {

enum class NoticeSeverity { Info, Warning, Critical };
enum class ServiceState { Up, Degraded, Down, Unknown };

struct NoticeKeyTuple {
    std::optional<std::string> entry;
    std::optional<std::string> exit;
    std::optional<std::string> protocol;
};
struct NoticeContext {
    std::vector<NoticeKeyTuple> keys;
    std::optional<profile::SemanticVersion> currentAppVersion;
};
struct NoticeTarget {
    std::vector<std::string> entries;
    std::vector<std::string> exits;
    std::vector<std::string> protocols;
    std::optional<profile::SemanticVersion> appLt;
};
struct NoticeAction {
    std::string url;
    std::string origin;
};
struct ClientNotice {
    std::string id;
    // Exact integer; do not convert through double or a QML numeric value.
    std::uint64_t revision{0};
    std::chrono::system_clock::time_point startsAt;
    std::chrono::system_clock::time_point endsAt;
    NoticeSeverity severity{NoticeSeverity::Info};
    std::string textUtf8;
    NoticeTarget target;
    // Syntax-validated metadata only. UI/click authorization must evaluate
    // noticeActionAllowed against its current locally trusted origin set.
    std::optional<NoticeAction> action;
};
struct NoticeDismissalKey {
    std::string audience;
    std::string id;
    std::uint64_t revision{0};
    [[nodiscard]] bool operator==(const NoticeDismissalKey&) const = default;
};
struct NoticeSnapshot {
    std::uint64_t version{0};
    std::uint64_t sourceRevision{0};
    std::uint64_t sourcePublicationVersion{0};
    std::string audience;
    std::string locale;
    std::chrono::system_clock::time_point issuedAt;
    std::chrono::system_clock::time_point expiresAt;
    std::vector<ClientNotice> notices;
    [[nodiscard]] bool freshAt(std::chrono::system_clock::time_point now) const noexcept;
};
struct ServiceStatus {
    std::string role;
    std::string protocol;
    ServiceState state{ServiceState::Unknown};
};
struct StatusSnapshot {
    std::uint64_t version{0};
    std::uint64_t sourceRevision{0};
    std::uint64_t sourcePublicationVersion{0};
    std::chrono::system_clock::time_point issuedAt;
    std::chrono::system_clock::time_point expiresAt;
    std::chrono::system_clock::time_point asOf;
    std::chrono::seconds maximumAge{300};
    std::array<ServiceStatus, 10> services;
    [[nodiscard]] bool freshAt(std::chrono::system_clock::time_point now,
        std::chrono::seconds maxAge = std::chrono::seconds{300}) const noexcept;
    [[nodiscard]] ServiceState stateAt(std::string_view role, std::string_view protocol,
        std::chrono::system_clock::time_point now,
        std::chrono::seconds maxAge = std::chrono::seconds{300}) const noexcept;
};
struct NoticeAcceptance {
    std::optional<NoticeSnapshot> snapshot;
    SignedPolicyError error{SignedPolicyError::None};
    bool idempotent{false};
    [[nodiscard]] bool accepted() const noexcept;
    [[nodiscard]] bool authenticated() const noexcept;
};
struct StatusAcceptance {
    std::optional<StatusSnapshot> snapshot;
    SignedPolicyError error{SignedPolicyError::None};
    bool idempotent{false};
    [[nodiscard]] bool accepted() const noexcept;
    [[nodiscard]] bool authenticated() const noexcept;
};
struct ClientNoticesStatusPolicy {
    std::string expectedDeviceId;
    std::string locale{"ru"};
    std::unordered_set<std::string> localActionOrigins;
    std::chrono::seconds maxStatusAge{300};
};
class ClientNoticesStatusTrustService {
public:
    // Supply a separate SignedPolicyTrustService with a 768 KiB document bound
    // for notices. C1's config service keeps its 64 KiB bound unchanged.
    ClientNoticesStatusTrustService(SignedPolicyTrustService& trust, ClientNoticesStatusPolicy policy);
    [[nodiscard]] NoticeAcceptance acceptNotices(std::string_view document);
    [[nodiscard]] NoticeAcceptance acceptCachedNotices(std::string_view document);
    [[nodiscard]] StatusAcceptance acceptStatus(std::string_view document);
    [[nodiscard]] StatusAcceptance acceptCachedStatus(std::string_view document);
    [[nodiscard]] bool actionAllowed(const ClientNotice& notice) const noexcept;
private:
    [[nodiscard]] NoticeAcceptance acceptNoticesImpl(std::string_view document, SignedEnvelopeMode mode);
    [[nodiscard]] StatusAcceptance acceptStatusImpl(std::string_view document, SignedEnvelopeMode mode);
    SignedPolicyTrustService& trust_;
    ClientNoticesStatusPolicy policy_;
};

[[nodiscard]] bool noticeMatchesContext(const ClientNotice& notice, const NoticeContext& context) noexcept;
[[nodiscard]] bool noticeVisible(const NoticeSnapshot& snapshot, const ClientNotice& notice,
    const NoticeContext& context, std::chrono::system_clock::time_point now,
    std::span<const NoticeDismissalKey> dismissals = {}) noexcept;
[[nodiscard]] bool noticeActionAllowed(const ClientNotice& notice,
    const std::unordered_set<std::string>& currentLocallyTrustedOrigins) noexcept;
// Uses notice-action syntax (HTTPS DNS origin, no explicit port/IP/userinfo).
// The caller must establish support URL authority before using this result.
[[nodiscard]] std::optional<std::string> noticeActionOrigin(std::string_view url);
[[nodiscard]] std::string_view noticeSeverityCode(NoticeSeverity severity) noexcept;
[[nodiscard]] std::string_view serviceStateCode(ServiceState state) noexcept;

} // namespace devour::client
