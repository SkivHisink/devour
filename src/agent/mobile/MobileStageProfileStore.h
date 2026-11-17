#pragma once

#include "agent/LocalAgentContract.h"
#include "agent/ProfileValidityLease.h"
#include "profile/SecretBytes.h"

#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <string_view>

namespace devour::agent::mobile {

inline constexpr std::size_t MaximumMobileStageProfilePayloadBytes =
    512U * 1024U;
inline constexpr std::size_t MobileStageProfileRecordHeaderSize = 44U;
inline constexpr std::size_t MobileStageProfileValidityHeaderSize = 126U;
inline constexpr std::size_t MaximumMobileStageProfileRecordBytes =
    MobileStageProfileValidityHeaderSize +
    MaximumMobileStageProfilePayloadBytes;
// ProfileActivationBridge accounts for manifest fields, not the small CBOR
// framing overhead. Advertising a lower bound keeps every accepted request
// within the exact persisted-record ceiling.
inline constexpr std::size_t MobileStageProfileCapabilityRequestBytes =
    480U * 1024U;

enum class MobileStageProfileBackendError {
    None,
    NotFound,
    Conflict,
    InvalidRecord,
    ProtectFailure,
    UnprotectFailure,
    StorageFailure,
};

struct MobileStageProfileBackendLoad {
    profile::SecretBytes record;
    MobileStageProfileBackendError error{
        MobileStageProfileBackendError::NotFound};

    [[nodiscard]] bool loaded() const noexcept
    {
        return record.size() > 0U &&
            error == MobileStageProfileBackendError::None;
    }
};

class IMobileStageProfileRecordBackend {
public:
    [[nodiscard]] virtual MobileStageProfileBackendLoad load() = 0;
    [[nodiscard]] virtual MobileStageProfileBackendError addIfAbsent(
        std::span<const std::uint8_t> record,
        std::span<const std::uint8_t> binding) = 0;
    [[nodiscard]] virtual MobileStageProfileBackendError
    replaceIfBindingMatches(
        std::span<const std::uint8_t> record,
        std::span<const std::uint8_t> expectedBinding,
        std::span<const std::uint8_t> replacementBinding) = 0;
    virtual ~IMobileStageProfileRecordBackend() = default;
};

enum class MobileStageProfileStoreError {
    None,
    NotFound,
    InvalidRequest,
    InvalidRecord,
    Conflict,
    Rollback,
    ProfileExpired,
    ClockUntrusted,
    ProtectFailure,
    UnprotectFailure,
    StorageFailure,
};

struct MobileStageProfileLoad {
    std::optional<StageProfileRequest> request;
    std::optional<ProfileValidityClockSample> validityAnchor;
    LocalAgentSessionError validityFailure{LocalAgentSessionError::None};
    MobileStageProfileStoreError error{
        MobileStageProfileStoreError::NotFound};

    [[nodiscard]] bool loaded() const noexcept
    {
        return request.has_value() &&
            error == MobileStageProfileStoreError::None;
    }
};

// Verifies the exact current-protocol canonical CBOR form and the mobile record
// size bound. It validates request structure, not the encrypted contents.
[[nodiscard]] bool isCanonicalMobileStageProfileRequest(
    const StageProfileRequest& request) noexcept;

// Implements atomic add/CAS replacement and same-enrollment anti-rollback.
// RBMS0001 contains canonical StageProfileRequest ciphertext, length and
// SHA-256 digest. RBMS0002 adds the local clock anchor to its protected header.
// Exact replays retain that anchor; higher versions cannot lower epoch.
// An unreadable record cannot be overwritten because its rollback floor is
// unknown. The platform backend protects the whole record at rest.
class MobileStageProfileAtomicStore final {
public:
    explicit MobileStageProfileAtomicStore(
        IMobileStageProfileRecordBackend& backend,
        std::size_t maximumCasAttempts = 8U);

    [[nodiscard]] MobileStageProfileStoreError save(
        const StageProfileRequest& request,
        std::optional<ProfileValidityClockSample> validityAnchor = std::nullopt);
    [[nodiscard]] MobileStageProfileLoad load();
    [[nodiscard]] MobileStageProfileStoreError invalidateValidity(
        const StageProfileRequest& request, LocalAgentSessionError failure);

private:
    IMobileStageProfileRecordBackend& backend_;
    std::size_t maximumCasAttempts_;
};

[[nodiscard]] std::string_view mobileStageProfileStoreErrorCode(
    MobileStageProfileStoreError error) noexcept;

} // namespace devour::agent::mobile
