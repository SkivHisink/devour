#pragma once

#include "agent/LocalAgentContract.h"
#include "agent/LocalAgentWire.h"
#include "agent/ProfileValidityLease.h"

#include <optional>
#include <string>
#include <string_view>

namespace devour::agent {

enum class StageProfileJournalPhase {
    Prepared = 1,
    Applied = 2,
    Acknowledged = 3,
};

enum class StageProfileJournalError {
    None,
    NotFound,
    InvalidRecord,
    Conflict,
    InvalidTransition,
    StorageFailure,
};

struct StageProfileJournalRecord {
    StageProfileJournalPhase phase{
        StageProfileJournalPhase::Prepared};
    LocalAgentError result{LocalAgentError::Rejected};
    std::string idempotencyKey;
    LocalAgentPayloadDigest payloadDigest{};
    StageProfileRequest request;
    std::optional<ProfileValidityClockSample> validityAnchor;
    // A terminal local clock/expiry observation survives process restart and
    // cannot be erased by replaying the same authenticated profile version.
    LocalAgentSessionError validityFailure{LocalAgentSessionError::None};
    // Local Windows upgrade view only: an exact protocol-v5 record is retained
    // as a rollback floor, never as an activatable protocol-v6 request.
    bool legacyRetired{false};
    // Issued locally after successful acceptance, never copied from IPC.
    // Missing/older records retain strict original-boot semantics.
    std::optional<ProfileValidityAcceptancePolicy> validityAcceptancePolicy;
};

struct StageProfileJournalLoad {
    std::optional<StageProfileJournalRecord> record;
    StageProfileJournalError error{
        StageProfileJournalError::None};

    [[nodiscard]] bool loaded() const noexcept
    {
        return record.has_value() &&
            error == StageProfileJournalError::None;
    }
};

class IStageProfileJournal {
public:
    [[nodiscard]] virtual StageProfileJournalLoad load() = 0;

    // The local pool must retain subscription anti-rollback and acceptance
    // authority while its own source occupies the active stage.
    [[nodiscard]] virtual StageProfileJournalLoad loadManagedFloor()
    {
        auto current = load();
        if (current.loaded() && current.record->request.localKeySource)
            return {.error = StageProfileJournalError::NotFound};
        return current;
    }

    [[nodiscard]] virtual StageProfileJournalError prepare(
        const std::string& idempotencyKey,
        const LocalAgentPayloadDigest& payloadDigest,
        const StageProfileRequest& request) = 0;

    // Service-only opt-in when this process is not awaiting the old stage's
    // acknowledgement. Implementations without recovery support stay strict.
    [[nodiscard]] virtual StageProfileJournalError prepare(
        const std::string& idempotencyKey,
        const LocalAgentPayloadDigest& payloadDigest,
        const StageProfileRequest& request,
        bool allowUnacknowledgedSupersession)
    {
        (void)allowUnacknowledgedSupersession;
        return prepare(idempotencyKey, payloadDigest, request);
    }

    // Finish a known failed stage without discarding its rollback floor.
    // Only an exact, nonterminal transaction may be changed.
    [[nodiscard]] virtual StageProfileJournalError abandon(
        const std::string& idempotencyKey,
        const LocalAgentPayloadDigest& payloadDigest,
        LocalAgentError failure)
    {
        (void)idempotencyKey;
        (void)payloadDigest;
        (void)failure;
        return StageProfileJournalError::StorageFailure;
    }

    [[nodiscard]] virtual StageProfileJournalError markApplied(
        const std::string& idempotencyKey,
        const LocalAgentPayloadDigest& payloadDigest,
        LocalAgentError result) = 0;

    [[nodiscard]] virtual StageProfileJournalError
    markAcknowledged(
        const std::string& idempotencyKey,
        const LocalAgentPayloadDigest& payloadDigest) = 0;

    [[nodiscard]] virtual StageProfileJournalError invalidateValidity(
        const LocalAgentSessionSelection& selection,
        LocalAgentSessionError failure)
    {
        (void)selection;
        (void)failure;
        return StageProfileJournalError::StorageFailure;
    }

    [[nodiscard]] virtual StageProfileJournalError checkpointValidity(
        const LocalAgentSessionSelection& selection,
        const ProfileValidityClockSample& checkpoint)
    {
        (void)selection;
        (void)checkpoint;
        return StageProfileJournalError::StorageFailure;
    }

    // Service-only repair after a fresh authenticated lease check. This may
    // clear an old local clock observation, never extend signed validity or
    // discard an expiry, failed stage, identity/version floor or other record.
    [[nodiscard]] virtual StageProfileJournalError revalidateClockFailure(
        const LocalAgentSessionSelection& selection,
        const ProfileValidityClockSample& trustedCheckpoint)
    {
        (void)selection;
        (void)trustedCheckpoint;
        return StageProfileJournalError::StorageFailure;
    }

    virtual ~IStageProfileJournal() = default;
};

[[nodiscard]] std::string_view stageProfileJournalErrorCode(
    StageProfileJournalError error) noexcept;

} // namespace devour::agent
