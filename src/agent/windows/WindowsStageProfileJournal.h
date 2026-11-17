#pragma once

#ifdef _WIN32

#include "agent/StageProfileJournal.h"
#include "agent/ProfileValidityLease.h"

#include <filesystem>

namespace devour::agent {

class WindowsStageProfileJournal final
    : public IStageProfileJournal {
public:
    explicit WindowsStageProfileJournal(
        std::filesystem::path rootDirectory,
        std::shared_ptr<IProfileValidityClock> validityClock = {});

    [[nodiscard]] StageProfileJournalLoad load() override;
    [[nodiscard]] StageProfileJournalLoad loadManagedFloor() override;
    [[nodiscard]] StageProfileJournalLoad loadReadOnly();
    [[nodiscard]] StageProfileJournalError importLegacyFrom(
        const std::filesystem::path& originalRoot);

    [[nodiscard]] StageProfileJournalError prepare(
        const std::string& idempotencyKey,
        const LocalAgentPayloadDigest& payloadDigest,
        const StageProfileRequest& request) override;

    [[nodiscard]] StageProfileJournalError prepare(
        const std::string& idempotencyKey,
        const LocalAgentPayloadDigest& payloadDigest,
        const StageProfileRequest& request,
        bool allowUnacknowledgedSupersession) override;

    [[nodiscard]] StageProfileJournalError abandon(
        const std::string& idempotencyKey,
        const LocalAgentPayloadDigest& payloadDigest,
        LocalAgentError failure) override;

    [[nodiscard]] StageProfileJournalError markApplied(
        const std::string& idempotencyKey,
        const LocalAgentPayloadDigest& payloadDigest,
        LocalAgentError result) override;

    [[nodiscard]] StageProfileJournalError markAcknowledged(
        const std::string& idempotencyKey,
        const LocalAgentPayloadDigest& payloadDigest) override;

    [[nodiscard]] StageProfileJournalError invalidateValidity(
        const LocalAgentSessionSelection& selection,
        LocalAgentSessionError failure) override;

    [[nodiscard]] StageProfileJournalError checkpointValidity(
        const LocalAgentSessionSelection& selection,
        const ProfileValidityClockSample& checkpoint) override;

    [[nodiscard]] StageProfileJournalError revalidateClockFailure(
        const LocalAgentSessionSelection& selection,
        const ProfileValidityClockSample& trustedCheckpoint) override;

    [[nodiscard]] std::filesystem::path journalPath() const;

private:
    std::filesystem::path rootDirectory_;
    std::shared_ptr<IProfileValidityClock> validityClock_;
};

} // namespace devour::agent

#endif
