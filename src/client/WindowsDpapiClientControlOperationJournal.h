#pragma once

#ifdef _WIN32

#include "client/ClientControlOperationJournal.h"

#include <filesystem>

namespace devour::client {

class WindowsDpapiClientControlOperationJournal final
    : public IClientControlOperationJournal {
public:
    explicit WindowsDpapiClientControlOperationJournal(
        std::filesystem::path rootDirectory);

    [[nodiscard]] ClientControlOperationJournalError replaceForContinuation(
        const ClientControlOperationRecord& expected,
        const ClientControlOperationRecord& replacement) override;

    [[nodiscard]] ClientControlOperationJournalError prepare(
        const ClientControlOperationRecord& record) override;

    [[nodiscard]] ClientControlOperationJournalError
    markRefreshApplied(
        std::string_view idempotencyKey,
        const SessionTokens& response) override;

    [[nodiscard]] ClientControlOperationJournalError
    markMutationApplied(
        std::string_view idempotencyKey,
        std::string_view lifecycleOperationId) override;

    [[nodiscard]] ClientControlOperationLoad load() override;

    [[nodiscard]] ClientControlOperationJournalError clear(
        std::string_view idempotencyKey) override;

    [[nodiscard]] ClientControlOperationResetDecision
    resetAuthorized(
        const AuthorizedClientControlOperationReset& request) override;

private:
    [[nodiscard]] std::filesystem::path journalPath() const;

    std::filesystem::path rootDirectory_;
};

} // namespace devour::client

#endif
