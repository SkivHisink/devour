#pragma once

#if defined(__APPLE__)

#include "client/ClientControlOperationJournal.h"

#include <memory>
#include <string>
#include <string_view>

namespace devour::client {

class AppleKeychainClientControlOperationJournal final
    : public IClientControlOperationJournal {
public:
    explicit AppleKeychainClientControlOperationJournal(
        std::string service,
        std::string accessGroup = {});
    ~AppleKeychainClientControlOperationJournal() override;

    AppleKeychainClientControlOperationJournal(
        const AppleKeychainClientControlOperationJournal&) = delete;
    AppleKeychainClientControlOperationJournal& operator=(
        const AppleKeychainClientControlOperationJournal&) = delete;

    [[nodiscard]] ClientControlOperationJournalError replaceForContinuation(
        const ClientControlOperationRecord& expected,
        const ClientControlOperationRecord& replacement) override;

    [[nodiscard]] ClientControlOperationJournalError prepare(
        const ClientControlOperationRecord& record) override;
    [[nodiscard]] ClientControlOperationJournalError markRefreshApplied(
        std::string_view idempotencyKey,
        const SessionTokens& response) override;
    [[nodiscard]] ClientControlOperationJournalError markMutationApplied(
        std::string_view idempotencyKey,
        std::string_view lifecycleOperationId) override;
    [[nodiscard]] ClientControlOperationLoad load() override;
    [[nodiscard]] ClientControlOperationJournalError clear(
        std::string_view idempotencyKey) override;
    [[nodiscard]] ClientControlOperationResetDecision resetAuthorized(
        const AuthorizedClientControlOperationReset& request) override;

private:
    class Impl;
    std::unique_ptr<Impl> impl_;
};

} // namespace devour::client

#endif
