#pragma once

#include "client/ClientControlOperationJournal.h"
#include "profile/SecretBytes.h"

#include <cstddef>
#include <cstdint>
#include <span>

namespace devour::client {

enum class ClientControlOperationRecordBackendError {
    None,
    NotFound,
    Conflict,
    InvalidRecord,
    ProtectFailure,
    UnprotectFailure,
    StorageFailure,
};

struct ClientControlOperationRecordBackendLoad {
    profile::SecretBytes record;
    ClientControlOperationRecordBackendError error{
        ClientControlOperationRecordBackendError::NotFound};

    [[nodiscard]] bool loaded() const noexcept
    {
        return record.size() > 0U &&
            error == ClientControlOperationRecordBackendError::None;
    }
};

class IClientControlOperationRecordBackend {
public:
    [[nodiscard]] virtual ClientControlOperationRecordBackendLoad load() = 0;
    [[nodiscard]] virtual ClientControlOperationRecordBackendError
    addIfAbsent(
        std::span<const std::uint8_t> record,
        std::span<const std::uint8_t> binding) = 0;
    [[nodiscard]] virtual ClientControlOperationRecordBackendError
    replaceIfBindingMatches(
        std::span<const std::uint8_t> record,
        std::span<const std::uint8_t> expectedBinding,
        std::span<const std::uint8_t> replacementBinding) = 0;
    [[nodiscard]] virtual ClientControlOperationRecordBackendError
    removeIfBindingMatches(
        std::span<const std::uint8_t> binding) = 0;
    virtual ~IClientControlOperationRecordBackend() = default;
};

// Implements the crash-safe journal state machine over a backend whose
// add/replace/remove operations are individually atomic.
class ClientControlOperationAtomicJournal final
    : public IClientControlOperationJournal {
public:
    explicit ClientControlOperationAtomicJournal(
        IClientControlOperationRecordBackend& backend,
        std::size_t maximumCasAttempts = 8U);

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
    IClientControlOperationRecordBackend& backend_;
    std::size_t maximumCasAttempts_;
};

} // namespace devour::client
