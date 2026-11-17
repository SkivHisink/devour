#include "client/ClientControlOperationAtomicJournal.h"

#include "client/ClientControlOperationRecordCodec.h"
#include "profile/OpenSslCrypto.h"

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <ranges>
#include <span>
#include <stdexcept>
#include <string_view>
#include <utility>

namespace devour::client {
namespace {

constexpr std::size_t MaximumConfiguredCasAttempts = 64U;

[[nodiscard]] std::optional<std::array<std::uint8_t, 32>> bindingFor(
    const std::span<const std::uint8_t> record) noexcept
{
    return profile::sha256(std::string_view(
        reinterpret_cast<const char*>(record.data()), record.size()));
}

[[nodiscard]] ClientControlOperationJournalError mapBackendError(
    const ClientControlOperationRecordBackendError error) noexcept
{
    switch (error) {
    case ClientControlOperationRecordBackendError::None:
        return ClientControlOperationJournalError::None;
    case ClientControlOperationRecordBackendError::NotFound:
        return ClientControlOperationJournalError::NotFound;
    case ClientControlOperationRecordBackendError::Conflict:
        return ClientControlOperationJournalError::Conflict;
    case ClientControlOperationRecordBackendError::InvalidRecord:
        return ClientControlOperationJournalError::InvalidRecord;
    case ClientControlOperationRecordBackendError::ProtectFailure:
        return ClientControlOperationJournalError::ProtectFailure;
    case ClientControlOperationRecordBackendError::UnprotectFailure:
        return ClientControlOperationJournalError::UnprotectFailure;
    case ClientControlOperationRecordBackendError::StorageFailure:
        return ClientControlOperationJournalError::StorageFailure;
    }
    return ClientControlOperationJournalError::StorageFailure;
}

[[nodiscard]] profile::SecretBytes serializeRecord(
    const ClientControlOperationRecord& record)
{
    return profile::SecretBytes(
        client_control_record::serialize(record));
}

} // namespace

ClientControlOperationAtomicJournal::ClientControlOperationAtomicJournal(
    IClientControlOperationRecordBackend& backend,
    const std::size_t maximumCasAttempts)
    : backend_(backend), maximumCasAttempts_(maximumCasAttempts)
{
    if (maximumCasAttempts_ == 0U ||
        maximumCasAttempts_ > MaximumConfiguredCasAttempts) {
        throw std::invalid_argument(
            "invalid client-control journal CAS attempt bound");
    }
}

ClientControlOperationJournalError
ClientControlOperationAtomicJournal::replaceForContinuation(
    const ClientControlOperationRecord& expected,
    const ClientControlOperationRecord& replacement)
{
    try {
        if (!client_control_record::isValidContinuationTransition(expected, replacement)) {
            return ClientControlOperationJournalError::InvalidTransition;
        }
        auto replacementBytes = serializeRecord(replacement);
        const auto replacementBinding = bindingFor(replacementBytes.bytes());
        if (!replacementBinding) {
            return ClientControlOperationJournalError::StorageFailure;
        }
        for (std::size_t attempt = 0U; attempt < maximumCasAttempts_; ++attempt) {
            auto loaded = backend_.load();
            if (!loaded.loaded()) {
                return mapBackendError(loaded.error);
            }
            const auto current = client_control_record::parse(loaded.record.bytes());
            if (!current) {
                return ClientControlOperationJournalError::InvalidRecord;
            }
            if (client_control_record::sameRecord(*current, replacement)) {
                return ClientControlOperationJournalError::None;
            }
            if (!client_control_record::sameRecord(*current, expected)) {
                return ClientControlOperationJournalError::Conflict;
            }
            const auto expectedBinding = bindingFor(loaded.record.bytes());
            if (!expectedBinding) {
                return ClientControlOperationJournalError::StorageFailure;
            }
            const auto result = backend_.replaceIfBindingMatches(
                replacementBytes.bytes(), *expectedBinding, *replacementBinding);
            if (result == ClientControlOperationRecordBackendError::None) {
                return ClientControlOperationJournalError::None;
            }
            if (result != ClientControlOperationRecordBackendError::Conflict) {
                return mapBackendError(result);
            }
        }
        return ClientControlOperationJournalError::StorageFailure;
    } catch (...) {
        return ClientControlOperationJournalError::StorageFailure;
    }
}

ClientControlOperationJournalError
ClientControlOperationAtomicJournal::prepare(
    const ClientControlOperationRecord& record)
{
    try {
        if (record.phase != ClientControlOperationPhase::Prepared ||
            !isValidClientControlOperationRecord(record)) {
            return ClientControlOperationJournalError::InvalidRecord;
        }
        auto candidate = serializeRecord(record);
        const auto candidateBinding = bindingFor(candidate.bytes());
        if (!candidateBinding) {
            return ClientControlOperationJournalError::StorageFailure;
        }

        for (std::size_t attempt = 0U; attempt < maximumCasAttempts_;
             ++attempt) {
            auto loaded = backend_.load();
            if (loaded.error ==
                ClientControlOperationRecordBackendError::NotFound) {
                const auto result = backend_.addIfAbsent(
                    candidate.bytes(), *candidateBinding);
                if (result ==
                    ClientControlOperationRecordBackendError::None) {
                    return ClientControlOperationJournalError::None;
                }
                if (result ==
                    ClientControlOperationRecordBackendError::Conflict) {
                    continue;
                }
                return mapBackendError(result);
            }
            if (!loaded.loaded()) {
                return mapBackendError(loaded.error);
            }
            const auto existing = client_control_record::parse(
                loaded.record.bytes());
            if (!existing) {
                return ClientControlOperationJournalError::InvalidRecord;
            }
            return client_control_record::samePreparedRecord(
                       *existing, record)
                ? ClientControlOperationJournalError::None
                : ClientControlOperationJournalError::Conflict;
        }
        return ClientControlOperationJournalError::StorageFailure;
    } catch (...) {
        return ClientControlOperationJournalError::StorageFailure;
    }
}

ClientControlOperationJournalError
ClientControlOperationAtomicJournal::markRefreshApplied(
    const std::string_view idempotencyKey,
    const SessionTokens& response)
{
    try {
        for (std::size_t attempt = 0U; attempt < maximumCasAttempts_;
             ++attempt) {
            auto loaded = backend_.load();
            if (!loaded.loaded()) {
                return mapBackendError(loaded.error);
            }
            auto record = client_control_record::parse(
                loaded.record.bytes());
            if (!record) {
                return ClientControlOperationJournalError::InvalidRecord;
            }
            const auto transition =
                client_control_record::applyRefreshOutcome(
                    *record, idempotencyKey, response);
            if (transition != ClientControlOperationJournalError::None) {
                return transition;
            }
            if (record->phase == ClientControlOperationPhase::Applied) {
                const auto replacement = serializeRecord(*record);
                if (std::ranges::equal(
                        replacement.bytes(), loaded.record.bytes())) {
                    return ClientControlOperationJournalError::None;
                }
                const auto expectedBinding = bindingFor(
                    loaded.record.bytes());
                const auto replacementBinding = bindingFor(
                    replacement.bytes());
                if (!expectedBinding || !replacementBinding) {
                    return ClientControlOperationJournalError::StorageFailure;
                }
                const auto result = backend_.replaceIfBindingMatches(
                    replacement.bytes(),
                    *expectedBinding,
                    *replacementBinding);
                if (result ==
                    ClientControlOperationRecordBackendError::None) {
                    return ClientControlOperationJournalError::None;
                }
                if (result ==
                    ClientControlOperationRecordBackendError::Conflict) {
                    continue;
                }
                return mapBackendError(result);
            }
        }
        return ClientControlOperationJournalError::StorageFailure;
    } catch (...) {
        return ClientControlOperationJournalError::StorageFailure;
    }
}

ClientControlOperationJournalError
ClientControlOperationAtomicJournal::markMutationApplied(
    const std::string_view idempotencyKey,
    const std::string_view lifecycleOperationId)
{
    try {
        for (std::size_t attempt = 0U; attempt < maximumCasAttempts_;
             ++attempt) {
            auto loaded = backend_.load();
            if (!loaded.loaded()) {
                return mapBackendError(loaded.error);
            }
            auto record = client_control_record::parse(
                loaded.record.bytes());
            if (!record) {
                return ClientControlOperationJournalError::InvalidRecord;
            }
            const auto transition =
                client_control_record::applyMutationOutcome(
                    *record, idempotencyKey, lifecycleOperationId);
            if (transition != ClientControlOperationJournalError::None) {
                return transition;
            }
            const auto replacement = serializeRecord(*record);
            if (std::ranges::equal(
                    replacement.bytes(), loaded.record.bytes())) {
                return ClientControlOperationJournalError::None;
            }
            const auto expectedBinding = bindingFor(loaded.record.bytes());
            const auto replacementBinding = bindingFor(replacement.bytes());
            if (!expectedBinding || !replacementBinding) {
                return ClientControlOperationJournalError::StorageFailure;
            }
            const auto result = backend_.replaceIfBindingMatches(
                replacement.bytes(),
                *expectedBinding,
                *replacementBinding);
            if (result == ClientControlOperationRecordBackendError::None) {
                return ClientControlOperationJournalError::None;
            }
            if (result ==
                ClientControlOperationRecordBackendError::Conflict) {
                continue;
            }
            return mapBackendError(result);
        }
        return ClientControlOperationJournalError::StorageFailure;
    } catch (...) {
        return ClientControlOperationJournalError::StorageFailure;
    }
}

ClientControlOperationLoad ClientControlOperationAtomicJournal::load()
{
    try {
        auto loaded = backend_.load();
        if (!loaded.loaded()) {
            return {.error = mapBackendError(loaded.error)};
        }
        auto record = client_control_record::parse(loaded.record.bytes());
        if (!record) {
            return {
                .error = ClientControlOperationJournalError::InvalidRecord,
            };
        }
        return {
            .record = std::move(record),
            .error = ClientControlOperationJournalError::None,
        };
    } catch (...) {
        return {
            .error = ClientControlOperationJournalError::StorageFailure,
        };
    }
}

ClientControlOperationJournalError ClientControlOperationAtomicJournal::clear(
    const std::string_view idempotencyKey)
{
    try {
        for (std::size_t attempt = 0U; attempt < maximumCasAttempts_;
             ++attempt) {
            auto loaded = backend_.load();
            if (!loaded.loaded()) {
                return mapBackendError(loaded.error);
            }
            const auto record = client_control_record::parse(
                loaded.record.bytes());
            if (!record) {
                return ClientControlOperationJournalError::InvalidRecord;
            }
            if (record->idempotencyKey != idempotencyKey) {
                return ClientControlOperationJournalError::OperationMismatch;
            }
            if (record->continuation) {
                return ClientControlOperationJournalError::InvalidTransition;
            }
            const auto binding = bindingFor(loaded.record.bytes());
            if (!binding) {
                return ClientControlOperationJournalError::StorageFailure;
            }
            const auto result = backend_.removeIfBindingMatches(*binding);
            if (result == ClientControlOperationRecordBackendError::None) {
                return ClientControlOperationJournalError::None;
            }
            if (result == ClientControlOperationRecordBackendError::Conflict) {
                continue;
            }
            return mapBackendError(result);
        }
        return ClientControlOperationJournalError::StorageFailure;
    } catch (...) {
        return ClientControlOperationJournalError::StorageFailure;
    }
}

ClientControlOperationResetDecision
ClientControlOperationAtomicJournal::resetAuthorized(
    const AuthorizedClientControlOperationReset& request)
{
    try {
        if (!client_control_record::isValidResetRequest(request)) {
            return ClientControlOperationResetDecision::InvalidRequest;
        }
        for (std::size_t attempt = 0U; attempt < maximumCasAttempts_;
             ++attempt) {
            auto loaded = backend_.load();
            if (loaded.error ==
                ClientControlOperationRecordBackendError::NotFound) {
                return ClientControlOperationResetDecision::NotFound;
            }
            if (!loaded.loaded()) {
                return ClientControlOperationResetDecision::Failure;
            }
            const auto record = client_control_record::parse(
                loaded.record.bytes());
            if (!record) {
                return ClientControlOperationResetDecision::Failure;
            }
            if (record->idempotencyKey != request.expectedIdempotencyKey ||
                record->deviceId != request.expectedDeviceId) {
                return ClientControlOperationResetDecision::
                    OperationMismatch;
            }
            const auto binding = bindingFor(loaded.record.bytes());
            if (!binding) {
                return ClientControlOperationResetDecision::Failure;
            }
            const auto result = backend_.removeIfBindingMatches(*binding);
            if (result == ClientControlOperationRecordBackendError::None) {
                return ClientControlOperationResetDecision::Reset;
            }
            if (result ==
                    ClientControlOperationRecordBackendError::Conflict ||
                result ==
                    ClientControlOperationRecordBackendError::NotFound) {
                continue;
            }
            return ClientControlOperationResetDecision::Failure;
        }
        return ClientControlOperationResetDecision::Failure;
    } catch (...) {
        return ClientControlOperationResetDecision::Failure;
    }
}

} // namespace devour::client
