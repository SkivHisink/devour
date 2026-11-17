#include "client/ClientControlOperationRecordCodec.h"

#include "profile/SecretBytes.h"
#include "profile/StorageSupport.h"

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <optional>
#include <ranges>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace devour::client::client_control_record {
namespace {

constexpr std::array<std::uint8_t, 8> RecordMagic{
    'R', 'B', 'C', 'O', '0', '0', '0', '2',
};
constexpr std::array<std::uint8_t, 8> LegacyRecordMagic{
    'R', 'B', 'C', 'O', '0', '0', '0', '1',
};

void appendUnsigned16(
    std::vector<std::uint8_t>& output,
    const std::size_t value)
{
    output.push_back(static_cast<std::uint8_t>(value & 0xffU));
    output.push_back(
        static_cast<std::uint8_t>((value >> 8U) & 0xffU));
}

void appendUnsigned64(
    std::vector<std::uint8_t>& output,
    const std::uint64_t value)
{
    for (std::size_t index = 0; index < 8U; ++index) {
        output.push_back(static_cast<std::uint8_t>(
            (value >> (index * 8U)) & 0xffU));
    }
}

void appendString(
    std::vector<std::uint8_t>& output,
    const std::string_view value)
{
    appendUnsigned16(output, value.size());
    output.insert(output.end(), value.begin(), value.end());
}

void appendSecret(
    std::vector<std::uint8_t>& output,
    const profile::SecretBytes& value)
{
    appendUnsigned16(output, value.size());
    output.insert(
        output.end(), value.bytes().begin(), value.bytes().end());
}

class RecordReader final {
public:
    explicit RecordReader(const std::span<const std::uint8_t> bytes)
        : bytes_(bytes)
    {
    }

    [[nodiscard]] std::optional<std::uint8_t> readByte()
    {
        if (remaining() < 1U) {
            return std::nullopt;
        }
        return bytes_[offset_++];
    }

    [[nodiscard]] std::optional<std::uint16_t> readUnsigned16()
    {
        if (remaining() < 2U) {
            return std::nullopt;
        }
        const auto value = static_cast<std::uint16_t>(
            static_cast<std::uint16_t>(bytes_[offset_]) |
            (static_cast<std::uint16_t>(bytes_[offset_ + 1U]) << 8U));
        offset_ += 2U;
        return value;
    }

    [[nodiscard]] std::optional<std::uint64_t> readUnsigned64()
    {
        if (remaining() < 8U) {
            return std::nullopt;
        }
        std::uint64_t value = 0U;
        for (std::size_t index = 0; index < 8U; ++index) {
            value |= static_cast<std::uint64_t>(
                         bytes_[offset_ + index])
                << (index * 8U);
        }
        offset_ += 8U;
        return value;
    }

    [[nodiscard]] std::optional<std::string> readString(
        const std::size_t maximumSize)
    {
        const auto size = readUnsigned16();
        if (!size || *size > maximumSize || remaining() < *size) {
            return std::nullopt;
        }
        std::string value(
            reinterpret_cast<const char*>(bytes_.data() + offset_),
            *size);
        offset_ += *size;
        return value;
    }

    [[nodiscard]] std::optional<std::vector<std::uint8_t>> readBytes(
        const std::size_t size)
    {
        if (remaining() < size) {
            return std::nullopt;
        }
        std::vector<std::uint8_t> value(
            bytes_.begin() + static_cast<std::ptrdiff_t>(offset_),
            bytes_.begin() +
                static_cast<std::ptrdiff_t>(offset_ + size));
        offset_ += size;
        return value;
    }

    [[nodiscard]] std::optional<profile::SecretBytes> readSecret(
        const std::size_t maximumSize)
    {
        const auto size = readUnsigned16();
        if (!size || *size > maximumSize || remaining() < *size) {
            return std::nullopt;
        }
        std::vector<std::uint8_t> value(
            bytes_.begin() + static_cast<std::ptrdiff_t>(offset_),
            bytes_.begin() +
                static_cast<std::ptrdiff_t>(offset_ + *size));
        offset_ += *size;
        return profile::SecretBytes(std::move(value));
    }

    [[nodiscard]] bool finished() const noexcept
    {
        return offset_ == bytes_.size();
    }

private:
    [[nodiscard]] std::size_t remaining() const noexcept
    {
        return bytes_.size() - offset_;
    }

    std::span<const std::uint8_t> bytes_;
    std::size_t offset_{0U};
};

[[nodiscard]] bool sameSecret(
    const profile::SecretBytes& first,
    const profile::SecretBytes& second) noexcept
{
    return std::ranges::equal(first.bytes(), second.bytes());
}

[[nodiscard]] profile::SecretBytes copySecret(
    const profile::SecretBytes& value)
{
    return profile::SecretBytes(std::vector<std::uint8_t>(
        value.bytes().begin(), value.bytes().end()));
}

[[nodiscard]] bool isCanonicalUuidV4(
    const std::string_view value) noexcept
{
    if (!profile::storage::isCanonicalUuid(value) || value[14U] != '4') {
        return false;
    }
    const char variant = value[19U];
    return variant == '8' || variant == '9' || variant == 'a' ||
        variant == 'A' || variant == 'b' || variant == 'B';
}

} // namespace

std::vector<std::uint8_t> serialize(
    const ClientControlOperationRecord& record)
{
    std::vector<std::uint8_t> plaintext;
    try {
        plaintext.reserve(
            1024U + record.requestCredential.size() +
            record.responseAccessToken.size() +
            record.responseRefreshCredential.size());
        plaintext.insert(
            plaintext.end(), RecordMagic.begin(), RecordMagic.end());
        plaintext.push_back(static_cast<std::uint8_t>(record.operation));
        plaintext.push_back(static_cast<std::uint8_t>(record.phase));
        plaintext.push_back(
            static_cast<std::uint8_t>(record.reconcileReason));
        plaintext.push_back(0U);
        appendUnsigned64(plaintext, record.lastAcceptedVersion);
        appendUnsigned64(
            plaintext,
            static_cast<std::uint64_t>(record.retryUntilUnixSeconds));
        appendUnsigned64(
            plaintext,
            static_cast<std::uint64_t>(
                record.requestCredentialExpiresAtUnixSeconds));
        appendUnsigned64(
            plaintext,
            static_cast<std::uint64_t>(
                record.responseAccessExpiresAtUnixSeconds));
        appendString(plaintext, record.idempotencyKey);
        appendString(plaintext, record.deviceId);
        appendString(plaintext, record.profileId);
        appendString(plaintext, record.refreshFamilyId);
        plaintext.insert(
            plaintext.end(),
            record.signingPublicKey.begin(),
            record.signingPublicKey.end());
        appendString(plaintext, record.encryptionKeyId);
        appendSecret(plaintext, record.requestCredential);
        appendSecret(plaintext, record.responseAccessToken);
        appendSecret(plaintext, record.responseRefreshCredential);
        appendString(plaintext, record.responseRefreshFamilyId);
        appendString(plaintext, record.lifecycleOperationId);
        plaintext.push_back(record.continuation ? 1U : 0U);
        if (record.continuation) {
            const auto& continuation = *record.continuation;
            plaintext.push_back(static_cast<std::uint8_t>(continuation.operation));
            plaintext.push_back(static_cast<std::uint8_t>(continuation.reconcileReason));
            appendUnsigned64(plaintext, continuation.lastAcceptedVersion);
            appendUnsigned64(plaintext,
                static_cast<std::uint64_t>(continuation.retryUntilUnixSeconds));
            appendString(plaintext, continuation.idempotencyKey);
        }
    } catch (...) {
        profile::secureWipe(plaintext);
        throw;
    }
    return plaintext;
}

std::optional<ClientControlOperationRecord> parse(
    const std::span<const std::uint8_t> plaintext)
{
    if (plaintext.size() < RecordMagic.size()) {
        return std::nullopt;
    }
    const bool legacy = std::ranges::equal(
        LegacyRecordMagic, plaintext.first(RecordMagic.size()));
    if (!legacy && !std::ranges::equal(
            RecordMagic, plaintext.first(RecordMagic.size()))) {
        return std::nullopt;
    }

    RecordReader reader(plaintext.subspan(RecordMagic.size()));
    auto operation = reader.readByte();
    auto phase = reader.readByte();
    auto reason = reader.readByte();
    auto reserved = reader.readByte();
    auto lastAcceptedVersion = reader.readUnsigned64();
    auto retryUntil = reader.readUnsigned64();
    auto requestExpiresAt = reader.readUnsigned64();
    auto responseExpiresAt = reader.readUnsigned64();
    auto idempotencyKey = reader.readString(36U);
    auto deviceId = reader.readString(36U);
    auto profileId = reader.readString(36U);
    auto refreshFamilyId = reader.readString(36U);
    auto signingPublicKey = reader.readBytes(32U);
    auto encryptionKeyId = reader.readString(64U);
    auto requestCredential = reader.readSecret(4096U);
    auto responseAccessToken = reader.readSecret(4096U);
    auto responseRefreshCredential = reader.readSecret(2048U);
    auto responseRefreshFamilyId = reader.readString(36U);
    auto lifecycleOperationId = reader.readString(36U);
    std::optional<ClientControlOperationContinuation> continuation;
    if (!legacy) {
        const auto present = reader.readByte();
        if (!present || *present > 1U) {
            return std::nullopt;
        }
        if (*present == 1U) {
            const auto continuedOperation = reader.readByte();
            const auto continuedReason = reader.readByte();
            const auto continuedVersion = reader.readUnsigned64();
            const auto continuedRetryUntil = reader.readUnsigned64();
            auto continuedKey = reader.readString(36U);
            if (!continuedOperation || !continuedReason || !continuedVersion ||
                !continuedRetryUntil || !continuedKey ||
                *continuedRetryUntil > static_cast<std::uint64_t>(
                    (std::numeric_limits<std::int64_t>::max)())) {
                return std::nullopt;
            }
            continuation = ClientControlOperationContinuation{
                .operation = static_cast<ClientControlOperation>(*continuedOperation),
                .idempotencyKey = std::move(*continuedKey),
                .reconcileReason = static_cast<ReconcileReason>(*continuedReason),
                .lastAcceptedVersion = *continuedVersion,
                .retryUntilUnixSeconds = static_cast<std::int64_t>(*continuedRetryUntil),
            };
        }
    }
    const auto maximumInt64 = static_cast<std::uint64_t>(
        (std::numeric_limits<std::int64_t>::max)());
    if (!operation || !phase || !reason || !reserved || *reserved != 0U ||
        !lastAcceptedVersion || !retryUntil || *retryUntil > maximumInt64 ||
        !requestExpiresAt || *requestExpiresAt > maximumInt64 ||
        !responseExpiresAt || *responseExpiresAt > maximumInt64 ||
        !idempotencyKey || !deviceId || !profileId || !refreshFamilyId ||
        !signingPublicKey || !encryptionKeyId || !requestCredential ||
        !responseAccessToken || !responseRefreshCredential ||
        !responseRefreshFamilyId || !lifecycleOperationId ||
        !reader.finished()) {
        return std::nullopt;
    }

    if (*operation <
            static_cast<std::uint8_t>(
                ClientControlOperation::RefreshSession) ||
        *operation >
            static_cast<std::uint8_t>(
                ClientControlOperation::RevokeDevice) ||
        *phase <
            static_cast<std::uint8_t>(
                ClientControlOperationPhase::Prepared) ||
        *phase >
            static_cast<std::uint8_t>(
                ClientControlOperationPhase::Applied) ||
        *reason >
            static_cast<std::uint8_t>(ReconcileReason::ManualRepair)) {
        return std::nullopt;
    }

    ClientControlOperationRecord record{
        .operation = static_cast<ClientControlOperation>(*operation),
        .phase = static_cast<ClientControlOperationPhase>(*phase),
        .idempotencyKey = std::move(*idempotencyKey),
        .deviceId = std::move(*deviceId),
        .profileId = std::move(*profileId),
        .refreshFamilyId = std::move(*refreshFamilyId),
        .encryptionKeyId = std::move(*encryptionKeyId),
        .reconcileReason = static_cast<ReconcileReason>(*reason),
        .lastAcceptedVersion = *lastAcceptedVersion,
        .retryUntilUnixSeconds = static_cast<std::int64_t>(*retryUntil),
        .requestCredential = std::move(*requestCredential),
        .requestCredentialExpiresAtUnixSeconds =
            static_cast<std::int64_t>(*requestExpiresAt),
        .responseAccessToken = std::move(*responseAccessToken),
        .responseAccessExpiresAtUnixSeconds =
            static_cast<std::int64_t>(*responseExpiresAt),
        .responseRefreshCredential =
            std::move(*responseRefreshCredential),
        .responseRefreshFamilyId =
            std::move(*responseRefreshFamilyId),
        .lifecycleOperationId = std::move(*lifecycleOperationId),
        .continuation = std::move(continuation),
    };
    std::ranges::copy(
        *signingPublicKey, record.signingPublicKey.begin());
    if (!isValidClientControlOperationRecord(record)) {
        return std::nullopt;
    }
    return record;
}

bool samePreparedRecord(
    const ClientControlOperationRecord& first,
    const ClientControlOperationRecord& second) noexcept
{
    return first.operation == second.operation &&
        first.phase == ClientControlOperationPhase::Prepared &&
        second.phase == ClientControlOperationPhase::Prepared &&
        first.idempotencyKey == second.idempotencyKey &&
        first.deviceId == second.deviceId &&
        first.profileId == second.profileId &&
        first.refreshFamilyId == second.refreshFamilyId &&
        first.signingPublicKey == second.signingPublicKey &&
        first.encryptionKeyId == second.encryptionKeyId &&
        first.reconcileReason == second.reconcileReason &&
        first.lastAcceptedVersion == second.lastAcceptedVersion &&
        first.retryUntilUnixSeconds == second.retryUntilUnixSeconds &&
        first.requestCredentialExpiresAtUnixSeconds ==
            second.requestCredentialExpiresAtUnixSeconds &&
        first.continuation == second.continuation &&
        sameSecret(first.requestCredential, second.requestCredential);
}

static bool sameRecordBody(
    const ClientControlOperationRecord& first,
    const ClientControlOperationRecord& second) noexcept
{
    return first.operation == second.operation &&
        first.phase == second.phase &&
        first.idempotencyKey == second.idempotencyKey &&
        first.deviceId == second.deviceId &&
        first.profileId == second.profileId &&
        first.refreshFamilyId == second.refreshFamilyId &&
        first.signingPublicKey == second.signingPublicKey &&
        first.encryptionKeyId == second.encryptionKeyId &&
        first.reconcileReason == second.reconcileReason &&
        first.lastAcceptedVersion == second.lastAcceptedVersion &&
        first.retryUntilUnixSeconds == second.retryUntilUnixSeconds &&
        sameSecret(first.requestCredential, second.requestCredential) &&
        first.requestCredentialExpiresAtUnixSeconds ==
            second.requestCredentialExpiresAtUnixSeconds &&
        sameSecret(
            first.responseAccessToken, second.responseAccessToken) &&
        first.responseAccessExpiresAtUnixSeconds ==
            second.responseAccessExpiresAtUnixSeconds &&
        sameSecret(
            first.responseRefreshCredential,
            second.responseRefreshCredential) &&
        first.responseRefreshFamilyId ==
            second.responseRefreshFamilyId &&
        first.lifecycleOperationId == second.lifecycleOperationId;
}

bool sameRecord(
    const ClientControlOperationRecord& first,
    const ClientControlOperationRecord& second) noexcept
{
    return sameRecordBody(first, second) &&
        first.continuation == second.continuation;
}

bool isValidContinuationTransition(
    const ClientControlOperationRecord& expected,
    const ClientControlOperationRecord& replacement) noexcept
{
    if (!isValidClientControlOperationRecord(expected) ||
        !isValidClientControlOperationRecord(replacement) ||
        expected.deviceId != replacement.deviceId ||
        expected.profileId != replacement.profileId ||
        expected.refreshFamilyId != replacement.refreshFamilyId ||
        expected.signingPublicKey != replacement.signingPublicKey ||
        expected.encryptionKeyId != replacement.encryptionKeyId) {
        return false;
    }
    // Explicit cancellation may forget only the revoke intent; an in-flight
    // refresh (including its rotated credentials) must remain exactly intact.
    if (expected.continuation &&
        expected.continuation->operation == ClientControlOperation::RevokeDevice &&
        !replacement.continuation && sameRecordBody(expected, replacement)) {
        return true;
    }
    if (replacement.phase != ClientControlOperationPhase::Prepared) {
        return false;
    }
    if (expected.operation != ClientControlOperation::RefreshSession) {
        if (expected.phase != ClientControlOperationPhase::Prepared ||
            replacement.operation != ClientControlOperation::RefreshSession ||
            !replacement.continuation) {
            return false;
        }
        const auto& continuation = *replacement.continuation;
        return continuation.operation == expected.operation &&
            continuation.idempotencyKey == expected.idempotencyKey &&
            continuation.reconcileReason == expected.reconcileReason &&
            continuation.lastAcceptedVersion == expected.lastAcceptedVersion &&
            continuation.retryUntilUnixSeconds == expected.retryUntilUnixSeconds;
    }
    if (expected.phase != ClientControlOperationPhase::Applied ||
        !expected.continuation) {
        return false;
    }
    if (replacement.operation == ClientControlOperation::RefreshSession) {
        // An expired cached access response still commits its rotated refresh
        // credential before another refresh. Never drop the original mutation.
        return replacement.continuation == expected.continuation &&
            replacement.idempotencyKey != expected.idempotencyKey &&
            sameSecret(replacement.requestCredential,
                expected.responseRefreshCredential);
    }
    const auto& continuation = *expected.continuation;
    return !replacement.continuation &&
        replacement.operation == continuation.operation &&
        replacement.idempotencyKey == continuation.idempotencyKey &&
        replacement.reconcileReason == continuation.reconcileReason &&
        replacement.lastAcceptedVersion == continuation.lastAcceptedVersion &&
        replacement.retryUntilUnixSeconds == continuation.retryUntilUnixSeconds &&
        replacement.requestCredentialExpiresAtUnixSeconds ==
            expected.responseAccessExpiresAtUnixSeconds &&
        sameSecret(replacement.requestCredential, expected.responseAccessToken);
}

ClientControlOperationJournalError applyRefreshOutcome(
    ClientControlOperationRecord& record,
    const std::string_view idempotencyKey,
    const SessionTokens& response)
{
    if (record.idempotencyKey != idempotencyKey ||
        record.operation != ClientControlOperation::RefreshSession) {
        return ClientControlOperationJournalError::OperationMismatch;
    }
    if (record.phase == ClientControlOperationPhase::Applied) {
        const bool same =
            record.responseAccessExpiresAtUnixSeconds ==
                response.accessExpiresAtUnixSeconds &&
            record.responseRefreshFamilyId == response.refreshFamilyId &&
            sameSecret(record.responseAccessToken, response.accessToken) &&
            sameSecret(
                record.responseRefreshCredential,
                response.refreshCredential);
        return same ? ClientControlOperationJournalError::None
                    : ClientControlOperationJournalError::InvalidTransition;
    }

    record.phase = ClientControlOperationPhase::Applied;
    record.responseAccessToken = copySecret(response.accessToken);
    record.responseAccessExpiresAtUnixSeconds =
        response.accessExpiresAtUnixSeconds;
    record.responseRefreshCredential =
        copySecret(response.refreshCredential);
    record.responseRefreshFamilyId = response.refreshFamilyId;
    return isValidClientControlOperationRecord(record)
        ? ClientControlOperationJournalError::None
        : ClientControlOperationJournalError::InvalidRecord;
}

ClientControlOperationJournalError applyMutationOutcome(
    ClientControlOperationRecord& record,
    const std::string_view idempotencyKey,
    const std::string_view lifecycleOperationId)
{
    if (record.idempotencyKey != idempotencyKey ||
        record.operation == ClientControlOperation::RefreshSession) {
        return ClientControlOperationJournalError::OperationMismatch;
    }
    if (record.phase == ClientControlOperationPhase::Applied) {
        return record.lifecycleOperationId == lifecycleOperationId
            ? ClientControlOperationJournalError::None
            : ClientControlOperationJournalError::InvalidTransition;
    }

    record.phase = ClientControlOperationPhase::Applied;
    record.lifecycleOperationId = std::string(lifecycleOperationId);
    return isValidClientControlOperationRecord(record)
        ? ClientControlOperationJournalError::None
        : ClientControlOperationJournalError::InvalidRecord;
}

bool isValidResetRequest(
    const AuthorizedClientControlOperationReset& request) noexcept
{
    return isCanonicalUuidV4(request.expectedIdempotencyKey) &&
        profile::storage::isCanonicalUuid(request.expectedDeviceId) &&
        profile::storage::isCanonicalUuid(request.lifecycleOperationId);
}

} // namespace devour::client::client_control_record
