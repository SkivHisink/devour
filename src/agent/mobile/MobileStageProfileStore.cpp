#include "agent/mobile/MobileStageProfileStore.h"

#include "agent/LocalAgentWire.h"
#include "profile/OpenSslCrypto.h"

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <optional>
#include <ranges>
#include <span>
#include <stdexcept>
#include <string_view>
#include <utility>
#include <vector>

namespace devour::agent::mobile {
namespace {

constexpr std::array<std::uint8_t, 8> RecordMagic{
    'R', 'B', 'M', 'S', '0', '0', '0', '1',
};
constexpr std::array<std::uint8_t, 8> ValidityRecordMagic{
    'R', 'B', 'M', 'S', '0', '0', '0', '2',
};
constexpr std::size_t PayloadLengthOffset = RecordMagic.size();
constexpr std::size_t PayloadDigestOffset = PayloadLengthOffset + 4U;
constexpr std::size_t PayloadOffset = PayloadDigestOffset + 32U;
constexpr std::size_t MaximumConfiguredCasAttempts = 64U;
static_assert(PayloadOffset == MobileStageProfileRecordHeaderSize);
static_assert(MaximumMobileStageProfilePayloadBytes <=
              (std::numeric_limits<std::uint32_t>::max)());

class WipeVectorOnExit final {
public:
    explicit WipeVectorOnExit(
        std::vector<std::uint8_t>& bytes) noexcept
        : bytes_(bytes)
    {
    }

    WipeVectorOnExit(const WipeVectorOnExit&) = delete;
    WipeVectorOnExit& operator=(const WipeVectorOnExit&) = delete;

    ~WipeVectorOnExit()
    {
        profile::secureWipe(bytes_);
    }

private:
    std::vector<std::uint8_t>& bytes_;
};

[[nodiscard]] std::optional<std::array<std::uint8_t, 32>> digestFor(
    const std::span<const std::uint8_t> bytes) noexcept
{
    return profile::sha256(std::string_view(
        reinterpret_cast<const char*>(bytes.data()), bytes.size()));
}

void appendUnsigned32(
    std::vector<std::uint8_t>& output,
    const std::uint32_t value)
{
    for (std::size_t index = 0U; index < 4U; ++index) {
        output.push_back(static_cast<std::uint8_t>(
            (value >> (index * 8U)) & 0xffU));
    }
}

[[nodiscard]] std::uint32_t readUnsigned32(
    const std::span<const std::uint8_t, 4> bytes) noexcept
{
    std::uint32_t value = 0U;
    for (std::size_t index = 0U; index < bytes.size(); ++index) {
        value |= static_cast<std::uint32_t>(bytes[index]) <<
            (index * 8U);
    }
    return value;
}

void appendUnsigned64(std::vector<std::uint8_t>& output, std::uint64_t value)
{
    for (unsigned index = 0U; index < 8U; ++index) {
        output.push_back(static_cast<std::uint8_t>(value >> (index * 8U)));
    }
}

std::uint64_t readUnsigned64(std::span<const std::uint8_t> input,
                             std::size_t offset) noexcept
{
    std::uint64_t value = 0U;
    for (unsigned index = 0U; index < 8U; ++index) {
        value |= static_cast<std::uint64_t>(input[offset + index]) << (index * 8U);
    }
    return value;
}

bool validAnchor(const ProfileValidityClockSample& anchor) noexcept
{
    return isValidProfileValidityClockSample(anchor);
}

[[nodiscard]] std::optional<profile::SecretBytes> canonicalPayload(
    const StageProfileRequest& request) noexcept
{
    try {
        if (request.protocolVersion != LocalAgentProtocolVersion) {
            return std::nullopt;
        }
        auto payload = encodeStageProfilePayload(request);
        WipeVectorOnExit wipePayload(payload);
        if (payload.empty() ||
            payload.size() > MaximumMobileStageProfilePayloadBytes) {
            return std::nullopt;
        }
        auto decoded = decodeStageProfilePayload(payload);
        if (!decoded.decoded() ||
            decoded.value->protocolVersion != LocalAgentProtocolVersion) {
            return std::nullopt;
        }
        auto canonical = encodeStageProfilePayload(*decoded.value);
        WipeVectorOnExit wipeCanonical(canonical);
        if (!std::ranges::equal(payload, canonical)) {
            return std::nullopt;
        }
        return profile::SecretBytes(std::move(payload));
    } catch (...) {
        return std::nullopt;
    }
}

[[nodiscard]] std::optional<profile::SecretBytes> encodeRecord(
    const StageProfileRequest& request,
    const std::optional<ProfileValidityClockSample>& anchor,
    LocalAgentSessionError validityFailure = LocalAgentSessionError::None) noexcept
{
    try {
        if (request.validity.has_value() != anchor.has_value() ||
            (anchor && !validAnchor(*anchor))) {
            return std::nullopt;
        }
        auto payload = canonicalPayload(request);
        if (!payload) {
            return std::nullopt;
        }
        const auto digest = digestFor(payload->bytes());
        if (!digest) {
            return std::nullopt;
        }
        std::vector<std::uint8_t> record;
        WipeVectorOnExit wipeRecord(record);
        record.reserve(MaximumMobileStageProfileRecordBytes);
        const auto& magic = anchor ? ValidityRecordMagic : RecordMagic;
        record.insert(
            record.end(), magic.begin(), magic.end());
        appendUnsigned32(
            record, static_cast<std::uint32_t>(payload->size()));
        record.insert(record.end(), digest->begin(), digest->end());
        if (anchor) {
            appendUnsigned64(record, anchor->wallUnixSeconds);
            appendUnsigned64(record, anchor->elapsedMilliseconds);
            record.push_back(static_cast<std::uint8_t>(anchor->bootId.size()));
            record.insert(record.end(), anchor->bootId.begin(), anchor->bootId.end());
            record.resize(MobileStageProfileValidityHeaderSize - 1U, 0U);
            record.push_back(validityFailure == LocalAgentSessionError::ProfileExpired ? 1U :
                validityFailure == LocalAgentSessionError::ClockUntrusted ? 2U : 0U);
        }
        record.insert(
            record.end(), payload->bytes().begin(), payload->bytes().end());
        return profile::SecretBytes(std::move(record));
    } catch (...) {
        return std::nullopt;
    }
}

[[nodiscard]] std::optional<MobileStageProfileLoad> decodeRecord(
    const std::span<const std::uint8_t> record) noexcept
{
    try {
        if (record.size() < PayloadOffset ||
            record.size() > MaximumMobileStageProfileRecordBytes ||
            (!std::ranges::equal(RecordMagic, record.first(RecordMagic.size())) &&
             !std::ranges::equal(ValidityRecordMagic, record.first(RecordMagic.size())))) {
            return std::nullopt;
        }
        const bool hasValidity = record[7U] == '2';
        const auto payloadOffset = hasValidity
            ? MobileStageProfileValidityHeaderSize : PayloadOffset;
        std::optional<ProfileValidityClockSample> anchor;
        LocalAgentSessionError validityFailure = LocalAgentSessionError::None;
        if (hasValidity) {
            if (record.size() < payloadOffset || record[60U] == 0U || record[60U] > 64U || record[125U] > 2U) {
                return std::nullopt;
            }
            validityFailure = record[125U] == 1U ? LocalAgentSessionError::ProfileExpired :
                record[125U] == 2U ? LocalAgentSessionError::ClockUntrusted : LocalAgentSessionError::None;
            anchor = ProfileValidityClockSample{
                .wallUnixSeconds = readUnsigned64(record, 44U),
                .elapsedMilliseconds = readUnsigned64(record, 52U),
                .bootId = std::string(reinterpret_cast<const char*>(record.data() + 61U), record[60U]),
            };
            if (!validAnchor(*anchor) || !std::ranges::all_of(
                    record.subspan(61U + record[60U], 64U - record[60U]),
                    [](std::uint8_t byte) { return byte == 0U; })) {
                return std::nullopt;
            }
        }
        const auto payloadSize = readUnsigned32(
            std::span<const std::uint8_t, 4>(
                record.data() + PayloadLengthOffset, 4U));
        if (payloadSize == 0U ||
            payloadSize > MaximumMobileStageProfilePayloadBytes ||
            record.size() != payloadOffset + payloadSize) {
            return std::nullopt;
        }
        const auto payload = record.subspan(payloadOffset, payloadSize);
        const auto digest = digestFor(payload);
        if (!digest ||
            !std::ranges::equal(
                *digest,
                record.subspan(PayloadDigestOffset, digest->size()))) {
            return std::nullopt;
        }
        LocalAgentWireBytes payloadCopy(payload.begin(), payload.end());
        WipeVectorOnExit wipePayload(payloadCopy);
        auto decoded = decodeStageProfilePayload(payloadCopy);
        if (!decoded.decoded() || decoded.value->validity.has_value() != hasValidity) {
            return std::nullopt;
        }
        auto canonical = canonicalPayload(*decoded.value);
        if (!canonical ||
            !std::ranges::equal(canonical->bytes(), payload)) {
            return std::nullopt;
        }
        return MobileStageProfileLoad{
            .request = std::move(decoded.value),
            .validityAnchor = std::move(anchor),
            .validityFailure = validityFailure,
            .error = MobileStageProfileStoreError::None,
        };
    } catch (...) {
        return std::nullopt;
    }
}

[[nodiscard]] MobileStageProfileStoreError mapBackendError(
    const MobileStageProfileBackendError error) noexcept
{
    switch (error) {
    case MobileStageProfileBackendError::None:
        return MobileStageProfileStoreError::None;
    case MobileStageProfileBackendError::NotFound:
        return MobileStageProfileStoreError::NotFound;
    case MobileStageProfileBackendError::Conflict:
        return MobileStageProfileStoreError::Conflict;
    case MobileStageProfileBackendError::InvalidRecord:
        return MobileStageProfileStoreError::InvalidRecord;
    case MobileStageProfileBackendError::ProtectFailure:
        return MobileStageProfileStoreError::ProtectFailure;
    case MobileStageProfileBackendError::UnprotectFailure:
        return MobileStageProfileStoreError::UnprotectFailure;
    case MobileStageProfileBackendError::StorageFailure:
        return MobileStageProfileStoreError::StorageFailure;
    }
    return MobileStageProfileStoreError::StorageFailure;
}

} // namespace

bool isCanonicalMobileStageProfileRequest(
    const StageProfileRequest& request) noexcept
{
    return canonicalPayload(request).has_value();
}

MobileStageProfileAtomicStore::MobileStageProfileAtomicStore(
    IMobileStageProfileRecordBackend& backend,
    const std::size_t maximumCasAttempts)
    : backend_(backend), maximumCasAttempts_(maximumCasAttempts)
{
    if (maximumCasAttempts_ == 0U ||
        maximumCasAttempts_ > MaximumConfiguredCasAttempts) {
        throw std::invalid_argument(
            "invalid mobile-stage-profile CAS attempt bound");
    }
}

MobileStageProfileStoreError MobileStageProfileAtomicStore::save(
    const StageProfileRequest& request,
    std::optional<ProfileValidityClockSample> validityAnchor)
{
    try {
        auto candidate = encodeRecord(request, validityAnchor);
        if (!candidate) {
            return MobileStageProfileStoreError::InvalidRequest;
        }
        const auto candidateBinding = digestFor(candidate->bytes());
        if (!candidateBinding) {
            return MobileStageProfileStoreError::StorageFailure;
        }

        for (std::size_t attempt = 0U; attempt < maximumCasAttempts_;
             ++attempt) {
            auto loaded = backend_.load();
            if (loaded.error == MobileStageProfileBackendError::NotFound) {
                const auto result = backend_.addIfAbsent(
                    candidate->bytes(), *candidateBinding);
                if (result == MobileStageProfileBackendError::None) {
                    return MobileStageProfileStoreError::None;
                }
                if (result == MobileStageProfileBackendError::Conflict) {
                    continue;
                }
                return mapBackendError(result);
            }
            if (!loaded.loaded()) {
                return mapBackendError(loaded.error);
            }
            if (std::ranges::equal(
                    loaded.record.bytes(), candidate->bytes())) {
                return MobileStageProfileStoreError::None;
            }

            const auto existing = decodeRecord(loaded.record.bytes());
            if (!existing) {
                return MobileStageProfileStoreError::InvalidRecord;
            }
            if (existing->request->profileId == request.profileId &&
                existing->request->deviceId == request.deviceId) {
                if (request.manifestVersion < existing->request->manifestVersion) {
                    return MobileStageProfileStoreError::Rollback;
                }
                if (request.manifestVersion == existing->request->manifestVersion) {
                    if (existing->validityFailure != LocalAgentSessionError::None) {
                        return existing->validityFailure == LocalAgentSessionError::ProfileExpired
                            ? MobileStageProfileStoreError::ProfileExpired : MobileStageProfileStoreError::ClockUntrusted;
                    }
                    const auto oldPayload = canonicalPayload(*existing->request);
                    const auto newPayload = canonicalPayload(request);
                    if (oldPayload && newPayload && std::ranges::equal(
                            oldPayload->bytes(), newPayload->bytes())) {
                        // An exact replay cannot reset the trusted clock anchor.
                        return MobileStageProfileStoreError::None;
                    }
                    return MobileStageProfileStoreError::Conflict;
                }
                const auto oldEpoch = existing->request->validity
                    ? existing->request->validity->epoch : 0U;
                const auto newEpoch = request.validity ? request.validity->epoch : 0U;
                if (newEpoch < oldEpoch) {
                    return MobileStageProfileStoreError::Rollback;
                }
            }

            const auto expectedBinding = digestFor(loaded.record.bytes());
            if (!expectedBinding) {
                return MobileStageProfileStoreError::StorageFailure;
            }
            const auto result = backend_.replaceIfBindingMatches(
                candidate->bytes(),
                *expectedBinding,
                *candidateBinding);
            if (result == MobileStageProfileBackendError::None) {
                return MobileStageProfileStoreError::None;
            }
            if (result == MobileStageProfileBackendError::Conflict) {
                continue;
            }
            return mapBackendError(result);
        }
        return MobileStageProfileStoreError::StorageFailure;
    } catch (...) {
        return MobileStageProfileStoreError::StorageFailure;
    }
}

MobileStageProfileLoad MobileStageProfileAtomicStore::load()
{
    try {
        auto loaded = backend_.load();
        if (!loaded.loaded()) {
            return {.error = mapBackendError(loaded.error)};
        }
        auto decoded = decodeRecord(loaded.record.bytes());
        if (!decoded) {
            return {.error = MobileStageProfileStoreError::InvalidRecord};
        }
        return std::move(*decoded);
    } catch (...) {
        return {.error = MobileStageProfileStoreError::StorageFailure};
    }
}

MobileStageProfileStoreError MobileStageProfileAtomicStore::invalidateValidity(
    const StageProfileRequest& request, LocalAgentSessionError failure)
{
    if (!request.validity || (failure != LocalAgentSessionError::ProfileExpired &&
        failure != LocalAgentSessionError::ClockUntrusted)) return MobileStageProfileStoreError::None;
    try {
        for (std::size_t attempt = 0U; attempt < maximumCasAttempts_; ++attempt) {
            auto loaded = backend_.load();
            if (!loaded.loaded()) return mapBackendError(loaded.error);
            auto existing = decodeRecord(loaded.record.bytes());
            if (!existing) return MobileStageProfileStoreError::InvalidRecord;
            if (existing->request->profileId != request.profileId ||
                existing->request->deviceId != request.deviceId ||
                existing->request->manifestVersion != request.manifestVersion) {
                return MobileStageProfileStoreError::None;
            }
            if (existing->validityFailure != LocalAgentSessionError::None) {
                return MobileStageProfileStoreError::None;
            }
            auto replacement = encodeRecord(*existing->request, existing->validityAnchor, failure);
            auto previousBinding = digestFor(loaded.record.bytes());
            auto nextBinding = replacement ? digestFor(replacement->bytes()) : std::nullopt;
            if (!replacement || !previousBinding || !nextBinding) {
                return MobileStageProfileStoreError::StorageFailure;
            }
            const auto result = backend_.replaceIfBindingMatches(
                replacement->bytes(), *previousBinding, *nextBinding);
            if (result == MobileStageProfileBackendError::Conflict) continue;
            return mapBackendError(result);
        }
        return MobileStageProfileStoreError::StorageFailure;
    } catch (...) {
        return MobileStageProfileStoreError::StorageFailure;
    }
}

std::string_view mobileStageProfileStoreErrorCode(
    const MobileStageProfileStoreError error) noexcept
{
    switch (error) {
    case MobileStageProfileStoreError::None:
        return "none";
    case MobileStageProfileStoreError::NotFound:
        return "not_found";
    case MobileStageProfileStoreError::InvalidRequest:
        return "invalid_request";
    case MobileStageProfileStoreError::InvalidRecord:
        return "invalid_record";
    case MobileStageProfileStoreError::Conflict:
        return "conflict";
    case MobileStageProfileStoreError::Rollback:
        return "rollback";
    case MobileStageProfileStoreError::ProfileExpired:
        return "profile_expired";
    case MobileStageProfileStoreError::ClockUntrusted:
        return "clock_untrusted";
    case MobileStageProfileStoreError::ProtectFailure:
        return "protect_failure";
    case MobileStageProfileStoreError::UnprotectFailure:
        return "unprotect_failure";
    case MobileStageProfileStoreError::StorageFailure:
        return "storage_failure";
    }
    return "unknown";
}

} // namespace devour::agent::mobile
