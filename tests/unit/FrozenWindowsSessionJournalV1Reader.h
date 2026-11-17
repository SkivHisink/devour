#pragma once

#include "profile/OpenSslCrypto.h"

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <string_view>

namespace devour::test {

// Frozen from 8e0eb24 WindowsWireGuardSessionJournal.cpp parseRecord,
// canonicalUuidV4, validEnumValues, validAppliedOutcome and record validation,
// plus WindowsWireGuardSession.cpp selection validation. Numeric wire values
// deliberately do not use the current agent enums or validation functions.
struct FrozenSessionJournalV1Record {
    std::uint8_t operation{0U};
    std::uint8_t phase{0U};
    std::uint8_t state{0U};
    std::uint8_t result{0U};
    std::uint8_t adapterError{0U};
    std::uint64_t manifestVersion{0U};
    std::string idempotencyKey;
    std::string profileId;
    std::string deviceId;
    std::string candidateId;
};

namespace frozen_session_v1 {

[[nodiscard]] inline bool canonicalUuid(
    const std::string_view value, const bool versionFour) noexcept
{
    if (value.size() != 36U || value[8] != '-' || value[13] != '-' ||
        value[18] != '-' || value[23] != '-' ||
        (versionFour ? value[14] != '4'
                     : value[14] < '1' || value[14] > '8') ||
        (value[19] != '8' && value[19] != '9' &&
         value[19] != 'a' && value[19] != 'b')) {
        return false;
    }
    for (std::size_t index = 0U; index < value.size(); ++index) {
        if (index == 8U || index == 13U || index == 18U || index == 23U) {
            continue;
        }
        const char character = value[index];
        if (!((character >= '0' && character <= '9') ||
              (character >= 'a' && character <= 'f'))) {
            return false;
        }
    }
    return true;
}

[[nodiscard]] inline bool validRecord(
    const FrozenSessionJournalV1Record& record) noexcept
{
    if (record.operation < 1U || record.operation > 3U ||
        record.phase < 1U || record.phase > 4U ||
        record.state < 1U || record.state > 3U ||
        record.result > 16U || record.adapterError > 12U) {
        return false;
    }
    const std::string_view prefix = record.operation == 1U
        ? "connect-session:"
        : record.operation == 2U ? "disconnect-session:" : "release-protection:";
    if (!record.idempotencyKey.starts_with(prefix) ||
        !canonicalUuid(
            std::string_view(record.idempotencyKey).substr(prefix.size()), true)) {
        return false;
    }
    if (record.operation == 3U) {
        if (record.manifestVersion != 0U || !record.profileId.empty() ||
            !record.deviceId.empty() || !record.candidateId.empty()) {
            return false;
        }
    } else if (record.manifestVersion == 0U ||
        !canonicalUuid(record.profileId, false) ||
        !canonicalUuid(record.deviceId, false) ||
        !canonicalUuid(record.candidateId, false)) {
        return false;
    }
    if (record.phase == 1U) {
        return record.result == 1U && record.adapterError == 0U &&
            (record.operation != 2U ? record.state == 1U
                : record.state == 2U || record.state == 3U);
    }
    if (record.phase == 3U) {
        return record.state == 1U && record.adapterError == 0U &&
            (record.operation != 2U ? record.result == 2U
                                    : record.result == 0U);
    }
    if (record.result == 0U) {
        if (record.adapterError != 0U) {
            return false;
        }
        return record.operation != 1U ? record.state == 1U
            : record.state == 2U || (record.phase == 4U && record.state == 1U);
    }
    if (record.state != 1U && record.state != 3U) {
        return false;
    }
    return record.result == 9U || record.result == 10U
        ? record.adapterError != 0U : record.adapterError == 0U;
}

} // namespace frozen_session_v1

[[nodiscard]] inline std::optional<FrozenSessionJournalV1Record>
frozenReadSessionJournalV1(const std::span<const std::uint8_t> bytes) noexcept
{
    try {
        constexpr std::array<std::uint8_t, 8U> Magic{
            'R', 'B', 'S', 'S', '0', '0', '0', '1'};
        constexpr std::size_t HeaderBytes = 32U;
        constexpr std::size_t ChecksumBytes = 32U;
        if (bytes.size() < HeaderBytes + ChecksumBytes || bytes.size() > 4096U ||
            !std::equal(Magic.begin(), Magic.end(), bytes.begin())) {
            return std::nullopt;
        }
        const auto content = bytes.first(bytes.size() - ChecksumBytes);
        const auto checksum = profile::sha256(std::string_view(
            reinterpret_cast<const char*>(content.data()), content.size()));
        if (!checksum.has_value() ||
            !std::equal(checksum->begin(), checksum->end(),
                bytes.end() - ChecksumBytes)) {
            return std::nullopt;
        }
        if (content[13U] != 0U || content[14U] != 0U || content[15U] != 0U) {
            return std::nullopt;
        }
        FrozenSessionJournalV1Record record{
            .operation = content[8U], .phase = content[9U],
            .state = content[10U], .result = content[11U],
            .adapterError = content[12U],
        };
        for (std::size_t index = 16U; index < 24U; ++index) {
            record.manifestVersion =
                (record.manifestVersion << 8U) | content[index];
        }
        std::array<std::uint16_t, 4U> lengths{};
        for (std::size_t index = 0U; index < lengths.size(); ++index) {
            lengths[index] = static_cast<std::uint16_t>(
                (static_cast<std::uint16_t>(content[24U + index * 2U]) << 8U) |
                content[25U + index * 2U]);
        }
        const std::uint16_t selectionBytes = record.operation == 3U ? 0U : 36U;
        if (lengths[0U] == 0U || lengths[0U] > 80U ||
            lengths[1U] != selectionBytes || lengths[2U] != selectionBytes ||
            lengths[3U] != selectionBytes) {
            return std::nullopt;
        }
        std::size_t offset = HeaderBytes;
        const std::array<std::string*, 4U> fields{
            &record.idempotencyKey, &record.profileId,
            &record.deviceId, &record.candidateId};
        for (std::size_t index = 0U; index < fields.size(); ++index) {
            if (offset + lengths[index] > content.size()) {
                return std::nullopt;
            }
            fields[index]->assign(
                reinterpret_cast<const char*>(content.data() + offset),
                lengths[index]);
            offset += lengths[index];
        }
        if (offset != content.size() || !frozen_session_v1::validRecord(record)) {
            return std::nullopt;
        }
        return record;
    } catch (...) {
        return std::nullopt;
    }
}

[[nodiscard]] inline bool frozenSessionJournalV1Readable(
    const std::span<const std::uint8_t> bytes) noexcept
{
    return frozenReadSessionJournalV1(bytes).has_value();
}

} // namespace devour::test
