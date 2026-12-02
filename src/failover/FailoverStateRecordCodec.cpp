#include "failover/FailoverStateRecordCodec.h"

#include "profile/OpenSslCrypto.h"

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <ranges>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace devour::failover::failover_state_record {
namespace {

constexpr std::array<std::uint8_t, 8> RecordMagic{
    'R', 'B', 'F', 'S', '0', '0', '0', '2',
};
constexpr std::size_t MaximumCandidateIdSize = 128U;

void appendU64(
    std::vector<std::uint8_t>& destination,
    const std::uint64_t value)
{
    for (std::size_t index = 0U; index < 8U; ++index) {
        destination.push_back(static_cast<std::uint8_t>(
            (value >> (index * 8U)) & 0xffU));
    }
}

void appendString(
    std::vector<std::uint8_t>& destination,
    const std::string_view value)
{
    destination.push_back(static_cast<std::uint8_t>(value.size()));
    destination.insert(destination.end(), value.begin(), value.end());
}

[[nodiscard]] std::vector<std::uint8_t> serializeContext(
    const FailoverStateContext& context)
{
    std::vector<std::uint8_t> bytes;
    bytes.reserve(
        context.profileId.size() + context.deviceId.size() +
        context.networkScopeId.size() + 8U);
    bytes.insert(
        bytes.end(), context.profileId.begin(), context.profileId.end());
    bytes.insert(
        bytes.end(), context.deviceId.begin(), context.deviceId.end());
    appendU64(bytes, context.manifestVersion);
    bytes.insert(
        bytes.end(),
        context.networkScopeId.begin(),
        context.networkScopeId.end());
    return bytes;
}

class RecordReader final {
public:
    explicit RecordReader(
        const std::span<const std::uint8_t> bytes) noexcept
        : bytes_(bytes)
    {
    }

    [[nodiscard]] std::optional<std::uint64_t> readU64() noexcept
    {
        if (remaining() < 8U) {
            return std::nullopt;
        }
        std::uint64_t value = 0U;
        for (std::size_t index = 0U; index < 8U; ++index) {
            value |= static_cast<std::uint64_t>(
                         bytes_[offset_ + index])
                << (index * 8U);
        }
        offset_ += 8U;
        return value;
    }

    [[nodiscard]] std::optional<std::uint8_t> readU8() noexcept
    {
        if (remaining() < 1U) {
            return std::nullopt;
        }
        return bytes_[offset_++];
    }

    [[nodiscard]] std::optional<std::string> readString(
        const std::size_t maximumSize)
    {
        const auto length = readU8();
        if (!length || *length > maximumSize || remaining() < *length) {
            return std::nullopt;
        }
        std::string value(
            reinterpret_cast<const char*>(bytes_.data() + offset_),
            *length);
        offset_ += *length;
        return value;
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

[[nodiscard]] std::string hexDigest(
    const std::span<const std::uint8_t, 32> digest)
{
    constexpr std::array<char, 16> Hex{
        '0', '1', '2', '3', '4', '5', '6', '7',
        '8', '9', 'a', 'b', 'c', 'd', 'e', 'f',
    };
    std::string encoded;
    encoded.reserve(64U);
    for (const std::uint8_t byte : digest) {
        encoded.push_back(Hex[(byte >> 4U) & 0x0fU]);
        encoded.push_back(Hex[byte & 0x0fU]);
    }
    return encoded;
}

} // namespace

std::vector<std::uint8_t> serialize(
    const FailoverStateContext& context,
    const Record& record)
{
    std::vector<std::uint8_t> plaintext;
    plaintext.reserve(1024U);
    plaintext.insert(
        plaintext.end(), RecordMagic.begin(), RecordMagic.end());
    appendU64(plaintext, record.revision);
    appendString(plaintext, context.profileId);
    appendString(plaintext, context.deviceId);
    appendU64(plaintext, context.manifestVersion);
    appendString(plaintext, context.networkScopeId);
    appendString(plaintext, record.state.writtenAt.sessionAnchorId);
    appendU64(
        plaintext, record.state.writtenAt.monotonicMilliseconds);

    plaintext.push_back(static_cast<std::uint8_t>(
        record.state.candidateCooldowns.size()));
    for (const auto& cooldown : record.state.candidateCooldowns) {
        appendString(plaintext, cooldown.candidateId);
        appendU64(plaintext, cooldown.remainingSeconds);
    }

    plaintext.push_back(static_cast<std::uint8_t>(
        record.state.automaticSwitchAgesSeconds.size()));
    for (const std::uint64_t age :
         record.state.automaticSwitchAgesSeconds) {
        appendU64(plaintext, age);
    }

    if (record.state.lastGoodCandidateId) {
        appendString(plaintext, *record.state.lastGoodCandidateId);
    } else {
        plaintext.push_back(0U);
    }
    if (!record.state.failedEntries.empty()) {
        plaintext.push_back(static_cast<std::uint8_t>(record.state.failedEntries.size()));
        for (const auto& failed : record.state.failedEntries) {
            appendString(plaintext, failed.entryCode);
            appendString(plaintext, failed.faultDomain);
            appendU64(plaintext, failed.remainingSeconds);
        }
    }
    return plaintext;
}

std::optional<Record> parse(
    const FailoverStateContext& expectedContext,
    const std::span<const std::uint8_t> plaintext)
{
    if (!isValidFailoverStateContext(expectedContext) ||
        plaintext.size() < RecordMagic.size() ||
        !std::ranges::equal(
            RecordMagic, plaintext.first(RecordMagic.size()))) {
        return std::nullopt;
    }

    RecordReader reader(plaintext.subspan(RecordMagic.size()));
    const auto revision = reader.readU64();
    const auto profileId = reader.readString(36U);
    const auto deviceId = reader.readString(36U);
    const auto manifestVersion = reader.readU64();
    const auto networkScopeId = reader.readString(NetworkScopeIdSize);
    auto sessionAnchorId = reader.readString(FailoverSessionAnchorIdSize);
    const auto monotonicMilliseconds = reader.readU64();
    const auto cooldownCount = reader.readU8();
    if (!revision || *revision == 0U || !profileId ||
        *profileId != expectedContext.profileId || !deviceId ||
        *deviceId != expectedContext.deviceId || !manifestVersion ||
        *manifestVersion != expectedContext.manifestVersion ||
        !networkScopeId ||
        *networkScopeId != expectedContext.networkScopeId ||
        !sessionAnchorId || !monotonicMilliseconds || !cooldownCount ||
        *cooldownCount > MaximumPersistedCandidates) {
        return std::nullopt;
    }

    PersistedFailoverState state{
        .writtenAt = {
            .sessionAnchorId = std::move(*sessionAnchorId),
            .monotonicMilliseconds = *monotonicMilliseconds,
        },
    };
    state.candidateCooldowns.reserve(*cooldownCount);
    for (std::size_t index = 0U; index < *cooldownCount; ++index) {
        auto candidateId = reader.readString(MaximumCandidateIdSize);
        const auto remaining = reader.readU64();
        if (!candidateId || !remaining) {
            return std::nullopt;
        }
        state.candidateCooldowns.push_back({
            .candidateId = std::move(*candidateId),
            .remainingSeconds = *remaining,
        });
    }

    const auto switchCount = reader.readU8();
    if (!switchCount || *switchCount > MaximumPersistedSwitches) {
        return std::nullopt;
    }
    state.automaticSwitchAgesSeconds.reserve(*switchCount);
    for (std::size_t index = 0U; index < *switchCount; ++index) {
        const auto age = reader.readU64();
        if (!age) {
            return std::nullopt;
        }
        state.automaticSwitchAgesSeconds.push_back(*age);
    }

    auto lastGood = reader.readString(MaximumCandidateIdSize);
    if (!lastGood) {
        return std::nullopt;
    }
    if (!lastGood->empty()) {
        state.lastGoodCandidateId = std::move(*lastGood);
    }
    // Older records end after last-good. A present trailer contains the
    // independently persisted, entry-wide cooldowns from a confirmed failure.
    if (!reader.finished()) {
        const auto failedCount = reader.readU8();
        if (!failedCount || *failedCount == 0U || *failedCount > MaximumPersistedCandidates)
            return std::nullopt;
        state.failedEntries.reserve(*failedCount);
        for (std::size_t index = 0U; index < *failedCount; ++index) {
            auto entryCode = reader.readString(32U);
            auto faultDomain = reader.readString(64U);
            const auto remainingSeconds = reader.readU64();
            if (!entryCode || !faultDomain || !remainingSeconds) return std::nullopt;
            state.failedEntries.push_back({
                .entryCode = std::move(*entryCode),
                .faultDomain = std::move(*faultDomain),
                .remainingSeconds = *remainingSeconds,
            });
        }
        if (!reader.finished()) return std::nullopt;
    }
    if (!isStructurallyValidPersistedFailoverState(state)) {
        return std::nullopt;
    }
    return Record{
        .revision = *revision,
        .state = std::move(state),
    };
}

std::optional<std::string> storageKey(
    const FailoverStateContext& context) noexcept
{
    try {
        if (!isValidFailoverStateContext(context)) {
            return std::nullopt;
        }
        const auto contextBytes = serializeContext(context);
        const auto digest = profile::sha256(std::string_view(
            reinterpret_cast<const char*>(contextBytes.data()),
            contextBytes.size()));
        return digest ? std::optional<std::string>(hexDigest(*digest))
                      : std::nullopt;
    } catch (...) {
        return std::nullopt;
    }
}

bool sameState(
    const PersistedFailoverState& first,
    const PersistedFailoverState& second) noexcept
{
    const bool sameCooldowns =
        first.candidateCooldowns.size() ==
            second.candidateCooldowns.size() &&
        std::ranges::equal(
            first.candidateCooldowns,
            second.candidateCooldowns,
            [](const PersistedCandidateCooldown& left,
               const PersistedCandidateCooldown& right) {
                return left.candidateId == right.candidateId &&
                    left.remainingSeconds == right.remainingSeconds;
            });
    return first.writtenAt.sessionAnchorId ==
            second.writtenAt.sessionAnchorId &&
        first.writtenAt.monotonicMilliseconds ==
            second.writtenAt.monotonicMilliseconds &&
        sameCooldowns &&
        first.automaticSwitchAgesSeconds ==
            second.automaticSwitchAgesSeconds &&
        first.lastGoodCandidateId == second.lastGoodCandidateId &&
        first.failedEntries == second.failedEntries;
}

} // namespace devour::failover::failover_state_record
