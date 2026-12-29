#include "agent/android/AndroidVpnServiceProtocol.h"

#include <algorithm>
#include <array>
#include <string_view>

namespace devour::agent::android_vpn::protocol {
namespace {

constexpr std::string_view Magic{"RBVS0001"};
constexpr std::uint8_t ConsentPreparedFlag = 1U << 0U;
constexpr std::uint8_t ForegroundServiceFlag = 1U << 1U;
constexpr std::uint8_t TunOwnedFlag = 1U << 2U;
constexpr std::uint8_t PacketEngineRunningFlag = 1U << 3U;
constexpr std::uint8_t KnownFlags = ConsentPreparedFlag |
    ForegroundServiceFlag | TunOwnedFlag | PacketEngineRunningFlag;

[[nodiscard]] bool knownStatus(const std::uint8_t value) noexcept
{
    return value <= static_cast<std::uint8_t>(Status::ProfileValidityRejected);
}

[[nodiscard]] bool knownState(const std::uint8_t value) noexcept
{
    return value <= static_cast<std::uint8_t>(State::Failed);
}

void appendU64(
    std::vector<std::uint8_t>& output,
    const std::uint64_t value)
{
    for (std::size_t index = 0U; index < 8U; ++index) {
        output.push_back(static_cast<std::uint8_t>(
            (value >> (index * 8U)) & 0xffU));
    }
}

[[nodiscard]] std::uint64_t readU64(
    const std::span<const std::uint8_t> bytes,
    const std::size_t offset) noexcept
{
    std::uint64_t value = 0U;
    for (std::size_t index = 0U; index < 8U; ++index) {
        value |= static_cast<std::uint64_t>(bytes[offset + index])
            << (index * 8U);
    }
    return value;
}

[[nodiscard]] std::uint8_t flagsFor(const Snapshot& snapshot) noexcept
{
    std::uint8_t flags = 0U;
    if (snapshot.consentPrepared) {
        flags |= ConsentPreparedFlag;
    }
    if (snapshot.foregroundService) {
        flags |= ForegroundServiceFlag;
    }
    if (snapshot.tunOwned) {
        flags |= TunOwnedFlag;
    }
    if (snapshot.packetEngineRunning) {
        flags |= PacketEngineRunningFlag;
    }
    return flags;
}

} // namespace

bool isValidSnapshot(const Snapshot& snapshot) noexcept
{
    if (!knownStatus(static_cast<std::uint8_t>(snapshot.status)) ||
        !knownState(static_cast<std::uint8_t>(snapshot.state))) {
        return false;
    }
    const bool runtimeStopped = !snapshot.foregroundService &&
        !snapshot.tunOwned && !snapshot.packetEngineRunning;
    if ((snapshot.tunOwned || snapshot.packetEngineRunning) &&
        !snapshot.foregroundService) {
        return false;
    }
    if (snapshot.packetEngineRunning && !snapshot.tunOwned) {
        return false;
    }

    switch (snapshot.state) {
    case State::Unavailable:
    case State::ConsentRequired:
    case State::ConsentPending:
    case State::Revoked:
        return !snapshot.consentPrepared && runtimeStopped;
    case State::Ready:
        return snapshot.consentPrepared && runtimeStopped;
    case State::Starting:
        return snapshot.consentPrepared &&
            !snapshot.packetEngineRunning;
    case State::Active:
        return snapshot.consentPrepared &&
            snapshot.foregroundService && snapshot.tunOwned &&
            snapshot.packetEngineRunning;
    case State::Stopping:
        return snapshot.consentPrepared;
    case State::Failed:
        return !snapshot.tunOwned &&
            !snapshot.packetEngineRunning;
    }
    return false;
}

std::vector<std::uint8_t> encodeResponse(const Snapshot& snapshot)
{
    if (!isValidSnapshot(snapshot)) {
        return {};
    }

    std::vector<std::uint8_t> encoded;
    encoded.reserve(ResponseEnvelopeSize);
    for (const char byte : Magic) {
        encoded.push_back(static_cast<std::uint8_t>(byte));
    }
    encoded.push_back(static_cast<std::uint8_t>(snapshot.status));
    encoded.push_back(static_cast<std::uint8_t>(snapshot.state));
    encoded.push_back(flagsFor(snapshot));
    encoded.push_back(0U);
    appendU64(encoded, snapshot.generation);
    return encoded;
}

std::optional<Snapshot> decodeResponse(
    const std::span<const std::uint8_t> encoded)
{
    if (encoded.size() != ResponseEnvelopeSize ||
        !std::ranges::equal(Magic, encoded.first(Magic.size()))) {
        return std::nullopt;
    }

    const std::uint8_t rawStatus = encoded[8U];
    const std::uint8_t rawState = encoded[9U];
    const std::uint8_t flags = encoded[10U];
    if (!knownStatus(rawStatus) || !knownState(rawState) ||
        (flags & static_cast<std::uint8_t>(~KnownFlags)) != 0U ||
        encoded[11U] != 0U) {
        return std::nullopt;
    }

    const Snapshot snapshot{
        .status = static_cast<Status>(rawStatus),
        .state = static_cast<State>(rawState),
        .consentPrepared = (flags & ConsentPreparedFlag) != 0U,
        .foregroundService = (flags & ForegroundServiceFlag) != 0U,
        .tunOwned = (flags & TunOwnedFlag) != 0U,
        .packetEngineRunning =
            (flags & PacketEngineRunningFlag) != 0U,
        .generation = readU64(encoded, 12U),
    };
    if (!isValidSnapshot(snapshot)) {
        return std::nullopt;
    }
    return snapshot;
}

std::optional<OwnedSnapshot> decodeOwnedResponse(
    const std::span<const std::uint8_t> encoded)
{
    constexpr std::string_view OwnedMagic{"RBOS0002"};
    constexpr std::string_view LegacyOwnedMagic{"RBOS0001"};
    constexpr std::string_view UserStopMagic{"RBUS0001"};
    if (encoded.size() == OwnedResponseEnvelopeSize &&
        std::ranges::equal(UserStopMagic, encoded.first(8U))) {
        const auto state = decodeResponse(encoded.subspan(8U, ResponseEnvelopeSize));
        const auto epoch = readU64(encoded, 28U);
        if (!state || state->state == State::Starting || state->state == State::Stopping ||
            state->tunOwned || state->foregroundService || state->packetEngineRunning ||
            epoch == 0U || epoch > 0x7fffffffffffffffULL ||
            !std::ranges::all_of(encoded.subspan(36U), [](auto value) { return value == 0U; }))
            return std::nullopt;
        OwnedSnapshot stopped{};
        stopped.snapshot = *state;
        stopped.userStopEpoch = epoch;
        return stopped;
    }
    const bool legacy = encoded.size() == LegacyOwnedResponseEnvelopeSize &&
        std::ranges::equal(LegacyOwnedMagic, encoded.first(8U));
    if (!legacy && (encoded.size() != OwnedResponseEnvelopeSize ||
        !std::ranges::equal(OwnedMagic, encoded.first(8U)))) return std::nullopt;
    const auto state = decodeResponse(encoded.subspan(8U, ResponseEnvelopeSize));
    if (!state || (state->state != State::Starting && state->state != State::Active &&
            state->state != State::Stopping && state->state != State::Failed &&
            state->state != State::Revoked)) return std::nullopt;
    const auto binding = encoded.subspan(28U, 64U);
    if (!std::ranges::all_of(binding, [](const auto value) {
            return (value >= '0' && value <= '9') || (value >= 'a' && value <= 'f');
        }) || readU64(encoded, 92U) == 0U || readU64(encoded, 132U) == 0U ||
        std::ranges::all_of(encoded.subspan(100U, 32U), [](const auto byte) { return byte == 0U; }) ||
        encoded[156U] > 1U || encoded[157U] > 2U ||
        (legacy && !std::ranges::all_of(encoded.subspan(158U),
            [](const auto byte) { return byte == 0U; }))) {
        return std::nullopt;
    }
    const bool available = encoded[156U] != 0U;
    if ((available && encoded[157U] == 0U) ||
        (!available && (encoded[157U] != 0U || readU64(encoded, 140U) != 0U ||
            readU64(encoded, 148U) != 0U))) return std::nullopt;
    OwnedSnapshot result{
        .snapshot = *state,
        .profileBinding = std::string(binding.begin(), binding.end()),
        .manifestVersion = readU64(encoded, 92U),
        .epoch = readU64(encoded, 132U),
        .rxBytes = readU64(encoded, 140U),
        .txBytes = readU64(encoded, 148U),
        .statisticsAvailable = available,
        .counterProvenance = encoded[157U],
    };
    std::ranges::copy(encoded.subspan(100U, 32U), result.candidateDigest.begin());
    if (!legacy) {
        const auto reserveDigest = encoded.subspan(164U, 32U);
        const bool hasReserve = !std::ranges::all_of(reserveDigest,
            [](const auto byte) { return byte == 0U; });
        const auto reserveState = encoded[158U];
        const auto reserveFlags = encoded[159U];
        if (reserveState > 2U || reserveFlags > 3U || encoded[160U] > 4U ||
            !std::ranges::all_of(encoded.subspan(161U, 3U),
                [](const auto byte) { return byte == 0U; }) ||
            !std::ranges::all_of(encoded.subspan(196U),
                [](const auto byte) { return byte == 0U; }) ||
            (reserveState == 0U && (hasReserve || reserveFlags != 0U)) ||
            (reserveState != 0U && (!hasReserve ||
                std::ranges::equal(reserveDigest, result.candidateDigest) ||
                (state->state != State::Active && !(reserveState == 1U &&
                    state->state == State::Starting && state->foregroundService && state->tunOwned)) ||
                encoded[160U] != 0U)) ||
            (reserveState == 2U && (reserveFlags != 3U || state->state != State::Active))) return std::nullopt;
        result.standbyState = reserveState;
        result.standbyHandshakeReady = (reserveFlags & 1U) != 0U;
        result.standbyEgressVerified = (reserveFlags & 2U) != 0U;
        result.standbyReason = encoded[160U];
        std::ranges::copy(reserveDigest, result.standbyCandidateDigest.begin());
    }
    return result;
}

std::vector<std::uint8_t> encodeOwnedResponse(const OwnedSnapshot& snapshot)
{
    const auto state = encodeResponse(snapshot.snapshot);
    if (state.size() != ResponseEnvelopeSize || snapshot.profileBinding.size() != 64U) return {};
    constexpr std::string_view OwnedMagic{"RBOS0002"};
    std::vector<std::uint8_t> output(OwnedMagic.begin(), OwnedMagic.end());
    output.insert(output.end(), state.begin(), state.end());
    output.insert(output.end(), snapshot.profileBinding.begin(), snapshot.profileBinding.end());
    appendU64(output, snapshot.manifestVersion);
    output.insert(output.end(), snapshot.candidateDigest.begin(), snapshot.candidateDigest.end());
    appendU64(output, snapshot.epoch);
    appendU64(output, snapshot.rxBytes);
    appendU64(output, snapshot.txBytes);
    output.push_back(snapshot.statisticsAvailable ? 1U : 0U);
    output.push_back(snapshot.counterProvenance);
    output.push_back(snapshot.standbyState);
    output.push_back((snapshot.standbyHandshakeReady ? 1U : 0U) |
        (snapshot.standbyEgressVerified ? 2U : 0U));
    output.push_back(snapshot.standbyReason);
    output.resize(164U, 0U);
    output.insert(output.end(), snapshot.standbyCandidateDigest.begin(),
        snapshot.standbyCandidateDigest.end());
    output.resize(OwnedResponseEnvelopeSize, 0U);
    if (!decodeOwnedResponse(output)) return {};
    return output;
}

} // namespace devour::agent::android_vpn::protocol
