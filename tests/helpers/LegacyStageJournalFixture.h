#pragma once

#include "agent/StageProfileJournal.h"
#include "profile/OpenSslCrypto.h"

#include <cstdint>
#include <span>
#include <stdexcept>
#include <string_view>
#include <vector>

namespace devour::tests {

inline agent::LocalAgentPayloadDigest fixtureDigest(
    const std::span<const std::uint8_t> bytes)
{
    const auto digest = profile::sha256(std::string_view(
        reinterpret_cast<const char*>(bytes.data()), bytes.size()));
    if (!digest.has_value()) {
        throw std::runtime_error("legacy fixture digest unavailable");
    }
    return *digest;
}

inline agent::LocalAgentWireBytes legacyStagePayload(
    const agent::StageProfileRequest& request)
{
    auto payload = agent::encodeStageProfilePayload(request);
    if (request.validity.has_value() || payload.empty() ||
        payload.front() != 0x87U || payload.back() != 0xf6U) {
        throw std::runtime_error("legacy fixture requires schema1 metadata");
    }
    // Exact v5 six-field canonical CBOR shape. The opaque test ciphertext is
    // deliberately NOT re-encrypted as v5: retirement must never open it.
    payload.front() = 0x86U;
    payload.pop_back();
    return payload;
}

inline void refreshLegacyFixtureChecksum(std::vector<std::uint8_t>& bytes)
{
    if (bytes.size() < 32U) {
        throw std::runtime_error("legacy fixture too short");
    }
    bytes.resize(bytes.size() - 32U);
    const auto digest = fixtureDigest(bytes);
    bytes.insert(bytes.end(), digest.begin(), digest.end());
}

inline std::vector<std::uint8_t> legacyStageJournal(
    const agent::LocalAgentWireBytes& payload,
    const std::string_view key,
    const agent::StageProfileJournalPhase phase,
    const agent::LocalAgentError result,
    const char wrapperVersion = '1')
{
    std::vector<std::uint8_t> bytes{'R', 'B', 'S', 'J', '0', '0', '0',
        static_cast<std::uint8_t>(wrapperVersion), static_cast<std::uint8_t>(phase),
        static_cast<std::uint8_t>(result), 0U, 0U};
    const auto digest = fixtureDigest(payload);
    bytes.insert(bytes.end(), digest.begin(), digest.end());
    bytes.push_back(static_cast<std::uint8_t>(key.size() >> 8U));
    bytes.push_back(static_cast<std::uint8_t>(key.size()));
    for (int shift = 24; shift >= 0; shift -= 8) {
        bytes.push_back(static_cast<std::uint8_t>(
            payload.size() >> static_cast<unsigned int>(shift)));
    }
    bytes.insert(bytes.end(), key.begin(), key.end());
    bytes.insert(bytes.end(), payload.begin(), payload.end());
    const auto checksum = fixtureDigest(bytes);
    bytes.insert(bytes.end(), checksum.begin(), checksum.end());
    return bytes;
}

} // namespace devour::tests
