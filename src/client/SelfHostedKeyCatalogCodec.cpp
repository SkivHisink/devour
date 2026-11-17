#include "client/SelfHostedKeyCatalogCodec.h"

#include "agent/TypedProtocolConfigurations.h"

#include <algorithm>
#include <array>
#include <cstdint>
#include <span>
#include <utility>
#include <vector>

namespace devour::client {
namespace {

using Error = SelfHostedKeyCatalogCodecError;
inline constexpr std::array<std::uint8_t, 8U> Magic{'R', 'B', 'S', 'H', 'K', 'E', 'Y', 'S'};
inline constexpr std::uint16_t SchemaVersion = 4U;

struct ByteVectorWiper {
    std::vector<std::uint8_t>& bytes;
    ~ByteVectorWiper() { profile::secureWipe(bytes); }
};

[[nodiscard]] profile::SecretBytes cloneSecretBytes(
    const std::span<const std::uint8_t> input)
{
    std::vector<std::uint8_t> bytes;
    const ByteVectorWiper wipe{bytes};
    bytes.reserve(input.size());
    bytes.insert(bytes.end(), input.begin(), input.end());
    return profile::SecretBytes(std::move(bytes));
}

void appendU16(std::vector<std::uint8_t>& bytes, const std::uint16_t value)
{
    bytes.push_back(static_cast<std::uint8_t>(value >> 8U));
    bytes.push_back(static_cast<std::uint8_t>(value & 0xffU));
}

void appendU32(std::vector<std::uint8_t>& bytes, const std::uint32_t value)
{
    for (unsigned int shift = 32U; shift != 0U; shift -= 8U) {
        bytes.push_back(static_cast<std::uint8_t>((value >> (shift - 8U)) & 0xffU));
    }
}

void appendU64(std::vector<std::uint8_t>& bytes, const std::uint64_t value)
{
    for (unsigned int shift = 64U; shift != 0U; shift -= 8U) {
        bytes.push_back(static_cast<std::uint8_t>((value >> (shift - 8U)) & 0xffU));
    }
}

void appendText(std::vector<std::uint8_t>& bytes, const std::string_view value)
{
    appendU16(bytes, static_cast<std::uint16_t>(value.size()));
    bytes.insert(bytes.end(), value.begin(), value.end());
}

class Reader final {
public:
    explicit Reader(const std::span<const std::uint8_t> bytes) : bytes_(bytes) {}

    [[nodiscard]] bool take(const std::size_t count, std::span<const std::uint8_t>& result) noexcept
    {
        if (count > bytes_.size() - offset_) return false;
        result = bytes_.subspan(offset_, count);
        offset_ += count;
        return true;
    }

    [[nodiscard]] bool u16(std::uint16_t& value) noexcept
    {
        std::span<const std::uint8_t> bytes;
        if (!take(2U, bytes)) return false;
        value = static_cast<std::uint16_t>((static_cast<std::uint16_t>(bytes[0]) << 8U) | bytes[1]);
        return true;
    }

    [[nodiscard]] bool u32(std::uint32_t& value) noexcept
    {
        std::span<const std::uint8_t> bytes;
        if (!take(4U, bytes)) return false;
        value = 0U;
        for (const auto byte : bytes) value = (value << 8U) | byte;
        return true;
    }

    [[nodiscard]] bool text(std::string& value, const std::size_t maximum)
    {
        std::uint16_t length = 0U;
        std::span<const std::uint8_t> bytes;
        if (!u16(length) || length > maximum || !take(length, bytes)) return false;
        value.assign(bytes.begin(), bytes.end());
        return true;
    }

    [[nodiscard]] bool u64(std::uint64_t& value) noexcept
    {
        std::span<const std::uint8_t> bytes;
        if (!take(8U, bytes)) return false;
        value = 0U;
        for (const auto byte : bytes) value = (value << 8U) | byte;
        return true;
    }

    [[nodiscard]] bool done() const noexcept { return offset_ == bytes_.size(); }

private:
    std::span<const std::uint8_t> bytes_;
    std::size_t offset_{0U};
};

} // namespace

SelfHostedKeyCatalogEncodeResult SelfHostedKeyCatalogCodec::encode(
    const SelfHostedKeyCatalog& catalog) noexcept
{
    try {
        const auto size = catalog.encodedSize();
        if (size > MaximumSelfHostedCatalogBytes || catalog.records_.size() > MaximumSelfHostedKeys) {
            return {.error = Error::TooLarge};
        }
        std::vector<const SelfHostedKeyCatalog::Record*> records;
        records.reserve(catalog.records_.size());
        for (const auto& record : catalog.records_) records.push_back(&record);
        std::ranges::sort(records, [](const auto* left, const auto* right) {
            return left->metadata.keyId < right->metadata.keyId;
        });
        std::vector<std::uint8_t> bytes;
        const ByteVectorWiper wipe{bytes};
        // Reserve the complete bounded size before writing private bytes so
        // vector growth cannot leave earlier plaintext allocations behind.
        bytes.reserve(size);
        bytes.insert(bytes.end(), Magic.begin(), Magic.end());
        appendU16(bytes, SchemaVersion);
        appendU16(bytes, static_cast<std::uint16_t>(records.size()));
        appendU64(bytes, catalog.revision_);
        for (const auto* record : records) {
            appendText(bytes, record->metadata.serverId);
            appendText(bytes, record->metadata.keyId);
            appendText(bytes, record->metadata.label);
            appendText(bytes, record->metadata.serverLabel);
            appendText(bytes, record->metadata.protocol);
            switch (record->metadata.transport) {
            case profile::CandidateTransport::Tcp: bytes.push_back(1U); break;
            case profile::CandidateTransport::TcpTls: bytes.push_back(2U); break;
            case profile::CandidateTransport::UdpQuic: bytes.push_back(3U); break;
            case profile::CandidateTransport::Udp: bytes.push_back(4U); break;
            }
            appendU32(bytes, static_cast<std::uint32_t>(record->configuration.size()));
            const auto configuration = record->configuration.bytes();
            bytes.insert(bytes.end(), configuration.begin(), configuration.end());
            bytes.push_back(record->metadata.localNetwork ? 1U : 0U);
            if (record->metadata.localNetwork) {
                const auto& metadata = *record->metadata.localNetwork;
                appendU32(bytes, metadata.version);
                appendText(bytes, metadata.deploymentId);
                appendText(bytes, metadata.entryCode);
                appendText(bytes, metadata.controlIpv4);
                appendU16(bytes, metadata.controlPort);
                bytes.insert(bytes.end(), metadata.serverPublicKey.begin(), metadata.serverPublicKey.end());
                appendText(bytes, metadata.endpointIpv4);
                appendU16(bytes, metadata.endpointPort);
                appendText(bytes, metadata.sourceIpv4);
                bytes.insert(bytes.end(), metadata.peerPublicKey.begin(), metadata.peerPublicKey.end());
            }
        }
        return {.bytes = profile::SecretBytes(std::move(bytes))};
    } catch (...) {
        return {.error = Error::InternalFailure};
    }
}

SelfHostedKeyCatalogDecodeResult SelfHostedKeyCatalogCodec::decode(
    const profile::SecretBytes& bytes) noexcept
{
    try {
        if (bytes.size() == 0U) return {.error = Error::Empty};
        if (bytes.size() > MaximumSelfHostedCatalogBytes) return {.error = Error::TooLarge};
        Reader reader(bytes.bytes());
        std::span<const std::uint8_t> magic;
        std::uint16_t schema = 0U;
        std::uint16_t count = 0U;
        if (!reader.take(Magic.size(), magic) || !std::ranges::equal(magic, Magic) ||
            !reader.u16(schema)) return {.error = Error::Malformed};
        if (schema < 1U || schema > SchemaVersion) return {.error = Error::UnsupportedVersion};
        if (!reader.u16(count)) return {.error = Error::Malformed};
        if (count > MaximumSelfHostedKeys) return {.error = Error::TooLarge};
        SelfHostedKeyCatalog catalog;
        if (schema >= 3U && !reader.u64(catalog.revision_)) return {.error = Error::Malformed};
        for (std::uint16_t index = 0U; index < count; ++index) {
            SelfHostedKeyMetadata metadata;
            std::span<const std::uint8_t> transport;
            std::uint32_t configurationBytes = 0U;
            std::span<const std::uint8_t> configuration;
            if (!reader.text(metadata.serverId, 36U) || !reader.text(metadata.keyId, 36U) ||
                !reader.text(metadata.label, MaximumSelfHostedLabelBytes) ||
                (schema >= 2U && !reader.text(metadata.serverLabel, MaximumSelfHostedLabelBytes)) ||
                !reader.text(metadata.protocol, 16U) || !reader.take(1U, transport) ||
                !reader.u32(configurationBytes)) return {.error = Error::Malformed};
            if (configurationBytes == 0U ||
                configurationBytes > agent::MaximumTypedProtocolConfigurationBytes ||
                transport[0] < 1U || transport[0] > (schema == 1U ? 2U : 4U) ||
                (schema >= 2U && metadata.serverLabel.empty())) return {.error = Error::InvalidRecord};
            if (!reader.take(configurationBytes, configuration)) return {.error = Error::Malformed};
            switch (transport[0]) {
            case 1U: metadata.transport = profile::CandidateTransport::Tcp; break;
            case 2U: metadata.transport = profile::CandidateTransport::TcpTls; break;
            case 3U: metadata.transport = profile::CandidateTransport::UdpQuic; break;
            case 4U: metadata.transport = profile::CandidateTransport::Udp; break;
            }
            if (schema >= 4U) {
                std::span<const std::uint8_t> flag;
                if (!reader.take(1U, flag)) return {.error = Error::Malformed};
                if (flag[0] > 1U) return {.error = Error::InvalidRecord};
                if (flag[0] == 1U) {
                    SelfHostedLocalNetworkMetadata local;
                    std::span<const std::uint8_t> serverKey, peerKey;
                    if (!reader.u32(local.version) || !reader.text(local.deploymentId, 36U) ||
                        !reader.text(local.entryCode, 32U) || !reader.text(local.controlIpv4, 15U) ||
                        !reader.u16(local.controlPort) || !reader.take(local.serverPublicKey.size(), serverKey) ||
                        !reader.text(local.endpointIpv4, 15U) || !reader.u16(local.endpointPort) ||
                        !reader.text(local.sourceIpv4, 15U) || !reader.take(local.peerPublicKey.size(), peerKey))
                        return {.error = Error::Malformed};
                    std::ranges::copy(serverKey, local.serverPublicKey.begin());
                    std::ranges::copy(peerKey, local.peerPublicKey.begin());
                    metadata.localNetwork = std::move(local);
                }
            }
            const auto inserted = catalog.insertValidated(std::move(metadata),
                cloneSecretBytes(configuration));
            if (inserted == SelfHostedKeyError::DuplicateKey) return {.error = Error::DuplicateKey};
            if (inserted == SelfHostedKeyError::LimitExceeded) return {.error = Error::TooLarge};
            if (inserted == SelfHostedKeyError::InternalFailure) return {.error = Error::InternalFailure};
            if (inserted != SelfHostedKeyError::None) return {.error = Error::InvalidRecord};
        }
        if (!reader.done()) return {.error = Error::Malformed};
        return {.catalog = std::move(catalog)};
    } catch (...) {
        return {.error = Error::InternalFailure};
    }
}

std::string_view selfHostedKeyCatalogCodecErrorCode(
    const SelfHostedKeyCatalogCodecError error) noexcept
{
    switch (error) {
    case SelfHostedKeyCatalogCodecError::None: return "none";
    case SelfHostedKeyCatalogCodecError::Empty: return "empty";
    case SelfHostedKeyCatalogCodecError::TooLarge: return "too_large";
    case SelfHostedKeyCatalogCodecError::UnsupportedVersion: return "unsupported_version";
    case SelfHostedKeyCatalogCodecError::Malformed: return "malformed";
    case SelfHostedKeyCatalogCodecError::DuplicateKey: return "duplicate_key";
    case SelfHostedKeyCatalogCodecError::InvalidRecord: return "invalid_record";
    case SelfHostedKeyCatalogCodecError::InternalFailure: return "internal_failure";
    }
    return "unknown";
}

} // namespace devour::client
