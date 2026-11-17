#include "client/SelfHostedKeyCatalog.h"

#include "agent/ProtocolConfiguration.h"
#include "client/XrayShareLink.h"
#include "client/NativeWireGuardImport.h"

#include <algorithm>
#include <cstdint>
#include <limits>
#include <span>
#include <utility>

namespace devour::client {
namespace {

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

[[nodiscard]] bool validOperatorId(const std::string_view value) noexcept
{
    return !value.empty() && value.size() <= MaximumConnectionRouteIdBytes &&
        std::ranges::all_of(value, [](const char character) {
            return (character >= 'a' && character <= 'z') ||
                (character >= 'A' && character <= 'Z') ||
                (character >= '0' && character <= '9') ||
                character == '.' || character == '_' || character == ':' ||
                character == '-';
        });
}

[[nodiscard]] bool validEndpoint(const ConnectionRouteEndpoint& value) noexcept
{
    switch (value.kind) {
    case ConnectionSourceKind::Operator:
        return validOperatorId(value.id);
    case ConnectionSourceKind::SelfHosted:
        return isCanonicalSelfHostedId(value.id);
    }
    return false;
}

[[nodiscard]] bool validLabel(const std::string_view value) noexcept
{
    if (value.empty() || value.size() > MaximumSelfHostedLabelBytes) return false;
    for (std::size_t index = 0U; index < value.size();) {
        const auto first = static_cast<std::uint8_t>(value[index++]);
        std::uint32_t point = first;
        std::uint32_t minimum = 0U;
        std::size_t remaining = 0U;
        if (first >= 0xc2U && first <= 0xdfU) {
            point = first & 0x1fU;
            minimum = 0x80U;
            remaining = 1U;
        } else if (first >= 0xe0U && first <= 0xefU) {
            point = first & 0x0fU;
            minimum = 0x800U;
            remaining = 2U;
        } else if (first >= 0xf0U && first <= 0xf4U) {
            point = first & 0x07U;
            minimum = 0x10000U;
            remaining = 3U;
        } else if (first >= 0x80U) {
            return false;
        }
        if (remaining > value.size() - index) return false;
        for (std::size_t count = 0U; count < remaining; ++count) {
            const auto next = static_cast<std::uint8_t>(value[index++]);
            if ((next & 0xc0U) != 0x80U) return false;
            point = (point << 6U) | (next & 0x3fU);
        }
        if (point < minimum || point > 0x10ffffU ||
            (point >= 0xd800U && point <= 0xdfffU) || point < 0x20U ||
            (point >= 0x7fU && point <= 0x9fU) || point == 0x061cU ||
            point == 0x200eU || point == 0x200fU ||
            (point >= 0x2028U && point <= 0x202eU) ||
            (point >= 0x2066U && point <= 0x2069U) || point == 0xfeffU) {
            return false;
        }
    }
    return true;
}

[[nodiscard]] bool validConfiguration(
    const SelfHostedKeyMetadata& metadata,
    const profile::SecretBytes& configuration) noexcept
{
    if ((metadata.protocol != "vmess" && metadata.protocol != "trojan" &&
         metadata.protocol != "xray_client" && metadata.protocol != "vless_tls" &&
         metadata.protocol != "shadowsocks" && metadata.protocol != "hysteria2" &&
         metadata.protocol != "wg_adaptive" && metadata.protocol != "amneziawg") ||
        configuration.size() == 0U ||
        configuration.size() > agent::MaximumTypedProtocolConfigurationBytes) {
        return false;
    }
    try {
        agent::AgentProfileCandidate candidate;
        candidate.protocol = metadata.protocol;
        candidate.transport = metadata.transport;
        if (metadata.protocol == "wg_adaptive" || metadata.protocol == "amneziawg")
            candidate.probePolicy = agent::AgentHealthProbePolicy::TunnelNativeHttps204ConnectivityOnly;
        const auto validated = agent::validateProtocolConfiguration(candidate, configuration);
        if (metadata.protocol == "wg_adaptive" && metadata.localNetwork) {
            return metadata.keyId.size() == 36U && metadata.keyId[14U] == '4' &&
                (metadata.keyId[19U] == '8' || metadata.keyId[19U] == '9' ||
                 metadata.keyId[19U] == 'a' || metadata.keyId[19U] == 'b') &&
                metadata.localNetwork->deploymentId == metadata.serverId &&
                validated.validated() && validated.wireGuard &&
                selfHostedWireGuardMetadataMatches(*metadata.localNetwork, *validated.wireGuard);
        }
        if (metadata.protocol == "wg_adaptive" || metadata.protocol == "amneziawg") {
            if (!validated.validated() || metadata.localNetwork) return false;
            const auto* wireGuard = validated.wireGuard ? &*validated.wireGuard :
                validated.amneziaWireGuard ? &validated.amneziaWireGuard->wireGuard : nullptr;
            // General imports cannot obtain the installer's roster authority.
            // Keep the exact imported full-tunnel routes; split policies are
            // rejected rather than expanded during staging or restoration.
            return wireGuard && agent::isValidSavedWireGuardConfiguration(*wireGuard);
        }
        return validated.validated() &&
            !metadata.localNetwork &&
            (validated.xrayReality.has_value() || validated.hysteria2.has_value());
    } catch (...) {
        return false;
    }
}

// Header: magic(8), schema(2), count(2), revision(8). Each record has five length-prefixed
// metadata strings, transport(1), configuration length(4), configuration.
inline constexpr std::size_t HeaderBytes = 20U;
inline constexpr std::size_t RecordFixedBytes = 16U;

[[nodiscard]] std::size_t recordBytes(
    const SelfHostedKeyMetadata& metadata,
    const std::size_t configurationBytes) noexcept
{
    const auto lanBytes = metadata.localNetwork ? 82U + metadata.localNetwork->deploymentId.size() +
        metadata.localNetwork->entryCode.size() + metadata.localNetwork->controlIpv4.size() +
        metadata.localNetwork->endpointIpv4.size() + metadata.localNetwork->sourceIpv4.size() : 0U;
    return RecordFixedBytes + lanBytes + metadata.serverId.size() + metadata.keyId.size() +
        metadata.label.size() + metadata.serverLabel.size() +
        metadata.protocol.size() + configurationBytes;
}

} // namespace

bool isCanonicalSelfHostedId(const std::string_view value) noexcept
{
    if (value.size() != 36U) return false;
    bool nonzero = false;
    for (std::size_t index = 0U; index < value.size(); ++index) {
        if (index == 8U || index == 13U || index == 18U || index == 23U) {
            if (value[index] != '-') return false;
        } else {
            const char character = value[index];
            if (!((character >= '0' && character <= '9') ||
                  (character >= 'a' && character <= 'f'))) return false;
            nonzero = nonzero || character != '0';
        }
    }
    return nonzero;
}

bool isIsolatedConnectionRoute(
    const ConnectionRouteEndpoint& entry,
    const ConnectionRouteEndpoint& exit) noexcept
{
    if (!validEndpoint(entry) || !validEndpoint(exit) || entry.kind != exit.kind) {
        return false;
    }
    return entry.kind == ConnectionSourceKind::Operator || entry.id == exit.id;
}

SelfHostedKeyError SelfHostedKeyCatalog::importKey(
    const std::string_view serverId,
    const std::string_view keyId,
    const std::string_view shareLink) noexcept
{
    try {
        if (!isCanonicalSelfHostedId(serverId)) return SelfHostedKeyError::InvalidServerId;
        if (!isCanonicalSelfHostedId(keyId)) return SelfHostedKeyError::InvalidKeyId;
        if (std::ranges::any_of(records_, [&](const auto& record) {
                return record.metadata.keyId == keyId;
            })) return SelfHostedKeyError::DuplicateKey;
        if (records_.size() >= MaximumSelfHostedKeys) return SelfHostedKeyError::LimitExceeded;
        if (shareLink.starts_with("hysteria2://") || shareLink.starts_with("hy2://")) {
            auto parsed = parseHysteria2ShareLink(shareLink);
            if (!parsed.parsed()) return SelfHostedKeyError::ImportRejected;
            SelfHostedKeyMetadata metadata{
                .serverId = std::string(serverId),
                .keyId = std::string(keyId),
                .label = parsed.label.empty() ? "Hysteria2" : std::move(parsed.label),
                .protocol = "hysteria2",
                .transport = profile::CandidateTransport::UdpQuic,
            };
            return insertValidated(std::move(metadata),
                agent::encodeHysteria2Configuration(*parsed.configuration));
        }
        auto parsed = parseXrayShareLink(shareLink);
        if (!parsed.parsed()) return SelfHostedKeyError::ImportRejected;
        const auto& configuration = *parsed.configuration;
        std::string protocol;
        std::string defaultLabel;
        switch (configuration.entryProtocol) {
        case agent::XrayEntryProtocol::Vmess:
            protocol = "vmess"; defaultLabel = "VMess"; break;
        case agent::XrayEntryProtocol::Trojan:
            protocol = "trojan"; defaultLabel = "Trojan"; break;
        case agent::XrayEntryProtocol::VlessReality:
            protocol = "xray_client"; defaultLabel = "VLESS Reality"; break;
        case agent::XrayEntryProtocol::VlessTls:
            protocol = "vless_tls"; defaultLabel = "VLESS TLS"; break;
        case agent::XrayEntryProtocol::Shadowsocks:
            protocol = "shadowsocks"; defaultLabel = "Shadowsocks"; break;
        default: return SelfHostedKeyError::ImportRejected;
        }
        SelfHostedKeyMetadata metadata{
            .serverId = std::string(serverId),
            .keyId = std::string(keyId),
            .label = parsed.label.empty()
                ? std::move(defaultLabel)
                : std::move(parsed.label),
            .protocol = std::move(protocol),
            .transport = configuration.tls ? profile::CandidateTransport::TcpTls
                                           : profile::CandidateTransport::Tcp,
        };
        return insertValidated(std::move(metadata),
            agent::encodeXrayEntryConfiguration(configuration));
    } catch (...) {
        return SelfHostedKeyError::InternalFailure;
    }
}

SelfHostedKeyError SelfHostedKeyCatalog::insertValidated(
    SelfHostedKeyMetadata metadata,
    profile::SecretBytes configuration) noexcept
{
    try {
        if (!isCanonicalSelfHostedId(metadata.serverId)) return SelfHostedKeyError::InvalidServerId;
        if (!isCanonicalSelfHostedId(metadata.keyId)) return SelfHostedKeyError::InvalidKeyId;
        if (!validLabel(metadata.label)) return SelfHostedKeyError::InvalidLabel;
        const auto sameServer = std::ranges::find_if(records_, [&](const auto& record) {
            return record.metadata.serverId == metadata.serverId;
        });
        if (metadata.serverLabel.empty()) {
            metadata.serverLabel = sameServer == records_.end()
                ? metadata.label : sameServer->metadata.serverLabel;
        }
        if (!validLabel(metadata.serverLabel) ||
            (sameServer != records_.end() &&
             metadata.serverLabel != sameServer->metadata.serverLabel)) {
            return SelfHostedKeyError::InvalidLabel;
        }
        if (std::ranges::any_of(records_, [&](const auto& record) {
                return record.metadata.keyId == metadata.keyId;
            })) return SelfHostedKeyError::DuplicateKey;
        if (records_.size() >= MaximumSelfHostedKeys ||
            configuration.size() > MaximumSelfHostedConfigurationBytes) {
            return SelfHostedKeyError::LimitExceeded;
        }
        if (!validConfiguration(metadata, configuration)) return SelfHostedKeyError::InvalidConfiguration;
        if (metadata.localNetwork) {
            for (const auto& record : records_) {
                if (!record.metadata.localNetwork || record.metadata.serverId != metadata.serverId) continue;
                const auto& existing = *record.metadata.localNetwork;
                const auto& incoming = *metadata.localNetwork;
                if (existing.deploymentId != incoming.deploymentId || existing.entryCode != incoming.entryCode ||
                    existing.controlIpv4 != incoming.controlIpv4 || existing.controlPort != incoming.controlPort ||
                    existing.serverPublicKey != incoming.serverPublicKey || existing.endpointIpv4 != incoming.endpointIpv4 ||
                    existing.endpointPort != incoming.endpointPort) return SelfHostedKeyError::InvalidConfiguration;
                if (existing.peerPublicKey == incoming.peerPublicKey || existing.sourceIpv4 == incoming.sourceIpv4)
                    return SelfHostedKeyError::DuplicateKey;
            }
        }
        const auto bytes = recordBytes(metadata, configuration.size());
        if (bytes > MaximumSelfHostedCatalogBytes - encodedSize()) {
            return SelfHostedKeyError::LimitExceeded;
        }
        records_.push_back({std::move(metadata), std::move(configuration)});
        return SelfHostedKeyError::None;
    } catch (...) {
        return SelfHostedKeyError::InternalFailure;
    }
}

SelfHostedKeyError SelfHostedKeyCatalog::importVpnConfiguration(
    const std::string_view serverId, const std::string_view keyId,
    const std::string_view protocol, profile::SecretBytes configuration) noexcept
{
    try {
        if (!isCanonicalSelfHostedId(serverId)) return SelfHostedKeyError::InvalidServerId;
        if (!isCanonicalSelfHostedId(keyId)) return SelfHostedKeyError::InvalidKeyId;
        if (protocol != "wg_adaptive" && protocol != "amneziawg") return SelfHostedKeyError::ImportRejected;
        SelfHostedKeyMetadata metadata{
            .serverId = std::string(serverId), .keyId = std::string(keyId),
            .label = protocol == "amneziawg" ? "AmneziaWG" : "WireGuard",
            .protocol = std::string(protocol), .transport = profile::CandidateTransport::Udp,
        };
        return insertValidated(std::move(metadata), std::move(configuration));
    } catch (...) { return SelfHostedKeyError::InternalFailure; }
}

SelfHostedKeyError SelfHostedKeyCatalog::importWireGuardKey(const std::string_view serverId,
    const std::string_view keyId, const std::string_view configuration,
    SelfHostedLocalNetworkMetadata metadata) noexcept
{
    try {
        if (!isCanonicalSelfHostedId(serverId)) return SelfHostedKeyError::InvalidServerId;
        if (!isCanonicalSelfHostedId(keyId)) return SelfHostedKeyError::InvalidKeyId;
        if (std::ranges::any_of(records_, [&](const auto& record) { return record.metadata.keyId == keyId; }))
            return SelfHostedKeyError::DuplicateKey;
        if (records_.size() >= MaximumSelfHostedKeys) return SelfHostedKeyError::LimitExceeded;
        if (metadata.deploymentId != serverId) return SelfHostedKeyError::ImportRejected;
        auto parsed = parseNativeWireGuardImport(configuration, std::move(metadata));
        if (!parsed.parsed()) return SelfHostedKeyError::ImportRejected;
        SelfHostedKeyMetadata keyMetadata{
            .serverId = std::string(serverId), .keyId = std::string(keyId), .label = "WireGuard",
            .protocol = "wg_adaptive", .transport = profile::CandidateTransport::Udp,
            .localNetwork = std::move(parsed.localNetwork),
        };
        return insertValidated(std::move(keyMetadata), encodeNativeWireGuardConfiguration(*parsed.configuration));
    } catch (...) { return SelfHostedKeyError::InternalFailure; }
}

SelfHostedKeyError SelfHostedKeyCatalog::updateWireGuardLocalNetworkMembers(
    const std::string_view keyId, const std::span<const std::string> members,
    const std::optional<std::uint64_t> rosterExpiresAtUnixSeconds) noexcept
{
    try {
        const auto found = std::ranges::find_if(records_, [&](const auto& record) { return record.metadata.keyId == keyId; });
        if (found == records_.end()) return SelfHostedKeyError::NotFound;
        if (members.size() > agent::MaximumWireGuardLocalNetworkMembers || !found->metadata.localNetwork ||
            found->metadata.protocol != "wg_adaptive") return SelfHostedKeyError::InvalidConfiguration;
        auto parsed = agent::parseWireGuardConfiguration(found->configuration);
        if (!parsed.parsed() || !validConfiguration(found->metadata, found->configuration)) return SelfHostedKeyError::InvalidConfiguration;
        auto& configuration = *parsed.configuration;
        std::vector<agent::WireGuardIpAddress> next;
        const auto control = *parseSelfHostedIpv4(found->metadata.localNetwork->controlIpv4);
        const auto source = *parseSelfHostedIpv4(found->metadata.localNetwork->sourceIpv4);
        std::vector<agent::WireGuardIpAddress> seen;
        for (const auto& value : members) {
            const auto address = parseSelfHostedIpv4(value);
            if (!address || !agent::isValidWireGuardUnicastAddress(*address) ||
                !agent::wireGuardIpPrefixIsLocalLan({.address = *address, .prefixLength = 32U}) ||
                std::ranges::find(seen, *address) != seen.end()) return SelfHostedKeyError::InvalidConfiguration;
            seen.push_back(*address);
            if (*address != control && *address != source) next.push_back(*address);
        }
        next.push_back(control);
        if (next.size() > agent::MaximumWireGuardLocalNetworkMembers) return SelfHostedKeyError::LimitExceeded;
        if (next.size() > 1U && (!rosterExpiresAtUnixSeconds || *rosterExpiresAtUnixSeconds == 0U))
            return SelfHostedKeyError::InvalidConfiguration;
        std::ranges::sort(next, [](const auto& left, const auto& right) { return left.bytes < right.bytes; });
        const bool lan = agent::wireGuardAllowedNetworksExcludeLan(configuration.peer.allowedNetworks,
            configuration.interfaceConfiguration.dnsServers, configuration.localNetworkMemberAddresses);
        std::erase_if(configuration.peer.allowedNetworks, [&](const auto& route) {
            if (route.prefixLength != 32U || std::ranges::find(configuration.localNetworkMemberAddresses, route.address) ==
                    configuration.localNetworkMemberAddresses.end()) return false;
            // Private DNS exceptions belong to the imported LAN policy as well.
            return !lan || std::ranges::find(configuration.interfaceConfiguration.dnsServers, route.address) ==
                configuration.interfaceConfiguration.dnsServers.end();
        });
        configuration.localNetworkMemberAddresses = std::move(next);
        configuration.ownLocalNetwork = agent::OwnWireGuardLocalNetwork{.controlAddress = control,
            .rosterExpiresAtUnixSeconds = configuration.localNetworkMemberAddresses.size() > 1U
                ? rosterExpiresAtUnixSeconds : std::nullopt};
        for (const auto& address : configuration.localNetworkMemberAddresses) {
            const agent::WireGuardIpPrefix route{.address = address, .prefixLength = 32U};
            if (std::ranges::find(configuration.peer.allowedNetworks, route) == configuration.peer.allowedNetworks.end())
                configuration.peer.allowedNetworks.push_back(route);
        }
        auto encoded = encodeNativeWireGuardConfiguration(configuration);
        if (!validConfiguration(found->metadata, encoded)) return SelfHostedKeyError::InvalidConfiguration;
        if (encoded.size() > MaximumSelfHostedCatalogBytes - encodedSize() + found->configuration.size())
            return SelfHostedKeyError::LimitExceeded;
        found->configuration = std::move(encoded);
        return SelfHostedKeyError::None;
    } catch (...) { return SelfHostedKeyError::InternalFailure; }
}

std::optional<std::vector<std::string>> SelfHostedKeyCatalog::wireGuardLocalNetworkMembers(
    const std::string_view keyId) const noexcept
{
    try {
        const auto found = std::ranges::find_if(records_, [&](const auto& record) { return record.metadata.keyId == keyId; });
        if (found == records_.end() || !found->metadata.localNetwork || found->metadata.protocol != "wg_adaptive") return std::nullopt;
        const auto parsed = agent::parseWireGuardConfiguration(found->configuration);
        if (!parsed.parsed() || !validConfiguration(found->metadata, found->configuration)) return std::nullopt;
        std::vector<std::string> result;
        for (const auto& address : parsed.configuration->localNetworkMemberAddresses) {
            const auto value = selfHostedIpv4Text(address);
            if (value != found->metadata.localNetwork->controlIpv4) result.push_back(value);
        }
        return result;
    } catch (...) { return std::nullopt; }
}

std::vector<SelfHostedKeyMetadata> SelfHostedKeyCatalog::keys() const
{
    std::vector<SelfHostedKeyMetadata> result;
    result.reserve(records_.size());
    for (const auto& record : records_) result.push_back(record.metadata);
    return result;
}

std::size_t SelfHostedKeyCatalog::size() const noexcept
{
    return records_.size();
}

std::uint64_t SelfHostedKeyCatalog::revision() const noexcept
{
    return revision_;
}

bool SelfHostedKeyCatalog::advanceRevision() noexcept
{
    if (revision_ == (std::numeric_limits<std::uint64_t>::max)()) return false;
    ++revision_;
    return true;
}

SelfHostedKeyError SelfHostedKeyCatalog::renameKey(
    const std::string_view keyId, const std::string_view label) noexcept
{
    try {
        if (!isCanonicalSelfHostedId(keyId)) return SelfHostedKeyError::InvalidKeyId;
        if (!validLabel(label)) return SelfHostedKeyError::InvalidLabel;
        const auto found = std::ranges::find_if(records_, [&](const auto& record) {
            return record.metadata.keyId == keyId;
        });
        if (found == records_.end()) return SelfHostedKeyError::NotFound;
        if (label.size() > MaximumSelfHostedCatalogBytes - encodedSize() +
                found->metadata.label.size()) return SelfHostedKeyError::LimitExceeded;
        std::string replacement(label);
        found->metadata.label.swap(replacement);
        return SelfHostedKeyError::None;
    } catch (...) {
        return SelfHostedKeyError::InternalFailure;
    }
}

SelfHostedKeyError SelfHostedKeyCatalog::renameServer(
    const std::string_view serverId, const std::string_view label) noexcept
{
    try {
        if (!isCanonicalSelfHostedId(serverId)) return SelfHostedKeyError::InvalidServerId;
        if (!validLabel(label)) return SelfHostedKeyError::InvalidLabel;
        std::vector<std::pair<std::size_t, std::string>> replacements;
        std::size_t newSize = encodedSize();
        for (std::size_t index = 0U; index < records_.size(); ++index) {
            if (records_[index].metadata.serverId != serverId) continue;
            newSize -= records_[index].metadata.serverLabel.size();
            newSize += label.size();
            if (newSize > MaximumSelfHostedCatalogBytes) return SelfHostedKeyError::LimitExceeded;
            replacements.emplace_back(index, std::string(label));
        }
        if (replacements.empty()) return SelfHostedKeyError::NotFound;
        // Allocate every replacement before mutating so failure cannot split a group.
        for (auto& [index, replacement] : replacements) {
            records_[index].metadata.serverLabel.swap(replacement);
        }
        return SelfHostedKeyError::None;
    } catch (...) {
        return SelfHostedKeyError::InternalFailure;
    }
}

bool SelfHostedKeyCatalog::removeKey(const std::string_view keyId) noexcept
{
    return std::erase_if(records_, [&](const auto& record) {
        return record.metadata.keyId == keyId;
    }) != 0U;
}

std::size_t SelfHostedKeyCatalog::removeServer(const std::string_view serverId) noexcept
{
    return std::erase_if(records_, [&](const auto& record) {
        return record.metadata.serverId == serverId;
    });
}

SelfHostedKeyError SelfHostedKeyCatalog::appendKeys(const SelfHostedKeyCatalog& catalog) noexcept
{
    try {
        SelfHostedKeyCatalog replacement;
        replacement.revision_ = revision_;
        const SelfHostedKeyCatalog* sources[]{this, &catalog};
        for (const auto* source : sources) {
            for (const auto& record : source->records_) {
                const auto result = replacement.insertValidated(record.metadata,
                    cloneSecretBytes(record.configuration.bytes()));
                if (result != SelfHostedKeyError::None) return result;
            }
        }
        records_.swap(replacement.records_);
        return SelfHostedKeyError::None;
    } catch (...) {
        return SelfHostedKeyError::InternalFailure;
    }
}

void SelfHostedKeyCatalog::clear() noexcept
{
    records_.clear();
}

std::optional<SelfHostedConnectionPreparation> SelfHostedKeyCatalog::prepareConnection(
    const std::string_view keyId,
    const ConnectionRouteEndpoint& exit) const noexcept
{
    try {
        const auto found = std::ranges::find_if(records_, [&](const auto& record) {
            return record.metadata.keyId == keyId;
        });
        if (found == records_.end() ||
            !isIsolatedConnectionRoute(
                {ConnectionSourceKind::SelfHosted, found->metadata.serverId}, exit)) {
            return std::nullopt;
        }
        const auto bytes = found->configuration.bytes();
        return SelfHostedConnectionPreparation{
            .metadata = found->metadata,
            .configuration = cloneSecretBytes(bytes),
        };
    } catch (...) {
        return std::nullopt;
    }
}

std::size_t SelfHostedKeyCatalog::encodedSize() const noexcept
{
    std::size_t bytes = HeaderBytes;
    for (const auto& record : records_) bytes += recordBytes(record.metadata, record.configuration.size());
    return bytes;
}

std::string_view selfHostedKeyErrorCode(const SelfHostedKeyError error) noexcept
{
    switch (error) {
    case SelfHostedKeyError::None: return "none";
    case SelfHostedKeyError::InvalidServerId: return "invalid_server_id";
    case SelfHostedKeyError::InvalidKeyId: return "invalid_key_id";
    case SelfHostedKeyError::DuplicateKey: return "duplicate_key";
    case SelfHostedKeyError::LimitExceeded: return "limit_exceeded";
    case SelfHostedKeyError::ImportRejected: return "import_rejected";
    case SelfHostedKeyError::InvalidLabel: return "invalid_label";
    case SelfHostedKeyError::InvalidConfiguration: return "invalid_configuration";
    case SelfHostedKeyError::NotFound: return "not_found";
    case SelfHostedKeyError::InternalFailure: return "internal_failure";
    }
    return "unknown";
}

} // namespace devour::client
