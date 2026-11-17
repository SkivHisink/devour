#include "client/SelfHostedKeyCatalog.h"
#include "client/SelfHostedKeyCatalogCodec.h"

#include "agent/ProtocolConfiguration.h"
#include "agent/TypedProtocolConfigurations.h"
#include "agent/CredentialEnvelope.h"
#include "agent/AgentEncryptionIdentity.h"
#include "../helpers/NativeOwnWireGuardFixture.h"

#include <nlohmann/json.hpp>

#include <algorithm>
#include <cstdint>
#include <functional>
#include <iostream>
#include <limits>
#include <span>
#include <sstream>
#include <stdexcept>
#include <string>
#include <string_view>
#include <type_traits>
#include <utility>
#include <vector>

namespace {

using namespace devour::client;
using devour::profile::SecretBytes;
using devour::profile::CandidateTransport;

constexpr std::string_view ServerA = "11111111-1111-4111-8111-111111111111";
constexpr std::string_view ServerB = "22222222-2222-4222-8222-222222222222";
constexpr std::string_view KeyA = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa";
constexpr std::string_view KeyB = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb";
constexpr std::string_view KeyC = "cccccccc-cccc-4ccc-8ccc-cccccccccccc";
constexpr std::string_view KeyD = "dddddddd-dddd-4ddd-8ddd-dddddddddddd";
constexpr std::string_view KeyE = "eeeeeeee-eeee-4eee-8eee-eeeeeeeeeeee";
constexpr std::string_view SyntheticPassword = "synthetic-self-hosted-test-password";
constexpr std::string_view TrojanLink =
    "trojan://synthetic-self-hosted-test-password@ENTRY.EXAMPLE:443#Local%20Trojan";

static_assert(!std::is_copy_constructible_v<SelfHostedKeyCatalog>);
static_assert(!std::is_copy_assignable_v<SelfHostedKeyCatalog>);
static_assert(!std::is_copy_constructible_v<SelfHostedConnectionPreparation>);

void expect(const bool condition, const std::string_view message)
{
    if (!condition) throw std::runtime_error(std::string(message));
}

ConnectionRouteEndpoint own(const std::string_view server = ServerA)
{
    return {ConnectionSourceKind::SelfHosted, std::string(server)};
}

ConnectionRouteEndpoint managed(const std::string_view id = "operator-exit")
{
    return {ConnectionSourceKind::Operator, std::string(id)};
}

SecretBytes bytes(const std::span<const std::uint8_t> value)
{
    return SecretBytes(std::vector<std::uint8_t>(value.begin(), value.end()));
}

bool equalBytes(const SecretBytes& left, const SecretBytes& right)
{
    return std::ranges::equal(left.bytes(), right.bytes());
}

std::string base64(const std::string_view input)
{
    constexpr std::string_view alphabet =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    std::string result;
    std::uint32_t accumulator = 0U;
    unsigned int bits = 0U;
    for (const unsigned char byte : input) {
        accumulator = (accumulator << 8U) | byte;
        bits += 8U;
        while (bits >= 6U) {
            bits -= 6U;
            result.push_back(alphabet[(accumulator >> bits) & 63U]);
        }
        accumulator &= (1U << bits) - 1U;
    }
    if (bits != 0U) result.push_back(alphabet[accumulator << (6U - bits)]);
    while (result.size() % 4U != 0U) result.push_back('=');
    return result;
}

std::string vmess(const bool tls = true)
{
    const nlohmann::json object{
        {"v", "2"}, {"ps", "Local VMess"}, {"add", "entry.example"},
        {"port", "443"}, {"id", "7b7dfcf4-3874-4efe-9af5-776a9abef622"},
        {"aid", "0"}, {"scy", "auto"}, {"net", "tcp"}, {"type", "none"},
        {"host", ""}, {"path", ""}, {"tls", tls ? "tls" : ""}};
    return "vmess://" + base64(object.dump());
}

void add(SelfHostedKeyCatalog& catalog, const std::string_view server = ServerA,
    const std::string_view key = KeyA, const std::string_view link = TrojanLink)
{
    expect(catalog.importKey(server, key, link) == SelfHostedKeyError::None,
        "synthetic key import failed");
}

void importTwoProtocolsForOneServer()
{
    SelfHostedKeyCatalog catalog;
    add(catalog);
    add(catalog, ServerA, KeyB, vmess());
    add(catalog, ServerB, KeyC, vmess(false));
    const auto metadata = catalog.keys();
    expect(catalog.size() == 3U && metadata.size() == 3U, "keys were lost");
    for (const auto& key : metadata) {
        expect(key.label.find(SyntheticPassword) == std::string::npos &&
            key.protocol.find(SyntheticPassword) == std::string::npos &&
            key.serverId.find(SyntheticPassword) == std::string::npos &&
            key.keyId.find(SyntheticPassword) == std::string::npos,
            "metadata leaked a credential");
        const auto prepared = catalog.prepareConnection(key.keyId, own(key.serverId));
        expect(prepared.has_value() && prepared->metadata.serverId == key.serverId &&
            prepared->metadata.keyId == key.keyId, "preparation lost source identity");
        devour::agent::AgentProfileCandidate candidate;
        candidate.protocol = key.protocol;
        candidate.transport = key.transport;
        const auto checked = devour::agent::validateProtocolConfiguration(
            candidate, prepared->configuration);
        expect(checked.validated(), "import did not pass the existing typed boundary");
        if (key.keyId == KeyA) {
            const auto& configuration = *checked.xrayReality;
            const auto password = configuration.password.bytes();
            expect(configuration.entryProtocol == devour::agent::XrayEntryProtocol::Trojan &&
                key.protocol == "trojan" && key.label == "Local Trojan" &&
                key.transport == CandidateTransport::TcpTls &&
                std::string_view(reinterpret_cast<const char*>(password.data()), password.size()) ==
                    SyntheticPassword && configuration.endpoint.hostname == "entry.example",
                "Trojan credential or metadata changed");
        } else {
            expect(key.protocol == "vmess" && key.label == "Local VMess" &&
                key.transport == (key.keyId == KeyB
                    ? CandidateTransport::TcpTls : CandidateTransport::Tcp),
                "VMess transport or metadata changed");
        }
    }
}

void importAllShareLinkProtocolsAndValidateTypedData()
{
    const std::vector<std::pair<std::string, std::string>> links{
        {"xray_client", "vless://7b7dfcf4-3874-4efe-9af5-776a9abef622@entry.example:443?security=reality&pbk=" +
            base64(std::string(32U, 'A')) + "#Reality"},
        {"vless_tls", "vless://7b7dfcf4-3874-4efe-9af5-776a9abef622@entry.example:443?security=tls#TLS"},
        {"shadowsocks", "ss://aes-128-gcm:synthetic@entry.example:8388#SS"},
        {"hysteria2", "hysteria2://synthetic-hy2-password@entry.example:443#HY2"},
        {"hysteria2", "hy2://synthetic-hy2-password@entry.example:443#HY2%20alias"},
    };
    SelfHostedKeyCatalog catalog;
    const std::vector<std::string_view> ids{KeyA, KeyB, KeyC, KeyD, KeyE};
    for (std::size_t index = 0U; index < links.size(); ++index) {
        add(catalog, ServerA, ids[index], links[index].second);
    }
    for (std::size_t index = 0U; index < links.size(); ++index) {
        const auto prepared = catalog.prepareConnection(ids[index], own());
        expect(prepared && prepared->metadata.protocol == links[index].first,
            "share link family did not reach its exact fixed generator");
        devour::agent::AgentProfileCandidate candidate;
        candidate.protocol = prepared->metadata.protocol;
        candidate.transport = prepared->metadata.transport;
        const auto checked = devour::agent::validateProtocolConfiguration(candidate, prepared->configuration);
        expect(checked.validated(), "imported share link bypassed typed validation");
        expect(prepared->metadata.serverLabel == "Reality",
            "new keys did not retain the explicit server's group label");
        if (candidate.protocol == "hysteria2") {
            expect(candidate.transport == CandidateTransport::UdpQuic && checked.hysteria2 &&
                checked.hysteria2->rawAuth, "Hysteria auth/QUIC semantics changed");
        } else {
            expect(checked.xrayReality.has_value(), "Xray entry used a different engine");
        }
        expect(!catalog.prepareConnection(ids[index], own(ServerB)) &&
            !catalog.prepareConnection(ids[index], managed()), "new protocol escaped its server");
    }
    const auto encoded = SelfHostedKeyCatalogCodec::encode(catalog);
    const auto restored = SelfHostedKeyCatalogCodec::decode(encoded.bytes);
    expect(restored.decoded() && restored.catalog->size() == links.size(),
        "new protocol/group/QUIC metadata did not survive the codec");
}

void renameKeysAndGroupsAtomically()
{
    SelfHostedKeyCatalog catalog;
    add(catalog);
    add(catalog, ServerA, KeyB, vmess());
    add(catalog, ServerB, KeyC);
    expect(catalog.renameKey(KeyA, "Personal key") == SelfHostedKeyError::None &&
        catalog.renameServer(ServerA, "Personal server") == SelfHostedKeyError::None,
        "key or group could not be renamed");
    for (const auto& metadata : catalog.keys()) {
        expect(metadata.serverLabel == (metadata.serverId == ServerA ? "Personal server" : "Local Trojan"),
            "server rename did not update exactly one group");
        expect(metadata.label == (metadata.keyId == KeyA ? "Personal key" :
            metadata.keyId == KeyB ? "Local VMess" : "Local Trojan"),
            "server rename changed key names");
    }
    auto original = SelfHostedKeyCatalogCodec::encode(catalog);
    for (const auto& invalid : {std::string{}, std::string("bad\nname"),
        std::string("bad\xc0\xaf"), std::string(MaximumSelfHostedLabelBytes + 1U, 'x')}) {
        expect(catalog.renameKey(KeyA, invalid) == SelfHostedKeyError::InvalidLabel &&
            catalog.renameServer(ServerA, invalid) == SelfHostedKeyError::InvalidLabel,
            "invalid renamed label was accepted");
    }
    expect(catalog.renameKey(KeyD, "Missing") == SelfHostedKeyError::NotFound &&
        catalog.renameServer(KeyD, "Missing") == SelfHostedKeyError::NotFound &&
        catalog.renameKey("bad", "Valid") == SelfHostedKeyError::InvalidKeyId &&
        catalog.renameServer("bad", "Valid") == SelfHostedKeyError::InvalidServerId,
        "rename lost the target identity boundary");
    auto after = SelfHostedKeyCatalogCodec::encode(catalog);
    expect(equalBytes(original.bytes, after.bytes), "failed rename changed catalog");
    auto restored = SelfHostedKeyCatalogCodec::decode(after.bytes);
    expect(restored.decoded() && restored.catalog->prepareConnection(KeyA, own())->metadata.label == "Personal key" &&
        restored.catalog->prepareConnection(KeyB, own())->metadata.serverLabel == "Personal server",
        "renamed metadata was not persistent");
}

void routeIsolationBothDirections()
{
    expect(isIsolatedConnectionRoute(managed("entry"), managed("exit")),
        "operator pairs should remain in their existing pool");
    expect(isIsolatedConnectionRoute(own(), own()), "same own server was rejected");
    expect(!isIsolatedConnectionRoute(own(), managed()) &&
        !isIsolatedConnectionRoute(managed(), own()), "mixed pool route was accepted");
    expect(!isIsolatedConnectionRoute(own(), own(ServerB)) &&
        !isIsolatedConnectionRoute(own(ServerB), own()), "different own servers were mixed");
    expect(!isIsolatedConnectionRoute(managed(ServerA), own()) &&
        !isIsolatedConnectionRoute(own(), managed(ServerA)), "equal IDs erased source kind");
    for (const auto& invalid : {ConnectionRouteEndpoint{ConnectionSourceKind::Operator, ""},
        ConnectionRouteEndpoint{ConnectionSourceKind::Operator, "entry\n"},
        ConnectionRouteEndpoint{ConnectionSourceKind::Operator, std::string(129U, 'a')},
        ConnectionRouteEndpoint{ConnectionSourceKind::SelfHosted, "not-a-server"},
        ConnectionRouteEndpoint{static_cast<ConnectionSourceKind>(255U), std::string(ServerA)}}) {
        expect(!isIsolatedConnectionRoute(invalid, own()) &&
            !isIsolatedConnectionRoute(own(), invalid) &&
            !isIsolatedConnectionRoute(invalid, invalid), "invalid source was accepted");
    }
}

void preparationCannotEscapeItsServer()
{
    SelfHostedKeyCatalog catalog;
    add(catalog);
    add(catalog, ServerA, KeyB, vmess());
    add(catalog, ServerB, KeyC);
    for (const auto& key : {KeyA, KeyB}) {
        expect(catalog.prepareConnection(key, own()).has_value(),
            "same server protocol was rejected");
        expect(!catalog.prepareConnection(key, managed()) &&
            !catalog.prepareConnection(key, own(ServerB)), "key escaped its own server");
    }
    expect(!catalog.prepareConnection("unknown", own()) &&
        !catalog.prepareConnection(KeyC, own()), "unknown or wrong-server key was prepared");
    auto metadata = catalog.keys();
    metadata.front().serverId = std::string(ServerB);
    metadata.front().protocol = "managed";
    metadata.clear();
    expect(catalog.size() == 3U && catalog.prepareConnection(KeyA, own()).has_value() &&
        !catalog.prepareConnection(KeyA, own(ServerB)), "metadata copy mutated the catalog");
}

void failedImportsAreAtomic()
{
    SelfHostedKeyCatalog catalog;
    add(catalog);
    const auto before = SelfHostedKeyCatalogCodec::encode(catalog);
    expect(before.encoded(), "baseline encode failed");
    expect(catalog.importKey(ServerB, KeyA, vmess()) == SelfHostedKeyError::DuplicateKey,
        "duplicate key ID replaced another server's key");
    for (const std::string& invalid : {std::string{}, std::string("not-a-key"),
        std::string("vless://unsupported"), std::string("trojan://synthetic@entry.example:443?exit=operator"),
        std::string("[Interface]\nPrivateKey = synthetic\nPostUp = forbidden"),
        std::string("trojan://synthetic@entry.example:443#bad%0Alabel"),
        std::string("trojan://synthetic@entry.example:443#%E2%80%AElabel"),
        std::string("trojan://synthetic@entry.example:443#") + std::string(257U, 'x'),
        std::string(16U * 1024U + 1U, 'x')}) {
        expect(catalog.importKey(ServerA, KeyB, invalid) != SelfHostedKeyError::None,
            "invalid or routing-bearing key was imported");
        const auto after = SelfHostedKeyCatalogCodec::encode(catalog);
        expect(after.encoded() && equalBytes(before.bytes, after.bytes),
            "failed import changed catalog state");
    }
}

void identityBoundaries()
{
    SelfHostedKeyCatalog catalog;
    const std::vector<std::string> invalidIds{
        "", "11111111111141118111111111111111", "AAAAAAAA-AAAA-4AAA-8AAA-AAAAAAAAAAAA",
        "00000000-0000-0000-0000-000000000000", "../11111111-1111-4111-8111-111111111111",
        std::string(ServerA) + " ", std::string(ServerA) + std::string(1U, '\0')};
    for (const auto& id : invalidIds) {
        expect(!isCanonicalSelfHostedId(id), "noncanonical identity accepted");
        expect(catalog.importKey(id, KeyA, TrojanLink) == SelfHostedKeyError::InvalidServerId,
            "bad server ID reached import");
        expect(catalog.importKey(ServerA, id, TrojanLink) == SelfHostedKeyError::InvalidKeyId,
            "bad key ID reached import");
    }
    expect(catalog.size() == 0U, "invalid identity inserted a record");
}

void removeKeysAndServers()
{
    SelfHostedKeyCatalog catalog;
    add(catalog);
    add(catalog, ServerA, KeyB, vmess());
    add(catalog, ServerB, KeyC);
    auto prepared = catalog.prepareConnection(KeyA, own());
    expect(catalog.removeKey(KeyA) && !catalog.removeKey(KeyA), "key deletion is not idempotent");
    expect(!catalog.prepareConnection(KeyA, own()) && catalog.size() == 2U,
        "removed key could still be prepared");
    expect(prepared && devour::agent::parseXrayRealityConfiguration(prepared->configuration).parsed(),
        "independently prepared credential lost its lifetime");
    expect(catalog.removeServer(ServerA) == 1U && catalog.removeServer(ServerA) == 0U &&
        catalog.size() == 1U && catalog.prepareConnection(KeyC, own(ServerB)).has_value(),
        "server removal affected another server");
    expect(catalog.removeServer(ServerB) == 1U && catalog.size() == 0U,
        "last server was not removed");
}

void labelsAreSafeAndNotSecretFallbacks()
{
    SelfHostedKeyCatalog catalog;
    add(catalog, ServerA, KeyA, "trojan://synthetic-self-hosted-test-password@entry.example:443");
    add(catalog, ServerA, KeyB,
        "trojan://synthetic@entry.example:443#%D0%9C%D0%BE%D0%B9%20%D1%81%D0%B5%D1%80%D0%B2%D0%B5%D1%80");
    const auto metadata = catalog.keys();
    for (const auto& key : metadata) {
        expect(!key.label.empty() && key.label.find("://") == std::string::npos &&
            key.label.find("synthetic") == std::string::npos &&
            key.label.find("entry.example") == std::string::npos,
            "empty label fell back to the original link or endpoint");
        if (key.keyId == KeyB) {
            expect(key.label == "\xd0\x9c\xd0\xbe\xd0\xb9 \xd1\x81\xd0\xb5\xd1\x80\xd0\xb2\xd0\xb5\xd1\x80",
                "Russian display label was not preserved");
        }
    }
}

std::string generatedKey(const std::size_t index)
{
    const auto suffix = std::to_string(index);
    return "00000000-0000-4000-8000-" + std::string(12U - suffix.size(), '0') + suffix;
}

void boundedCatalogAndRoundTrip()
{
    SelfHostedKeyCatalog catalog;
    for (std::size_t index = 0U; index < MaximumSelfHostedKeys; ++index) {
        add(catalog, index % 2U == 0U ? ServerA : ServerB, generatedKey(index));
    }
    const auto before = SelfHostedKeyCatalogCodec::encode(catalog);
    expect(catalog.importKey(ServerA, generatedKey(MaximumSelfHostedKeys), TrojanLink) ==
        SelfHostedKeyError::LimitExceeded, "catalog key limit was exceeded");
    const auto after = SelfHostedKeyCatalogCodec::encode(catalog);
    expect(before.encoded() && after.encoded() && equalBytes(before.bytes, after.bytes),
        "full catalog changed after refused import");
    const auto restored = SelfHostedKeyCatalogCodec::decode(before.bytes);
    expect(restored.decoded() && restored.catalog->size() == MaximumSelfHostedKeys,
        "full catalog failed to restore");
    for (const auto& metadata : restored.catalog->keys()) {
        expect(restored.catalog->prepareConnection(metadata.keyId, own(metadata.serverId)).has_value() &&
            !restored.catalog->prepareConnection(metadata.keyId, managed()),
            "restored key lost its isolated server");
    }
}

void deterministicCodecAndIndependentLifetime()
{
    SecretBytes encoded;
    {
        SelfHostedKeyCatalog original;
        add(original, ServerA, KeyB, vmess());
        add(original);
        expect(original.renameServer(ServerA, "Same group") == SelfHostedKeyError::None,
            "group fixture failed");
        auto result = SelfHostedKeyCatalogCodec::encode(original);
        expect(result.encoded(), "catalog encode failed");
        encoded = std::move(result.bytes);
    }
    SelfHostedKeyCatalog reverse;
    add(reverse);
    add(reverse, ServerA, KeyB, vmess());
    expect(reverse.renameServer(ServerA, "Same group") == SelfHostedKeyError::None,
        "reverse group fixture failed");
    const auto reordered = SelfHostedKeyCatalogCodec::encode(reverse);
    expect(reordered.encoded() && equalBytes(encoded, reordered.bytes),
        "record depends on import order");
    auto restored = SelfHostedKeyCatalogCodec::decode(encoded);
    expect(restored.decoded() && restored.catalog->size() == 2U, "restore lost records");
    const auto repeated = SelfHostedKeyCatalogCodec::encode(*restored.catalog);
    expect(repeated.encoded() && equalBytes(encoded, repeated.bytes), "codec is not canonical");
    expect(reverse.removeKey(KeyA) && restored.catalog->prepareConnection(KeyA, own()).has_value(),
        "restored catalog shares credential ownership with original");
    SelfHostedKeyCatalog empty;
    const auto emptyRecord = SelfHostedKeyCatalogCodec::encode(empty);
    expect(emptyRecord.encoded() && SelfHostedKeyCatalogCodec::decode(emptyRecord.bytes).decoded(),
        "empty catalog cannot be represented");
}

void codecRejectsTruncationAndTrailingData()
{
    SelfHostedKeyCatalog catalog;
    add(catalog);
    const auto encoded = SelfHostedKeyCatalogCodec::encode(catalog);
    expect(encoded.encoded(), "valid encode failed");
    for (std::size_t size = 0U; size < encoded.bytes.size(); ++size) {
        const auto rejected = SelfHostedKeyCatalogCodec::decode(bytes(encoded.bytes.bytes().first(size)));
        expect(!rejected.decoded() && !rejected.catalog &&
            rejected.error != SelfHostedKeyCatalogCodecError::None, "truncated record was accepted");
    }
    auto trailing = std::vector<std::uint8_t>(encoded.bytes.bytes().begin(), encoded.bytes.bytes().end());
    trailing.push_back(0U);
    expect(!SelfHostedKeyCatalogCodec::decode(SecretBytes(std::move(trailing))).decoded(),
        "trailing bytes were ignored");
    expect(!SelfHostedKeyCatalogCodec::decode(SecretBytes(std::vector<std::uint8_t>(MaximumSelfHostedCatalogBytes + 1U))).decoded(),
        "oversize input was accepted");
}

void codecRevalidatesMetadataAndTypedCredentials()
{
    SelfHostedKeyCatalog catalog;
    add(catalog);
    const auto record = SelfHostedKeyCatalogCodec::encode(catalog);
    expect(record.encoded(), "valid encode failed");
    const auto rejectReplacement = [&](const std::string_view oldText, const std::string_view replacement) {
        expect(oldText.size() == replacement.size(), "test mutation length changed");
        auto changed = std::vector<std::uint8_t>(record.bytes.bytes().begin(), record.bytes.bytes().end());
        const auto match = std::search(changed.begin(), changed.end(), oldText.begin(), oldText.end());
        expect(match != changed.end(), "test mutation target was not found");
        std::copy(replacement.begin(), replacement.end(), match);
        const auto rejected = SelfHostedKeyCatalogCodec::decode(SecretBytes(std::move(changed)));
        expect(!rejected.decoded() && !rejected.catalog, "invalid restored data bypassed validation");
    };
    rejectReplacement(ServerA, "00000000-0000-0000-0000-000000000000");
    rejectReplacement(KeyA, "AAAAAAAA-AAAA-4AAA-8AAA-AAAAAAAAAAAA");
    rejectReplacement("trojan", "vmessx");
    rejectReplacement("Local Trojan", "Local\nTrojan");
    rejectReplacement("Local Trojan", std::string_view("Local\xc0\xafrojan", 12U));
    rejectReplacement("entry.example", "entry\nexample");
}

void codecRejectsDuplicateAndForgedRecords()
{
    SelfHostedKeyCatalog catalog;
    add(catalog);
    const auto encoded = SelfHostedKeyCatalogCodec::encode(catalog);
    expect(encoded.encoded(), "valid record failed");
    const auto original = encoded.bytes.bytes();
    const auto reject = [](std::vector<std::uint8_t> mutation,
        const SelfHostedKeyCatalogCodecError expected) {
        const auto result = SelfHostedKeyCatalogCodec::decode(SecretBytes(std::move(mutation)));
        expect(!result.decoded() && !result.catalog && result.error == expected,
            "forged record did not return its fixed rejection code");
    };
    const auto copy = [&] { return std::vector<std::uint8_t>(original.begin(), original.end()); };
    auto mutation = copy();
    mutation[9U] = 5U;
    reject(std::move(mutation), SelfHostedKeyCatalogCodecError::UnsupportedVersion);
    mutation = copy();
    mutation[0U] = 'X';
    reject(std::move(mutation), SelfHostedKeyCatalogCodecError::Malformed);
    mutation = copy();
    mutation[10U] = static_cast<std::uint8_t>((MaximumSelfHostedKeys + 1U) >> 8U);
    mutation[11U] = static_cast<std::uint8_t>((MaximumSelfHostedKeys + 1U) & 0xffU);
    reject(std::move(mutation), SelfHostedKeyCatalogCodecError::TooLarge);
    mutation = copy();
    mutation[20U] = 0xffU;
    mutation[21U] = 0xffU;
    reject(std::move(mutation), SelfHostedKeyCatalogCodecError::Malformed);
    mutation = copy();
    mutation[11U] = 2U;
    mutation.insert(mutation.end(), original.begin() + 20, original.end());
    reject(std::move(mutation), SelfHostedKeyCatalogCodecError::DuplicateKey);

    // Locate the five strings independently from the production reader.
    std::size_t cursor = 20U;
    std::size_t protocolLengthOffset = 0U;
    for (std::size_t field = 0U; field < 5U; ++field) {
        const auto length = (static_cast<std::size_t>(original[cursor]) << 8U) |
            original[cursor + 1U];
        if (field == 4U) protocolLengthOffset = cursor;
        cursor += 2U + length;
    }
    const auto transportOffset = cursor;
    const auto configurationLengthOffset = cursor + 1U;
    const auto configurationOffset = configurationLengthOffset + 4U;
    mutation = copy();
    mutation[transportOffset] = 1U;
    reject(std::move(mutation), SelfHostedKeyCatalogCodecError::InvalidRecord);
    mutation = copy();
    mutation[transportOffset] = 0U;
    reject(std::move(mutation), SelfHostedKeyCatalogCodecError::InvalidRecord);
    mutation = copy();
    std::fill_n(mutation.begin() + static_cast<std::ptrdiff_t>(configurationLengthOffset), 4U, 0U);
    reject(std::move(mutation), SelfHostedKeyCatalogCodecError::InvalidRecord);
    mutation = copy();
    std::fill_n(mutation.begin() + static_cast<std::ptrdiff_t>(configurationLengthOffset), 4U, 0xffU);
    reject(std::move(mutation), SelfHostedKeyCatalogCodecError::InvalidRecord);
    mutation = copy();
    mutation[configurationOffset] = 0xffU;
    reject(std::move(mutation), SelfHostedKeyCatalogCodecError::InvalidRecord);
    mutation = copy();
    mutation[protocolLengthOffset + 1U] = 5U;
    constexpr std::string_view protocol = "vmess";
    std::copy(protocol.begin(), protocol.end(),
        mutation.begin() + static_cast<std::ptrdiff_t>(protocolLengthOffset + 2U));
    mutation.erase(mutation.begin() + static_cast<std::ptrdiff_t>(protocolLengthOffset + 7U));
    reject(std::move(mutation), SelfHostedKeyCatalogCodecError::InvalidRecord);
}

void codecRestoresLegacyVersionOne()
{
    SelfHostedKeyCatalog catalog;
    add(catalog);
    add(catalog, ServerA, KeyB, vmess());
    const auto encoded = SelfHostedKeyCatalogCodec::encode(catalog);
    const auto source = encoded.bytes.bytes();
    // Independently remove revision and the new server-label field.
    std::vector<std::uint8_t> legacy(source.begin(), source.begin() + 12);
    legacy[9U] = 1U;
    std::size_t cursor = 20U;
    while (cursor < source.size()) {
        for (std::size_t field = 0U; field < 5U; ++field) {
            const auto length = (static_cast<std::size_t>(source[cursor]) << 8U) | source[cursor + 1U];
            const auto end = cursor + 2U + length;
            if (field != 3U) legacy.insert(legacy.end(), source.begin() + static_cast<std::ptrdiff_t>(cursor),
                source.begin() + static_cast<std::ptrdiff_t>(end));
            cursor = end;
        }
        const auto size = (static_cast<std::size_t>(source[cursor + 1U]) << 24U) |
            (static_cast<std::size_t>(source[cursor + 2U]) << 16U) |
            (static_cast<std::size_t>(source[cursor + 3U]) << 8U) | source[cursor + 4U];
        const auto end = cursor + 5U + size;
        legacy.insert(legacy.end(), source.begin() + static_cast<std::ptrdiff_t>(cursor),
            source.begin() + static_cast<std::ptrdiff_t>(end));
        cursor = end + 1U; // Schema four's absent optional LAN metadata flag.
    }
    auto restored = SelfHostedKeyCatalogCodec::decode(SecretBytes(std::move(legacy)));
    expect(restored.decoded() && restored.catalog->size() == 2U && restored.catalog->revision() == 0U,
        "version-one saved catalog was lost or acquired an invented revision");
    for (const auto& metadata : restored.catalog->keys()) {
        expect(metadata.serverLabel == "Local Trojan" &&
            restored.catalog->prepareConnection(metadata.keyId, own()).has_value(),
            "legacy group label fallback or credential changed");
    }
    const auto upgraded = SelfHostedKeyCatalogCodec::encode(*restored.catalog);
    expect(upgraded.encoded() && upgraded.bytes.bytes()[9U] == 4U &&
        SelfHostedKeyCatalogCodec::decode(upgraded.bytes).decoded(), "legacy data could not upgrade");
}

void revisionPersistsAcrossRestartsAndCatalogEdits()
{
    SelfHostedKeyCatalog catalog;
    expect(catalog.revision() == 0U && catalog.advanceRevision() && catalog.revision() == 1U,
        "fresh durable revision did not advance");
    add(catalog);
    expect(catalog.renameKey(KeyA, "Revised") == SelfHostedKeyError::None && catalog.revision() == 1U,
        "catalog metadata changed the reserved stage revision");
    const auto record = SelfHostedKeyCatalogCodec::encode(catalog);
    auto restored = SelfHostedKeyCatalogCodec::decode(record.bytes);
    expect(restored.decoded() && restored.catalog->revision() == 1U &&
        restored.catalog->advanceRevision() && restored.catalog->revision() == 2U,
        "restart reused a previously reserved stage revision");
    expect(restored.catalog->removeServer(ServerA) == 1U && restored.catalog->revision() == 2U,
        "deleting the last key reset the global stage revision");
    const auto empty = SelfHostedKeyCatalogCodec::encode(*restored.catalog);
    auto reopened = SelfHostedKeyCatalogCodec::decode(empty.bytes);
    expect(reopened.decoded() && reopened.catalog->size() == 0U && reopened.catalog->revision() == 2U &&
        reopened.catalog->advanceRevision() && reopened.catalog->revision() == 3U,
        "empty-pool restart reset or reused a durable revision");
}

void versionTwoLoadsWithRevisionZeroAndUpgrades()
{
    SelfHostedKeyCatalog catalog;
    add(catalog);
    expect(catalog.advanceRevision(), "revision fixture could not advance");
    const auto encoded = SelfHostedKeyCatalogCodec::encode(catalog);
    const auto source = encoded.bytes.bytes();
    std::vector<std::uint8_t> versionTwo(source.begin(), source.begin() + 12);
    versionTwo[9U] = 2U;
    // This fixture has one legacy record; schema four adds its final zero flag.
    versionTwo.insert(versionTwo.end(), source.begin() + 20, source.end() - 1);
    auto restored = SelfHostedKeyCatalogCodec::decode(SecretBytes(std::move(versionTwo)));
    expect(restored.decoded() && restored.catalog->revision() == 0U &&
        restored.catalog->prepareConnection(KeyA, own())->metadata.serverLabel == "Local Trojan",
        "version-two catalog did not load with its original metadata and revision zero");
    expect(restored.catalog->advanceRevision() && restored.catalog->revision() == 1U,
        "version-two migration could not reserve its first revision");
    const auto upgraded = SelfHostedKeyCatalogCodec::encode(*restored.catalog);
    const auto reopened = SelfHostedKeyCatalogCodec::decode(upgraded.bytes);
    expect(reopened.decoded() && reopened.catalog->revision() == 1U &&
        upgraded.bytes.bytes()[9U] == 4U, "version-two upgrade lost the reserved revision");
}

void revisionOverflowFailsWithoutWrappingOrMutating()
{
    SelfHostedKeyCatalog catalog;
    add(catalog);
    const auto encoded = SelfHostedKeyCatalogCodec::encode(catalog);
    auto mutation = std::vector<std::uint8_t>(encoded.bytes.bytes().begin(), encoded.bytes.bytes().end());
    // Schema three stores a big-endian uint64 revision at byte 12.
    std::fill_n(mutation.begin() + 12, 8U, 0xffU);
    mutation[19U] = 0xfeU;
    auto restored = SelfHostedKeyCatalogCodec::decode(SecretBytes(std::move(mutation)));
    const auto maximum = (std::numeric_limits<std::uint64_t>::max)();
    expect(restored.decoded() && restored.catalog->revision() == maximum - 1U &&
        restored.catalog->advanceRevision() && restored.catalog->revision() == maximum,
        "last representable revision could not be reserved exactly");
    const auto before = SelfHostedKeyCatalogCodec::encode(*restored.catalog);
    expect(!restored.catalog->advanceRevision() && restored.catalog->revision() == maximum,
        "revision overflow wrapped or claimed success");
    const auto after = SelfHostedKeyCatalogCodec::encode(*restored.catalog);
    expect(equalBytes(before.bytes, after.bytes) &&
        restored.catalog->prepareConnection(KeyA, own()).has_value(),
        "refused overflow changed key catalog bytes");
    const auto reopened = SelfHostedKeyCatalogCodec::decode(after.bytes);
    expect(reopened.decoded() && reopened.catalog->revision() == maximum,
        "maximum durable revision failed to round-trip");
}

void diagnosticsAreFixedPublicCodes()
{
    expect(selfHostedKeyErrorCode(SelfHostedKeyError::ImportRejected) == "import_rejected" &&
        selfHostedKeyErrorCode(SelfHostedKeyError::InvalidServerId) == "invalid_server_id" &&
        selfHostedKeyErrorCode(static_cast<SelfHostedKeyError>(255U)) == "unknown" &&
        selfHostedKeyCatalogCodecErrorCode(SelfHostedKeyCatalogCodecError::InvalidRecord) == "invalid_record" &&
        selfHostedKeyCatalogCodecErrorCode(static_cast<SelfHostedKeyCatalogCodecError>(255U)) == "unknown",
        "public rejection codes changed");
}

void installedKeysMergeWithoutReplacingCurrentCatalogOrRevision()
{
    SelfHostedKeyCatalog current;
    add(current);
    expect(current.advanceRevision() && current.advanceRevision(), "revision fixture failed");
    SelfHostedKeyCatalog installed;
    add(installed, ServerB, KeyB, vmess());
    expect(current.appendKeys(installed) == SelfHostedKeyError::None && current.size() == 2U &&
        current.revision() == 2U && current.prepareConnection(KeyA, own()) &&
        current.prepareConnection(KeyB, own(ServerB)), "merge lost current keys or revision");
    const auto before = SelfHostedKeyCatalogCodec::encode(current);
    SelfHostedKeyCatalog conflicting;
    add(conflicting, ServerB, KeyC, vmess());
    add(conflicting, ServerA, KeyA);
    expect(current.appendKeys(conflicting) == SelfHostedKeyError::DuplicateKey,
        "merge accepted a conflicting key");
    const auto after = SelfHostedKeyCatalogCodec::encode(current);
    expect(equalBytes(before.bytes, after.bytes), "rejected merge partially appended installed keys");
    current.clear();
    expect(current.size() == 0U && current.revision() == 2U && current.advanceRevision() &&
        current.revision() == 3U, "clear reset the durable admission revision");
}

void malformedMutationCorpusIsAllOrNothing()
{
    SelfHostedKeyCatalog catalog;
    add(catalog);
    add(catalog, ServerA, KeyB, vmess());
    const auto record = SelfHostedKeyCatalogCodec::encode(catalog);
    expect(record.encoded(), "valid corpus record failed");
    for (std::size_t position = 0U; position < record.bytes.size(); ++position) {
        auto mutated = std::vector<std::uint8_t>(record.bytes.bytes().begin(), record.bytes.bytes().end());
        mutated[position] ^= 0xffU;
        const auto restored = SelfHostedKeyCatalogCodec::decode(SecretBytes(std::move(mutated)));
        if (!restored.decoded()) {
            expect(!restored.catalog && restored.error != SelfHostedKeyCatalogCodecError::None,
                "malformed record returned a partial catalog");
        } else {
            expect(restored.catalog->size() == 2U, "mutation changed bounded record count");
            for (const auto& metadata : restored.catalog->keys()) {
                expect(restored.catalog->prepareConnection(metadata.keyId, own(metadata.serverId)).has_value(),
                    "accepted mutated credential was not revalidated");
            }
            const auto canonical = SelfHostedKeyCatalogCodec::encode(*restored.catalog);
            expect(canonical.encoded() && SelfHostedKeyCatalogCodec::decode(canonical.bytes).decoded(),
                "accepted mutation could not be re-encoded safely");
        }
    }
}

void nativeWireGuardImportIsBoundAndRoutesAreAtomic()
{
    using namespace devour::agent;
    SelfHostedKeyCatalog catalog;
    const auto publicMetadata = devour::tests::ownWireGuardMetadata(ServerA);
    expect(catalog.importWireGuardKey(ServerA, KeyA, devour::tests::ownWireGuardText(), publicMetadata) ==
        SelfHostedKeyError::None, "native own WG import failed");
    const auto key = catalog.keys().front();
    expect(key.protocol == "wg_adaptive" && key.transport == CandidateTransport::Udp && key.localNetwork &&
        key.localNetwork->sourceIpv4 == "10.77.0.2" && key.localNetwork->deploymentId == ServerA &&
        key.localNetwork->peerPublicKey != key.localNetwork->serverPublicKey,
        "native metadata was not derived and bound");
    expect(!catalog.prepareConnection(KeyA, own(ServerB)) && !catalog.prepareConnection(KeyA, managed()),
        "native private configuration escaped own server");
    expect(catalog.importWireGuardKey(ServerA, KeyB, devour::tests::ownWireGuardText(), publicMetadata) ==
        SelfHostedKeyError::DuplicateKey, "shared peer identity imported as another device");
    expect(catalog.importWireGuardKey(ServerB, KeyB, devour::tests::ownWireGuardText(), publicMetadata) !=
        SelfHostedKeyError::None, "deployment identity was replaced by local group label");
    const std::vector<std::string> roster{"10.77.0.4", "10.77.0.2", "10.77.0.3", "10.77.0.1"};
    expect(catalog.updateWireGuardLocalNetworkMembers(KeyA, roster, 1800000000U) == SelfHostedKeyError::None,
        "authenticated roster failed to update own WG");
    expect(catalog.wireGuardLocalNetworkMembers(KeyA) == std::optional{std::vector<std::string>{"10.77.0.3", "10.77.0.4"}},
        "own/control members were duplicated or roster not canonical");
    const auto before = SelfHostedKeyCatalogCodec::encode(catalog);
    expect(catalog.updateWireGuardLocalNetworkMembers(KeyA, roster) == SelfHostedKeyError::InvalidConfiguration &&
        equalBytes(before.bytes, SelfHostedKeyCatalogCodec::encode(catalog).bytes), "remote roster admitted without an absolute lease");
    for (const std::vector<std::string>& bad : {std::vector<std::string>{"1.1.1.1"}, {"10.77.0.3", "10.77.0.3"},
        {"010.77.0.3"}, {"10.77.0.3/24"}, {"127.0.0.1"}, {"10.77.0.3\n"}}) {
        expect(catalog.updateWireGuardLocalNetworkMembers(KeyA, bad) != SelfHostedKeyError::None &&
            equalBytes(before.bytes, SelfHostedKeyCatalogCodec::encode(catalog).bytes),
            "invalid roster mutated own catalog");
    }
    auto restored = SelfHostedKeyCatalogCodec::decode(before.bytes);
    expect(restored.decoded() && restored.catalog->keys().front().localNetwork == key.localNetwork &&
        restored.catalog->wireGuardLocalNetworkMembers(KeyA) == catalog.wireGuardLocalNetworkMembers(KeyA),
        "native metadata/roster lost on codec restore");
    expect(catalog.updateWireGuardLocalNetworkMembers(KeyA, {}) == SelfHostedKeyError::None &&
        catalog.wireGuardLocalNetworkMembers(KeyA)->empty(), "leave did not withdraw own roster");
    auto prepared = catalog.prepareConnection(KeyA, own());
    auto parsed = parseWireGuardConfiguration(prepared->configuration);
    expect(parsed.parsed() && parsed.configuration->localNetworkMemberAddresses.size() == 1U &&
        selfHostedIpv4Text(parsed.configuration->localNetworkMemberAddresses.front()) == "10.77.0.1" &&
        parsed.configuration->peer.allowedNetworks.size() == 3U,
        "empty roster lost control /32 or default policy");

    auto encoded = SelfHostedKeyCatalogCodec::encode(catalog);
    for (const auto& [oldValue, newValue] : std::vector<std::pair<std::string, std::string>>{
        {"10.77.0.1", "10.77.0.9"}, {"10.77.0.2", "10.77.0.8"}, {"203.0.113.25", "203.0.113.26"}}) {
        auto mutated = std::vector<std::uint8_t>(encoded.bytes.bytes().begin(), encoded.bytes.bytes().end());
        const auto found = std::search(mutated.begin(), mutated.end(), oldValue.begin(), oldValue.end());
        expect(found != mutated.end(), "metadata mutation target absent");
        std::copy(newValue.begin(), newValue.end(), found);
        expect(!SelfHostedKeyCatalogCodec::decode(SecretBytes(std::move(mutated))).decoded(),
            "persisted native metadata mutation escaped typed revalidation");
    }
}

void nativeWireGuardRejectsCommandsPeersAndUnboundMetadata()
{
    const auto text = devour::tests::ownWireGuardText();
    const auto metadata = devour::tests::ownWireGuardMetadata(ServerA);
    const auto reject = [&](std::string input, SelfHostedLocalNetworkMetadata authority) {
        SelfHostedKeyCatalog catalog;
        expect(catalog.importWireGuardKey(ServerA, KeyA, input, std::move(authority)) != SelfHostedKeyError::None &&
            catalog.size() == 0U, "unsafe native text/authority admitted");
    };
    for (const std::string_view directive : {"PostUp = cmd", "PreUp = cmd", "PostDown = cmd", "PreDown = cmd",
        "Table = off", "SaveConfig = true", "ListenPort = 51820", "FwMark = 123", "[Peer]", "[Interface]"})
        reject(text + std::string(directive) + "\n", metadata);
    for (const auto& [from, to] : std::vector<std::pair<std::string, std::string>>{
        {"203.0.113.25:51820", "entry.example:51820"}, {"203.0.113.25:51820", "127.0.0.1:51820"},
        {"203.0.113.25:51820", "10.0.0.1:51820"}, {"203.0.113.25:51820", "203.0.113.26:51820"},
        {"10.77.0.2/32", "10.77.0.2/24"}, {"10.77.0.2/32", "10.77.0.2/32, 10.77.0.3/32"},
        {"0.0.0.0/0, ::/0", "0.0.0.0/0, ::/0, 192.168.0.0/16"},
        {"0.0.0.0/0, ::/0", "0.0.0.0/0"}, {"DNS = 9.9.9.9", "DNS = 9.9.9.9, 9.9.9.9"}}) {
        auto changed = text; changed.replace(changed.find(from), from.size(), to); reject(changed, metadata);
    }
    for (unsigned mutation = 0U; mutation < 11U; ++mutation) {
        auto changed = metadata;
        if (mutation == 0U) changed.deploymentId = ServerB;
        if (mutation == 1U) changed.entryCode = "-own";
        if (mutation == 2U) changed.controlPort = 80U;
        if (mutation == 3U) changed.controlIpv4 = "1.1.1.1";
        if (mutation == 4U) changed.controlIpv4 = "10.77.0.2";
        if (mutation == 5U) changed.endpointIpv4 = "203.0.113.26";
        if (mutation == 6U) changed.endpointPort = 443U;
        if (mutation == 7U) changed.serverPublicKey.fill(4U);
        if (mutation == 8U) changed.sourceIpv4 = "10.77.0.9";
        if (mutation == 9U) changed.peerPublicKey.fill(4U);
        if (mutation == 10U) changed.version = 2U;
        reject(text, changed);
    }
}

void nativeLanRoutesRetainControlAndWithdrawMembers()
{
    using namespace devour::agent;
    std::string allowed;
    for (const auto& route : wireGuardLanAllowedNetworks()) {
        if (!allowed.empty()) allowed += ", ";
        if (route.address.family == WireGuardAddressFamily::Ipv4) allowed += selfHostedIpv4Text(route.address);
        else {
            std::ostringstream text;
            text << std::hex;
            for (std::size_t index = 0U; index < 16U; index += 2U) {
                if (index != 0U) text << ':';
                text << ((static_cast<unsigned>(route.address.bytes[index]) << 8U) | route.address.bytes[index + 1U]);
            }
            allowed += text.str();
        }
        allowed += "/" + std::to_string(route.prefixLength);
    }
    auto text = devour::tests::ownWireGuardText();
    constexpr std::string_view defaults = "0.0.0.0/0, ::/0";
    text.replace(text.find(defaults), defaults.size(), allowed);
    SelfHostedKeyCatalog catalog;
    expect(catalog.importWireGuardKey(ServerA, KeyA, text, devour::tests::ownWireGuardMetadata(ServerA)) ==
        SelfHostedKeyError::None, "exact native LAN complement did not import");
    std::vector<std::string> members;
    for (unsigned index = 1U; index <= 31U; ++index) members.push_back("10.77.1." + std::to_string(index));
    expect(catalog.updateWireGuardLocalNetworkMembers(KeyA, members, 1800000000U) == SelfHostedKeyError::None,
        "bounded native LAN roster did not fit member32/route80 bounds");
    auto prepared = catalog.prepareConnection(KeyA, own());
    auto parsed = parseWireGuardConfiguration(prepared->configuration);
    expect(parsed.parsed() && isValidLocalWireGuardConfiguration(*parsed.configuration) &&
        wireGuardAllowedNetworksExcludeLan(parsed.configuration->peer.allowedNetworks,
            parsed.configuration->interfaceConfiguration.dnsServers, parsed.configuration->localNetworkMemberAddresses) &&
        parsed.configuration->peer.allowedNetworks.size() == wireGuardLanAllowedNetworks().size() + 32U,
        "native LAN restage gained a private subnet or lost exact member routes");
    const auto before = SelfHostedKeyCatalogCodec::encode(catalog);
    members.push_back("10.77.1.32");
    expect(catalog.updateWireGuardLocalNetworkMembers(KeyA, members) == SelfHostedKeyError::LimitExceeded &&
        equalBytes(before.bytes, SelfHostedKeyCatalogCodec::encode(catalog).bytes), "control route overflow partially changed roster");
    expect(catalog.updateWireGuardLocalNetworkMembers(KeyA, {}) == SelfHostedKeyError::None,
        "native LAN leave failed");
    prepared = catalog.prepareConnection(KeyA, own());
    parsed = parseWireGuardConfiguration(prepared->configuration);
    expect(parsed.parsed() && parsed.configuration->localNetworkMemberAddresses.size() == 1U &&
        parsed.configuration->peer.allowedNetworks.size() == wireGuardLanAllowedNetworks().size() + 1U &&
        isValidLocalWireGuardConfiguration(*parsed.configuration), "leave retained withdrawn LAN member routes");
}

void nativeAgentPolicyAndEnvelopeFences()
{
    using namespace devour::agent;
    auto parsed = parseNativeWireGuardImport(devour::tests::ownWireGuardText(), devour::tests::ownWireGuardMetadata(ServerA));
    expect(parsed.parsed(), "native fixture parser failed");
    auto typed = encodeNativeWireGuardConfiguration(*parsed.configuration);
    AgentProfileCandidate candidate{.id = std::string(KeyA), .entryCode = "local", .faultDomain = std::string(ServerA),
        .protocol = "wg_adaptive", .transport = CandidateTransport::Udp,
        .probePolicy = AgentHealthProbePolicy::TunnelNativeHttps204ConnectivityOnly};
    expect(validateProtocolConfiguration(candidate, typed).validated(), "native privileged WG policy rejected");
    const auto original = nlohmann::json::from_cbor(typed.bytes());
    for (unsigned mutation = 0U; mutation < 11U; ++mutation) {
        auto changed = original;
        if (mutation == 0U) changed[2][3].push_back(nlohmann::json::array({4U, nlohmann::json::binary({192U,168U,0U,0U}),16U}));
        if (mutation == 1U) changed[1][2][0][2] = 24U;
        if (mutation == 2U) changed[1][1] = 51820U;
        if (mutation == 3U) changed[2][2][1] = nlohmann::json::binary({127U,0U,0U,1U});
        if (mutation == 4U) changed[3].push_back(changed[3][0]);
        if (mutation == 5U) changed[2][3].erase(changed[2][3].end() - 1);
        if (mutation == 6U) changed[3][0][1] = nlohmann::json::binary({8U,8U,8U,8U});
        if (mutation == 7U) { changed[0] = 2U; changed[2][2] = nlohmann::json::array({"entry.example", 51820U}); }
        if (mutation == 8U) changed.erase(changed.end() - 1);
        if (mutation == 9U) changed[4][0][1] = nlohmann::json::binary({10U,77U,0U,9U});
        if (mutation == 10U) {
            changed[3].push_back(nlohmann::json::array({4U,nlohmann::json::binary({10U,77U,0U,3U})}));
            changed[2][3].push_back(nlohmann::json::array({4U,nlohmann::json::binary({10U,77U,0U,3U}),32U}));
        }
        const auto bytes = nlohmann::json::to_cbor(changed);
        const auto validated = validateProtocolConfiguration(candidate, SecretBytes(bytes));
        // The generic typed validator also admits operator-managed WG. Removing
        // the own-network field leaves valid managed member routes, but cannot
        // turn them into a locally authorized saved key. Match the additional
        // privileged StageLocalKeys gate after HPKE/configuration validation.
        if (mutation == 8U) {
            expect(validated.validated() && validated.wireGuard &&
                !isValidLocalWireGuardConfiguration(*validated.wireGuard) &&
                !isValidSavedWireGuardConfiguration(*validated.wireGuard),
                "stripped own-network authority did not retain the managed/local admission distinction");
        }
        const bool locallyAdmitted = validated.validated() && validated.wireGuard &&
            (isValidLocalWireGuardConfiguration(*validated.wireGuard) ||
             isValidSavedWireGuardConfiguration(*validated.wireGuard));
        expect(!locallyAdmitted,
            "privileged local WG validation accepted altered routes/interface/endpoint/roster");
    }
    auto identity = generateAgentEncryptionIdentity();
    expect(identity.loaded(), "synthetic envelope identity failed");
    candidate.recipientKeyId = identity.material->identity.keyId;
    StageProfileRequest stage{.profileId = std::string(ServerA), .deviceId = std::string(KeyB), .manifestVersion = 7U,
        .expectedExitRegion = "local", .localKeySource = LocalKeySource{std::string(ServerA)}};
    stage.candidates.push_back(std::move(candidate));
    expect(isValidLocalKeyStage(stage), "native local stage boundary refused exact identity");
    auto binding = credentialEnvelopeContext(stage, stage.candidates.front());
    auto sealed = sealCredentialEnvelope(identity.material->identity, binding, typed);
    expect(sealed.sealed() && openCredentialEnvelope(*identity.material, binding, *sealed.ciphertext).opened(),
        "native local encrypted envelope did not authenticate");
    auto wrongRecipient = std::string(binding.recipientKeyId);
    wrongRecipient.back() = wrongRecipient.back() == '0' ? '1' : '0';
    for (unsigned mutation = 0U; mutation < 15U; ++mutation) {
        auto changed = binding;
        if (mutation == 0U) changed.profileId = ServerB;
        if (mutation == 1U) changed.localSourceServerId = ServerB;
        if (mutation == 2U) changed.faultDomain = ServerB;
        if (mutation == 3U) changed.deviceId = KeyC;
        if (mutation == 4U) ++changed.manifestVersion;
        if (mutation == 5U) changed.entryCode = "operator";
        if (mutation == 6U) changed.expectedExitRegion = "de";
        if (mutation == 7U) changed.protocol = "amneziawg";
        if (mutation == 8U) changed.recipientKeyId = wrongRecipient;
        if (mutation == 9U) changed.localSourceServerId = {};
        if (mutation == 10U) changed.candidateId = KeyD;
        if (mutation == 11U) ++changed.envelopeVersion;
        if (mutation == 12U) ++changed.priority;
        if (mutation == 13U) changed.transport = CandidateTransport::TcpTls;
        if (mutation == 14U) changed.probePolicy = AgentHealthProbePolicy::TunnelNativeHttps204;
        expect(!openCredentialEnvelope(*identity.material, changed, *sealed.ciphertext).opened(),
            "native envelope crossed source/context/revision/recipient fence");
    }
}

void nativeMetadataJsonIsStrictAndOldSchemaThreeLoads()
{
    const nlohmann::json object{{"version",1U},{"deploymentId",ServerA},{"entryCode","own"},
        {"controlIpv4","10.77.0.1"},{"controlPort",8462U},{"serverPublicKey",devour::tests::ownWireGuardBase64(3U)},
        {"endpointIpv4","203.0.113.25"},{"endpointPort",51820U}};
    const auto metadata = parseSelfHostedLocalNetworkMetadataJson(object.dump());
    expect(metadata && metadata->sourceIpv4.empty() && metadata->entryCode == "own", "installer public metadata rejected");
    for (unsigned mutation = 0U; mutation < 4U; ++mutation) {
        auto changed = object;
        if (mutation == 0U) changed["privateKey"] = "not-accepted";
        if (mutation == 1U) changed["endpointPort"] = 65536U;
        if (mutation == 2U) changed["controlPort"] = "8462";
        if (mutation == 3U) changed["version"] = 1.5;
        expect(!parseSelfHostedLocalNetworkMetadataJson(changed.dump()), "unbounded metadata accepted");
    }
    auto duplicate = object.dump(); duplicate.insert(1U, "\"version\":1,");
    expect(!parseSelfHostedLocalNetworkMetadataJson(duplicate), "duplicate authority fields accepted");
    SelfHostedKeyCatalog old; add(old);
    const auto current = SelfHostedKeyCatalogCodec::encode(old);
    auto legacy = std::vector<std::uint8_t>(current.bytes.bytes().begin(), current.bytes.bytes().end() - 1);
    legacy[9U] = 3U;
    auto restored = SelfHostedKeyCatalogCodec::decode(SecretBytes(std::move(legacy)));
    expect(restored.decoded() && restored.catalog->size() == 1U && !restored.catalog->keys().front().localNetwork,
        "old schema-three Xray catalog stopped loading");
}

nlohmann::json savedWireGuardObject(const bool hostname = true)
{
    auto native = parseNativeWireGuardImport(devour::tests::ownWireGuardText(),
        devour::tests::ownWireGuardMetadata(ServerA));
    expect(native.parsed(), "synthetic WireGuard fixture failed");
    const auto encoded = encodeNativeWireGuardConfiguration(*native.configuration);
    auto object = nlohmann::json::from_cbor(encoded.bytes());
    // A general saved key has neither the installer's control /32 route nor
    // own-network authority. Interface subnet prefixes remain client data.
    object.erase(object.begin() + 3, object.end());
    object[2][3].erase(object[2][3].end() - 1);
    object[1][2][0][2] = 24U;
    object[1][2].push_back(nlohmann::json::array({6U,
        nlohmann::json::binary({0xfdU,0x42U,0U,0U,0U,0U,0U,0U,0U,0U,0U,0U,0U,0U,0U,2U}), 64U}));
    object[1][3].push_back(nlohmann::json::array({6U,
        nlohmann::json::binary({0x26U,0x06U,0x47U,0U,0x47U,0U,0U,0U,0U,0U,0U,0U,0U,0U,0x11U,0x11U})}));
    object[1][4] = 1380U;
    object[2][1] = nlohmann::json::binary(std::vector<std::uint8_t>(32U, 5U));
    if (hostname) {
        object[0] = 2U;
        object[2][2] = nlohmann::json::array({"wg.example", 51820U});
    }
    return object;
}

SecretBytes savedWireGuardPayload(const bool hostname = true)
{
    return SecretBytes(nlohmann::json::to_cbor(savedWireGuardObject(hostname)));
}

nlohmann::json savedAmneziaObject(const std::uint32_t version = 2U)
{
    const auto wireGuard = nlohmann::json::to_cbor(savedWireGuardObject());
    return nlohmann::json::array({version, nlohmann::json::binary(wireGuard),
        nlohmann::json::array({5U,40U,1000U,128U,128U,version == 2U ? 16U : 0U,
            version == 2U ? 32U : 0U,4136342092U,1554590791U,384387082U,3318813352U})});
}

void savedWireGuardAndAmneziaCatalogRoundTrip()
{
    using namespace devour::agent;
    SelfHostedKeyCatalog catalog;
    const std::vector<std::string_view> ids{KeyA, KeyB, KeyC, KeyD};
    const std::vector<std::string_view> protocols{"wg_adaptive", "wg_adaptive", "amneziawg", "amneziawg"};
    std::vector<SecretBytes> originals;
    originals.push_back(savedWireGuardPayload(false));
    originals.push_back(savedWireGuardPayload());
    originals.emplace_back(nlohmann::json::to_cbor(savedAmneziaObject(1U)));
    originals.emplace_back(nlohmann::json::to_cbor(savedAmneziaObject(2U)));
    for (std::size_t index = 0U; index < ids.size(); ++index) {
        expect(catalog.importVpnConfiguration(ServerA, ids[index], protocols[index], bytes(originals[index].bytes())) ==
            SelfHostedKeyError::None, "ordinary saved WireGuard/AmneziaWG configuration rejected");
    }
    expect(catalog.advanceRevision(), "saved protocol revision failed");
    const auto encoded = SelfHostedKeyCatalogCodec::encode(catalog);
    expect(encoded.encoded() && encoded.bytes.bytes()[9U] == 4U, "saved protocols changed the compatible catalog schema");
    auto restored = SelfHostedKeyCatalogCodec::decode(encoded.bytes);
    expect(restored.decoded() && restored.catalog->size() == ids.size() && restored.catalog->revision() == 1U,
        "saved protocol catalog did not round-trip");
    for (std::size_t index = 0U; index < ids.size(); ++index) {
        const auto prepared = restored.catalog->prepareConnection(ids[index], own());
        expect(prepared && equalBytes(prepared->configuration, originals[index]) &&
            prepared->metadata.protocol == protocols[index] && prepared->metadata.transport == CandidateTransport::Udp &&
            prepared->metadata.label == (index < 2U ? "WireGuard" : "AmneziaWG") &&
            prepared->metadata.serverLabel == "WireGuard" && !prepared->metadata.localNetwork,
            "typed secrets/protocol/group changed during catalog restoration");
        expect(!restored.catalog->prepareConnection(ids[index], own(ServerB)) &&
            !restored.catalog->prepareConnection(ids[index], managed()) &&
            !restored.catalog->wireGuardLocalNetworkMembers(ids[index]),
            "ordinary saved key gained another server or local-network authority");
        AgentProfileCandidate candidate{.protocol = std::string(protocols[index]), .transport = CandidateTransport::Udp,
            .probePolicy = AgentHealthProbePolicy::TunnelNativeHttps204ConnectivityOnly};
        const auto checked = validateProtocolConfiguration(candidate, prepared->configuration);
        expect(checked.validated(), "restored saved configuration failed the existing agent boundary");
        const auto& wireGuard = checked.wireGuard ? *checked.wireGuard : checked.amneziaWireGuard->wireGuard;
        expect(wireGuard.interfaceConfiguration.addresses.size() == 2U &&
            wireGuard.interfaceConfiguration.addresses[0].prefixLength == 24U &&
            wireGuard.interfaceConfiguration.addresses[1].prefixLength == 64U &&
            wireGuard.interfaceConfiguration.dnsServers.size() == 2U &&
            wireGuard.interfaceConfiguration.mtu == 1380U && wireGuard.peer.presharedKey &&
            wireGuard.peer.presharedKey->bytes().front() == 5U &&
            wireGuard.peer.persistentKeepaliveSeconds == 25U &&
            wireGuard.peer.endpoint.port == 51820U && wireGuard.peer.allowedNetworks.size() == 2U &&
            (index == 0U ? !wireGuard.peer.endpointHostname : wireGuard.peer.endpointHostname == "wg.example"),
            "saved configuration fields were dropped or hostname resolved before agent staging");
        if (checked.amneziaWireGuard) {
            const auto& obfuscation = checked.amneziaWireGuard->obfuscation;
            expect(obfuscation.version == (index == 2U ? 1U : 2U) && obfuscation.junkPacketCount == 5U &&
                obfuscation.messageHeaders[3] == 3318813352U && obfuscation.cookiePadding == (index == 2U ? 0U : 16U) &&
                obfuscation.dataPadding == (index == 2U ? 0U : 32U), "AWG typed obfuscation was lost");
        }
    }
}

void savedWireGuardCatalogRejectsForgedPolicyAtomically()
{
    SelfHostedKeyCatalog catalog;
    add(catalog);
    const auto before = SelfHostedKeyCatalogCodec::encode(catalog);
    const auto reject = [&](const std::string_view protocol, SecretBytes configuration) {
        expect(catalog.importVpnConfiguration(ServerA, KeyB, protocol, std::move(configuration)) != SelfHostedKeyError::None &&
            equalBytes(before.bytes, SelfHostedKeyCatalogCodec::encode(catalog).bytes),
            "invalid saved protocol/policy partially mutated the encrypted-catalog input");
    };
    reject("openvpn", savedWireGuardPayload());
    reject("trojan", savedWireGuardPayload());
    reject("wg_adaptive", SecretBytes({1U,2U,3U}));
    auto ownConfig = parseNativeWireGuardImport(devour::tests::ownWireGuardText(),
        devour::tests::ownWireGuardMetadata(ServerA));
    reject("wg_adaptive", encodeNativeWireGuardConfiguration(*ownConfig.configuration));
    for (unsigned mutation = 0U; mutation < 6U; ++mutation) {
        auto object = savedWireGuardObject();
        if (mutation == 0U) object[2][3].erase(object[2][3].end() - 1);
        if (mutation == 1U) object[2][3].push_back(nlohmann::json::array({4U,nlohmann::json::binary({10U,0U,0U,0U}),8U}));
        if (mutation == 2U) object[1][1] = 51820U;
        if (mutation == 3U) object[1][4] = 1279U;
        if (mutation == 4U) object.push_back(nlohmann::json::array({nlohmann::json::array({4U,nlohmann::json::binary({10U,77U,0U,3U})})}));
        if (mutation == 5U) object[2][2] = nlohmann::json::array({"bad..example",51820U});
        reject("wg_adaptive", SecretBytes(nlohmann::json::to_cbor(object)));
        auto amnezia = savedAmneziaObject();
        amnezia[1] = nlohmann::json::binary(nlohmann::json::to_cbor(object));
        reject("amneziawg", SecretBytes(nlohmann::json::to_cbor(amnezia)));
    }
    auto badObfuscation = savedAmneziaObject();
    badObfuscation[2][10] = badObfuscation[2][9];
    reject("amneziawg", SecretBytes(nlohmann::json::to_cbor(badObfuscation)));
    expect(catalog.importVpnConfiguration("bad", KeyB, "wg_adaptive", savedWireGuardPayload()) ==
        SelfHostedKeyError::InvalidServerId && catalog.importVpnConfiguration(ServerA, "bad", "wg_adaptive",
        savedWireGuardPayload()) == SelfHostedKeyError::InvalidKeyId &&
        catalog.importVpnConfiguration(ServerA, KeyA, "wg_adaptive", savedWireGuardPayload()) ==
            SelfHostedKeyError::DuplicateKey, "saved configuration import weakened identity admission");
}

void savedProtocolsSealWithExactLocalBinding()
{
    using namespace devour::agent;
    SelfHostedKeyCatalog catalog;
    expect(catalog.importVpnConfiguration(ServerA, KeyA, "wg_adaptive", savedWireGuardPayload()) == SelfHostedKeyError::None &&
        catalog.importVpnConfiguration(ServerA, KeyB, "amneziawg",
            SecretBytes(nlohmann::json::to_cbor(savedAmneziaObject()))) == SelfHostedKeyError::None,
        "saved protocol staging fixtures rejected");
    auto identity = generateAgentEncryptionIdentity();
    expect(identity.loaded(), "saved protocol synthetic agent identity failed");
    StageProfileRequest stage{.profileId = std::string(ServerA), .deviceId = std::string(KeyC), .manifestVersion = 7U,
        .expectedExitRegion = "local", .localKeySource = LocalKeySource{std::string(ServerA)}};
    for (const auto& metadata : catalog.keys()) {
        auto prepared = catalog.prepareConnection(metadata.keyId, own());
        AgentProfileCandidate candidate{.id = metadata.keyId, .entryCode = "local", .faultDomain = std::string(ServerA),
            .protocol = metadata.protocol, .priority = static_cast<std::uint32_t>(stage.candidates.size()),
            .transport = metadata.transport, .probePolicy = AgentHealthProbePolicy::TunnelNativeHttps204ConnectivityOnly,
            .recipientKeyId = identity.material->identity.keyId};
        const auto binding = credentialEnvelopeContext(stage, candidate);
        auto sealed = sealCredentialEnvelope(identity.material->identity, binding, prepared->configuration);
        expect(sealed.sealed(), "saved configuration did not seal to its local source");
        auto opened = openCredentialEnvelope(*identity.material, binding, *sealed.ciphertext);
        expect(opened.opened() && equalBytes(*opened.plaintext, prepared->configuration),
            "saved configuration changed through the sealed candidate boundary");
        auto wrongSource = binding;
        wrongSource.localSourceServerId = ServerB;
        expect(!openCredentialEnvelope(*identity.material, wrongSource, *sealed.ciphertext).opened(),
            "saved configuration sealed envelope crossed local-source groups");
        candidate.encryptedConfiguration = std::move(*sealed.ciphertext);
        stage.candidates.push_back(std::move(candidate));
    }
    expect(isValidLocalKeyStage(stage) && stage.candidates.size() == 2U &&
        stage.candidates[0].priority == 0U && stage.candidates[1].priority == 1U,
        "WG/AWG group candidates did not retain valid local failover binding");
}

} // namespace

int main()
{
    const std::vector<std::pair<std::string, std::function<void()>>> tests{
        {"multiple protocols on one server", importTwoProtocolsForOneServer},
        {"all share links use typed isolated configurations", importAllShareLinkProtocolsAndValidateTypedData},
        {"key and server renames are atomic", renameKeysAndGroupsAtomically},
        {"route isolation in both directions", routeIsolationBothDirections},
        {"preparation stays inside the server", preparationCannotEscapeItsServer},
        {"failed imports leave catalog unchanged", failedImportsAreAtomic},
        {"canonical local identities", identityBoundaries},
        {"key and server deletion", removeKeysAndServers},
        {"safe Russian labels and fallback", labelsAreSafeAndNotSecretFallbacks},
        {"key limit and full catalog restore", boundedCatalogAndRoundTrip},
        {"deterministic codec and ownership", deterministicCodecAndIndependentLifetime},
        {"truncation trailing bytes and size bounds", codecRejectsTruncationAndTrailingData},
        {"restore revalidates metadata and credentials", codecRevalidatesMetadataAndTypedCredentials},
        {"duplicate and forged binary records", codecRejectsDuplicateAndForgedRecords},
        {"version-one catalog upgrades", codecRestoresLegacyVersionOne},
        {"durable revision survives restart and catalog edits", revisionPersistsAcrossRestartsAndCatalogEdits},
        {"version-two catalog upgrades with revision zero", versionTwoLoadsWithRevisionZeroAndUpgrades},
        {"revision overflow is atomic and fails closed", revisionOverflowFailsWithoutWrappingOrMutating},
        {"fixed public diagnostic codes", diagnosticsAreFixedPublicCodes},
        {"installed key merge and clear preserve current revision", installedKeysMergeWithoutReplacingCurrentCatalogOrRevision},
        {"malformed mutation corpus", malformedMutationCorpusIsAllOrNothing},
        {"native own WG identity and atomic routes", nativeWireGuardImportIsBoundAndRoutesAreAtomic},
        {"native WG scripts peers and metadata rejected", nativeWireGuardRejectsCommandsPeersAndUnboundMetadata},
        {"native LAN exact routes retain control and withdraw roster", nativeLanRoutesRetainControlAndWithdrawMembers},
        {"native privileged policy and encrypted identity fences", nativeAgentPolicyAndEnvelopeFences},
        {"native metadata strict JSON and old schema-three", nativeMetadataJsonIsStrictAndOldSchemaThreeLoads},
        {"saved WG and AWG retain typed fields through catalog round-trip", savedWireGuardAndAmneziaCatalogRoundTrip},
        {"saved WG and AWG reject forged policy atomically", savedWireGuardCatalogRejectsForgedPolicyAtomically},
        {"saved WG and AWG seal to exact local candidate binding", savedProtocolsSealWithExactLocalBinding},
    };
    std::size_t passed = 0U;
    for (const auto& [name, test] : tests) {
        try {
            test();
            ++passed;
            std::cout << "[PASS] " << name << '\n';
        } catch (const std::exception& error) {
            std::cerr << "[FAIL] " << name << ": " << error.what() << '\n';
        }
    }
    std::cout << passed << '/' << tests.size() << " tests passed\n";
    return passed == tests.size() ? 0 : 1;
}
