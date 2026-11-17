#pragma once

#include "profile/ProfileManifest.h"
#include "profile/SecretBytes.h"

#include <cstddef>
#include <cstdint>
#include <array>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace devour::client {

inline constexpr std::size_t MaximumSelfHostedKeys = 1024U;
inline constexpr std::size_t MaximumSelfHostedCatalogBytes = 8U * 1024U * 1024U;
inline constexpr std::size_t MaximumSelfHostedConfigurationBytes =
    MaximumSelfHostedCatalogBytes;
inline constexpr std::size_t MaximumSelfHostedLabelBytes = 256U;
inline constexpr std::size_t MaximumConnectionRouteIdBytes = 128U;

enum class ConnectionSourceKind : std::uint8_t {
    Operator = 1U,
    SelfHosted = 2U,
};

struct ConnectionRouteEndpoint {
    ConnectionSourceKind kind{ConnectionSourceKind::Operator};
    std::string id;
};

// Lowercase, non-nil UUIDs are local identifiers, never endpoints or key text.
[[nodiscard]] bool isCanonicalSelfHostedId(std::string_view value) noexcept;

// A structural isolation rule only. A true result grants no permission to
// connect, import a managed profile, stage credentials or use an operator API.
[[nodiscard]] bool isIsolatedConnectionRoute(
    const ConnectionRouteEndpoint& entry,
    const ConnectionRouteEndpoint& exit) noexcept;

enum class SelfHostedKeyError {
    None,
    InvalidServerId,
    InvalidKeyId,
    DuplicateKey,
    LimitExceeded,
    ImportRejected,
    InvalidLabel,
    InvalidConfiguration,
    NotFound,
    InternalFailure,
};

inline constexpr std::uint16_t SelfHostedLocalNetworkControlPort = 8462U;

// Public own-server authority, bound to the imported peer and numeric endpoint.
// The two device fields are derived from the configuration, never enrollment
// credentials. This metadata does not authorize operator API requests.
struct SelfHostedLocalNetworkMetadata {
    std::uint32_t version{1U};
    std::string deploymentId;
    std::string entryCode;
    std::string controlIpv4;
    std::uint16_t controlPort{SelfHostedLocalNetworkControlPort};
    std::array<std::uint8_t, 32U> serverPublicKey{};
    std::string endpointIpv4;
    std::uint16_t endpointPort{0U};
    std::string sourceIpv4;
    std::array<std::uint8_t, 32U> peerPublicKey{};

    [[nodiscard]] bool operator==(const SelfHostedLocalNetworkMetadata&) const noexcept = default;
};

struct SelfHostedKeyMetadata {
    std::string serverId;
    std::string keyId;
    std::string label;
    std::string serverLabel;
    std::string protocol;
    profile::CandidateTransport transport{profile::CandidateTransport::TcpTls};
    std::optional<SelfHostedLocalNetworkMetadata> localNetwork;
};

struct SelfHostedConnectionPreparation {
    SelfHostedKeyMetadata metadata;
    profile::SecretBytes configuration;
};

class SelfHostedKeyCatalogCodec;

// Offline local keys only. This catalog does not resolve hosts, call an API,
// stage a profile or start a tunnel. It retains validated typed configurations
// instead of the original share links. Public list results contain no keys.
class SelfHostedKeyCatalog final {
public:
    SelfHostedKeyCatalog() = default;
    SelfHostedKeyCatalog(const SelfHostedKeyCatalog&) = delete;
    SelfHostedKeyCatalog& operator=(const SelfHostedKeyCatalog&) = delete;
    SelfHostedKeyCatalog(SelfHostedKeyCatalog&&) noexcept = default;
    SelfHostedKeyCatalog& operator=(SelfHostedKeyCatalog&&) noexcept = default;

    [[nodiscard]] SelfHostedKeyError importKey(
        std::string_view serverId,
        std::string_view keyId,
        std::string_view shareLink) noexcept;

    // General saved WG/AWG keys carry no installer or local-network authority.
    // The caller supplies the restricted parser's typed secret payload; this
    // boundary revalidates it before storing or restoring any private bytes.
    [[nodiscard]] SelfHostedKeyError importVpnConfiguration(
        std::string_view serverId, std::string_view keyId,
        std::string_view protocol, profile::SecretBytes configuration) noexcept;

    [[nodiscard]] SelfHostedKeyError importWireGuardKey(
        std::string_view serverId, std::string_view keyId,
        std::string_view configuration,
        SelfHostedLocalNetworkMetadata metadata) noexcept;
    // The selected source's authenticated roster is the only dynamic input.
    // The control /32 is retained even for an empty roster; own source IP and
    // control IP in a complete member list do not allocate duplicate routes.
    [[nodiscard]] SelfHostedKeyError updateWireGuardLocalNetworkMembers(
        std::string_view keyId, std::span<const std::string> members,
        std::optional<std::uint64_t> rosterExpiresAtUnixSeconds = {}) noexcept;
    [[nodiscard]] std::optional<std::vector<std::string>>
    wireGuardLocalNetworkMembers(std::string_view keyId) const noexcept;

    [[nodiscard]] std::vector<SelfHostedKeyMetadata> keys() const;
    [[nodiscard]] std::size_t size() const noexcept;
    // Reserve and persist a revision before sealing/staging local credentials.
    // This catalog-wide counter does not depend on wall-clock time.
    [[nodiscard]] std::uint64_t revision() const noexcept;
    [[nodiscard]] bool advanceRevision() noexcept;
    [[nodiscard]] SelfHostedKeyError renameKey(
        std::string_view keyId, std::string_view label) noexcept;
    [[nodiscard]] SelfHostedKeyError renameServer(
        std::string_view serverId, std::string_view label) noexcept;
    [[nodiscard]] bool removeKey(std::string_view keyId) noexcept;
    [[nodiscard]] std::size_t removeServer(std::string_view serverId) noexcept;
    // Merge only new keys, preserving this catalog's durable staging revision.
    [[nodiscard]] SelfHostedKeyError appendKeys(const SelfHostedKeyCatalog& catalog) noexcept;
    void clear() noexcept;

    // Clones private bytes only for the exact local server owning this key.
    // The returned preparation remains offline and grants no engine access.
    [[nodiscard]] std::optional<SelfHostedConnectionPreparation>
    prepareConnection(
        std::string_view keyId,
        const ConnectionRouteEndpoint& exit) const noexcept;

private:
    struct Record {
        SelfHostedKeyMetadata metadata;
        profile::SecretBytes configuration;
    };

    [[nodiscard]] SelfHostedKeyError insertValidated(
        SelfHostedKeyMetadata metadata,
        profile::SecretBytes configuration) noexcept;
    [[nodiscard]] std::size_t encodedSize() const noexcept;

    std::vector<Record> records_;
    std::uint64_t revision_{0U};

    friend class SelfHostedKeyCatalogCodec;
};

[[nodiscard]] std::string_view selfHostedKeyErrorCode(
    SelfHostedKeyError error) noexcept;

} // namespace devour::client
