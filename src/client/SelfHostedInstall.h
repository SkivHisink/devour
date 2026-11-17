#pragma once

#include "client/SelfHostedKeyCatalog.h"

#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <optional>
#include <stop_token>
#include <string>
#include <string_view>
#include <vector>

namespace devour::client {

inline constexpr std::size_t MaximumSelfHostedSshPasswordBytes = 1024U;
inline constexpr std::chrono::seconds SelfHostedInstallReadBudget{30};
inline constexpr std::chrono::seconds SelfHostedInstallWriteBudget{600};
using SelfHostedSshFingerprint = std::array<std::uint8_t, 32U>;

enum class SelfHostedInstallMode : std::uint8_t { FreshXray, PreparedWireGuardLan };

// Public information only. Individual WG configurations and private keys are
// prepared independently by the administrator and never returned by SSH.
struct SelfHostedPreparedServer {
    std::string deploymentId;
    std::string entryCode;
    std::string controlIpv4;
    std::uint16_t controlPort{8462U};
    std::array<std::uint8_t, 32U> serverPublicKey{};
    std::string endpointIpv4;
    std::uint16_t endpointPort{0U};
    bool isolationEnabled{false};
    bool operator==(const SelfHostedPreparedServer&) const = default;
};

enum class SelfHostedInstallProtocol : std::uint8_t {
    Vmess = 1U, Trojan = 2U, VlessReality = 3U, Shadowsocks2022 = 4U,
};

struct SelfHostedInstallSelection {
    SelfHostedInstallProtocol protocol{SelfHostedInstallProtocol::Vmess};
    std::string keyId;
    std::uint16_t port{0U};
};

struct SelfHostedInstallPlan {
    std::string serverId;
    std::string ipv4;
    std::uint16_t sshPort{22U};
    std::string login;
    std::vector<SelfHostedInstallSelection> selections;
    // Optional DNS name for certificate issuance; mandatory for VMess/Trojan.
    std::string domain;
    SelfHostedInstallMode mode{SelfHostedInstallMode::FreshXray};
    std::string entryCode{"own"};
    bool enableDefaultIsolation{false};
};

// Caller must bind this independently trusted fingerprint to this IP/SSH port.
// A fingerprint obtained by an unverified scan is not trusted automatically.
struct SelfHostedInstallRequest {
    SelfHostedInstallPlan plan;
    std::optional<SelfHostedSshFingerprint> trustedHostKey;
    profile::SecretBytes password;
};

struct SelfHostedInstallHost {
    bool connected{false};
    SelfHostedSshFingerprint fingerprint{};
};

struct SelfHostedInstallPreflight {
    bool supportedPlatform{false};
    bool administrativeAccess{false};
    bool cleanTarget{false};
    bool portsAvailable{false};
    bool approvedBundleAvailable{false};
    bool preparedWireGuardReady{false};
    std::optional<SelfHostedPreparedServer> preparedServer;
    // Fixed local codes only; never remote diagnostic text.
    std::string prerequisite;
};

struct SelfHostedInstalledKey {
    SelfHostedInstallProtocol protocol{SelfHostedInstallProtocol::Vmess};
    profile::SecretBytes shareLink;
};

struct SelfHostedInstallReply {
    bool completed{false};
    std::vector<SelfHostedInstalledKey> keys;
    std::optional<SelfHostedPreparedServer> preparedServer;
};

// Internal adapter contract. One exclusive connection from connect through
// close; no reconnect or password retention.
// Preflight is read-only and verifies an approved, pinned local bundle. Install
// performs its health checks before returning completed. Implementations must
// enforce the supplied budgets, bound replies and cooperate with cancellation.
// No arbitrary commands/URLs or raw remote logs belong in this interface.
class ISelfHostedInstallRemote {
public:
    virtual ~ISelfHostedInstallRemote() = default;
    [[nodiscard]] virtual SelfHostedInstallHost connect(
        std::string_view ipv4, std::uint16_t port,
        std::stop_token stop, std::chrono::seconds budget) = 0;
    [[nodiscard]] virtual bool authenticate(
        std::string_view login, const profile::SecretBytes& password,
        std::stop_token stop, std::chrono::seconds budget) = 0;
    [[nodiscard]] virtual SelfHostedInstallPreflight preflight(
        const SelfHostedInstallPlan& plan,
        std::stop_token stop, std::chrono::seconds budget) = 0;
    [[nodiscard]] virtual SelfHostedInstallReply install(
        const SelfHostedInstallPlan& plan,
        std::stop_token stop, std::chrono::seconds budget) = 0;
    virtual void close() noexcept = 0;
};

enum class SelfHostedInstallStage {
    Validation, Connection, HostVerification, Authentication,
    Preflight, Installation, Import, Complete,
};

enum class SelfHostedInstallError {
    None, InvalidRequest, HostKeyRequired, CatalogConflict, ConnectionFailed,
    HostKeyMismatch, AuthenticationFailed, PreflightRejected, InstallationFailed,
    InvalidArtifacts, CatalogRejected, Cancelled, InternalFailure,
};

struct SelfHostedInstallResult {
    SelfHostedInstallError error{SelfHostedInstallError::None};
    SelfHostedInstallStage stage{SelfHostedInstallStage::Validation};
    bool remoteMayHaveChanged{false};
    std::size_t importedKeys{0U};
    std::optional<SelfHostedPreparedServer> preparedServer;
    std::string prerequisite;

    [[nodiscard]] bool succeeded() const noexcept
    {
        return error == SelfHostedInstallError::None &&
            stage == SelfHostedInstallStage::Complete &&
            (importedKeys != 0U || preparedServer.has_value());
    }
};

[[nodiscard]] SelfHostedInstallError validateSelfHostedInstallRequest(
    const SelfHostedInstallRequest& request) noexcept;

// Checks the public plan only; no password or host trust is inspected.
[[nodiscard]] bool validSelfHostedInstallPlan(
    const SelfHostedInstallPlan& plan) noexcept;

[[nodiscard]] bool validSelfHostedPreparedServer(const SelfHostedPreparedServer& server,
    const SelfHostedInstallPlan& plan) noexcept;

// Synchronous, exclusively owned catalog/remote. GUI callers must use a worker.
// Consumes credentials; publishes all keys together, only on success. No retry,
// persistence, rollback, operator API, agent admission or tunnel startup.
// Without trustedHostKey, confirmHost must explicitly accept the nonzero
// fingerprint of this same connection before credentials are authenticated.
[[nodiscard]] SelfHostedInstallResult runSelfHostedInstall(
    SelfHostedInstallRequest request, SelfHostedKeyCatalog& catalog,
    ISelfHostedInstallRemote& remote, std::stop_token stop = {},
    std::function<bool(const SelfHostedInstallHost&, std::stop_token)> confirmHost = {}) noexcept;

[[nodiscard]] std::string_view selfHostedInstallErrorCode(
    SelfHostedInstallError error) noexcept;

} // namespace devour::client
