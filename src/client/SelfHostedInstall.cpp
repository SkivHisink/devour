#include "client/SelfHostedInstall.h"

#include "client/SelfHostedKeyCatalogCodec.h"
#include "client/XrayShareLink.h"

#include <algorithm>
#include <span>
#include <utility>

namespace devour::client {
namespace {

using Error = SelfHostedInstallError;
using Stage = SelfHostedInstallStage;

[[nodiscard]] std::optional<std::array<std::uint8_t, 4U>> parseTarget(
    const std::string_view text, const bool publicOnly = true) noexcept
{
    if (text.size() < 7U || text.size() > 15U) return std::nullopt;
    std::array<std::uint8_t, 4U> bytes{};
    std::size_t offset = 0U;
    for (std::size_t part = 0U; part < bytes.size(); ++part) {
        const auto start = offset;
        unsigned int value = 0U;
        while (offset < text.size() && text[offset] >= '0' && text[offset] <= '9') {
            value = value * 10U + static_cast<unsigned int>(text[offset++] - '0');
            if (value > 255U || offset - start > 3U) return std::nullopt;
        }
        if (offset == start || (offset - start > 1U && text[start] == '0')) return std::nullopt;
        bytes[part] = static_cast<std::uint8_t>(value);
        if (part + 1U != bytes.size()) {
            if (offset >= text.size() || text[offset++] != '.') return std::nullopt;
        } else if (offset != text.size()) return std::nullopt;
    }
    if (publicOnly && (bytes[0] == 0U || bytes[0] == 10U || bytes[0] == 127U || bytes[0] >= 224U ||
        (bytes[0] == 100U && bytes[1] >= 64U && bytes[1] <= 127U) ||
        (bytes[0] == 169U && bytes[1] == 254U) ||
        (bytes[0] == 172U && bytes[1] >= 16U && bytes[1] <= 31U) ||
        (bytes[0] == 192U && bytes[1] == 168U) ||
        (bytes[0] == 198U && (bytes[1] == 18U || bytes[1] == 19U)))) return std::nullopt;
    return bytes;
}

[[nodiscard]] bool asciiLetter(const char value) noexcept
{
    return (value >= 'a' && value <= 'z') || (value >= 'A' && value <= 'Z');
}

[[nodiscard]] bool validLogin(const std::string_view value) noexcept
{
    return !value.empty() && value.size() <= 32U &&
        (asciiLetter(value.front()) || value.front() == '_') &&
        std::ranges::all_of(value, [](const char byte) {
            return asciiLetter(byte) || (byte >= '0' && byte <= '9') || byte == '_' || byte == '-';
        });
}

[[nodiscard]] std::string_view protocolName(const SelfHostedInstallProtocol protocol) noexcept
{
    switch (protocol) {
    case SelfHostedInstallProtocol::Vmess: return "vmess";
    case SelfHostedInstallProtocol::Trojan: return "trojan";
    case SelfHostedInstallProtocol::VlessReality: return "vless_reality";
    case SelfHostedInstallProtocol::Shadowsocks2022: return "shadowsocks_2022";
    }
    return {};
}

[[nodiscard]] char asciiLower(const char value) noexcept
{
    return value >= 'A' && value <= 'Z' ? static_cast<char>(value - 'A' + 'a') : value;
}

[[nodiscard]] bool validDomain(const std::string_view value) noexcept
{
    std::array<char, agent::MaximumWireGuardEndpointHostnameBytes> canonical{};
    if (value.size() > canonical.size()) return false;
    std::ranges::transform(value, canonical.begin(), asciiLower);
    return agent::isCanonicalWireGuardEndpointHostname({canonical.data(), value.size()});
}

[[nodiscard]] bool nonzeroFingerprint(const SelfHostedSshFingerprint& value) noexcept
{
    return std::ranges::any_of(value, [](const auto byte) { return byte != 0U; });
}

[[nodiscard]] bool validArtifact(const SelfHostedInstalledKey& key,
    const SelfHostedInstallSelection& selection,
    const std::array<std::uint8_t, 4U>& target, const std::string_view domain) noexcept
{
    if (key.shareLink.size() == 0U || key.shareLink.size() > MaximumXrayShareLinkBytes) return false;
    const auto bytes = key.shareLink.bytes();
    const auto parsed = parseXrayShareLink(std::string_view(
        reinterpret_cast<const char*>(bytes.data()), bytes.size()));
    if (!parsed.parsed()) return false;
    const auto& configuration = *parsed.configuration;
    if (configuration.network != agent::XrayStreamNetwork::Tcp ||
        configuration.endpoint.hostname.has_value() ||
        configuration.endpoint.address.address.family != agent::WireGuardAddressFamily::Ipv4 ||
        configuration.endpoint.address.port != selection.port ||
        !std::ranges::equal(std::span(configuration.endpoint.address.address.bytes).first<4U>(), target)) {
        return false;
    }
    using Protocol = SelfHostedInstallProtocol;
    using Entry = agent::XrayEntryProtocol;
    switch (selection.protocol) {
    case Protocol::Vmess:
    case Protocol::Trojan:
        return configuration.entryProtocol == (selection.protocol == Protocol::Vmess ?
                Entry::Vmess : Entry::Trojan) && configuration.tls &&
            std::ranges::equal(configuration.serverName, domain, {}, asciiLower, asciiLower);
    case Protocol::VlessReality:
        return configuration.entryProtocol == Entry::VlessReality && configuration.tls;
    case Protocol::Shadowsocks2022:
        if (configuration.entryProtocol != Entry::Shadowsocks || configuration.tls) return false;
        switch (configuration.shadowsocksMethod) {
        case agent::XrayShadowsocksMethod::Blake3Aes128Gcm2022:
        case agent::XrayShadowsocksMethod::Blake3Aes256Gcm2022:
        case agent::XrayShadowsocksMethod::Blake3Chacha20Poly13052022: return true;
        default: return false;
        }
    }
    return false;
}

struct RemoteCloser {
    ISelfHostedInstallRemote& remote;
    bool attempted{false};
    ~RemoteCloser() { if (attempted) remote.close(); }
};

} // namespace

bool validSelfHostedInstallPlan(const SelfHostedInstallPlan& plan) noexcept
{
    if (plan.mode == SelfHostedInstallMode::PreparedWireGuardLan) {
        return isCanonicalSelfHostedId(plan.serverId) && parseTarget(plan.ipv4) &&
            plan.sshPort != 0U && plan.login == "root" && plan.domain.empty() &&
            plan.selections.empty() && !plan.entryCode.empty() && plan.entryCode.size() <= 32U &&
            ((plan.entryCode.front() >= 'a' && plan.entryCode.front() <= 'z') ||
                (plan.entryCode.front() >= '0' && plan.entryCode.front() <= '9')) &&
            std::ranges::all_of(plan.entryCode, [](const char c) {
                return (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_' || c == '-';
            });
    }
    if (plan.mode != SelfHostedInstallMode::FreshXray || plan.enableDefaultIsolation) return false;
    const bool certificateNeeded = std::ranges::any_of(plan.selections, [](const auto& selection) {
        return selection.protocol == SelfHostedInstallProtocol::Vmess ||
            selection.protocol == SelfHostedInstallProtocol::Trojan;
    });
    if (!isCanonicalSelfHostedId(plan.serverId) || !parseTarget(plan.ipv4) ||
        plan.sshPort == 0U || !validLogin(plan.login) ||
        (certificateNeeded && plan.sshPort == 80U) ||
        (!plan.domain.empty() && !validDomain(plan.domain)) ||
        plan.selections.empty() || plan.selections.size() > 4U) return false;
    for (std::size_t index = 0U; index < plan.selections.size(); ++index) {
        const auto& selection = plan.selections[index];
        if (protocolName(selection.protocol).empty() || !isCanonicalSelfHostedId(selection.keyId) ||
            selection.port == 0U || selection.port == plan.sshPort ||
            (certificateNeeded && selection.port == 80U) ||
            ((selection.protocol == SelfHostedInstallProtocol::Vmess ||
              selection.protocol == SelfHostedInstallProtocol::Trojan) && plan.domain.empty())) return false;
        for (std::size_t earlier = 0U; earlier < index; ++earlier) {
            const auto& previous = plan.selections[earlier];
            if (selection.protocol == previous.protocol || selection.keyId == previous.keyId ||
                selection.port == previous.port) return false;
        }
    }
    return true;
}

bool validSelfHostedPreparedServer(const SelfHostedPreparedServer& server,
    const SelfHostedInstallPlan& plan) noexcept
{
    const auto control = parseTarget(server.controlIpv4, false);
    const bool privateAddress = control && ((*control)[0] == 10U ||
        ((*control)[0] == 172U && (*control)[1] >= 16U && (*control)[1] <= 31U) ||
        ((*control)[0] == 192U && (*control)[1] == 168U));
    return plan.mode == SelfHostedInstallMode::PreparedWireGuardLan &&
        server.deploymentId == plan.serverId && server.entryCode == plan.entryCode &&
        privateAddress && server.controlPort == 8462U &&
        std::ranges::any_of(server.serverPublicKey, [](const auto byte) { return byte != 0U; }) &&
        server.endpointIpv4 == plan.ipv4 && server.endpointPort != 0U &&
        server.isolationEnabled == plan.enableDefaultIsolation;
}

SelfHostedInstallError validateSelfHostedInstallRequest(
    const SelfHostedInstallRequest& request) noexcept
{
    if (!validSelfHostedInstallPlan(request.plan) || request.password.size() == 0U ||
        request.password.size() > MaximumSelfHostedSshPasswordBytes ||
        std::ranges::find(request.password.bytes(), 0U) != request.password.bytes().end()) {
        return Error::InvalidRequest;
    }
    if (!request.trustedHostKey || !nonzeroFingerprint(*request.trustedHostKey)) {
        return Error::HostKeyRequired;
    }
    return Error::None;
}

SelfHostedInstallResult runSelfHostedInstall(
    SelfHostedInstallRequest request, SelfHostedKeyCatalog& catalog,
    ISelfHostedInstallRemote& remote, const std::stop_token stop,
    std::function<bool(const SelfHostedInstallHost&, std::stop_token)> confirmHost) noexcept
{
    SelfHostedInstallResult result;
    RemoteCloser closer{remote};
    const auto fail = [&](const Error error) {
        result.error = error;
        return result;
    };
    try {
        if (stop.stop_requested()) return fail(Error::Cancelled);
        const auto validation = validateSelfHostedInstallRequest(request);
        if (validation != Error::None && !(validation == Error::HostKeyRequired &&
            !request.trustedHostKey && confirmHost)) return fail(validation);
        const auto& plan = request.plan;
        if (plan.selections.size() > MaximumSelfHostedKeys - catalog.size()) {
            return fail(Error::CatalogConflict);
        }
        const auto metadata = catalog.keys();
        for (const auto& key : metadata) {
            if (key.serverId == plan.serverId || std::ranges::any_of(plan.selections,
                [&](const auto& selection) { return selection.keyId == key.keyId; })) {
                return fail(Error::CatalogConflict);
            }
        }
        // Clone the validated catalog before any remote operation. The original
        // remains untouched on every rejection, exception and cancellation.
        auto encoded = SelfHostedKeyCatalogCodec::encode(catalog);
        if (!encoded.encoded()) return fail(Error::CatalogRejected);
        auto staged = SelfHostedKeyCatalogCodec::decode(encoded.bytes);
        encoded.bytes = {};
        if (!staged.decoded()) return fail(Error::CatalogRejected);

        result.stage = Stage::Connection;
        if (stop.stop_requested()) return fail(Error::Cancelled);
        closer.attempted = true;
        const auto host = remote.connect(plan.ipv4, plan.sshPort, stop, SelfHostedInstallReadBudget);
        if (stop.stop_requested()) return fail(Error::Cancelled);
        if (!host.connected) return fail(Error::ConnectionFailed);
        result.stage = Stage::HostVerification;
        if (!nonzeroFingerprint(host.fingerprint)) return fail(Error::HostKeyMismatch);
        if (request.trustedHostKey) {
            if (host.fingerprint != *request.trustedHostKey) return fail(Error::HostKeyMismatch);
        } else {
            const bool confirmed = confirmHost(host, stop);
            if (stop.stop_requested()) return fail(Error::Cancelled);
            if (!confirmed) return fail(Error::HostKeyMismatch);
        }

        result.stage = Stage::Authentication;
        if (stop.stop_requested()) return fail(Error::Cancelled);
        const auto authenticated = remote.authenticate(
            plan.login, request.password, stop, SelfHostedInstallReadBudget);
        request.password = {};
        if (stop.stop_requested()) return fail(Error::Cancelled);
        if (!authenticated) return fail(Error::AuthenticationFailed);

        result.stage = Stage::Preflight;
        if (stop.stop_requested()) return fail(Error::Cancelled);
        const auto checks = remote.preflight(plan, stop, SelfHostedInstallReadBudget);
        if (stop.stop_requested()) return fail(Error::Cancelled);
        result.prerequisite = checks.prerequisite;
        if (!checks.supportedPlatform || !checks.administrativeAccess || !checks.cleanTarget ||
            !checks.portsAvailable || !checks.approvedBundleAvailable) return fail(Error::PreflightRejected);
        if (plan.mode == SelfHostedInstallMode::PreparedWireGuardLan &&
            (!checks.preparedWireGuardReady || !checks.preparedServer ||
                !validSelfHostedPreparedServer(*checks.preparedServer, plan))) return fail(Error::PreflightRejected);

        result.stage = Stage::Installation;
        if (stop.stop_requested()) return fail(Error::Cancelled);
        // Even a thrown exception or lost response may follow a remote write.
        result.remoteMayHaveChanged = true;
        const auto reply = remote.install(plan, stop, SelfHostedInstallWriteBudget);
        if (stop.stop_requested()) return fail(Error::Cancelled);
        if (!reply.completed) return fail(Error::InstallationFailed);

        result.stage = Stage::Import;
        if (plan.mode == SelfHostedInstallMode::PreparedWireGuardLan) {
            if (!reply.keys.empty() || !reply.preparedServer ||
                !validSelfHostedPreparedServer(*reply.preparedServer, plan) ||
                reply.preparedServer != checks.preparedServer) return fail(Error::InvalidArtifacts);
            result.preparedServer = reply.preparedServer;
            result.stage = Stage::Complete;
            return result;
        }
        if (reply.keys.size() != plan.selections.size()) return fail(Error::InvalidArtifacts);
        const auto target = *parseTarget(plan.ipv4);
        std::array<bool, 4U> received{};
        for (const auto& key : reply.keys) {
            if (stop.stop_requested()) return fail(Error::Cancelled);
            const auto selected = std::ranges::find_if(plan.selections,
                [&](const auto& selection) { return selection.protocol == key.protocol; });
            if (selected == plan.selections.end()) return fail(Error::InvalidArtifacts);
            const auto index = static_cast<std::size_t>(selected - plan.selections.begin());
            if (received[index] || !validArtifact(key, *selected, target, plan.domain)) {
                return fail(Error::InvalidArtifacts);
            }
            received[index] = true;
            const auto bytes = key.shareLink.bytes();
            if (staged.catalog->importKey(plan.serverId, selected->keyId, std::string_view(
                    reinterpret_cast<const char*>(bytes.data()), bytes.size())) != SelfHostedKeyError::None) {
                return fail(Error::CatalogRejected);
            }
        }
        if (stop.stop_requested()) return fail(Error::Cancelled);
        catalog = std::move(*staged.catalog);
        result.importedKeys = plan.selections.size();
        result.stage = Stage::Complete;
        return result;
    } catch (...) {
        return fail(Error::InternalFailure);
    }
}

std::string_view selfHostedInstallErrorCode(const SelfHostedInstallError error) noexcept
{
    switch (error) {
    case Error::None: return "none";
    case Error::InvalidRequest: return "invalid_request";
    case Error::HostKeyRequired: return "host_key_required";
    case Error::CatalogConflict: return "catalog_conflict";
    case Error::ConnectionFailed: return "connection_failed";
    case Error::HostKeyMismatch: return "host_key_mismatch";
    case Error::AuthenticationFailed: return "authentication_failed";
    case Error::PreflightRejected: return "preflight_rejected";
    case Error::InstallationFailed: return "installation_failed";
    case Error::InvalidArtifacts: return "invalid_artifacts";
    case Error::CatalogRejected: return "catalog_rejected";
    case Error::Cancelled: return "cancelled";
    case Error::InternalFailure: return "internal_failure";
    }
    return "unknown";
}

} // namespace devour::client
