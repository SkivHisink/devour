#include "agent/OpenVpnLanContract.h"

#include <openssl/x509v3.h>

#include <algorithm>
#include <array>
#include <charconv>
#include <memory>
#include <string>
#include <utility>

namespace devour::agent {
namespace {
bool printable(std::string_view text, bool multiline) noexcept
{
    return std::ranges::all_of(text, [multiline](unsigned char value) {
        return (value >= 32U && value <= 126U) ||
            (multiline && (value == '\n' || value == '\r' || value == '\t'));
    });
}

struct Prefix {
    std::array<unsigned char, 4U> address{};
    unsigned bits{0U};
    bool operator==(const Prefix&) const noexcept = default;
};

std::optional<Prefix> privatePrefix(const std::string& text)
{
    if (text.size() > MaximumOpenVpnLanRouteBytes) return std::nullopt;
    const auto slash = text.find('/');
    if (slash == std::string::npos || slash == 0U || slash + 1U == text.size()) return std::nullopt;
    const std::string address = text.substr(0U, slash);
    if (!std::ranges::all_of(address, [](char c) {
        return (c >= '0' && c <= '9') || c == '.';
    })) return std::nullopt;
    const auto suffix = std::string_view(text).substr(slash + 1U);
    if (suffix.size() > 1U && suffix.front() == '0') return std::nullopt;
    Prefix result;
    const auto parsed = std::from_chars(suffix.data(), suffix.data() + suffix.size(), result.bits);
    if (parsed.ec != std::errc{} || parsed.ptr != suffix.data() + suffix.size()) return std::nullopt;
    std::size_t start = 0U;
    for (unsigned part = 0; part < 4U; ++part) {
        const auto end = address.find('.', start);
        const auto length = (end == std::string::npos ? address.size() : end) - start;
        if ((part == 3U) != (end == std::string::npos) || length == 0U || length > 3U ||
            (length > 1U && address[start] == '0')) return std::nullopt;
        start += length + 1U;
    }
    std::unique_ptr<ASN1_OCTET_STRING, decltype(&ASN1_OCTET_STRING_free)> value(
        a2i_IPADDRESS(address.c_str()), ASN1_OCTET_STRING_free);
    if (!value || ASN1_STRING_length(value.get()) != 4 || result.bits > 32U) return std::nullopt;
    std::copy_n(ASN1_STRING_get0_data(value.get()), 4U, result.address.begin());
    const auto& a = result.address;
    if (!((a[0] == 10U && result.bits >= 8U) ||
          (a[0] == 172U && (a[1] & 0xf0U) == 16U && result.bits >= 12U) ||
          (a[0] == 192U && a[1] == 168U && result.bits >= 16U))) return std::nullopt;
    for (unsigned bit = result.bits; bit < 32U; ++bit)
        if ((a[bit / 8U] & (1U << (7U - bit % 8U))) != 0U) return std::nullopt;
    return result;
}
} // namespace

bool isValidOpenVpnLanConnectRequest(const OpenVpnLanConnectRequest& request) noexcept
{
    return request.profile.size() > 0U && request.profile.size() <= MaximumOpenVpnLanProfileBytes &&
        !request.routesText.empty() && request.routesText.size() <= MaximumOpenVpnLanRoutesTextBytes &&
        printable(request.routesText, true) &&
        request.serverNameOverride.size() <= MaximumOpenVpnLanServerNameBytes &&
        printable(request.serverNameOverride, false);
}

bool isSafeOpenVpnLanErrorCode(std::string_view code) noexcept
{
    return openVpnLanDiagnosticErrorCode(code) != UnknownOpenVpnLanDiagnosticError;
}

std::uint16_t openVpnLanDiagnosticErrorCode(std::string_view code) noexcept
{
    // Explicit IDs are stable even when another parser/lifecycle category is
    // inserted. This is also the wire allowlist, so the two cannot drift.
    constexpr std::pair<std::string_view, std::uint16_t> Codes[]{
        {"", 0U}, {"lan_unavailable", 1U}, {"lan_invalid_request", 2U}, {"lan_invalid_profile", 3U},
        {"lan_idempotency_conflict", 4U}, {"lan_busy", 5U}, {"lan_cleanup_required", 6U},
        {"lan_recovery_failed", 7U}, {"lan_start_failed", 8U}, {"lan_endpoint_unavailable", 9U},
        {"lan_protection_failed", 10U}, {"lan_native_unhealthy", 11U}, {"lan_routes_unavailable", 12U},
        {"lan_ack_failed", 13U}, {"lan_release_failed", 14U}, {"lan_ipc_failure", 15U},
        {"empty_profile", 100U}, {"profile_too_large", 101U}, {"invalid_text", 102U},
        {"malformed_directive", 103U}, {"duplicate_directive", 104U}, {"unsupported_directive", 105U},
        {"external_reference", 106U}, {"unsupported_inline_block", 107U}, {"malformed_inline_block", 108U},
        {"missing_inline_credentials", 109U}, {"invalid_credential", 110U}, {"invalid_tls_identity", 111U},
        {"invalid_endpoint", 112U}, {"invalid_transport", 113U}, {"invalid_policy", 114U},
        {"invalid_tls_control_key", 115U}, {"unsupported_crypto", 116U}, {"routes_required", 117U},
        {"routes_too_large", 118U}, {"too_many_routes", 119U}, {"invalid_route", 120U},
        {"non_private_route", 121U}, {"overlapping_routes", 122U}, {"import_failed", 123U},
        {"too_many_remotes", 124U}, {"invalid_pkcs12", 125U}, {"pkcs12_password_or_integrity", 126U},
        {"pkcs12_unsupported_encryption", 127U}, {"pkcs12_limits_exceeded", 128U},
    };
    for (const auto& [name, identifier] : Codes) if (code == name) return identifier;
    return UnknownOpenVpnLanDiagnosticError;
}

bool isValidOpenVpnLanStatus(const OpenVpnLanStatus& status) noexcept
{
    try {
        const auto error = static_cast<unsigned>(status.error);
        if (error > static_cast<unsigned>(LocalAgentError::ProfileNotYetValid) ||
            !isSafeOpenVpnLanErrorCode(status.errorCode) ||
            (status.error == LocalAgentError::None && !status.errorCode.empty()) ||
            (status.error != LocalAgentError::None && status.errorCode.empty()) ||
            status.routes.size() > MaximumOpenVpnLanRoutes) return false;
        if (!status.available && (status.connected || status.cleanupRequired || status.protectionRetained ||
            status.interfaceLuid != 0U || status.nativeAuthenticated || !status.routes.empty())) return false;
        if (status.connected && (!status.available || status.cleanupRequired || !status.protectionRetained ||
            status.interfaceLuid == 0U || !status.nativeAuthenticated || status.routes.empty())) return false;
        if (!status.connected && status.nativeAuthenticated) return false;
        std::array<Prefix, MaximumOpenVpnLanRoutes> seen{};
        std::size_t count = 0U;
        for (const auto& route : status.routes) {
            const auto parsed = privatePrefix(route);
            if (!parsed || std::find(seen.begin(), seen.begin() + count, *parsed) != seen.begin() + count) return false;
            seen[count++] = *parsed;
        }
        return true;
    } catch (...) { return false; }
}

bool isValidOpenVpnLanIdempotencyKey(OpenVpnLanOperation operation, std::string_view key) noexcept
{
    const auto prefix = operation == OpenVpnLanOperation::Connect ? "openvpn-lan-connect:" :
        operation == OpenVpnLanOperation::Disconnect ? "openvpn-lan-disconnect:" :
        operation == OpenVpnLanOperation::ReleaseProtection ? "openvpn-lan-release-protection:" : "";
    if (std::string_view(prefix).empty() || !key.starts_with(prefix)) return false;
    key.remove_prefix(std::string_view(prefix).size());
    if (key.size() != 36U || key[14] != '4' ||
        (key[19] != '8' && key[19] != '9' && key[19] != 'a' && key[19] != 'b')) return false;
    for (std::size_t index = 0U; index < key.size(); ++index) {
        if (index == 8U || index == 13U || index == 18U || index == 23U) {
            if (key[index] != '-') return false;
        } else if (!((key[index] >= '0' && key[index] <= '9') || (key[index] >= 'a' && key[index] <= 'f'))) return false;
    }
    return true;
}
} // namespace devour::agent
