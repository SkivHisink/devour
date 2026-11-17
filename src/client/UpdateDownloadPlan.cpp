#include "client/UpdateDownloadPlan.h"

#include <algorithm>
#include <array>
#include <charconv>
#include <string_view>
#include <utility>

namespace devour::client {
namespace {
[[nodiscard]] bool starts(const std::string_view value, const std::string_view prefix) noexcept { return value.substr(0, prefix.size()) == prefix; }
[[nodiscard]] std::optional<std::string_view> hostOf(const std::string_view url) noexcept
{
    if (!starts(url, "https://")) return std::nullopt;
    const auto hostStart = std::string_view("https://").size();
    const auto slash = url.find('/', hostStart);
    if (slash == std::string_view::npos || slash == hostStart) return std::nullopt;
    return url.substr(hostStart, slash - hostStart);
}
[[nodiscard]] std::optional<std::array<unsigned, 4U>> parseIpv4(const std::string_view value) noexcept
{
    std::array<unsigned, 4U> parts{}; std::size_t start = 0;
    for (std::size_t i = 0; i < parts.size(); ++i) {
        const auto end = i + 1U == parts.size() ? value.size() : value.find('.', start);
        if (end == std::string_view::npos || end == start) return std::nullopt;
        if (end - start > 1U && value[start] == '0') return std::nullopt;
        unsigned part = 0; const auto parsed = std::from_chars(value.data() + start, value.data() + end, part);
        if (parsed.ec != std::errc{} || parsed.ptr != value.data() + end || part > 255U) return std::nullopt;
        parts[i] = part; start = end + 1U;
    }
    return parts;
}
[[nodiscard]] bool publicIpv4(const std::array<unsigned, 4U>& ipv4) noexcept
{
    const auto a = ipv4[0], b = ipv4[1], c = ipv4[2];
    if (a == 0U || a == 10U || a == 127U || a >= 224U) return false;
    if (a == 100U && b >= 64U && b <= 127U) return false;
    if (a == 169U && b == 254U) return false;
    if (a == 172U && b >= 16U && b <= 31U) return false;
    if (a == 192U && (b == 0U || b == 168U)) return false;
    if (a == 198U && (b == 18U || b == 19U || (b == 51U && c == 100U))) return false;
    if (a == 203U && b == 0U && c == 113U) return false;
    if (a == 192U && b == 0U && c == 2U) return false;
    return true;
}
[[nodiscard]] int hexValue(const char ch) noexcept
{
    if (ch >= '0' && ch <= '9') return ch - '0';
    if (ch >= 'a' && ch <= 'f') return ch - 'a' + 10;
    if (ch >= 'A' && ch <= 'F') return ch - 'A' + 10;
    return -1;
}
[[nodiscard]] std::optional<std::uint16_t> parseIpv6Group(const std::string_view value) noexcept
{
    if (value.empty() || value.size() > 4U) return std::nullopt;
    std::uint16_t out = 0U;
    for (const char ch : value) {
        const int hex = hexValue(ch);
        if (hex < 0) return std::nullopt;
        out = static_cast<std::uint16_t>((out << 4U) | static_cast<unsigned>(hex));
    }
    return out;
}
[[nodiscard]] bool appendIpv6Part(std::array<std::uint16_t, 8U>& groups, std::size_t& count, const std::string_view part, bool& embeddedIpv4Public) noexcept
{
    if (part.empty()) return true;
    std::size_t start = 0U;
    while (start <= part.size()) {
        const auto end = part.find(':', start);
        const auto stop = end == std::string_view::npos ? part.size() : end;
        if (stop == start) return false;
        const auto token = part.substr(start, stop - start);
        if (token.find('.') != std::string_view::npos) {
            const auto ipv4 = parseIpv4(token);
            if (!ipv4 || count + 2U > groups.size() || end != std::string_view::npos) return false;
            embeddedIpv4Public = publicIpv4(*ipv4);
            groups[count++] = static_cast<std::uint16_t>(((*ipv4)[0] << 8U) | (*ipv4)[1]);
            groups[count++] = static_cast<std::uint16_t>(((*ipv4)[2] << 8U) | (*ipv4)[3]);
        } else {
            const auto group = parseIpv6Group(token);
            if (!group || count == groups.size()) return false;
            groups[count++] = *group;
        }
        if (end == std::string_view::npos) break;
        start = end + 1U;
    }
    return true;
}
[[nodiscard]] std::optional<std::array<std::uint16_t, 8U>> parseIpv6(const std::string_view value, bool& embeddedIpv4Public) noexcept
{
    if (value.empty() || value.front() == '[' || value.back() == ']') return std::nullopt;
    if (value.find(":::") != std::string_view::npos) return std::nullopt;
    const auto compressed = value.find("::");
    if (compressed != std::string_view::npos && value.find("::", compressed + 2U) != std::string_view::npos) return std::nullopt;
    std::array<std::uint16_t, 8U> left{}, right{}, result{};
    std::size_t leftCount = 0U, rightCount = 0U;
    if (compressed == std::string_view::npos) {
        if (!appendIpv6Part(result, leftCount, value, embeddedIpv4Public) || leftCount != result.size()) return std::nullopt;
        return result;
    }
    if (!appendIpv6Part(left, leftCount, value.substr(0U, compressed), embeddedIpv4Public) ||
        !appendIpv6Part(right, rightCount, value.substr(compressed + 2U), embeddedIpv4Public) ||
        leftCount + rightCount >= result.size()) return std::nullopt;
    std::copy_n(left.begin(), leftCount, result.begin());
    std::copy_n(right.begin(), rightCount, result.begin() + static_cast<std::ptrdiff_t>(result.size() - rightCount));
    return result;
}
[[nodiscard]] std::array<unsigned, 4U> ipv4FromLastGroups(const std::array<std::uint16_t, 8U>& ipv6) noexcept
{
    return {static_cast<unsigned>(ipv6[6] >> 8U), static_cast<unsigned>(ipv6[6] & 0xffU),
        static_cast<unsigned>(ipv6[7] >> 8U), static_cast<unsigned>(ipv6[7] & 0xffU)};
}
[[nodiscard]] bool publicIpv6(const std::array<std::uint16_t, 8U>& ipv6, const bool embeddedIpv4Public) noexcept
{
    const bool unspecified = std::ranges::all_of(ipv6, [](const auto group) { return group == 0U; });
    const bool loopback = std::ranges::all_of(ipv6.begin(), ipv6.end() - 1, [](const auto group) { return group == 0U; }) && ipv6.back() == 1U;
    if (unspecified || loopback) return false;
    if ((ipv6[0] & 0xff00U) == 0xff00U) return false; // multicast/reserved for update targets
    if ((ipv6[0] & 0xffc0U) == 0xfe80U) return false; // link-local fe80::/10
    if ((ipv6[0] & 0xfe00U) == 0xfc00U) return false; // unique-local fc00::/7
    if ((ipv6[0] & 0xffc0U) == 0xfec0U) return false; // deprecated site-local fec0::/10
    if (ipv6[0] == 0x2001U && ipv6[1] == 0x0db8U) return false; // documentation
    if (ipv6[0] == 0x2001U && ipv6[1] == 0x0000U) return false; // Teredo
    if (ipv6[0] == 0x2002U) return false; // 6to4 transition embeds IPv4 authority
    if (ipv6[0] == 0x0064U && ipv6[1] == 0xff9bU && ipv6[2] == 0U && ipv6[3] == 0U && ipv6[4] == 0U && ipv6[5] == 0U) return false; // NAT64 well-known /96
    if (ipv6[0] == 0x0064U && ipv6[1] == 0xff9bU && (ipv6[2] & 0xff00U) == 0x0100U) return false; // NAT64 local-use 64:ff9b:1::/48
    const bool mapped = ipv6[0] == 0U && ipv6[1] == 0U && ipv6[2] == 0U && ipv6[3] == 0U && ipv6[4] == 0U && ipv6[5] == 0xffffU;
    if (mapped) return publicIpv4(ipv4FromLastGroups(ipv6));
    const bool compatible = ipv6[0] == 0U && ipv6[1] == 0U && ipv6[2] == 0U && ipv6[3] == 0U && ipv6[4] == 0U && ipv6[5] == 0U;
    if (compatible) return false;
    if (embeddedIpv4Public) return false;
    return (ipv6[0] & 0xe000U) == 0x2000U; // conservative public global unicast 2000::/3
}
} // namespace

UpdateDownloadPlanError validateUpdateDownloadUrl(const std::string_view url) noexcept
{
    if (url.size() < 12U || url.size() > 2048U || !starts(url, "https://") || url.find('#') != std::string_view::npos ||
        url.find('@') != std::string_view::npos || url.find("..") != std::string_view::npos) return UpdateDownloadPlanError::UnsafeUrl;
    const auto host = hostOf(url);
    if (!host || *host == "localhost" || host->find(':') != std::string_view::npos || host->find('.') == std::string_view::npos) return UpdateDownloadPlanError::UnsafeUrl;
    if (const auto ipv4 = parseIpv4(*host)) {
        if (!publicIpv4(*ipv4)) return UpdateDownloadPlanError::UnsafeUrl;
    } else {
        // Reject numeric shorthand and ambiguous authority characters before
        // Qt's resolver sees the URL. Every resolved address is checked again.
        if (std::ranges::all_of(*host, [](char ch) { return (ch >= '0' && ch <= '9') || ch == '.'; })) return UpdateDownloadPlanError::UnsafeUrl;
        std::size_t start = 0U;
        while (start < host->size()) {
            const auto dot = host->find('.', start);
            const auto stop = dot == std::string_view::npos ? host->size() : dot;
            const auto label = host->substr(start, stop - start);
            if (label.empty() || label.size() > 63U || label.front() == '-' || label.back() == '-' ||
                !std::ranges::all_of(label, [](char ch) { return (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || (ch >= '0' && ch <= '9') || ch == '-'; })) return UpdateDownloadPlanError::UnsafeUrl;
            if (dot == std::string_view::npos) break;
            start = dot + 1U;
            if (start == host->size()) return UpdateDownloadPlanError::UnsafeUrl;
        }
    }
    return UpdateDownloadPlanError::None;
}

std::optional<UpdateDownloadPlan> makeUpdateDownloadPlan(const UpdateReleaseManifest& manifest) noexcept
{
    if (manifest.artifact.size == 0U || manifest.artifact.size > MaxUpdateArtifactBytes || !isCanonicalUpdateSha256(manifest.artifact.sha256)) return std::nullopt;
    UpdateDownloadPlan plan;
    for (const auto& url : manifest.urls) {
        if (validateUpdateDownloadUrl(url) != UpdateDownloadPlanError::None) return std::nullopt;
        plan.mirrors.push_back({.url = url, .expectedSize = manifest.artifact.size, .expectedSha256 = manifest.artifact.sha256});
    }
    return plan.mirrors.empty() ? std::nullopt : std::optional<UpdateDownloadPlan>{std::move(plan)};
}

UpdateDownloadPlanError validateUpdateResolvedAddress(const std::string_view ipAddress) noexcept
{
    const auto ipv4 = parseIpv4(ipAddress);
    if (ipv4) return publicIpv4(*ipv4) ? UpdateDownloadPlanError::None : UpdateDownloadPlanError::UnsafeResolvedAddress;
    bool embeddedIpv4Public = false;
    const auto ipv6 = parseIpv6(ipAddress, embeddedIpv4Public);
    if (!ipv6) return UpdateDownloadPlanError::UnsafeResolvedAddress;
    return publicIpv6(*ipv6, embeddedIpv4Public) ? UpdateDownloadPlanError::None : UpdateDownloadPlanError::UnsafeResolvedAddress;
}

UpdateDownloadRedirectDecision validateUpdateRedirect(const UpdateDownloadPlan& plan, const std::string_view currentUrl,
    const std::string_view nextUrl, const std::uint32_t previousRedirects) noexcept
{
    if (previousRedirects >= plan.maximumRedirects) return {.error = UpdateDownloadPlanError::RedirectLimitExceeded, .redirectCount = previousRedirects};
    if (validateUpdateDownloadUrl(nextUrl) != UpdateDownloadPlanError::None) return {.error = UpdateDownloadPlanError::UnsafeUrl, .redirectCount = previousRedirects};
    static_cast<void>(currentUrl);
    const bool signedMirror = std::ranges::any_of(plan.mirrors, [nextUrl](const auto& mirror) { return mirror.url == nextUrl; });
    if (!signedMirror) return {.error = UpdateDownloadPlanError::RedirectNotAllowlisted, .redirectCount = previousRedirects};
    return {.error = UpdateDownloadPlanError::None, .redirectCount = previousRedirects + 1U};
}

UpdateDownloadPlanError validateCompletedUpdateDownload(const UpdateDownloadTarget& target, const std::uint64_t observedSize, const std::string_view observedSha256) noexcept
{
    if (observedSize != target.expectedSize || observedSize == 0U || observedSize > MaxUpdateArtifactBytes) return UpdateDownloadPlanError::SizeMismatch;
    return observedSha256 == target.expectedSha256 ? UpdateDownloadPlanError::None : UpdateDownloadPlanError::HashMismatch;
}

std::string_view updateDownloadPlanErrorCode(const UpdateDownloadPlanError error) noexcept
{
    switch (error) {
    case UpdateDownloadPlanError::None: return "none";
    case UpdateDownloadPlanError::InvalidRequest: return "invalid_request";
    case UpdateDownloadPlanError::UnsafeUrl: return "unsafe_url";
    case UpdateDownloadPlanError::RedirectLimitExceeded: return "redirect_limit_exceeded";
    case UpdateDownloadPlanError::RedirectNotAllowlisted: return "redirect_not_allowlisted";
    case UpdateDownloadPlanError::UnsafeResolvedAddress: return "unsafe_resolved_address";
    case UpdateDownloadPlanError::SizeMismatch: return "size_mismatch";
    case UpdateDownloadPlanError::HashMismatch: return "hash_mismatch";
    case UpdateDownloadPlanError::Cancelled: return "cancelled";
    }
    return "unknown";
}

} // namespace devour::client
