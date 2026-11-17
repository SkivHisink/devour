#include "agent/windows/WindowsXrayRoutingSnapshot.h"
#include "agent/LocalAgentContract.h"

#include <algorithm>
#include <vector>

#ifdef _WIN32
#include "agent/windows/WindowsPrivateReceipt.h"
#endif

namespace devour::agent {
namespace {
std::optional<std::string> prefixText(const WireGuardIpPrefix& prefix)
{
    SplitTunnelPolicy single;
    single.mode = SplitTunnelMode::Include;
    const auto& bytes = prefix.address.bytes;
    std::string result;
    if (prefix.address.family == WireGuardAddressFamily::Ipv4) {
        if (std::ranges::any_of(bytes.begin() + 4, bytes.end(), [](auto b) { return b != 0U; })) return {};
        const auto value = (std::uint32_t(bytes[0]) << 24U) | (std::uint32_t(bytes[1]) << 16U) |
            (std::uint32_t(bytes[2]) << 8U) | bytes[3];
        single.prefixes.push_back({value, prefix.prefixLength});
        for (std::size_t i = 0U; i < 4U; ++i) {
            if (i != 0U) result.push_back('.');
            result += std::to_string(bytes[i]);
        }
    } else if (prefix.address.family == WireGuardAddressFamily::Ipv6) {
        single.ipv6Prefixes.push_back({bytes, prefix.prefixLength});
        constexpr char digits[] = "0123456789abcdef";
        for (std::size_t i = 0U; i < 16U; i += 2U) {
            if (i != 0U) result.push_back(':');
            const auto value = (std::uint32_t(bytes[i]) << 8U) | bytes[i + 1U];
            bool significant = false;
            for (int shift = 12; shift >= 0; shift -= 4) {
                const auto nibble = (value >> shift) & 15U;
                if (nibble != 0U || significant || shift == 0) {
                    result.push_back(digits[nibble]); significant = true;
                }
            }
        }
    } else return {};
    // This rejects host bits, capture /1 halves, system-reserved overlap,
    // loopback/link-local/multicast, while preserving private and ULA sites.
    if (!isValidSplitTunnelPolicy(single)) return {};
    result.push_back('/');
    result += std::to_string(prefix.prefixLength);
    return result;
}
}

std::optional<std::string> encodeWindowsXrayRoutingSnapshot(
    const std::span<const WireGuardIpPrefix> prefixes) noexcept
{
    try {
        if (prefixes.size() > MaximumWindowsXrayRoutingPrefixes) return {};
        std::vector<std::string> entries;
        entries.reserve(prefixes.size());
        for (const auto& prefix : prefixes) {
            auto text = prefixText(prefix);
            if (!text) return {};
            entries.push_back(std::move(*text));
        }
        std::ranges::sort(entries);
        entries.erase(std::unique(entries.begin(), entries.end()), entries.end());
        std::string result = "{\"schema\":1,\"prefixes\":[";
        bool first = true;
        for (const auto& entry : entries) {
            if (!first) result.push_back(',');
            first = false;
            result.push_back('"'); result += entry; result.push_back('"');
        }
        result += "]}\n";
        if (result.size() > MaximumWindowsXrayRoutingSnapshotBytes) return {};
        return result;
    } catch (...) { return {}; }
}

bool publishWindowsXrayRoutingSnapshot(const std::span<const WireGuardIpPrefix> prefixes,
    const std::function<bool(std::string_view)>& writer) noexcept
{
    try {
        const auto encoded = encodeWindowsXrayRoutingSnapshot(prefixes);
        return encoded && writer && writer(*encoded);
    } catch (...) { return false; }
}

std::filesystem::path windowsXrayRoutingSnapshotPath(const std::filesystem::path& identityDirectory)
{
    return identityDirectory / L"inverse-sites" / L"xray-routing-v1.json";
}

#ifdef _WIN32
bool writeWindowsXrayRoutingSnapshot(const std::filesystem::path& identityDirectory,
    const std::span<const WireGuardIpPrefix> prefixes) noexcept
{
    return publishWindowsXrayRoutingSnapshot(prefixes, [&](const std::string_view text) {
        const auto path = windowsXrayRoutingSnapshotPath(identityDirectory);
        return ensureWindowsPrivateStateDirectory(path.parent_path()) &&
            writeWindowsSystemPrivateBlobAtomic(path, std::span<const std::uint8_t>(
                reinterpret_cast<const std::uint8_t*>(text.data()), text.size()));
    });
}
#endif

} // namespace devour::agent
