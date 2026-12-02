#pragma once

#include <algorithm>
#include <optional>
#include <string>
#include <string_view>

namespace devour::agent {

inline constexpr std::string_view LinuxTunnelLinkAliasPrefix = "devour:link:v1:";
inline constexpr std::size_t LinuxTunnelLinkNonceLength = 32U;

[[nodiscard]] inline std::string_view expectedLinuxTunnelLinkKind(std::string_view name) noexcept
{
    if (name == "rbaw0" || name == "rbxr0" || name == "rbov0" || name == "DevourHy2") return "tun";
    if (!name.starts_with("rbwg")) return {};
    name.remove_prefix(4U);
    if (name.empty() || name.size() > 2U || (name.size() == 2U && name.front() == '0')) return {};
    return std::ranges::all_of(name, [](const char digit) { return digit >= '0' && digit <= '9'; })
        ? "wireguard" : "";
}

struct LinuxOwnedLink {
    std::string name;
    std::string kind;
    std::string alias;
    unsigned int index{0U};

    [[nodiscard]] bool operator==(const LinuxOwnedLink&) const noexcept = default;

    [[nodiscard]] bool owned() const noexcept
    {
        const auto expected = expectedLinuxTunnelLinkKind(name);
        std::string_view marker(alias);
        if (index == 0U || expected.empty() || kind != expected || !marker.starts_with(LinuxTunnelLinkAliasPrefix))
            return false;
        marker.remove_prefix(LinuxTunnelLinkAliasPrefix.size());
        if (!marker.starts_with(name)) return false;
        marker.remove_prefix(name.size());
        if (marker.size() != 1U + LinuxTunnelLinkNonceLength || marker.front() != ':') return false;
        marker.remove_prefix(1U);
        return std::ranges::all_of(marker, [](const char digit) {
            return (digit >= '0' && digit <= '9') || (digit >= 'a' && digit <= 'f');
        });
    }
};

// Netlink has no compare-and-delete by alias. A fresh index lookup verifies the
// exact creation marker, then only that index is sent to RTM_DELLINK.
[[nodiscard]] inline bool legacyLinuxTunnelShape(const LinuxOwnedLink& link) noexcept
{
    return link.index != 0U && link.alias.empty() && !link.kind.empty() &&
        link.kind == expectedLinuxTunnelLinkKind(link.name);
}

template <typename Observe, typename Remove>
[[nodiscard]] bool deleteObservedLinuxTunnelLink(
    const LinuxOwnedLink& observed, Observe observe, Remove remove, const bool legacyBound = false)
{
    if (!observed.owned() && !(legacyBound && legacyLinuxTunnelShape(observed))) return false;
    const std::optional<LinuxOwnedLink> current = observe(observed.index);
    return current && *current == observed && remove(observed.index);
}

} // namespace devour::agent
