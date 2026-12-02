#pragma once

#include "agent/linux/LinuxAgentIpcContract.h"

#include <algorithm>

namespace devour::agent {

inline constexpr std::size_t MaximumLinuxNetworkRestoreReplyBytes = 64U * 1024U;

[[nodiscard]] inline bool isLinuxRestoreNameCharacter(const char character) noexcept
{
    return (character >= 'a' && character <= 'z') || (character >= 'A' && character <= 'Z') ||
        (character >= '0' && character <= '9') || character == ':' || character == '/' ||
        character == '.' || character == '_' || character == '-';
}

[[nodiscard]] inline std::string encodeLinuxNetworkRestoreReply(const LinuxNetworkRestoreResult& result)
{
    switch (result.status) {
    case LinuxNetworkRestoreStatus::Restored: return "ok";
    case LinuxNetworkRestoreStatus::Denied: return "denied";
    case LinuxNetworkRestoreStatus::Unavailable: return "unavailable";
    case LinuxNetworkRestoreStatus::Incomplete: break;
    }

    std::string response = "incomplete";
    std::size_t omitted = 0;
    constexpr std::size_t omissionCountSpace = 64;
    constexpr std::string_view hex = "0123456789ABCDEF";
    for (const auto& name : result.remaining) {
        const auto start = response.size();
        response.push_back('\n');
        // Names originating in the kernel may contain terminal controls or
        // our newline delimiter. Render those bytes as printable escapes.
        for (const unsigned char character : name) {
            if (isLinuxRestoreNameCharacter(static_cast<char>(character))) {
                response.push_back(static_cast<char>(character));
            } else {
                response.push_back('%');
                response.push_back(hex[character >> 4U]);
                response.push_back(hex[character & 15U]);
            }
            if (response.size() > MaximumLinuxNetworkRestoreReplyBytes - omissionCountSpace) break;
        }
        if (name.empty() || response.size() > MaximumLinuxNetworkRestoreReplyBytes - omissionCountSpace) {
            response.resize(start);
            ++omitted;
        }
    }
    if (omitted != 0U) response += "\nresiduals:omitted:" + std::to_string(omitted);
    return response;
}

[[nodiscard]] inline LinuxNetworkRestoreResult decodeLinuxNetworkRestoreReply(std::string_view payload)
{
    if (payload.size() > MaximumLinuxNetworkRestoreReplyBytes) return {};
    if (payload == "ok") return {.status = LinuxNetworkRestoreStatus::Restored};
    if (payload == "denied") return {.status = LinuxNetworkRestoreStatus::Denied};
    constexpr std::string_view incomplete = "incomplete\n";
    if (!payload.starts_with(incomplete)) return {};
    payload.remove_prefix(incomplete.size());
    LinuxNetworkRestoreResult result{.status = LinuxNetworkRestoreStatus::Incomplete};
    while (!payload.empty()) {
        const auto end = payload.find('\n');
        const auto token = payload.substr(0U, end);
        if (token.empty() || !std::ranges::all_of(token, [](const char character) {
                return character == '%' || isLinuxRestoreNameCharacter(character);
            })) return {};
        result.remaining.emplace_back(token);
        if (end == std::string_view::npos) break;
        payload.remove_prefix(end + 1U);
    }
    if (result.remaining.empty()) return {};
    return result;
}

} // namespace devour::agent
