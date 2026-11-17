#pragma once
#include "control/RuntimeIdentity.h"
#include <optional>
#include <span>
#include <vector>
namespace devour::control {
// This codec conveys no trust. Only the native protected-file reader can make
// these pins authoritative. A receipt supplied by a frontend is never accepted.
struct WindowsFrontendReceipt {
    RuntimePeerRole role{RuntimePeerRole::Frontend};
    std::string installedImagePath, imageSha256, imageVersion;
    // Omitted binding encodes the exact historical RBF1 default.
    std::uint64_t trustEpoch{};
    std::string trustedServiceSha256;
    bool operator==(const WindowsFrontendReceipt&) const = default;
};
inline constexpr std::size_t WindowsFrontendReceiptMaximumBytes=8192U;
[[nodiscard]] std::vector<std::uint8_t> encodeWindowsFrontendReceipt(const WindowsFrontendReceipt&);
[[nodiscard]] std::optional<WindowsFrontendReceipt> decodeWindowsFrontendReceipt(std::span<const std::uint8_t>);
[[nodiscard]] bool runtimeImageMatchesReceipt(const RuntimeIdentity&,const WindowsFrontendReceipt&) noexcept;
[[nodiscard]] bool windowsFrontendReceiptTrustMatches(const WindowsFrontendReceipt&,std::uint64_t,
    std::string_view serviceSha256) noexcept;
}
