#pragma once

#include "agent/LocalAgentContract.h"
#include "agent/OpenVpnLanProfile.h"

#include <string>
#include <string_view>
#include <vector>

namespace devour::agent {

inline constexpr std::size_t MaximumOpenVpnLanRoutesTextBytes = 4096U;
inline constexpr std::size_t MaximumOpenVpnLanServerNameBytes = 253U;
inline constexpr std::size_t MaximumOpenVpnLanRouteBytes = 49U;

// Explicitly user-owned inline configuration, transported only over the
// authenticated pinned local channel. It is not a server-signed profile.
struct OpenVpnLanConnectRequest {
    profile::SecretBytes profile;
    std::string routesText;
    std::string serverNameOverride;
};

struct OpenVpnLanStatus {
    LocalAgentError error{LocalAgentError::Unavailable};
    std::string errorCode;
    bool available{false};
    bool connected{false};
    bool cleanupRequired{false};
    bool protectionRetained{false};
    std::uint64_t interfaceLuid{0U};
    bool nativeAuthenticated{false};
    std::vector<std::string> routes;
    [[nodiscard]] bool operator==(const OpenVpnLanStatus&) const noexcept = default;
};

enum class OpenVpnLanOperation { Connect, Disconnect, ReleaseProtection };

[[nodiscard]] bool isValidOpenVpnLanConnectRequest(const OpenVpnLanConnectRequest&) noexcept;
[[nodiscard]] bool isValidOpenVpnLanStatus(const OpenVpnLanStatus&) noexcept;
[[nodiscard]] bool isSafeOpenVpnLanErrorCode(std::string_view) noexcept;
// Stable diagnostics ABI: 0 success, 1..15 LAN lifecycle, 100..128 parser,
// 65535 unknown. Existing numbers must never be reassigned. No hashing or
// dynamic error text is permitted at the diagnostics boundary.
inline constexpr std::uint16_t UnknownOpenVpnLanDiagnosticError = 65535U;
[[nodiscard]] std::uint16_t openVpnLanDiagnosticErrorCode(std::string_view) noexcept;
[[nodiscard]] bool isValidOpenVpnLanIdempotencyKey(OpenVpnLanOperation, std::string_view) noexcept;

class IOpenVpnLanSession {
public:
    [[nodiscard]] virtual OpenVpnLanStatus connect(OpenVpnLanConnectRequest, std::string idempotencyKey) = 0;
    [[nodiscard]] virtual OpenVpnLanStatus disconnect(std::string idempotencyKey) = 0;
    [[nodiscard]] virtual OpenVpnLanStatus status() = 0;
    [[nodiscard]] virtual OpenVpnLanStatus releaseProtection(std::string idempotencyKey) = 0;
    [[nodiscard]] virtual bool acknowledge(std::string_view) noexcept { return true; }
    // Abandon affects only this session's matching unacknowledged connect.
    // It must never disconnect/recover the primary VPN or release protection.
    virtual void abandon(std::string_view) noexcept {}
    virtual ~IOpenVpnLanSession() = default;
};

} // namespace devour::agent
