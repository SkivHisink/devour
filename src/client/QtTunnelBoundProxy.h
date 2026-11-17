#pragma once

#include "agent/LocalAgentContract.h"

#include <QNetworkProxy>
#include <QUrl>
#include <QHostAddress>

#include <functional>
#include <chrono>
#include <memory>
#include <optional>

namespace devour::client {

namespace detail {
[[nodiscard]] bool hasBoundResponseFraming(int status,
    const QList<QPair<QByteArray, QByteArray>>& headers);
}

// One origin, one authenticated client, one request lifetime. This is only a
// byte transport: Qt retains ownership of TLS verification and HTTP parsing.
// Private to QtNetworkClientApi: its reply buffer must cover the full accepted
// response cap and be drained promptly. Qt 6.11's SOCKS engine does not support
// smaller downstream reply buffers reliably; this is not a general Qt proxy.
class QtTunnelBoundProxy final {
public:
    QtTunnelBoundProxy(const agent::LocalAgentTunnelRoute& route,
        const QUrl& origin, bool allowLoopbackForTests = false,
        quint16 dnsPortForTests = 53,
        std::optional<std::chrono::steady_clock::time_point> absoluteDeadline = std::nullopt);
    // Update transport: direct is explicit, never inferred from a failed route.
    // The validator examines every DNS answer before an address is connected;
    // Qt still verifies TLS against the original signed origin through SOCKS.
    QtTunnelBoundProxy(std::optional<agent::LocalAgentTunnelRoute> capturedRoute,
        const QUrl& origin, std::function<bool(const QHostAddress&)> targetValidator,
        std::optional<std::chrono::steady_clock::time_point> absoluteDeadline = std::nullopt);
    ~QtTunnelBoundProxy();
    QtTunnelBoundProxy(const QtTunnelBoundProxy&) = delete;
    QtTunnelBoundProxy& operator=(const QtTunnelBoundProxy&) = delete;

    [[nodiscard]] bool ready() const noexcept;
    [[nodiscard]] QNetworkProxy proxy() const;

private:
    class Impl;
    std::unique_ptr<Impl> impl_;
};

} // namespace devour::client
