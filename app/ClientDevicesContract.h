#pragma once

#include "client/SignedPolicy.h"

#include <QString>

#include <chrono>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace devour::app {

enum class ClientDeviceKind { Devour, SubscriptionObservation };
enum class ClientDeviceState { Active, Revoked, Observed };
enum class ClientDeviceOperationState { Accepted, Completed };

struct ClientDeviceTraffic {
    std::uint64_t used{0U};
    std::optional<std::uint64_t> total;
};

struct ClientDeviceRow {
    std::string id;
    ClientDeviceKind kind{ClientDeviceKind::Devour};
    std::string name;
    std::string platform;
    std::optional<std::string> appVersion;
    std::optional<std::string> osVersion;
    std::optional<std::chrono::system_clock::time_point> lastApiSeenAt;
    std::optional<std::chrono::system_clock::time_point> lastConnectedAt;
    std::optional<ClientDeviceTraffic> traffic;
    bool canRename{false};
    bool canRevoke{false};
    ClientDeviceState state{ClientDeviceState::Active};
};

struct ClientDevicesSnapshot {
    std::string audience;
    std::uint64_t version{0U};
    std::chrono::system_clock::time_point issuedAt;
    std::chrono::system_clock::time_point expiresAt;
    std::chrono::system_clock::time_point asOf;
    std::uint32_t deviceLimit{0U};
    std::vector<ClientDeviceRow> devices;

    [[nodiscard]] bool freshAt(std::chrono::system_clock::time_point now,
        std::chrono::seconds maximumAge = std::chrono::seconds(60)) const noexcept;
};

struct ClientDeviceOperation {
    std::string audience;
    std::uint64_t version{0U};
    std::chrono::system_clock::time_point issuedAt;
    std::chrono::system_clock::time_point expiresAt;
    std::string operationId;
    std::string deviceId;
    ClientDeviceOperationState state{ClientDeviceOperationState::Accepted};
};

struct ClientDeviceRenameBinding {
    std::string deviceId;
    std::string name;
};

struct ClientDevicesAcceptance {
    std::optional<ClientDevicesSnapshot> snapshot;
    client::SignedPolicyError error{client::SignedPolicyError::None};
    [[nodiscard]] bool accepted() const noexcept;
    [[nodiscard]] bool authenticated() const noexcept;
};

struct ClientDeviceOperationAcceptance {
    std::optional<ClientDeviceOperation> operation;
    client::SignedPolicyError error{client::SignedPolicyError::None};
    [[nodiscard]] bool accepted() const noexcept;
};

[[nodiscard]] bool canonicalClientDeviceId(std::string_view value) noexcept;
// Qt's Unicode normalization is confined to the desktop application layer.
// No hostname or OS identity is collected; labels are explicit user input.
[[nodiscard]] std::optional<std::string> normalizeClientDeviceName(const QString& value);
[[nodiscard]] std::optional<std::string> normalizeClientDeviceName(std::string_view utf8);
[[nodiscard]] std::optional<std::string> canonicalClientDeviceRenameBody(std::string_view name);

[[nodiscard]] ClientDevicesAcceptance acceptClientDevices(std::string_view document,
    client::SignedPolicyTrustService& trust, std::string_view actorDeviceId,
    client::SignedEnvelopeMode mode = client::SignedEnvelopeMode::FreshOnly,
    const std::optional<ClientDeviceRenameBinding>& rename = std::nullopt);
[[nodiscard]] ClientDeviceOperationAcceptance acceptClientDeviceOperation(std::string_view document,
    client::SignedPolicyTrustService& trust, std::string_view actorDeviceId,
    std::string_view targetDeviceId, std::string_view expectedOperationId = {});

} // namespace devour::app
