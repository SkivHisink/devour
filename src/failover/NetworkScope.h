#pragma once

#include <array>
#include <cstdint>
#include <functional>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace devour::failover {

using NetworkGuid = std::array<std::uint8_t, 16>;

constexpr std::size_t MaximumObservedNetworks = 16U;
constexpr std::size_t MaximumObservedConnectionsPerNetwork = 32U;

struct ObservedNetwork {
    NetworkGuid networkId{};
    std::vector<NetworkGuid> adapterIds;
    bool connected{false};
    bool ipv4Internet{false};
    bool ipv6Internet{false};
};

enum class NetworkSnapshotStatus {
    Available,
    Unavailable,
    Failure,
};

struct NetworkSnapshot {
    NetworkSnapshotStatus status{NetworkSnapshotStatus::Failure};
    std::vector<ObservedNetwork> networks;
};

class INetworkSnapshotSource {
public:
    [[nodiscard]] virtual NetworkSnapshot snapshot() = 0;
    [[nodiscard]] virtual NetworkSnapshot underlaySnapshot(std::span<const NetworkGuid>)
    { return snapshot(); }
    [[nodiscard]] virtual NetworkSnapshot snapshotForEndpoint(
        std::string_view, std::span<const NetworkGuid> excluded)
    { return underlaySnapshot(excluded); }
    virtual ~INetworkSnapshotSource() = default;
};

enum class NetworkScopeStatus {
    Available,
    Unavailable,
    Failure,
};

struct NetworkScopeResult {
    NetworkScopeStatus status{NetworkScopeStatus::Failure};
    std::string scopeId;
};

class INetworkScopeProvider {
public:
    [[nodiscard]] virtual NetworkScopeResult currentScope() = 0;
    [[nodiscard]] virtual NetworkScopeResult currentScopeForEndpoint(std::string_view)
    { return currentScope(); }
    virtual ~INetworkScopeProvider() = default;
};

class NetworkScopeProvider final : public INetworkScopeProvider {
public:
    // Every adapter this agent may own is excluded, not just the first. A
    // second tunnel adapter counted as an eligible network would make the
    // scope id follow our own tunnels instead of the underlay.
    NetworkScopeProvider(
        std::unique_ptr<INetworkSnapshotSource> source,
        std::vector<NetworkGuid> excludedAdapterIds);

    // As above, asking for the excluded set on every evaluation: adapters the
    // agent may own can be installed while the app runs (the OpenVPN
    // component), and one missing from a list captured at start-up would
    // read as an underlay change the moment it comes up. An empty or invalid
    // answer is a failure, never "nothing to exclude".
    using ExcludedAdapterIdsSource = std::function<std::vector<NetworkGuid>()>;
    NetworkScopeProvider(
        std::unique_ptr<INetworkSnapshotSource> source,
        ExcludedAdapterIdsSource excludedAdapterIds);

    [[nodiscard]] NetworkScopeResult currentScope() override;
    [[nodiscard]] NetworkScopeResult currentScopeForEndpoint(std::string_view numericAddress) override;

private:
    [[nodiscard]] NetworkScopeResult scopeFor(std::string_view numericAddress);
    std::unique_ptr<INetworkSnapshotSource> source_;
    ExcludedAdapterIdsSource excludedAdapterIds_;
};

struct NetworkChangeEvents {
    bool networkChanged{false};
    bool suspended{false};
    bool resumed{false};

    [[nodiscard]] bool any() const noexcept
    {
        return networkChanged || suspended || resumed;
    }
};

class INetworkChangeMonitor {
public:
    // Native notifications can wake a dormant controller without a polling
    // timer. The callback only signals pending events; consumeEvents remains
    // the authoritative observation. Implementations without notifications
    // retain the caller's bounded fallback poll.
    virtual void setEventCallback(std::function<void()> callback)
    { static_cast<void>(callback); }
    [[nodiscard]] virtual bool healthy() const noexcept = 0;
    [[nodiscard]] virtual NetworkChangeEvents
    consumeEvents() noexcept = 0;
    virtual ~INetworkChangeMonitor() = default;
};

[[nodiscard]] bool isValidNetworkGuid(
    const NetworkGuid& guid) noexcept;

[[nodiscard]] std::optional<NetworkGuid>
parseCanonicalNetworkGuid(std::string_view value) noexcept;

} // namespace devour::failover
