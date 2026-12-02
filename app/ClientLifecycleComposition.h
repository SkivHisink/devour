#pragma once

#include "agent/LocalAgentContract.h"
#include "app/ClientLifecycleController.h"
#include "profile/ProfileManifest.h"

#include <array>
#include <cstdint>
#include <filesystem>
#include <string>
#include <functional>
#include <memory>
#include <unordered_set>
#include <vector>

namespace devour::client_runtime { class RuntimeStorageOwnership; }

namespace devour::app {

// Converts only a manifest policy that has already crossed ManifestTrustService.
// Prototype/UI defaults do not participate in the configured runtime path.
[[nodiscard]] failover::FailoverPolicy connectionPolicyFromManifest(
    const profile::ManifestFailoverPolicy& manifestPolicy);

// Converts the privileged agent's internal protocol namespace into the
// public signed-catalog namespace. Unknown/internal-only codes are not exposed.
[[nodiscard]] std::unordered_set<std::string>
publicCatalogProtocolsFromAgent(
    const agent::LocalAgentCapabilities& capabilities);

// Returns an empty factory unless this build contains an explicitly enabled,
// validated HTTPS origin and pinned manifest-signing public key.
[[nodiscard]] ClientLifecycleRuntimeFactory
makeClientLifecycleRuntimeFactory();

#if defined(_WIN32) || defined(__ANDROID__)
struct KeyPoolControllerOptions;
[[nodiscard]] KeyPoolControllerOptions makeKeyPoolControllerOptions();
#endif

#ifdef _WIN32
class ClientAccounts;
class SplitTunnelSettings;

struct WindowsClientStorageRootStatus {
    std::filesystem::path rootDirectory;
    std::shared_ptr<void> held;
    std::uint32_t refusalReason{0};
    std::uint32_t nativeError{0};
};
// Shared by accounts, credential/pending stores and failover composition. The
// resolved KnownFolder and canonical parents stay held for this process; the
// path names the original stores even when Windows redirected LocalAppData.
// Empty rootDirectory carries bounded admission/native diagnostics, never a
// silent alternative empty store.
[[nodiscard]] WindowsClientStorageRootStatus windowsClientStorageRootStatus();

// As makeLocalAgentVpnAgentFactory(), handing the service the split-tunnel
// policy before every connect.
[[nodiscard]] LocalAgentVpnAgentFactory
makeLocalAgentVpnAgentFactory(std::shared_ptr<SplitTunnelSettings> splitTunnel);

// Shared production wrapper with an owned transport supplied by composition
// or an inert regression fixture. No connection starts during construction.
[[nodiscard]] std::unique_ptr<failover::IVpnAgent> makeLocalAgentVpnAgentForClient(
    agent::LocalAgentVpnProfileBinding profile, std::unique_ptr<agent::ILocalAgentClient> client,
    std::shared_ptr<SplitTunnelSettings> splitTunnel = {});

// The access keys activated on this device; empty when the build has no
// configured client lifecycle.
[[nodiscard]] std::shared_ptr<ClientAccounts> makeClientAccounts();
[[nodiscard]] std::shared_ptr<ClientAccounts> makeClientAccounts(
    std::shared_ptr<client_runtime::RuntimeStorageOwnership>);

// As above, composing each runtime from the active key's directory, so the
// next runtime after a switch belongs to the newly active key.
[[nodiscard]] ClientLifecycleRuntimeFactory
makeClientLifecycleRuntimeFactory(std::shared_ptr<ClientAccounts> accounts);
[[nodiscard]] ClientLifecycleRuntimeFactory makeClientLifecycleRuntimeFactory(
    std::shared_ptr<ClientAccounts>,std::shared_ptr<client_runtime::RuntimeStorageOwnership>);
[[nodiscard]] KeyPoolControllerOptions makeKeyPoolControllerOptions(
    std::shared_ptr<client_runtime::RuntimeStorageOwnership>);
[[nodiscard]] FailoverPersistenceRuntimeFactory makeFailoverPersistenceRuntimeFactory(
    std::shared_ptr<client_runtime::RuntimeStorageOwnership>);
#endif

// Returns an empty factory unless this platform has an explicitly pinned
// native local-agent composition.
[[nodiscard]] LocalAgentVpnAgentFactory
makeLocalAgentVpnAgentFactory();

#if defined(_WIN32) || (defined(__linux__) && !defined(__ANDROID__))
// Independent authenticated primary-session transport for an explicit Stop
// from a new process, without API bootstrap or a locally adopted tunnel.
[[nodiscard]] std::function<std::unique_ptr<agent::ILocalAgentClient>()>
makeSessionControlClientFactory();
#endif

#if defined(__linux__) && !defined(__ANDROID__)
class SplitTunnelSettings;

// The production Linux wrapper, with an owned transport supplied by either
// composition or an inert fixture. Construction performs no native action.
// With settings, every Connect carries their device routing rules policy.
[[nodiscard]] std::unique_ptr<failover::IVpnAgent> makeLocalAgentVpnAgentForClient(
    agent::LocalAgentVpnProfileBinding, std::unique_ptr<agent::ILocalAgentClient>,
    std::shared_ptr<SplitTunnelSettings> splitTunnel = {});

// As makeLocalAgentVpnAgentFactory(), handing the agent the device routing
// rules (ROADMAP 19) before every connect.
[[nodiscard]] LocalAgentVpnAgentFactory
makeLocalAgentVpnAgentFactory(std::shared_ptr<SplitTunnelSettings> splitTunnel);

// Own transport for the traffic journal reads (ROADMAP 18).
[[nodiscard]] std::function<std::unique_ptr<agent::ILocalAgentClient>()>
makeTrafficJournalClientFactory();
#endif

#ifdef _WIN32
[[nodiscard]] agent::LocalAgentCapabilities readApplicationRoutingCapabilities();

// Separate authenticated policy transport. Include is admitted even while the
// VPN is disconnected, so selected destinations are blocked before Start.
// Explicit Off also reconciles full-tunnel intent after settings loss. The
// caller must preserve enabled/pending intent and never infer it from Off.
[[nodiscard]] std::function<agent::LocalAgentResult(const agent::SplitTunnelPolicy&)>
makeSplitTunnelPolicyAdmission(std::shared_ptr<agent::ILocalAgentClient> client = {});

// A separate transport owner for LAN operations; never share the managed
// session client's mutable transport state with the GUI worker thread.
[[nodiscard]] std::function<std::unique_ptr<agent::ILocalAgentClient>()>
makeOpenVpnLanClientFactory();

// Own transport for the owner-only traffic journal reads (ROADMAP 18).
[[nodiscard]] std::function<std::unique_ptr<agent::ILocalAgentClient>()>
makeTrafficJournalClientFactory();

// Interface GUIDs, in Windows-native byte order, of every adapter the VPN
// service may own: the WireGuard slots, AmneziaWG, Hysteria2, Xray and both
// OpenVPN roles. None of them is ever "another VPN" or a network change.
[[nodiscard]] std::vector<std::array<std::uint8_t, 16>>
windowsOwnedAdapterGuids();
#endif

// Returns an empty factory unless this platform has all native lease, network
// scope, change-monitor, durable-state, and session-time primitives.
[[nodiscard]] FailoverPersistenceRuntimeFactory
makeFailoverPersistenceRuntimeFactory();

} // namespace devour::app
