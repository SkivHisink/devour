#pragma once
#ifdef _WIN32
#include "agent/windows/WindowsWireGuardIpHelperApi.h"
#include <filesystem>
#include <functional>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace devour::agent {
enum class WindowsForeignVpnTransportProof : std::uint8_t {
    Unverified, WireGuardPeer, OpenVpnEstablishedTcp, RasIkeV2, RasSstp,
    // No remote peer is asserted. Only valid after a complete LAN-only route
    // proof, for a pinned protected OpenVPN image and its observed UDP port.
    LanOnlyOpenVpnUdp,
    // A valid OpenVPN Inc. signer on a writable image chain: exact observed
    // remote tuple only, never a local-port-only exception.
    SignedOpenVpnEndpoint,
    // The exact signed OpenVPN socket is carried by an actual Devour payload
    // interface. This is positive transport evidence, not a physical permit.
    OwnedTunnelOpenVpnEndpoint,
    // Live pinned OpenVPN with complete owner tables and no server socket.
    // LAN-only Apps inventory only; carries image identity, never a permit.
    ReconnectingOpenVpn,
};
struct WindowsForeignVpnOuterTransport {
    std::uint64_t underlayLuid{};
    WireGuardEndpoint endpoint;
    std::uint8_t ipProtocol{};
    WindowsForeignVpnTransportProof proof{WindowsForeignVpnTransportProof::Unverified};
    std::filesystem::path executablePath;
    std::uint16_t localPort{};
    [[nodiscard]] bool operator==(const WindowsForeignVpnOuterTransport&) const = default;
};
enum class WindowsOpenVpnImageProof : std::uint8_t { Untrusted, Protected, SignedEndpointPinned };
[[nodiscard]] WindowsOpenVpnImageProof selectWindowsOpenVpnImageProof(
    bool validAuthenticode, std::wstring_view signer, bool protectedChain) noexcept;
struct WindowsOpenVpnImageProofSource {
    std::function<bool(const std::filesystem::path&, std::vector<std::shared_ptr<void>>&)> pinPath;
    // A value is returned only after successful Authenticode validation.
    std::function<std::optional<std::wstring>(const std::filesystem::path&)> verifiedSigner;
    std::function<bool(const std::filesystem::path&)> protectedImageChain;
};
// Production orchestration with injectable OS boundaries: validate path,
// pin identity, validate signer, then classify the optional ACL-chain proof.
[[nodiscard]] WindowsOpenVpnImageProof proveWindowsOpenVpnImage(
    const std::filesystem::path& executable, const WindowsOpenVpnImageProofSource& source,
    std::vector<std::shared_ptr<void>>& heldFiles) noexcept;
// Read-only, cache-only signature retrieval. Reject reparse components and
// hold the executable/ancestors against replacement through WFP publication.
[[nodiscard]] WindowsOpenVpnImageProof pinWindowsOpenVpnImage(
    const std::filesystem::path& executable, std::vector<std::shared_ptr<void>>& heldFiles) noexcept;
struct WindowsForeignVpnRememberedEndpoint {
    std::uint64_t interfaceLuid{};
    std::array<std::uint8_t, 16U> interfaceGuid{};
    WindowsForeignVpnOuterTransport transport;
    [[nodiscard]] bool operator==(const WindowsForeignVpnRememberedEndpoint&) const = default;
};
inline constexpr std::size_t MaximumWindowsRememberedOpenVpnEndpointsPerAdapter = 32U;
// Record only independently observed signed physical tuples. Endpoint rotation
// retires the oldest observation rather than permanently exhausting a service
// lifetime cache; exact current adapter identity remains part of every entry.
[[nodiscard]] bool rememberWindowsOpenVpnEndpoint(std::vector<WindowsForeignVpnRememberedEndpoint>& remembered,
    const MIB_IF_ROW2& vpn, const WindowsForeignVpnOuterTransport& observed) noexcept;
// Detailed observations are opt-in (the standalone diagnostic probe). Runtime
// refusals carry the numeric proofStep/proofStatus in the inventory detail.
struct WindowsForeignVpnProofObservation {
    std::uint32_t step{}, status{}, processId{}, parentProcessId{};
    std::uint64_t interfaceLuid{};
    bool accepted{};
    std::filesystem::path path;
    std::wstring signer, description;
    std::optional<WireGuardIpAddress> localAddress;
    WireGuardEndpoint remote;
    std::uint16_t localPort{};
    std::uint8_t ipProtocol{};
};
using WindowsForeignVpnProofObserver = std::function<void(const WindowsForeignVpnProofObservation&)>;
[[nodiscard]] std::vector<WindowsForeignVpnOuterTransport> projectWindowsRememberedOpenVpnEndpoints(
    std::span<const WindowsForeignVpnRememberedEndpoint> remembered, const MIB_IF_ROW2& vpn,
    std::span<const std::uint64_t> underlayLuids,
    const std::function<bool(const WindowsForeignVpnOuterTransport&)>& revalidate) noexcept;
struct WindowsForeignVpnTransportConfiguration {
    // Optional reviewed wg.exe pin. Otherwise require an Authenticode-verified
    // WireGuard LLC executable in the exact protected canonical installation.
    std::string wireGuardToolExpectedSha256;
    std::uint32_t queryBudgetMs{1000U};
    std::uint32_t maximumHandshakeAgeSeconds{180U};
    bool allowLanOnlyOpenVpnSockets{false};
    std::uint32_t reconnectWaitBudgetMs{8000U};
    std::function<bool()> reconnectCancelled;
    // Borrowed bounded in-process observations, retained through Stop/Off.
    // Reuse grants no authority until exact GUID/LUID, image and current
    // admitted physical route are independently revalidated.
    std::vector<WindowsForeignVpnRememberedEndpoint>* rememberedOpenVpnEndpoints{};
    // Exact active Devour payloads only; reserve/foreign interfaces are absent.
    std::vector<std::uint64_t> ownedTunnelLuids;
    WindowsForeignVpnProofObserver observer;
    // Diagnostic tool only: inspect remaining process candidates after a
    // refusal, but still return that refusal instead of any partial permits.
    bool diagnosticContinueCandidates{false};
};
using WindowsForeignVpnTransportSource = std::function<
    std::optional<std::vector<WindowsForeignVpnOuterTransport>>(
        const MIB_IF_ROW2&, std::span<const std::uint64_t>)>;

// Read-only observations only. Empty/unknown evidence is not a transport permit.
// No configuration/credentials, foreign adapter create/set/down or UDP guesses.
[[nodiscard]] std::optional<std::vector<WindowsForeignVpnOuterTransport>>
readWindowsForeignVpnTransports(const MIB_IF_ROW2& vpn,
    std::span<const std::uint64_t> underlayLuids,
    const WindowsForeignVpnTransportConfiguration& configuration = {}) noexcept;

// These pure projections are shared with native-shaped regression fixtures.
[[nodiscard]] std::optional<std::vector<WireGuardEndpoint>>
parseWindowsWireGuardEndpointTelemetry(std::string_view endpoints,
    std::string_view handshakes, std::uint64_t nowUnixSeconds,
    std::uint32_t maximumHandshakeAgeSeconds) noexcept;
using WindowsForeignVpnUnderlayResolver = std::function<std::optional<std::uint64_t>(
    const WireGuardEndpoint&, const std::optional<WireGuardIpAddress>& localAddress)>;
enum class WindowsForeignVpnSocketBindingKind : std::uint8_t { Physical, OwnedTunnel, Transient, Foreign };
struct WindowsForeignVpnSocketBinding {
    WindowsForeignVpnSocketBindingKind kind{WindowsForeignVpnSocketBindingKind::Foreign};
    std::uint64_t interfaceLuid{};
};
// No endpoint is invented: callers must independently prove the live process,
// pinned image and complete TCP/UDP observations before supplying these flags.
[[nodiscard]] std::optional<WindowsForeignVpnOuterTransport> makeWindowsOpenVpnReconnectEvidence(
    const std::filesystem::path& executable, WindowsOpenVpnImageProof imageProof,
    bool liveProcess, bool completeTcpTables, bool completeUdpTables,
    bool serverSocketObserved, bool ownerUdpSocket) noexcept;
using WindowsForeignVpnSocketBindingSource = std::function<std::optional<WindowsForeignVpnSocketBinding>(const WireGuardIpAddress&)>;
[[nodiscard]] std::optional<WindowsForeignVpnSocketBinding> projectWindowsForeignVpnSocketBinding(
    const WireGuardIpAddress& localAddress, std::span<const MIB_UNICASTIPADDRESS_ROW> assigned,
    std::span<const std::uint64_t> underlayLuids, std::span<const std::uint64_t> ownedTunnelLuids) noexcept;
// LAN-only projection distinguishes a nested socket (no physical exception),
// vanished source (only an independently learned endpoint can authorize the
// inventory), and a source assigned to another foreign interface (refusal).
// Empty is a successful observation with no current permit; nullopt is unsafe.
[[nodiscard]] std::optional<std::vector<WindowsForeignVpnOuterTransport>>
projectWindowsLanOnlyOpenVpnTcp(
    const std::optional<std::vector<MIB_TCPROW_OWNER_PID>>& ipv4,
    const std::optional<std::vector<MIB_TCP6ROW_OWNER_PID>>& ipv6,
    std::uint32_t processId, const std::filesystem::path& verifiedExecutable,
    std::span<const std::uint64_t> underlayLuids, std::span<const std::uint64_t> ownedTunnelLuids,
    const WindowsForeignVpnUnderlayResolver& resolve, const WindowsForeignVpnSocketBindingSource& binding,
    WindowsOpenVpnImageProof imageProof, bool* serverSocketObserved = nullptr) noexcept;
// A live owner socket's physical local address is stronger evidence than the
// current global route, which may already point through Devour's tunnel.
[[nodiscard]] std::optional<std::uint64_t> resolveWindowsForeignVpnSocketUnderlay(
    const WireGuardEndpoint&, const std::optional<WireGuardIpAddress>& localAddress,
    std::span<const std::uint64_t> allowed,
    const std::function<bool(std::uint64_t, const WireGuardIpAddress&)>& ownsAddress,
    const std::function<bool(std::uint64_t, const WireGuardEndpoint&, const std::optional<WireGuardIpAddress>&)>& hasRoute,
    const std::function<std::optional<std::uint64_t>()>& globalRoute) noexcept;
[[nodiscard]] std::optional<std::vector<WindowsForeignVpnOuterTransport>>
projectWindowsOpenVpnEstablishedTcp(std::span<const MIB_TCPROW_OWNER_PID> ipv4,
    std::span<const MIB_TCP6ROW_OWNER_PID> ipv6, std::uint32_t processId,
    const std::filesystem::path& verifiedExecutable,
    std::span<const std::uint64_t> underlayLuids,
    const WindowsForeignVpnUnderlayResolver& resolve,
    WindowsOpenVpnImageProof imageProof = WindowsOpenVpnImageProof::Protected) noexcept;

// An unavailable socket table in one family cannot invalidate a positively
// observed exact transport in the other family. Missing tables add no rows.
[[nodiscard]] std::optional<std::vector<WindowsForeignVpnOuterTransport>>
projectWindowsOpenVpnAvailableTcpTables(
    const std::optional<std::vector<MIB_TCPROW_OWNER_PID>>& ipv4,
    const std::optional<std::vector<MIB_TCP6ROW_OWNER_PID>>& ipv6,
    std::uint32_t processId, const std::filesystem::path& verifiedExecutable,
    std::span<const std::uint64_t> underlayLuids, const WindowsForeignVpnUnderlayResolver& resolve,
    WindowsOpenVpnImageProof imageProof = WindowsOpenVpnImageProof::Protected) noexcept;

[[nodiscard]] std::optional<std::vector<WindowsForeignVpnOuterTransport>>
projectWindowsLanOnlyOpenVpnUdp(std::span<const MIB_UDPROW_OWNER_PID> ipv4,
    std::span<const MIB_UDP6ROW_OWNER_PID> ipv6, std::uint32_t processId,
    const std::filesystem::path& verifiedExecutable,
    std::span<const std::uint64_t> underlayLuids,
    const std::function<bool(std::uint64_t, const WireGuardIpAddress&)>& localAddressOnUnderlay = {}) noexcept;

[[nodiscard]] std::optional<std::vector<WindowsForeignVpnOuterTransport>>
projectWindowsLanOnlyOpenVpnAvailableUdpTables(
    const std::optional<std::vector<MIB_UDPROW_OWNER_PID>>& ipv4,
    const std::optional<std::vector<MIB_UDP6ROW_OWNER_PID>>& ipv6,
    std::uint32_t processId, const std::filesystem::path& verifiedExecutable,
    std::span<const std::uint64_t> underlayLuids,
    const std::function<bool(std::uint64_t, const WireGuardIpAddress&)>& localAddressOnUnderlay = {}) noexcept;

// Fixed secret-free wg commands only, never showconf/dump/private-key/all.
// Caller must pin/trust the executable first. Exposed for an inert compiled
// CLI fixture that exercises the same bounded windowless stdout boundary.
[[nodiscard]] std::optional<std::vector<WireGuardEndpoint>>
queryWindowsWireGuardEndpointTelemetry(const std::filesystem::path& verifiedExecutable,
    std::wstring_view actualAdapterName, std::uint32_t budgetMs,
    std::uint64_t nowUnixSeconds, std::uint32_t maximumHandshakeAgeSeconds) noexcept;
} // namespace devour::agent
#endif
