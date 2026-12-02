#pragma once

#ifdef _WIN32

#include "agent/windows/WindowsConnectionDiagnosticNativeApi.h"

#include <cstddef>
#include <span>
#include <string_view>

namespace devour::agent {

// Native-private injected seams. These values never leave the agent's native
// executor and cannot be encoded into diagnostic IPC or upload evidence.
enum class WindowsDiagnosticIoStatus : std::uint8_t {
    Complete, WouldBlock, Closed, Failed, Unsupported,
};

enum class WindowsDiagnosticTlsStatus : std::uint8_t {
    Complete, Continue, NeedInput, Closed, Failed, Unsupported,
};

struct WindowsDiagnosticIoTransfer {
    WindowsDiagnosticIoStatus status{WindowsDiagnosticIoStatus::Failed};
    std::size_t bytes{0};
    std::uint32_t receivedInterfaceIndex{0};
    std::string receivedLocalAddress;
    std::string senderAddress;
    std::uint16_t senderPort{0};
    bool truncated{false};
};

struct WindowsDiagnosticTlsTransfer {
    WindowsDiagnosticTlsStatus status{WindowsDiagnosticTlsStatus::Failed};
    std::size_t consumed{0};
    std::uint32_t systemError{0U};
};

class IWindowsDiagnosticSocket {
public:
    virtual bool setInterface(std::uint32_t index) noexcept = 0;
    virtual bool bindSource(const std::string& numericSource) noexcept = 0;
    virtual bool boundInterfaceIs(std::uint32_t index) noexcept = 0;
    virtual bool localAddressIs(const std::string& numericSource) noexcept = 0;
    virtual WindowsDiagnosticIoStatus connectNumeric(
        const std::string& numericTarget, std::uint16_t port) noexcept = 0;
    virtual bool peerIs(const std::string& numericTarget, std::uint16_t port) noexcept = 0;
    virtual WindowsDiagnosticIoTransfer send(std::span<const std::uint8_t>) noexcept = 0;
    virtual WindowsDiagnosticIoTransfer receive(std::span<std::uint8_t>) noexcept = 0;
    virtual WindowsDiagnosticIoStatus wait(
        bool forWrite, const WindowsDiagnosticBudget&) noexcept = 0;
    virtual bool connectionComplete() noexcept = 0;
    // Called only by the executor owner; stop callbacks never call this.
    virtual void close() noexcept = 0;
    virtual ~IWindowsDiagnosticSocket() = default;
};

class IWindowsDiagnosticTlsContext {
public:
    virtual WindowsDiagnosticTlsTransfer handshake(
        std::span<const std::uint8_t> input,
        std::vector<std::uint8_t>& output) noexcept = 0;
    // Mandatory full local-machine CA/EKU/time/hostname/cache-only revocation
    // validation. No HTTP bytes may be encrypted before true is returned.
    virtual bool validatePeer(
        const WindowsDiagnosticApprovedEndpoint&) noexcept = 0;
    virtual bool peerIntercepted() noexcept { return false; }
    virtual bool encrypt(std::span<const std::uint8_t>,
        std::vector<std::uint8_t>& output) noexcept = 0;
    virtual WindowsDiagnosticTlsTransfer decrypt(
        std::span<const std::uint8_t>,
        std::vector<std::uint8_t>& plaintext) noexcept = 0;
    virtual ~IWindowsDiagnosticTlsContext() = default;
};

// The same fail-closed certificate orchestration is used by production
// CryptoAPI and inert unit backends. Flags are native-private numeric values;
// tests inspect actual WinCrypt flags without invoking certificate APIs.
class IWindowsDiagnosticCertificateValidationApi {
public:
    virtual bool leafTimeValid() noexcept = 0;
    virtual bool buildChain(std::uint32_t flags, std::string_view serverAuthOid) noexcept = 0;
    virtual std::uint32_t chainTrustErrors() noexcept = 0;
    virtual bool verifySsl(std::string_view hostname, std::uint32_t authType,
        std::uint32_t policyFlags, std::uint32_t ignoreFlags,
        std::uint32_t& policyError) noexcept = 0;
    virtual std::optional<std::array<std::uint8_t,32>> spkiSha256() noexcept = 0;
    // Optional probe-only certificate trust anchor. Existing diagnostic backends
    // keep the default unsupported result and their original CA policy.
    virtual std::optional<std::array<std::uint8_t,32>> leafSha256() noexcept { return {}; }
    virtual bool serverAuthUsageValid() noexcept { return false; }
    // Only defined when the local-machine chain has a trusted root and the
    // public root store could be read.
    virtual std::optional<bool> chainsToPublicRoot() noexcept { return {}; }
    virtual ~IWindowsDiagnosticCertificateValidationApi() = default;
};

[[nodiscard]] bool windowsDiagnosticValidateServerCertificate(
    IWindowsDiagnosticCertificateValidationApi&,
    const WindowsDiagnosticApprovedEndpoint&) noexcept;

// Health probes may accept unavailable cached revocation information. Every
// other chain, hostname, time, EKU and optional pin check remains mandatory;
// cached evidence of actual revocation still rejects the certificate.
[[nodiscard]] bool windowsTunnelProbeValidateServerCertificate(
    IWindowsDiagnosticCertificateValidationApi&,
    const WindowsDiagnosticApprovedEndpoint&) noexcept;

enum class WindowsStandbyTlsPeer { Rejected, Public, Intercepted };
[[nodiscard]] WindowsStandbyTlsPeer classifyWindowsStandbyTlsPeer(
    IWindowsDiagnosticCertificateValidationApi&,
    const WindowsDiagnosticApprovedEndpoint&) noexcept;

// Probe-only factory. Diagnostic contexts keep their strict default policy.
[[nodiscard]] std::unique_ptr<IWindowsDiagnosticTlsContext>
makeWindowsTunnelProbeSystemTls(const std::string& approvedHostname, bool standby = false) noexcept;

// The authenticated operator's exact leaf or SPKI is an explicit trust anchor,
// including numeric/private API origins. Time, serverAuth EKU and non-CA chain
// errors remain enforced. A configured pin never falls back to CA on mismatch.
[[nodiscard]] bool windowsOperatorEgressProbeValidateServerCertificate(
    IWindowsDiagnosticCertificateValidationApi&,
    const WindowsDiagnosticApprovedEndpoint&,
    const std::optional<std::array<std::uint8_t,32>>& leafPin) noexcept;
[[nodiscard]] std::unique_ptr<IWindowsDiagnosticTlsContext>
makeWindowsOperatorEgressProbeSystemTls(const std::string& approvedHostname,
    const std::optional<std::array<std::uint8_t,32>>& leafPin) noexcept;

class IWindowsDiagnosticNativePlatform {
public:
    virtual WindowsDiagnosticNativeCapabilities capabilities() const noexcept = 0;
    virtual std::unique_ptr<IWindowsDiagnosticSocket> openSocket(
        bool ipv6, bool datagram) noexcept = 0;
    virtual bool routeMatches(std::uint64_t interfaceLuid, std::uint32_t interfaceIndex,
        const std::string& source, const std::string& target) noexcept = 0;
    virtual bool randomTransactionId(std::uint16_t& value) noexcept = 0;
    virtual std::unique_ptr<IWindowsDiagnosticTlsContext> openTls(
        const std::string& approvedHostname) noexcept = 0;
    virtual ~IWindowsDiagnosticNativePlatform() = default;
};

// Construction performs no socket, DNS, TLS, thread, certificate-store or
// policy operations. Calls happen only after the facade admits a bound job.
[[nodiscard]] std::shared_ptr<IWindowsDiagnosticNativePlatform>
makeWindowsDiagnosticSystemNativePlatform();

class IWindowsDiagnosticNativeOperations {
public:
    virtual WindowsDiagnosticNativeCapabilities capabilities() const noexcept = 0;
    virtual WindowsDiagnosticResolvedAddresses resolve(
        const WindowsDiagnosticBoundNetwork&, const WindowsDiagnosticApprovedEndpoint&,
        const WindowsDiagnosticBudget&) noexcept = 0;
    virtual WindowsDiagnosticNativeVerdict proveUdpEgress(
        const WindowsDiagnosticBoundNetwork&, const WindowsDiagnosticApprovedEndpoint&,
        const WindowsDiagnosticBudget&) noexcept = 0;
    virtual WindowsDiagnosticNativeVerdict requestHttps204(
        const WindowsDiagnosticBoundNetwork&, const WindowsDiagnosticApprovedEndpoint&,
        const WindowsDiagnosticResolvedAddresses&, const WindowsDiagnosticBudget&) noexcept = 0;
    virtual void requestStop() noexcept = 0;
    virtual WindowsDiagnosticNativeDrainState drainState() const noexcept = 0;
    virtual ~IWindowsDiagnosticNativeOperations() = default;
};

class WindowsDiagnosticNativeOperations final : public IWindowsDiagnosticNativeOperations {
public:
    WindowsDiagnosticNativeOperations(
        std::shared_ptr<IWindowsDiagnosticNativePlatform> platform,
        std::shared_ptr<IWindowsDiagnosticSteadyClock> clock);
    ~WindowsDiagnosticNativeOperations() override;
    WindowsDiagnosticNativeCapabilities capabilities() const noexcept override;
    WindowsDiagnosticResolvedAddresses resolve(
        const WindowsDiagnosticBoundNetwork&, const WindowsDiagnosticApprovedEndpoint&,
        const WindowsDiagnosticBudget&) noexcept override;
    WindowsDiagnosticNativeVerdict proveUdpEgress(
        const WindowsDiagnosticBoundNetwork&, const WindowsDiagnosticApprovedEndpoint&,
        const WindowsDiagnosticBudget&) noexcept override;
    [[nodiscard]] WindowsDiagnosticNativeVerdict proveStandbyUdpEgress(
        const WindowsDiagnosticBoundNetwork&, const WindowsDiagnosticBudget&) noexcept;
    WindowsDiagnosticNativeVerdict requestHttps204(
        const WindowsDiagnosticBoundNetwork&, const WindowsDiagnosticApprovedEndpoint&,
        const WindowsDiagnosticResolvedAddresses&, const WindowsDiagnosticBudget&) noexcept override;
    void requestStop() noexcept override;
    WindowsDiagnosticNativeDrainState drainState() const noexcept override;
private:
    struct Implementation;
    std::shared_ptr<Implementation> implementation_;
};

} // namespace devour::agent

#endif
