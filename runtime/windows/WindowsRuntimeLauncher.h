#pragma once

#include "control/windows/WindowsRuntimePeerVerifier.h"
#include "runtime/windows/WindowsRuntimeSupervisor.h"
#include <chrono>
#include <memory>
#include <mutex>
#include <optional>
#include <string>

namespace devour::runtime {

struct RuntimeLaunchPolicy {
    unsigned maximumProbeAttempts{8U};
    std::chrono::milliseconds readinessTimeout{5000};
    std::chrono::milliseconds initialBackoff{20};
    std::chrono::milliseconds maximumBackoff{500};
};
struct WindowsRuntimeLaunchConfiguration {
    control::WindowsRuntimePeerConfiguration peers;
    std::string runtimeImagePath;
    RuntimeLaunchPolicy policy;
};
[[nodiscard]] bool validRuntimeLaunchConfiguration(const WindowsRuntimeLaunchConfiguration&) noexcept;

class RuntimeLaunchImageLifetime {
public:
    virtual ~RuntimeLaunchImageLifetime() = default;
    [[nodiscard]] virtual bool current() const noexcept = 0;
};
struct RuntimeLaunchImageEvidence {
    control::WindowsFrontendReceipt receipt;
    std::shared_ptr<const RuntimeLaunchImageLifetime> lifetime;
    bool protectedInstalledRoot{}, protectedImage{}, protectedReceipt{}, pathHasReparsePoint{};
};
class VerifiedRuntimeLaunchImage final {
public:
    [[nodiscard]] const control::WindowsFrontendReceipt& receipt() const noexcept { return receipt_; }
    [[nodiscard]] bool current() const noexcept;
    [[nodiscard]] bool contractOnly() const noexcept { return contractOnly_; }
private:
    friend class WindowsRuntimeLauncher;
    VerifiedRuntimeLaunchImage(control::WindowsFrontendReceipt,
        std::shared_ptr<const RuntimeLaunchImageLifetime>, bool);
    control::WindowsFrontendReceipt receipt_;
    std::shared_ptr<const RuntimeLaunchImageLifetime> lifetime_;
    bool contractOnly_{};
};

enum class RuntimeProbeStatus { Absent, Ready, Refused };
struct RuntimeLaunchProbe {
    RuntimeProbeStatus status{RuntimeProbeStatus::Absent};
    std::shared_ptr<const control::AuthenticatedRuntimePeer> peer;
};
enum class RuntimeOwnerPresence { Absent, Present, Refused };
class RuntimeLaunchElectionLease {
public:
    virtual ~RuntimeLaunchElectionLease() = default;
    [[nodiscard]] virtual bool held() const noexcept = 0;
};
enum class RuntimeElectionStatus { Acquired, Busy, Refused };
struct RuntimeLaunchElection {
    RuntimeElectionStatus status{RuntimeElectionStatus::Refused};
    std::unique_ptr<RuntimeLaunchElectionLease> lease;
};

// Explicit contract seam. Only forContractTests accepts injected observations;
// a production constructor always selects the native protected-image/token/pipe
// implementation. Fake facts and child models are never native OS evidence.
class ContractRuntimeLaunchBackend {
public:
    virtual ~ContractRuntimeLaunchBackend() = default;
    [[nodiscard]] virtual RuntimeLaunchProbe probe(const WindowsRuntimeLaunchConfiguration&) = 0;
    [[nodiscard]] virtual RuntimeLaunchElection acquireElection(const std::string& sid) = 0;
    [[nodiscard]] virtual RuntimeOwnerPresence ownerPresence(const std::string& sid) = 0;
    [[nodiscard]] virtual std::optional<RuntimeLaunchImageEvidence> inspectImage(
        const WindowsRuntimeLaunchConfiguration&) = 0;
    [[nodiscard]] virtual bool launch(const WindowsRuntimeLaunchConfiguration&,
        const VerifiedRuntimeLaunchImage&) = 0;
    [[nodiscard]] virtual std::uint64_t monotonicMilliseconds() const noexcept = 0;
    virtual void wait(std::chrono::milliseconds) = 0;
};
enum class RuntimeLaunchRequest { ReadOnlyStatus, AttachOrStart };
enum class RuntimeLaunchStatus { ReadyAttached, ReadyLaunched, Unknown, Refused, TimedOut };
struct RuntimeLaunchResult {
    RuntimeLaunchStatus status{RuntimeLaunchStatus::Unknown};
    std::shared_ptr<const control::AuthenticatedRuntimePeer> peer;
    RuntimeLifetimeMetadata lifetime;
    unsigned probes{}, launches{};
    std::chrono::milliseconds waited{};
    bool contractOnly{};
    std::string error;
};

class WindowsRuntimeLauncher final {
public:
    explicit WindowsRuntimeLauncher(WindowsRuntimeLaunchConfiguration);
    [[nodiscard]] static WindowsRuntimeLauncher forContractTests(
        WindowsRuntimeLaunchConfiguration, std::shared_ptr<ContractRuntimeLaunchBackend>);
    WindowsRuntimeLauncher(const WindowsRuntimeLauncher&) = delete;
    WindowsRuntimeLauncher& operator=(const WindowsRuntimeLauncher&) = delete;
    [[nodiscard]] RuntimeLaunchResult ensureRunning(RuntimeLaunchRequest);
    // Inspection only. The returned native capability retains protected image,
    // receipt and ancestor handles; main may hold it for its entire lifetime.
    [[nodiscard]] static std::shared_ptr<const VerifiedRuntimeLaunchImage> pinInstalledRuntimeImage(
        const WindowsRuntimeLaunchConfiguration&);
private:
    WindowsRuntimeLauncher(WindowsRuntimeLaunchConfiguration,
        std::shared_ptr<ContractRuntimeLaunchBackend>, bool);
    [[nodiscard]] static std::shared_ptr<const VerifiedRuntimeLaunchImage> admitImage(
        const WindowsRuntimeLaunchConfiguration&, RuntimeLaunchImageEvidence, bool);
    WindowsRuntimeLaunchConfiguration configuration_;
    std::shared_ptr<ContractRuntimeLaunchBackend> backend_;
    bool contractOnly_{}, launchAttempted_{};
    std::mutex mutex_;
};

} // namespace devour::runtime
