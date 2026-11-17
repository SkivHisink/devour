#pragma once

#if defined(__ANDROID__) || \
    defined(DEVOUR_ANDROID_RUNTIME_HOST_CONTRACT)

#include "agent/mobile/MobileStageProfileActivation.h"
#include "failover/FailoverControllerLease.h"
#include "failover/FailoverStateStore.h"
#include "failover/NetworkScope.h"
#include "failover/android/AndroidPlatformRuntimeProtocol.h"
#if defined(DEVOUR_ANDROID_RUNTIME_HOST_CONTRACT) && !defined(__ANDROID__)
#include "agent/android/AndroidEndpointPreparationProtocol.h"
#endif

#include <cstdint>
#include <memory>
#include <optional>
#include <string>
#include <string_view>

namespace devour::failover::android_runtime {

#if defined(DEVOUR_ANDROID_RUNTIME_HOST_CONTRACT) && !defined(__ANDROID__)
// Host-only seam: exercise observation/prepare ordering without Android, JNI,
// sockets or modifying the host's network. This interface is absent in APKs.
class IAndroidNetworkRuntimeTestTransport {
public:
    virtual protocol::Response transact(protocol::Operation operation,
        std::uint64_t token, std::uint64_t generation) noexcept = 0;
    virtual agent::android_endpoint::protocol::Response prepare(
        std::uint64_t token, std::uint64_t generation,
        const agent::WireGuardEndpoint& endpoint,
        std::optional<std::string_view> hostname) noexcept = 0;
    virtual ~IAndroidNetworkRuntimeTestTransport() = default;
};
#endif

class AndroidPlatformRuntimeBridge final {
public:
    [[nodiscard]] protocol::Response transact(
        protocol::Operation operation,
        std::uint64_t token = 0U,
        std::uint64_t generation = 0U,
        std::string_view stateNamespace = {}) const noexcept;
};

class AndroidFailoverControllerLease final
    : public IFailoverControllerLease {
public:
    explicit AndroidFailoverControllerLease(
        std::string stateNamespace);
    ~AndroidFailoverControllerLease() override;

    AndroidFailoverControllerLease(
        const AndroidFailoverControllerLease&) = delete;
    AndroidFailoverControllerLease& operator=(
        const AndroidFailoverControllerLease&) = delete;

    [[nodiscard]] FailoverControllerLeaseStatus
    tryAcquire() noexcept override;
    [[nodiscard]] FailoverControllerLeaseStatus
    status() const noexcept override;

private:
    std::string stateNamespace_;
    AndroidPlatformRuntimeBridge bridge_;
    std::uint64_t token_{0U};
    FailoverControllerLeaseStatus status_{
        FailoverControllerLeaseStatus::Failure};
};

// One callback registration owns both the underlay snapshot and its monotonic
// event generation. Sharing it prevents a scope query and change monitor from
// observing unrelated Android callback sessions.
class AndroidNetworkRuntime final
    : public agent::mobile::IMobileWireGuardEndpointPreparer {
public:
    AndroidNetworkRuntime() noexcept;
#if defined(DEVOUR_ANDROID_RUNTIME_HOST_CONTRACT) && !defined(__ANDROID__)
    explicit AndroidNetworkRuntime(
        std::shared_ptr<IAndroidNetworkRuntimeTestTransport> transport) noexcept;
#endif
    ~AndroidNetworkRuntime();

    AndroidNetworkRuntime(const AndroidNetworkRuntime&) = delete;
    AndroidNetworkRuntime& operator=(
        const AndroidNetworkRuntime&) = delete;

    [[nodiscard]] bool healthy() const noexcept;
    [[nodiscard]] NetworkScopeResult currentScope() noexcept;
    [[nodiscard]] NetworkChangeEvents consumeEvents() noexcept;
    [[nodiscard]] std::optional<
        agent::mobile::MobileWireGuardEndpointPreparation>
    prepare(
        const agent::WireGuardEndpoint& signedEndpoint,
        std::optional<std::string_view> hostname) noexcept override;

private:
    class Impl;
    std::unique_ptr<Impl> impl_;
};

class AndroidNetworkScopeProvider final
    : public INetworkScopeProvider {
public:
    explicit AndroidNetworkScopeProvider(
        std::shared_ptr<AndroidNetworkRuntime> runtime);

    [[nodiscard]] NetworkScopeResult currentScope() override;

private:
    std::shared_ptr<AndroidNetworkRuntime> runtime_;
};

class AndroidNetworkChangeMonitor final
    : public INetworkChangeMonitor {
public:
    explicit AndroidNetworkChangeMonitor(
        std::shared_ptr<AndroidNetworkRuntime> runtime);

    [[nodiscard]] bool healthy() const noexcept override;
    [[nodiscard]] NetworkChangeEvents
    consumeEvents() noexcept override;

private:
    std::shared_ptr<AndroidNetworkRuntime> runtime_;
};

class AndroidFailoverSessionTimeSource final
    : public IFailoverSessionTimeSource {
public:
    [[nodiscard]] std::optional<FailoverSessionTimePoint>
    sample() const noexcept override;

private:
    AndroidPlatformRuntimeBridge bridge_;
};

} // namespace devour::failover::android_runtime

#endif
