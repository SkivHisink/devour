#include "failover/android/AndroidPlatformRuntime.h"

#include <chrono>
#include <functional>
#include <iostream>
#include <memory>
#include <optional>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>

namespace {

namespace android_runtime =
    devour::failover::android_runtime;
namespace protocol = android_runtime::protocol;
using devour::failover::FailoverControllerLeaseStatus;
using devour::failover::NetworkScopeStatus;
using devour::agent::WireGuardAddressFamily;

void expect(const bool condition, const std::string& message)
{
    if (!condition) {
        throw std::runtime_error(message);
    }
}

void bridgeAlwaysFailsClosedOffAndroid()
{
    android_runtime::AndroidPlatformRuntimeBridge bridge;
    const std::vector operations{
        protocol::Operation::LeaseAcquire,
        protocol::Operation::LeaseStatus,
        protocol::Operation::LeaseRelease,
        protocol::Operation::NetworkScope,
        protocol::Operation::MonitorStart,
        protocol::Operation::MonitorPoll,
        protocol::Operation::MonitorStop,
        protocol::Operation::SessionTime,
    };
    for (const auto operation : operations) {
        const auto response = bridge.transact(
            operation, 123U, 456U, "host-contract");
        expect(
            response.operation == operation &&
                response.status == protocol::Status::Failure &&
                response.flags == 0U && response.token == 0U &&
                response.generation == 0U &&
                response.monotonicMilliseconds == 0U,
            "host bridge exposed an Android runtime primitive");
    }
}

void typedRuntimeFailsClosedOffAndroid()
{
    android_runtime::AndroidFailoverControllerLease lease(
        "com.devour.host.failover-controller");
    auto sharedNetwork = std::make_shared<
        android_runtime::AndroidNetworkRuntime>();
    android_runtime::AndroidNetworkScopeProvider scope(sharedNetwork);
    android_runtime::AndroidNetworkChangeMonitor monitor(sharedNetwork);
    android_runtime::AndroidFailoverSessionTimeSource sessionTime;

    devour::agent::WireGuardEndpoint endpoint;
    endpoint.address.family = WireGuardAddressFamily::Ipv4;
    endpoint.address.bytes[0] = 198U;
    endpoint.address.bytes[1] = 51U;
    endpoint.address.bytes[2] = 100U;
    endpoint.address.bytes[3] = 25U;
    endpoint.port = 51820U;
    const auto prepared = sharedNetwork->prepare(endpoint, std::nullopt);

    const auto events = monitor.consumeEvents();
    expect(
        lease.status() == FailoverControllerLeaseStatus::Failure &&
            lease.tryAcquire() ==
                FailoverControllerLeaseStatus::Failure &&
            !sharedNetwork->healthy() && !monitor.healthy() &&
            scope.currentScope().status ==
                NetworkScopeStatus::Failure &&
            !events.any() && !prepared.has_value() &&
            !sessionTime.sample().has_value(),
        "non-Android typed runtime did not fail closed");
}

void invalidConfigurationIsRejected()
{
    bool namespaceRejected = false;
    bool scopeRejected = false;
    bool monitorRejected = false;
    try {
        [[maybe_unused]] android_runtime::AndroidFailoverControllerLease
            invalid("");
    } catch (const std::invalid_argument&) {
        namespaceRejected = true;
    }
    try {
        [[maybe_unused]] android_runtime::AndroidNetworkScopeProvider
            invalid(nullptr);
    } catch (const std::invalid_argument&) {
        scopeRejected = true;
    }
    try {
        [[maybe_unused]] android_runtime::AndroidNetworkChangeMonitor
            invalid(nullptr);
    } catch (const std::invalid_argument&) {
        monitorRejected = true;
    }
    expect(
        namespaceRejected && scopeRejected && monitorRejected,
        "invalid Android runtime configuration was accepted");
}

class AdvancingNetwork final
    : public android_runtime::IAndroidNetworkRuntimeTestTransport {
public:
    std::uint64_t callbackGeneration{7U};
    bool failObservation{false};
    bool unavailableForever{false};
    unsigned unavailableObservations{0U};
    bool changeDuringPrepare{false};
    unsigned observations{0U};
    unsigned preparations{0U};
    std::uint64_t preparedGeneration{0U};

    protocol::Response transact(const protocol::Operation operation,
        const std::uint64_t token, std::uint64_t) noexcept override
    {
        auto result = protocol::failureResponse(operation);
        if (operation == protocol::Operation::MonitorStart) {
            result.status = protocol::Status::Success;
            result.token = 123U;
            result.generation = 1U; // registration precedes async callbacks
        } else if (operation == protocol::Operation::NetworkScope) {
            ++observations;
            if (!failObservation && token == 123U) {
                result.status = unavailableForever || observations <= unavailableObservations
                    ? protocol::Status::Unavailable : protocol::Status::Success;
                result.token = token;
                result.generation = callbackGeneration;
                if (result.status == protocol::Status::Success) result.digest.fill(0x31U);
            }
        }
        return result;
    }

    devour::agent::android_endpoint::protocol::Response prepare(
        const std::uint64_t token, const std::uint64_t generation,
        const devour::agent::WireGuardEndpoint& endpoint,
        std::optional<std::string_view>) noexcept override
    {
        namespace endpoint_protocol = devour::agent::android_endpoint::protocol;
        ++preparations;
        preparedGeneration = generation;
        // Model Java's strict monitor identity/generation gate. An old
        // constructor sample or a network change during resolution must fail.
        if (changeDuringPrepare) ++callbackGeneration;
        if (token != 123U || generation != callbackGeneration || observations == 0U) {
            return {.status = endpoint_protocol::Status::Unavailable};
        }
        endpoint_protocol::Response result{
            .status = endpoint_protocol::Status::Success,
            .address = endpoint.address,
        };
        result.routeToken.fill(0x43U);
        return result;
    }
};

void endpointOnlyOwnerRefreshesItsGenerationBeforeEveryPrepare()
{
    auto transport = std::make_shared<AdvancingNetwork>();
    android_runtime::AndroidNetworkRuntime runtime(transport);
    devour::agent::WireGuardEndpoint endpoint;
    endpoint.address.family = WireGuardAddressFamily::Ipv4;
    endpoint.address.bytes[0] = 198U;
    endpoint.address.bytes[1] = 51U;
    endpoint.address.bytes[2] = 100U;
    endpoint.address.bytes[3] = 25U;
    endpoint.port = 51820U;

    const auto first = runtime.prepare(endpoint, std::nullopt);
    expect(first && transport->observations == 1U &&
        transport->preparedGeneration == 7U,
        "endpoint-only owner reused its registration generation after async callback");
    transport->callbackGeneration = 12U;
    const auto next = runtime.prepare(endpoint, std::nullopt);
    expect(next && transport->observations == 2U &&
        transport->preparedGeneration == 12U,
        "a later connect reused the previous endpoint generation");

    transport->changeDuringPrepare = true;
    expect(!runtime.prepare(endpoint, std::nullopt) && runtime.healthy(),
        "network mutation during preparation escaped the strict generation gate");
    transport->changeDuringPrepare = false;
    expect(runtime.prepare(endpoint, std::nullopt).has_value(),
        "transient underlay change poisoned a later fresh endpoint attempt");

    transport->failObservation = true;
    const auto previousPreparations = transport->preparations;
    expect(!runtime.prepare(endpoint, std::nullopt) && !runtime.healthy() &&
        transport->preparations == previousPreparations,
        "failed underlay observation reached privileged endpoint preparation");
}

devour::agent::WireGuardEndpoint readinessEndpoint()
{
    devour::agent::WireGuardEndpoint endpoint;
    endpoint.address.family = WireGuardAddressFamily::Ipv4;
    endpoint.address.bytes[0] = 198U;
    endpoint.address.bytes[1] = 51U;
    endpoint.address.bytes[2] = 100U;
    endpoint.address.bytes[3] = 25U;
    endpoint.port = 51820U;
    return endpoint;
}

void endpointWaitsForInitialCallbackReadiness()
{
    auto transport = std::make_shared<AdvancingNetwork>();
    transport->unavailableObservations = 3U;
    android_runtime::AndroidNetworkRuntime runtime(transport);
    const auto prepared = runtime.prepare(readinessEndpoint(), std::nullopt);
    expect(prepared && transport->observations == 4U && transport->preparations == 1U
        && transport->preparedGeneration == transport->callbackGeneration && runtime.healthy(),
        "endpoint preparation did not await initial asynchronous underlay capabilities");
}

void endpointReadinessWaitIsBounded()
{
    auto transport = std::make_shared<AdvancingNetwork>();
    transport->unavailableForever = true;
    android_runtime::AndroidNetworkRuntime runtime(transport);
    const auto started = std::chrono::steady_clock::now();
    const auto prepared = runtime.prepare(readinessEndpoint(), std::nullopt);
    const auto waited = std::chrono::steady_clock::now() - started;
    expect(!prepared && transport->preparations == 0U && runtime.healthy()
        && transport->observations > 1U && transport->observations <= 26U
        && waited >= std::chrono::milliseconds(450)
        && waited < std::chrono::seconds(2),
        "permanently unavailable underlay did not receive one finite callback-readiness window");
}

void failedRuntimeDoesNotRetryReadiness()
{
    auto transport = std::make_shared<AdvancingNetwork>();
    transport->failObservation = true;
    android_runtime::AndroidNetworkRuntime runtime(transport);
    expect(!runtime.prepare(readinessEndpoint(), std::nullopt) && !runtime.healthy()
        && transport->observations == 1U && transport->preparations == 0U,
        "failed observation was retried or reached endpoint preparation");
    expect(!runtime.prepare(readinessEndpoint(), std::nullopt)
        && transport->observations == 1U && transport->preparations == 0U,
        "unhealthy runtime resumed callback-readiness polling");
}

} // namespace

int main()
{
    const std::vector<
        std::pair<std::string, std::function<void()>>>
        tests{
            {"host bridge fails closed", bridgeAlwaysFailsClosedOffAndroid},
            {"typed runtime fails closed", typedRuntimeFailsClosedOffAndroid},
            {"configuration validation", invalidConfigurationIsRejected},
            {"endpoint owner refreshes callback generation", endpointOnlyOwnerRefreshesItsGenerationBeforeEveryPrepare},
            {"endpoint waits for initial callback readiness", endpointWaitsForInitialCallbackReadiness},
            {"endpoint callback readiness wait is bounded", endpointReadinessWaitIsBounded},
            {"failed runtime does not retry readiness", failedRuntimeDoesNotRetryReadiness},
        };
    std::size_t passed = 0U;
    for (const auto& [name, test] : tests) {
        try {
            test();
            ++passed;
            std::cout << "[PASS] " << name << '\n';
        } catch (const std::exception& error) {
            std::cerr << "[FAIL] " << name << ": "
                      << error.what() << '\n';
        }
    }
    std::cout << passed << '/' << tests.size() << " tests passed\n";
    return passed == tests.size() ? 0 : 1;
}
