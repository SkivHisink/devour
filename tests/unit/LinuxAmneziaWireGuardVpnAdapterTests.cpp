#include "agent/linux/LinuxAmneziaWireGuardVpnAdapter.h"

#include <algorithm>
#include <array>
#include <chrono>
#include <cstdint>
#include <functional>
#include <future>
#include <iostream>
#include <memory>
#include <optional>
#include <stdexcept>
#include <string>
#include <thread>
#include <utility>
#include <vector>

namespace {

using namespace devour::agent;
using devour::profile::CandidateTransport;
using devour::profile::SecretBytes;

void expect(const bool condition, const std::string& message)
{
    if (!condition) {
        throw std::runtime_error(message);
    }
}

void appendUnsigned(std::vector<std::uint8_t>& output,
                    const std::uint64_t value)
{
    if (value < 24U) {
        output.push_back(static_cast<std::uint8_t>(value));
    } else if (value <= 0xffU) {
        output.push_back(0x18U);
        output.push_back(static_cast<std::uint8_t>(value));
    } else if (value <= 0xffffU) {
        output.push_back(0x19U);
        output.push_back(static_cast<std::uint8_t>(value >> 8U));
        output.push_back(static_cast<std::uint8_t>(value));
    } else {
        output.push_back(0x1aU);
        for (int shift = 24; shift >= 0; shift -= 8) {
            output.push_back(static_cast<std::uint8_t>(
                value >> static_cast<unsigned int>(shift)));
        }
    }
}

void appendArray(std::vector<std::uint8_t>& output,
                 const std::uint64_t count)
{
    if (count < 24U) {
        output.push_back(static_cast<std::uint8_t>(0x80U | count));
    } else {
        throw std::runtime_error("test CBOR array is too large");
    }
}

void appendBytes(std::vector<std::uint8_t>& output,
                 const std::vector<std::uint8_t>& value)
{
    if (value.size() <= 0xffU) {
        output.push_back(0x58U);
        output.push_back(static_cast<std::uint8_t>(value.size()));
    } else {
        output.push_back(0x59U);
        output.push_back(static_cast<std::uint8_t>(value.size() >> 8U));
        output.push_back(static_cast<std::uint8_t>(value.size()));
    }
    output.insert(output.end(), value.begin(), value.end());
}

[[nodiscard]] std::vector<std::uint8_t> hexBytes(
    const std::string& value)
{
    const auto nibble = [](const char character) -> std::uint8_t {
        if (character >= '0' && character <= '9') {
            return static_cast<std::uint8_t>(character - '0');
        }
        return static_cast<std::uint8_t>(character - 'a' + 10);
    };
    std::vector<std::uint8_t> output;
    output.reserve(value.size() / 2U);
    for (std::size_t index = 0U; index < value.size(); index += 2U) {
        output.push_back(static_cast<std::uint8_t>(
            (nibble(value[index]) << 4U) | nibble(value[index + 1U])));
    }
    return output;
}

[[nodiscard]] std::vector<std::uint8_t> wireGuardConfiguration()
{
    return hexBytes(
        "8302855820111111111111111111111111111111111111111111111111111111111111111100818304440a42000218208282044401010101820444080808081905008558202222222222222222222222222222222222222222222222222222222222222222f6827577672d656e782d30312e6578616d706c652e6e657419ca6c82830444000000000083065000000000000000000000000000000000001819");
}

[[nodiscard]] SecretBytes amneziaConfiguration()
{
    std::vector<std::uint8_t> output;
    appendArray(output, 3U);
    appendUnsigned(output, 2U);
    appendBytes(output, wireGuardConfiguration());
    appendArray(output, 11U);
    for (const std::uint64_t value : std::array<std::uint64_t, 11U>{
             5U, 40U, 1000U, 128U, 128U, 16U, 8U,
             4136342092U, 1554590791U, 384387082U, 3318813352U,
         }) {
        appendUnsigned(output, value);
    }
    return SecretBytes(std::move(output));
}

[[nodiscard]] WireGuardIpAddress ipv4(
    const std::array<std::uint8_t, 4U> bytes)
{
    WireGuardIpAddress address;
    address.family = WireGuardAddressFamily::Ipv4;
    std::copy(bytes.begin(), bytes.end(), address.bytes.begin());
    return address;
}

[[nodiscard]] AgentProfileCandidate candidate()
{
    return {
        .id = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
        .entryCode = "enx_01",
        .faultDomain = "enx/rack-a",
        .protocol = "amneziawg",
        .priority = 100U,
        .transport = CandidateTransport::Udp,
        .envelopeVersion = 1U,
        .recipientKeyId = "x25519-test",
    };
}

class FakeEndpoint final : public ILinuxXrayEndpointUnderlayApi {
public:
    std::optional<LinuxXrayEndpointUnderlay> resolve(
        const ProtocolEndpoint& value) noexcept override
    {
        observed = value;
        return result;
    }
    std::optional<ProtocolEndpoint> observed;
    std::optional<LinuxXrayEndpointUnderlay> result{
        LinuxXrayEndpointUnderlay{
            .endpoint = WireGuardEndpoint{
                .address = ipv4({198U, 51U, 100U, 4U}),
                .port = 51820U,
            },
            .interfaceName = "eth0",
            .interfaceIndex = 2U,
        }};
};

class FakeRuntime final : public ILinuxAmneziaWireGuardRuntime {
public:
    bool prepare(
        std::string sessionId,
        const AmneziaWireGuardConfiguration& value,
        std::string interfaceName,
        const std::uint32_t firewallMark,
        const std::uint32_t routingTable) override
    {
        prepared = true;
        candidate = std::move(sessionId);
        endpoint = value.wireGuard.peer.endpoint;
        hostnamePresent = value.wireGuard.peer.endpointHostname.has_value();
        exactIdentity = interfaceName == LinuxAmneziaWireGuardInterfaceName &&
            firewallMark == LinuxAmneziaWireGuardFirewallMark &&
            routingTable == LinuxAmneziaWireGuardRoutingTable;
        return prepareResult;
    }
    bool commit(const std::string&) override
    {
        committed = true;
        return commitResult;
    }
    bool abandon(const std::string&) override
    {
        abandoned = true;
        return true;
    }
    bool disconnect(const std::string&) override
    {
        disconnected = true;
        return true;
    }
    LinuxWireGuardNativeHealth health(
        const std::string&, std::int64_t,
        std::chrono::seconds) noexcept override
    {
        if (afterHealth) {
            afterHealth();
        }
        return {
            .ready = true,
            .deviceExact = true,
            .networkExact = true,
            .leakGuardExact = true,
            .handshakeFresh = true,
            .hardFailure = false,
            .receiveBytes = 20U,
            .transmitBytes = 30U,
        };
    }
    bool journalHealthy() const noexcept override { return journalOk; }
    bool recoveryRequired() const noexcept override { return recovery; }
    std::vector<std::string> pendingInterfaces() const override
    {
        return pending;
    }

    bool prepareResult{true};
    std::function<void()> afterHealth;
    bool commitResult{true};
    bool journalOk{true};
    bool recovery{false};
    bool prepared{false};
    bool committed{false};
    bool abandoned{false};
    bool disconnected{false};
    bool hostnamePresent{true};
    bool exactIdentity{false};
    std::string candidate;
    WireGuardEndpoint endpoint;
    std::vector<std::string> pending;
};

void resolvesThenCommitsTypedAmneziaConfiguration()
{
    auto runtime = std::make_shared<FakeRuntime>();
    auto endpoint = std::make_shared<FakeEndpoint>();
    std::uint64_t nativeIndex = 42U;
    LinuxAmneziaWireGuardVpnAdapter adapter(
        LinuxAmneziaWireGuardVpnAdapterConfiguration{
            .nowUnixSeconds = [] { return 1000; },
            .interfaceIndex = [&](const std::string&) { return std::optional(nativeIndex); },
        },
        runtime, endpoint);
    const auto created = adapter.create(candidate(), amneziaConfiguration());
    expect(created.created(),
           "Linux AmneziaWG adapter did not create an instance: " +
               std::to_string(static_cast<int>(created.error)));
    expect(runtime->prepared && runtime->committed,
           "Linux AmneziaWG runtime was not prepared/committed");
    expect(adapter.interfaceLuid(created.handle) == 42U,
           "AmneziaWG exposed policy routing table instead of native ifindex");
    nativeIndex = 43U;
    expect(!adapter.interfaceLuid(created.handle), "AmneziaWG accepted changed native interface identity");
    nativeIndex = 42U;
    expect(runtime->exactIdentity,
           "Linux AmneziaWG fixed interface/mark/table identity drifted");
    expect(!runtime->hostnamePresent &&
               runtime->endpoint == endpoint->result->endpoint,
           "Linux AmneziaWG runtime received an unresolved endpoint");
    expect(endpoint->observed.has_value() &&
               endpoint->observed->hostname ==
                   std::optional<std::string>{"wg-enx-01.example.net"},
           "Linux AmneziaWG resolver did not receive the typed hostname: " +
               (endpoint->observed && endpoint->observed->hostname
                    ? *endpoint->observed->hostname
                    : std::string("<none>")));
    const auto health = adapter.health(created.handle);
    expect(health.engineHealthy && health.nativeAuthenticated &&
               health.rxObserved && health.rxBytes == 20U &&
               health.txBytes == 30U,
           "Linux AmneziaWG adapter health lost native evidence");
    std::promise<void> healthEntered;
    std::promise<void> releaseHealth;
    auto enteredFuture = healthEntered.get_future();
    auto releaseFuture = releaseHealth.get_future().share();
    runtime->afterHealth = [&] { healthEntered.set_value(); releaseFuture.wait(); };
    VpnAdapterHealth staleHealth;
    std::thread reader([&] { staleHealth = adapter.health(created.handle); });
    const bool entered = enteredFuture.wait_for(std::chrono::seconds(2)) == std::future_status::ready;
    auto destroyed = std::async(std::launch::async, [&] { return adapter.destroy(created.handle); });
    const bool completedWhileBlocked = destroyed.wait_for(std::chrono::seconds(1)) == std::future_status::ready;
    releaseHealth.set_value();
    reader.join();
    const auto destroyResult = destroyed.get();
    expect(entered && completedWhileBlocked && destroyResult.succeeded() && staleHealth.hardFailure &&
               runtime->disconnected && adapter.instances().empty(),
           "AmneziaWG adapter health blocked cleanup or returned stale observation");
}

void ownedOrInvalidUnderlayFailsBeforeRuntime()
{
    auto runtime = std::make_shared<FakeRuntime>();
    auto endpoint = std::make_shared<FakeEndpoint>();
    endpoint->result->interfaceName = "rbaw0";
    LinuxAmneziaWireGuardVpnAdapter adapter(
        LinuxAmneziaWireGuardVpnAdapterConfiguration{}, runtime, endpoint);
    const auto created = adapter.create(candidate(), amneziaConfiguration());
    expect(created.error == VpnAdapterError::EndpointResolutionFailure &&
               !runtime->prepared,
           "Linux AmneziaWG accepted a route through its owned interface");
}

void missingNativeInterfaceIndexRollsBackCommittedRuntime()
{
    auto runtime = std::make_shared<FakeRuntime>();
    auto endpoint = std::make_shared<FakeEndpoint>();
    LinuxAmneziaWireGuardVpnAdapter adapter(
        LinuxAmneziaWireGuardVpnAdapterConfiguration{
            .interfaceIndex = [](const std::string&) -> std::optional<std::uint64_t> { return std::nullopt; },
        }, runtime, endpoint);
    const auto created = adapter.create(candidate(), amneziaConfiguration());
    expect(created.error == VpnAdapterError::ObservationFailure && runtime->disconnected &&
               adapter.instances().empty(), "missing native ifindex left a committed AmneziaWG engine");
}

} // namespace

int main()
{
    const std::vector<std::pair<std::string, std::function<void()>>> tests{
        {"resolve and commit", resolvesThenCommitsTypedAmneziaConfiguration},
        {"owned underlay", ownedOrInvalidUnderlayFailsBeforeRuntime},
        {"native ifindex failure rollback", missingNativeInterfaceIndexRollsBackCommittedRuntime},
    };
    std::size_t failures = 0U;
    for (const auto& [name, test] : tests) {
        try {
            test();
            std::cout << "PASS " << name << '\n';
        } catch (const std::exception& error) {
            ++failures;
            std::cerr << "FAIL " << name << ": " << error.what() << '\n';
        }
    }
    return failures == 0U ? 0 : 1;
}
