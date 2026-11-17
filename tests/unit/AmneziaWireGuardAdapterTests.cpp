#include "agent/AmneziaWireGuardAdapter.h"

#include <array>
#include <cstdint>
#include <functional>
#include <iostream>
#include <memory>
#include <optional>
#include <span>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace {

using devour::agent::AgentProfileCandidate;
using devour::agent::AmneziaWireGuardAdapter;
using devour::agent::IAmneziaWireGuardRuntime;
using devour::agent::InvalidVpnInstanceHandle;
using devour::agent::VpnAdapterError;
using devour::agent::VpnAdapterHealth;
using devour::agent::VpnAdapterResult;
using devour::agent::VpnInstanceDescriptor;
using devour::agent::VpnInstanceHandle;
using devour::agent::VpnInstanceResult;
using devour::profile::CandidateTransport;
using devour::profile::SecretBytes;

void expect(const bool condition, const std::string& message)
{
    if (!condition) {
        throw std::runtime_error(message);
    }
}

void appendHead(std::vector<std::uint8_t>& output,
                const std::uint8_t major,
                const std::uint64_t value)
{
    if (value < 24U) {
        output.push_back(static_cast<std::uint8_t>((major << 5U) | value));
    } else if (value <= 0xffU) {
        output.push_back(static_cast<std::uint8_t>((major << 5U) | 24U));
        output.push_back(static_cast<std::uint8_t>(value));
    } else if (value <= 0xffffU) {
        output.push_back(static_cast<std::uint8_t>((major << 5U) | 25U));
        output.push_back(static_cast<std::uint8_t>(value >> 8U));
        output.push_back(static_cast<std::uint8_t>(value));
    } else {
        output.push_back(static_cast<std::uint8_t>((major << 5U) | 26U));
        for (int shift = 24; shift >= 0; shift -= 8) {
            output.push_back(static_cast<std::uint8_t>(value >> shift));
        }
    }
}

void appendArray(std::vector<std::uint8_t>& output,
                 const std::size_t size)
{
    appendHead(output, 4U, size);
}

void appendUnsigned(std::vector<std::uint8_t>& output,
                    const std::uint64_t value)
{
    appendHead(output, 0U, value);
}

void appendBytes(std::vector<std::uint8_t>& output,
                 const std::span<const std::uint8_t> value)
{
    appendHead(output, 2U, value.size());
    output.insert(output.end(), value.begin(), value.end());
}

[[nodiscard]] std::vector<std::uint8_t> wireGuardConfiguration()
{
    const auto nibble = [](const char value) -> std::uint8_t {
        return value <= '9'
            ? static_cast<std::uint8_t>(value - '0')
            : static_cast<std::uint8_t>(value - 'a' + 10);
    };
    constexpr std::string_view Hex =
        "8302855820111111111111111111111111111111111111111111111111111111111111111100818304440a42000218208282044401010101820444080808081905008558202222222222222222222222222222222222222222222222222222222222222222f6827577672d656e782d30312e6578616d706c652e6e657419ca6c82830444000000000083065000000000000000000000000000000000001819";
    std::vector<std::uint8_t> bytes;
    bytes.reserve(Hex.size() / 2U);
    for (std::size_t index = 0U; index < Hex.size(); index += 2U) {
        bytes.push_back(static_cast<std::uint8_t>(
            (nibble(Hex[index]) << 4U) | nibble(Hex[index + 1U])));
    }
    return bytes;
}

[[nodiscard]] SecretBytes validConfiguration()
{
    std::vector<std::uint8_t> output;
    appendArray(output, 3U);
    appendUnsigned(output, 2U);
    const auto wireGuard = wireGuardConfiguration();
    appendBytes(output, wireGuard);
    appendArray(output, 11U);
    for (const std::uint64_t value :
         std::array<std::uint64_t, 11U>{
             5U, 40U, 1000U, 128U, 128U, 0U, 0U,
             4136342092U, 1554590791U, 384387082U, 3318813352U}) {
        appendUnsigned(output, value);
    }
    return SecretBytes(std::move(output));
}

class FakeRuntime final : public IAmneziaWireGuardRuntime {
public:
    [[nodiscard]] bool requiresAgentManagedFirewall() const noexcept override { return managed; }
    [[nodiscard]] bool agentManagedAvailable() const noexcept override { return managed; }
    [[nodiscard]] VpnInstanceResult startManaged(const AgentProfileCandidate& candidate,
        const devour::agent::WireGuardConfiguration& configuration, SecretBytes quick) override
    {
        receivedHostname = configuration.peer.endpointHostname;
        receivedEndpoint = configuration.peer.endpoint;
        return start(candidate.id, std::move(quick));
    }
    [[nodiscard]] bool supportsStandby() const noexcept override { return standbySupported; }
    [[nodiscard]] VpnInstanceResult startManagedStandby(const AgentProfileCandidate& candidate,
        const devour::agent::WireGuardConfiguration& configuration, SecretBytes quick) override
    {
        ++standbyCalls;
        receivedHostname = configuration.peer.endpointHostname;
        receivedEndpoint = configuration.peer.endpoint;
        return start(candidate.id, std::move(quick));
    }
    [[nodiscard]] VpnAdapterResult promoteStandby(VpnInstanceHandle handle) noexcept override { promoted = handle; return {}; }
    [[nodiscard]] VpnAdapterResult suspendActive(VpnInstanceHandle handle) noexcept override { suspended = handle; return {}; }
    [[nodiscard]] VpnAdapterResult resumeActive(VpnInstanceHandle handle) noexcept override { resumed = handle; return {}; }
    [[nodiscard]] std::size_t capacity() const noexcept override
    {
        return 1U;
    }

    [[nodiscard]] VpnInstanceResult start(
        const std::string_view candidate,
        SecretBytes quickConfiguration) override
    {
        ++startCalls;
        receivedCandidate = std::string(candidate);
        receivedConfiguration.assign(
            quickConfiguration.bytes().begin(),
            quickConfiguration.bytes().end());
        if (throwOnStart) {
            throw std::runtime_error("start failure");
        }
        if (startError != VpnAdapterError::None) {
            return {.error = startError};
        }
        active = true;
        return {.handle = 7U};
    }

    [[nodiscard]] VpnAdapterResult stop(
        VpnInstanceHandle) noexcept override
    {
        active = false;
        return {};
    }

    [[nodiscard]] VpnAdapterResult stopAll() noexcept override
    {
        ++stopAllCalls;
        active = false;
        return {.error = stopAllError};
    }

    [[nodiscard]] VpnAdapterResult recover() noexcept override
    {
        active = false;
        return {};
    }

    [[nodiscard]] std::vector<VpnInstanceDescriptor>
    instances() const override
    {
        return active
            ? std::vector<VpnInstanceDescriptor>{{7U, receivedCandidate, 9U}}
            : std::vector<VpnInstanceDescriptor>{};
    }

    [[nodiscard]] std::optional<std::string> candidateId(
        VpnInstanceHandle handle) const noexcept override
    {
        return active && handle == 7U
            ? std::optional<std::string>{receivedCandidate}
            : std::nullopt;
    }

    [[nodiscard]] std::optional<std::uint64_t> interfaceLuid(
        VpnInstanceHandle handle) const noexcept override
    {
        return active && handle == 7U
            ? std::optional<std::uint64_t>{9U}
            : std::nullopt;
    }

    [[nodiscard]] VpnAdapterHealth health(
        VpnInstanceHandle handle) noexcept override
    {
        return {.engineHealthy = active && handle == 7U};
    }

    bool active{false};
    bool managed{false};
    std::optional<std::string> receivedHostname;
    devour::agent::WireGuardEndpoint receivedEndpoint;
    bool standbySupported{false};
    std::size_t standbyCalls{0U};
    VpnInstanceHandle promoted{0U};
    VpnInstanceHandle suspended{0U};
    VpnInstanceHandle resumed{0U};
    bool throwOnStart{false};
    VpnAdapterError startError{VpnAdapterError::None};
    VpnAdapterError stopAllError{VpnAdapterError::None};
    std::size_t startCalls{0U};
    std::size_t stopAllCalls{0U};
    std::string receivedCandidate;
    std::vector<std::uint8_t> receivedConfiguration;
};

[[nodiscard]] AgentProfileCandidate candidate(
    std::string protocol = "amneziawg",
    const CandidateTransport transport = CandidateTransport::Udp)
{
    return {
        .id = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
        .protocol = std::move(protocol),
        .transport = transport,
    };
}

void validTypedConfigurationStartsRuntime()
{
    const auto runtime = std::make_shared<FakeRuntime>();
    AmneziaWireGuardAdapter adapter(runtime);
    const auto result = adapter.create(candidate(), validConfiguration());
    const std::string rendered(
        runtime->receivedConfiguration.begin(),
        runtime->receivedConfiguration.end());
    expect(result.created() && runtime->startCalls == 1U &&
               runtime->receivedCandidate == candidate().id &&
               rendered.find("[Interface]\nPrivateKey = ") == 0U &&
               rendered.find("\nJc = 5\n") != std::string::npos &&
               rendered.find("\n[Peer]\n") != std::string::npos,
           "typed AWG config did not reach the runtime renderer");
}

void protocolAndConfigurationConfusionFailClosed()
{
    const auto runtime = std::make_shared<FakeRuntime>();
    AmneziaWireGuardAdapter adapter(runtime);
    expect(adapter.create(candidate("wg_adaptive"), validConfiguration()).error ==
               VpnAdapterError::InvalidConfiguration &&
               adapter.create(candidate("amneziawg", CandidateTransport::TcpTls),
                              validConfiguration()).error ==
                   VpnAdapterError::InvalidConfiguration &&
               adapter.create(candidate(), SecretBytes(
                    std::vector<std::uint8_t>{0x80U})).error ==
                   VpnAdapterError::InvalidConfiguration &&
               runtime->startCalls == 0U,
           "invalid protocol/configuration reached the AWG runtime");
}

void runtimeExceptionsCleanConservatively()
{
    const auto runtime = std::make_shared<FakeRuntime>();
    AmneziaWireGuardAdapter adapter(runtime);
    runtime->throwOnStart = true;
    expect(adapter.create(candidate(), validConfiguration()).error ==
               VpnAdapterError::AdapterCreationFailure &&
               runtime->stopAllCalls == 1U,
           "runtime exception bypassed AWG cleanup");
    runtime->stopAllError = VpnAdapterError::CleanupFailure;
    expect(adapter.create(candidate(), validConfiguration()).error ==
               VpnAdapterError::CleanupFailure,
           "failed AWG cleanup was hidden");
}
void standbyRequiresCapabilityAndKeepsLiveSlotOnFailure()
{
    const auto runtime = std::make_shared<FakeRuntime>();
    AmneziaWireGuardAdapter adapter(runtime);
    expect(!adapter.supportsStandby() && adapter.createStandby(candidate(), validConfiguration()).error == VpnAdapterError::BackendUnavailable &&
        runtime->standbyCalls == 0U, "unsupported runtime advertised or received a reserve");
    runtime->standbySupported = true;
    expect(adapter.supportsStandby() && adapter.createStandby(candidate(), validConfiguration()).created() && runtime->standbyCalls == 1U,
        "supported reserve did not use managed standby boundary");
    expect(adapter.promoteStandby(7U).succeeded() && adapter.suspendActive(8U).succeeded() && adapter.resumeActive(8U).succeeded() &&
        runtime->promoted == 7U && runtime->suspended == 8U && runtime->resumed == 8U, "role hooks lost exact instance handles");
    runtime->throwOnStart = true;
    expect(adapter.createStandby(candidate(), validConfiguration()).error == VpnAdapterError::AdapterCreationFailure &&
        runtime->active && runtime->stopAllCalls == 0U, "failed reserve destroyed the live runtime slot");
}

void managedHostnamesUseOnlyTheInjectedGuardedResolver()
{
    using devour::agent::WireGuardIpAddress;
    const auto runtime = std::make_shared<FakeRuntime>();
    runtime->managed = true;
    runtime->standbySupported = true;
    AmneziaWireGuardAdapter unavailable(runtime);
    expect(unavailable.create(candidate(), validConfiguration()).error == VpnAdapterError::EndpointResolutionFailure &&
        runtime->startCalls == 0U, "managed hostname fell back to runtime or process DNS without its guarded resolver");
    std::size_t resolves = 0U;
    bool fail = false;
    bool throws = false;
    bool invalid = false;
    AmneziaWireGuardAdapter adapter(runtime, [&](const std::string_view hostname) -> std::optional<WireGuardIpAddress> {
        ++resolves;
        expect(hostname == "wg-enx-01.example.net", "resolver received a different endpoint");
        if (throws) throw std::runtime_error("synthetic resolver failure");
        if (fail) return std::nullopt;
        if (invalid) return WireGuardIpAddress{.bytes = {127U, 0U, 0U, 1U}};
        return WireGuardIpAddress{.bytes = {198U, 51U, 100U, 9U}};
    });
    expect(adapter.create(candidate(), validConfiguration()).created() && resolves == 1U &&
        !runtime->receivedHostname && runtime->receivedEndpoint.address.bytes[0] == 198U,
        "managed AWG did not pass the resolved literal into typed runtime admission");
    const std::string rendered(runtime->receivedConfiguration.begin(), runtime->receivedConfiguration.end());
    expect(rendered.find("Endpoint = 198.51.100.9:51820\n") != std::string::npos &&
        rendered.find("wg-enx-01.example.net") == std::string::npos,
        "sealed quick configuration kept a hostname or disagreed with typed endpoint policy");
    const auto started = runtime->startCalls;
    for (unsigned refusal = 0U; refusal < 3U; ++refusal) {
        fail = refusal == 0U; invalid = refusal == 1U; throws = refusal == 2U;
        expect(adapter.createStandby(candidate(), validConfiguration()).error == VpnAdapterError::EndpointResolutionFailure &&
            runtime->startCalls == started && runtime->active && runtime->stopAllCalls == 0U,
            "failed hostname resolution started a helper or destroyed the live instance");
    }
}

} // namespace

int main()
{
    const std::vector<std::pair<std::string, std::function<void()>>> tests{
        {"valid runtime start", validTypedConfigurationStartsRuntime},
        {"confusion rejection", protocolAndConfigurationConfusionFailClosed},
        {"exception cleanup", runtimeExceptionsCleanConservatively},
        {"standby hooks and isolation", standbyRequiresCapabilityAndKeepsLiveSlotOnFailure},
        {"managed hostname guarded resolution", managedHostnamesUseOnlyTheInjectedGuardedResolver},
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
