#include "agent/VpnAdapter.h"

#include <functional>
#include <iostream>
#include <memory>
#include <optional>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>

namespace {

using devour::agent::AgentProfileCandidate;
using devour::agent::InvalidVpnInstanceHandle;
using devour::agent::IVpnAdapter;
using devour::agent::ProtocolEngineKind;
using devour::agent::VpnAdapterHealth;
using devour::agent::VpnAdapterRegistration;
using devour::agent::VpnAdapterRegistry;
using devour::agent::VpnAdapterResult;
using devour::agent::VpnInstanceDescriptor;
using devour::agent::VpnInstanceHandle;
using devour::agent::VpnInstanceResult;

void expect(const bool condition, const std::string& message)
{
    if (!condition) {
        throw std::runtime_error(message);
    }
}

class FakeAdapter final : public IVpnAdapter {
public:
    [[nodiscard]] std::size_t capacity() const noexcept override
    {
        return 1U;
    }

    [[nodiscard]] VpnInstanceResult create(
        const AgentProfileCandidate&,
        devour::profile::SecretBytes) override
    {
        return {.handle = 1U};
    }

    [[nodiscard]] VpnAdapterResult destroy(
        VpnInstanceHandle) noexcept override
    {
        return {};
    }

    [[nodiscard]] VpnAdapterResult destroyAll() noexcept override
    {
        ++destroyAllCalls;
        return {};
    }

    [[nodiscard]] VpnAdapterResult recover() noexcept override
    {
        ++recoverCalls;
        return {};
    }

    [[nodiscard]] std::vector<VpnInstanceDescriptor>
    instances() const override
    {
        return {};
    }

    [[nodiscard]] std::optional<std::string> candidateId(
        VpnInstanceHandle) const noexcept override
    {
        return std::nullopt;
    }

    [[nodiscard]] std::optional<std::uint64_t> interfaceLuid(
        VpnInstanceHandle) const noexcept override
    {
        return std::nullopt;
    }

    [[nodiscard]] VpnAdapterHealth health(
        VpnInstanceHandle) noexcept override
    {
        return {};
    }

    std::size_t destroyAllCalls{0U};
    std::size_t recoverCalls{0U};
};

void exactCodesResolveOnlyRegisteredEngines()
{
    const auto wireGuard = std::make_shared<FakeAdapter>();
    const auto hysteria = std::make_shared<FakeAdapter>();
    const VpnAdapterRegistry registry({
        {
            .engine = ProtocolEngineKind::Hysteria2,
            .adapter = hysteria,
        },
        {
            .engine = ProtocolEngineKind::WireGuard,
            .adapter = wireGuard,
        },
    });

    const std::vector<std::string> expected{
        "wg_adaptive",
        "hysteria2",
        "hy2_adaptive",
        "hy2_adaptive_lan",
        "hy2_xray",
        "hy2_xray_lan",
    };
    expect(registry.supportedProtocolCodes() == expected,
           "registry capability codes drifted from descriptors");
#if !defined(__ANDROID__)
    expect(!registry.adapterFor("hy2_client"),
           "mobile Hysteria alias changed desktop adapter capabilities");
#endif
    expect(registry.adapterFor("wg_adaptive") == wireGuard &&
               registry.adapterFor("hy2_xray_lan") == hysteria &&
               !registry.adapterFor("amneziawg") &&
               !registry.adapterFor("shadowsocks") &&
               !registry.adapterFor("vless_tls") &&
               !registry.adapterFor("wireguard") &&
               !registry.adapterFor("internal_future_protocol"),
           "registry guessed an alias or resolved the wrong engine");
}

void allEnginesCoverEveryExecutableDescriptor()
{
    const VpnAdapterRegistry registry({
        {ProtocolEngineKind::WireGuard, std::make_shared<FakeAdapter>()},
        {ProtocolEngineKind::AmneziaWireGuard,
         std::make_shared<FakeAdapter>()},
        {ProtocolEngineKind::XrayReality, std::make_shared<FakeAdapter>()},
        {ProtocolEngineKind::Hysteria2, std::make_shared<FakeAdapter>()},
        {ProtocolEngineKind::OpenVpn, std::make_shared<FakeAdapter>()},
    });
    const std::vector<std::string> expected{
        "wg_adaptive", "amneziawg", "xray_client", "vmess", "trojan",
        "shadowsocks", "vless_tls", "hysteria2", "hy2_adaptive",
        "hy2_adaptive_lan", "hy2_xray", "hy2_xray_lan", "openvpn",
    };
    expect(registry.supportedProtocolCodes() == expected,
           "not every executable descriptor has an adapter route");
}

void xrayEntryProtocolsShareOneEngineLifecycle()
{
    const auto xray = std::make_shared<FakeAdapter>();
    VpnAdapterRegistry registry({
        {ProtocolEngineKind::XrayReality, xray},
    });
    const std::vector<std::string> expected{
        "xray_client", "vmess", "trojan", "shadowsocks", "vless_tls",
    };
    expect(registry.supportedProtocolCodes() == expected,
           "Xray capability advertisement omitted an entry protocol");
    for (const auto& protocol : expected) {
        expect(registry.adapterFor(protocol) == xray,
               "Xray entry protocol did not resolve to the registered engine");
    }
    expect(!registry.adapterFor("xray") && !registry.adapterFor("vless") &&
               !registry.adapterFor("ss"),
           "Xray registry accepted an unimplemented or display-only alias");
    expect(registry.recoverAll().succeeded() &&
               registry.destroyAll().succeeded() &&
               xray->recoverCalls == 1U && xray->destroyAllCalls == 1U,
           "Xray protocol aliases duplicated shared engine lifecycle work");
}

void invalidRegistrationsFailClosed()
{
    bool nullRejected = false;
    try {
        static_cast<void>(VpnAdapterRegistry({
            {ProtocolEngineKind::WireGuard, {}},
        }));
    } catch (const std::invalid_argument&) {
        nullRejected = true;
    }

    const auto adapter = std::make_shared<FakeAdapter>();
    bool duplicateEngineRejected = false;
    try {
        static_cast<void>(VpnAdapterRegistry({
            {ProtocolEngineKind::WireGuard, adapter},
            {ProtocolEngineKind::WireGuard,
             std::make_shared<FakeAdapter>()},
        }));
    } catch (const std::invalid_argument&) {
        duplicateEngineRejected = true;
    }

    bool reusedAdapterRejected = false;
    try {
        static_cast<void>(VpnAdapterRegistry({
            {ProtocolEngineKind::WireGuard, adapter},
            {ProtocolEngineKind::OpenVpn, adapter},
        }));
    } catch (const std::invalid_argument&) {
        reusedAdapterRejected = true;
    }

    expect(nullRejected && duplicateEngineRejected && reusedAdapterRejected,
           "ambiguous adapter registry composition was accepted");
}

void globalLifecycleVisitsEveryRegisteredEngine()
{
    const auto wireGuard = std::make_shared<FakeAdapter>();
    const auto openVpn = std::make_shared<FakeAdapter>();
    VpnAdapterRegistry registry({
        {ProtocolEngineKind::WireGuard, wireGuard},
        {ProtocolEngineKind::OpenVpn, openVpn},
    });
    expect(registry.recoverAll().succeeded() &&
               registry.destroyAll().succeeded() &&
               wireGuard->recoverCalls == 1U &&
               openVpn->recoverCalls == 1U &&
               wireGuard->destroyAllCalls == 1U &&
               openVpn->destroyAllCalls == 1U &&
               !registry.hasInstances(),
           "global lifecycle skipped a registered engine");
}

} // namespace

int main()
{
    const std::vector<std::pair<std::string, std::function<void()>>> tests{
        {"exact codes", exactCodesResolveOnlyRegisteredEngines},
        {"all engines", allEnginesCoverEveryExecutableDescriptor},
        {"Xray entry protocols share one engine", xrayEntryProtocolsShareOneEngineLifecycle},
        {"invalid registrations", invalidRegistrationsFailClosed},
        {"global lifecycle", globalLifecycleVisitsEveryRegisteredEngine},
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
