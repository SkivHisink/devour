#pragma once

#ifdef _WIN32

#include "agent/WireGuardConfiguration.h"

#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace devour::agent {

struct WindowsLanDnsBinding;

enum class WindowsProfileDnsStage : std::uint32_t {
    Complete, InvalidBinding, GroupRead, GroupPolicy, TransactionLibrary, TransactionEntryPoint,
    TransactionCreate, LocalRead, ForeignRule, DeleteRule, CreateRule, WriteOwner, WriteServers,
    WriteVersion, WriteOptions, WriteNamespace, Commit, OpenServiceManager, OpenDnsService,
    ReloadDns, LoadDnsApi, LoadFlushFunction, FlushDns, Unexpected,
};

struct WindowsProfileDnsResult {
    WindowsProfileDnsStage stage{WindowsProfileDnsStage::Complete};
    std::uint32_t error{};

    explicit operator bool() const noexcept { return stage == WindowsProfileDnsStage::Complete; }
};

struct WindowsProfileDnsRule {
    std::wstring name;
    std::wstring servers;

    bool operator==(const WindowsProfileDnsRule&) const noexcept = default;
};

[[nodiscard]] bool windowsOwnsProfileDnsRule(std::wstring_view marker) noexcept;

// The caller orders proven underlays by route preference. The first owner of
// a duplicated namespace wins. A more specific namespace is a separate rule.
[[nodiscard]] std::optional<std::vector<WindowsProfileDnsRule>> makeWindowsProfileDnsRules(
    std::span<const WireGuardIpAddress> profileServers, std::span<const WindowsLanDnsBinding> lanBindings, bool loopback);

// Owns only Devour's native full-tunnel NRPT rows. A successful call confirms
// that Dnscache accepted the refresh after the registry transaction committed.
class WindowsProfileDnsPolicy final {
public:
    [[nodiscard]] static WindowsProfileDnsResult publish(std::span<const WireGuardIpAddress> profileServers,
        std::span<const WindowsLanDnsBinding> lanBindings, bool loopback) noexcept;
    [[nodiscard]] static WindowsProfileDnsResult clear() noexcept;
    [[nodiscard]] static WindowsProfileDnsResult cleanup() noexcept;
};

} // namespace devour::agent

#endif
