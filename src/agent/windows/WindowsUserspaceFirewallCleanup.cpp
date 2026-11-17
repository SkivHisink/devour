#include "agent/windows/WindowsUserspaceFirewallCleanup.h"

#ifdef _WIN32

#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <netfw.h>
#include <oleauto.h>
#include <shlobj.h>
#include <knownfolders.h>

#include <algorithm>
#include <limits>
#include <optional>
#include <utility>
#include <vector>

namespace devour::agent {
namespace {

constexpr std::uint32_t MaximumFirewallRules = 16384U;

[[nodiscard]] std::optional<std::wstring> managedHysteriaPath() noexcept
{
    // ProgramData can live on another volume. Its removal boundary comes from
    // the OS known folder, never an environment variable or caller-chosen root.
    PWSTR raw = nullptr;
    const auto error = SHGetKnownFolderPath(FOLDERID_ProgramData, KF_FLAG_DEFAULT, nullptr, &raw);
    struct PathOwner {
        PWSTR value;
        ~PathOwner() { CoTaskMemFree(value); }
    } owner{raw};
    if (FAILED(error) || !raw) return std::nullopt;
    try {
        std::wstring path(raw);
        if (path.empty() || path.size() > 32700U) return std::nullopt;
        if (path.back() != L'\\') path += L'\\';
        path += L"DevourAgent\\engines\\hysteria2\\hysteria.exe";
        return path;
    } catch (...) { return std::nullopt; }
}

[[nodiscard]] bool sameWindowsText(const std::wstring_view left,
                                 const std::wstring_view right) noexcept
{
    if (left.size() != right.size() ||
        left.size() > static_cast<std::size_t>((std::numeric_limits<int>::max)())) return false;
    if (left.empty()) return true;
    return CompareStringOrdinal(left.data(), static_cast<int>(left.size()),
        right.data(), static_cast<int>(right.size()), TRUE) == CSTR_EQUAL;
}

[[nodiscard]] bool managedPath(const std::wstring_view path) noexcept
{
    // The runtime supplies its already validated installed executable path.
    // Deliberately do not expand environment variables or normalize aliases,
    // dot segments, device paths, reparse targets or arbitrary caller input.
    const auto expected = managedHysteriaPath();
    return expected && sameWindowsText(path, *expected);
}

[[nodiscard]] std::wstring expectedRuleName(const std::wstring_view path)
{
    std::wstring name = L"sing-tun (";
    name.append(path);
    name += L')';
    return name;
}

template <class T> class ComPtr final {
public:
    ComPtr() = default;
    ComPtr(const ComPtr&) = delete;
    ComPtr& operator=(const ComPtr&) = delete;
    ~ComPtr() { if (value_) value_->Release(); }
    [[nodiscard]] T* get() const noexcept { return value_; }
    [[nodiscard]] T* operator->() const noexcept { return value_; }
    [[nodiscard]] T** put() noexcept { return &value_; }
private:
    T* value_{nullptr};
};

class ScopedCom final {
public:
    ScopedCom() noexcept : result_(CoInitializeEx(nullptr, COINIT_MULTITHREADED)) {}
    ~ScopedCom() { if (SUCCEEDED(result_)) CoUninitialize(); }
    [[nodiscard]] bool ready() const noexcept {
        return SUCCEEDED(result_) || result_ == RPC_E_CHANGED_MODE;
    }
    [[nodiscard]] HRESULT result() const noexcept { return result_; }
private:
    HRESULT result_;
};

class ScopedBstr final {
public:
    ScopedBstr() = default;
    explicit ScopedBstr(const std::wstring_view value) noexcept
        : value_(SysAllocStringLen(value.data(), static_cast<UINT>(value.size()))) {}
    ScopedBstr(const ScopedBstr&) = delete;
    ScopedBstr& operator=(const ScopedBstr&) = delete;
    ~ScopedBstr() { SysFreeString(value_); }
    [[nodiscard]] BSTR get() const noexcept { return value_; }
    [[nodiscard]] BSTR* put() noexcept { return &value_; }
    [[nodiscard]] std::wstring_view view() const noexcept {
        return value_ ? std::wstring_view(value_, SysStringLen(value_)) : std::wstring_view{};
    }
private:
    BSTR value_{nullptr};
};

class ScopedVariant final {
public:
    ScopedVariant() noexcept { VariantInit(&value_); }
    ~ScopedVariant() { VariantClear(&value_); }
    [[nodiscard]] VARIANT* put() noexcept { return &value_; }
    [[nodiscard]] IUnknown* object() const noexcept {
        if (value_.vt == VT_DISPATCH) return value_.pdispVal;
        if (value_.vt == VT_UNKNOWN) return value_.punkVal;
        return nullptr;
    }
private:
    VARIANT value_{};
};

[[nodiscard]] WindowsUserspaceFirewallCleanupResult failed(
    const WindowsUserspaceFirewallCleanupState state, const std::uint32_t stage,
    const HRESULT error, const std::uint32_t matched = 0U) noexcept
{
    return {.state = state, .stage = stage, .nativeError = static_cast<std::uint32_t>(error),
        .matchedRules = matched};
}

struct RuleScan {
    WindowsUserspaceFirewallCleanupResult result{.state = WindowsUserspaceFirewallCleanupState::Absent};
    std::vector<std::wstring> names;
};

[[nodiscard]] RuleScan scanRules(INetFwRules& rules, const std::wstring_view path)
{
    RuleScan scan;
    const auto expectedName = expectedRuleName(path);
    ComPtr<IUnknown> unknown;
    auto error = rules.get__NewEnum(unknown.put());
    if (FAILED(error) || !unknown.get()) {
        scan.result = failed(WindowsUserspaceFirewallCleanupState::NativeFailure, 4U,
            FAILED(error) ? error : E_UNEXPECTED);
        return scan;
    }
    ComPtr<IEnumVARIANT> enumerator;
    error = unknown->QueryInterface(__uuidof(IEnumVARIANT),
        reinterpret_cast<void**>(enumerator.put()));
    if (FAILED(error) || !enumerator.get()) {
        scan.result = failed(WindowsUserspaceFirewallCleanupState::NativeFailure, 4U,
            FAILED(error) ? error : E_UNEXPECTED);
        return scan;
    }
    for (std::uint32_t count = 0U;; ++count) {
        ScopedVariant item;
        ULONG fetched = 0U;
        error = enumerator->Next(1U, item.put(), &fetched);
        if (error == S_FALSE && fetched == 0U) return scan;
        if (FAILED(error) || fetched != 1U || count >= MaximumFirewallRules || !item.object()) {
            scan.result = failed(WindowsUserspaceFirewallCleanupState::NativeFailure, 4U,
                FAILED(error) ? error : HRESULT_FROM_WIN32(ERROR_INVALID_DATA), scan.result.matchedRules);
            return scan;
        }
        ComPtr<INetFwRule> rule;
        error = item.object()->QueryInterface(__uuidof(INetFwRule), reinterpret_cast<void**>(rule.put()));
        if (FAILED(error) || !rule.get()) {
            scan.result = failed(WindowsUserspaceFirewallCleanupState::NativeFailure, 5U,
                FAILED(error) ? error : E_UNEXPECTED, scan.result.matchedRules);
            return scan;
        }
        ScopedBstr name;
        error = rule->get_Name(name.put());
        if (FAILED(error)) {
            scan.result = failed(WindowsUserspaceFirewallCleanupState::NativeFailure, 5U,
                error, scan.result.matchedRules);
            return scan;
        }
        if (!sameWindowsText(name.view(), expectedName)) continue;
        ++scan.result.matchedRules;
        ScopedBstr application;
        NET_FW_RULE_DIRECTION direction{};
        NET_FW_ACTION action{};
        long protocol = 0;
        error = rule->get_ApplicationName(application.put());
        if (SUCCEEDED(error)) error = rule->get_Direction(&direction);
        if (SUCCEEDED(error)) error = rule->get_Action(&action);
        if (SUCCEEDED(error)) error = rule->get_Protocol(&protocol);
        if (FAILED(error)) {
            scan.result = failed(WindowsUserspaceFirewallCleanupState::NativeFailure, 5U,
                error, scan.result.matchedRules);
            return scan;
        }
        const WindowsUserspaceFirewallRuleEvidence evidence{
            .name = std::wstring(name.view()), .applicationName = std::wstring(application.view()),
            .direction = static_cast<std::int32_t>(direction), .action = static_cast<std::int32_t>(action),
            .protocol = static_cast<std::int32_t>(protocol)};
        if (!windowsUserspaceLegacyFirewallRuleEligible(path, evidence)) {
            scan.result = failed(WindowsUserspaceFirewallCleanupState::Refused, 6U,
                HRESULT_FROM_WIN32(ERROR_INVALID_DATA), scan.result.matchedRules);
            return scan;
        }
        const std::wstring actualName(name.view());
        if (std::find(scan.names.begin(), scan.names.end(), actualName) == scan.names.end()) {
            scan.names.push_back(actualName);
        }
    }
}

} // namespace

bool windowsUserspaceLegacyFirewallRuleEligible(const std::wstring_view configuredEnginePath,
    const WindowsUserspaceFirewallRuleEvidence& evidence) noexcept
{
    try {
        return managedPath(configuredEnginePath) &&
            sameWindowsText(evidence.name, expectedRuleName(configuredEnginePath)) &&
            sameWindowsText(evidence.applicationName, configuredEnginePath) &&
            evidence.direction == NET_FW_RULE_DIR_IN && evidence.action == NET_FW_ACTION_ALLOW &&
            evidence.protocol == NET_FW_IP_PROTOCOL_TCP;
    } catch (...) { return false; }
}

WindowsUserspaceFirewallCleanupResult cleanupWindowsUserspaceLegacyFirewallRule(
    const std::filesystem::path& configuredEnginePath) noexcept
{
    try {
        const auto& path = configuredEnginePath.native();
        if (!managedPath(path)) {
            return failed(WindowsUserspaceFirewallCleanupState::Refused, 1U,
                HRESULT_FROM_WIN32(ERROR_BAD_PATHNAME));
        }
        const ScopedCom com;
        if (!com.ready()) return failed(WindowsUserspaceFirewallCleanupState::NativeFailure, 2U, com.result());
        ComPtr<INetFwPolicy2> policy;
        auto error = CoCreateInstance(__uuidof(NetFwPolicy2), nullptr, CLSCTX_INPROC_SERVER,
            __uuidof(INetFwPolicy2), reinterpret_cast<void**>(policy.put()));
        if (FAILED(error) || !policy.get()) {
            return failed(WindowsUserspaceFirewallCleanupState::NativeFailure, 3U,
                FAILED(error) ? error : E_UNEXPECTED);
        }
        ComPtr<INetFwRules> rules;
        error = policy->get_Rules(rules.put());
        if (FAILED(error) || !rules.get()) {
            return failed(WindowsUserspaceFirewallCleanupState::NativeFailure, 3U,
                FAILED(error) ? error : E_UNEXPECTED);
        }
        // Enumerate the entire set first: Remove operates by name, so every
        // duplicate of that name must prove the exact same ownership contract.
        const auto before = scanRules(*rules.get(), path);
        if (!before.result.cleaned() || before.names.empty()) return before.result;
        for (const auto& name : before.names) {
            const ScopedBstr nativeName(name);
            if (!nativeName.get()) return failed(WindowsUserspaceFirewallCleanupState::NativeFailure,
                7U, E_OUTOFMEMORY, before.result.matchedRules);
            error = rules->Remove(nativeName.get());
            if (FAILED(error)) return failed(WindowsUserspaceFirewallCleanupState::NativeFailure,
                7U, error, before.result.matchedRules);
        }
        const auto after = scanRules(*rules.get(), path);
        if (!after.result.cleaned()) return after.result;
        if (after.result.matchedRules != 0U) return failed(WindowsUserspaceFirewallCleanupState::NativeFailure,
            8U, HRESULT_FROM_WIN32(ERROR_BUSY), after.result.matchedRules);
        return {.state = WindowsUserspaceFirewallCleanupState::Removed,
            .matchedRules = before.result.matchedRules};
    } catch (...) {
        return failed(WindowsUserspaceFirewallCleanupState::NativeFailure, 9U, E_OUTOFMEMORY);
    }
}

} // namespace devour::agent

#endif
