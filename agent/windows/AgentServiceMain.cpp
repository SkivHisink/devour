#include "agent/LocalAgentContract.h"
#include "agent/AmneziaWireGuardAdapter.h"
#include "agent/Hysteria2Adapter.h"
#include "agent/Hysteria2ClientConfig.h"
#include "agent/OpenVpnAdapter.h"
#include "agent/OpenVpnClientConfig.h"
#include "agent/VpnAdapter.h"
#include "agent/XrayRealityAdapter.h"
#include "agent/XrayRealityClientConfig.h"
#include "agent/windows/WindowsAmneziaWireGuardRuntime.h"
#include "agent/windows/WindowsAgentManagedAwgRuntime.h"
#include "agent/windows/WindowsDpapiAgentEncryptionIdentityStore.h"
#include "agent/windows/WindowsHysteria2Runtime.h"
#include "agent/windows/WindowsHysteria2RuntimePool.h"
#include "agent/windows/WindowsOpenVpnRuntime.h"
#include "agent/OpenVpnLanSession.h"
#include "agent/windows/WindowsXrayRealityRuntime.h"
#include "agent/windows/WindowsXrayRealityRuntimePool.h"
#include "agent/windows/WindowsUserspaceRuntimeSupport.h"
#include "agent/windows/WindowsUserspaceAdapterCleanup.h"
#include "agent/windows/WindowsUserspaceFirewallCleanup.h"
#include "agent/windows/WindowsRuntimeRecoveryInspection.h"
#include "agent/windows/WindowsUserspaceReserveProbe.h"
#include "agent/windows/WindowsNamedPipeAgent.h"
#include "agent/windows/WindowsNamedPipeBudget.h"
#include "agent/windows/WindowsClientUsersPolicy.h"
#include "agent/windows/WindowsAgentBootstrap.h"
#include "agent/windows/WindowsClientRuntimeTrust.h"
#include "agent/windows/WindowsBootstrapFailureCleanup.h"
#include "agent/windows/WindowsAgentServiceLifetime.h"
#include "agent/windows/WindowsBootstrapProtectionRelease.h"
#include "agent/windows/WindowsOfflineOwnerStop.h"
#include "agent/windows/WindowsOwnerCleanupWake.h"
#include "agent/windows/WindowsRestoredConnectionPolicy.h"
#include "agent/windows/WindowsSignInLaunch.h"
#include "agent/windows/WindowsUpdateLaunch.h"
#include "agent/windows/WindowsClientUserScopeRouter.h"
#include "agent/windows/WindowsProcessIdentity.h"
#include "agent/windows/WindowsStageProfileJournal.h"
#include "agent/windows/WindowsTunnelHealthProbe.h"
#include "agent/windows/WindowsWireGuardIpHelperApi.h"
#include "agent/windows/WindowsWireGuardNetworkJournal.h"
#include "agent/windows/WindowsWireGuardNetworkPolicy.h"
#include "agent/windows/WindowsWireGuardNtAdapter.h"
#include "agent/windows/WindowsWireGuardSession.h"
#include "agent/windows/WindowsTrafficJournalEtw.h"
#include "agent/windows/WindowsTrafficJournalObserver.h"
#include "agent/windows/WindowsConnectionDiagnosticSession.h"
#include "agent/windows/WindowsConnectionDiagnosticService.h"
#include "agent/windows/WindowsProtectionRuntime.h"
#include "agent/windows/WindowsUpdateAuthorizationBackend.h"
#include "client/UpdateProductionTrustConfiguration.h"
#include "agent/windows/WindowsProtectionLifecycleGate.h"
#include "agent/windows/WindowsDiagnosticNativeOperations.h"
#include "agent/windows/WindowsStandbyRollbackCleanup.h"
#include "agent/ProfileValidityProof.h"
#include "agent/ProtectionJournalCodec.h"
#include "agent/windows/WindowsWireGuardSessionJournal.h"
#include "agent/windows/WindowsWireGuardStandbyJournal.h"
#include "agent/windows/WindowsWireGuardWfpLeakGuard.h"
#include "agent/windows/WindowsPrivateReceipt.h"
#include "agent/windows/WindowsInverseDns.h"
#include "agent/windows/WindowsNativeDnsSupervisor.h"
#include "agent/windows/WindowsPeriodicObservation.h"
#include "agent/windows/WindowsProfileDnsPolicy.h"
#include "agent/windows/WindowsSplitPolicyDiagnostics.h"
#include "agent/windows/WindowsInversePolicyService.h"
#include "agent/windows/WindowsWireGuardRoutingRules.h"
#include "agent/windows/WindowsXrayRoutingSnapshot.h"
#include "failover/windows/WindowsNetworkScope.h"
#include "diagnostics/DiagnosticLog.h"
#include "diagnostics/DiagnosticLogSwitch.h"
#include "diagnostics/DiagnosticSpan.h"
#include "diagnostics/DiagnosticPhaseLog.h"
#include "profile/OpenSslCrypto.h"

#ifdef _WIN32

#define NOMINMAX
#include <winsock2.h>
#include <windows.h>
#include <ws2tcpip.h>
#include <netioapi.h>
#include <objbase.h>
#include <shlobj.h>
#include <cfgmgr32.h>
#include "OpenVpnPreflightManifest.h"

#pragma comment(lib, "ole32.lib")

#include <algorithm>
#include <cstdio>
#include <array>
#include <atomic>
#include <chrono>
#include <csignal>
#include <condition_variable>
#include <openssl/rand.h>
#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <memory>
#include <map>
#include <limits>
#include <optional>
#include <stdexcept>
#include <string>
#include <string_view>
#include <thread>
#include <utility>
#include <vector>

namespace {

#ifndef DEVOUR_AMNEZIAWG_WINDOWS_TUNNEL_SHA256
#error "The Windows privileged agent requires an exact AmneziaWG engine pin"
#endif
#ifndef DEVOUR_AMNEZIAWG_WINDOWS_WINTUN_SHA256
#error "The Windows privileged agent requires an exact Wintun runtime pin"
#endif
#ifndef DEVOUR_HYSTERIA_WINDOWS_SHA256
#error "The Windows privileged agent requires an exact Hysteria engine pin"
#endif
#ifndef DEVOUR_XRAY_WINDOWS_SHA256
#error "The Windows privileged agent requires an exact Xray engine pin"
#endif
#ifndef DEVOUR_XRAY_WINDOWS_WINTUN_SHA256
#error "The Windows privileged agent requires an exact Xray Wintun pin"
#endif
#ifndef DEVOUR_OPENVPN_WINDOWS_SHA256
#error "The Windows privileged agent requires an exact OpenVPN engine pin"
#endif
#ifndef DEVOUR_OPENVPN_WINDOWS_LIBCRYPTO_SHA256
#error "The Windows privileged agent requires an exact OpenVPN libcrypto pin"
#endif
#ifndef DEVOUR_OPENVPN_WINDOWS_LIBSSL_SHA256
#error "The Windows privileged agent requires an exact OpenVPN libssl pin"
#endif
#ifndef DEVOUR_OPENVPN_WINDOWS_PKCS11_SHA256
#error "The Windows privileged agent requires an exact OpenVPN PKCS11 pin"
#endif
#ifndef DEVOUR_OPENVPN_WINDOWS_VCRUNTIME_SHA256
#error "The Windows privileged agent requires an exact OpenVPN VC runtime pin"
#endif

constexpr wchar_t ServiceName[] = L"DevourVpnAgent";
constexpr wchar_t RemoveOwnedWfpPolicyArgument[] =
    L"--remove-owned-wfp-policy";
constexpr wchar_t PrepareRollbackStateArgument[] =
    L"--prepare-rollback-state";
constexpr wchar_t PrepareProtectionUninstallArgument[] = L"--prepare-protection-uninstall";
constexpr wchar_t RegistryPath[] = L"SOFTWARE\\Devour\\VpnAgent";
constexpr std::size_t MaximumRegistryStringBytes = 2048U;
constexpr std::string_view AmneziaWireGuardTunnelSha256 =
    DEVOUR_AMNEZIAWG_WINDOWS_TUNNEL_SHA256;
constexpr std::string_view AmneziaWireGuardWintunSha256 =
    DEVOUR_AMNEZIAWG_WINDOWS_WINTUN_SHA256;
constexpr std::string_view HysteriaWindowsSha256 =
    DEVOUR_HYSTERIA_WINDOWS_SHA256;
constexpr std::string_view XrayWindowsSha256 = DEVOUR_XRAY_WINDOWS_SHA256;
constexpr std::string_view XrayWindowsWintunSha256 =
    DEVOUR_XRAY_WINDOWS_WINTUN_SHA256;
constexpr std::string_view OpenVpnWindowsSha256 =
    DEVOUR_OPENVPN_WINDOWS_SHA256;
constexpr std::string_view OpenVpnWindowsLibCryptoSha256 =
    DEVOUR_OPENVPN_WINDOWS_LIBCRYPTO_SHA256;
constexpr std::string_view OpenVpnWindowsLibSslSha256 =
    DEVOUR_OPENVPN_WINDOWS_LIBSSL_SHA256;
constexpr std::string_view OpenVpnWindowsPkcs11Sha256 =
    DEVOUR_OPENVPN_WINDOWS_PKCS11_SHA256;
constexpr std::string_view OpenVpnWindowsVcRuntimeSha256 =
    DEVOUR_OPENVPN_WINDOWS_VCRUNTIME_SHA256;

std::atomic<bool> StopRequested{false};
// Set only for a Windows shutdown, as opposed to a stop someone asked for.
std::atomic<bool> SystemShutdown{false};
// Internal failures also set StopRequested. Only an actual SCM control makes
// the durable orderly-stop receipt; a crash/failure must remain recoverable.
std::atomic<bool> ServiceStopControlReceived{false};
std::atomic<std::weak_ptr<devour::agent::WindowsWireGuardSession>> ServicePrimarySession;
std::atomic<std::weak_ptr<devour::agent::SignInQueue>> ServiceSignIns;
SERVICE_STATUS_HANDLE ServiceStatusHandle = nullptr;
devour::agent::WindowsBootstrapReason BootstrapReason = devour::agent::WindowsBootstrapReason::Configuration;
const devour::agent::WindowsPreparedBootstrap* PreparedConfiguration = nullptr;
devour::agent::WindowsOpenVpnPreflightTrust openVpnPreflightTrust()
{
    devour::agent::WindowsOpenVpnPreflightTrust trust;
    trust.manifestExpected=nlohmann::json::parse(DevourOpenVpnPreflightManifest);
    if(trust.manifestExpected.empty())return trust;
    trust.installerSha256=trust.manifestExpected.at("installerSha256").get<std::string>();
    trust.installerBytes=trust.manifestExpected.at("installerBytes").get<std::uint64_t>();
    PWSTR root{};
    if(SHGetKnownFolderPath(FOLDERID_ProgramFiles,KF_FLAG_DEFAULT,nullptr,&root)==S_OK){
        trust.runtimeDirectory=std::filesystem::path(root)/L"OpenVPN"/L"bin";CoTaskMemFree(root);
    }
    return trust;
}
std::optional<std::wstring> preparedString(const wchar_t* name)
{ return PreparedConfiguration ? devour::agent::windowsPreparedBootstrapString(*PreparedConfiguration,name) : std::nullopt; }

// "release-protection:<uuid v4>", the key a client sends for the same release.
[[nodiscard]] std::string stopReleaseKey()
{
    GUID value{};
    if (CoCreateGuid(&value) != S_OK) {
        return {};
    }
    char text[37]{};
    std::snprintf(text, sizeof(text),
        "%08lx-%04hx-%04hx-%02x%02x-%02x%02x%02x%02x%02x%02x",
        static_cast<unsigned long>(value.Data1), value.Data2, value.Data3,
        value.Data4[0], value.Data4[1], value.Data4[2], value.Data4[3],
        value.Data4[4], value.Data4[5], value.Data4[6], value.Data4[7]);
    return std::string("release-protection:") + text;
}

// The only text fallback is developer-controlled diagnostics: fixed setting
// names and numeric Win32 errors, never configuration values or exception text.
// In particular, do not append a file beside the service executable: it has no
// bounded rotation or independently verified private directory/owner contract.
std::filesystem::path RuntimeStartupIdentityDirectory;
void persistRuntimeStartupDetail(const std::string_view fallbackObject,
    const std::string_view fallbackOperation) noexcept
{
    try {
        if (RuntimeStartupIdentityDirectory.empty()) return;
        const auto image = devour::agent::currentProcessImageSha256();
        if (!image || image->size() != 64U) return;
        auto canonicalImage = *image;
        for (auto& digit : canonicalImage) {
            if (digit >= 'A' && digit <= 'F') digit = static_cast<char>(digit - 'A' + 'a');
            else if (!((digit >= 'a' && digit <= 'f') || (digit >= '0' && digit <= '9'))) return;
        }
        const auto inspected = devour::agent::inspectWindowsRuntimeRecoveryReadOnly(RuntimeStartupIdentityDirectory);
        const auto& detail = inspected.detail;
        const bool haveDetail = detail.state != devour::agent::WindowsRuntimeRecoveryObservationState::Clear;
        FILETIME time{};
        GetSystemTimeAsFileTime(&time);
        const auto stamp = (static_cast<std::uint64_t>(time.dwHighDateTime) << 32U) | time.dwLowDateTime;
        // Only fixed enum names and numeric observations are persisted. In
        // particular zero means no native error was captured, never a stale
        // GetLastError from an unrelated operation.
        const auto bytes = nlohmann::json{{"magic", "RB_BOOT_DETAIL1"},
            {"image_sha256", canonicalImage}, {"timestamp_filetime", stamp},
            {"process_id", GetCurrentProcessId()},
            {"object", std::string(haveDetail ? devour::agent::windowsRuntimeRecoveryObjectName(detail.object) : fallbackObject)},
            {"operation", std::string(haveDetail ? devour::agent::windowsRuntimeRecoveryOperationName(detail.operation) : fallbackOperation)},
            {"store_error", haveDetail ? detail.storeError : 0U},
            {"failure_stage", haveDetail ? detail.failureStage : 0U},
            {"win32", haveDetail ? detail.win32Error : 0U}}.dump();
        // The diagnostics logger directory has its own ACL contract. The
        // identity root is already admitted by the strict private-state writer.
        if (bytes.size() > 1024U || !devour::agent::writeWindowsSystemPrivateBlobAtomic(
                RuntimeStartupIdentityDirectory / L"bootstrap-detail-current.json",
                std::span<const std::uint8_t>(reinterpret_cast<const std::uint8_t*>(bytes.data()), bytes.size())))
            OutputDebugStringW(L"Devour bounded bootstrap detail publication unavailable.\n");
    } catch (...) {
        OutputDebugStringW(L"Devour bounded bootstrap detail unavailable.\n");
    }
}
void logStartupFailure(const wchar_t* const reason,
    const std::string_view object = "RuntimeRecovery", const std::string_view operation = "Recover") noexcept
{
    if (BootstrapReason == devour::agent::WindowsBootstrapReason::RuntimeRecovery)
        persistRuntimeStartupDetail(object, operation);
    devour::diagnostics::record(devour::diagnostics::Event::BootstrapResult, {
        {devour::diagnostics::Field::Success, 0U},
        {devour::diagnostics::Field::BootstrapReason, static_cast<unsigned>(BootstrapReason)},
    });
    OutputDebugStringW(L"Devour agent startup failure: ");
    OutputDebugStringW(reason);
    OutputDebugStringW(L"\n");
}

class AgentDiagnosticsLifetime final {
public:
    void start(const std::filesystem::path& identityDirectory) noexcept
    {
        bool started = false;
        try {
            RuntimeStartupIdentityDirectory = identityDirectory;
            started = log_.start({
                .directory = identityDirectory / L"diagnostics",
                .role = devour::diagnostics::Role::Agent,
                .maximumFileBytes = devour::diagnostics::AgentDiagnosticFileBytes,
                .decisionFileBytes = devour::diagnostics::WindowsDecisionFileBytes,
            }, devour::agent::LocalAgentProtocolVersion);
        } catch (...) {
        }
        if (!started) OutputDebugStringW(L"Devour agent diagnostics unavailable; safety enforcement continues.\n");
        // The handlers do nothing while the log is off, and it can be turned
        // on later without another process-wide change.
        previousExceptionFilter_ = SetUnhandledExceptionFilter(flushUnhandledException);
        previousAbortHandler_ = std::signal(SIGABRT, flushAbort);
        handlersInstalled_ = true;
        devour::diagnostics::record(devour::diagnostics::Event::BootstrapStarted);
    }

    [[nodiscard]] bool setEnabled(const bool enabled) noexcept { return log_.setEnabled(enabled); }
    [[nodiscard]] bool erase() noexcept { return log_.erase(); }

    void observeFailure() noexcept
    {
        if (!writeFailureReported_ && devour::diagnostics::status().writeFailed) {
            writeFailureReported_ = true;
            OutputDebugStringW(L"Devour agent diagnostic storage failed; safety enforcement continues.\n");
        }
    }

    ~AgentDiagnosticsLifetime()
    {
        // This owner is declared before configuration/runtime owners, so
        // all safety cleanup and watchdog joins happen before logger drain.
        log_.stop();
        if (handlersInstalled_) {
            SetUnhandledExceptionFilter(previousExceptionFilter_);
            if (previousAbortHandler_ != SIG_ERR) std::signal(SIGABRT, previousAbortHandler_);
        }
    }
private:
    static LONG WINAPI flushUnhandledException(EXCEPTION_POINTERS*) noexcept
    {
        (void)devour::diagnostics::flushForCrash();
        return EXCEPTION_CONTINUE_SEARCH;
    }

    static void __cdecl flushAbort(int) noexcept
    {
        (void)devour::diagnostics::flushForCrash();
        // The CRT continues its normal abort path after the handler returns.
    }

    LPTOP_LEVEL_EXCEPTION_FILTER previousExceptionFilter_{};
    using AbortHandler = void (__cdecl*)(int);
    AbortHandler previousAbortHandler_{SIG_ERR};
    // Present while the user keeps the log off.
    [[nodiscard]] static std::filesystem::path offMarker()
    { return RuntimeStartupIdentityDirectory / L"diagnostics-off-v1"; }
    [[nodiscard]] static bool storeOff(const bool off)
    {
        if (off) {
            constexpr std::string_view text = "RB_DIAGNOSTICS_OFF1\n";
            return devour::agent::writeWindowsSystemPrivateBlobAtomic(offMarker(),
                std::span(reinterpret_cast<const std::uint8_t*>(text.data()), text.size()));
        }
        std::error_code error;
        (void)std::filesystem::remove(offMarker(), error);
        return !error;
    }
    devour::diagnostics::DiagnosticLogSwitch log_{
        [] { std::error_code error; return std::filesystem::exists(offMarker(), error); }, storeOff};
    bool handlersInstalled_{false};
    bool writeFailureReported_{false};
};

// Names the adapter error behind a failed recovery.
//
// The session already carries the reason; it just never reached anywhere a
// person could read it. Every one of these points at a different thing to go
// and check, so collapsing them into "recovery failed" throws away the only
// part of the message that decides what to do next.
void logWireGuardRecoveryFailure(
    const devour::agent::WindowsWireGuardAdapterError error) noexcept
{
    devour::diagnostics::record(devour::diagnostics::Event::RuntimeFailure, {
        {devour::diagnostics::Field::Error, static_cast<std::uint64_t>(error)},
    });
    const wchar_t* reason;
    switch (error) {
    case devour::agent::WindowsWireGuardAdapterError::None:
        reason = L"none reported: the failure was in the session, not the "
                 L"adapter (journal or health probe)";
        break;
    case devour::agent::WindowsWireGuardAdapterError::AlreadyActive:
        reason = L"an adapter instance is already active";
        break;
    case devour::agent::WindowsWireGuardAdapterError::BackendUnavailable:
        reason = L"wireguard.dll did not load or is missing an entry point";
        break;
    case devour::agent::WindowsWireGuardAdapterError::InvalidConfiguration:
        reason = L"the adapter configuration was rejected";
        break;
    case devour::agent::WindowsWireGuardAdapterError::NativePackingFailure:
        reason = L"the native configuration could not be packed";
        break;
    case devour::agent::WindowsWireGuardAdapterError::AdapterCreationFailure:
        reason = L"the adapter could not be created (driver install or "
                 L"privilege)";
        break;
    case devour::agent::WindowsWireGuardAdapterError::ConfigurationFailure:
        reason = L"the adapter refused its configuration";
        break;
    case devour::agent::WindowsWireGuardAdapterError::NetworkGuardFailure:
        reason = L"the WFP leak guard could not be installed";
        break;
    case devour::agent::WindowsWireGuardAdapterError::AdapterStateFailure:
        reason = L"the adapter would not change state";
        break;
    case devour::agent::WindowsWireGuardAdapterError::NetworkCommitFailure:
        reason = L"routes or DNS could not be committed";
        break;
    case devour::agent::WindowsWireGuardAdapterError::ObservationFailure:
        reason = L"the adapter could not be observed after the change";
        break;
    case devour::agent::WindowsWireGuardAdapterError::CleanupFailure:
        reason = L"a previous adapter could not be cleaned up";
        break;
    case devour::agent::WindowsWireGuardAdapterError::EndpointResolutionFailure:
        reason = L"the endpoint could not be resolved";
        break;
    default:
        reason = L"unknown";
        break;
    }
    std::array<wchar_t, 320> message{};
    if (_snwprintf_s(
            message.data(),
            message.size(),
            _TRUNCATE,
            L"wireguard: startup recovery failed, adapterError=%u (%s)",
            static_cast<unsigned>(error),
            reason) > 0) {
        logStartupFailure(message.data(), "WireGuardRecovery");
    }
}

class UniqueRegistryKey final {
public:
    explicit UniqueRegistryKey(
        HKEY key = nullptr) noexcept
        : key_(key)
    {
    }

    UniqueRegistryKey(const UniqueRegistryKey&) = delete;
    UniqueRegistryKey& operator=(const UniqueRegistryKey&) = delete;

    ~UniqueRegistryKey()
    {
        if (key_ != nullptr) {
            RegCloseKey(key_);
        }
    }

    [[nodiscard]] HKEY get() const noexcept
    {
        return key_;
    }

private:
    HKEY key_;
};

// The Win32 status behind a rejected value. Without it, "PipeName is missing"
// is indistinguishable from "PipeName is present and this code is wrong about
// how to read it", which is a difference worth one line of log.
void logRegistryReadFailure(
    const wchar_t* const valueName,
    const wchar_t* const stage,
    const LONG status,
    const DWORD bytes) noexcept
{
    std::array<wchar_t, 256> message{};
    if (_snwprintf_s(
            message.data(),
            message.size(),
            _TRUNCATE,
            L"configuration: %s (%s) failed, status=%ld bytes=%lu",
            valueName,
            stage,
            status,
            bytes) > 0) {
        logStartupFailure(message.data());
    }
}

[[nodiscard]] std::optional<std::wstring> readRegistryString(
    const HKEY key, const wchar_t* valueName)
{
    if(PreparedConfiguration)return preparedString(valueName);
    DWORD bytes = 0;
    const DWORD flags = RRF_RT_REG_SZ | RRF_NOEXPAND;
    const LONG sized =
        RegGetValueW(key, nullptr, valueName, flags, nullptr, nullptr, &bytes);
    if (sized != ERROR_SUCCESS || bytes < sizeof(wchar_t) ||
        bytes > MaximumRegistryStringBytes ||
        bytes % sizeof(wchar_t) != 0U) {
        logRegistryReadFailure(valueName, L"size query", sized, bytes);
        return std::nullopt;
    }

    std::vector<wchar_t> buffer(bytes / sizeof(wchar_t), L'\0');
    const LONG fetched = RegGetValueW(
        key, nullptr, valueName, flags, nullptr, buffer.data(), &bytes);
    if (fetched != ERROR_SUCCESS || buffer.empty() ||
        buffer.back() != L'\0') {
        logRegistryReadFailure(valueName, L"read", fetched, bytes);
        return std::nullopt;
    }
    // Strip every trailing terminator, not one.
    //
    // RegGetValueW guarantees the result is terminated and appends a null when
    // the stored data does not end in one -- but it does not check whether the
    // stored data already did. Anything written the ordinary way (PowerShell's
    // New-ItemProperty, reg.exe, RegSetValueEx with the terminator counted)
    // stores its own null, so the returned buffer routinely ends in two. Taking
    // exactly one off left the other looking like a null in the middle of the
    // string, and this function rejected every correctly written value on the
    // machine. The service then failed to start with ERROR_INVALID_DATA, which
    // reads as "the installer wrote something wrong" and is why this took a
    // while to find.
    while (!buffer.empty() && buffer.back() == L'\0') {
        buffer.pop_back();
    }
    // An interior null is still refused: it means the value was not a plain
    // string, and silently truncating it would be worse than not starting.
    if (buffer.empty() || std::ranges::find(buffer, L'\0') != buffer.end()) {
        logRegistryReadFailure(valueName, L"content", ERROR_SUCCESS, bytes);
        return std::nullopt;
    }
    return std::wstring(buffer.begin(), buffer.end());
}

[[nodiscard]] std::optional<std::string> narrowAscii(
    const std::optional<std::wstring>& value)
{
    if (!value.has_value()) {
        return std::nullopt;
    }
    std::string result;
    result.reserve(value->size());
    for (const wchar_t character : *value) {
        if (character < 0 || character > 0x7f) {
            return std::nullopt;
        }
        result.push_back(static_cast<char>(character));
    }
    return result;
}

[[nodiscard]] std::optional<bool> readRegistryBoolean(
    const HKEY key, const wchar_t* valueName)
{
    if(PreparedConfiguration){try{const std::wstring name(valueName);const auto& e=PreparedConfiguration->values.at(std::string(name.begin(),name.end()));
        if(e.at("type")!="DWord"||!e.at("value").is_number_integer())return {};
        const auto v=e.at("value").get<int>();if(v<0||v>1)return {};return v==1;
    }catch(...){return {};}}
    DWORD value = 0U;
    DWORD bytes = sizeof(value);
    const LONG result = RegGetValueW(
        key, nullptr, valueName, RRF_RT_REG_DWORD, nullptr, &value, &bytes);
    if (result == ERROR_FILE_NOT_FOUND) {
        return false;
    }
    if (result != ERROR_SUCCESS || bytes != sizeof(value) || value > 1U) {
        return std::nullopt;
    }
    return value == 1U;
}

[[nodiscard]] std::optional<
    std::array<std::uint8_t, devour::agent::WireGuardNtGuidBytes>>
readRegistryAdapterGuid(
    const HKEY key, const wchar_t* valueName)
{
    if(PreparedConfiguration){try{const std::wstring name(valueName);const auto& e=PreparedConfiguration->values.at(std::string(name.begin(),name.end()));
        if(e.at("type")!="Binary")return {};return e.at("value").get<std::array<std::uint8_t,16>>();
    }catch(...){return {};}}
    std::array<std::uint8_t, devour::agent::WireGuardNtGuidBytes> value{};
    DWORD bytes = static_cast<DWORD>(value.size());
    if (RegGetValueW(key,
                     nullptr,
                     valueName,
                     RRF_RT_REG_BINARY,
                     nullptr,
                     value.data(),
                     &bytes) != ERROR_SUCCESS ||
        bytes != value.size()) {
        return std::nullopt;
    }
    return value;
}

struct WireGuardServiceConfiguration {
    devour::agent::WindowsWireGuardNtLibraryConfiguration library;
    devour::agent::WindowsWireGuardNtAdapterConfiguration adapter;
};

// tapctl/provisioning records canonical braced GUID strings. Convert the first
// three UUID fields to Windows' native byte order before comparing to IP Helper.
[[nodiscard]] std::optional<std::array<std::uint8_t, 16>>
readRegistryOpenVpnOwnedGuid(const HKEY key, const wchar_t* valueName)
{
    if(PreparedConfiguration)return devour::agent::windowsPreparedBootstrapOwnedGuid(*PreparedConfiguration,valueName);
    const auto text = narrowAscii(readRegistryString(key, valueName));
    if (!text || text->size() != 38U || text->front() != '{' || text->back() != '}') {
        return std::nullopt;
    }
    auto guid = devour::failover::parseCanonicalNetworkGuid(
        std::string_view(*text).substr(1U, 36U));
    if (!guid) return std::nullopt;
    std::reverse(guid->begin(), guid->begin() + 4);
    std::reverse(guid->begin() + 4, guid->begin() + 6);
    std::reverse(guid->begin() + 6, guid->begin() + 8);
    return guid;
}

struct AmneziaWireGuardServiceConfiguration {
    devour::agent::WindowsAmneziaWireGuardTunnelLibraryConfiguration library;
};

struct Hysteria2ServiceConfiguration {
    devour::agent::WindowsHysteria2RuntimeConfiguration runtime;
};

struct XrayRealityServiceConfiguration {
    devour::agent::WindowsXrayRealityRuntimeConfiguration runtime;
};

struct OpenVpnServiceConfiguration {
    devour::agent::WindowsOpenVpnRuntimeConfiguration runtime;
};

struct HelperServiceConfiguration {
    std::filesystem::path identityDirectory;
    devour::agent::WindowsAmneziaWireGuardTunnelLibraryConfiguration library;
};

struct CommonTunnelConfiguration {
    devour::agent::WindowsTunnelHealthProbeConfiguration healthProbe;
};

struct ServiceConfiguration {
    std::optional<devour::agent::WindowsClientUserPolicy> userPolicy;
    devour::agent::WindowsNamedPipeServerConfiguration server;
    std::filesystem::path identityDirectory;
    std::optional<WireGuardServiceConfiguration> wireGuard;
    std::optional<AmneziaWireGuardServiceConfiguration> amneziaWireGuard;
    std::optional<Hysteria2ServiceConfiguration> hysteria2;
    std::optional<XrayRealityServiceConfiguration> xrayReality;
    std::optional<OpenVpnServiceConfiguration> openVpn;
    std::optional<OpenVpnServiceConfiguration> openVpnLan;
    std::optional<CommonTunnelConfiguration> tunnel;
    std::vector<devour::agent::ProtocolEngineKind> unavailableEngines;
    std::vector<std::pair<devour::agent::ProtocolEngineKind, std::string>> unavailableEngineReasons;
};

void publishUnavailableProtocolCapabilities(ServiceConfiguration& configuration)
{
    using namespace devour::agent;
    auto& capabilities = configuration.server.capabilities;
    capabilities.unavailableProtocols.clear();
    for (const auto& descriptor : protocolDescriptors()) {
        if (std::ranges::find(capabilities.supportedProtocols, descriptor.code) != capabilities.supportedProtocols.end() ||
            std::ranges::find(configuration.unavailableEngines, descriptor.engine) == configuration.unavailableEngines.end())
            continue;
        const auto reason = std::ranges::find(configuration.unavailableEngineReasons, descriptor.engine,
            &std::pair<ProtocolEngineKind, std::string>::first);
        capabilities.unavailableProtocols.push_back({std::string(descriptor.code), reason == configuration.unavailableEngineReasons.end()
            ? "component_unavailable" : std::string(localAgentUnavailableReasonCode(reason->second))});
    }
}

// Recovery and underlay selection use the same bounded identity set even when
// AWG has been disabled since its last managed session.
[[nodiscard]] std::optional<std::vector<std::array<std::uint8_t, 16>>>
ownedAdapterGuids(const ServiceConfiguration& configuration)
{
    using namespace devour::agent;
    std::vector<std::array<std::uint8_t, 16>> result;
    result.reserve(MaximumWireGuardTunnelLegs);
    if (configuration.wireGuard) {
        for (std::size_t slot = 0U; slot < configuration.wireGuard->adapter.instances; ++slot) {
            result.push_back(windowsWireGuardInstanceAdapterGuid(
                configuration.wireGuard->adapter.requestedGuid, slot));
        }
    }
    for (const auto serviceName : {
             WindowsAmneziaWireGuardServiceName,
             WindowsAmneziaWireGuardReserveServiceName}) {
        const auto guid = windowsAmneziaWireGuardAdapterGuid(serviceName);
        if (!guid) return std::nullopt;
        result.push_back(*guid);
    }
    for (const auto engine : {ProtocolEngineKind::Hysteria2, ProtocolEngineKind::XrayReality}) {
        for (const auto slot : {WindowsUserspaceSlot::Primary, WindowsUserspaceSlot::Reserve}) {
            result.push_back(windowsUserspaceSlotIdentity(engine, slot).adapterGuid);
        }
    }
    if (configuration.openVpn) result.push_back(configuration.openVpn->runtime.adapterGuid);
    if (configuration.openVpnLan) result.push_back(configuration.openVpnLan->runtime.adapterGuid);
    if (result.size() > MaximumWireGuardTunnelLegs ||
        std::ranges::any_of(result, [&result](const auto& guid) {
            return std::ranges::count(result, guid) != 1;
        })) return std::nullopt;
    return result;
}

[[nodiscard]] std::shared_ptr<devour::agent::WindowsAgentManagedAwgRuntimePool>
makeManagedAwgRuntimePool(
    const std::shared_ptr<devour::agent::WindowsAmneziaWireGuardRuntime>& primary,
    const std::shared_ptr<devour::agent::WindowsAmneziaWireGuardRuntime>& reserve,
    devour::agent::WindowsAgentManagedAwgRuntimeConfiguration configuration,
    const std::shared_ptr<devour::agent::WindowsWireGuardWfpLeakGuard>& leakGuard)
{
    using namespace devour::agent;
    const auto makeSlot = [&configuration, &leakGuard](
        const std::shared_ptr<WindowsAmneziaWireGuardRuntime>& runtime) {
        return std::make_shared<WindowsAgentManagedAwgRuntime>(
            configuration, runtime, leakGuard,
            std::make_shared<WindowsManagedAwgEndpointPermit>(),
            std::make_shared<WindowsSystemManagedAwgNetworkObserver>(),
            std::make_shared<WindowsManagedAwgPhaseStore>(runtime->stateDirectory()));
    };
    return std::make_shared<WindowsAgentManagedAwgRuntimePool>(
        makeSlot(primary), makeSlot(reserve));
}

// The shared root is the only writer for new WG/AWG/Hy2/Reality payload and
// endpoint-lease records. The remaining roots are retained migration debt or
// the independently owned OpenVPN/LAN policies; none may be ignored by a flag.
[[nodiscard]] std::array<std::filesystem::path, 8U> networkDebtDirectories(
    const std::filesystem::path& identity)
{
    return {identity, identity / L"awg-reserve", identity / L"hysteria-network",
        identity / L"hysteria-reserve-network", identity / L"xray-network",
        identity / L"xray-reserve-network", identity / L"openvpn-network",
        identity / L"openvpn-lan-network"};
}

// Numeric source/slot attribution only. No identity, directory or journal
// content crosses the diagnostic boundary. Every invocation still proves its
// own current state; these timings confer no cleanup authority.
template <typename Proof>
[[nodiscard]] bool measuredDebtProof(const std::uint64_t source,
    const std::uint64_t slot, Proof&& proof)
{
    using namespace devour::diagnostics;
    const auto trace = currentRequestTrace;
    const auto started = SpanClock::now();
    const bool clean = proof();
    const auto ended = SpanClock::now();
    record(Event::ConnectPhase, {
        {Field::RequestCorrelation, trace.correlation},
        {Field::RequestCorrelationHigh, trace.correlationHigh},
        {Field::Command, trace.command}, {Field::SpanPhase, static_cast<std::uint64_t>(SpanPhase::DebtInventory)},
        {Field::DurationMicroseconds, spanMicroseconds(ended - started)},
        {Field::ElapsedMicroseconds, spanMicroseconds(ended - trace.started)},
        {Field::Operation, 770U + source}, {Field::NativeSubstep, slot}, {Field::Success, clean},
    });
    return clean;
}

[[nodiscard]] bool allNetworkJournalsEmpty(const std::filesystem::path& identity)
{
    std::uint64_t ordinal = 0U;
    for (const auto& directory : networkDebtDirectories(identity)) {
        if (!measuredDebtProof(4U, ordinal++, [&] {
                devour::agent::WindowsWireGuardNetworkJournal journal(directory);
                return devour::agent::confirmEmptyWindowsWireGuardNetworkJournal(journal);
            })) return false;
    }
    return true;
}

[[nodiscard]] bool independentNetworkJournalsEmpty(const std::filesystem::path& identity)
{
    // The shared root is separately proved against exact retirement lease
    // keys. No exception applies to old WG/AWG/userspace or OpenVPN roots.
    for (const auto& directory : networkDebtDirectories(identity)) {
        if (directory == identity) continue;
        devour::agent::WindowsWireGuardNetworkJournal journal(directory);
        if (!devour::agent::confirmEmptyWindowsWireGuardNetworkJournal(journal)) return false;
    }
    return true;
}

// Recover owned routes from their authenticated journal without loading the
// optional executable. Its absence is not authority to ignore earlier routes,
// nor a reason to require that executable when no process can be resumed.
[[nodiscard]] bool recoverDisabledEngineNetworkPolicy(
    const std::filesystem::path& directory,
    const std::shared_ptr<devour::agent::WindowsWireGuardWfpLeakGuard>& guard)
{
    using namespace devour::agent;
    auto policy = std::make_shared<WindowsWireGuardNetworkPolicy>(
        std::make_shared<WindowsWireGuardIpHelperApi>(guard,
            std::make_shared<WindowsSystemIpHelperNativeApi>()),
        std::make_shared<WindowsWireGuardNetworkJournal>(directory));
    if (!policy->journalHealthy()) return false;
    if (policy->recoveryRequired() && !guard->armAndObserveGlobalGuard()) return false;
    for (const auto luid : policy->pendingInterfaceLuids()) {
        if (policy->releaseMissingInterface(luid)) continue;
        if (!policy->rollback(luid) || !policy->release(luid)) return false;
    }
    return policy->canReleaseGlobalGuard();
}

[[nodiscard]] bool fixedUserspaceAdaptersRetired(const bool allowOwnedPhantomDebt = false)
{
    using namespace devour::agent;
    std::array<WindowsUserspaceAdapterCleanupResult, 4U> observed;
    const auto accepted = [&](const auto& result) {
        return result.retired() || (allowOwnedPhantomDebt && windowsUserspaceAdapterOwnedRetirementDebt(result));
    };
    // Operation 775 owns the shared native inventory cost. Operation 773 keeps
    // the fixed per-slot result attribution; its durations now classify only.
    bool clean = measuredDebtProof(5U, 0U, [&] {
        observed = inspectFixedWindowsUserspaceAdapterCleanup();
        return std::all_of(observed.begin(), observed.end(), accepted);
    });
    for (std::size_t ordinal = 0U; ordinal < observed.size(); ++ordinal) {
        // An inert row still needs exact PnP/driver absence. Down alone, a
        // live devnode or any unknown read never supplies retirement proof.
        const bool slotClean = measuredDebtProof(3U, ordinal, [&] { return accepted(observed[ordinal]); });
        clean = slotClean && clean;
    }
    return clean;
}

struct UserspaceRuntimeComposition {
    std::shared_ptr<devour::agent::WindowsHysteria2RuntimePool> hysteria;
    std::shared_ptr<devour::agent::WindowsXrayRealityRuntimePool> xray;
    std::shared_ptr<devour::agent::WindowsWireGuardNetworkPolicy> sharedPolicy;
    std::shared_ptr<devour::agent::WindowsWireGuardWfpLeakGuard> guard;
    std::vector<std::shared_ptr<devour::agent::WindowsWireGuardNetworkPolicy>> legacyPolicies;

    [[nodiscard]] bool retirementDebtIsolated() const noexcept
    {
        try {
            // A live payload, unknown PnP state or legacy root never receives
            // this exception. Only the native workers may supply lease keys.
            if (!hysteria->retirementPayloadsDetached() || !xray->retirementPayloadsDetached()) return false;
            auto keys = hysteria->ownedRetirementLeaseKeys();
            const auto xrayKeys = xray->ownedRetirementLeaseKeys();
            keys.insert(keys.end(), xrayKeys.begin(), xrayKeys.end());
            return !keys.empty() && sharedPolicy->retirementDebtIsolatedToUserspaceLeases(keys) &&
                std::ranges::all_of(legacyPolicies,
                    [](const auto& policy) { return policy->canReleaseGlobalGuard(); });
        } catch (...) { return false; }
    }

    [[nodiscard]] bool clean() const noexcept
    {
        try {
            // These are positive per-pool cleanup proofs; neither may disable
            // the global guard shared with the other registered engines.
            const bool hy2Clean = measuredDebtProof(2U, 0U, [&] { return hysteria->releaseProtection().succeeded(); });
            const bool xrayClean = measuredDebtProof(2U, 1U, [&] { return xray->releaseProtection().succeeded(); });
            // An inert exact phantom binding cannot carry traffic. Keep it
            // quarantined in its own slot, rather than denying WG/the service
            // and an upgrade while Windows finishes its PnP bookkeeping.
            return hy2Clean && xrayClean && fixedUserspaceAdaptersRetired(true) &&
                std::ranges::all_of(legacyPolicies,
                    [](const auto& policy) { return policy->canReleaseGlobalGuard(); });
        } catch (...) { return false; }
    }

    [[nodiscard]] bool recover() noexcept
    {
        try {
            if (!sharedPolicy->journalHealthy() || std::ranges::any_of(legacyPolicies,
                    [](const auto& policy) { return !policy->journalHealthy(); })) return false;
            if ((sharedPolicy->recoveryRequired() || std::ranges::any_of(legacyPolicies,
                    [](const auto& policy) { return policy->recoveryRequired(); })) &&
                !guard->armAndObserveGlobalGuard()) return false;
            const bool hy2Recovered = hysteria->recover().succeeded();
            const bool xrayRecovered = xray->recover().succeeded();
            if (!hy2Recovered || !xrayRecovered) return false;
            // Old xray-network records predate endpoint references. Sweep only
            // these dedicated legacy roots, never the shared live policy's legs.
            for (const auto& policy : legacyPolicies) {
                if (!policy->journalHealthy()) return false;
                for (const auto luid : policy->pendingInterfaceLuids()) {
                    if (policy->releaseMissingInterface(luid)) continue;
                    if (!policy->rollback(luid) || !policy->release(luid)) return false;
                }
                if (!policy->canReleaseGlobalGuard()) return false;
            }
            // An abruptly exited userspace engine can leave an inactive PnP
            // devnode that Get-NetAdapter omits. Recover only our four exact
            // fixed slot identities, after their payload journals are rolled
            // back. A Down row by itself is never a successful absence proof.
            for (unsigned ordinal = 1U; ordinal <= 4U; ++ordinal) {
                const auto* slot = devour::agent::windowsUserspaceAdapterCleanupSlot(ordinal);
                if (!slot) return false;
                if (!devour::agent::retireWindowsUserspaceAdapterBounded(*slot)) {
                    const auto debt = devour::agent::inspectWindowsUserspaceAdapterCleanup(*slot);
                    if (!devour::agent::windowsUserspaceAdapterOwnedRetirementDebt(debt)) return false;
                    devour::diagnostics::record(devour::diagnostics::Event::RuntimeFailure, {
                        {devour::diagnostics::Field::Operation, 113U},
                        {devour::diagnostics::Field::Protocol, static_cast<std::uint64_t>(slot->engine) + 1U},
                        {devour::diagnostics::Field::ProbeStage, debt.stage},
                        {devour::diagnostics::Field::SystemError, debt.win32Error},
                    });
                    std::printf("RB_OWNED_ADAPTER_DEBT1 {\"slot\":%u,\"state\":%u,\"stage\":%u,\"win32_error\":%u,\"quarantined\":true}\n",
                        ordinal, static_cast<unsigned>(debt.state), debt.stage, debt.win32Error);
                }
            }
            if (!fixedUserspaceAdaptersRetired(true)) return false;
            // These exact bootstrap keys were the old Hy2/Reality guard owners.
            // The fixed adapters are absent and both new lease owners are clean.
            return guard->remove(devour::agent::WindowsHysteria2BootstrapLuid) &&
                guard->remove(devour::agent::WindowsXrayBootstrapLuid) && clean();
        } catch (...) { return false; }
    }
};

[[nodiscard]] std::shared_ptr<UserspaceRuntimeComposition> makeUserspaceRuntimes(
    ServiceConfiguration& configuration,
    const std::shared_ptr<devour::agent::WindowsWireGuardWfpLeakGuard>& leakGuard,
    const std::shared_ptr<devour::agent::WindowsWireGuardNetworkPolicy>& networkPolicy,
    const std::vector<std::array<std::uint8_t, 16U>>& excludedAdapterGuids,
    const std::shared_ptr<devour::agent::SplitTunnelPolicyStore>& splitTunnel = {})
{
    using namespace devour::agent;
    auto result = std::make_shared<UserspaceRuntimeComposition>();
    result->sharedPolicy = networkPolicy;
    result->guard = leakGuard;
    const auto makeProbe = [&configuration](const bool enabled)
        -> std::shared_ptr<IWindowsUserspaceReserveProbe> {
        if (!enabled) return {};
        if (!configuration.tunnel ||
            !isValidWindowsTunnelHealthProbeConfiguration(configuration.tunnel->healthProbe))
            throw std::invalid_argument("trusted userspace probe configuration required");
        return std::make_shared<WindowsUserspaceReserveProbe>(configuration.tunnel->healthProbe);
    };
    const auto makeHysteria = [&](const WindowsUserspaceSlot slot) {
        auto runtime = configuration.hysteria2 ? configuration.hysteria2->runtime
                                               : WindowsHysteria2RuntimeConfiguration{};
        const auto& identity = windowsUserspaceSlotIdentity(ProtocolEngineKind::Hysteria2, slot);
        runtime.interfaceAlias = std::wstring(identity.tunName.begin(), identity.tunName.end());
        runtime.slot = slot;
        runtime.networkPolicy = networkPolicy;
        runtime.excludedAdapterGuids = excludedAdapterGuids;
        runtime.recoveryOnly = !configuration.hysteria2.has_value();
        return std::make_shared<WindowsHysteria2Runtime>(runtime, leakGuard,
            std::make_shared<WindowsSystemHysteria2ProcessApi>(),
            makeProbe(configuration.hysteria2.has_value()));
    };
    result->hysteria = loadWindowsIndependentEngine<std::shared_ptr<WindowsHysteria2RuntimePool>>(
        [&] { return std::make_shared<WindowsHysteria2RuntimePool>(
            makeHysteria(WindowsUserspaceSlot::Primary), makeHysteria(WindowsUserspaceSlot::Reserve)); },
        [&] { configuration.hysteria2.reset();
            configuration.unavailableEngines.push_back(ProtocolEngineKind::Hysteria2); });
    if (!result->hysteria) result->hysteria = std::make_shared<WindowsHysteria2RuntimePool>(
        makeHysteria(WindowsUserspaceSlot::Primary), makeHysteria(WindowsUserspaceSlot::Reserve));
    auto resolver = std::make_shared<WindowsWireGuardEndpointResolver>(
        WindowsWireGuardEndpointResolverConfiguration{.excludedAdapterGuids = excludedAdapterGuids},
        std::make_shared<WindowsSystemWireGuardEndpointResolutionApi>());
    const auto makeXray = [&](const WindowsUserspaceSlot slot) {
        auto runtime = configuration.xrayReality ? configuration.xrayReality->runtime
                                                 : WindowsXrayRealityRuntimeConfiguration{};
        const auto& identity = windowsUserspaceSlotIdentity(ProtocolEngineKind::XrayReality, slot);
        runtime.interfaceAlias = std::wstring(identity.tunName.begin(), identity.tunName.end());
        runtime.slot = slot;
        runtime.excludedAdapterGuids = excludedAdapterGuids;
        runtime.recoveryOnly = !configuration.xrayReality.has_value();
        runtime.splitTunnel = splitTunnel;
        runtime.routingSnapshotPath = windowsXrayRoutingSnapshotPath(configuration.identityDirectory);
        return std::make_shared<WindowsXrayRealityRuntime>(runtime, leakGuard, networkPolicy, resolver,
            std::make_shared<WindowsSystemXrayUnderlayApi>(),
            std::make_shared<WindowsSystemXrayProcessApi>(),
            makeProbe(configuration.xrayReality.has_value()));
    };
    result->xray = loadWindowsIndependentEngine<std::shared_ptr<WindowsXrayRealityRuntimePool>>(
        [&] { return std::make_shared<WindowsXrayRealityRuntimePool>(
            makeXray(WindowsUserspaceSlot::Primary), makeXray(WindowsUserspaceSlot::Reserve)); },
        [&] { configuration.xrayReality.reset();
            configuration.unavailableEngines.push_back(ProtocolEngineKind::XrayReality); });
    if (!result->xray) result->xray = std::make_shared<WindowsXrayRealityRuntimePool>(
        makeXray(WindowsUserspaceSlot::Primary), makeXray(WindowsUserspaceSlot::Reserve));
    for (const auto leaf : {L"hysteria-network", L"hysteria-reserve-network",
                            L"xray-network", L"xray-reserve-network"}) {
        result->legacyPolicies.push_back(std::make_shared<WindowsWireGuardNetworkPolicy>(
            std::make_shared<WindowsWireGuardIpHelperApi>(leakGuard,
                std::make_shared<WindowsSystemIpHelperNativeApi>()),
            std::make_shared<WindowsWireGuardNetworkJournal>(configuration.identityDirectory / leaf)));
    }
    return result;
}

[[nodiscard]] std::optional<ServiceConfiguration> loadConfiguration(const bool administrativeRecovery = false,const bool readonlyObservation = false)
{
    HKEY rawKey = nullptr;
    if (!PreparedConfiguration && RegOpenKeyExW(HKEY_LOCAL_MACHINE,
                      RegistryPath,
                      0U,
                      KEY_READ | KEY_WOW64_64KEY,
                      &rawKey) != ERROR_SUCCESS) {
        logStartupFailure(
            L"configuration: registry key HKLM\\SOFTWARE\\Devour\\VpnAgent "
            L"could not be opened");
        return std::nullopt;
    }
    const UniqueRegistryKey key(rawKey);
    auto pipeName = readRegistryString(key.get(), L"PipeName");
    const auto userPolicy = PreparedConfiguration ? std::optional{PreparedConfiguration->policy} :
        (readonlyObservation ? devour::agent::readWindowsClientUsersPolicyReadOnly() : devour::agent::readWindowsClientUsersPolicy());
    auto allowedSid = userPolicy ? std::optional<std::wstring>{
        std::wstring(userPolicy->legacySid.begin(),userPolicy->legacySid.end())} :
        (administrativeRecovery ? std::optional<std::wstring>{L"S-1-5-18"} : std::nullopt);
    auto allowedHash =
        narrowAscii(readRegistryString(key.get(), L"AllowedClientSha256"));
    auto identityDirectory =
        readRegistryString(key.get(), L"IdentityDirectory");
    const auto wireGuardEnabled =
        readRegistryBoolean(key.get(), L"EnableWireGuard");
    const auto amneziaWireGuardEnabled =
        readRegistryBoolean(key.get(), L"EnableAmneziaWireGuard");
    const auto hysteria2Enabled =
        readRegistryBoolean(key.get(), L"EnableHysteria2");
    const auto xrayRealityEnabled =
        readRegistryBoolean(key.get(), L"EnableXrayReality");
    const auto openVpnEnabled =
        readRegistryBoolean(key.get(), L"EnableOpenVpn");
    // Named one by one. "One of these is wrong" still leaves whoever is
    // reading it to check every setting by hand, which is most of the value of
    // logging anything at all.
    bool complete = true;
    if (!pipeName.has_value()) {
        logStartupFailure(L"configuration: PipeName is missing or not REG_SZ");
        complete = false;
    }
    if (!allowedSid.has_value()) {
        logStartupFailure(
            L"configuration: AllowedClientSid is missing or not REG_SZ");
        complete = false;
    }
    if (!allowedHash.has_value()) {
        logStartupFailure(
            L"configuration: AllowedClientSha256 is missing, not REG_SZ, or "
            L"not ASCII");
        complete = false;
    }
    if (!identityDirectory.has_value()) {
        logStartupFailure(
            L"configuration: IdentityDirectory is missing or not REG_SZ");
        complete = false;
    }
    if (!wireGuardEnabled.has_value()) {
        logStartupFailure(
            L"configuration: EnableWireGuard is not a REG_DWORD of 0 or 1");
        // Invalid optional enablement disables only this engine.
    }
    if (!amneziaWireGuardEnabled.has_value()) {
        logStartupFailure(
            L"configuration: EnableAmneziaWireGuard is not a REG_DWORD of 0 "
            L"or 1");
        // Invalid optional enablement disables only this engine.
    }
    if (!hysteria2Enabled.has_value()) {
        logStartupFailure(
            L"configuration: EnableHysteria2 is not a REG_DWORD of 0 or 1");
        // Invalid optional enablement disables only this engine.
    }
    if (!xrayRealityEnabled.has_value()) {
        logStartupFailure(
            L"configuration: EnableXrayReality is not a REG_DWORD of 0 or 1");
        // Invalid optional enablement disables only this engine.
    }
    if (!openVpnEnabled.has_value()) {
        logStartupFailure(
            L"configuration: EnableOpenVpn is not a REG_DWORD of 0 or 1");
        // Invalid optional enablement disables only this engine.
    }
    if (!complete) {
        return std::nullopt;
    }

    std::shared_ptr<devour::agent::WindowsClientRuntimeTrustState> callerTrust;
    if (PreparedConfiguration) {
        if (PreparedConfiguration->values.contains("AgentCallerTrustV1")) {
            const auto text = narrowAscii(preparedString(L"AgentCallerTrustV1"));
            const auto trust = text ? devour::agent::decodeWindowsClientRuntimeTrust(*text, *allowedHash) : std::nullopt;
            if (!trust) { logStartupFailure(L"configuration: invalid optional AgentCallerTrustV1"); return std::nullopt; }
            callerTrust = std::make_shared<devour::agent::WindowsClientRuntimeTrustState>(*trust);
        }
    } else {
        const auto read = devour::agent::readWindowsAgentCallerTrustRegistry(*allowedHash);
        if (read.status == devour::agent::WindowsAgentTrustReadStatus::Invalid) {
            logStartupFailure(L"configuration: invalid optional AgentCallerTrustV1"); return std::nullopt;
        }
        if (read.trust) callerTrust = std::make_shared<devour::agent::WindowsClientRuntimeTrustState>(*read.trust);
    }
    ServiceConfiguration configuration{
        .userPolicy = userPolicy,
        .server =
            devour::agent::WindowsNamedPipeServerConfiguration{
                .pipeName = std::move(*pipeName),
                .allowedClientSid = std::move(*allowedSid),
                .allowedClientImageSha256 = std::move(*allowedHash),
                .capabilities =
                    devour::agent::LocalAgentCapabilities{
                        .available = true,
                        .protocolVersion =
                            devour::agent::LocalAgentProtocolVersion,
                        .maximumRequestBytes =
                            devour::agent::MaximumAgentRequestBytes,
                        // Production adapters remain unavailable until
                        // their independent capability gates pass.
                        .supportedProtocols = {},
                    },
                .acceptTimeout = std::chrono::seconds(1),
                .requestTimeout = std::chrono::seconds(10),
                .maximumDeadlineHorizon = std::chrono::seconds(30),
                .nativeConnectTimeout = devour::agent::LocalAgentNativeConnectBudget,
                .nativeCleanupTimeout = devour::agent::LocalAgentNativeCleanupBudget,
                .stopping = [] { return StopRequested.load(); },
            },
        .identityDirectory =
            std::filesystem::path(std::move(*identityDirectory)),
    };
    configuration.server.runtimeTrust = std::move(callerTrust);
    // Optional component diagnostics are public fixed codes only. Persisted
    // raw installer/native text is classified here and never crosses IPC.
    for (const auto& [engine, name] : std::array<std::pair<devour::agent::ProtocolEngineKind, const wchar_t*>, 4U>{{
             {devour::agent::ProtocolEngineKind::AmneziaWireGuard, L"AmneziaWireGuardUnavailableReason"},
             {devour::agent::ProtocolEngineKind::Hysteria2, L"Hysteria2UnavailableReason"},
             {devour::agent::ProtocolEngineKind::XrayReality, L"XrayUnavailableReason"},
             {devour::agent::ProtocolEngineKind::OpenVpn, L"OpenVpnUnavailableReason"}}}) {
        if (PreparedConfiguration) {
            const std::wstring wideName(name);
            if (!PreparedConfiguration->values.contains(std::string(wideName.begin(), wideName.end()))) continue;
        } else {
            DWORD bytes{};
            const auto observed = RegGetValueW(key.get(), nullptr, name, RRF_RT_REG_SZ, nullptr, nullptr, &bytes);
            if (observed == ERROR_FILE_NOT_FOUND || observed == ERROR_PATH_NOT_FOUND) continue;
        }
        const auto wideReason = readRegistryString(key.get(), name);
        if (!wideReason || wideReason->empty()) continue;
        const auto raw = narrowAscii(wideReason);
        configuration.unavailableEngineReasons.emplace_back(engine,
            devour::agent::localAgentUnavailableReasonCode(raw.value_or("component_unavailable")));
        const bool enabled = engine == devour::agent::ProtocolEngineKind::AmneziaWireGuard ? amneziaWireGuardEnabled.value_or(false) :
            engine == devour::agent::ProtocolEngineKind::Hysteria2 ? hysteria2Enabled.value_or(false) :
            engine == devour::agent::ProtocolEngineKind::XrayReality ? xrayRealityEnabled.value_or(false) :
            openVpnEnabled.value_or(false);
        // An old installer diagnostic is not fresh failure evidence for a
        // currently enabled component. Its independent loader supplies that.
        if (!enabled) configuration.unavailableEngines.push_back(engine);
    }
    if (!wireGuardEnabled.value_or(false) && !amneziaWireGuardEnabled.value_or(false) &&
        !hysteria2Enabled.value_or(false) && !xrayRealityEnabled.value_or(false) && !openVpnEnabled.value_or(false)) {
        return configuration;
    }

    auto primaryProbeHost =
        narrowAscii(readRegistryString(key.get(), L"ProbePrimaryHost"));
    auto primaryProbePath =
        narrowAscii(readRegistryString(key.get(), L"ProbePrimaryPath"));
    auto primaryProbeFaultDomain =
        narrowAscii(readRegistryString(key.get(), L"ProbePrimaryFaultDomain"));
    auto secondaryProbeHost =
        narrowAscii(readRegistryString(key.get(), L"ProbeSecondaryHost"));
    auto secondaryProbePath =
        narrowAscii(readRegistryString(key.get(), L"ProbeSecondaryPath"));
    auto secondaryProbeFaultDomain = narrowAscii(
        readRegistryString(key.get(), L"ProbeSecondaryFaultDomain"));
    if (!primaryProbeHost.has_value() || !primaryProbePath.has_value() ||
        !primaryProbeFaultDomain.has_value() ||
        !secondaryProbeHost.has_value() || !secondaryProbePath.has_value() ||
        !secondaryProbeFaultDomain.has_value()) {
        return std::nullopt;
    }
    configuration.tunnel = CommonTunnelConfiguration{
        .healthProbe =
            {
                .endpoints =
                    {
                        devour::agent::WindowsTunnelProbeEndpoint{
                            .host = std::move(*primaryProbeHost),
                            .path = std::move(*primaryProbePath),
                            .faultDomain = std::move(*primaryProbeFaultDomain),
                        },
                        devour::agent::WindowsTunnelProbeEndpoint{
                            .host = std::move(*secondaryProbeHost),
                            .path = std::move(*secondaryProbePath),
                            .faultDomain =
                                std::move(*secondaryProbeFaultDomain),
                        },
                    },
            },
    };
    if (!devour::agent::isValidWindowsTunnelHealthProbeConfiguration(
            configuration.tunnel->healthProbe)) {
        logStartupFailure(
            L"configuration: the common tunnel health probe settings did not "
            L"pass validation");
        return std::nullopt;
    }

    if (wireGuardEnabled.value_or(false)) {
        configuration.wireGuard = devour::agent::loadWindowsIndependentEngine<std::optional<WireGuardServiceConfiguration>>(
            [&]() -> std::optional<WireGuardServiceConfiguration> {
                auto dllPath = readRegistryString(key.get(), L"WireGuardDllPath");
                auto dllHash = narrowAscii(
                    readRegistryString(key.get(), L"WireGuardDllSha256"));
                auto adapterName =
                    readRegistryString(key.get(), L"WireGuardAdapterName");
                auto tunnelType =
                    readRegistryString(key.get(), L"WireGuardTunnelType");
                auto adapterGuid =
                    readRegistryAdapterGuid(key.get(), L"WireGuardAdapterGuid");
                if (!dllPath.has_value() || !dllHash.has_value() ||
                    !adapterName.has_value() || !tunnelType.has_value() ||
                    !adapterGuid.has_value()) {
                    return std::nullopt;
                }
                configuration.wireGuard = WireGuardServiceConfiguration{
                    .library =
                        {
                            .dllPath = std::filesystem::path(std::move(*dllPath)),
                            .expectedSha256 = std::move(*dllHash),
                        },
                    .adapter =
                        {
                            .adapterName = std::move(*adapterName),
                            .tunnelType = std::move(*tunnelType),
                            .requestedGuid = *adapterGuid,
                            .instances = 2U,
                        },
                };
                if (!devour::agent::isValidWindowsWireGuardNtLibraryConfiguration(
                        configuration.wireGuard->library) ||
                    !devour::agent::holdWindowsProtectedPath(configuration.wireGuard->library.dllPath, false)) {
                    logStartupFailure(
                        L"configuration: the WireGuard library did not pass "
                        L"validation");
                    return std::nullopt;
                }
                return configuration.wireGuard;
            }, [&] {
                configuration.unavailableEngines.push_back(devour::agent::ProtocolEngineKind::WireGuard);
            });
    }
    if (amneziaWireGuardEnabled.value_or(false)) {
        configuration.amneziaWireGuard = devour::agent::loadWindowsIndependentEngine<std::optional<AmneziaWireGuardServiceConfiguration>>(
            [&]() -> std::optional<AmneziaWireGuardServiceConfiguration> {
                auto dllPath = readRegistryString(
                    key.get(), L"AmneziaWireGuardDllPath");
                auto dllHash = narrowAscii(readRegistryString(
                    key.get(), L"AmneziaWireGuardDllSha256"));
                auto wintunPath = readRegistryString(
                    key.get(), L"AmneziaWireGuardWintunPath");
                auto wintunHash = narrowAscii(readRegistryString(
                    key.get(), L"AmneziaWireGuardWintunSha256"));
                if (!dllPath.has_value() || !dllHash.has_value() ||
                    !wintunPath.has_value() || !wintunHash.has_value()) {
                    return std::nullopt;
                }
                configuration.amneziaWireGuard =
                    AmneziaWireGuardServiceConfiguration{
                        .library =
                            {
                                .dllPath =
                                    std::filesystem::path(std::move(*dllPath)),
                                .expectedSha256 = std::move(*dllHash),
                                .wintunPath =
                                    std::filesystem::path(std::move(*wintunPath)),
                                .expectedWintunSha256 = std::move(*wintunHash),
                            },
                    };
                if (!devour::agent::
                        isValidWindowsAmneziaWireGuardTunnelLibraryConfiguration(
                            configuration.amneziaWireGuard->library) ||
                    !devour::agent::holdWindowsProtectedPath(configuration.amneziaWireGuard->library.dllPath, false) ||
                    !devour::agent::holdWindowsProtectedPath(configuration.amneziaWireGuard->library.wintunPath, false) ||
                    !devour::agent::sha256Equals(
                        configuration.amneziaWireGuard->library.expectedSha256,
                        AmneziaWireGuardTunnelSha256) ||
                    !devour::agent::sha256Equals(
                        configuration.amneziaWireGuard->library.
                            expectedWintunSha256,
                        AmneziaWireGuardWintunSha256)) {
                    logStartupFailure(
                        L"configuration: the AmneziaWireGuard tunnel library did not "
                        L"pass validation");
                    return std::nullopt;
                }
                return configuration.amneziaWireGuard;
            }, [&] {
                configuration.unavailableEngines.push_back(devour::agent::ProtocolEngineKind::AmneziaWireGuard);
            });
    }
    if (hysteria2Enabled.value_or(false)) {
        configuration.hysteria2 = devour::agent::loadWindowsIndependentEngine<std::optional<Hysteria2ServiceConfiguration>>(
            [&]() -> std::optional<Hysteria2ServiceConfiguration> {
                auto executablePath = readRegistryString(
                    key.get(), L"Hysteria2ExecutablePath");
                auto executableHash = narrowAscii(readRegistryString(
                    key.get(), L"Hysteria2ExecutableSha256"));
                if (!executablePath.has_value() || !executableHash.has_value()) {
                    logStartupFailure(
                        L"configuration: enabled Hysteria2 executable settings are "
                        L"missing or invalid");
                    return std::nullopt;
                }
                configuration.hysteria2 = Hysteria2ServiceConfiguration{
                    .runtime =
                        devour::agent::WindowsHysteria2RuntimeConfiguration{
                            .executablePath =
                                std::filesystem::path(std::move(*executablePath)),
                            .expectedSha256 = std::move(*executableHash),
                        },
                };
                if (!devour::agent::isValidWindowsHysteria2RuntimeConfiguration(
                        configuration.hysteria2->runtime) ||
                    !devour::agent::holdWindowsProtectedPath(configuration.hysteria2->runtime.executablePath, false) ||
                    !devour::agent::sha256Equals(
                        configuration.hysteria2->runtime.expectedSha256,
                        HysteriaWindowsSha256)) {
                    logStartupFailure(
                        L"configuration: the Hysteria2 executable did not match the "
                        L"compiled engine identity");
                    return std::nullopt;
                }
                return configuration.hysteria2;
            }, [&] {
                configuration.unavailableEngines.push_back(devour::agent::ProtocolEngineKind::Hysteria2);
            });
    }
    if (xrayRealityEnabled.value_or(false)) {
        configuration.xrayReality = devour::agent::loadWindowsIndependentEngine<std::optional<XrayRealityServiceConfiguration>>(
            [&]() -> std::optional<XrayRealityServiceConfiguration> {
                auto executablePath = readRegistryString(
                    key.get(), L"XrayExecutablePath");
                auto executableHash = narrowAscii(readRegistryString(
                    key.get(), L"XrayExecutableSha256"));
                auto wintunPath = readRegistryString(
                    key.get(), L"XrayWintunPath");
                auto wintunHash = narrowAscii(readRegistryString(
                    key.get(), L"XrayWintunSha256"));
                const auto xrayGuid =
                    devour::agent::windowsXrayRealityAdapterGuid(
                        devour::agent::XrayRealityTunnelInterfaceName);
                if (!executablePath.has_value() || !executableHash.has_value() ||
                    !wintunPath.has_value() || !wintunHash.has_value() ||
                    !xrayGuid.has_value()) {
                    logStartupFailure(
                        L"configuration: enabled Xray/Reality engine settings are "
                        L"missing or invalid");
                    return std::nullopt;
                }
                configuration.xrayReality = XrayRealityServiceConfiguration{
                    .runtime =
                        devour::agent::WindowsXrayRealityRuntimeConfiguration{
                            .executablePath = std::filesystem::path(
                                std::move(*executablePath)),
                            .expectedSha256 = std::move(*executableHash),
                            .wintunPath = std::filesystem::path(
                                std::move(*wintunPath)),
                            .expectedWintunSha256 = std::move(*wintunHash),
                            .excludedAdapterGuids = {*xrayGuid},
                        },
                };
                if (!devour::agent::isValidWindowsXrayRealityRuntimeConfiguration(
                        configuration.xrayReality->runtime) ||
                    !devour::agent::holdWindowsProtectedPath(configuration.xrayReality->runtime.executablePath, false) ||
                    !devour::agent::holdWindowsProtectedPath(configuration.xrayReality->runtime.wintunPath, false) ||
                    !devour::agent::sha256Equals(
                        configuration.xrayReality->runtime.expectedSha256,
                        XrayWindowsSha256) ||
                    !devour::agent::sha256Equals(
                        configuration.xrayReality->runtime.expectedWintunSha256,
                        XrayWindowsWintunSha256)) {
                    logStartupFailure(
                        L"configuration: the Xray/Reality executable or side-by-side "
                        L"Wintun did not match the compiled engine identity");
                    return std::nullopt;
                }
                return configuration.xrayReality;
            }, [&] {
                configuration.unavailableEngines.push_back(devour::agent::ProtocolEngineKind::XrayReality);
            });
    }
    if (openVpnEnabled.value_or(false)) {
        configuration.openVpn = devour::agent::loadWindowsIndependentEngine<std::optional<OpenVpnServiceConfiguration>>(
            [&]() -> std::optional<OpenVpnServiceConfiguration> {
                auto executablePath = readRegistryString(
                    key.get(), L"OpenVpnExecutablePath");
                auto executableHash = narrowAscii(readRegistryString(
                    key.get(), L"OpenVpnExecutableSha256"));
                auto libCryptoHash = narrowAscii(readRegistryString(
                    key.get(), L"OpenVpnLibCryptoSha256"));
                auto libSslHash = narrowAscii(readRegistryString(
                    key.get(), L"OpenVpnLibSslSha256"));
                auto pkcs11Hash = narrowAscii(readRegistryString(
                    key.get(), L"OpenVpnPkcs11HelperSha256"));
                auto vcRuntimeHash = narrowAscii(readRegistryString(
                    key.get(), L"OpenVpnVcRuntimeSha256"));
                const auto openVpnGuid = devour::agent::windowsOpenVpnAdapterGuid(
                    L"DevourOpenVPN");
                if (!executablePath.has_value() || !executableHash.has_value() ||
                    !libCryptoHash.has_value() || !libSslHash.has_value() ||
                    !pkcs11Hash.has_value() || !vcRuntimeHash.has_value() ||
                    !openVpnGuid.has_value()) {
                    logStartupFailure(
                        L"configuration: enabled OpenVPN runtime settings or the "
                        L"installer-owned DCO adapter are missing or invalid");
                    return std::nullopt;
                }
                configuration.openVpn = OpenVpnServiceConfiguration{
                    .runtime =
                        devour::agent::WindowsOpenVpnRuntimeConfiguration{
                            .executablePath = std::filesystem::path(
                                std::move(*executablePath)),
                            .expectedSha256 = std::move(*executableHash),
                            .expectedLibCryptoSha256 = std::move(*libCryptoHash),
                            .expectedLibSslSha256 = std::move(*libSslHash),
                            .expectedPkcs11HelperSha256 = std::move(*pkcs11Hash),
                            .expectedVcRuntimeSha256 = std::move(*vcRuntimeHash),
                            .interfaceAlias = L"DevourOpenVPN",
                            .adapterGuid = *openVpnGuid,
                            .excludedAdapterGuids = {*openVpnGuid},
                        },
                };
                if (!devour::agent::isValidWindowsOpenVpnRuntimeConfiguration(
                        configuration.openVpn->runtime) ||
                    !devour::agent::holdWindowsProtectedPath(configuration.openVpn->runtime.executablePath, false) ||
                    !devour::agent::sha256Equals(
                        configuration.openVpn->runtime.expectedSha256,
                        OpenVpnWindowsSha256) ||
                    !devour::agent::sha256Equals(
                        configuration.openVpn->runtime.expectedLibCryptoSha256,
                        OpenVpnWindowsLibCryptoSha256) ||
                    !devour::agent::sha256Equals(
                        configuration.openVpn->runtime.expectedLibSslSha256,
                        OpenVpnWindowsLibSslSha256) ||
                    !devour::agent::sha256Equals(
                        configuration.openVpn->runtime.expectedPkcs11HelperSha256,
                        OpenVpnWindowsPkcs11Sha256) ||
                    !devour::agent::sha256Equals(
                        configuration.openVpn->runtime.expectedVcRuntimeSha256,
                        OpenVpnWindowsVcRuntimeSha256)) {
                    logStartupFailure(
                        L"configuration: OpenVPN or a side-by-side dependency did "
                        L"not match the compiled engine identity");
                    return std::nullopt;
                }
                return configuration.openVpn;
            }, [&] {
                configuration.unavailableEngines.push_back(devour::agent::ProtocolEngineKind::OpenVpn);
            });
        // Older installations can keep their managed session usable until
        // reprovisioned. The optional LAN capability is advertised only when
        // its separately owned persistent adapter actually exists.
        const auto lanGuid = devour::agent::windowsOpenVpnAdapterGuid(
            L"DevourOpenVPNLAN");
        const auto openVpnGuid = configuration.openVpn
            ? std::optional{configuration.openVpn->runtime.adapterGuid} : std::nullopt;
        if (configuration.openVpn && lanGuid.has_value()) {
            configuration.openVpnLan = devour::agent::loadWindowsIndependentEngine<std::optional<OpenVpnServiceConfiguration>>(
                [&]() -> std::optional<OpenVpnServiceConfiguration> {
                    const auto ownedLanGuid = readRegistryOpenVpnOwnedGuid(
                        key.get(), L"OpenVpnLanAdapterGuid");
                    const auto ownedPrimaryGuid = readRegistryOpenVpnOwnedGuid(
                        key.get(), L"OpenVpnAdapterGuid");
                    if (ownedLanGuid != lanGuid || ownedPrimaryGuid != openVpnGuid) {
                        logStartupFailure(
                            L"configuration: OpenVPN adapter aliases do not match "
                            L"the installer's recorded owned identities");
                        return std::nullopt;
                    }
                    auto lanRuntime = configuration.openVpn->runtime;
                    lanRuntime.interfaceAlias = L"DevourOpenVPNLAN";
                    lanRuntime.adapterGuid = *lanGuid;
                    lanRuntime.excludedAdapterGuids = {*openVpnGuid, *lanGuid};
                    lanRuntime.lanOnly = true;
                    lanRuntime.driver = devour::agent::WindowsOpenVpnDriver::TapWindows6;
                    lanRuntime.lanTransport =
                        devour::agent::WindowsOpenVpnLanTransport::ViaPrimary;
                    if (!devour::agent::isValidWindowsOpenVpnRuntimeConfiguration(
                            lanRuntime)) {
                        logStartupFailure(
                            L"configuration: the dedicated OpenVPN LAN adapter is invalid");
                        return std::nullopt;
                    }
                    configuration.openVpnLan = OpenVpnServiceConfiguration{
                        .runtime = std::move(lanRuntime),
                    };
                    return configuration.openVpnLan;
                }, [] {});
        }
    }
    return configuration;
}

[[nodiscard]] std::optional<HelperServiceConfiguration>
loadHelperConfiguration()
{
    HKEY rawKey = nullptr;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE,
                      RegistryPath,
                      0U,
                      KEY_READ | KEY_WOW64_64KEY,
                      &rawKey) != ERROR_SUCCESS) {
        logStartupFailure(
            L"amneziawireguard helper: the agent registry key could not be "
            L"opened");
        return std::nullopt;
    }
    const UniqueRegistryKey key(rawKey);
    const auto enabled =
        readRegistryBoolean(key.get(), L"EnableAmneziaWireGuard");
    auto identityDirectory =
        readRegistryString(key.get(), L"IdentityDirectory");
    auto dllPath =
        readRegistryString(key.get(), L"AmneziaWireGuardDllPath");
    auto dllHash = narrowAscii(
        readRegistryString(key.get(), L"AmneziaWireGuardDllSha256"));
    auto wintunPath =
        readRegistryString(key.get(), L"AmneziaWireGuardWintunPath");
    auto wintunHash = narrowAscii(
        readRegistryString(key.get(), L"AmneziaWireGuardWintunSha256"));
    if (enabled != std::optional<bool>{true} ||
        !identityDirectory.has_value() || !dllPath.has_value() ||
        !dllHash.has_value() || !wintunPath.has_value() ||
        !wintunHash.has_value()) {
        logStartupFailure(
            L"amneziawireguard helper: required enabled runtime settings are "
            L"missing");
        return std::nullopt;
    }
    HelperServiceConfiguration configuration{
        .identityDirectory =
            std::filesystem::path(std::move(*identityDirectory)),
        .library =
            {
                .dllPath = std::filesystem::path(std::move(*dllPath)),
                .expectedSha256 = std::move(*dllHash),
                .wintunPath =
                    std::filesystem::path(std::move(*wintunPath)),
                .expectedWintunSha256 = std::move(*wintunHash),
            },
    };
    if (!devour::agent::
            isValidWindowsAmneziaWireGuardTunnelLibraryConfiguration(
                configuration.library) ||
        !devour::agent::holdWindowsProtectedPath(configuration.library.dllPath, false) ||
        !devour::agent::holdWindowsProtectedPath(configuration.library.wintunPath, false) ||
        !devour::agent::sha256Equals(
            configuration.library.expectedSha256,
            AmneziaWireGuardTunnelSha256) ||
        !devour::agent::sha256Equals(
            configuration.library.expectedWintunSha256,
            AmneziaWireGuardWintunSha256)) {
        logStartupFailure(
            L"amneziawireguard helper: tunnel.dll did not match the exact "
            L"configured identity");
        return std::nullopt;
    }
    return configuration;
}

bool publishServiceStatus(
    const DWORD state, const DWORD win32ExitCode, const DWORD waitHint)
{
    static std::mutex statusMutex;
    std::lock_guard statusLock(statusMutex);
    if (ServiceStatusHandle == nullptr) {
        return false;
    }
    if (state == SERVICE_START_PENDING && StopRequested.load()) return true;
    static std::atomic<DWORD> checkpoint{0U};
    const bool pending = state == SERVICE_START_PENDING || state == SERVICE_STOP_PENDING;
    SERVICE_STATUS status{
        .dwServiceType = SERVICE_WIN32_OWN_PROCESS,
        .dwCurrentState = state,
        .dwControlsAccepted =
            state == SERVICE_RUNNING
                ? SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN | SERVICE_ACCEPT_SESSIONCHANGE
                : 0U,
        .dwWin32ExitCode = state==SERVICE_STOPPED && win32ExitCode!=NO_ERROR ? ERROR_SERVICE_SPECIFIC_ERROR : win32ExitCode,
        .dwServiceSpecificExitCode = state==SERVICE_STOPPED && win32ExitCode!=NO_ERROR ? devour::agent::windowsBootstrapServiceExit(BootstrapReason) : 0U,
        .dwCheckPoint = pending ? ++checkpoint : 0U,
        .dwWaitHint = waitHint,
    };
    return SetServiceStatus(ServiceStatusHandle, &status) != FALSE;
}

[[nodiscard]] bool baseFilteringEngineReady() noexcept
{
    const SC_HANDLE manager = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT);
    if (!manager) return false;
    const SC_HANDLE service = OpenServiceW(manager, L"BFE", SERVICE_QUERY_STATUS);
    SERVICE_STATUS_PROCESS status{};
    DWORD bytes{};
    const bool ready = service && QueryServiceStatusEx(service, SC_STATUS_PROCESS_INFO,
        reinterpret_cast<BYTE*>(&status), sizeof(status), &bytes) && status.dwCurrentState == SERVICE_RUNNING;
    if (service) CloseServiceHandle(service);
    CloseServiceHandle(manager);
    return ready;
}

[[nodiscard]] bool cleanupLegacyUserspaceFirewall() noexcept
{
    PWSTR programData{};
    if (SHGetKnownFolderPath(FOLDERID_ProgramData, KF_FLAG_DEFAULT, nullptr, &programData) != S_OK || !programData)
        return false;
    bool succeeded = false;
    try {
        // The compatibility cleaner validates this OS-derived exact installed
        // path again. Missing/disabled Hy2 never broadens the rule boundary.
        const auto cleaned = devour::agent::cleanupWindowsUserspaceLegacyFirewallRule(
            std::filesystem::path(programData) / L"DevourAgent" / L"engines" / L"hysteria2" / L"hysteria.exe");
        succeeded = cleaned.cleaned();
        if (!cleaned.cleaned()) devour::diagnostics::record(devour::diagnostics::Event::RuntimeFailure, {
            {devour::diagnostics::Field::Operation, 22U},
            {devour::diagnostics::Field::Error, cleaned.nativeError},
            {devour::diagnostics::Field::AgentError, cleaned.stage},
        });
    } catch (...) {}
    CoTaskMemFree(programData);
    return succeeded;
}

DWORD WINAPI serviceControlHandler(
    const DWORD control, const DWORD eventType, void* const eventData, void*)
{
    if (control == SERVICE_CONTROL_SESSIONCHANGE) {
        if (eventType == WTS_SESSION_LOGON && eventData != nullptr) {
            if (const auto signIns = ServiceSignIns.load().lock())
                signIns->signedIn(static_cast<const WTSSESSION_NOTIFICATION*>(eventData)->dwSessionId);
        }
        return NO_ERROR;
    }
    if (control == SERVICE_CONTROL_STOP ||
        control == SERVICE_CONTROL_SHUTDOWN) {
        ServiceStopControlReceived.store(true);
        if (control == SERVICE_CONTROL_SHUTDOWN) {
            SystemShutdown.store(true);
        }
        StopRequested.store(true);
        if (const auto session = ServicePrimarySession.load().lock()) session->requestConnectCancellation();
        publishServiceStatus(SERVICE_STOP_PENDING, NO_ERROR, 10000U);
    }
    return NO_ERROR;
}

// Bootstrap and final exception cleanup must use the same persisted boot
// deadline as the coordinator, even when no coordinator could be constructed.
[[nodiscard]] bool retainReconnectAtServiceBoundary(
    const devour::agent::protection::JournalRecord& record) noexcept
{
    using namespace devour::agent;
    using namespace protection;
    if (record.mode == ProtectionMode::Strict)
        return !windowsBootstrapProtectionHasNoConnectionRequest(record) &&
            !windowsProtectionOwnerStopRequested(record);
    if (!retainsReconnectProtection(record)) return false;
    const auto sample = SystemProfileValidityClock{}.sample();
    if (!sample || !isValidProfileValidityClockSample(*sample)) return false;
    const auto boot = devour::profile::sha256("Devour protection boot v2:" + sample->bootId).value_or(Digest32{});
    const ClockSample clock{.bootIdDigest = boot, .bootElapsedMs = sample->elapsedMilliseconds,
        .wallUnixSeconds = sample->wallUnixSeconds, .trusted = !isZeroDigest(boot)};
    return normalReconnectWindowValid(record, clock);
}

void serviceWorker()
{
    devour::agent::WindowsSystemBootstrapFailureCleanupApi bootstrapCleanupApi;
    devour::agent::WindowsBootstrapFailureCleanupGuard bootstrapCleanup(bootstrapCleanupApi);
    std::optional<std::filesystem::path> cleanupProtectionDirectory;
    std::atomic<bool> cleanupAuthorityReadBlocked{false};
    auto startupNormalWindowExpired = std::make_shared<std::atomic<bool>>(false);
    AgentDiagnosticsLifetime diagnosticsLifetime;
    DWORD serviceExitCode = ERROR_SERVICE_SPECIFIC_ERROR;
    // This owner outlives every runtime declared in the try scope below.
    // SCM must not observe STOPPED while destructors or WFP cleanup still run.
    devour::agent::WindowsAgentServiceCompletion completion([&] {
        (void)publishServiceStatus(SERVICE_STOP_PENDING, NO_ERROR, 10000U);
        // This independent authenticated read also covers failures before the
        // user scopes or coordinator have been constructed. It grants only
        // retention of the already-owned block, never connection authority.
        if (cleanupProtectionDirectory) {
            try {
                devour::agent::WindowsProtectionStateFileIo io(*cleanupProtectionDirectory);
                devour::agent::WindowsProtectionStateStore store(io);
                const auto authority = devour::agent::readWindowsBootstrapProtectionAuthority(store, true);
                bootstrapCleanup.retainOwnedProtection(!startupNormalWindowExpired->load() &&
                    (cleanupAuthorityReadBlocked.load(std::memory_order_acquire) ||
                    !authority.authenticated() ||
                    (authority.state.loaded() && !authority.ownerStopRequested() &&
                        !devour::agent::windowsProtectionOwnerStopRequested(*authority.state.record) &&
                        !devour::agent::windowsBootstrapProtectionHasNoConnectionRequest(*authority.state.record) &&
                        retainReconnectAtServiceBoundary(*authority.state.record))));
            } catch (...) { bootstrapCleanup.retainOwnedProtection(!startupNormalWindowExpired->load()); }
        }
        if (startupNormalWindowExpired->load()) {
            devour::agent::WindowsSystemWfpNativeApi independent;
            if (!independent.removeOwnedBlocksForOwnerRelease()) serviceExitCode = ERROR_SERVICE_SPECIFIC_ERROR;
            bootstrapCleanup.retainOwnedProtection(false);
        }
        const auto cleaned = bootstrapCleanup.cleanup();
        if (cleaned.helperStopWin32 != 0U || cleaned.ownedPolicyRemovalWin32 != 0U) {
            using devour::agent::WindowsAgentTeardown;
            // ERROR_GEN_FAILURE is the helpers' own bounded refusal to stop.
            if (!devour::agent::windowsAgentTeardownWaitsForNextBoot(cleaned.ownedPolicyRemovalWin32 == 0U &&
                    cleaned.helperStopWin32 == ERROR_GEN_FAILURE
                    ? WindowsAgentTeardown::TunnelStop : WindowsAgentTeardown::Other, SystemShutdown.load()))
                serviceExitCode = ERROR_SERVICE_SPECIFIC_ERROR;
            devour::diagnostics::record(devour::diagnostics::Event::RuntimeFailure, {
                {devour::diagnostics::Field::Operation, 6U},
                {devour::diagnostics::Field::Error, cleaned.ownedPolicyRemovalWin32},
                {devour::diagnostics::Field::AgentError, cleaned.helperStopWin32},
            });
        }
        (void)publishServiceStatus(SERVICE_STOPPED, serviceExitCode, 0U);
    });
    // Hashing and exact-owned engine teardown can outlive an SCM wait hint.
    // Keep checkpoints moving until publication, including exception paths.
    std::atomic<bool> startupDeadlineExpired{false};
    const devour::agent::WindowsAgentStartupBudget startupBudget(std::chrono::steady_clock::now());
    std::jthread startupProgress([&](const std::stop_token stop) {
        std::mutex mutex;
        std::condition_variable_any wake;
        std::unique_lock lock(mutex);
        while (!stop.stop_requested() && !StopRequested.load()) {
            if (startupBudget.expired(std::chrono::steady_clock::now())) {
                startupDeadlineExpired.store(true);
                StopRequested.store(true);
                (void)publishServiceStatus(SERVICE_STOP_PENDING, ERROR_TIMEOUT, 5000U);
                devour::diagnostics::record(devour::diagnostics::Event::RuntimeFailure, {
                    {devour::diagnostics::Field::Operation, 90U},
                    {devour::diagnostics::Field::SystemError, ERROR_TIMEOUT},
                });
                break;
            }
            (void)publishServiceStatus(SERVICE_START_PENDING, NO_ERROR, 5000U);
            (void)wake.wait_for(lock, stop, std::chrono::seconds(1), [] { return false; });
        }
    });
    try {
        // Owned NRPT is connection-scoped. A previous process can crash before
        // disarming it, so reconcile marker-owned rules before any recovery,
        // policy restore, helper dispatch or session can publish new authority.
        const bool inverseDnsClean = devour::agent::WindowsInverseDnsService::cleanupOwnedRules();
        const auto profileDnsClean = devour::agent::WindowsProfileDnsPolicy::cleanup();
        if (!inverseDnsClean || !profileDnsClean) {
            logStartupFailure(L"inverse sites: stale owned DNS steering cleanup failed", "InverseRecovery");
            serviceExitCode = ERROR_SERVICE_SPECIFIC_ERROR;
            return;
        }
        auto configuration = loadConfiguration();
        if (!configuration.has_value()) {
            logStartupFailure(L"configuration could not be loaded");
            serviceExitCode = ERROR_SERVICE_SPECIFIC_ERROR;
            return;
        }
        cleanupProtectionDirectory = configuration->identityDirectory;

        BootstrapReason=devour::agent::WindowsBootstrapReason::Namespace;
        if(!devour::agent::inspectWindowsBootstrapNamespace(configuration->identityDirectory)){
            logStartupFailure(L"protected bootstrap namespace refused");
            serviceExitCode = ERROR_SERVICE_SPECIFIC_ERROR;return;
        }
        diagnosticsLifetime.start(configuration->identityDirectory);
        BootstrapReason=devour::agent::WindowsBootstrapReason::ScopeReceipt;
        if(!configuration->userPolicy || !devour::agent::WindowsClientUserScopeRouter::inspectBootstrapReceiptsReadOnly(configuration->identityDirectory,*configuration->userPolicy,true)){
            logStartupFailure(L"user scope public receipt preflight refused");
            serviceExitCode = ERROR_SERVICE_SPECIFIC_ERROR;return;
        }
        BootstrapReason=devour::agent::WindowsBootstrapReason::Identity;
        devour::agent::WindowsDpapiAgentEncryptionIdentityStore identityStore(
            configuration->identityDirectory);
        auto identity = identityStore.loadOrCreate();
        if (!identity.loaded()) {
            logStartupFailure(
                L"identity: the encryption identity could not be created or "
                L"read under IdentityDirectory");
            serviceExitCode = ERROR_SERVICE_SPECIFIC_ERROR;
            return;
        }
        // The identity store has established the private agent-owned parent.
        // Diagnostic files are separate from identity/journals and cannot
        // influence whether an authenticated profile or cleanup is accepted.
        BootstrapReason=devour::agent::WindowsBootstrapReason::UserScopes;
        auto userScopes = std::make_shared<devour::agent::WindowsClientUserScopeRouter>(configuration->identityDirectory);
        if(!userScopes->initialize())throw std::runtime_error("user scope initialization failed");
        devour::agent::protection::Digest32 startupPrincipal{};
        auto startupProtectionMode = devour::agent::protection::ProtectionMode::NoBlocking;
        bool persistentStartupProtection = false;
        bool startupRetainedReconnect = false;
        bool startupOwnerStop = false;
        bool startupJournalMissing = false;
        std::optional<devour::agent::protection::JournalRecord> startupProtectionRecord;
        devour::agent::WindowsBootstrapProtectionAuthority startupProtectionAuthority;
        auto startupAuthorizationBlocked = std::make_shared<std::atomic<bool>>(false);
        auto startupRecoveryPending = std::make_shared<std::atomic<bool>>(false);
        auto startupNormalWindowWatchdogRunning = std::make_shared<std::atomic<bool>>(false);
        auto startupProtectionTimerRunning = std::make_shared<std::atomic<bool>>(false);
        auto startupNormalWindowHandoff = std::make_shared<std::atomic<bool>>(false);
        auto startupNormalWindowJoinMutex = std::make_shared<std::mutex>();
        auto startupGuardSlot = std::make_shared<std::atomic<std::weak_ptr<devour::agent::WindowsWireGuardWfpLeakGuard>>>();
        std::jthread startupNormalWindowWatchdog;
        const auto quiesceStartupNormalWindowWatchdog = [&startupNormalWindowWatchdog,
            startupNormalWindowWatchdogRunning, startupNormalWindowHandoff, startupNormalWindowJoinMutex] {
            const std::lock_guard lock(*startupNormalWindowJoinMutex);
            startupNormalWindowHandoff->store(true);
            startupNormalWindowWatchdog.request_stop();
            if (startupNormalWindowWatchdogRunning->load(std::memory_order_acquire)) return false;
            if (startupNormalWindowWatchdog.joinable()) startupNormalWindowWatchdog.join();
            return true;
        };
        const auto bootstrapRecoveryStartedAt = std::chrono::steady_clock::now();
        const auto readOfflineStop = [](const devour::agent::protection::JournalRecord& record)
            -> std::optional<devour::agent::protection::Generation> {
            const auto policy = devour::agent::readWindowsClientUsersPolicyReadOnly();
            return policy ? devour::agent::readWindowsOfflineOwnerStop(*policy, record) : std::nullopt;
        };
        const auto publishOfflineStopScope = [](const devour::agent::protection::JournalRecord& record) {
            if (const auto policy = devour::agent::readWindowsClientUsersPolicyReadOnly())
                devour::agent::publishWindowsOfflineOwnerStopScope(*policy, record);
        };
        BootstrapReason=devour::agent::WindowsBootstrapReason::ProtectionState;
        {
            devour::agent::WindowsProtectionStateFileIo io(configuration->identityDirectory);
            devour::agent::WindowsProtectionStateStore store(io);
            store.setOfflineOwnerStopMailbox(readOfflineStop, publishOfflineStopScope);
            startupProtectionAuthority = devour::agent::readWindowsBootstrapProtectionAuthority(store);
            const auto& authority = startupProtectionAuthority;
            const auto& state = authority.state;
            if (!authority.authenticated()) {
                // No mode, Stop or selector restoration decision is safe while
                // either authenticated authority is unreadable. Preserve native
                // B/Q and retry the complete reconciliation through live IPC.
                startupAuthorizationBlocked->store(true);
                startupRecoveryPending->store(true);
                bootstrapCleanup.retainOwnedProtection(true);
                logStartupFailure(L"protection authority requires recovery; native protection retained");
            }
            if (authority.authenticated()) {
                startupJournalMissing = state.error == devour::agent::WindowsProtectionStateStoreError::NotFound;
                if (state.loaded()) startupProtectionRecord = *state.record;
                const auto& ownerStop = authority.ownerStop;
                // The fast Stop leaf is independent of the journal writer. Inspect
                // it before persistent/global and inverse/selective restoration.
                startupOwnerStop = authority.ownerStopRequested();
                if (startupOwnerStop) {
                    startupPrincipal = ownerStop.tombstone->releasedRecord.owner.principalDigest;
                    startupProtectionMode = ownerStop.tombstone->releasedRecord.mode;
                }
                if(state.loaded()) {
                    if (!startupOwnerStop) {
                        startupPrincipal=state.record->owner.principalDigest;
                        startupProtectionMode = devour::agent::protection::effectiveProtectionMode(*state.record);
                        publishOfflineStopScope(*state.record);
                    }
                    startupOwnerStop = startupOwnerStop || devour::agent::windowsProtectionOwnerStopRequested(*state.record) ||
                        devour::agent::windowsBootstrapProtectionHasNoConnectionRequest(*state.record);
                    startupRetainedReconnect = !startupOwnerStop && retainReconnectAtServiceBoundary(*state.record);
                    persistentStartupProtection = !startupOwnerStop && startupProtectionMode == devour::agent::protection::ProtectionMode::Strict;
                    bootstrapCleanup.retainOwnedProtection(startupRetainedReconnect);
                    const auto freshNormalDeadline = devour::agent::windowsBootstrapNormalRecoveryDeadline(
                        *state.record, bootstrapRecoveryStartedAt);
                    if (!startupOwnerStop && startupProtectionMode == devour::agent::protection::ProtectionMode::Normal &&
                        (devour::agent::protection::retainsReconnectProtection(*state.record) || freshNormalDeadline)) {
                        if ((!freshNormalDeadline && !startupRetainedReconnect) ||
                            (freshNormalDeadline && std::chrono::steady_clock::now() >= *freshNormalDeadline))
                            startupNormalWindowExpired->store(true);
                        // Engine initialization precedes the ordinary coordinator
                        // timer and may stall. Use the old persisted deadline,
                        // or the immutable first-read origin for Online recovery.
                        startupNormalWindowWatchdogRunning->store(true);
                        startupNormalWindowWatchdog = std::jthread([record = *state.record, freshNormalDeadline,
                            startupNormalWindowExpired, startupNormalWindowWatchdogRunning, startupNormalWindowHandoff,
                            startupGuardSlot, &bootstrapCleanup](const std::stop_token stop) {
                            const auto completed = std::shared_ptr<void>(nullptr, [startupNormalWindowWatchdogRunning](void*) {
                                startupNormalWindowWatchdogRunning->store(false, std::memory_order_release);
                            });
                            std::mutex waitMutex;
                            std::condition_variable_any wake;
                            std::unique_lock waitLock(waitMutex);
                            while (!stop.stop_requested() && !startupNormalWindowHandoff->load() &&
                                (freshNormalDeadline ? std::chrono::steady_clock::now() < *freshNormalDeadline
                                    : retainReconnectAtServiceBoundary(record)))
                                (void)wake.wait_for(waitLock, stop, std::chrono::milliseconds(100), [] { return false; });
                            if (stop.stop_requested() || startupNormalWindowHandoff->load()) return;
                            startupNormalWindowExpired->store(true);
                            bootstrapCleanup.retainOwnedProtection(false);
                            if (const auto guard = startupGuardSlot->load().lock()) guard->interruptBlockingOpenOnly();
                            do {
                                devour::agent::WindowsSystemWfpNativeApi independent;
                                const bool opened = independent.removeOwnedBlocksForOwnerRelease();
                                devour::diagnostics::record(devour::diagnostics::Event::RuntimeFailure, {
                                    {devour::diagnostics::Field::Operation, 92U},
                                    {devour::diagnostics::Field::Success, opened},
                                });
                                if (opened) return;
                                (void)wake.wait_for(waitLock, stop, std::chrono::seconds(1), [] { return false; });
                            } while (!stop.stop_requested());
                        });
                    }
                }
            }
        }
        BootstrapReason=devour::agent::WindowsBootstrapReason::OwnerScope;
        auto initialUserScope=userScopes->startupScope(startupPrincipal);
        if (!initialUserScope) {
            startupAuthorizationBlocked->store(true);
            // This identity is composition only. The exact caller/router and
            // durable owner still authorize every request; Connect is fenced.
            initialUserScope = userScopes->startupScope({});
        }
        if(!initialUserScope)throw std::runtime_error("no authenticated user identity available");
        BootstrapReason=devour::agent::WindowsBootstrapReason::RuntimeInitialization;
        configuration->server.userScopes=userScopes;
        configuration->server.sealUpdateUserPolicy=[userScopes,directory=configuration->identityDirectory](
            const devour::agent::AuthenticatedDiagnosticActor& actor,std::string_view operation){
                return userScopes->allScopesSane() && devour::agent::sealWindowsUserUpdatePolicy(directory,operation,actor);
            };
        configuration->server.sharedEncryptionIdentity=initialUserScope->identity;
        const auto validityClock = initialUserScope->clock;
        configuration->server.validityClock = validityClock;
        auto stageJournal = initialUserScope->stageJournal;
        auto activeStageSlot = std::make_shared<std::atomic<std::shared_ptr<devour::agent::IStageProfileJournal>>>(stageJournal);
        configuration->server.stageJournal = stageJournal;
        std::shared_ptr<devour::agent::WindowsProtectionStateFileIo> protectionIo;
        std::shared_ptr<devour::agent::WindowsProtectionStateStore> protectionStore;
        auto protectionStoreSlot = std::make_shared<std::atomic<std::weak_ptr<devour::agent::WindowsProtectionStateStore>>>();
        std::shared_ptr<devour::agent::WindowsProtectionRuntime> protectionRuntime;
        std::shared_ptr<devour::agent::WindowsProtectionCoordinator> protectionCoordinator;
        std::shared_ptr<devour::agent::WindowsUpdateAuthorizationBackend> updateBackend;
        std::shared_ptr<devour::client::UpdateAuthorizationStore> updateStore;
        auto updateClock = std::make_shared<devour::profile::SystemWallClock>();
        if (devour::client::productionUpdateReleaseKeysConfigured()) {
            updateBackend = std::make_shared<devour::agent::WindowsUpdateAuthorizationBackend>(configuration->identityDirectory);
            updateStore = std::make_shared<devour::client::UpdateAuthorizationStore>(*updateBackend);
            devour::agent::AuthenticatedUpdatePrepareOptions updateOptions;
            updateOptions.updateKeys = devour::client::compiledUpdateReleaseKeys();
            updateOptions.installedVersion = devour::client::compiledUpdateInstalledVersion();
            updateOptions.installedChannel = devour::client::compiledUpdateReleaseChannel();
            // Current signed client-config has no release-v2 reference. Only
            // a future reviewed service policy source may enable preparation.
            updateOptions.policyAllowsUpdate = [] { return false; };
            configuration->server.updatePrepare = std::make_shared<devour::agent::AuthenticatedUpdatePrepareService>(
                *updateStore, *updateClock, std::move(updateOptions));
            configuration->server.updateAllowsMachineMutation = [directory = configuration->identityDirectory] {
                devour::agent::WindowsUpdateAuthorizationBackend backend(directory);
                devour::client::UpdateAuthorizationStore store(backend);
                const auto state = store.load();
                // Preparing before UAC must not strand Internet access when
                // the user cancels the elevation prompt. The privileged
                // verifier publishes durable Installing before releasing its lock
                // across MSI; uncertain installer outcomes still refuse mutation.
                return state.loaded() && (state.record.pendingPhase == devour::client::UpdateAuthorizationPhase::Empty ||
                    state.record.pendingPhase == devour::client::UpdateAuthorizationPhase::PendingPrepared ||
                    state.record.pendingPhase == devour::client::UpdateAuthorizationPhase::FailedRecoverable ||
                    state.record.pendingPhase == devour::client::UpdateAuthorizationPhase::FailedIndeterminate);
            };
        }
        auto protectionSlot = std::make_shared<std::atomic<std::weak_ptr<devour::agent::WindowsProtectionCoordinator>>>();
        auto protectionReleaseReason = std::make_shared<std::atomic<devour::agent::protection::ProtectionReleaseReason>>(
            devour::agent::protection::ProtectionReleaseReason::FailedConnectTerminal);
        std::shared_ptr<devour::agent::ResumableOpenVpnLanSession> resumableLan;
        std::shared_ptr<devour::agent::WindowsWireGuardSession>
            wireGuardSession;
        std::shared_ptr<devour::agent::WindowsNamedPipeConnectCancellation> connectCancellation;
        std::shared_ptr<devour::agent::IConnectionDiagnosticService> connectionDiagnostics;
        std::shared_ptr<devour::agent::OpenVpnLanSession> openVpnLanSession;
        // Weak ownership avoids a cycle: primary release checks LAN, while LAN
        // transport checks primary. Atomic publication also covers watchdogs
        // constructed before primary recovery is complete.
        auto lanPrimary = std::make_shared<std::atomic<
            std::weak_ptr<devour::agent::WindowsWireGuardSession>>>();
        std::unique_ptr<devour::failover::WindowsNetworkChangeMonitor>
            environmentMonitor;

        const auto helperExecutable =
            devour::agent::currentProcessImagePath();
        const auto helperSha256 =
            devour::agent::currentProcessImageSha256();
        if (!helperExecutable.has_value() || !helperSha256.has_value()) {
            logStartupFailure(
                L"runtime: the privileged helper image could not be resolved "
                L"or hashed");
            serviceExitCode = ERROR_INVALID_DATA;
            return;
        }
        const auto ownAdapterIds = ownedAdapterGuids(*configuration);
        if (!ownAdapterIds) {
            logStartupFailure(L"runtime: owned adapter identities exceed the bounded set or collide");
            serviceExitCode = ERROR_SERVICE_SPECIFIC_ERROR;
            return;
        }
        const auto& ownAdapterGuids = *ownAdapterIds;
        auto wfpNative = std::make_shared<devour::agent::WindowsSystemWfpNativeApi>(ownAdapterGuids, persistentStartupProtection);
        auto leakGuard = std::make_shared<devour::agent::WindowsWireGuardWfpLeakGuard>(wfpNative);
        leakGuard->deferBootstrapAuthorityReconciliation(startupAuthorizationBlocked->load());
        const auto runAuthenticatedStartupRecovery = [&](auto&& recover) {
            if (startupAuthorizationBlocked->load()) {
                startupRecoveryPending->store(true);
                return false;
            }
            return recover();
        };
        startupGuardSlot->store(leakGuard);
        if (startupNormalWindowExpired->load()) leakGuard->interruptBlockingOpenOnly();
        // SCM dependencies order clean installs; the bounded read handles old
        // service definitions and transient BFE startup without stopping IPC.
        const auto bfeDeadline = std::chrono::steady_clock::now() + std::chrono::seconds(10);
        while (!baseFilteringEngineReady() && !StopRequested.load() &&
            std::chrono::steady_clock::now() < bfeDeadline)
            std::this_thread::sleep_for(std::chrono::milliseconds(100));
        const auto bootstrapProtectionPlan = devour::agent::makeWindowsBootstrapProtectionRestorePlan(
            !startupAuthorizationBlocked->load() && startupProtectionRecord ? &*startupProtectionRecord : nullptr,
            !startupAuthorizationBlocked->load() && startupJournalMissing,
            !startupAuthorizationBlocked->load() && startupOwnerStop,
            !startupAuthorizationBlocked->load() && startupJournalMissing &&
                wfpNative->observeOwnedBlockDebt() == devour::agent::WindowsWfpOwnedBlockObservation::Absent,
            startupRetainedReconnect);
        startupOwnerStop = bootstrapProtectionPlan.stopConnection;
        devour::agent::beginWindowsBootstrapProtectionRestore(*leakGuard, startupOwnerStop);
        // Choose the effective user preference before selector restoration or engine recovery
        // can invoke its legacy arm path. Old implicit Normal/Legacy defaults
        // therefore cannot briefly reinstall their historical persistent block.
        if (bootstrapProtectionPlan.openGlobal) {
            bool open = false;
            for (unsigned attempt = 0U; attempt < 3U && !StopRequested.load(); ++attempt) {
                if (leakGuard->setBlockingEnabled(false, bootstrapProtectionPlan.mode ==
                        devour::agent::protection::ProtectionMode::NoBlocking)) { open = true; break; }
                if (attempt != 2U) std::this_thread::sleep_for(std::chrono::milliseconds(250));
            }
            if (!open) {
                // Failure to enumerate/commit is not proof that a BLOCK exists.
                // Publish IPC and let the bounded recovery path retry. Positive
                // owned BLOCK evidence still gates Connect and the coordinator's
                // independent safety teardown; foreign policy is never removed.
                if (!leakGuard->deferUnconfirmedOpenPolicyInspection()) startupRecoveryPending->store(true);
                devour::diagnostics::record(devour::diagnostics::Event::RuntimeFailure, {
                    {devour::diagnostics::Field::Operation, 11U}, // startup owned WFP release warning
                    {devour::diagnostics::Field::Error, ERROR_RETRY},
                });
                OutputDebugStringW(L"Devour agent startup warning: owned WFP release deferred after bounded retries.\n");
            }
        }
        // Restore owner-bound inverse protection before any ordinary guard or
        // network recovery. Its lifetime is independent of GUI and adapters.
        auto splitTunnelPolicy = std::make_shared<devour::agent::SplitTunnelPolicyStore>();
        auto networkJournal = std::make_shared<devour::agent::WindowsWireGuardNetworkJournal>(
            configuration->identityDirectory);
        auto networkApi = std::make_shared<devour::agent::WindowsWireGuardIpHelperApi>(
            leakGuard, std::make_shared<devour::agent::WindowsSystemIpHelperNativeApi>(),
            std::make_shared<devour::agent::WindowsBypassRouteJournal>(
                configuration->identityDirectory / L"bypass-routes"));
        auto networkPolicy = std::make_shared<devour::agent::WindowsWireGuardNetworkPolicy>(
            networkApi, networkJournal, splitTunnelPolicy);
        auto trafficJournal = std::make_shared<devour::agent::WindowsTrafficJournalObserver>(
            devour::agent::TrafficJournal::instance(), devour::agent::makeWindowsTrafficJournalEtw(),
            [&wireGuardSession] {
                return wireGuardSession ? wireGuardSession->trafficJournalBinding()
                                        : devour::agent::WindowsTrafficJournalBindingObservation{};
            },
            [splitTunnelPolicy](const devour::agent::WindowsTrafficJournalOwner& owner) {
                using Access = devour::agent::WindowsTrafficJournalAccess;
                const auto owns = splitTunnelPolicy->connectionOwnership(owner.principal, owner.epoch);
                if (!owns) return Access::Idle;
                return *owns ? Access::Owner : Access::Other;
            }, devour::agent::WindowsTrafficJournalObserver::ReadAddresses{},
            [networkPolicy](const devour::agent::WindowsTrafficJournalBinding& binding)
                -> std::optional<devour::agent::WireGuardEndpoint> {
                if (binding.engine != devour::agent::ProtocolEngineKind::WireGuard) return std::nullopt;
                const auto plan = networkPolicy->currentPayloadPlan(binding.interfaceLuid);
                if (!plan || plan->role != devour::agent::WindowsWireGuardNetworkPlanRole::Active) return std::nullopt;
                return plan->endpoint;
            });
        networkPolicy->setInverseRoutingPublisher([identity = configuration->identityDirectory](const auto& prefixes) {
            return devour::agent::writeWindowsXrayRoutingSnapshot(identity, prefixes);
        });
        auto inverseSlot = std::make_shared<std::weak_ptr<devour::agent::WindowsInversePolicyService>>();
        auto inverseDnsSuppressed = std::make_shared<std::atomic<bool>>(false);
        auto routingRulesDns = std::make_shared<std::atomic<bool>>(false);
        auto rulesProgramNeedsDns = std::make_shared<std::atomic<bool>>(false);
        auto liveRoutingRules = std::make_shared<devour::agent::WindowsInversePolicyService::LiveRoutingRulesApply>();
        auto liveApplicationPolicy =
            std::make_shared<devour::agent::WindowsInversePolicyService::LiveApplicationPolicyApply>();
        auto inverseDns = std::make_shared<devour::agent::WindowsInverseDnsService>(
            [inverseSlot](const std::vector<devour::agent::WireGuardIpPrefix>& prefixes) {
                const auto service = inverseSlot->lock(); return service && service->learn(prefixes);
            });
        auto nativeDns = std::make_shared<devour::agent::WindowsNativeDnsSupervisor>(networkPolicy, leakGuard,
            [inverseDnsSuppressed, leakGuard] {
                return !StopRequested.load() && !inverseDnsSuppressed->load(std::memory_order_acquire) &&
                    !leakGuard->connectionProtectionStopped();
            });
        configuration->server.nameRulesDnsState = [nativeDns] { return nativeDns->state(); };
        std::jthread nativeDnsThread([nativeDns](std::stop_token stop) {
            namespace diag = devour::diagnostics;
            std::mutex mutex; std::condition_variable_any wake; std::unique_lock lock(mutex);
            diag::PollLog pollLog;
            while (!stop.stop_requested() && !StopRequested.load()) {
                {
                    const devour::agent::WindowsPeriodicObservationScope observation;
                    diag::DiagnosticPhaseBatch phases;
                    const auto started = diag::SpanClock::now();
                    bool failed = false;
                    try { nativeDns->synchronize(); }
                    catch (...) { failed = true; (void)nativeDns->disarm(); }
                    const auto finished = diag::SpanClock::now();
                    if (!pollLog.recordDetail({static_cast<std::uint64_t>(nativeDns->state()),
                            nativeDns->cleanupComplete(), failed}, finished, finished - started, 0U,
                            diag::SpanPhase::NativeDnsPoll)) phases.discardTimings();
                }
                (void)wake.wait_for(lock, stop, std::chrono::milliseconds(500), [] { return false; });
            }
            (void)nativeDns->disarm();
        });
        auto inverseService = std::make_shared<devour::agent::WindowsInversePolicyService>(
            splitTunnelPolicy, devour::agent::makeWindowsInversePolicyState(configuration->identityDirectory),
            devour::agent::WindowsInversePolicyOperations{
                .configureApplications = [leakGuard](const devour::agent::SplitTunnelPolicy& policy) {
                    return leakGuard->setApplicationPolicy(policy.applicationsMode, policy.executables);
                },
                .protect = [networkPolicy](const auto& prefixes) {
                    return networkPolicy->setInverseResolvedPrefixes(prefixes);
                },
                .configureDns = [inverseDns](const devour::agent::SplitTunnelPolicy& policy) {
                    return policy.mode != devour::agent::SplitTunnelMode::Off && !policy.domains.empty()
                        ? inverseDns->start(policy.domains, policy.mode == devour::agent::SplitTunnelMode::Exclude)
                        : inverseDns->stopAndDisarm();
                },
                .dnsConnectionAvailable = [inverseDnsSuppressed, networkPolicy, leakGuard] {
                    return !inverseDnsSuppressed->load(std::memory_order_acquire) &&
                        !leakGuard->connectionProtectionStopped() && networkPolicy->activeInverseTunnel().has_value();
                },
                .noOrphanDns = [leakGuard] {
                    const auto domains = devour::agent::WindowsInverseDnsService::recoverDomains();
                    const auto guard = leakGuard->inversePolicyPresent();
                    return domains && domains->empty() && guard && !*guard;
                },
                .modeChangeAllowed = [networkPolicy] { return networkPolicy->pendingInterfaceLuids().empty(); },
                .dormantStagingAllowed = [leakGuard] { return leakGuard->connectionProtectionStopped(); },
                .stageDormantPolicy = [leakGuard](const auto& policy, const auto& learned) {
                    return leakGuard->stageDormantPolicy(policy, learned);
                },
                .publishLearned = [networkPolicy](const auto& prefixes) {
                    return networkPolicy->setInverseResolvedPrefixes(prefixes, true);
                },
            });
        *inverseSlot = inverseService;
        const bool inverseReady = !startupAuthorizationBlocked->load() &&
            devour::agent::restoreWindowsBootstrapSelectivePolicy(
                *leakGuard, startupProtectionAuthority, bootstrapProtectionPlan,
                [inverseService] { return inverseService->restore(); });
        if (!inverseReady) {
            startupRecoveryPending->store(true);
            logStartupFailure(L"inverse sites: durable owner, selected guard or DNS steering could not be restored", "InverseRecovery");
        }
        // This thread reads only a copied active native binding. DNS I/O and
        // TTL refresh live in their own bounded worker, outside engine locks.
        std::jthread inverseNetworkThread([inverseDns, inverseService, inverseDnsSuppressed, leakGuard, networkPolicy](std::stop_token stop) {
            namespace diag = devour::diagnostics;
            std::mutex mutex; std::condition_variable_any wake; std::unique_lock lock(mutex);
            diag::PollLog pollLog;
            while (!stop.stop_requested() && !StopRequested.load()) {
                const devour::agent::WindowsPeriodicObservationScope observation;
                std::optional<diag::DiagnosticPhaseBatch> phases(std::in_place);
                const auto started = diag::SpanClock::now();
                std::uint64_t boundTunnel = 0U;
                bool failed = false;
                try {
                    std::optional<devour::agent::WindowsInverseDnsNetwork> network;
                    if (!inverseDnsSuppressed->load(std::memory_order_acquire) && !leakGuard->connectionProtectionStopped())
                    if (const auto tunnel = networkPolicy->activeInverseTunnel()) {
                        NET_LUID luid{}; luid.Value = tunnel->interfaceLuid; NET_IFINDEX index{};
                        if (ConvertInterfaceLuidToIndex(&luid, &index) == NO_ERROR && index != 0U)
                            network = devour::agent::WindowsInverseDnsNetwork{
                                index, tunnel->dnsServers, tunnel->interfaceLuid, tunnel->sourceAddresses};
                    }
                    if (network) boundTunnel = network->interfaceLuid;
                    inverseDns->setNetwork(std::move(network));
                    (void)inverseService->synchronizeDns();
                } catch (...) {
                    failed = true;
                    inverseDns->setNetwork(std::nullopt);
                    (void)inverseService->suspendDns();
                }
                const auto finished = diag::SpanClock::now();
                if (!pollLog.recordDetail({boundTunnel, failed}, finished, finished - started, 0U,
                        diag::SpanPhase::InverseDnsPoll)) phases->discardTimings();
                phases.reset();
                (void)wake.wait_for(lock, stop, std::chrono::milliseconds(500), [] { return false; });
            }
            inverseDns->setNetwork(std::nullopt);
            (void)inverseService->suspendDns();
        });
        configuration->server.splitTunnelPolicy = splitTunnelPolicy;
        configuration->server.enableInverseSplitTunnel = true;
        configuration->server.enableApplicationSplitTunnel = true;
        configuration->server.applicationSplitTunnelReady = [inverseService, &configuration] {
#if defined(DEVOUR_WINDOWS_XRAY_APPLICATION_SPLIT_CONFIGURED) && DEVOUR_WINDOWS_XRAY_APPLICATION_SPLIT_CONFIGURED
            return configuration && configuration->xrayReality.has_value() && inverseService->ready();
#else
            return false;
#endif
        };
        configuration->server.inverseSplitTunnelReady = [inverseService] { return inverseService->ready(); };
        configuration->server.applyInverseSplitPolicy = [inverseService, inverseDns, inverseDnsSuppressed, leakGuard,
            liveRoutingRules, liveApplicationPolicy](
            const devour::agent::AuthenticatedDiagnosticActor& actor,
            const devour::agent::SplitTunnelPolicy& policy, const bool explicitPolicyUpdate) {
            if (!explicitPolicyUpdate) {
                const auto epoch = inverseDns->authorizationEpoch();
                if (leakGuard->connectionProtectionStopped()) return devour::agent::LocalAgentError::Unavailable;
                inverseDnsSuppressed->store(false, std::memory_order_release);
                if (!inverseDns->authorizeAnswers(epoch)) {
                    inverseDnsSuppressed->store(true, std::memory_order_release);
                    return devour::agent::LocalAgentError::Unavailable;
                }
            }
            return inverseService->apply(actor, policy, explicitPolicyUpdate, *liveRoutingRules, *liveApplicationPolicy);
        };
        const auto compileNativeRules = [trust = configuration->server.runtimeTrust, xray = configuration->xrayReality](
            const devour::agent::SplitTunnelPolicy& policy) -> std::shared_ptr<const devour::agent::WindowsWireGuardRoutingRules> {
            using namespace devour::agent;
            if (!policy.routingRulesEnabled) return {};
            std::filesystem::path assets;
            if (const auto installed = trust ? trust->snapshot() : nullptr) {
                assets = std::filesystem::u8path(installed->guiPath).parent_path() / L"engines" / L"xray";
            } else if (xray) assets = xray->runtime.executablePath.parent_path();
            const auto compiled = WindowsWireGuardRoutingRules::compile(policy, assets, true);
            return compiled ? std::make_shared<WindowsWireGuardRoutingRules>(*compiled) : nullptr;
        };
        const auto setRoutingRulesDns = [nativeDns, routingRulesDns](const bool enable) {
            nativeDns->request(enable);
            if (!enable && !nativeDns->pause()) return false;
            routingRulesDns->store(enable, std::memory_order_release);
            return true;
        };
        configuration->server.prepareRoutingRules = [networkPolicy, routingRulesDns, rulesProgramNeedsDns,
            compileNativeRules, setRoutingRulesDns](
                const devour::agent::SplitTunnelPolicy& policy, const devour::agent::ProtocolEngineKind engine,
                const bool standby) {
            using namespace devour::agent;
            try {
                const bool native = engine == ProtocolEngineKind::WireGuard || engine == ProtocolEngineKind::AmneziaWireGuard;
                if (standby) {
                    if (!native) return true;
                    const auto compiled = compileNativeRules(policy);
                    if (!compiled || !networkPolicy->configureRoutingRules(policy, compiled)) return false;
                    rulesProgramNeedsDns->store(compiled->needsDns(), std::memory_order_release);
                    return true;
                }
                if (!native) {
                    if (!networkPolicy->configureRoutingRules({}, {})) return false;
                    (void)setRoutingRulesDns(false);
                    rulesProgramNeedsDns->store(false, std::memory_order_release);
                    return true;
                }
                const auto compiled = compileNativeRules(policy);
                if ((policy.routingRulesEnabled && !compiled) || !networkPolicy->configureRoutingRules(policy, compiled)) return false;
                // Only request name steering here. Readback of the committed
                // native tunnel and UDP/TCP proof precede NRPT publication.
                const bool dns = compiled && compiled->needsDns();
                if ((dns || routingRulesDns->load(std::memory_order_acquire)) && !setRoutingRulesDns(dns)) return false;
                rulesProgramNeedsDns->store(dns, std::memory_order_release);
                return true;
            } catch (...) { return false; }
        };
        configuration->server.abandonRoutingRulesDns = [networkPolicy, nativeDns, routingRulesDns] {
            if (!networkPolicy->activeInverseTunnel() && routingRulesDns->exchange(false, std::memory_order_acq_rel)) {
                nativeDns->request(false);
                (void)nativeDns->pause();
            }
        };
        if (!startupAuthorizationBlocked->load() && !leakGuard->setProtectionPersistence(persistentStartupProtection))
            startupRecoveryPending->store(true);
        // MpsSvc/COM can wait on Windows. It is optional legacy PERMIT cleanup,
        // and must never delay the first open-only block removal at boot.
        if (!persistentStartupProtection) (void)cleanupLegacyUserspaceFirewall();
        if (StopRequested.load()) return;
        auto rawAmneziaRuntime = std::make_shared<
            devour::agent::WindowsAmneziaWireGuardRuntime>(
            devour::agent::WindowsAmneziaWireGuardRuntimeConfiguration{
                .helperExecutablePath = *helperExecutable,
                .helperExecutableSha256 = *helperSha256,
                .stateDirectory = configuration->identityDirectory,
            });
        auto rawAmneziaReserveRuntime = std::make_shared<
            devour::agent::WindowsAmneziaWireGuardRuntime>(
            devour::agent::WindowsAmneziaWireGuardRuntimeConfiguration{
                .helperExecutablePath = *helperExecutable,
                .helperExecutableSha256 = *helperSha256,
                .stateDirectory = configuration->identityDirectory / L"awg-reserve",
                .serviceName = std::wstring(devour::agent::WindowsAmneziaWireGuardReserveServiceName),
            });
        if (!configuration->openVpn.has_value()) {
            if (!runAuthenticatedStartupRecovery([&] { return recoverDisabledEngineNetworkPolicy(
                    configuration->identityDirectory / L"openvpn-network", leakGuard); })) {
                logStartupFailure(
                    L"openvpn disabled: a pending or unreadable network "
                    L"journal could not prove owned route cleanup");
                startupRecoveryPending->store(true);
            }
        }
        if (!configuration->openVpnLan.has_value()) {
            if (!runAuthenticatedStartupRecovery([&] { return recoverDisabledEngineNetworkPolicy(
                    configuration->identityDirectory / L"openvpn-lan-network", leakGuard); })) {
                logStartupFailure(
                    L"openvpn LAN unavailable: outstanding network journal "
                    L"could not prove owned route cleanup");
                startupRecoveryPending->store(true);
            }
        }

        std::vector<devour::agent::VpnAdapterRegistration> registrations;
        std::vector<std::shared_ptr<
            devour::agent::WindowsWireGuardNetworkPolicy>> guardedPolicies;
        // WG and both managed AWG slots share one durable payload policy and
        // one WFP owner. Recovery is required even with either engine disabled.
        // A surviving physical bypass route can outrank the next tunnel's
        // routes, even when that tunnel has split routing disabled.
        if (!runAuthenticatedStartupRecovery([&] { return networkApi->recoverJournaledBypassRoutes(); }))
            devour::diagnostics::record(devour::diagnostics::Event::RuntimeFailure, {
                {devour::diagnostics::Field::Operation, 91U},
                {devour::diagnostics::Field::Ready, 0U},
            });
        guardedPolicies.push_back(networkPolicy);
        auto managedLibrary = configuration->amneziaWireGuard
            ? configuration->amneziaWireGuard->library
            : devour::agent::WindowsAmneziaWireGuardTunnelLibraryConfiguration{};
        managedLibrary.requireAgentManagedFirewall = configuration->amneziaWireGuard.has_value();
        auto managedRuntimeConfiguration = devour::agent::WindowsAgentManagedAwgRuntimeConfiguration{
                .library = managedLibrary, .helperExecutablePath = *helperExecutable,
                .helperExecutableSha256 = *helperSha256,
                .ownerContext = [activeStageSlot, protectionStoreSlot](const std::string_view candidateId)
                    -> std::optional<devour::agent::WindowsManagedAwgOwnerContext> {
                    const auto store = protectionStoreSlot->load().lock();
                    if (!store) return std::nullopt;
                    const auto activeStage=activeStageSlot->load();if(!activeStage)return std::nullopt;
                    const auto stage = activeStage->load();
                    const auto authority = devour::agent::readWindowsBootstrapProtectionAuthority(*store);
                    if (!stage.loaded() || !authority.authenticated() || !authority.state.loaded() ||
                        authority.ownerStopRequested()) return std::nullopt;
                    return devour::agent::windowsManagedAwgOwnerContext(*stage.record, *authority.state.record, candidateId);
                },
                .networkPolicy = networkPolicy,
                .excludedAdapterGuids = ownAdapterGuids,
                // Keep the image-, transport- and endpoint-scoped permit
                // effective across live policy changes for both AWG roles.
                // Explicit rule blocks still outrank the managed permit.
                .routingRulesSelected = [] { return true; },
            };
        auto amneziaRuntime = devour::agent::loadWindowsIndependentEngine<
            std::shared_ptr<devour::agent::WindowsAgentManagedAwgRuntimePool>>(
            [&] { return makeManagedAwgRuntimePool(rawAmneziaRuntime, rawAmneziaReserveRuntime,
                managedRuntimeConfiguration, leakGuard); },
            [&] { configuration->amneziaWireGuard.reset();
                configuration->unavailableEngines.push_back(devour::agent::ProtocolEngineKind::AmneziaWireGuard); });
        if (!amneziaRuntime) {
            managedRuntimeConfiguration.library = {};
            amneziaRuntime = makeManagedAwgRuntimePool(rawAmneziaRuntime, rawAmneziaReserveRuntime,
                managedRuntimeConfiguration, leakGuard);
        }
        BootstrapReason=devour::agent::WindowsBootstrapReason::RuntimeRecovery;
        auto userspaceRuntimes = makeUserspaceRuntimes(*configuration, leakGuard, networkPolicy, ownAdapterGuids, splitTunnelPolicy);
        guardedPolicies.insert(guardedPolicies.end(), userspaceRuntimes->legacyPolicies.begin(),
            userspaceRuntimes->legacyPolicies.end());
        if (!runAuthenticatedStartupRecovery([&] { return userspaceRuntimes->recover(); })) {
            logStartupFailure(L"userspace: fixed slot or legacy network recovery debt remains", "UserspaceRecovery");
            startupRecoveryPending->store(true);
        }
        const bool awgRecovered = runAuthenticatedStartupRecovery([&] { return amneziaRuntime->recover().succeeded(); });
        if (!awgRecovered || !amneziaRuntime->debtClean()) {
            const bool isolatedLegacyAwgDebt = startupProtectionMode == devour::agent::protection::ProtectionMode::NoBlocking &&
                amneziaRuntime->recoveryDebtIsolatedToUnownedLegacyRoutes();
            if (isolatedLegacyAwgDebt) {
                devour::diagnostics::record(devour::diagnostics::Event::RuntimeFailure, {
                    {devour::diagnostics::Field::Operation, 12U}, // optional AWG legacy unowned route debt
                    {devour::diagnostics::Field::Error, ERROR_RETRY},
                });
                OutputDebugStringW(L"Devour agent startup warning: isolated AWG legacy route debt retained; other NoBlocking engines remain available.\n");
            } else {
                logStartupFailure(L"amneziawireguard: primary or reserve recovery debt remains", "AwgRecovery");
                startupRecoveryPending->store(true);
            }
        }
        if (!configuration->wireGuard &&
            !runAuthenticatedStartupRecovery([&] { return recoverDisabledEngineNetworkPolicy(configuration->identityDirectory, leakGuard); })) {
            logStartupFailure(
                L"wireguard unavailable: owned shared network routes could not be recovered", "WireGuardRecovery");
            startupRecoveryPending->store(true);
        }
        auto startupSessionRecoveryComplete = std::make_shared<std::atomic<bool>>(false);
        const auto recoverStartupDebt = [leakGuard, networkApi, userspaceRuntimes, amneziaRuntime, inverseService,
            startupSessionRecoveryComplete,
            startupRecoveryPending, startupAuthorizationBlocked, userScopes, quiesceStartupNormalWindowWatchdog,
            identityDirectory = configuration->identityDirectory](
                const std::function<devour::agent::WindowsWireGuardSessionResult()>& recoverSession,
                const std::shared_ptr<devour::agent::WindowsProtectionStateStore>& liveStore = {}) {
            using devour::agent::protection::ProtectionError;
            const bool otherRecoveryPending = startupRecoveryPending->load();
            if (!otherRecoveryPending && networkApi->startupBypassRouteRecoveryComplete()) return ProtectionError::None;
            if (otherRecoveryPending && !leakGuard->openPolicyInspectionDeferred() && !baseFilteringEngineReady())
                return ProtectionError::RecoveryRequired;
            // A retry may run long after startup, after Stop or after the one
            // Normal window. Never restore captured startup retention/lifetime.
            devour::agent::WindowsProtectionStateFileIo recoveryIo(identityDirectory);
            devour::agent::WindowsProtectionStateStore recoveryStore(recoveryIo);
            const auto authority = devour::agent::readWindowsBootstrapProtectionAuthority(
                liveStore ? *liveStore : recoveryStore, true);
            if (!authority.authenticated()) {
                startupAuthorizationBlocked->store(true);
                leakGuard->deferBootstrapAuthorityReconciliation(true);
                return ProtectionError::RecoveryRequired;
            }
            const auto& currentProtection = authority.state;
            const auto recoveredAdmission = devour::agent::revalidateWindowsBootstrapConnectionAdmission(
                *startupAuthorizationBlocked, false, [&] {
                    const auto principal = currentProtection.loaded() ? currentProtection.record->owner.principalDigest :
                        devour::agent::protection::Digest32{};
                    const auto scope = userScopes->startupScope(principal);
                    return scope && (principal == devour::agent::protection::Digest32{} || scope->principalDigest == principal);
                });
            if (recoveredAdmission != ProtectionError::None) return recoveredAdmission;
            if (!quiesceStartupNormalWindowWatchdog()) return ProtectionError::CleanupRequired;
            const bool bypassRecovered = networkApi->recoverJournaledBypassRoutes();
            if (!otherRecoveryPending) return bypassRecovered ? ProtectionError::None : ProtectionError::CleanupRequired;
            leakGuard->deferBootstrapAuthorityReconciliation(false);
            const auto currentNative = leakGuard->observeProtectionPolicy();
            const bool noConnectionRequested = authority.ownerStopRequested() || (currentProtection.loaded() &&
                (devour::agent::windowsProtectionOwnerStopRequested(*currentProtection.record) ||
                    devour::agent::windowsBootstrapProtectionHasNoConnectionRequest(*currentProtection.record))) ||
                (currentProtection.error == devour::agent::WindowsProtectionStateStoreError::NotFound &&
                    (currentNative == devour::agent::WindowsWfpProtectionObservation::Absent ||
                        currentNative == devour::agent::WindowsWfpProtectionObservation::OwnedOpen));
            if (noConnectionRequested) leakGuard->stopConnectionProtection();
            const auto currentMode = currentProtection.loaded()
                ? devour::agent::protection::effectiveProtectionMode(*currentProtection.record)
                : devour::agent::protection::ProtectionMode::NoBlocking;
            const bool currentStrict = currentProtection.loaded() &&
                !noConnectionRequested && currentMode == devour::agent::protection::ProtectionMode::Strict;
            const bool currentRetained = !noConnectionRequested && currentProtection.loaded() &&
                retainReconnectAtServiceBoundary(*currentProtection.record);
            bool clean = currentStrict || currentRetained || leakGuard->setBlockingEnabled(false,
                currentMode == devour::agent::protection::ProtectionMode::NoBlocking);
            clean = leakGuard->setProtectionPersistence(currentStrict) && clean;
            // Every operation retains its own exact adapter/journal boundary.
            // A failed sibling cannot skip cleanup of the remaining engines.
            clean = userspaceRuntimes->recover() && clean;
            const bool awgRecovered = amneziaRuntime->recover().succeeded();
            const bool awgClean = amneziaRuntime->debtClean();
            const bool awgIsolated = currentMode == devour::agent::protection::ProtectionMode::NoBlocking &&
                amneziaRuntime->recoveryDebtIsolatedToUnownedLegacyRoutes();
            clean = ((awgRecovered && awgClean) || awgIsolated) && clean;
            for (const auto& directory : networkDebtDirectories(identityDirectory))
                clean = recoverDisabledEngineNetworkPolicy(directory, leakGuard) && clean;
            if (recoverSession) clean = devour::agent::recoverWindowsBootstrapSession(
                recoverSession, *startupSessionRecoveryComplete) && clean;
            clean = allNetworkJournalsEmpty(identityDirectory) && bypassRecovered && clean;
            // Recovery may have removed stale interface legs which prevented
            // the first guard-first inverse restore from publishing DNS.
            const auto recoveryProtectionPlan = devour::agent::makeWindowsBootstrapProtectionRestorePlan(
                currentProtection.loaded() ? &*currentProtection.record : nullptr,
                currentProtection.error == devour::agent::WindowsProtectionStateStoreError::NotFound,
                noConnectionRequested,
                currentNative == devour::agent::WindowsWfpProtectionObservation::Absent ||
                    currentNative == devour::agent::WindowsWfpProtectionObservation::OwnedOpen,
                currentRetained);
            clean = devour::agent::restoreWindowsBootstrapSelectivePolicy(
                *leakGuard, authority, recoveryProtectionPlan,
                [inverseService] { return inverseService->restore(); }) && clean;
            if (clean) startupRecoveryPending->store(false);
            return clean ? ProtectionError::None : ProtectionError::CleanupRequired;
        };
        if (configuration->wireGuard.has_value()) {
            (void)devour::agent::loadWindowsIndependentEngine<std::optional<bool>>(
                [&]() -> std::optional<bool> {
                    auto wireGuardNt =
                        std::make_shared<devour::agent::WindowsWireGuardNtLibrary>(
                            configuration->wireGuard->library);
                    // Every engine identity is excluded, including fixed userspace
                    // TUNs that may survive long enough to be visible during recovery.
                    auto endpointResolver = std::make_shared<
                        devour::agent::WindowsWireGuardEndpointResolver>(
                        devour::agent::WindowsWireGuardEndpointResolverConfiguration{
                            .excludedAdapterGuids = ownAdapterGuids,
                        },
                        std::make_shared<
                            devour::agent::
                                WindowsSystemWireGuardEndpointResolutionApi>());
                    configuration->wireGuard->adapter.excludedAdapterGuids =
                        ownAdapterGuids;
                    auto adapter =
                        std::make_shared<devour::agent::WindowsWireGuardNtAdapter>(
                            configuration->wireGuard->adapter,
                            std::move(wireGuardNt),
                            networkPolicy,
                            std::move(endpointResolver));
                    registrations.push_back(
                        devour::agent::VpnAdapterRegistration{
                            .engine = devour::agent::ProtocolEngineKind::WireGuard,
                            .adapter = std::move(adapter),
                        });
                    return true;
                }, [&] {
                    configuration->wireGuard.reset();
                    configuration->unavailableEngines.push_back(devour::agent::ProtocolEngineKind::WireGuard);
                });
            if (!configuration->wireGuard && !runAuthenticatedStartupRecovery([&] {
                    return recoverDisabledEngineNetworkPolicy(configuration->identityDirectory, leakGuard); }))
                startupRecoveryPending->store(true);
        }

        if (configuration->amneziaWireGuard.has_value()) {
            auto endpointResolver = std::make_shared<
                devour::agent::WindowsWireGuardEndpointResolver>(
                devour::agent::WindowsWireGuardEndpointResolverConfiguration{
                    .excludedAdapterGuids = ownAdapterGuids,
                },
                std::make_shared<devour::agent::WindowsSystemWireGuardEndpointResolutionApi>());
            registrations.push_back(
                devour::agent::VpnAdapterRegistration{
                    .engine =
                        devour::agent::ProtocolEngineKind::AmneziaWireGuard,
                    .adapter = std::make_shared<
                        devour::agent::AmneziaWireGuardAdapter>(
                        amneziaRuntime, [endpointResolver](const std::string_view hostname) {
                            return endpointResolver->resolve(hostname);
                        }),
                });
        }

        if (configuration->hysteria2) {
            registrations.push_back({
                .engine = devour::agent::ProtocolEngineKind::Hysteria2,
                .adapter = std::make_shared<devour::agent::Hysteria2Adapter>(userspaceRuntimes->hysteria),
            });
        }
        if (configuration->xrayReality) {
            registrations.push_back({
                .engine = devour::agent::ProtocolEngineKind::XrayReality,
                .adapter = std::make_shared<devour::agent::XrayRealityAdapter>(userspaceRuntimes->xray),
            });
        }

        if (configuration->openVpn.has_value()) {
            (void)devour::agent::loadWindowsIndependentEngine<std::optional<bool>>(
                [&]() -> std::optional<bool> {
                    configuration->openVpn->runtime.excludedAdapterGuids =
                        ownAdapterGuids;
                    if (!devour::agent::isValidWindowsOpenVpnRuntimeConfiguration(
                            configuration->openVpn->runtime)) {
                        logStartupFailure(
                            L"openvpn: complete owned-adapter exclusion set did not "
                            L"pass runtime validation");
                        return std::nullopt;
                    }
                    auto networkApi =
                        std::make_shared<devour::agent::WindowsWireGuardIpHelperApi>(
                            leakGuard,
                            std::make_shared<
                                devour::agent::WindowsSystemIpHelperNativeApi>());
                    auto networkJournal = std::make_shared<
                        devour::agent::WindowsWireGuardNetworkJournal>(
                            configuration->identityDirectory / L"openvpn-network");
                    auto networkPolicy = std::make_shared<
                        devour::agent::WindowsWireGuardNetworkPolicy>(
                            std::move(networkApi), std::move(networkJournal));
                    guardedPolicies.push_back(networkPolicy);
                    auto endpointResolver = std::make_shared<
                        devour::agent::WindowsWireGuardEndpointResolver>(
                            devour::agent::WindowsWireGuardEndpointResolverConfiguration{
                                .excludedAdapterGuids = ownAdapterGuids,
                            },
                            std::make_shared<
                                devour::agent::
                                    WindowsSystemWireGuardEndpointResolutionApi>());
                    auto openVpnRuntime =
                        std::make_shared<devour::agent::WindowsOpenVpnRuntime>(
                            configuration->openVpn->runtime,
                            leakGuard,
                            std::move(networkPolicy),
                            std::move(endpointResolver));
                    registrations.push_back(
                        devour::agent::VpnAdapterRegistration{
                            .engine = devour::agent::ProtocolEngineKind::OpenVpn,
                            .adapter = std::make_shared<devour::agent::OpenVpnAdapter>(
                                std::move(openVpnRuntime)),
                        });
                    return true;
                }, [&] {
                    configuration->openVpn.reset();
                    configuration->openVpnLan.reset();
                    configuration->unavailableEngines.push_back(devour::agent::ProtocolEngineKind::OpenVpn);
                });
            if (!configuration->openVpn && !runAuthenticatedStartupRecovery([&] {
                    return recoverDisabledEngineNetworkPolicy(configuration->identityDirectory / L"openvpn-network", leakGuard); }))
                startupRecoveryPending->store(true);
        }

        if (configuration->openVpnLan.has_value()) {
            (void)devour::agent::loadWindowsIndependentEngine<std::optional<bool>>(
                [&]() -> std::optional<bool> {
                    configuration->openVpnLan->runtime.excludedAdapterGuids =
                        ownAdapterGuids;
                    if (!devour::agent::isValidWindowsOpenVpnRuntimeConfiguration(
                            configuration->openVpnLan->runtime)) {
                        logStartupFailure(L"openvpn LAN: invalid owned-adapter exclusions");
                        return std::nullopt;
                    }
                    auto networkApi =
                        std::make_shared<devour::agent::WindowsWireGuardIpHelperApi>(
                            leakGuard,
                            std::make_shared<
                                devour::agent::WindowsSystemIpHelperNativeApi>());
                    auto networkJournal = std::make_shared<
                        devour::agent::WindowsWireGuardNetworkJournal>(
                            configuration->identityDirectory / L"openvpn-lan-network");
                    auto networkPolicy = std::make_shared<
                        devour::agent::WindowsWireGuardNetworkPolicy>(
                            std::move(networkApi), std::move(networkJournal));
                    guardedPolicies.push_back(networkPolicy);
                    auto endpointResolver = std::make_shared<
                        devour::agent::WindowsWireGuardEndpointResolver>(
                            devour::agent::WindowsWireGuardEndpointResolverConfiguration{
                                .excludedAdapterGuids = ownAdapterGuids,
                            },
                            std::make_shared<
                                devour::agent::WindowsSystemWireGuardEndpointResolutionApi>());
                    auto lanRuntime = std::make_shared<devour::agent::WindowsOpenVpnRuntime>(
                        configuration->openVpnLan->runtime, leakGuard,
                        std::move(networkPolicy), std::move(endpointResolver),
                        std::shared_ptr<devour::agent::IWindowsOpenVpnProcessApi>{},
                        std::shared_ptr<devour::agent::IWindowsWireGuardEndpointResolutionApi>{},
                        [lanPrimary](bool& busy) -> std::optional<
                            devour::agent::WindowsPrimaryVpnTransport> {
                            const auto primary = lanPrimary->load().lock();
                            return primary ? primary->primaryVpnTransport(&busy)
                                           : std::nullopt;
                        });
                    // Never register this runtime with the managed primary registry:
                    // its failover, profile replacement and recovery call destroyAll.
                    openVpnLanSession = std::make_shared<devour::agent::OpenVpnLanSession>(
                        std::move(lanRuntime));
                    resumableLan = std::make_shared<devour::agent::ResumableOpenVpnLanSession>(openVpnLanSession);
                    const auto lanStatus = openVpnLanSession->status();
                    if (lanStatus.error != devour::agent::LocalAgentError::None ||
                        lanStatus.cleanupRequired) {
                        logStartupFailure(L"openvpn LAN: isolated runtime recovery failed");
                        return std::nullopt;
                    }
                    return true;
                }, [&] {
                    configuration->openVpnLan.reset();
                    resumableLan.reset(); openVpnLanSession.reset();
                    devour::diagnostics::record(devour::diagnostics::Event::RuntimeFailure, {
                        {devour::diagnostics::Field::Operation, 21U}, // optional LAN, not managed OpenVPN
                        {devour::diagnostics::Field::Ready, 0U},
                    });
                });
            if (!configuration->openVpnLan && !runAuthenticatedStartupRecovery([&] {
                    return recoverDisabledEngineNetworkPolicy(configuration->identityDirectory / L"openvpn-lan-network", leakGuard); }))
                startupRecoveryPending->store(true);
        }

        // A long OpenVPN TLS handshake must not occupy the primary pipe and
        // make a healthy WireGuard session appear unavailable to its client.
        // This second lane owns its own request/ACK state and has no staging
        // journal, managed session or agent encryption material.
        std::ranges::sort(configuration->unavailableEngines);
        const auto duplicateEngines = std::ranges::unique(configuration->unavailableEngines);
        configuration->unavailableEngines.erase(duplicateEngines.begin(), duplicateEngines.end());
        for (const auto protocol : configuration->unavailableEngines) {
            if (std::ranges::any_of(registrations, [protocol](const auto& registration) { return registration.engine == protocol; }))
                continue;
            devour::diagnostics::record(devour::diagnostics::Event::RuntimeFailure, {
                {devour::diagnostics::Field::Operation, 20U}, // independently unavailable engine
                {devour::diagnostics::Field::Protocol, static_cast<std::uint64_t>(protocol) + 1U},
                {devour::diagnostics::Field::Ready, 0U},
            });
        }
        std::atomic<bool> lanServerFailure{false};
        std::atomic<bool> protectionServerFailure{false};
        std::atomic<bool> protectionModeServerFailure{false};
        std::atomic<bool> protectionTimerFailure{false};
        std::atomic<bool> unsafeNonStrictRelease{false};
        std::atomic<bool> cancelServerFailure{false};
        auto ownerCleanupWake = std::make_shared<devour::agent::WindowsOwnerCleanupWake>();
        std::jthread protectionTimer;
        std::jthread startupSessionRestoreThread;
        std::jthread deferredWfpRecoveryThread;
        std::shared_ptr<devour::agent::WindowsNamedPipeAgentServer> lanListener, protectionListener,
            protectionModeListener, cancelListener;
        std::jthread lanServerThread;
        std::jthread protectionServerThread;
        std::jthread protectionModeServerThread;
        std::jthread cancelServerThread;
        bool environmentFailure = false;
        bool retainStrictGuard = false;
        // Windows refused a tunnel stop because it is shutting down. Not a
        // failed service, yet the final helper and firewall sweep still runs.
        bool tunnelStopDeferred = false;
        const auto deferTunnelStop = [&](const bool tunnelStop) {
            using devour::agent::WindowsAgentTeardown;
            if (!devour::agent::windowsAgentTeardownWaitsForNextBoot(
                    tunnelStop ? WindowsAgentTeardown::TunnelStop : WindowsAgentTeardown::Other, SystemShutdown.load()))
                return false;
            tunnelStopDeferred = true;
            return true;
        };
        // Initialization can recover a retained Normal request and enter a
        // slow selector/engine cleanup. Its published independent deadline
        // needs an executing timer before that recovery may publish a BLOCK.
        const auto startProtectionTimer = [&] {
            if (!protectionCoordinator || protectionTimer.joinable()) return;
            startupProtectionTimerRunning->store(true);
            protectionTimer = std::jthread([coordinator = protectionCoordinator, &protectionTimerFailure,
                &unsafeNonStrictRelease, startupProtectionTimerRunning, ownerCleanupWake](std::stop_token stop) {
                const auto completed = std::shared_ptr<void>(nullptr, [startupProtectionTimerRunning](void*) {
                    startupProtectionTimerRunning->store(false, std::memory_order_release);
                });
                try {
                    namespace diag = devour::diagnostics;
                    using devour::agent::protection::ProtectionError;
                    using devour::agent::protection::ProtectionPhase;
                    diag::PollLog pollLog;
                    while (!stop.stop_requested() && !StopRequested.load()) {
                        try {
                            const devour::agent::WindowsPeriodicObservationScope observation;
                            diag::DiagnosticPhaseBatch phases;
                            const auto started = diag::SpanClock::now();
                            const auto tick = coordinator->tick();
                            if (tick.initialized && (coordinator->unsafeNonStrictRelease() ||
                                devour::agent::windowsProtectionCoordinatorMustStopService(tick))) {
                                unsafeNonStrictRelease.store(true);
                                StopRequested.store(true);
                                protectionTimerFailure.store(true);
                                break;
                            }
                            if (tick.initialized) {
                                const auto observed = coordinator->observeConnection();
                                const auto finished = diag::SpanClock::now();
                                const bool steady = tick.error == ProtectionError::None &&
                                    observed.error == ProtectionError::None &&
                                    tick.record.generation.value == observed.record.generation.value &&
                                    tick.record.phase == observed.record.phase &&
                                    (observed.record.phase == ProtectionPhase::OnlineProtected ||
                                        observed.record.phase == ProtectionPhase::IdleOpen);
                                if (steady && !pollLog.recordDetail({observed.record.generation.value,
                                        static_cast<std::uint64_t>(observed.record.phase),
                                        static_cast<std::uint64_t>(observed.record.mode),
                                        static_cast<std::uint64_t>(observed.observation.state),
                                        observed.observation.nativeOwnedGuard, observed.observation.selectiveGuard,
                                        observed.observation.foreignGuard}, finished, finished - started, 0U,
                                        diag::SpanPhase::ServiceProtectionPoll)) phases.discard();
                            }
                        } catch (...) { protectionTimerFailure.store(true); }
                        ownerCleanupWake->wait(stop, std::chrono::seconds(1));
                    }
                } catch (...) { protectionTimerFailure.store(true); }
            });
        };
        devour::agent::WindowsAgentOrderedShutdown shutdown(
            [&] { if (connectionDiagnostics) connectionDiagnostics->requestShutdown(); return true; },
            [&] {
                (void)publishServiceStatus(SERVICE_STOP_PENDING, NO_ERROR, 10000U);
                if (startupSessionRestoreThread.joinable()) {
                    startupSessionRestoreThread.request_stop();
                    if (wireGuardSession) wireGuardSession->requestConnectCancellation();
                    startupSessionRestoreThread.join();
                }
                if (protectionTimer.joinable()) { protectionTimer.request_stop(); protectionTimer.join(); }
                if (deferredWfpRecoveryThread.joinable()) { deferredWfpRecoveryThread.request_stop(); deferredWfpRecoveryThread.join(); }
                if (inverseNetworkThread.joinable()) { inverseNetworkThread.request_stop(); inverseNetworkThread.join(); }
                return true;
            },
            [&] {
                if (protectionServerThread.joinable()) { protectionServerThread.request_stop(); protectionServerThread.join(); }
                if (protectionModeServerThread.joinable()) { protectionModeServerThread.request_stop(); protectionModeServerThread.join(); }
                if (cancelServerThread.joinable()) { cancelServerThread.request_stop(); cancelServerThread.join(); }
                if (lanServerThread.joinable()) { lanServerThread.request_stop(); lanServerThread.join(); }
                return true;
            },
            [&] { return !openVpnLanSession || openVpnLanSession->shutdown(); },
            [&] {
                if (!protectionCoordinator) return true;
                if (ServiceStopControlReceived.load() && !protectionCoordinator->recordOrderlyServiceStop(SystemShutdown.load()))
                    return false;
                const auto stopped = protectionCoordinator->stopForService(SystemShutdown.load());
                const bool retainedReconnect = stopped.initialized && retainReconnectAtServiceBoundary(stopped.record);
                retainStrictGuard = retainedReconnect || (StopRequested.load() && !environmentFailure && stopped.initialized &&
                    stopped.error == devour::agent::protection::ProtectionError::None &&
                    stopped.record.mode == devour::agent::protection::ProtectionMode::Strict);
                using devour::agent::protection::ProtectionError;
                return stopped.error == ProtectionError::None ||
                    deferTunnelStop(stopped.error == ProtectionError::CleanupRequired);
            },
            [&] {
                if (!wireGuardSession || retainStrictGuard || startupAuthorizationBlocked->load()) return true;
                const auto stopped = wireGuardSession->recover();
                if (!stopped.succeeded()) logWireGuardRecoveryFailure(stopped.adapterError);
                if (!protectionCoordinator && stopped.succeeded()) {
                    const auto key = stopReleaseKey();
                    return !key.empty() && wireGuardSession->releaseProtection(key).succeeded();
                }
                return stopped.succeeded() || deferTunnelStop(
                    stopped.error == devour::agent::WindowsWireGuardSessionError::RecoveryFailure &&
                    stopped.adapterError != devour::agent::WindowsWireGuardAdapterError::BackendUnavailable);
            });
        // Retain lane inputs before the primary server moves its configuration.
        // Restarts must not rebuild a lane from moved-from strings/callbacks.
        const auto lanPipeName = configuration->server.pipeName + L"-lan";
        const auto lanAllowedSid = configuration->server.allowedClientSid;
        const auto lanAllowedImage = configuration->server.allowedClientImageSha256;
        const auto lanCallerTrust = configuration->server.runtimeTrust;
        const auto lanMutationAdmission = configuration->server.updateAllowsMachineMutation;
        const auto protectionPipeName = configuration->server.pipeName + L"-protection";
        const auto protectionModePipeName = configuration->server.pipeName + L"-protection-mode";
        const auto cancelPipeName = configuration->server.pipeName + L"-cancel";
        const auto requirePipeListener = [](devour::agent::WindowsNamedPipeAgentServer& server, const unsigned lane) {
            if (server.prepareListener()) return;
            BootstrapReason = devour::agent::WindowsBootstrapReason::Pipe;
            const auto error = server.listenerError();
            devour::diagnostics::record(devour::diagnostics::Event::BootstrapResult, {
                {devour::diagnostics::Field::BootstrapReason, static_cast<unsigned>(devour::agent::WindowsBootstrapReason::Pipe)},
                {devour::diagnostics::Field::Operation, lane},
                {devour::diagnostics::Field::Error, error},
                {devour::diagnostics::Field::Success, 0U},
            });
            logStartupFailure(error == ERROR_ACCESS_DENIED
                ? L"named pipe endpoint already in use or access denied"
                : L"could not create named pipe endpoint");
            throw std::runtime_error("named pipe endpoint startup failed");
        };
        const auto startPipeWorker = [&](auto& listener, std::jthread& thread, std::atomic<bool>& failed,
            devour::agent::WindowsNamedPipeServerConfiguration lane, const unsigned laneNumber) {
            lane.stopping = [] { return StopRequested.load(); };
            // Restart the worker with its existing listener so the name remains owned.
            if (!listener) listener = std::make_shared<devour::agent::WindowsNamedPipeAgentServer>(std::move(lane));
            requirePipeListener(*listener, laneNumber);
            thread = std::jthread([listener, &failed](const std::stop_token stop) {
                try {
                    while (!stop.stop_requested() && !StopRequested.load()) (void)listener->serveOne();
                } catch (...) { failed.store(true); }
            });
        };
        const auto startProtectionServer = [&] {
            if (!protectionCoordinator) return;
            devour::agent::WindowsNamedPipeServerConfiguration lane;
            lane.pipeName = protectionPipeName;
            lane.allowedClientSid = lanAllowedSid;
            lane.allowedClientImageSha256 = lanAllowedImage;
            lane.runtimeTrust = lanCallerTrust;
            lane.capabilities = {.available = true,
                .protocolVersion = devour::agent::LocalAgentProtocolVersion,
                .maximumRequestBytes = devour::agent::MaximumAgentRequestBytes};
            lane.protectionControl = protectionCoordinator;
            lane.connectCancellation = connectCancellation;
            lane.userScopes = userScopes;
            lane.updateAllowsMachineMutation = lanMutationAdmission;
            lane.ownerReleaseCommandsOnly = true;
            lane.acceptTimeout = std::chrono::milliseconds(500);
            lane.requestTimeout = std::chrono::seconds(45);
            lane.maximumDeadlineHorizon = std::chrono::seconds(60);
            startPipeWorker(protectionListener, protectionServerThread, protectionServerFailure, std::move(lane), 2U);
        };
        const auto startProtectionModeServer = [&] {
            if (!protectionCoordinator) return;
            devour::agent::WindowsNamedPipeServerConfiguration lane;
            lane.pipeName = protectionModePipeName;
            lane.allowedClientSid = lanAllowedSid;
            lane.allowedClientImageSha256 = lanAllowedImage;
            lane.runtimeTrust = lanCallerTrust;
            lane.capabilities = {.available = true,
                .protocolVersion = devour::agent::LocalAgentProtocolVersion,
                .maximumRequestBytes = devour::agent::MaximumAgentRequestBytes};
            lane.protectionControl = protectionCoordinator;
            lane.userScopes = userScopes;
            lane.updateAllowsMachineMutation = lanMutationAdmission;
            lane.protectionModeCommandsOnly = true;
            lane.acceptTimeout = std::chrono::milliseconds(500);
            lane.requestTimeout = std::chrono::seconds(45);
            lane.maximumDeadlineHorizon = std::chrono::seconds(60);
            startPipeWorker(protectionModeListener, protectionModeServerThread, protectionModeServerFailure, std::move(lane), 3U);
        };
        const auto startCancelServer = [&] {
            if (!protectionCoordinator || !connectCancellation) return;
            devour::agent::WindowsNamedPipeServerConfiguration lane;
            lane.pipeName = cancelPipeName;
            lane.allowedClientSid = lanAllowedSid;
            lane.allowedClientImageSha256 = lanAllowedImage;
            lane.runtimeTrust = lanCallerTrust;
            lane.capabilities = {.available = true,
                .protocolVersion = devour::agent::LocalAgentProtocolVersion,
                .maximumRequestBytes = devour::agent::MaximumAgentRequestBytes};
            lane.protectionControl = protectionCoordinator;
            lane.connectCancellation = connectCancellation;
            lane.userScopes = userScopes;
            lane.updateAllowsMachineMutation = lanMutationAdmission;
            lane.cancelCommandsOnly = true;
            lane.acceptTimeout = std::chrono::milliseconds(500);
            lane.requestTimeout = std::chrono::seconds(3);
            lane.maximumDeadlineHorizon = std::chrono::seconds(5);
            startPipeWorker(cancelListener, cancelServerThread, cancelServerFailure, std::move(lane), 4U);
        };
        const auto startLanServer = [&] {
            // Keep status on the isolated lane even when LAN is unconfigured.
            // The authenticated server then returns CapabilityUnavailable.
            devour::agent::WindowsNamedPipeServerConfiguration lanConfiguration;
            lanConfiguration.pipeName = lanPipeName;
            lanConfiguration.allowedClientSid = lanAllowedSid;
            lanConfiguration.allowedClientImageSha256 =
                lanAllowedImage;
            lanConfiguration.runtimeTrust = lanCallerTrust;
            lanConfiguration.capabilities = {
                .available = true,
                .protocolVersion = devour::agent::LocalAgentProtocolVersion,
                .maximumRequestBytes = devour::agent::MaximumAgentRequestBytes,
            };
            lanConfiguration.openVpnLanSession = resumableLan;
            lanConfiguration.protectionControl = protectionCoordinator;
            lanConfiguration.updateAllowsMachineMutation = lanMutationAdmission;
            lanConfiguration.openVpnLanCommandsOnly = true;
            lanConfiguration.userScopes=userScopes;
            lanConfiguration.acceptTimeout = std::chrono::milliseconds(500);
            lanConfiguration.requestTimeout = std::chrono::seconds(45);
            lanConfiguration.maximumDeadlineHorizon = std::chrono::seconds(60);
            startPipeWorker(lanListener, lanServerThread, lanServerFailure, std::move(lanConfiguration), 1U);
        };

        if (!registrations.empty()) {
            if (!configuration->tunnel.has_value()) {
                logStartupFailure(
                    L"runtime: the session identity or common tunnel "
                    L"configuration is unavailable");
                serviceExitCode = ERROR_INVALID_DATA;
                return;
            }
            struct InverseProbeRoutes {
                std::mutex mutex;
                std::map<std::pair<std::uint64_t, std::string>,
                    std::vector<devour::agent::WireGuardIpPrefix>> hosts;
            };
            auto inverseProbeRoutes = std::make_shared<InverseProbeRoutes>();
            std::vector<std::string> inverseProbeHosts;
            for (const auto& endpoint : configuration->tunnel->healthProbe.endpoints)
                inverseProbeHosts.push_back(endpoint.host);
            const auto ensureInverseProbeRoutes = [splitTunnelPolicy, networkPolicy, inverseProbeRoutes](
                const std::uint64_t luid, const std::string& key,
                const std::span<const devour::agent::WireGuardIpAddress> addresses) {
                if (splitTunnelPolicy->snapshot().mode != devour::agent::SplitTunnelMode::Include ||
                    addresses.empty() || addresses.size() > 64U) return false;
                const std::lock_guard lock(inverseProbeRoutes->mutex);
                const auto tunnel = networkPolicy->inverseTunnelBinding(luid);
                if (!tunnel || tunnel->interfaceLuid != luid) return false;
                std::vector<devour::agent::WireGuardIpPrefix> resolved;
                for (const auto& address : addresses) {
                    if (!devour::agent::isValidWireGuardUnicastAddress(address)) return false;
                    const devour::agent::WireGuardIpPrefix prefix{address,
                        static_cast<std::uint8_t>(address.family == devour::agent::WireGuardAddressFamily::Ipv4 ? 32U : 128U)};
                    if (std::ranges::find(resolved, prefix) == resolved.end()) resolved.push_back(prefix);
                }
                auto next = inverseProbeRoutes->hosts;
                std::erase_if(next, [networkPolicy](const auto& entry) {
                    return !networkPolicy->inverseTunnelBinding(entry.first.first);
                });
                if (key.starts_with("operator:")) std::erase_if(next,
                    [luid](const auto& entry) { return entry.first.first == luid && entry.first.second.starts_with("operator:"); });
                next[{luid, key}] = std::move(resolved);
                std::vector<devour::agent::WireGuardIpPrefix> routes;
                for (const auto& [name, prefixes] : next) {
                    (void)name;
                    for (const auto& prefix : prefixes)
                        if (std::ranges::find(routes, prefix) == routes.end()) routes.push_back(prefix);
                }
                // Tunnel DNS hosts are provided separately by the native
                // plan; do not turn a shared PC resolver into a global
                // selected-traffic block while VPN is unavailable.
                if (routes.size() > 64U || !networkPolicy->setInverseInfrastructurePrefixes(routes)) return false;
                inverseProbeRoutes->hosts = std::move(next); return true;
            };
            devour::agent::WindowsTunnelProbeInversePolicy inverseProbe{
                .active = [splitTunnelPolicy] {
                    return splitTunnelPolicy->snapshot().mode == devour::agent::SplitTunnelMode::Include;
                },
                .dnsServers = [splitTunnelPolicy, networkPolicy](const std::uint64_t luid)
                    -> std::optional<std::vector<devour::agent::WireGuardIpAddress>> {
                    if (splitTunnelPolicy->snapshot().mode != devour::agent::SplitTunnelMode::Include) return std::nullopt;
                    const auto tunnel = networkPolicy->inverseTunnelBinding(luid);
                    return tunnel && tunnel->interfaceLuid == luid ? tunnel->dnsServers
                        : std::vector<devour::agent::WireGuardIpAddress>{};
                },
                .ensureRoutes = [ensureInverseProbeRoutes, inverseProbeHosts](
                    const std::uint64_t luid, const std::string_view host,
                    const std::span<const devour::agent::WireGuardIpAddress> addresses) {
                    return std::ranges::find(inverseProbeHosts, host) != inverseProbeHosts.end() &&
                        ensureInverseProbeRoutes(luid, "health:" + std::string(host), addresses);
                },
                .ensureOperatorRoutes = [ensureInverseProbeRoutes](const std::uint64_t luid,
                    const devour::agent::OperatorEgressProbe& endpoint,
                    const std::span<const devour::agent::WireGuardIpAddress> addresses) {
                    // This endpoint comes from the agent-owned staged signed
                    // profile, rather than a host supplied by the GUI.
                    return devour::agent::isValidOperatorEgressProbe(endpoint) &&
                        ensureInverseProbeRoutes(luid, "operator:" + endpoint.origin, addresses);
                },
                .routingRulesUpstreams = [networkPolicy](const std::uint64_t luid)
                    -> std::optional<std::vector<devour::agent::WireGuardIpAddress>> {
                    // A tunnel-bound DnsQueryEx cannot use the loopback
                    // NRPT resolver. While rules are selected use the
                    // authenticated upstreams on this LUID.
                    if (!networkPolicy->routingRulesSelected()) return std::nullopt;
                    const auto plan = networkPolicy->currentPayloadPlan(luid);
                    if (!plan || plan->role != devour::agent::WindowsWireGuardNetworkPlanRole::Active ||
                        plan->endpointOnly || plan->userspaceEndpointLease || plan->lanOnly || plan->inverseMode)
                        return std::nullopt;
                    if (plan->dnsServers.empty()) return std::nullopt;
                    return plan->dnsServers;
                },
                .routingRulesTunnelTarget = [networkPolicy](const std::string_view host, const auto& address) {
                    return networkPolicy->routingRulesTunnelTarget(host, address);
                },
            };
            auto healthProbe =
                std::make_shared<devour::agent::WindowsTunnelHealthProbe>(
                    configuration->tunnel->healthProbe,
                    std::make_shared<
                        devour::agent::WindowsSystemTunnelProbeNativeApi>(inverseProbe));
            std::vector<devour::failover::NetworkGuid> ownNetworkGuids;
            ownNetworkGuids.reserve(ownAdapterGuids.size());
            for (const auto& guid : ownAdapterGuids) {
                ownNetworkGuids.push_back(
                    devour::failover::
                        canonicalNetworkGuidFromWindowsNativeBytes(guid));
            }
            auto networkScopeProvider = std::make_shared<
                devour::failover::NetworkScopeProvider>(
                std::make_unique<
                    devour::failover::WindowsNlmNetworkSnapshotSource>(),
                std::move(ownNetworkGuids));
            auto adapters =
                std::make_shared<devour::agent::VpnAdapterRegistry>(
                    std::move(registrations));
#if defined(DEVOUR_WINDOWS_XRAY_APPLICATION_SPLIT_CONFIGURED) && DEVOUR_WINDOWS_XRAY_APPLICATION_SPLIT_CONFIGURED
            configuration->server.enableWireGuardApplicationSplitTunnel =
                configuration->xrayReality.has_value() && adapters->adapterFor("wg_adaptive") != nullptr;
            configuration->server.enableHysteria2Capture =
                configuration->xrayReality.has_value() && adapters->adapterFor("hysteria2") != nullptr;
            configuration->server.enableAmneziaWireGuardApplicationSplitTunnel =
                configuration->xrayReality.has_value() && adapters->adapterFor("amneziawg") != nullptr;
#endif
            auto protectionSessionJournal = std::make_shared<devour::agent::WindowsWireGuardSessionJournal>(
                configuration->identityDirectory);
            const auto finishSessionProtectionCleanup =
                [adapters, leakGuard, wfpNative, amneziaRuntime, userspaceRuntimes, networkPolicy, openVpnLanSession, protectionSlot, protectionReleaseReason,
                 identityDirectory = configuration->identityDirectory,
                 guardedPolicies = std::move(guardedPolicies)](const bool startupCleanup) {
                    // Inspect every journal before completing the shared guard proof.
                    using Failure = devour::agent::WindowsProtectionRecoveryReleaseFailure;
                    const auto refuse = [](const std::uint64_t operation) {
                        // Fixed predicate identifiers, never profile/identity
                        // bytes. Old op4=HealthUnavailable hid which proof failed.
                        devour::diagnostics::record(devour::diagnostics::Event::RuntimeFailure, {
                            {devour::diagnostics::Field::Operation, operation},
                            {devour::diagnostics::Field::AgentError,
                                static_cast<std::uint64_t>(devour::agent::LocalAgentSessionError::HealthUnavailable)},
                        });
                        return false;
                    };
                    if (openVpnLanSession) {
                        const auto lan = openVpnLanSession->status();
                        if (lan.error != devour::agent::LocalAgentError::None ||
                            lan.connected || lan.cleanupRequired ||
                            lan.protectionRetained) {
                            return refuse(31U); // optional LAN cleanup proof
                        }
                    }
                    if (!amneziaRuntime->debtClean()) return refuse(32U);
                    const bool isolatedRetirement = userspaceRuntimes->retirementDebtIsolated();
                    if (!isolatedRetirement && !userspaceRuntimes->clean()) return refuse(33U);
                    if (adapters->hasInstances()) return refuse(34U);
                    if (!std::ranges::all_of(
                            guardedPolicies,
                            [&](const auto& policy) {
                                return (isolatedRetirement && policy == networkPolicy) || policy->canReleaseGlobalGuard();
                            })) {
                        return refuse(35U);
                    }
                    // Disabling an engine in configuration is not evidence
                    // that its previous durable obligations were cleaned up.
                    if (!(isolatedRetirement ? independentNetworkJournalsEmpty(identityDirectory)
                                            : allNetworkJournalsEmpty(identityDirectory))) return refuse(36U);
                    Failure failure;
                    if (startupCleanup) {
                        failure = devour::agent::completeWindowsBootstrapProtectionCleanup(
                            [&] { return wfpNative->observeOwnedBlockDebt(); });
                    } else {
                        const auto coordinator = protectionSlot->load().lock();
                        const bool permitted = coordinator && coordinator->allowsNativeRelease(
                            protectionReleaseReason->load(), coordinator->releasePermit().generation);
                        failure = devour::agent::completeWindowsProtectionRecoveryRelease(
                            permitted, [&] { return leakGuard->disableGlobalGuard(); });
                    }
                    if (failure == Failure::None) return true;
                    devour::diagnostics::record(devour::diagnostics::Event::RuntimeFailure, {
                        {devour::diagnostics::Field::Operation, 37U},
                        {devour::diagnostics::Field::NativeSubstep, static_cast<std::uint64_t>(failure)},
                        {devour::diagnostics::Field::AgentError,
                            static_cast<std::uint64_t>(devour::agent::LocalAgentSessionError::HealthUnavailable)},
                    });
                    return false;
                };
            auto session = std::make_shared<
                devour::agent::WindowsWireGuardSession>(
                initialUserScope->identity,
                stageJournal,
                protectionSessionJournal,
                adapters,
                std::move(healthProbe),
                std::shared_ptr<
                    devour::agent::IWindowsWireGuardConnectWatchdog>{},
                std::move(networkScopeProvider),
                validityClock,
                [finishSessionProtectionCleanup] { return finishSessionProtectionCleanup(false); },
                devour::agent::WindowsTunnelRouteReader{},
                std::make_shared<
                    devour::agent::WindowsWireGuardStandbyJournal>(
                    configuration->identityDirectory),
                devour::agent::WindowsWireGuardStandbyExecutor{},
                std::shared_ptr<devour::agent::IWindowsDiagnosticSteadyClock>{},
                [ownAdapterGuids](const devour::agent::WindowsForeignVpnRoutePlan& plan) {
                    return devour::agent::readWindowsForeignVpnRouteAssessment(ownAdapterGuids, plan);
                },
                std::make_shared<devour::agent::WindowsTunnelHealthProbe>(
                    configuration->tunnel->healthProbe,
                    std::make_shared<devour::agent::WindowsSystemTunnelProbeNativeApi>(inverseProbe)));
            if (!session->setWarmStandbyHandoverCheck([leakGuard, protectionSlot] {
                using devour::agent::WindowsWarmStandbyHandover;
                using devour::agent::WindowsWfpProtectionObservation;
                const auto coordinator = protectionSlot->load().lock();
                if (coordinator && coordinator->allowsNoBlockingWarmStandby() && !leakGuard->blockingEnabled())
                    return WindowsWarmStandbyHandover::NoBlocking;
                return leakGuard->blockingEnabled() &&
                    leakGuard->observeProtectionPolicy() == WindowsWfpProtectionObservation::Protected
                    ? WindowsWarmStandbyHandover::Guarded : WindowsWarmStandbyHandover::Unavailable;
            })) {
                serviceExitCode = ERROR_INVALID_DATA; return;
            }
            if (!session->setCaptureRoutingPolicy(splitTunnelPolicy, configuration->server.enableHysteria2Capture) ||
                !session->setRoutingRulesDnsHandover([routingRulesDns, rulesProgramNeedsDns, setRoutingRulesDns](const bool native) {
                    const bool needed = native && rulesProgramNeedsDns->load(std::memory_order_acquire);
                    return routingRulesDns->load(std::memory_order_acquire) == needed || setRoutingRulesDns(needed);
                })) {
                serviceExitCode = ERROR_INVALID_DATA; return;
            }
            configuration->server.enableLiveRoutingRules = true;
            configuration->server.enableLiveApplicationPolicy = configuration->xrayReality.has_value();
            configuration->server.liveApplicationPolicyReady = [capture = userspaceRuntimes->xray, inverseService, leakGuard] {
                return inverseService->ready() && !leakGuard->routingRulesPublicationStopped() &&
                    capture->liveApplicationPolicyAvailable();
            };
            *liveApplicationPolicy = [owner = std::weak_ptr(session), leakGuard, capture = userspaceRuntimes->xray](
                const auto& previous, const auto& next, const auto& commit, const auto& rollbackAuthority) {
                using namespace devour::agent;
                using Error = LocalAgentError;
                if (leakGuard->routingRulesPublicationStopped()) return std::optional{Error::Rejected};
                const auto ownedSession = owner.lock();
                if (!ownedSession) return std::optional{Error::CapabilityUnavailable};
                return ownedSession->withLiveRoutingRulesRoles([&](const WindowsLiveRoutingRulesRoles& roles) {
                    if (!roles.captureActive || roles.nativeActive || roles.nativeReserve)
                        return Error::CapabilityUnavailable;
                    return capture->applyApplicationPolicy(next, [&](const auto& publish, const auto& hold,
                        const auto& rollbackCapture) {
                        return leakGuard->withLiveApplicationProtection(previous, next,
                            [&](const auto& installFinal, const auto& restoreUnion) {
                                if (leakGuard->routingRulesPublicationStopped() || !commit()) {
                                    const bool authorityRestored = rollbackAuthority();
                                    const bool captureRestored = rollbackCapture();
                                    return authorityRestored && captureRestored ? Error::RoutingRulesApplyFailed
                                                                               : Error::RoutingRulesRollbackFailed;
                                }
                                const auto hasBudget = [] {
                                    return localAgentResponseWait(std::chrono::milliseconds{1}).count() != 0;
                                };
                                if (hasBudget() && installFinal() && hasBudget() && publish() && hasBudget() &&
                                    !leakGuard->routingRulesPublicationStopped())
                                    return Error::None;

                                const bool wfpHeld = restoreUnion();
                                const bool captureHeld = hold();
                                const bool terminal = leakGuard->routingRulesPublicationStopped();
                                const bool authorityRestored = (terminal || (wfpHeld && captureHeld)) && rollbackAuthority();
                                const bool captureRestored = authorityRestored && rollbackCapture();
                                return authorityRestored && captureRestored ? Error::RoutingRulesApplyFailed
                                                                           : Error::RoutingRulesRollbackFailed;
                            });
                    });
                });
            };
            *liveRoutingRules = [owner = std::weak_ptr(session), networkPolicy, leakGuard, nativeDns, routingRulesDns, rulesProgramNeedsDns,
                capture = userspaceRuntimes->xray, compileNativeRules, setRoutingRulesDns](
                    const auto& previous, const auto& next, const auto& commit) {
                using namespace devour::agent;
                using Step = WindowsRoutingRulesStep;
                if (leakGuard->routingRulesPublicationStopped())
                    return std::optional{LocalAgentError::Rejected};
                const auto ownedSession = owner.lock();
                if (!ownedSession) return std::optional{LocalAgentError::CapabilityUnavailable};
                return ownedSession->withLiveRoutingRulesRoles([&](const WindowsLiveRoutingRulesRoles& roles) {
                    if (leakGuard->routingRulesPublicationStopped()) return LocalAgentError::Rejected;
                    if (previous == next) return LocalAgentError::None;
                    const bool native = roles.nativeActive || roles.nativeReserve;
                    const bool xray = roles.captureActive || roles.captureReserve;
                    if (native && !windowsWireGuardRoutingRuleNetworksSupported(next))
                        return LocalAgentError::RoutingRuleNetworkUnsupported;
                    const auto oldProgram = native ? compileNativeRules(previous) : nullptr;
                    const auto newProgram = native ? compileNativeRules(next) : nullptr;
                    if (native && ((previous.routingRulesEnabled && !oldProgram) ||
                            (next.routingRulesEnabled && !newProgram))) return recordWindowsRoutingRulesFailure(Step::Compile);
                    const bool oldDns = routingRulesDns->load(std::memory_order_acquire);
                    const bool oldDnsActive = nativeDns->state() == LocalAgentNameRulesDnsState::Active;
                    const bool newDns = roles.nativeActive && newProgram && newProgram->needsDns();
                    bool nativeApplied = false;
                    bool dnsAttempted = false;
                    const auto restore = [](auto&& action) noexcept {
                        try { return action(); } catch (...) { return false; }
                    };
                    const auto rollback = [&]() noexcept {
                        if (leakGuard->routingRulesPublicationStopped()) return LocalAgentError::Rejected;
                        const bool dnsRestoredBefore = !dnsAttempted || oldDns ||
                            restore([&] { return setRoutingRulesDns(false); });
                        const bool nativeRestored = !nativeApplied || restore([&] {
                            return networkPolicy->replaceRoutingRules(previous, oldProgram) == LocalAgentError::None;
                        });
                        const bool dnsRestoredAfter = !dnsAttempted || !oldDns || restore([&] {
                            if (!setRoutingRulesDns(true)) return false;
                            nativeDns->synchronize(true);
                            return !oldDnsActive || nativeDns->state() == LocalAgentNameRulesDnsState::Active;
                        });
                        if (leakGuard->routingRulesPublicationStopped()) return LocalAgentError::Rejected;
                        return dnsRestoredBefore && nativeRestored && dnsRestoredAfter
                            ? LocalAgentError::RoutingRulesApplyFailed
                            : recordWindowsRoutingRulesFailure(Step::Rollback, LocalAgentError::RoutingRulesRollbackFailed);
                    };
                    auto step = Step::ResolverStop;
                    try {
                        if (oldDns && !newDns) {
                            dnsAttempted = true;
                            if (!setRoutingRulesDns(false)) {
                                (void)recordWindowsRoutingRulesFailure(step);
                                return rollback();
                            }
                        }
                        step = Step::RouteStaging;
                        if (native) {
                            const auto error = networkPolicy->replaceRoutingRules(next, newProgram);
                            if (error != LocalAgentError::None) {
                                const auto restored = rollback();
                                return restored == LocalAgentError::RoutingRulesRollbackFailed ? restored : error;
                            }
                            nativeApplied = true;
                        }
                        step = Step::ResolverStart;
                        if (newDns && !oldDns) {
                            dnsAttempted = true;
                            if (!setRoutingRulesDns(true)) return rollback();
                            nativeDns->synchronize(true);
                        }
                        step = Step::ActiveHealth;
                        const bool tunnelEgressExpected = !newProgram || next.routingFinal == RoutingRuleAction::Proxy;
                        if (tunnelEgressExpected && roles.validateNativeHealth && !roles.validateNativeHealth()) {
                            (void)recordWindowsRoutingRulesFailure(step);
                            return rollback();
                        }
                        const auto publish = [&] {
                            if (!leakGuard->routingRulesPublicationStopped() && commit()) {
                                rulesProgramNeedsDns->store(newProgram && newProgram->needsDns(), std::memory_order_release);
                                return true;
                            }
                            (void)recordWindowsRoutingRulesFailure(Step::CommitAuthority);
                            return false;
                        };
                        if (xray) {
                            step = Step::CaptureReplacement;
                            const auto result = capture->applyRoutingRules(next, publish);
                            if (result.succeeded()) return LocalAgentError::None;
                            (void)recordWindowsRoutingRulesFailure(step);
                            const auto restored = rollback();
                            return result.error == VpnAdapterError::CleanupFailure
                                ? LocalAgentError::RoutingRulesRollbackFailed : restored;
                        }
                        step = Step::CommitAuthority;
                        if (publish()) return LocalAgentError::None;
                    } catch (...) {
                        (void)recordWindowsRoutingRulesFailure(step);
                    }
                    return rollback();
                });
            };
            if (!session->setInverseTunnelDnsReader([splitTunnelPolicy, networkPolicy](const std::uint64_t luid)
                -> std::optional<std::vector<std::string>> {
                if (splitTunnelPolicy->snapshot().mode != devour::agent::SplitTunnelMode::Include) return std::nullopt;
                const auto tunnel = networkPolicy->activeInverseTunnel();
                if (!tunnel || tunnel->interfaceLuid != luid) return std::vector<std::string>{};
                std::vector<std::string> addresses;
                for (const auto& address : tunnel->dnsServers) {
                    std::array<char, INET6_ADDRSTRLEN> text{};
                    if (!InetNtopA(address.family == devour::agent::WireGuardAddressFamily::Ipv4 ? AF_INET : AF_INET6,
                        const_cast<std::uint8_t*>(address.bytes.data()), text.data(), static_cast<DWORD>(text.size()))) return std::vector<std::string>{};
                    addresses.emplace_back(text.data());
                }
                return addresses;
            })) {
                serviceExitCode = ERROR_INVALID_DATA; return;
            }
            if (!session->setInverseTunnelRouteReader([networkPolicy] { return networkPolicy->inversePlannedRoutes(); })) {
                serviceExitCode = ERROR_INVALID_DATA; return;
            }
            if (!session->setDirectLanEndpointResolver(std::make_shared<
                devour::agent::WindowsWireGuardEndpointResolver>(
                devour::agent::WindowsWireGuardEndpointResolverConfiguration{
                    .excludedAdapterGuids = ownAdapterGuids,
                },
                std::make_shared<devour::agent::WindowsSystemWireGuardEndpointResolutionApi>()))) {
                serviceExitCode = ERROR_INVALID_DATA;
                return;
            }
            const auto recoverStartupSession = [session, finishSessionProtectionCleanup] {
                return session->recoverForStartup([&] { return finishSessionProtectionCleanup(true); });
            };
            BootstrapReason=devour::agent::WindowsBootstrapReason::RuntimeRecovery;
            if (startupAuthorizationBlocked->load()) {
                startupRecoveryPending->store(true);
            } else {
                const auto recoverAndReport = [&] {
                    const auto recovered = recoverStartupSession();
                    if (!recovered.succeeded()) logWireGuardRecoveryFailure(recovered.adapterError);
                    return recovered;
                };
                if (!devour::agent::recoverWindowsBootstrapSession(recoverAndReport, *startupSessionRecoveryComplete)) {
                    startupRecoveryPending->store(true);
                }
            }
            auto monitor = devour::agent::loadWindowsIndependentEngine<
                std::unique_ptr<devour::failover::WindowsNetworkChangeMonitor>>(
                [] { return std::make_unique<devour::failover::WindowsNetworkChangeMonitor>(); }, [] {});
            if (!monitor || !monitor->healthy()) {
                devour::diagnostics::record(devour::diagnostics::Event::RuntimeFailure, {
                    {devour::diagnostics::Field::Operation, 1U},
                    {devour::diagnostics::Field::Error, ERROR_NOT_READY},
                });
                // Notifications are an optimization. IPC and explicit health
                // checks stay available while the monitor is retried below.
            }
            configuration->server.capabilities.supportedProtocols =
                adapters->supportedProtocolCodes();
            configuration->server.capabilities.sessionCommandsAvailable = true;
            configuration->server.capabilities.healthCommandAvailable = true;
            configuration->server.session = session;
            protectionIo = std::make_shared<devour::agent::WindowsProtectionStateFileIo>(configuration->identityDirectory);
            // Immutable negative publications can outlive the coordinator's
            // finite shutdown drain. Their store must really own its IO.
            protectionStore = std::make_shared<devour::agent::WindowsProtectionStateStore>(protectionIo);
            protectionStore->setOfflineOwnerStopMailbox(readOfflineStop, publishOfflineStopScope);
            protectionStoreSlot->store(protectionStore);
            protectionRuntime = std::make_shared<devour::agent::WindowsProtectionRuntime>(
                devour::agent::WindowsProtectionRuntimeConfig{
                    .session = session, .stageJournal = stageJournal, .sessionJournal = protectionSessionJournal,
                    .adapters = adapters, .guard = leakGuard, .clock = validityClock, .lan = resumableLan,
                    .allNetworkDebtsClean = [identityDirectory = configuration->identityDirectory, amneziaRuntime, userspaceRuntimes, networkApi] {
                        return networkApi->startupBypassRouteRecoveryComplete() &&
                            measuredDebtProof(1U, 0U, [&] { return amneziaRuntime->debtClean(); }) && userspaceRuntimes->clean() &&
                            allNetworkJournalsEmpty(identityDirectory);
                    },
                    .releaseReason = protectionReleaseReason,
                    .userScopes=userScopes,.activeStageSlot=activeStageSlot,
                    .boundPrincipal=initialUserScope->principalDigest,.machineRoot=configuration->identityDirectory,
                    .noBlockingNetworkDebtsClean = [identityDirectory = configuration->identityDirectory, amneziaRuntime, userspaceRuntimes, networkApi] {
                        return networkApi->startupBypassRouteRecoveryComplete() &&
                            (amneziaRuntime->debtClean() || amneziaRuntime->recoveryDebtIsolatedToUnownedLegacyRoutes()) &&
                            userspaceRuntimes->clean() && allNetworkJournalsEmpty(identityDirectory);
                    },
                    .ownedBackgroundRetirementPending = [userspaceRuntimes] {
                        return userspaceRuntimes->hysteria->ownedRetirementPending() ||
                            userspaceRuntimes->xray->ownedRetirementPending();
                    },
                    .independentNetworkDebtsClean = [identityDirectory = configuration->identityDirectory,
                        amneziaRuntime, userspaceRuntimes, networkApi] {
                        return networkApi->startupBypassRouteRecoveryComplete() &&
                            amneziaRuntime->debtClean() && userspaceRuntimes->retirementDebtIsolated() &&
                            independentNetworkJournalsEmpty(identityDirectory);
                    },
                    .prepareResumeRoutingRules = [splitTunnelPolicy,
                        enableHysteria2Capture = configuration->server.enableHysteria2Capture,
                        prepare = configuration->server.prepareRoutingRules](std::string_view protocol) {
                        using namespace devour::agent;
                        const auto policy = splitTunnelPolicy->snapshot();
                        const auto* descriptor = findProtocolDescriptor(protocol);
                        if (!prepare || !descriptor) return false;
                        if (!policy.routingRulesEnabled) return prepare({}, ProtocolEngineKind::XrayReality, false);
                        const auto engine = windowsConnectionRoutingRulesEngine(*descriptor,
                            policy.applicationsMode != SplitTunnelMode::Off, enableHysteria2Capture);
                        if (!engine) return false;
                        const bool native = *engine == ProtocolEngineKind::WireGuard ||
                            *engine == ProtocolEngineKind::AmneziaWireGuard;
                        return (!native || windowsWireGuardRoutingRuleNetworksSupported(policy)) &&
                            prepare(policy, *engine, false);
                    }});
            devour::agent::WindowsProtectionCoordinatorConfig protectionConfig;
            protectionConfig.bootstrapRecoveryStartedAt = bootstrapRecoveryStartedAt;
            protectionConfig.validateConnectionSplitPolicy = [inverseService](const auto& actor, const auto& policy) {
                return inverseService->validateConnectionPolicy(actor, policy);
            };
            protectionConfig.isDuplicateActiveConnect = [session, splitTunnelPolicy](const auto& actor, const auto& request) {
                return request.sessionSelection && splitTunnelPolicy->matchesConnection(
                    request.splitTunnelPolicy.value_or(devour::agent::SplitTunnelPolicy{}),
                    actor.principalKey(), actor.authorizationEpoch()) &&
                    session->isDuplicateActiveConnect(*request.sessionSelection, request.context.idempotencyKey);
            };
            protectionConfig.authorityReadBlocked = [startupAuthorizationBlocked, leakGuard,
                &cleanupAuthorityReadBlocked, startupNormalWindowHandoff, &startupNormalWindowWatchdog,
                startupNormalWindowJoinMutex, startupProtectionTimerRunning, &protectionTimerFailure](const bool blocked) {
                cleanupAuthorityReadBlocked.store(blocked, std::memory_order_release);
                startupAuthorizationBlocked->store(blocked, std::memory_order_release);
                leakGuard->deferBootstrapAuthorityReconciliation(blocked);
                if (!blocked && startupProtectionTimerRunning->load() && !protectionTimerFailure.load()) {
                    const std::lock_guard lock(*startupNormalWindowJoinMutex);
                    startupNormalWindowHandoff->store(true);
                    startupNormalWindowWatchdog.request_stop();
                }
            };
            protectionConfig.connectionAdmission = [startupRecoveryPending, startupAuthorizationBlocked, networkApi,
                userScopes, protectionStore, quiesceStartupNormalWindowWatchdog, startupNormalWindowExpired] {
                const auto admission = devour::agent::revalidateWindowsBootstrapConnectionAdmission(
                    *startupAuthorizationBlocked,
                    startupRecoveryPending->load() || !networkApi->startupBypassRouteRecoveryComplete(), [&] {
                        // The coordinator already owns this IO lease. A second
                        // FileIo would contend with our own permanent lock.
                        const auto authority = devour::agent::readWindowsBootstrapProtectionAuthority(*protectionStore, true);
                        if (!authority.authenticated()) return false;
                        const auto& state = authority.state;
                        const auto principal = state.loaded() ? state.record->owner.principalDigest :
                            devour::agent::protection::Digest32{};
                        const auto scope = userScopes->startupScope(principal);
                        return scope && (principal == devour::agent::protection::Digest32{} ||
                            scope->principalDigest == principal);
                    });
                if (admission != devour::agent::protection::ProtectionError::None) return admission;
                if (!quiesceStartupNormalWindowWatchdog()) return devour::agent::protection::ProtectionError::CleanupRequired;
                startupNormalWindowExpired->store(false);
                return devour::agent::protection::ProtectionError::None;
            };
            protectionConfig.startupRecovery = [recoverStartupDebt, recoverStartupSession, protectionStore] {
                return recoverStartupDebt(recoverStartupSession, protectionStore);
            };
            protectionConfig.interruptOwnedProtection = [leakGuard] { leakGuard->interruptBlockingOpenOnly(); };
            protectionConfig.interruptConnectionDns = [inverseDns, inverseDnsSuppressed, nativeDns] {
                inverseDnsSuppressed->store(true, std::memory_order_release);
                inverseDns->interruptAnswers();
                nativeDns->interrupt();
            };
            protectionConfig.disarmConnectionDns = [inverseService, inverseDns, inverseDnsSuppressed, nativeDns] {
                inverseDnsSuppressed->store(true, std::memory_order_release);
                inverseDns->interruptAnswers();
                const bool profile = nativeDns->disarm();
                return inverseService->suspendDns() && profile;
            };
            protectionConfig.connectionDnsCleanupComplete = [inverseService, nativeDns] {
                return inverseService->dnsCleanupComplete() && nativeDns->cleanupComplete();
            };
            protectionConfig.captureConnectionDnsAuthorizationEpoch = [inverseDns] {
                return inverseDns->authorizationEpoch();
            };
            protectionConfig.restoreConnectionPolicy = [inverseService, inverseDns, inverseDnsSuppressed,
                leakGuard, userScopes](const auto& record, const std::uint64_t capturedEpoch) {
                const auto policy = userScopes->policy();
                const auto scope = userScopes->startupScope(record.owner.principalDigest);
                if (!policy || policy->epoch != record.owner.authorizationEpoch || !scope ||
                    scope->principalDigest != record.owner.principalDigest ||
                    std::ranges::none_of(policy->allowedSids, [&](const auto& sid) {
                        return devour::agent::windowsUserPrincipalDigest(sid) == record.owner.principalDigest;
                    })) return false;
                return devour::agent::restoreWindowsConnectionPolicyForService(record.owner.principalDigest,
                    record.owner.authorizationEpoch, capturedEpoch, *inverseService, *inverseDns,
                    *inverseDnsSuppressed, [leakGuard] { return leakGuard->connectionProtectionStopped(); });
            };
            protectionConfig.networkIdentity = [] { return devour::agent::windowsDefaultRouteIdentity(); };
            protectionConfig.cancelUnreadyConnect = [session] { session->requestConnectCancellation(); };
            protectionConfig.ownerReleaseCleanupRequested = [ownerCleanupWake] {
                // Opening has already completed on the independent lane. Wake
                // the existing cleanup executor; never extend the Stop RPC by
                // waiting for its machine lease, native close or durable ACK.
                ownerCleanupWake->request();
            };
            protectionConfig.knownWfpConflictCode = [leakGuard] { return std::string(leakGuard->protectionConflictReason()); };
            protectionConfig.retainedReconnectChanged = [&bootstrapCleanup](const bool retain) {
                bootstrapCleanup.retainOwnedProtection(retain);
            };
            protectionConfig.emergencyReleaseOwnedPolicy = [] {
                const bool blocksOpened = devour::agent::WindowsSystemWfpNativeApi::removeOwnedBlocksForIndependentOwnerRelease();
                // Containers/permits belong to the subsequent service unwind.
                // They cannot delay or roll back this BLOCK-only transaction.
                const auto result = blocksOpened ? 0U : 31U;
                devour::diagnostics::record(devour::diagnostics::Event::RuntimeFailure, {
                    {devour::diagnostics::Field::Operation, 92U},
                    {devour::diagnostics::Field::SystemError, result},
                    {devour::diagnostics::Field::Success, result == 0U},
                });
                return result == 0U;
            };
            if (RAND_bytes(protectionConfig.machineSessionId.data(), static_cast<int>(protectionConfig.machineSessionId.size())) != 1) {
                logStartupFailure(L"protection: machine lease generation unavailable");
                serviceExitCode = ERROR_SERVICE_SPECIFIC_ERROR;
                return;
            }
            protectionCoordinator = std::make_shared<devour::agent::WindowsProtectionCoordinator>(
                *protectionStore, *protectionRuntime, protectionConfig);
            protectionSlot->store(protectionCoordinator);
            BootstrapReason=devour::agent::WindowsBootstrapReason::ProtectionState;
            try { startProtectionTimer(); } catch (...) {
                protectionTimerFailure.store(true);
                throw std::runtime_error("protection timer unavailable before coordinator recovery");
            }
            (void)protectionCoordinator->initialize();
            configuration->server.protectionControl = protectionCoordinator;
            configuration->server.credentialAdmissionAvailable = [adapters](const devour::agent::AgentProfileCandidate& candidate) {
                const auto adapter = adapters->adapterFor(candidate.protocol);
                return adapter && adapter->credentialAdmissionAvailable();
            };
            configuration->server.openVpnLanSession = resumableLan;
            connectionDiagnostics = devour::agent::loadWindowsIndependentEngine<
                std::shared_ptr<devour::agent::IConnectionDiagnosticService>>(
                [&]() -> std::shared_ptr<devour::agent::IConnectionDiagnosticService> {
                    auto diagnosticClock = std::make_shared<devour::agent::WindowsDiagnosticSystemSteadyClock>();
                    auto diagnosticOperations = std::make_shared<devour::agent::WindowsDiagnosticNativeOperations>(
                        devour::agent::makeWindowsDiagnosticSystemNativePlatform(), diagnosticClock);
                    auto diagnosticNative = std::make_shared<devour::agent::WindowsConnectionDiagnosticNativeApi>(
                        std::move(diagnosticOperations));
                    auto diagnosticSource = std::make_shared<devour::agent::WindowsConnectionDiagnosticSession>(
                        session, [userScopes](const devour::agent::AuthenticatedDiagnosticActor& actor) { return userScopes->current(actor); });
                    devour::agent::WindowsConnectionDiagnosticServiceConfiguration diagnosticConfiguration;
                    // Only the already validated privileged service endpoint config is
                    // admitted. No endpoint, route or credential is supplied by IPC.
                    for (const auto& endpoint : configuration->tunnel->healthProbe.endpoints) {
                        diagnosticConfiguration.endpoints.push_back({
                            .asciiHost = endpoint.host, .originFormPath = endpoint.path, .policyEpoch = 1U,
                        });
                    }
                    diagnosticConfiguration.endpointPolicyApproved = true;
                    return std::make_shared<devour::agent::WindowsConnectionDiagnosticService>(
                        std::move(diagnosticConfiguration), std::move(diagnosticSource), std::move(diagnosticNative),
                        std::move(diagnosticClock), devour::agent::makeWindowsConnectionDiagnosticProcessExecutor());
                }, [] {
                    devour::diagnostics::record(devour::diagnostics::Event::RuntimeFailure, {
                        {devour::diagnostics::Field::Operation, 8U}, // optional diagnostics unavailable
                        {devour::diagnostics::Field::Ready, 0U},
                    });
                });
            configuration->server.connectionDiagnostics = connectionDiagnostics;
            configuration->server.splitTunnelPolicy = splitTunnelPolicy;
            wireGuardSession = std::move(session);
            ServicePrimarySession.store(wireGuardSession);
            connectCancellation = std::make_shared<devour::agent::WindowsNamedPipeConnectCancellation>(
                [session = wireGuardSession] { session->resetConnectCancellation(); },
                [session = wireGuardSession] { session->requestConnectCancellation(); });
            configuration->server.connectCancellation = connectCancellation;
            lanPrimary->store(wireGuardSession);
            environmentMonitor = std::move(monitor);
        }
        // The client checks who serves the pipe by opening this process, its
        // token and its image. From a UAC-filtered token all three are denied
        // for a LocalSystem service, and the client then reports the service
        // as not running. Grant the pinned client user exactly those queries.
        // Not fatal: an elevated or UAC-off client needs none of it.
        publishUnavailableProtocolCapabilities(*configuration);
        if (!userScopes->policy()) {
            devour::diagnostics::record(devour::diagnostics::Event::RuntimeFailure, {
                {devour::diagnostics::Field::Operation, 3U}, // client identity query grant
            });
        }
        const auto startDeferredWfpRecovery = [&] {
            if (deferredWfpRecoveryThread.joinable() || !leakGuard->openPolicyInspectionDeferred()) return;
            deferredWfpRecoveryThread = std::jthread([leakGuard, ownAdapterGuids, startupAuthorizationBlocked](const std::stop_token stop) {
                try {
                devour::agent::WindowsWfpDeferredOpenRetryBudget retry(std::chrono::steady_clock::now());
                std::mutex retryMutex;
                std::condition_variable_any wake;
                std::unique_lock lock(retryMutex);
                while (!stop.stop_requested() && !StopRequested.load() && leakGuard->openPolicyInspectionDeferred()) {
                    if (retry.admit(std::chrono::steady_clock::now())) {
                        const bool released = leakGuard->retryDeferredOpenPolicyInspection([&] {
                            if (stop.stop_requested() || StopRequested.load() || startupAuthorizationBlocked->load()) return false;
                            // Separate native state/mutex, exact-owned open-only
                            // teardown; never waits on the active session/guard.
                            devour::agent::WindowsSystemWfpNativeApi independent(ownAdapterGuids);
                            return independent.removeOwnedBlocks() && independent.observeOwnedBlocksAbsent();
                        });
                        if (released) { retry.complete(); break; }
                    }
                    (void)wake.wait_for(lock, stop, std::chrono::seconds(1), [] { return false; });
                }
                } catch (...) {
                    OutputDebugStringW(L"Devour agent warning: deferred WFP recovery worker interrupted.\n");
                }
            });
        };
        try { startDeferredWfpRecovery(); } catch (...) {
            OutputDebugStringW(L"Devour agent startup warning: deferred WFP recovery worker unavailable.\n");
        }
        // Do not accept LAN requests before primary recovery and publication.
        try { startProtectionTimer(); } catch (...) { protectionTimerFailure.store(true); }
        // IPC is not yet serving Connect. Hand the unchanged lease to the
        // initialized coordinator/timer before retiring its bootstrap watcher.
        if (!protectionTimerFailure.load() && protectionCoordinator && !startupAuthorizationBlocked->load())
            (void)quiesceStartupNormalWindowWatchdog();
        std::function<bool(bool)> processEnvironmentEvents;
        configuration->server.validateEnvironmentBeforeRequest = [&processEnvironmentEvents](const auto command) {
            using Command = devour::agent::LocalAgentCommand;
            switch (command) {
            case Command::ConnectSession: case Command::PrepareStandby: case Command::PromoteStandby:
            case Command::SessionStatus: case Command::SessionHealth: case Command::CounterHealth:
            case Command::EgressHealth: case Command::GetTunnelRoute: case Command::StandbyHealth:
            case Command::StandbyHealthProof: case Command::DiagnosticTunnelRoute:
                return processEnvironmentEvents && processEnvironmentEvents(false);
            default:
                // Capability metadata, owner Stop and dormant policy staging
                // retain their existing independent admission semantics.
                return true;
            }
        };
        configuration->server.trafficJournal = trafficJournal;
        configuration->server.setDiagnosticsLogging = [&diagnosticsLifetime](const bool enabled) {
            return diagnosticsLifetime.setEnabled(enabled);
        };
        configuration->server.eraseDiagnosticLog = [&diagnosticsLifetime] { return diagnosticsLifetime.erase(); };
        devour::agent::WindowsNamedPipeAgentServer server(
            std::move(configuration->server));
        requirePipeListener(server, 0U);
        startLanServer();
        startProtectionServer();
        startProtectionModeServer();
        startCancelServer();
        startupProgress.request_stop();
        startupProgress.join();
        if (startupDeadlineExpired.load() || StopRequested.load()) {
            BootstrapReason = devour::agent::WindowsBootstrapReason::RuntimeRecovery;
            logStartupFailure(L"service startup exceeded its 90-second deadline", "ServiceStartup", "Deadline90");
            throw std::runtime_error("service startup exceeded its 90-second deadline");
        }
        if (!publishServiceStatus(SERVICE_RUNNING, NO_ERROR, 0U)) {
            throw std::runtime_error("service running status publication refused");
        }
        devour::diagnostics::record(devour::diagnostics::Event::BootstrapResult, {
            {devour::diagnostics::Field::Success, 1U},
            {devour::diagnostics::Field::Ready, 1U},
        });
        std::optional<devour::agent::SignInLauncher> signInLauncher;
        try {
            signInLauncher.emplace(devour::agent::nativeSignInLaunchApi());
            ServiceSignIns.store(signInLauncher->queue());
            signInLauncher->start();
        } catch (...) {} // Explorer still starts the application at sign-in.
        auto nextTransportDiagnostic = std::chrono::steady_clock::time_point::min();
        auto nextRecovery = std::chrono::steady_clock::time_point::min();
        devour::agent::WindowsProtectionAutomaticRecoveryBudget automaticSessionRecovery;
        auto nextLaneRetry = std::chrono::steady_clock::time_point::min();
        auto nextProtectionLaneRetry = std::chrono::steady_clock::time_point::min();
        auto nextProtectionModeLaneRetry = std::chrono::steady_clock::time_point::min();
        auto nextTimerRetry = std::chrono::steady_clock::time_point::min();
        auto nextCancelLaneRetry = std::chrono::steady_clock::time_point::min();
        auto nextNoSessionStartupRecovery = std::chrono::steady_clock::time_point::min();
        auto nextStartupBypassRecovery = std::chrono::steady_clock::now() + std::chrono::seconds(15);
        const auto reportRuntimeFailure = [&](const std::uint64_t operation,
            const std::uint64_t error = 0U, const std::uint64_t agentError = 0U) {
            const auto now = std::chrono::steady_clock::now();
            if (now < nextTransportDiagnostic) return;
            devour::diagnostics::record(devour::diagnostics::Event::RuntimeFailure, {
                {devour::diagnostics::Field::Operation, operation},
                {devour::diagnostics::Field::Error, error},
                {devour::diagnostics::Field::AgentError, agentError},
            });
            nextTransportDiagnostic = now + std::chrono::seconds(30);
        };
        const auto recoverFailedSession = [&] {
            const auto now = std::chrono::steady_clock::now();
            try {
                if (protectionCoordinator) {
                    const auto snapshot = protectionCoordinator->snapshot();
                    automaticSessionRecovery.observeSuccessfulConnection(snapshot);
                    if (devour::agent::windowsProtectionCoordinatorOwnsCleanupRetry(snapshot)) return;
                }
                // nextRecovery belongs to network-monitor refresh. Giving
                // session recovery its own finite budget prevents monitor and
                // pipe failures from repeatedly resetting the cleanup timer.
                if (!automaticSessionRecovery.admit(now)) return;
                if (protectionCoordinator) (void)protectionCoordinator->recoverAfterRuntimeFailure();
                else if (wireGuardSession) (void)wireGuardSession->recover();
            } catch (...) { reportRuntimeFailure(5U, ERROR_UNHANDLED_EXCEPTION); }
        };
        namespace diag = devour::diagnostics;
        std::array<diag::PollLog, 2U> environmentPollLog;
        processEnvironmentEvents = [&](const bool maintenance) {
            const auto started = diag::SpanClock::now();
            bool consumedEvents = false;
            const auto observe = [&](const bool ok) {
                const auto finished = diag::SpanClock::now();
                const bool detail = environmentPollLog[maintenance].recordDetail({ok, consumedEvents},
                    finished, finished - started, diag::currentRequestTrace.command,
                    diag::SpanPhase::ServiceEnvironment);
                if (detail || !ok || consumedEvents) diag::recordSpan(diag::Event::ConnectPhase,
                    diag::SpanPhase::ServiceEnvironment, diag::currentRequestTrace, started, finished);
                return ok;
            };
            try {
                if (!wireGuardSession) return observe(true);
                if (!environmentMonitor || !environmentMonitor->registeredHealthy()) return observe(false);
                const auto events = maintenance ? environmentMonitor->consumeEvents() : environmentMonitor->consumePendingEvents();
                if (!events.any()) return observe(true);
                consumedEvents = true;
                devour::agent::WindowsWireGuardSessionResult invalidated;
                const auto consume = [&] { invalidated = wireGuardSession->handleEnvironmentEvents(events); };
                if (protectionCoordinator) protectionCoordinator->runSerializedNative(consume);
                else consume();
                if (invalidated.succeeded()) return observe(true);
                reportRuntimeFailure(1U, static_cast<std::uint64_t>(invalidated.adapterError),
                    static_cast<std::uint64_t>(invalidated.error));
                recoverFailedSession();
                return observe(false);
            } catch (...) {
                reportRuntimeFailure(1U, ERROR_UNHANDLED_EXCEPTION);
                recoverFailedSession();
                return observe(false);
            }
        };
        // Stop/cancel lanes and the primary listener are available before any
        // automatic native Connect. A fresh user generation always wins.
        const auto startupRestoreIpcReady = std::make_shared<std::atomic<bool>>(false);
        const auto publishStartupRestoreIpcReady = [&](const bool primaryReady) {
            startupRestoreIpcReady->store(primaryReady && protectionServerThread.joinable() && cancelServerThread.joinable() &&
                !protectionServerFailure.load() && !cancelServerFailure.load(), std::memory_order_release);
        };
        publishStartupRestoreIpcReady(server.prepareListener());
        if (protectionCoordinator && !StopRequested.load()) {
            startupSessionRestoreThread = std::jthread([coordinator = protectionCoordinator,
                startupRestoreIpcReady](const std::stop_token stop) {
                if (stop.stop_requested() || StopRequested.load()) return;
                std::mutex waitMutex; std::condition_variable_any wake;
                std::unique_lock waitLock(waitMutex);
                bool restoreIdle = false;
                while (!stop.stop_requested() && !StopRequested.load()) {
                    if (!startupRestoreIpcReady->load(std::memory_order_acquire)) {
                        (void)wake.wait_for(waitLock, stop, std::chrono::seconds(1), [] { return false; });
                        continue;
                    }
                    try {
                        const auto restored = coordinator->retryStartupConnectionRestore();
                        const bool logResult = (!restoreIdle || restored.automaticRestoreAdmissionPending) &&
                            restored.automaticRestoreDecision != 9U;
                        restoreIdle = !restored.automaticRestoreAdmissionPending;
                        if (!logResult) {
                            (void)wake.wait_for(waitLock, stop, std::chrono::seconds(1), [] { return false; });
                            continue;
                        }
                        devour::diagnostics::record(devour::diagnostics::Event::RuntimeFailure, {
                            {devour::diagnostics::Field::Operation, 94U},
                            {devour::diagnostics::Field::NativeSubstep, 3U},
                            {devour::diagnostics::Field::ProtectionError, static_cast<std::uint64_t>(restored.error)},
                            {devour::diagnostics::Field::Error, restored.automaticRestoreDecision},
                            {devour::diagnostics::Field::CleanupDebtPredicate, restored.automaticRestoreSubreason},
                            {devour::diagnostics::Field::ProtectionStoreError, static_cast<std::uint64_t>(restored.storageError)},
                            {devour::diagnostics::Field::ProtectionState, static_cast<std::uint64_t>(restored.record.phase)},
                            {devour::diagnostics::Field::Count, devour::agent::protection::lastExplicitOwnerStopGeneration(restored.record)
                                .value_or(devour::agent::protection::Generation{}).value},
                            {devour::diagnostics::Field::ReadinessMissing,
                                (devour::agent::windowsBootstrapProtectionHasNoConnectionRequest(restored.record) ? 1U : 0U) |
                                (devour::agent::windowsProtectionOwnerStopRequested(restored.record) ? 2U : 0U) |
                                (devour::agent::protection::protectionHasAutomaticRestoreAttempt(restored.record) ? 4U : 0U) |
                                (devour::agent::protection::protectionHasOrderlyServiceStop(restored.record) ? 8U : 0U) |
                                (!restored.record.resumeSelection ? 16U : 0U)},
                            {devour::diagnostics::Field::Epoch, restored.record.generation.value},
                            {devour::diagnostics::Field::Success,
                                restored.record.phase == devour::agent::protection::ProtectionPhase::ConnectingProtected ||
                                restored.record.phase == devour::agent::protection::ProtectionPhase::OnlineProtected},
                        });
                    } catch (...) {
                        devour::diagnostics::record(devour::diagnostics::Event::RuntimeFailure, {
                            {devour::diagnostics::Field::Operation, 94U},
                            {devour::diagnostics::Field::NativeSubstep, 4U},
                            {devour::diagnostics::Field::Success, 0U},
                        });
                    }
                    (void)wake.wait_for(waitLock, stop, std::chrono::seconds(1), [] { return false; });
                }
            });
        }
        diag::PollLog laneRecoveryPollLog;
        while (!StopRequested.load()) {
            // The replacement stays available during optional loop maintenance.
            // Current user/actor authority is recaptured after accept.
            publishStartupRestoreIpcReady(server.prepareListener());
            diagnosticsLifetime.observeFailure();
            const auto now = std::chrono::steady_clock::now();
            if (!networkApi->startupBypassRouteRecoveryComplete() && now >= nextStartupBypassRecovery &&
                !startupAuthorizationBlocked->load()) {
                // Retry even if another startup dependency remains unavailable.
                (void)networkApi->recoverJournaledBypassRoutes();
                nextStartupBypassRecovery = std::chrono::steady_clock::now() + std::chrono::seconds(15);
            }
            if (!protectionCoordinator && startupRecoveryPending->load() && now >= nextNoSessionStartupRecovery) {
                nextNoSessionStartupRecovery = now + std::chrono::seconds(60);
                (void)recoverStartupDebt({});
            }
            if (protectionTimerFailure.load() && now >= nextTimerRetry) {
                nextTimerRetry = now + std::chrono::seconds(5);
                reportRuntimeFailure(4U, ERROR_UNHANDLED_EXCEPTION);
                recoverFailedSession();
                try {
                    if (protectionTimer.joinable()) { protectionTimer.request_stop(); protectionTimer.join(); }
                    protectionTimerFailure.store(false);
                    startProtectionTimer();
                } catch (...) { protectionTimerFailure.store(true); }
            }
            // The optional LAN lane is restarted independently. Its failure
            // must never close the primary pipe or tear down a healthy tunnel.
            const auto laneRecoveryStarted = diag::SpanClock::now();
            bool laneRecoveryAttempted = false;
            const bool firstProofPriority = server.firstProofHasPriority();
            if (!firstProofPriority && lanServerFailure.load() && now >= nextLaneRetry) {
                laneRecoveryAttempted = true;
                nextLaneRetry = now + std::chrono::seconds(30);
                reportRuntimeFailure(7U, ERROR_UNHANDLED_EXCEPTION);
                try {
                    if (lanServerThread.joinable()) { lanServerThread.request_stop(); lanServerThread.join(); }
                    lanServerFailure.store(false);
                    startLanServer();
                } catch (...) { lanServerFailure.store(true); }
            }
            if (protectionServerFailure.load() && now >= nextProtectionLaneRetry) {
                laneRecoveryAttempted = true;
                nextProtectionLaneRetry = now + std::chrono::seconds(30);
                reportRuntimeFailure(9U, ERROR_UNHANDLED_EXCEPTION);
                try {
                    if (protectionServerThread.joinable()) { protectionServerThread.request_stop(); protectionServerThread.join(); }
                    protectionServerFailure.store(false);
                    startProtectionServer();
                } catch (...) { protectionServerFailure.store(true); }
            }
            if (!firstProofPriority && protectionModeServerFailure.load() && now >= nextProtectionModeLaneRetry) {
                laneRecoveryAttempted = true;
                nextProtectionModeLaneRetry = now + std::chrono::seconds(30);
                reportRuntimeFailure(9U, ERROR_UNHANDLED_EXCEPTION);
                try {
                    if (protectionModeServerThread.joinable()) { protectionModeServerThread.request_stop(); protectionModeServerThread.join(); }
                    protectionModeServerFailure.store(false);
                    startProtectionModeServer();
                } catch (...) { protectionModeServerFailure.store(true); }
            }
            if (cancelServerFailure.load() && now >= nextCancelLaneRetry) {
                laneRecoveryAttempted = true;
                nextCancelLaneRetry = now + std::chrono::seconds(5);
                reportRuntimeFailure(10U, ERROR_UNHANDLED_EXCEPTION);
                try {
                    if (cancelServerThread.joinable()) { cancelServerThread.request_stop(); cancelServerThread.join(); }
                    cancelServerFailure.store(false);
                    startCancelServer();
                } catch (...) { cancelServerFailure.store(true); }
            }
            const auto laneRecoveryFinished = diag::SpanClock::now();
            const bool laneRecoveryDetail = laneRecoveryPollLog.recordDetail({lanServerFailure.load(),
                protectionServerFailure.load(), protectionModeServerFailure.load(), cancelServerFailure.load(),
                laneRecoveryAttempted}, laneRecoveryFinished, laneRecoveryFinished - laneRecoveryStarted, 0U,
                diag::SpanPhase::ServiceLaneRecovery);
            if (laneRecoveryDetail || laneRecoveryAttempted) diag::recordSpan(diag::Event::ConnectPhase,
                diag::SpanPhase::ServiceLaneRecovery, diag::currentRequestTrace, laneRecoveryStarted, laneRecoveryFinished);
            try {
                if (wireGuardSession && (!environmentMonitor ||
                        !(firstProofPriority ? environmentMonitor->registeredHealthy() : environmentMonitor->healthy())) && now >= nextRecovery) {
                    reportRuntimeFailure(1U, ERROR_NOT_READY);
                    environmentMonitor = std::make_unique<devour::failover::WindowsNetworkChangeMonitor>();
                    nextRecovery = now + std::chrono::seconds(5);
                }
                if (!firstProofPriority) (void)processEnvironmentEvents(true);
            } catch (...) { reportRuntimeFailure(1U, ERROR_UNHANDLED_EXCEPTION); recoverFailedSession(); }
            // A damaged optional/inactive scope cannot suppress the owner's
            // status, release or API requests. Exact caller admission remains
            // in the router and pipe server for every request.
            // initialize() already loaded available scopes at startup. resolve()
            // loads a newly admitted caller lazily under fresh request policy.
            try {
                const auto result = server.serveOne();
                if (result == devour::agent::WindowsNamedPipeServerResult::TimedOut)
                    (void)processEnvironmentEvents(true);
                if (result != devour::agent::WindowsNamedPipeServerResult::Served &&
                    result != devour::agent::WindowsNamedPipeServerResult::TimedOut) {
                    reportRuntimeFailure(2U, static_cast<std::uint64_t>(result));
                    std::this_thread::sleep_for(std::chrono::milliseconds(50));
                }
            } catch (...) {
                reportRuntimeFailure(2U, ERROR_UNHANDLED_EXCEPTION);
                recoverFailedSession();
                std::this_thread::sleep_for(std::chrono::milliseconds(100));
            }
        }
        trafficJournal->shutdown();
        if (unsafeNonStrictRelease.load()) environmentFailure = true;
        if (!shutdown.cleanup()) environmentFailure = true;
        if (!environmentFailure && !tunnelStopDeferred && retainStrictGuard &&
            !bootstrapCleanup.retainingOwnedProtection()) bootstrapCleanup.acceptProtectedShutdown();
        serviceExitCode = environmentFailure ? ERROR_SERVICE_SPECIFIC_ERROR : NO_ERROR;
    } catch (...) {
        devour::diagnostics::record(devour::diagnostics::Event::RuntimeFailure, {
            {devour::diagnostics::Field::Operation, 0U},
            {devour::diagnostics::Field::BootstrapReason, static_cast<unsigned>(BootstrapReason)},
        });
        OutputDebugStringW(L"Devour agent runtime failed; inspect protected diagnostics.\n");
        serviceExitCode = ERROR_SERVICE_SPECIFIC_ERROR;
    }
}

void WINAPI serviceMain(DWORD, wchar_t**)
{
    ServiceStatusHandle = RegisterServiceCtrlHandlerExW(
        ServiceName, serviceControlHandler, nullptr);
    if (ServiceStatusHandle == nullptr) return;
    // The service answers short control requests and path checks. A desktop
    // that keeps every processor busy must not make them miss their deadlines.
    // Engine processes keep the normal class.
    (void)SetPriorityClass(GetCurrentProcess(), ABOVE_NORMAL_PRIORITY_CLASS);
    (void)publishServiceStatus(SERVICE_START_PENDING, NO_ERROR, 5000U);
    try {
        devour::agent::runWindowsAgentServiceWorker([] { serviceWorker(); });
    } catch (...) {
        // Thread creation is the only work that can fail before the worker's
        // existing lifetime guard owns cleanup. It must still release our
        // old block instead of leaving a failed startup protected forever.
        devour::agent::WindowsSystemBootstrapFailureCleanupApi api;
        devour::agent::WindowsBootstrapFailureCleanupGuard cleanup(api);
        (void)cleanup.cleanup();
        BootstrapReason = devour::agent::WindowsBootstrapReason::RuntimeRecovery;
        (void)publishServiceStatus(SERVICE_STOPPED, ERROR_SERVICE_SPECIFIC_ERROR, 0U);
    }
}

class UniqueHandle final {
public:
    explicit UniqueHandle(HANDLE handle = nullptr) noexcept
        : handle_(handle)
    {
    }

    UniqueHandle(const UniqueHandle&) = delete;
    UniqueHandle& operator=(const UniqueHandle&) = delete;

    ~UniqueHandle()
    {
        if (handle_ != nullptr) {
            CloseHandle(handle_);
        }
    }

    [[nodiscard]] HANDLE get() const noexcept
    {
        return handle_;
    }

private:
    HANDLE handle_{nullptr};
};

class UniqueServiceHandle final {
public:
    explicit UniqueServiceHandle(SC_HANDLE handle = nullptr) noexcept
        : handle_(handle)
    {
    }

    UniqueServiceHandle(const UniqueServiceHandle&) = delete;
    UniqueServiceHandle& operator=(const UniqueServiceHandle&) = delete;

    ~UniqueServiceHandle()
    {
        if (handle_ != nullptr) {
            CloseServiceHandle(handle_);
        }
    }

    [[nodiscard]] SC_HANDLE get() const noexcept
    {
        return handle_;
    }

private:
    SC_HANDLE handle_{nullptr};
};

[[nodiscard]] bool tokenIsLocalSystem(const HANDLE token) noexcept
{
    DWORD bytes = 0U;
    (void)GetTokenInformation(token, TokenUser, nullptr, 0U, &bytes);
    if (bytes == 0U) {
        return false;
    }

    std::vector<std::uint8_t> buffer(bytes);
    if (!GetTokenInformation(
            token, TokenUser, buffer.data(), bytes, &bytes)) {
        return false;
    }

    SID_IDENTIFIER_AUTHORITY authority = SECURITY_NT_AUTHORITY;
    PSID systemSid = nullptr;
    if (!AllocateAndInitializeSid(
            &authority,
            1U,
            SECURITY_LOCAL_SYSTEM_RID,
            0U,
            0U,
            0U,
            0U,
            0U,
            0U,
            0U,
            &systemSid)) {
        return false;
    }
    const auto freeSid = [systemSid]() noexcept {
        FreeSid(systemSid);
    };
    const auto* user =
        reinterpret_cast<const TOKEN_USER*>(buffer.data());
    const bool result = user->User.Sid != nullptr &&
        EqualSid(user->User.Sid, systemSid) != FALSE;
    freeSid();
    return result;
}

[[nodiscard]] bool processHasElevatedAdminOrSystemToken() noexcept
{
    HANDLE rawToken = nullptr;
    if (!OpenProcessToken(
            GetCurrentProcess(),
            TOKEN_QUERY,
            &rawToken)) {
        return false;
    }
    const UniqueHandle token(rawToken);
    if (tokenIsLocalSystem(token.get())) {
        return true;
    }

    TOKEN_ELEVATION elevation{};
    DWORD bytes = sizeof(elevation);
    if (!GetTokenInformation(
            token.get(),
            TokenElevation,
            &elevation,
            sizeof(elevation),
            &bytes) ||
        elevation.TokenIsElevated == 0U) {
        return false;
    }

    SID_IDENTIFIER_AUTHORITY authority = SECURITY_NT_AUTHORITY;
    PSID administratorsSid = nullptr;
    if (!AllocateAndInitializeSid(
            &authority,
            2U,
            SECURITY_BUILTIN_DOMAIN_RID,
            DOMAIN_ALIAS_RID_ADMINS,
            0U,
            0U,
            0U,
            0U,
            0U,
            0U,
            &administratorsSid)) {
        return false;
    }
    BOOL isMember = FALSE;
    const BOOL checked = CheckTokenMembership(
        nullptr,
        administratorsSid,
        &isMember);
    FreeSid(administratorsSid);
    return checked != FALSE && isMember != FALSE;
}

[[nodiscard]] bool serviceIsStoppedOrAbsent(
    const std::wstring_view serviceName) noexcept
{
    if (serviceName.empty() ||
        std::ranges::find(serviceName, L'\0') != serviceName.end()) {
        return false;
    }
    const std::wstring serviceNameText(serviceName);

    const UniqueServiceHandle manager(OpenSCManagerW(
        nullptr,
        nullptr,
        SC_MANAGER_CONNECT));
    if (manager.get() == nullptr) {
        return false;
    }

    const UniqueServiceHandle service(OpenServiceW(
        manager.get(),
        serviceNameText.c_str(),
        SERVICE_QUERY_STATUS));
    if (service.get() == nullptr) {
        return GetLastError() == ERROR_SERVICE_DOES_NOT_EXIST;
    }

    SERVICE_STATUS_PROCESS status{};
    DWORD bytesNeeded = 0U;
    if (!QueryServiceStatusEx(
            service.get(),
            SC_STATUS_PROCESS_INFO,
            reinterpret_cast<LPBYTE>(&status),
            sizeof(status),
            &bytesNeeded)) {
        return false;
    }
    return status.dwCurrentState == SERVICE_STOPPED;
}

[[nodiscard]] bool cleanupOwnedNrpt() noexcept
{
    const auto profileDns = devour::agent::WindowsProfileDnsPolicy::cleanup();
    try {
        const bool inverseDns = devour::agent::WindowsInverseDnsService::cleanupOwnedRules();
        return static_cast<bool>(profileDns) && inverseDns;
    } catch (...) {
        return false;
    }
}

[[nodiscard]] int removeOwnedWfpPolicyFromCommandLine() noexcept
{
    if (!processHasElevatedAdminOrSystemToken()) {
        return 10;
    }
    if (!serviceIsStoppedOrAbsent(ServiceName) ||
        !serviceIsStoppedOrAbsent(
            devour::agent::WindowsAmneziaWireGuardServiceName) ||
        !serviceIsStoppedOrAbsent(
            devour::agent::WindowsAmneziaWireGuardReserveServiceName)) {
        return 11;
    }

    try {
        // Elevated stopped-service cleanup is not an IPC user admission.
        const auto configuration = loadConfiguration(true);
        if (!configuration) return 13;
        if (!devour::agent::windowsManagedAwgDebtClean(configuration->identityDirectory) ||
            !devour::agent::windowsManagedAwgDebtClean(configuration->identityDirectory / L"awg-reserve")) return 22;
        const auto helperImage = devour::agent::currentProcessImagePath();
        const auto helperHash = devour::agent::currentProcessImageSha256();
        if (!helperImage || !helperHash) return 22;
        for (const bool reserve : {false, true}) {
            devour::agent::WindowsAmneziaWireGuardRuntime runtime(
                devour::agent::WindowsAmneziaWireGuardRuntimeConfiguration{
                    .helperExecutablePath = *helperImage,
                    .helperExecutableSha256 = *helperHash,
                    .stateDirectory = reserve ? configuration->identityDirectory / L"awg-reserve"
                                              : configuration->identityDirectory,
                    .serviceName = std::wstring(reserve
                        ? devour::agent::WindowsAmneziaWireGuardReserveServiceName
                        : devour::agent::WindowsAmneziaWireGuardServiceName)});
            if (runtime.cleanupDebtPresent()) return 22;
        }
        devour::agent::WindowsProtectionStateFileIo protectionIo(configuration->identityDirectory);
        devour::agent::WindowsProtectionStateStore protectionStore(protectionIo);
        const auto state = protectionStore.load();
        const auto admission = devour::agent::admitWindowsProtectionLifecycle(
            devour::agent::WindowsProtectionLifecycleOperation::RawPolicyRemoval, state);
        if (admission != devour::agent::WindowsProtectionLifecycleAdmission::Allowed) return 20;
        if (!fixedUserspaceAdaptersRetired() || !allNetworkJournalsEmpty(configuration->identityDirectory)) return 21;
        auto nativeApi = std::make_shared<devour::agent::WindowsSystemWfpNativeApi>();
        auto guard = std::make_shared<devour::agent::WindowsWireGuardWfpLeakGuard>(nativeApi);
        auto inverseState = devour::agent::makeWindowsInversePolicyState(configuration->identityDirectory);
        if (!devour::agent::releaseWindowsInversePolicyForMaintenance(*inverseState,
            cleanupOwnedNrpt,
            [guard] { return guard->setApplicationPolicy(devour::agent::SplitTunnelMode::Off, {}) &&
                guard->setInversePolicy(false, {}); })) return 23;
        return devour::agent::removeWindowsWfpOwnedPolicy(*nativeApi) ? 0 : 12;
    } catch (...) { return 20; }
}

[[nodiscard]] bool protectionRecoveryDebtRecognized(const std::filesystem::path& identity)
{
    using namespace devour::agent;
    for (const auto& directory : networkDebtDirectories(identity)) {
        WindowsWireGuardNetworkJournal journal(directory);
        const auto state = journal.load();
        if (state.error != WindowsWireGuardNetworkJournalError::NotFound && !state.loaded()) return false;
    }
    WindowsWireGuardSessionJournal session(identity);
    const auto s = session.load();
    if (s.error != WindowsWireGuardSessionJournalError::NotFound && !s.loaded()) return false;
    WindowsWireGuardStandbyJournal standby(identity);
    const auto b = standby.load();
    if (b.error != WindowsWireGuardStandbyJournalError::NotFound && !b.loaded()) return false;
    for (const auto& directory : {identity, identity / L"awg-reserve"}) {
        const auto awg = WindowsManagedAwgPhaseStore::readOnlySnapshot(directory);
        if (awg.error != WindowsManagedAwgStoreError::NotFound && !awg.loaded()) return false;
    }
    return true;
}

[[nodiscard]] int removeLegacyOwnedWfpPolicyFromCommandLine() noexcept
{
    if (!processHasElevatedAdminOrSystemToken()) return 10;
    if (!serviceIsStoppedOrAbsent(ServiceName) ||
        !serviceIsStoppedOrAbsent(devour::agent::WindowsAmneziaWireGuardServiceName) ||
        !serviceIsStoppedOrAbsent(devour::agent::WindowsAmneziaWireGuardReserveServiceName)) return 11;
    // Deliberately no loadConfiguration(), allowlist, filesystem access,
    // DPAPI import or journal reader. An unsafe legacy tree supplies no authority.
    try {
        devour::agent::WindowsSystemWfpNativeApi nativeApi;
        return devour::agent::removeWindowsLegacyNamespaceOwnedGuard(true, true, [&] {
            return devour::agent::removeWindowsWfpOwnedPolicy(nativeApi);
        }) ? 0 : 12;
    } catch (...) { return 12; }
}

// A distinct verb makes a successful exit proof of NRPT cleanup even when
// the provisioner can only find an older installed agent.
[[nodiscard]] int removeOwnedNetworkPolicyFromCommandLine() noexcept
{
    const auto wfp = removeLegacyOwnedWfpPolicyFromCommandLine();
    if (wfp == 10 || wfp == 11) return wfp;
    const bool nrpt = cleanupOwnedNrpt();
    if (wfp != 0) return wfp;
    return nrpt ? 0 : 30;
}

#ifdef DEVOUR_MAINTENANCE_DISPATCH_TEST
// Compile-time-only native boundary for the non-packaged dispatcher regression.
// Production builds retain every administrator, service and native IO check.
struct MaintenanceDispatchTestBoundary {
    devour::agent::IWindowsProtectionStateFileIo* stateIo{};
    std::function<devour::agent::WindowsStandbyRollbackCleanupResult()> cleanup;
    bool elevated{true};
    bool servicesStopped{true};
};
MaintenanceDispatchTestBoundary* MaintenanceDispatchTest{};
#endif

[[nodiscard]] int captureInternalReplacementStateFromCommandLine() noexcept
{
    try {
#ifdef DEVOUR_MAINTENANCE_DISPATCH_TEST
        if (!MaintenanceDispatchTest || !MaintenanceDispatchTest->stateIo || !MaintenanceDispatchTest->elevated) return 10;
        auto& protectionIo = *MaintenanceDispatchTest->stateIo;
        devour::agent::WindowsProtectionStateStore snapshotStore(protectionIo);
#else
        if (!processHasElevatedAdminOrSystemToken()) return 10;
        const auto configuration = loadConfiguration(true);
        if (!configuration) return 13;
        devour::agent::WindowsProtectionStateFileIo protectionIo(configuration->identityDirectory);
        devour::agent::WindowsProtectionStateSnapshotIo snapshotIo(protectionIo);
        devour::agent::WindowsProtectionStateStore snapshotStore(snapshotIo);
#endif
        devour::agent::WindowsProtectionStateStore handoffStore(protectionIo);
        const auto authority = devour::agent::readWindowsBootstrapProtectionAuthority(snapshotStore, true);
        if (authority.state.error == devour::agent::WindowsProtectionStateStoreError::NotFound)
            return handoffStore.saveReplacementSession(std::nullopt) == devour::agent::WindowsProtectionStateStoreError::None ? 0 : 20;
        if (!authority.authenticated() || !authority.state.loaded()) return 20;
        const auto& record = *authority.state.record;
        const bool requested = !authority.ownerStopRequested() && !devour::agent::windowsProtectionOwnerStopRequested(record) &&
            !devour::agent::windowsBootstrapProtectionHasNoConnectionRequest(record) && record.resumeSelection &&
            !devour::agent::protection::protectionHasOrderlyServiceStop(record) &&
            !devour::agent::protection::isZeroDigest(record.owner.principalDigest) &&
            (record.phase == devour::agent::protection::ProtectionPhase::OnlineProtected ||
             record.phase == devour::agent::protection::ProtectionPhase::ConnectingProtected ||
             record.phase == devour::agent::protection::ProtectionPhase::RecoveryProtected ||
             (devour::agent::protection::retainsReconnectProtection(record) &&
                (record.phase == devour::agent::protection::ProtectionPhase::IdleOpen ||
                 record.phase == devour::agent::protection::ProtectionPhase::DisconnectedProtected ||
                 record.phase == devour::agent::protection::ProtectionPhase::ResumePreparing)));
        std::optional<devour::agent::WindowsProtectionReplacementSelection> successor;
#ifndef DEVOUR_MAINTENANCE_DISPATCH_TEST
        std::optional<devour::agent::WindowsWireGuardSessionJournalRecord> liveLocator;
        std::optional<devour::agent::LocalAgentPayloadDigest> capturedStageDigest;
        std::shared_ptr<devour::agent::IProfileValidityClock> captureClock;
        std::unique_ptr<devour::agent::WindowsStageProfileJournal> captureStage;
        auto captureJournal = devour::agent::WindowsWireGuardSessionJournal(configuration->identityDirectory);
        if (requested && record.phase == devour::agent::protection::ProtectionPhase::OnlineProtected) {
            if (!configuration->userPolicy || configuration->userPolicy->epoch != record.owner.authorizationEpoch) return 20;
            const auto ownerSid = std::ranges::find_if(configuration->userPolicy->allowedSids, [&](const auto& sid) {
                return devour::agent::windowsUserPrincipalDigest(sid) == record.owner.principalDigest;
            });
            if (ownerSid == configuration->userPolicy->allowedSids.end()) return 20;
            const auto userRoot = configuration->identityDirectory / L"users" / devour::agent::windowsUserScopeDigest(*ownerSid);
            auto identity = devour::agent::WindowsDpapiAgentEncryptionIdentityStore(userRoot).loadReadOnly();
            if (!identity.loaded()) return 20;
            captureClock = std::make_shared<devour::agent::AuthenticatedProfileValidityClock>(
                std::make_shared<devour::agent::SystemProfileValidityClock>(), *identity.material);
            captureStage = std::make_unique<devour::agent::WindowsStageProfileJournal>(userRoot, captureClock);
            const auto stage = captureStage->loadReadOnly();
            const auto locator = captureJournal.loadReadOnly();
            if (!stage.loaded() || !locator.loaded()) return 20;
            liveLocator = *locator.record;
            capturedStageDigest = stage.record->payloadDigest;
            const auto exact = devour::agent::windowsProtectionStagedSelectionProof(
                *stage.record, locator.record->selection, captureClock);
            const bool originalStageMatches = exact.proof && devour::agent::windowsProtectionStagedProofMatchesReference(
                *exact.proof, *record.resumeSelection);
            if (!originalStageMatches)
                successor = devour::agent::captureWindowsProtectionReplacementSelection(
                    record, *locator.record, *stage.record, captureClock);
            const bool admitted = originalStageMatches || successor.has_value();
            devour::diagnostics::record(devour::diagnostics::Event::RuntimeFailure, {
                {devour::diagnostics::Field::Operation, 94U}, {devour::diagnostics::Field::NativeSubstep, 8U},
                {devour::diagnostics::Field::ProbeStage, successor ? 2U : admitted ? 1U : 3U},
                {devour::diagnostics::Field::Count, locator.record->selection.manifestVersion},
                {devour::diagnostics::Field::ManifestVersion, stage.record->request.manifestVersion},
                {devour::diagnostics::Field::Success, admitted}});
            // Refuse BEFORE Stop if neither original bytes nor an explicit
            // already-accepted successor can prove this exact desired session.
            if (!admitted) return 20;
        }
#endif
        if (handoffStore.saveReplacementSession(requested ? authority.state.record : std::nullopt, successor) !=
            devour::agent::WindowsProtectionStateStoreError::None) return 20;
        // A racing owner Stop is independently durable; a stable reread also
        // catches a newer accepted request before the installer begins Stop.
        const auto after = devour::agent::readWindowsBootstrapProtectionAuthority(snapshotStore, true);
        if (!after.authenticated() || !after.state.loaded()) return 20;
        bool sourceChanged = false;
#ifndef DEVOUR_MAINTENANCE_DISPATCH_TEST
        if (liveLocator && captureStage) {
            const auto locator = captureJournal.loadReadOnly();
            const auto stage = captureStage->loadReadOnly();
            sourceChanged = !locator.loaded() || *locator.record != *liveLocator || !stage.loaded() ||
                stage.record->payloadDigest != *capturedStageDigest;
            if (!sourceChanged && successor) {
                const auto repeated = devour::agent::captureWindowsProtectionReplacementSelection(
                    record, *locator.record, *stage.record, captureClock);
                sourceChanged = repeated != successor;
            }
        }
#endif
        if (after.ownerStopRequested() || after.state.stamp != authority.state.stamp || sourceChanged) {
            if (handoffStore.saveReplacementSession(std::nullopt) != devour::agent::WindowsProtectionStateStoreError::None) return 20;
            return after.ownerStopRequested() ? 0 : 20;
        }
        return 0;
    } catch (...) { return 20; }
}

[[nodiscard]] int prepareRollbackStateFromCommandLine(const bool uninstallConsent = false,
    const bool administrativeRecovery = false, const std::string& selectedSid = {},
    const bool machineMaintenance = false,
    const devour::agent::WindowsProtectionMaintenanceOrigin maintenanceOrigin =
        devour::agent::WindowsProtectionMaintenanceOrigin::ExternalAdministrative) noexcept
{
#ifdef DEVOUR_MAINTENANCE_DISPATCH_TEST
    if (!MaintenanceDispatchTest || !MaintenanceDispatchTest->stateIo || !MaintenanceDispatchTest->cleanup) return 18;
    if (!MaintenanceDispatchTest->elevated) return 10;
    if (!MaintenanceDispatchTest->servicesStopped) return 11;
    auto configuration = std::optional<ServiceConfiguration>{ServiceConfiguration{}};
#else
    if (!processHasElevatedAdminOrSystemToken()) {
        return 10;
    }
    if (!serviceIsStoppedOrAbsent(ServiceName) ||
        !serviceIsStoppedOrAbsent(
            devour::agent::WindowsAmneziaWireGuardServiceName) ||
        !serviceIsStoppedOrAbsent(
            devour::agent::WindowsAmneziaWireGuardReserveServiceName)) {
        return 11;
    }

    // Drop stale owner policy even when the configuration or journal cannot
    // be read. Full maintenance still has to confirm debt retirement below.
    if (administrativeRecovery) {
        (void)devour::agent::WindowsSystemWfpNativeApi::removeOwnedBlocksForIndependentOwnerRelease();
        (void)removeOwnedNetworkPolicyFromCommandLine();
    } else {
        (void)cleanupOwnedNrpt();
    }

    // Explicit elevated owned-state recovery does not authenticate a pipe
    // client and must remain independent of a corrupt/revoked B allowlist.
    // Engine pins, paths and service barriers still use the strict reader.
    auto configuration = loadConfiguration(administrativeRecovery || uninstallConsent || machineMaintenance);
#endif
    if (!configuration.has_value()) {
        return 13;
    }

    try {
#ifdef DEVOUR_MAINTENANCE_DISPATCH_TEST
        constexpr bool scopedUsers = false;
#else
        const bool scopedUsers = std::filesystem::exists(configuration->identityDirectory / L"users");
#endif
        if (!administrativeRecovery && !uninstallConsent && scopedUsers &&
            !devour::agent::WindowsClientUserScopeRouter::allScopesSaneReadOnly(configuration->identityDirectory)) return 25;
        // A single-SID old agent must receive an explicit scope selection.
        // Recovery remains able to clean A's machine debt independently of B.
        const auto lifecycle = machineMaintenance ? devour::agent::WindowsProtectionLifecycleOperation::MachineMaintenance
            : administrativeRecovery ? devour::agent::WindowsProtectionLifecycleOperation::AdministrativeRecovery
            : uninstallConsent ? devour::agent::WindowsProtectionLifecycleOperation::Uninstall
            : devour::agent::WindowsProtectionLifecycleOperation::Rollback;
        if (devour::agent::windowsProtectionScopeSelectionRequired(lifecycle,scopedUsers) && selectedSid.empty()) return 26;
#ifdef DEVOUR_MAINTENANCE_DISPATCH_TEST
        auto& protectionIo = *MaintenanceDispatchTest->stateIo;
#else
        devour::agent::WindowsProtectionStateFileIo protectionIo(configuration->identityDirectory);
#endif
        devour::agent::WindowsProtectionStateStore protectionStore(protectionIo);
        if (maintenanceOrigin == devour::agent::WindowsProtectionMaintenanceOrigin::ExternalAdministrative &&
            protectionStore.saveReplacementSession(std::nullopt) != devour::agent::WindowsProtectionStateStoreError::None) {
            // Revoke the authenticated capsule before external native cleanup.
            return 20;
        }
        auto protectionState = protectionStore.load();
        if (maintenanceOrigin == devour::agent::WindowsProtectionMaintenanceOrigin::InternalCleanup && protectionState.loaded()) {
            const auto stop = protectionStore.loadOwnerStop();
            if (stop.error != devour::agent::WindowsProtectionStateStoreError::None &&
                stop.error != devour::agent::WindowsProtectionStateStoreError::NotFound) return 20;
            // The old service may have committed only its independent Stop
            // leaf before exiting. Bind that revocation BEFORE incrementing
            // the cleanup floor, or an immutable old writer's Stop is hidden.
            if (stop.tombstone && stop.tombstone->matches(*protectionState.record)) {
                const auto adopted = protectionStore.saveRecord(stop.tombstone->releasedRecord, protectionState.stamp);
                if (!adopted.saved()) return 20;
                protectionState = protectionStore.load();
                if (!protectionState.loaded()) return 20;
            }
            if (protectionStore.validateReplacementSessionBeforeCleanup(*protectionState.record) !=
                devour::agent::WindowsProtectionStateStoreError::None) return 20;
        }
        if (protectionState.error == devour::agent::WindowsProtectionStateStoreError::RecoveryRequired &&
            (administrativeRecovery || uninstallConsent || machineMaintenance)) {
            devour::agent::WindowsSystemWfpNativeApi ownership;
            protectionState = devour::agent::recoverWindowsProtectionLifecycle(lifecycle, protectionStore,
                {.fullAdministrator = true, .servicesStopped = true,
                 .exactlyOwnedPolicyRecognized = ownership.recognizeOwnedPolicyForRemoval(),
                 .machineDebtRecognized = protectionRecoveryDebtRecognized(configuration->identityDirectory)});
        }
        if (devour::agent::admitWindowsProtectionLifecycle(lifecycle, protectionState) !=
                devour::agent::WindowsProtectionLifecycleAdmission::Allowed) return 20;
        std::optional<devour::agent::protection::JournalRecord> uninstallIntent;
        auto protectionStamp = protectionState.stamp;
        if (uninstallConsent && protectionState.loaded()) {
            auto intent = devour::agent::prepareWindowsProtectionUninstallIntent(*protectionState.record,
                (administrativeRecovery || machineMaintenance) ? devour::agent::protection::ProtectionReleaseReason::AdministrativeRecovery
                                       : devour::agent::protection::ProtectionReleaseReason::Uninstall,
                maintenanceOrigin);
            if (!intent) return 20;
            const auto saved = protectionStore.saveRecord(*intent, protectionStamp);
            if (!saved.saved()) return 20;
            protectionStamp = saved.stamp; uninstallIntent = std::move(*intent);
        }
#ifdef DEVOUR_MAINTENANCE_DISPATCH_TEST
        const auto cleaned = MaintenanceDispatchTest->cleanup();
#else
        const auto ownAdapterIds = ownedAdapterGuids(*configuration);
        if (!ownAdapterIds) return 23;
        auto wfpNative =
            std::make_shared<devour::agent::WindowsSystemWfpNativeApi>(*ownAdapterIds);
        auto leakGuard =
            std::make_shared<devour::agent::WindowsWireGuardWfpLeakGuard>(
                wfpNative);
        // Installer/emergency recovery must obey the same open-mode preference
        // as service startup; engine cleanup cannot invent a temporary block.
        if ((administrativeRecovery || !protectionState.loaded() ||
             devour::agent::protection::effectiveProtectionMode(*protectionState.record) !=
                 devour::agent::protection::ProtectionMode::Strict) &&
            !leakGuard->setBlockingEnabled(false)) return 20;
        const auto helperImage = devour::agent::currentProcessImagePath();
        const auto helperHash = devour::agent::currentProcessImageSha256();
        if (!helperImage || !helperHash) return 23;
        auto rawAwg = std::make_shared<devour::agent::WindowsAmneziaWireGuardRuntime>(
            devour::agent::WindowsAmneziaWireGuardRuntimeConfiguration{
                .helperExecutablePath = *helperImage, .helperExecutableSha256 = *helperHash,
                .stateDirectory = configuration->identityDirectory});
        auto rawAwgReserve = std::make_shared<devour::agent::WindowsAmneziaWireGuardRuntime>(
            devour::agent::WindowsAmneziaWireGuardRuntimeConfiguration{
                .helperExecutablePath = *helperImage, .helperExecutableSha256 = *helperHash,
                .stateDirectory = configuration->identityDirectory / L"awg-reserve",
                .serviceName = std::wstring(devour::agent::WindowsAmneziaWireGuardReserveServiceName)});
        if (configuration->xrayReality) configuration->xrayReality->runtime.excludedAdapterGuids = *ownAdapterIds;
        if (configuration->openVpn) configuration->openVpn->runtime.excludedAdapterGuids = *ownAdapterIds;
        if (configuration->openVpnLan) configuration->openVpnLan->runtime.excludedAdapterGuids = *ownAdapterIds;
        auto networkJournal =
            std::make_shared<devour::agent::WindowsWireGuardNetworkJournal>(
                configuration->identityDirectory);
        auto networkApi =
            std::make_shared<devour::agent::WindowsWireGuardIpHelperApi>(
                leakGuard,
                std::make_shared<
                    devour::agent::WindowsSystemIpHelperNativeApi>(),
                std::make_shared<devour::agent::WindowsBypassRouteJournal>(
                    configuration->identityDirectory / L"bypass-routes"));
        const bool bypassRecovered = networkApi->recoverJournaledBypassRoutes();
        if (!bypassRecovered)
            devour::diagnostics::record(devour::diagnostics::Event::RuntimeFailure, {
                {devour::diagnostics::Field::Operation, 91U},
                {devour::diagnostics::Field::Ready, 0U},
            });
        auto networkPolicy =
            std::make_shared<devour::agent::WindowsWireGuardNetworkPolicy>(
                std::move(networkApi), networkJournal);
        std::vector<std::shared_ptr<devour::agent::WindowsWireGuardNetworkPolicy>>
            guardedPolicies{networkPolicy};
        auto managedAwg = makeManagedAwgRuntimePool(
            rawAwg, rawAwgReserve,
            devour::agent::WindowsAgentManagedAwgRuntimeConfiguration{
                .helperExecutablePath = *helperImage, .helperExecutableSha256 = *helperHash,
                .ownerContext = [](std::string_view) -> std::optional<devour::agent::WindowsManagedAwgOwnerContext> { return std::nullopt; },
                .networkPolicy = networkPolicy,
                .excludedAdapterGuids = *ownAdapterIds,
            }, leakGuard);
        auto userspaceRuntimes = makeUserspaceRuntimes(*configuration, leakGuard, networkPolicy, *ownAdapterIds);
        guardedPolicies.insert(guardedPolicies.end(), userspaceRuntimes->legacyPolicies.begin(),
            userspaceRuntimes->legacyPolicies.end());
        const auto recoveryRefused = [&](const char* component) {
            const auto inspected = devour::agent::inspectWindowsRuntimeRecoveryReadOnly(configuration->identityDirectory);
            const nlohmann::json detail{{"component",component},
                {"object",devour::agent::windowsRuntimeRecoveryObjectName(inspected.detail.object)},
                {"operation",devour::agent::windowsRuntimeRecoveryOperationName(inspected.detail.operation)},
                {"store_error",inspected.detail.storeError},{"stage",inspected.detail.failureStage},
                {"win32_error",inspected.detail.win32Error}};
            std::printf("RB_OWNED_RECOVERY_DETAIL1 %s\n", detail.dump().c_str());
            return 24;
        };
        if (!userspaceRuntimes->recover()) return recoveryRefused("userspace");
        if (!managedAwg->recover().succeeded() || !managedAwg->debtClean()) return recoveryRefused("amneziawireguard");
        auto standbyJournal =
            std::make_shared<devour::agent::WindowsWireGuardStandbyJournal>(
                configuration->identityDirectory);
        auto sessionJournal =
            std::make_shared<devour::agent::WindowsWireGuardSessionJournal>(
                configuration->identityDirectory);

        std::shared_ptr<devour::agent::WindowsWireGuardNtLibrary>
            wireGuardNt;
        std::shared_ptr<devour::agent::WindowsWireGuardNtAdapter>
            wireGuardAdapter;
        if (configuration->wireGuard.has_value()) {
            configuration->wireGuard->adapter.excludedAdapterGuids = *ownAdapterIds;
            wireGuardNt = std::make_shared<
                devour::agent::WindowsWireGuardNtLibrary>(
                configuration->wireGuard->library);
            wireGuardAdapter = std::make_shared<
                devour::agent::WindowsWireGuardNtAdapter>(
                configuration->wireGuard->adapter,
                wireGuardNt,
                networkPolicy);
        }

        std::vector<devour::agent::VpnAdapterRegistration> recoveryRegistrations;
        if (wireGuardAdapter) {
            recoveryRegistrations.push_back({
                .engine = devour::agent::ProtocolEngineKind::WireGuard,
                .adapter = wireGuardAdapter,
            });
        }
        recoveryRegistrations.push_back({
            .engine = devour::agent::ProtocolEngineKind::AmneziaWireGuard,
            .adapter = std::make_shared<devour::agent::AmneziaWireGuardAdapter>(managedAwg),
        });
        if (configuration->hysteria2) {
            recoveryRegistrations.push_back({
                .engine = devour::agent::ProtocolEngineKind::Hysteria2,
                .adapter = std::make_shared<devour::agent::Hysteria2Adapter>(userspaceRuntimes->hysteria),
            });
        }
        if (configuration->xrayReality) {
            recoveryRegistrations.push_back({
                .engine = devour::agent::ProtocolEngineKind::XrayReality,
                .adapter = std::make_shared<devour::agent::XrayRealityAdapter>(userspaceRuntimes->xray),
            });
        }
        auto recoveryAdapters = std::make_shared<devour::agent::VpnAdapterRegistry>(
            std::move(recoveryRegistrations));

        const auto servicesStopped = [] {
            return processHasElevatedAdminOrSystemToken() &&
                serviceIsStoppedOrAbsent(ServiceName) &&
                serviceIsStoppedOrAbsent(
                    devour::agent::WindowsAmneziaWireGuardServiceName) &&
                serviceIsStoppedOrAbsent(
                    devour::agent::WindowsAmneziaWireGuardReserveServiceName);
        };
        // The administrative composition uses the same pinned runtime recovery
        // as service startup, with independent journals and no user admission.
        // Recovery never starts a VPN process or creates a tunnel.
        const auto childPolicy = [leakGuard, &guardedPolicies](const std::filesystem::path& directory) {
            auto policy = std::make_shared<devour::agent::WindowsWireGuardNetworkPolicy>(
                std::make_shared<devour::agent::WindowsWireGuardIpHelperApi>(leakGuard,
                    std::make_shared<devour::agent::WindowsSystemIpHelperNativeApi>()),
                std::make_shared<devour::agent::WindowsWireGuardNetworkJournal>(directory));
            guardedPolicies.push_back(policy);
            return policy;
        };
        const auto recoveryResolver = std::make_shared<devour::agent::WindowsWireGuardEndpointResolver>(
            devour::agent::WindowsWireGuardEndpointResolverConfiguration{
                .excludedAdapterGuids = *ownAdapterIds},
            std::make_shared<devour::agent::WindowsSystemWireGuardEndpointResolutionApi>());
        const auto recoverUserspace = [userspaceRuntimes] {
            return userspaceRuntimes->recover();
        };
        const auto recoverOpenVpn = [&configuration,leakGuard,childPolicy,recoveryResolver](bool lan) {
            const auto directory=configuration->identityDirectory / (lan ? L"openvpn-lan-network" : L"openvpn-network");
            const auto& configured=lan ? configuration->openVpnLan : configuration->openVpn;
            if (!configured) {
                devour::agent::WindowsWireGuardNetworkJournal journal(directory);
                return devour::agent::confirmEmptyWindowsWireGuardNetworkJournal(journal);
            }
            devour::agent::WindowsOpenVpnRuntime runtime(configured->runtime,
                leakGuard,childPolicy(directory),recoveryResolver,nullptr,nullptr,
                [](bool&)->std::optional<devour::agent::WindowsPrimaryVpnTransport>{return std::nullopt;});
            return runtime.recover().succeeded();
        };
        devour::agent::WindowsStandbyRollbackCleanupDependencies
            dependencies{
                .requireWireGuardRecovery =
                    configuration->wireGuard.has_value(),
                .environmentReady = servicesStopped,
                .wireGuardAvailable =
                    [wireGuardNt] {
                        return wireGuardNt && wireGuardNt->available();
                    },
                .recoverWireGuard =
                    [wireGuardAdapter] {
                        if (!wireGuardAdapter) {
                            return devour::agent::
                                WindowsWireGuardAdapterResult{
                                    .error = devour::agent::
                                        WindowsWireGuardAdapterError::
                                            BackendUnavailable};
                        }
                        return wireGuardAdapter->recover();
                    },
                .loadStandbyJournal =
                    [standbyJournal] {
                        return standbyJournal->load();
                    },
                .finalizeStandbyJournal =
                    [standbyJournal] {
                        return standbyJournal->
                            markRecoveredAfterCleanup();
                    },
                .loadNetworkJournal =
                    [networkJournal] {
                        return networkJournal->load();
                    },
                .loadSessionJournal =
                    [sessionJournal] {
                        return sessionJournal->load();
                    },
                .markSessionRecovered =
                    [sessionJournal](const std::string& key) {
                        return sessionJournal->markRecovered(key);
                    },
                .markSessionAcknowledged =
                    [sessionJournal](const std::string& key) {
                        return sessionJournal->markAcknowledged(key);
                    },
                .normalizeSessionForRollback =
                    [sessionJournal](const std::string& key) {
                        return sessionJournal->normalizeRecoveredForRollback(
                            key);
                    },
                .recoverChildBackends = {recoverUserspace,
                    [recoverOpenVpn]{return recoverOpenVpn(false);},
                    [recoverOpenVpn]{return recoverOpenVpn(true);}},
                .confirmAllNetworkJournalsEmpty =
                    [identityDirectory = configuration->identityDirectory, managedAwg, userspaceRuntimes, &guardedPolicies,
                        bypassRecovered, administrativeRecovery] {
                        return (!administrativeRecovery || bypassRecovered) && managedAwg->debtClean() && userspaceRuntimes->clean() &&
                            std::ranges::all_of(guardedPolicies, [](const auto& policy) {
                                return policy->canReleaseGlobalGuard();
                            }) && allNetworkJournalsEmpty(identityDirectory);
                    },
                .removeOwnedWfpPolicy =
                    [] {
                        devour::agent::WindowsSystemWfpNativeApi nativeApi;
                        const bool wfp = devour::agent::removeWindowsWfpOwnedPolicy(nativeApi);
                        return cleanupOwnedNrpt() && wfp;
                    },
                .recoverProtocol =
                    [recoveryAdapters, userspaceRuntimes](const std::string_view protocol) {
                        const auto adapter = recoveryAdapters->adapterFor(protocol);
                        if (adapter) return adapter->recover();
                        // A disabled engine is deliberately not advertised or
                        // wrapped in an adapter that admits credentials. Its
                        // exact compiled descriptor still names recovery debt.
                        const auto descriptor = devour::agent::findProtocolDescriptor(protocol);
                        if (descriptor && descriptor->engine == devour::agent::ProtocolEngineKind::Hysteria2)
                            return userspaceRuntimes->hysteria->recover();
                        if (descriptor && descriptor->engine == devour::agent::ProtocolEngineKind::XrayReality)
                            return userspaceRuntimes->xray->recover();
                        return devour::agent::VpnAdapterResult{
                            .error = devour::agent::VpnAdapterError::BackendUnavailable};
                    },
            };
        const auto cleaned =
            devour::agent::prepareWindowsStandbyRollbackState(
                dependencies);
#endif
        if (cleaned.succeeded()) {
            if (uninstallIntent) {
                auto complete = devour::agent::completeWindowsProtectionUninstallIntent(*uninstallIntent, true,
                    uninstallConsent && !machineMaintenance && !administrativeRecovery,
                    maintenanceOrigin);
                if (!complete) return 20;
                const auto saved = protectionStore.saveRecord(*complete, protectionStamp);
                if (!saved.saved()) return 20;
                protectionStamp = saved.stamp;
                if (maintenanceOrigin == devour::agent::WindowsProtectionMaintenanceOrigin::InternalCleanup) {
                    const auto restored = protectionStore.restoreReplacementSession();
                    if (restored.error != devour::agent::WindowsProtectionStateStoreError::None) return 20;
                }
            }
            if (!uninstallConsent && scopedUsers &&
                protectionState.loaded()) {
                if (!devour::agent::WindowsClientUserScopeRouter::allScopesSaneReadOnly(configuration->identityDirectory)) return 25;
                const auto normalized=devour::agent::normalizeWindowsUserRollbackOwner(*protectionState.record,true,true);
                if(!normalized)return 28;
                // Frozen C6 wire/schema is unchanged. Retire A durably before
                // publishing B to an old single-SID/epoch-1 reader.
                const auto saved=protectionStore.saveRecord(*normalized,protectionStamp);
                if(!saved.saved())return 28;
                protectionStamp=saved.stamp;
            }
            if (!uninstallConsent && scopedUsers &&
                !devour::agent::normalizeWindowsLegacyUser(selectedSid)) return 27;
            return 0;
        }
        switch (cleaned.error) {
        case devour::agent::WindowsStandbyRollbackCleanupError::None:
            return 0;
        case devour::agent::WindowsStandbyRollbackCleanupError::
            InvalidEnvironment:
            return 18;
        case devour::agent::WindowsStandbyRollbackCleanupError::
            ServiceBarrierFailed:
            return 11;
        case devour::agent::WindowsStandbyRollbackCleanupError::
            WireGuardUnavailable:
            return 14;
        case devour::agent::WindowsStandbyRollbackCleanupError::
            StandbyJournalFailure:
            return 15;
        case devour::agent::WindowsStandbyRollbackCleanupError::
            AdapterRecoveryFailure:
            return 16;
        case devour::agent::WindowsStandbyRollbackCleanupError::
            NetworkJournalFailure:
            return 17;
        case devour::agent::WindowsStandbyRollbackCleanupError::
            ChildBackendRecoveryFailure:
            return 29;
        case devour::agent::WindowsStandbyRollbackCleanupError::
            LegacySessionJournalFailure:
            return 19;
        case devour::agent::WindowsStandbyRollbackCleanupError::
            WfpCleanupFailure:
            return 20;
        }
        return 18;
    } catch (...) {
        return 18;
    }
}

// This short-lived command is deliberately separate from service start. It
// has no caller-supplied path/GUID and cannot delete a driver package or touch
// another adapter. The service already holds the affected runtime lock; the
// native helper repeats its process/devnode authority immediately at removal.
[[nodiscard]] int retireOwnedUserspaceAdapter(const unsigned ordinal)
{
    using namespace devour::agent;
    const auto refused = [ordinal](const int code) {
        std::printf("RB_USERSPACE_RETIREMENT1 {\"slot\":%u,\"state\":2,\"stage\":%u,\"win32_error\":0}\n",
            ordinal, 100U + static_cast<unsigned>(code));
        return code;
    };
    HANDLE rawToken = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &rawToken)) return refused(10);
    const UniqueHandle token(rawToken);
    if (!tokenIsLocalSystem(token.get())) return refused(10);
    const auto* slot = windowsUserspaceAdapterCleanupSlot(ordinal);
    if (!slot) return refused(11);
    const auto observed = inspectWindowsUserspaceAdapterCleanup(*slot);
    if (observed.retired()) return runWindowsUserspaceAdapterCleanupHelper(*slot);
    if (observed.state != WindowsUserspaceAdapterCleanupState::Eligible &&
        !windowsUserspaceAdapterOwnedRetirementDebt(observed)) return refused(12);
    // Read only the protected machine namespace location. Missing/unusable
    // optional engine pins must never prevent cleanup of its earlier devnode.
    HKEY rawKey = nullptr;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, RegistryPath, 0U,
            KEY_READ | KEY_WOW64_64KEY, &rawKey) != ERROR_SUCCESS) return refused(13);
    const UniqueRegistryKey key(rawKey);
    const auto identity = readRegistryString(key.get(), L"IdentityDirectory");
    if (!identity || !inspectWindowsBootstrapNamespace(std::filesystem::path(*identity))) return refused(13);
    for (const auto& directory : networkDebtDirectories(std::filesystem::path(*identity))) {
        WindowsWireGuardNetworkJournal journal(directory);
        const auto snapshot = journal.readOnlySnapshot();
        if (!snapshot.state.loaded()) return refused(14);
        if (observed.interfaceLuid == 0U && !snapshot.state.records.empty()) return refused(14);
        for (const auto& record : snapshot.state.records) {
            if (record.interfaceLuid != observed.interfaceLuid) continue;
            // stopManaged rolls the payload back before stopping its child,
            // then clears the empty receipt after confirmed adapter removal.
            // A synthetic endpoint lease on another LUID does not authorize
            // deleting any payload that is still present on this interface.
            if (!record.addressesAdded.empty() || !record.routesAdded.empty() ||
                record.ipv4MtuChanged || record.ipv6MtuChanged || record.dnsChanged ||
                record.committed || record.underlayRouteAdded || record.physicalHostRouteAdded) return refused(14);
        }
    }
    return runWindowsUserspaceAdapterCleanupHelper(*slot);
}

[[nodiscard]] bool uninstalledAgentMachineStateAbsent() noexcept
{
    HKEY registry{};
    const auto registryStatus = RegOpenKeyExW(HKEY_LOCAL_MACHINE, RegistryPath, 0U,
        KEY_QUERY_VALUE | KEY_WOW64_64KEY, &registry);
    if (registry) RegCloseKey(registry);
    if (registryStatus != ERROR_FILE_NOT_FOUND && registryStatus != ERROR_PATH_NOT_FOUND) return false;
    const SC_HANDLE manager = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT);
    if (!manager) return false;
    bool absent = true;
    for (const std::wstring_view name : {std::wstring_view{ServiceName}, devour::agent::WindowsAmneziaWireGuardServiceName,
             devour::agent::WindowsAmneziaWireGuardReserveServiceName}) {
        const SC_HANDLE service = OpenServiceW(manager, name.data(), SERVICE_QUERY_STATUS);
        if (service) { CloseServiceHandle(service); absent = false; }
        else if (GetLastError() != ERROR_SERVICE_DOES_NOT_EXIST) absent = false;
    }
    CloseServiceHandle(manager);
    return absent;
}

[[nodiscard]] devour::agent::WindowsBootstrapReason inspectUninstalledPreparedBootstrap(
    const devour::agent::WindowsPreparedBootstrap& document, const bool permitPrivateIdentityRead,
    const devour::agent::WindowsOpenVpnPreflightTrust* trust,
    devour::agent::WindowsBootstrapProtectionDiagnostic* diagnostic)
{
    using namespace devour::agent;
    if (!processHasElevatedAdminOrSystemToken() || !uninstalledAgentMachineStateAbsent())
        return WindowsBootstrapReason::OwnerScope;
    const auto image = currentProcessImagePath();
    const auto imageHash = currentProcessImageSha256();
    const auto source = document.sourceAgent.u8string();
    const std::string sourceKey(source.begin(), source.end());
    if (!image || !imageHash || (*image != document.sourceAgent && *image != document.targetAgent) ||
        !document.pins.contains(sourceKey) || !document.pins.at(sourceKey).is_string() ||
        !sha256Equals(*imageHash, document.pins.at(sourceKey).get<std::string>())) return WindowsBootstrapReason::Pin;
    const auto inspected = inspectWindowsPreparedBootstrap(document, permitPrivateIdentityRead, trust, diagnostic, true);
    if (inspected != WindowsBootstrapReason::None) return inspected;
    const auto native = inspectWindowsRuntimeRecoveryReadOnly(document.root / L"identity");
    if (!canRecoverWindowsUninstalledRuntimeDebtReadOnly(native)) return WindowsBootstrapReason::RuntimeRecovery;
    WindowsProtectionStateFileIo io(document.root / L"identity");
    WindowsProtectionStateSnapshotIo snapshot(io);
    WindowsProtectionStateStore store(snapshot);
    const auto authority = readWindowsBootstrapProtectionAuthority(store, true);
    if (!authority.authenticated()) return WindowsBootstrapReason::ProtectionState;
    const auto& state = authority.state;
    if (state.error == WindowsProtectionStateStoreError::NotFound && state.issue == WindowsProtectionStateLoadIssue::None)
        return WindowsBootstrapReason::None;
    if (!state.loaded() ||
        !canRetireWindowsUninstalledProtectionOwnerReadOnly(*state.record)) return WindowsBootstrapReason::ProtectionState;
    return WindowsBootstrapReason::None;
}

} // namespace

int wmain(const int argc, wchar_t** const argv)
{
#ifdef DEVOUR_MAINTENANCE_DISPATCH_TEST
    // Fail closed before every host-facing entry in this diagnostic twin.
    if (argc != 2 || !argv || !argv[1] ||
        (std::wstring_view(argv[1]) != L"--prepare-maintenance-state" &&
         std::wstring_view(argv[1]) != L"--prepare-internal-replacement-state" &&
         std::wstring_view(argv[1]) != L"--capture-internal-replacement-state" &&
         std::wstring_view(argv[1]) != L"--prepare-protection-uninstall" &&
         std::wstring_view(argv[1]) != L"--recover-owned-protection")) return 3;
#endif
    if (!SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32)) return 14;
    if (argc == 2 && argv && argv[1] && std::wstring_view(argv[1]) == L"--capture-internal-replacement-state")
        return captureInternalReplacementStateFromCommandLine();
    if (argc == 2 && argv && argv[1] &&
        std::wstring_view(argv[1]) == L"--inspect-pnp-install-state") {
        if (!processHasElevatedAdminOrSystemToken()) return 10;
        // A zero-time read in a separate diagnostic process, never in
        // ServiceMain/a service control callback, and never a PnP mutation.
        const auto observed = CM_WaitNoPendingInstallEvents(0U);
        const auto error = observed == WAIT_FAILED ? GetLastError() : ERROR_SUCCESS;
        std::printf("RB_PNP_INSTALL_STATE1 {\"read_only\":true,\"idle\":%s,\"native_result\":%lu,\"win32_error\":%lu}\n",
            observed == WAIT_OBJECT_0 ? "true" : "false", observed, error);
        return observed == WAIT_OBJECT_0 ? 0 : 12;
    }
    if (argc == 3 && argv && argv[1] && argv[2] &&
        std::wstring_view(argv[1]) == L"--inspect-owned-userspace-adapter") {
        using namespace devour::agent;
        if (!processHasElevatedAdminOrSystemToken()) return 10;
        const std::wstring_view value(argv[2]);
        if (value.size() != 1U || value[0] < L'1' || value[0] > L'4') return 11;
        const auto ordinal = static_cast<unsigned>(value[0] - L'0');
        const auto* slot = windowsUserspaceAdapterCleanupSlot(ordinal);
        if (!slot) return 11;
        const auto observed = inspectWindowsUserspaceAdapterCleanup(*slot);
        std::printf("RB_USERSPACE_INSPECTION1 {\"read_only\":true,\"slot\":%u,\"state\":%u,\"stage\":%u,\"win32_error\":%u,"
            "\"evidence_flags\":%u,\"interface_type\":%u,\"oper_status\":%u,\"media_connect_state\":%u,"
            "\"interface_present\":%s,\"process_free\":%s}\n",
            ordinal, static_cast<unsigned>(observed.state), observed.stage, observed.win32Error,
            observed.evidenceFlags, observed.interfaceType, observed.operStatus, observed.mediaConnectState,
            observed.interfacePresent ? "true" : "false", observed.processFree ? "true" : "false");
        return observed.retired() || observed.state == WindowsUserspaceAdapterCleanupState::Eligible ? 0 : 12;
    }
    if (argc == 2 && argv && argv[1] &&
        (std::wstring_view(argv[1]) == L"--inspect-runtime-recovery-readonly" ||
         std::wstring_view(argv[1]) == L"--inspect-runtime-recovery-readonly-legacy-lock")) {
        using namespace devour::agent;
        // This command never constructs a runtime, takes a writer lock, starts
        // a service, or installs/removes a network policy. The legacy switch
        // observes the former missing-parent admission on the same real state.
        if (!processHasElevatedAdminOrSystemToken()) return 11;
        const auto configuration = loadConfiguration(false, true);
        if (!configuration || !configuration->userPolicy) {
            std::printf("RB_BOOT_CONFIGURATION\n");
            return static_cast<int>(WindowsBootstrapReason::Configuration);
        }
        const bool legacy = std::wstring_view(argv[1]) == L"--inspect-runtime-recovery-readonly-legacy-lock";
        auto inspected = inspectWindowsRuntimeRecoveryReadOnly(configuration->identityDirectory, legacy);
        // Observe transient own PnP bookkeeping under one small read-only
        // deadline before issuing a typed debt proof. Never remove a phantom
        // node, wait for a foreign VPN, or claim absence merely from timeout.
        for (unsigned attempt = 0U; attempt < 2U && hasOnlyWindowsOwnedAdapterRetirementDebtReadOnly(inspected); ++attempt) {
            std::this_thread::sleep_for(std::chrono::milliseconds(250U * (attempt + 1U)));
            inspected = inspectWindowsRuntimeRecoveryReadOnly(configuration->identityDirectory, legacy);
        }
        const bool namespaceValid = inspectWindowsBootstrapNamespace(configuration->identityDirectory);
        const bool scopesValid = WindowsClientUserScopeRouter::inspectBootstrapReceiptsReadOnly(
            configuration->identityDirectory, *configuration->userPolicy);
        const auto protection = inspectWindowsBootstrapProtectionReadOnly(
            configuration->identityDirectory, *configuration->userPolicy);
        unsigned protectionMode = 0U, protectionPhase = 0U;
        WindowsProtectionStateFileIo stateIo(configuration->identityDirectory);
        WindowsProtectionStateSnapshotIo stateSnapshot(stateIo);
        WindowsProtectionStateStore stateStore(stateSnapshot);
        const auto savedProtectionAuthority = readWindowsBootstrapProtectionAuthority(stateStore, true);
        const auto& savedProtection = savedProtectionAuthority.state;
        if (savedProtection.loaded()) {
            protectionMode = static_cast<unsigned>(savedProtection.record->mode);
            protectionPhase = static_cast<unsigned>(savedProtection.record->phase);
        }
        const auto sid = currentProcessUserSid();
        const bool protectionSnapshotValid = savedProtectionAuthority.authenticated() && (savedProtection.loaded() ||
            (savedProtection.error == WindowsProtectionStateStoreError::NotFound &&
             savedProtection.issue == WindowsProtectionStateLoadIssue::None));
        const bool passed = inspected.predictedSuccess && namespaceValid && scopesValid &&
            protection == WindowsBootstrapReason::None && protectionSnapshotValid;
        const bool safeBaselineRestart = sid && *sid == L"S-1-5-18" && passed &&
            canRestartWindowsBaselineReadOnly(inspected, savedProtection);
        const bool ownedAdapterRetirementDebt = hasOnlyWindowsOwnedAdapterRetirementDebtReadOnly(inspected);
        const bool ownedAdapterRestartSafe = sid && *sid == L"S-1-5-18" && namespaceValid && scopesValid &&
            protection == WindowsBootstrapReason::None && protectionSnapshotValid &&
            canRestartWindowsBaselineWithOwnedAdapterDebtReadOnly(inspected, savedProtection);
        nlohmann::json result{{"read_only",true},{"system",sid && *sid == L"S-1-5-18"},
            {"legacy_lock_semantics",legacy},{"predicted_success",passed},
            {"safe_baseline_restart",safeBaselineRestart},
            {"owned_adapter_retirement_debt",ownedAdapterRetirementDebt},
            {"owned_adapter_retirement_restart_safe",ownedAdapterRestartSafe},
            {"namespace_valid",namespaceValid},{"scope_receipts_valid",scopesValid},
            {"protection_reason",static_cast<unsigned>(protection)},
            {"protection_mode",protectionMode},{"protection_phase",protectionPhase},
            {"protection_store_error",static_cast<unsigned>(savedProtection.error)},
            {"protection_store_issue",static_cast<unsigned>(savedProtection.issue)},
            {"network_mutations",0},{"service_starts",0},{"observations",nlohmann::json::array()}};
        for (const auto& observation : inspected.observations) {
            result["observations"].push_back({{"object",windowsRuntimeRecoveryObjectName(observation.object)},
                {"operation",windowsRuntimeRecoveryOperationName(observation.operation)},
                {"state",static_cast<unsigned>(observation.state)},{"store_error",observation.storeError},
                {"stage",observation.failureStage},{"win32_error",observation.win32Error},
                {"would_initialize",observation.wouldInitialize}});
        }
        std::printf("%s\n",passed ? "RB_BOOT_OK" : ownedAdapterRestartSafe
            ? "RB_BOOT_OWNED_ADAPTER_RETIREMENT_DEBT" : "RB_BOOT_RUNTIME_RECOVERY");
        const nlohmann::json detail{{"object",windowsRuntimeRecoveryObjectName(inspected.detail.object)},
            {"operation",windowsRuntimeRecoveryOperationName(inspected.detail.operation)},
            {"store_error",inspected.detail.storeError},{"stage",inspected.detail.failureStage},
            {"win32_error",inspected.detail.win32Error}};
        std::printf("RB_BOOT_DETAIL1 %s\n",detail.dump().c_str());
        std::printf("RB_RUNTIME_INSPECTION1 %s\n",result.dump().c_str());
        return passed || ownedAdapterRestartSafe ? 0 : static_cast<int>(WindowsBootstrapReason::RuntimeRecovery);
    }
#ifdef DEVOUR_BOOTSTRAP_READONLY_ONLY
    if(argc==2&&argv&&argv[1]&&std::wstring_view(argv[1])==L"--inspect-installed-bootstrap"){
        using namespace devour::agent;
        nlohmann::json result={{"read_only",true},{"identity_DPAPI_read",false},{"SCM_WFP_adapter_or_registry_mutation",false}};
        const auto configuration=loadConfiguration(false,true);
        result["production_configuration_valid"]=configuration.has_value();
        if(configuration&&configuration->userPolicy){
            result["production_namespace_valid"]=inspectWindowsBootstrapNamespace(configuration->identityDirectory);
            const auto ns=configuration->identityDirectory.parent_path();
            result["namespace_details"]={{"root_name_expected",ns.filename()==L"DevourAgent"},{"identity_name_expected",configuration->identityDirectory.filename()==L"identity"},{"generic_parent_strict_rule",windowsSystemPrivatePath(ns,true)},{"marker_held",bool(holdWindowsProtectedPath(ns/L".devour-agent-namespace-v1",false))}};
            if(const auto marker=readWindowsProtectedBootstrapDocument(ns/L".devour-agent-namespace-v1"))result["namespace_details"]["marker_exact"]=*marker=="RBAGENTNS1:DevourAgent\n";
            if(configuration->wireGuard){const auto hash=fileSha256(configuration->wireGuard->library.dllPath);result["pin_details"]={{"hash_present",hash.has_value()},{"path_exists",std::filesystem::exists(configuration->wireGuard->library.dllPath)},{"expected_length",configuration->wireGuard->library.expectedSha256.size()},{"image_path",configuration->wireGuard->library.dllPath.string()}};}
            result["production_scope_receipts_valid_or_exact_sealable"]=WindowsClientUserScopeRouter::inspectBootstrapReceiptsReadOnly(configuration->identityDirectory,*configuration->userPolicy);
            result["production_protection_reason"]=static_cast<unsigned>(inspectWindowsBootstrapProtectionReadOnly(configuration->identityDirectory,*configuration->userPolicy));
            nlohmann::json pins=nlohmann::json::object();
            if(configuration->wireGuard)pins["wireguard"]=sha256Equals(fileSha256(configuration->wireGuard->library.dllPath).value_or(""),configuration->wireGuard->library.expectedSha256);
            if(configuration->amneziaWireGuard){pins["awg"]=sha256Equals(fileSha256(configuration->amneziaWireGuard->library.dllPath).value_or(""),configuration->amneziaWireGuard->library.expectedSha256);pins["awg_wintun"]=sha256Equals(fileSha256(configuration->amneziaWireGuard->library.wintunPath).value_or(""),configuration->amneziaWireGuard->library.expectedWintunSha256);}
            result["selected_engine_file_pins"]=pins;
            PWSTR pf{};if(SHGetKnownFolderPath(FOLDERID_ProgramFiles,KF_FLAG_DEFAULT,nullptr,&pf)==S_OK){
                result["installed_GUI_matches_registry_pin"]=sha256Equals(fileSha256(std::filesystem::path(pf)/L"Devour"/L"bin"/L"Devour.exe").value_or(""),configuration->server.allowedClientImageSha256);CoTaskMemFree(pf);
            }
        }
        result["unproven"]={"identity decrypt/material/cipher binding (identity contents forbidden in this diagnostic)","SYSTEM process/token query ACL grants", "new protected receipt write/flush/rename (not executed live)","engine DLL load/SCM/adapter/WFP recovery (not executed live)"};
        std::printf("%s\n",result.dump().c_str());return configuration?0:2;
    }
#endif
    if(argc==3 && argv && argv[1] && argv[2] &&
        (std::wstring_view(argv[1])==L"--check-prepared-bootstrap" ||
         std::wstring_view(argv[1])==L"--check-prepared-bootstrap-uninstalled")){
        using namespace devour::agent;
        auto reason=WindowsBootstrapReason::PreparedDocument;
        WindowsBootstrapProtectionDiagnostic protectionDiagnostic;
        const auto text=readWindowsProtectedBootstrapDocument(std::filesystem::path(argv[2]),&protectionDiagnostic.aclDetail);
        const auto document=text ? decodeWindowsPreparedBootstrap(*text,true) : std::nullopt;
        const bool uninstalled = std::wstring_view(argv[1]) == L"--check-prepared-bootstrap-uninstalled";
        if(document){
            const auto trust=openVpnPreflightTrust();
#ifdef DEVOUR_BOOTSTRAP_READONLY_ONLY
            reason=uninstalled ? inspectUninstalledPreparedBootstrap(*document,false,&trust,&protectionDiagnostic)
                : inspectWindowsPreparedBootstrap(*document,false,&trust,&protectionDiagnostic);
#else
            // Privileged installer check: privately validate retained identity
            // and stage records. No output includes identity/key/profile bytes.
            reason=uninstalled ? inspectUninstalledPreparedBootstrap(*document,true,&trust,&protectionDiagnostic)
                : inspectWindowsPreparedBootstrap(*document,true,&trust,&protectionDiagnostic);
#endif
            if(reason==WindowsBootstrapReason::None){
                // Only this observation-mode view omits future OpenVPN runtime
                // and adapters. All expected pins/candidate proof were checked
                // above; registry/publication values remain enabled and strict.
                auto view=*document;
                if(!view.pendingOpenVpn.is_null())view.values["EnableOpenVpn"]["value"]=0;
                PreparedConfiguration=&view;
                try{if(!loadConfiguration())reason=WindowsBootstrapReason::Configuration;}catch(...){reason=WindowsBootstrapReason::Configuration;}
                PreparedConfiguration=nullptr;
            }
        }
        std::printf("%s\n",windowsBootstrapReasonCode(reason));
        if(reason==WindowsBootstrapReason::ProtectionState||reason==WindowsBootstrapReason::OwnerScope){
            // Fixed object/operation identifiers and numeric metadata only.
            // Keep the existing first-line reason and exit status unchanged.
            std::printf("RB_BOOT_DETAIL1 {\"io_error\":%u,\"object\":\"%s\",\"operation\":\"%s\",\"store_error\":%u,\"win32_error\":%u}\n",
                protectionDiagnostic.io_error,protectionDiagnostic.object,protectionDiagnostic.operation,
                protectionDiagnostic.store_error,protectionDiagnostic.win32_error);
        }
        if(reason!=WindowsBootstrapReason::None&&!protectionDiagnostic.aclDetail.empty()){
            // Dedicated installer-only detail. The inherited stdout is captured
            // in the protected attempt log, never in the numeric runtime sink.
            // Input is bounded by the ACL helper; UTF-8 and JSON escaping keep
            // a path from introducing another diagnostic record.
            const auto& wide=protectionDiagnostic.aclDetail;
            if(wide.size()<=1536U){
                const int size=WideCharToMultiByte(CP_UTF8,WC_ERR_INVALID_CHARS,wide.data(),
                    static_cast<int>(wide.size()),nullptr,0,nullptr,nullptr);
                if(size>0&&size<=3840){
                    std::string utf8(static_cast<std::size_t>(size),'\0');
                    if(WideCharToMultiByte(CP_UTF8,WC_ERR_INVALID_CHARS,wide.data(),
                            static_cast<int>(wide.size()),utf8.data(),size,nullptr,nullptr)==size){
                        const auto record=nlohmann::json{{"detail",utf8}}.dump();
                        if(record.size()<=4070U)std::printf("RB_ACL_DETAIL1 %s\n",record.c_str());
                    }
                }
            }
        }
        return static_cast<int>(reason);
    }
#ifdef DEVOUR_BOOTSTRAP_READONLY_ONLY
    // Purpose-built observation-only executable. It cannot enter a service,
    // helper, update, WFP cleanup, DPAPI or policy-mutation command.
    std::printf("RB_BOOT_DOCUMENT\n");return 1;
#endif
    if (argc >= 2 && argv && argv[1] &&
        std::wstring_view(argv[1]) == devour::agent::WindowsTrafficJournalCrashGuardArgument) {
        return devour::agent::runWindowsTrafficJournalCrashGuard(argc, argv);
    }
    if (argc >= 2 && argv && argv[1] &&
        std::wstring_view(argv[1]) == L"--watch-openvpn-parent") {
        if (argc != 5 || !argv[2] || !argv[3] || !argv[4]) return 11;
        const auto inheritedHandle = [](const wchar_t* argument) -> std::optional<std::uintptr_t> {
            const std::wstring_view text(argument);
            if (text.empty() || text.size() > 20U || text.front() == L'0') return std::nullopt;
            std::uintptr_t value{};
            constexpr auto maximum = (std::numeric_limits<std::uintptr_t>::max)();
            for (const auto digit : text) {
                if (digit < L'0' || digit > L'9') return std::nullopt;
                const auto number = static_cast<std::uintptr_t>(digit - L'0');
                if (value > (maximum - number) / 10U) return std::nullopt;
                value = value * 10U + number;
            }
            return value != 0U && value != maximum ? std::optional{value} : std::nullopt;
        };
        const auto parent = inheritedHandle(argv[2]);
        const auto child = inheritedHandle(argv[3]);
        const auto exitEvent = inheritedHandle(argv[4]);
        if (!parent || !child || !exitEvent) return 11;
        return devour::agent::runWindowsOpenVpnParentWatcher(*parent, *child, *exitEvent);
    }
    if (argc == 3 && argv && argv[1] && argv[2] &&
        std::wstring_view(argv[1]) == L"--retire-uninstalled-protection-owner") {
        using namespace devour::agent;
        try {
            const auto completeSuccessfully = [] { std::printf("RB_BOOT_OK\n"); return 0; };
            const auto text = readWindowsProtectedBootstrapDocument(std::filesystem::path(argv[2]));
            const auto document = text ? decodeWindowsPreparedBootstrap(*text, true) : std::nullopt;
            if (!document) return static_cast<int>(WindowsBootstrapReason::PreparedDocument);
            const auto trust = openVpnPreflightTrust();
            const auto admission = inspectUninstalledPreparedBootstrap(*document, true, &trust, nullptr);
            if (admission != WindowsBootstrapReason::None) return static_cast<int>(admission);
            const auto debt = inspectWindowsRuntimeRecoveryReadOnly(document->root / L"identity");
            if (debt.needsRecovery) {
                // An uninstall leaves protected machine journals deliberately.
                // They are exact-owned recovery authority, not a permanent
                // refusal for the next user's install. Use the existing
                // privileged cleanup with this already pinned prepared view.
                auto view = *document;
                if (!view.pendingOpenVpn.is_null()) view.values["EnableOpenVpn"]["value"] = 0;
                PreparedConfiguration = &view;
                const auto resetPrepared = std::shared_ptr<void>(nullptr, [](void*) { PreparedConfiguration = nullptr; });
                const auto recovered = prepareRollbackStateFromCommandLine(true, false, {}, true);
                if (recovered != 0) return static_cast<int>(WindowsBootstrapReason::RuntimeRecovery);
                const auto clean = inspectWindowsRuntimeRecoveryReadOnly(document->root / L"identity");
                if (!clean.predictedSuccess || clean.needsRecovery)
                    return static_cast<int>(WindowsBootstrapReason::RuntimeRecovery);
            }
            // Fresh-install consent consumes only this authenticated old
            // protection owner. No identity/profile/activation file is changed.
            WindowsProtectionStateFileIo io(document->root / L"identity");
            WindowsProtectionStateStore store(io);
            const auto state = store.load();
            if (state.error == WindowsProtectionStateStoreError::NotFound) return completeSuccessfully();
            if (!state.loaded() || !canRetireWindowsUninstalledProtectionOwnerReadOnly(*state.record) ||
                !uninstalledAgentMachineStateAbsent()) return static_cast<int>(WindowsBootstrapReason::ProtectionState);
            if (state.record->owner == protection::PrincipalIdentity{} &&
                state.record->mode == protection::ProtectionMode::NoBlocking &&
                state.record->phase == protection::ProtectionPhase::IdleOpen) return completeSuccessfully();
            const bool alreadyPrepared = state.record->phase == protection::ProtectionPhase::ReleasePreparing &&
                state.record->pendingTransition && state.record->pendingStage &&
                state.record->pendingTransition->command == protection::ProtectionCommandKind::Release &&
                state.record->pendingTransition->targetPhase == protection::ProtectionPhase::IdleOpen &&
                state.record->pendingTransition->waitingFor == protection::StageKind::Cleanup &&
                state.record->pendingTransition->releaseReason == protection::ProtectionReleaseReason::Uninstall &&
                state.record->pendingStage->stage == protection::StageKind::Cleanup &&
                state.record->pendingStage->generation == state.record->generation &&
                state.record->pendingStage->durableCommitted;
            const auto intent = alreadyPrepared ? state.record : prepareWindowsProtectionUninstallIntent(*state.record,
                protection::ProtectionReleaseReason::Uninstall, WindowsProtectionMaintenanceOrigin::ExternalAdministrative);
            if (!intent) return static_cast<int>(WindowsBootstrapReason::ProtectionState);
            auto intentStamp = state.stamp;
            if (!alreadyPrepared) {
                const auto prepared = store.saveRecord(*intent, state.stamp);
                if (!prepared.saved()) return static_cast<int>(WindowsBootstrapReason::ProtectionState);
                intentStamp = prepared.stamp;
            }
            const auto complete = completeWindowsProtectionUninstallIntent(*intent, true, true,
                WindowsProtectionMaintenanceOrigin::ExternalAdministrative);
            if (!complete) return static_cast<int>(WindowsBootstrapReason::ProtectionState);
            const auto saved = store.saveRecord(*complete, intentStamp);
            if (!saved.saved()) return static_cast<int>(WindowsBootstrapReason::ProtectionState);
            const auto verified = store.load();
            const bool completed = verified.loaded() && verified.record->owner == protection::PrincipalIdentity{} &&
                verified.record->mode == protection::ProtectionMode::NoBlocking &&
                verified.stamp->recordDigest == protection::digestJournalRecord(*complete);
            return completed ? completeSuccessfully() : static_cast<int>(WindowsBootstrapReason::ProtectionState);
        } catch (...) { return static_cast<int>(WindowsBootstrapReason::ProtectionState); }
    }
    if (argc == 3 && argv && argv[1] && argv[2] &&
        std::wstring_view(argv[1]) == L"--retire-owned-userspace-adapter") {
        const std::wstring_view value(argv[2]);
        if (value.size() != 1U || value[0] < L'1' || value[0] > L'4') return 11;
        try { return retireOwnedUserspaceAdapter(static_cast<unsigned>(value[0] - L'0')); }
        catch (...) { return 15; }
    }
    if(argc==3 && argv && argv[1] && argv[2] &&
        std::wstring_view(argv[1])==L"--prepare-rollback-for-user"){
        const std::wstring sid(argv[2]);
        if(sid.size()>184U || !std::ranges::all_of(sid,[](wchar_t c){return c>0 && c<128;}))return 3;
        const std::string selected(sid.begin(),sid.end());
        if(!devour::agent::isCanonicalWindowsUserSid(selected))return 3;
        return prepareRollbackStateFromCommandLine(false,false,selected);
    }
    if(argc==3 && argv && argv[1] && argv[2] &&
        (std::wstring_view(argv[1])==L"--allow-user" || std::wstring_view(argv[1])==L"--disallow-user")){
        const std::wstring sid(argv[2]);
        if(sid.size()>184U || !std::ranges::all_of(sid,[](wchar_t c){return c>0 && c<128;}))return 3;
        return devour::agent::changeWindowsAllowedUser(std::string(sid.begin(),sid.end()),std::wstring_view(argv[1])==L"--allow-user");
    }
    if (argc == 2 && argv != nullptr && argv[1] != nullptr &&
        std::wstring_view(argv[1]) == L"--provision-update-install-history") {
        if (!processHasElevatedAdminOrSystemToken()) return 3;
        // W1 deliberately has no real update pins. The current installer
        // cannot create authority using test fixtures or reset retained state.
        if (!devour::client::productionUpdateReleaseKeysConfigured()) return 0;
        const auto configuration = loadHelperConfiguration();
        if (!configuration) return 10;
        GUID machine{};
        if (FAILED(CoCreateGuid(&machine))) return 10;
        wchar_t formatted[39]{};
        if (StringFromGUID2(machine, formatted, 39) != 39) return 10;
        std::string rollout;
        for (int i = 1; i < 37; ++i) rollout.push_back(static_cast<char>(formatted[i]));
        std::ranges::transform(rollout, rollout.begin(), [](char c) { return c >= 'A' && c <= 'F' ? static_cast<char>(c + 32) : c; });
        const auto now = std::chrono::duration_cast<std::chrono::seconds>(std::chrono::system_clock::now().time_since_epoch()).count();
        if (now < 0) return 10;
        devour::agent::WindowsUpdateAuthorizationBackend backend(configuration->identityDirectory, true);
        const auto result = backend.provisionTrustedBaseline({rollout, static_cast<std::uint64_t>(now)});
        return result == devour::client::UpdateAuthorizationStoreError::None ? 0 : 10;
    }
    if (argc == 2 && argv != nullptr && argv[1] != nullptr &&
        (std::wstring_view(argv[1]) ==
             devour::agent::WindowsAmneziaWireGuardHelperArgument ||
         std::wstring_view(argv[1]) ==
             devour::agent::WindowsAmneziaWireGuardReserveHelperArgument)) {
        auto configuration = loadHelperConfiguration();
        if (!configuration.has_value()) {
            return 10;
        }
        const bool reserve = std::wstring_view(argv[1]) ==
            devour::agent::WindowsAmneziaWireGuardReserveHelperArgument;
        return devour::agent::runWindowsAmneziaWireGuardTunnelHelper(
            reserve ? configuration->identityDirectory / L"awg-reserve"
                    : configuration->identityDirectory,
            std::move(configuration->library),
            reserve ? devour::agent::WindowsAmneziaWireGuardReserveServiceName
                    : devour::agent::WindowsAmneziaWireGuardServiceName);
    }
    if (argc == 2 && argv != nullptr && argv[1] != nullptr &&
        std::wstring_view(argv[1]) == L"--remove-legacy-userspace-firewall") {
        if (!processHasElevatedAdminOrSystemToken()) return 10;
        if (!serviceIsStoppedOrAbsent(ServiceName) ||
            !serviceIsStoppedOrAbsent(devour::agent::WindowsAmneziaWireGuardServiceName) ||
            !serviceIsStoppedOrAbsent(devour::agent::WindowsAmneziaWireGuardReserveServiceName)) return 11;
        // Only the existing fixed OS ProgramData/sing-tun rule boundary.
        // No caller path, registry dependency, WFP/adapters/routes or service
        // mutation is accepted here. Failure remains optional to uninstall.
        return cleanupLegacyUserspaceFirewall() ? 0 : 12;
    }
    if (argc == 2 && argv != nullptr && argv[1] != nullptr &&
        std::wstring_view(argv[1]) == L"--remove-legacy-owned-wfp-policy") {
        return removeLegacyOwnedWfpPolicyFromCommandLine();
    }
    if (argc == 2 && argv != nullptr && argv[1] != nullptr &&
        std::wstring_view(argv[1]) == L"--remove-owned-network-policy") {
        return removeOwnedNetworkPolicyFromCommandLine();
    }
    if (argc == 2 && argv != nullptr && argv[1] != nullptr &&
        std::wstring_view(argv[1]) == RemoveOwnedWfpPolicyArgument) {
        return removeOwnedWfpPolicyFromCommandLine();
    }
    if (argc == 2 && argv != nullptr && argv[1] != nullptr &&
        std::wstring_view(argv[1]) == PrepareRollbackStateArgument) {
        return prepareRollbackStateFromCommandLine();
    }
    if (argc == 2 && argv != nullptr && argv[1] != nullptr &&
        std::wstring_view(argv[1]) == L"--prepare-internal-replacement-state") {
        // The installer is replacing version bytes within the existing client
        // intent. Full machine cleanup is required, but it is not owner Stop.
        return prepareRollbackStateFromCommandLine(true, false, {}, true,
            devour::agent::WindowsProtectionMaintenanceOrigin::InternalCleanup);
    }
    if (argc == 2 && argv != nullptr && argv[1] != nullptr &&
        std::wstring_view(argv[1]) == L"--prepare-maintenance-state") {
        return prepareRollbackStateFromCommandLine(true, false, {}, true);
    }
    if (argc == 2 && argv != nullptr && argv[1] != nullptr &&
        std::wstring_view(argv[1]) == PrepareProtectionUninstallArgument) {
        return prepareRollbackStateFromCommandLine(true);
    }
    if (argc == 2 && argv != nullptr && argv[1] != nullptr &&
        std::wstring_view(argv[1]) == L"--recover-owned-protection") {
        return prepareRollbackStateFromCommandLine(true, true);
    }
    if (argc != 1) {
        return 3;
    }
    SERVICE_TABLE_ENTRYW serviceTable[]{
        {
            const_cast<wchar_t*>(ServiceName),
            serviceMain,
        },
        {nullptr, nullptr},
    };
    if (!StartServiceCtrlDispatcherW(serviceTable)) {
        return GetLastError() == ERROR_FAILED_SERVICE_CONTROLLER_CONNECT ? 2
                                                                         : 1;
    }
    return 0;
}

#else

int main()
{
    return 77;
}

#endif
