#pragma once
#ifdef _WIN32
#include "agent/WindowsClientUserContract.h"
#include "agent/windows/WindowsIndividualUserAccount.h"
#include "agent/windows/WindowsProtectionStateFileIo.h"
#include <nlohmann/json.hpp>
#include <filesystem>
#include <functional>
#include <array>
#include <optional>
#include <string>

namespace devour::agent {
// Stable identifiers, also encoded in SCM service-specific exit codes. Append
// only: journals/installer receipts can outlive this executable.
enum class WindowsBootstrapReason : unsigned {
    None=0, PreparedDocument=1, Configuration=2, Policy=3,
    IndividualUser=4, Namespace=5, Pin=6, Identity=7, UserScopes=8,
    ProtectionState=9, OwnerScope=10, RuntimeInitialization=11,
    RuntimeRecovery=12, Pipe=13, Environment=14, ScopeReceipt=15
};
[[nodiscard]] const char* windowsBootstrapReasonCode(WindowsBootstrapReason) noexcept;
[[nodiscard]] unsigned windowsBootstrapServiceExit(WindowsBootstrapReason) noexcept;
struct WindowsPreparedBootstrap {
    nlohmann::json values;
    nlohmann::json pins;
    WindowsClientUserPolicy policy;
    std::filesystem::path root;
    std::filesystem::path sourceAgent;
    std::filesystem::path targetAgent;
    std::string previousAgentHash;
    bool preflightOnly{};
    nlohmann::json pendingOpenVpn;
};
// Publication readers use the default mode. RBPF1 is accepted only by the
// explicit read-only preflight command, never as resumable publication state.
[[nodiscard]] std::optional<WindowsPreparedBootstrap> decodeWindowsPreparedBootstrap(std::string_view,bool preflightMode=false) noexcept;
[[nodiscard]] std::optional<std::wstring> windowsPreparedBootstrapString(const WindowsPreparedBootstrap&,std::wstring_view) noexcept;
[[nodiscard]] std::optional<std::array<std::uint8_t,16>> windowsPreparedBootstrapOwnedGuid(const WindowsPreparedBootstrap&,std::wstring_view) noexcept;
struct WindowsOpenVpnPreflightTrust {
    std::filesystem::path runtimeDirectory;
    std::string installerSha256;
    std::uint64_t installerBytes{};
    nlohmann::json manifestExpected;
};
// Observation-only seam: no engine loading, DPAPI, SCM, WFP, token ACL grants,
// directory creation or registry writes. Production and fault tests share it.
struct WindowsBootstrapObservations {
    std::function<bool(const std::filesystem::path&)> privateDirectory;
    std::function<bool(const std::filesystem::path&,std::string_view)> pinnedFile;
    std::function<WindowsIndividualUserEvidence(std::string_view)> individual;
    std::function<std::optional<std::string>(const std::filesystem::path&)> protectedText;
    std::function<std::optional<std::uint64_t>(const std::filesystem::path&)> fileSize;
    std::function<bool(const std::filesystem::path&)> pendingPathSafe;
};
// Object and operation are fixed identifiers. The dedicated ACL field contains
// only the bounded failing filesystem path, SID, rights mask and fixed reason;
// no decrypted record, owner digest, profile or credential is copied.
struct WindowsBootstrapProtectionDiagnostic {
    const char* object{"identity/protection-v2"};
    const char* operation{"Load"};
    unsigned io_error{},store_error{},win32_error{};
    std::wstring aclDetail;
};
[[nodiscard]] WindowsBootstrapReason validateWindowsPreparedBootstrap(
    const WindowsPreparedBootstrap&,const WindowsBootstrapObservations&,const WindowsOpenVpnPreflightTrust* pendingTrust=nullptr) noexcept;
// permitUninstalledOwner is solely the native fresh-install path: the caller
// must first prove absent product registry/SCM and later prove clean native
// state. The reader exempts only authenticated state for explicit Uninstall
// cleanup, never a new owner or Connect. Ordinary preflight/runtime default false.
[[nodiscard]] WindowsBootstrapReason inspectWindowsPreparedBootstrap(const WindowsPreparedBootstrap&,bool permitPrivateIdentityRead=false,const WindowsOpenVpnPreflightTrust* pendingTrust=nullptr,WindowsBootstrapProtectionDiagnostic* diagnostic=nullptr,bool permitUninstalledOwner=false) noexcept;
[[nodiscard]] WindowsBootstrapReason inspectWindowsBootstrapProtectionReadOnly(const std::filesystem::path&,const WindowsClientUserPolicy&,WindowsBootstrapProtectionDiagnostic* diagnostic=nullptr,bool permitUninstalledOwner=false) noexcept;
// Test/observation seam: calls only readProtected; never calls the supplied
// writer lock or write API. Production supplies its native read-only snapshot.
[[nodiscard]] WindowsBootstrapReason inspectWindowsBootstrapProtectionSnapshotReadOnly(IWindowsProtectionStateFileIo&,const WindowsClientUserPolicy&,WindowsBootstrapProtectionDiagnostic* diagnostic=nullptr,bool permitUninstalledOwner=false) noexcept;
[[nodiscard]] bool inspectWindowsBootstrapNamespace(const std::filesystem::path& identity,
    std::wstring* aclRefusalDetail = nullptr) noexcept;
[[nodiscard]] std::optional<std::string> readWindowsProtectedBootstrapDocument(const std::filesystem::path&,
    std::wstring* aclRefusalDetail = nullptr) noexcept;
} // namespace devour::agent
#endif
