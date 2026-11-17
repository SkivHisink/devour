#pragma once

#include "agent/DiagnosticActor.h"
#include "agent/ProtectionState.h"

#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>
#include <functional>

namespace devour::agent {

inline constexpr std::string_view WindowsClientUserPolicyMagic = "RBUSER1";
inline constexpr std::size_t MaximumWindowsClientUserAllowedSids = 32U;
inline constexpr std::size_t MaximumWindowsClientUserKnownSids = 256U;
inline constexpr std::size_t MaximumWindowsClientUserPolicyBytes = 64U * 1024U;

struct WindowsClientUserPolicy {
    std::vector<std::string> allowedSids;
    std::vector<std::string> knownSids;
    std::string legacySid;
    std::uint64_t epoch{0U};
};

struct WindowsActiveUserProjection {
    std::vector<std::string> activeSids;
    std::vector<std::string> excludedScopeDigests;
};
// A volatile per-SID projection: canonical policy, known scopes and floors are
// retained even when the account is disabled/deleted. No authority is added.
[[nodiscard]] WindowsActiveUserProjection projectWindowsActiveUsers(
    const WindowsClientUserPolicy&, const std::function<bool(std::string_view)>& enabledLocalUser);

enum class WindowsUserCommand : std::uint8_t {
    ScopeIdentity = 1,
    ScopeStage = 2,
    ScopeCache = 3,
    Connect = 4,
    ReadNetwork = 5,
    MutateNetwork = 6,
    Reattach = 7,
    PrepareUpdate = 8,
};

enum class LocalAgentCommand;
enum class LocalAgentError;
struct LocalAgentWireRequest;
class SplitTunnelPolicyStore;
// Called inside the admitted connection callback while the coordinator lease
// is held. No cached or separately submitted policy is connection authority.
[[nodiscard]] LocalAgentError bindWindowsConnectionSplitPolicy(
    const LocalAgentWireRequest&, const AuthenticatedDiagnosticActor&, SplitTunnelPolicyStore*) noexcept;
// One explicit mapping is shared by native admission and its contract tests.
// Unknown operations retain mutation admission; observing a clean idle machine
// must never acquire an owner or change its protection state.
[[nodiscard]] WindowsUserCommand windowsUserCommandForAgentCommand(
    LocalAgentCommand command) noexcept;

// Open-only choice by the currently enrolled owner. Pending native/reattach
// work cannot take this escape path away; it grants no Connect authority.
[[nodiscard]] bool canWindowsUserDisableBlocking(const WindowsClientUserPolicy&,
    std::string_view canonicalSid, const AuthenticatedDiagnosticActor&,
    const protection::JournalRecord&, const protection::Generation&) noexcept;

enum class WindowsUserAdmission : std::uint8_t {
    Allowed = 1,
    MachineBusy = 2,
    Unauthorized = 3,
    StaleGeneration = 4,
    CleanupRequired = 5,
};

[[nodiscard]] bool isCanonicalWindowsUserSid(std::string_view sid) noexcept;

[[nodiscard]] std::optional<std::vector<std::string>> decodeWindowsUserSidMultiSz(
    std::span<const char16_t> multiSz) noexcept;

[[nodiscard]] std::vector<char16_t> encodeWindowsUserSidMultiSz(
    std::span<const std::string> canonicalSids);

[[nodiscard]] bool validWindowsClientUserPolicy(const WindowsClientUserPolicy& policy) noexcept;

[[nodiscard]] std::vector<std::uint8_t> encodeWindowsClientUserPolicy(
    const WindowsClientUserPolicy& policy);

[[nodiscard]] std::optional<WindowsClientUserPolicy> decodeWindowsClientUserPolicy(
    std::span<const std::uint8_t> bytes) noexcept;

[[nodiscard]] std::string windowsUserScopeDigest(std::string_view canonicalSid);

[[nodiscard]] std::array<std::uint8_t, 32U> windowsUserPrincipalDigest(
    std::string_view canonicalSid);

[[nodiscard]] bool windowsUserActorAdmitted(
    const WindowsClientUserPolicy& policy,
    std::string_view canonicalSid,
    const AuthenticatedDiagnosticActor& actor,
    bool nativeLocalUserVerified) noexcept;

[[nodiscard]] bool canWindowsUserIdleHandoff(
    const protection::JournalRecord& record,
    bool nativeCleanOpen,
    bool allMachineDebtsClean) noexcept;

// Called only for a positively absent initial store, or for an authenticated
// completed administrative cleanup. Both produce the existing release-receipt
// handoff shape while advancing (never lowering) the durable generation floor.
[[nodiscard]] std::optional<protection::JournalRecord> initializeWindowsUserIdleHandoff(
    const protection::JournalRecord&, bool nativeCleanOpen, bool allMachineDebtsClean) noexcept;
[[nodiscard]] std::optional<protection::JournalRecord> normalizeWindowsUserMaintenanceHandoff(
    const protection::JournalRecord&, bool nativeCleanOpen, bool allMachineDebtsClean) noexcept;
// Same-principal admission only; callers must separately prove the held actor
// belongs to that SID and current policy epoch. This never hands off to B.
// Settled NoBlocking retained requests may be IdleOpen while selectors remain
// owned; they preserve request authority rather than requiring an idle release.
// A positively clean canonical no-request state permits this same SID to keep
// any saved preference, including Strict; different-SID handoff is separate.
[[nodiscard]] bool canWindowsUserSamePrincipalRelogon(
    const protection::JournalRecord&, bool nativeCleanOpen, bool allMachineDebtsClean) noexcept;

[[nodiscard]] WindowsUserAdmission admitWindowsUserCommand(
    const WindowsClientUserPolicy& policy,
    std::string_view canonicalSid,
    const AuthenticatedDiagnosticActor& actor,
    const protection::JournalRecord& record,
    WindowsUserCommand command,
    std::uint64_t capturedGeneration,
    bool nativeCleanOpen,
    bool allMachineDebtsClean) noexcept;

[[nodiscard]] bool canWindowsUsersDowngrade(
    const WindowsClientUserPolicy& policy,
    std::string_view explicitKnownSelectedSid,
    bool allScopesSane,
    bool machineClean,
    bool strictPauseNormalized) noexcept;
[[nodiscard]] std::optional<protection::JournalRecord> normalizeWindowsUserRollbackOwner(
    const protection::JournalRecord&, bool nativeCleanOpen, bool allMachineDebtsClean) noexcept;

} // namespace devour::agent
