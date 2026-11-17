#include "agent/LocalAgentContract.h"
#include "agent/LocalAgentWire.h"
#include "agent/ProtectionJournalCodec.h"
#include "agent/WindowsClientUserContract.h"
#include "agent/WindowsUserReattachReceipt.h"
#include "agent/windows/WindowsBootstrapFailureCleanup.h"
#include "agent/windows/WindowsBootstrapProtectionRelease.h"
#include "agent/windows/WindowsProtectionCoordinator.h"
#include "agent/windows/WindowsProtectionLifecycleGate.h"
#include "agent/windows/WindowsWireGuardWfpLeakGuard.h"

#include <algorithm>
#include <array>
#include <chrono>
#include <condition_variable>
#include <future>
#include <mutex>
#include <string_view>
#include <cstdint>
#include <cstdlib>
#include <functional>
#include <iostream>
#include <memory>
#include <map>
#include <optional>
#include <random>
#include <sstream>
#include <stdexcept>
#include <string>
#include <vector>

// This executable never instantiates a Windows native API. The coordinator,
// journal codec/store and WFP policy builder/guard are production code; only
// file bytes, trusted time, engine acceptance and the final BFE transaction are
// inert seams. The oracle below is deliberately expressed in user events and
// observed filter actions, rather than duplicating the protection reducer.
namespace devour::agent {
class DiagnosticActorTestFixture final {
public:
    static AuthenticatedDiagnosticActor owner(const std::shared_ptr<const IDiagnosticActorLifetime>& life,
        const std::uint64_t epoch = 9U)
    {
        AuthenticatedDiagnosticActor::OwnerKey process{}, principal{}, logon{};
        process.fill(static_cast<std::uint8_t>(22U + epoch));
        principal = windowsUserPrincipalDigest("S-1-5-21-111-222-333-1001");
        logon.fill(static_cast<std::uint8_t>(42U + epoch));
        return AuthenticatedDiagnosticActor(process, epoch, life, principal, logon);
    }
};
}

namespace {
using namespace devour::agent;
using namespace devour::agent::protection;
using namespace std::chrono_literals;

enum class Event : std::uint8_t {
    Start, FailedStart, Reconnect, LostReconnectReply, FailedReconnect,
    Ready, Offline, Second, Deadline, Stop, Normal, Strict, NoBlocking,
    Split, Restart, RestartReadFault, ReadFault, WriteFault, TombstoneFault,
    RetirementFault, Foreign, StopUnreadableBootstrapCrash, PendingStart, ReadbackFault,
    ReadRecordFault, WriteRecordFault, WriteCompletedFloorFault,
    ToggleUnmanagedEngine, AutomaticDisconnect, LegacyRelease, LateConnect, UntrustedClock,
    WriteFaultWithClockLoss, RestoreDependencies,
    OwnerStopReadFault, OwnerStopFloorReadFault, BootstrapFailure, NearDeadline,
    Maintenance, Upgrade, Downgrade, Relogon, ReceiptPressure,
    AuthorityRead1, AuthorityRead2, AuthorityRead3, AuthorityRead4,
    AuthorityRead5, AuthorityRead6, AuthorityRead7, AuthorityRead8,
    AuthorityRead9, AuthorityRead10, AuthorityRead11, AuthorityRead12,
    AuthorityOutage,
    ReattachReadOutage,
    LegacyMaintenance,
    NativeNotification,
    ReconcileTick,
};

constexpr std::array Names{"Start", "FailedStart", "Reconnect39", "LostReply39", "Failed39",
    "Ready", "Offline", "+1s", "+46s", "Stop", "Normal", "Strict", "NoBlocking", "Split",
    "CrashRestart", "CrashRestartReadFault", "NextJournalReadFault", "NextJournalWriteFault",
    "NextTombstoneFault", "NextRetirementFault", "ForeignVpnToggle", "StopUnreadableBootstrapCrash", "PendingStart", "NextNativeReadbackFault",
    "NextRecordReadFault", "NextRecordWriteFault", "NextCompletedFloorWriteFault",
    "ToggleUnmanagedEngine", "AutomaticDisconnect", "LegacyRelease", "LateConnectNoHandshake", "UntrustedClock",
    "RecordWriteFaultWithClockLoss", "RestoreDependencies",
    "NextOwnerStopReadError", "NextOwnerStopFloorReadError", "CrashBootstrapFailure", "+44s",
    "Maintenance", "Upgrade", "Downgrade", "SameSidRelogon", "ReceiptPressure",
    "AuthorityReadError1", "AuthorityReadError2", "AuthorityReadError3", "AuthorityReadError4",
    "AuthorityReadError5", "AuthorityReadError6", "AuthorityReadError7", "AuthorityReadError8",
    "AuthorityReadError9", "AuthorityReadError10", "AuthorityReadError11", "AuthorityReadError12", "AuthorityReadOutage",
    "UserReattachAuthorityReadOutage", "PreHCompletedMaintenance", "NativePolicyNotification", "ReconcileTick"};
// Preserve the original random corpus; the additional engine/legacy-lane
// events have dedicated causal traces instead of silently replacing it.
constexpr std::size_t RandomAlphabetSize = 27U;
constexpr std::array ExhaustiveEvents{Event::Start, Event::FailedStart, Event::Reconnect,
    Event::LostReconnectReply, Event::Deadline, Event::Stop, Event::Normal, Event::Strict,
    Event::NoBlocking, Event::Split, Event::Restart, Event::RestartReadFault,
    Event::ReadFault, Event::WriteFault, Event::TombstoneFault, Event::RetirementFault};
constexpr std::array<std::uint32_t, 4> Seeds{0x04670001U, 0x04670017U, 0x0467c0deU, 0x0467ffffU};
constexpr std::array<std::uint32_t, 4> HSeeds{0x04680001U, 0x04680017U, 0x0468c0deU, 0x0468ffffU};
constexpr std::array HEvents{Event::OwnerStopReadFault, Event::OwnerStopFloorReadFault,
    Event::BootstrapFailure, Event::NearDeadline, Event::UntrustedClock, Event::Maintenance,
    Event::Upgrade, Event::Downgrade, Event::Relogon, Event::ReceiptPressure, Event::AuthorityOutage,
    Event::ReattachReadOutage, Event::LegacyMaintenance, Event::NativeNotification};

struct Oracle {
    ProtectionMode mode{ProtectionMode::Normal};
    ProtectionMode nativeModeAttempt{ProtectionMode::NoBlocking};
    bool requested{false}, online{false}, stopped{false}, foreign{false};
    bool durableReconnectPending{false};
    unsigned ambiguousModeChoices{0U};
    bool unmanaged{false};
    bool clockTrusted{true};
    bool reattachAuthorityUnavailable{false};
    unsigned policy{0U}, activePolicy{0U}, requestedPolicy{0U}; // desired, installed and accepted request scopes
    std::optional<std::uint64_t> normalDeadline;
    std::uint64_t elapsed{10'000U};
    bool duringOperation{false}, permitRelease{false}, admitting{false};
    bool strictHold{false};
    bool dynamicCrashGap{false};
    bool freshProcessAuthorityUnknown{false};
    std::string nativeViolation;
    std::uint64_t mutationChecks{0U};
    std::uint64_t reattachReadErrors{0U};
};

class MemoryIo final : public IWindowsProtectionStateFileIo {
public:
    WindowsProtectionStateFileIoError lock() override { return WindowsProtectionStateFileIoError::None; }
    WindowsProtectionStateFileRead readProtected(WindowsProtectionStateFile file, std::size_t maximum) override
    {
        if (authorityReadFails(index(file))) return {.error = WindowsProtectionStateFileIoError::Unavailable};
        return read(file, maximum);
    }
    bool authorityReadFails(const std::size_t kind)
    {
        ++readCalls;
        const bool ordinalFault = authorityReadFaultAt && readCalls == *authorityReadFaultAt;
        if (ordinalFault) {
            authorityReadFaultAt.reset();
            if (authorityReadOrdinalHits.size() < authorityReadOffset) authorityReadOrdinalHits.resize(authorityReadOffset);
            ++authorityReadOrdinalHits[authorityReadOffset - 1U];
            ++authorityOrdinalFaults;
            authorityOrdinalFaultStage = readStage;
        }
        const bool matching = journalReadFaults != 0U && (!journalReadFaultTarget || *journalReadFaultTarget == kind);
        const bool skipped = matching && journalReadSkips != 0U;
        if (skipped) --journalReadSkips;
        if (ordinalFault || journalReadsUnavailable || (matching && !skipped)) {
            if (kind < files.size()) successfulAuthorityReads = 0U;
            if (matching && !skipped) --journalReadFaults;
            ++readFaultHits[kind];
            ++readFaultSites[readStage + ":" + std::to_string(kind)];
            return true;
        }
        return false;
    }
    WindowsProtectionStateFileIoError writeAtomicProtected(WindowsProtectionStateFile file,
        std::span<const std::uint8_t> bytes) override
    {
        if (onNextJournalWrite) {
            auto callback = std::move(onNextJournalWrite);
            onNextJournalWrite = {};
            callback();
        }
        const unsigned phase = file == WindowsProtectionStateFile::Record ? 1U : bytes.size() > 8U && bytes[8U] == 1U ? 0U : 2U;
        if (journalWriteFaults != 0U && (!journalWriteFaultTarget || *journalWriteFaultTarget == phase)) {
            --journalWriteFaults;
            ++writeFaultHits[phase];
            return WindowsProtectionStateFileIoError::StorageFailure;
        }
        files[index(file)] = std::vector<std::uint8_t>(bytes.begin(), bytes.end());
        if (onJournalRecordPublished) {
            // Prepared Floor is itself recoverable authenticated authority.
            // Observe every actual publication through the real store on an
            // independent byte copy; do not wait for a later Record write.
            MemoryIo image;
            image.files = files;
            WindowsProtectionStateStore independent(image);
            const auto published = independent.load();
            if (published.loaded() && onJournalRecordPublished(*published.record)) onJournalRecordPublished = {};
        }
        if (onDurablePublication) onDurablePublication();
        return WindowsProtectionStateFileIoError::None;
    }
    WindowsProtectionStateFileRead readOwnerStopProtected(std::size_t maximum) override
    { return readProtected(WindowsProtectionStateFile::OwnerStop, maximum); }
    WindowsProtectionStateFileIoError writeOwnerStopProtected(std::span<const std::uint8_t> bytes) override
    {
        // Retire is an authenticated publication, not deletion. Retiring an
        // existing marker and publishing a new marker have distinct faults.
        const bool retiring = bytes.size() == 9U && bytes.back() == 0U;
        if (!retiring && negativePublicationGate) {
            if (onNegativePublicationInFlight) onNegativePublicationInFlight(bytes);
            negativePublicationInFlight.store(true, std::memory_order_release);
            const auto outcome = negativePublicationGate();
            negativePublicationInFlight.store(false, std::memory_order_release);
            if (outcome != WindowsProtectionStateFileIoError::None) {
                ++activeStopWriteFailures;
                if (onNegativePublicationFailure) onNegativePublicationFailure(bytes);
                return outcome;
            }
        }
        if ((!retiring && tombstoneWriteFaults != 0U) || (retiring && retirementWriteFaults != 0U)) {
            if (!retiring) { --tombstoneWriteFaults; ++activeStopWriteFailures; }
            else { --retirementWriteFaults; ++retirementWriteFailures; }
            if (!retiring && onNegativePublicationFailure) onNegativePublicationFailure(bytes);
            return WindowsProtectionStateFileIoError::StorageFailure;
        }
        files[index(WindowsProtectionStateFile::OwnerStop)] = std::vector<std::uint8_t>(bytes.begin(), bytes.end());
        if (!retiring) ++activeStopWrites;
        if (onDurablePublication) onDurablePublication();
        return WindowsProtectionStateFileIoError::None;
    }
    static std::size_t index(WindowsProtectionStateFile file) { return static_cast<std::size_t>(file) - 1U; }
    std::array<std::optional<std::vector<std::uint8_t>>, 3U> files;
    // This root is independent of the owner journal, as in the runtime's
    // user-reattach-v1 store; both receipt leaves survive service restarts.
    bool reattachRootExists{false};
    std::array<std::optional<std::vector<std::uint8_t>>, 2U> reattachFiles;
    std::uint64_t reattachWriteFaultHits{0U};
    unsigned journalReadFaults{0U}, journalWriteFaults{0U}, tombstoneWriteFaults{0U}, retirementWriteFaults{0U};
    bool journalReadsUnavailable{false};
    unsigned journalReadSkips{0U};
    std::uint64_t readCalls{0U};
    unsigned successfulAuthorityReads{0U};
    std::optional<std::uint64_t> authorityReadFaultAt;
    unsigned authorityReadOffset{1U};
    std::vector<std::uint64_t> authorityReadOrdinalHits = std::vector<std::uint64_t>(12U, 0U);
    std::uint64_t authorityOrdinalFaults{0U};
    std::string authorityOrdinalFaultStage;
    std::string readStage{"initial"};
    std::map<std::string, std::uint64_t> readFaultSites;
    std::uint64_t activeStopWrites{0U}, activeStopWriteFailures{0U};
    std::uint64_t retirementWriteFailures{0U};
    std::array<std::uint64_t, 5U> readFaultHits{};
    std::array<std::uint64_t, 3U> writeFaultHits{};
    std::uint64_t writeClockFaultHits{0U};
    std::function<void()> onNextJournalWrite;
    std::function<void()> onDurablePublication;
    std::function<void(std::span<const std::uint8_t>)> onNegativePublicationFailure;
    std::function<void(std::span<const std::uint8_t>)> onNegativePublicationInFlight;
    std::function<WindowsProtectionStateFileIoError()> negativePublicationGate;
    std::atomic<bool> negativePublicationInFlight{false};
    std::function<bool(const JournalRecord&)> onJournalRecordPublished;
    std::optional<std::size_t> journalReadFaultTarget;
    std::optional<unsigned> journalWriteFaultTarget;
private:
    WindowsProtectionStateFileRead read(WindowsProtectionStateFile file, std::size_t maximum)
    {
        const auto& bytes = files[index(file)];
        if (bytes && bytes->size() > maximum) {
            successfulAuthorityReads = 0U;
            return {.error = WindowsProtectionStateFileIoError::Oversize};
        }
        successfulAuthorityReads |= 1U << index(file);
        if (!bytes) return {.error = WindowsProtectionStateFileIoError::NotFound};
        return {.bytes = *bytes};
    }
};

class ReattachIo final : public IWindowsUpdateAuthorizationFileIo {
public:
    explicit ReattachIo(MemoryIo& storage) : storage_(storage) {}
    WindowsUpdateAuthorizationFileIoError lock() override { return WindowsUpdateAuthorizationFileIoError::None; }
    WindowsUpdateAuthorizationFileRead readProtected(WindowsUpdateAuthorizationFile file, std::size_t maximum) override
    {
        const auto index = static_cast<std::size_t>(file) - 1U;
        if (index >= storage_.reattachFiles.size()) return {.error = WindowsUpdateAuthorizationFileIoError::Unavailable};
        if (storage_.authorityReadFails(3U + index)) return {.error = WindowsUpdateAuthorizationFileIoError::Unavailable};
        const auto& bytes = storage_.reattachFiles[index];
        if (!bytes) return {.error = WindowsUpdateAuthorizationFileIoError::NotFound};
        if (bytes->size() > maximum) return {.error = WindowsUpdateAuthorizationFileIoError::Oversize};
        return {.bytes = *bytes};
    }
    WindowsUpdateAuthorizationFileIoError writeAtomicProtected(WindowsUpdateAuthorizationFile file,
        std::span<const std::uint8_t> bytes) override
    {
        const auto index = static_cast<std::size_t>(file) - 1U;
        if (index >= storage_.reattachFiles.size()) return WindowsUpdateAuthorizationFileIoError::StorageFailure;
        // The generic next-publication fault targets the first durable
        // authority write: a main journal starts with PreparedFloor, while
        // this real receipt store starts with its Intent Record.
        if (storage_.journalWriteFaults != 0U &&
            (!storage_.journalWriteFaultTarget || *storage_.journalWriteFaultTarget == 0U)) {
            --storage_.journalWriteFaults; ++storage_.reattachWriteFaultHits;
            return WindowsUpdateAuthorizationFileIoError::StorageFailure;
        }
        storage_.reattachFiles[index] = std::vector<std::uint8_t>(bytes.begin(), bytes.end());
        return WindowsUpdateAuthorizationFileIoError::None;
    }
private:
    MemoryIo& storage_;
};

class NativePolicy final : public IWindowsWfpNativeApi {
public:
    explicit NativePolicy(Oracle& oracle) : oracle_(oracle) {}
    std::optional<std::vector<std::uint8_t>> applicationIdForExecutable(std::string_view path) noexcept override
    { return std::vector<std::uint8_t>(path.begin(), path.end()); }
    bool reconcileAtomically(const WindowsWfpGuardDesiredState& desired, bool createIfAbsent = true) noexcept override
    { return reconcile(desired, createIfAbsent, false); }
    bool reconcileAuthorizedSelectorPolicyAtomically(const WindowsWfpGuardDesiredState& desired,
        bool createIfAbsent = true) noexcept override
    { return reconcile(desired, createIfAbsent, true); }
    bool reconcile(const WindowsWfpGuardDesiredState& desired, bool createIfAbsent, bool selectorAuthorized) noexcept
    {
        if (blockingInterrupted) { (void)removeOwnedBlocksForOwnerRelease(); return false; }
        const bool retainedSelector = inversePolicyPresent().value_or(true);
        if (!desired.inverseMode && retainedSelector && !selectorAuthorized) return false;
        const bool targetPersistent = desired.inverseMode || requestedPersistent;
        // The production transaction cannot create owned provider/policy on a
        // cleanup-only call. Absence remains absence, rather than a fake arm.
        if (!state && !createIfAbsent) return desired.filters.empty() && desired.tunnels.empty();
        const auto candidate = effective(desired);
        if (!candidate) return false; // Failed atomic transaction preserves its preimage.
        state = candidate; lastDesired = desired;
        persistent = targetPersistent;
        installedPersistent = persistent;
        // This is the actual native publication boundary, before readback.
        // Cached scoped configuration alone never installs Q. Once this exact
        // current-scope projection committed, a later read error cannot erase
        // its selected-traffic obligation from the independent oracle.
        const auto scopeApplications = oracle_.policy == 2U ? SplitTunnelMode::Include
            : oracle_.policy == 3U ? SplitTunnelMode::Exclude : SplitTunnelMode::Off;
        const std::string scopeExecutable{"C:\\ModelOnly\\Selected.exe"};
        const std::vector<std::vector<std::uint8_t>> scopeApplicationIds = scopeApplications == SplitTunnelMode::Off
            ? std::vector<std::vector<std::uint8_t>>{}
            : std::vector<std::vector<std::uint8_t>>{{scopeExecutable.begin(), scopeExecutable.end()}};
        WireGuardIpAddress scopeAddress; scopeAddress.family = WireGuardAddressFamily::Ipv4;
        scopeAddress.bytes[0] = 203U; scopeAddress.bytes[2] = 113U; scopeAddress.bytes[3] = 7U;
        const std::vector<WireGuardIpPrefix> scopePrefixes = oracle_.policy == 1U
            ? std::vector<WireGuardIpPrefix>{{scopeAddress, 32U}} : std::vector<WireGuardIpPrefix>{};
        if (desired.inverseMode == (oracle_.policy != 0U) && desired.inversePrefixes == scopePrefixes &&
            desired.applicationsMode == scopeApplications && desired.applications == scopeApplicationIds) {
            oracle_.activePolicy = oracle_.policy;
            // Typed selector admission commits before its readback. Exact Off
            // retires the old selected obligation even if that readback fails;
            // a refused/cache-only setter cannot retire it.
            if (selectorAuthorized && oracle_.requested && (oracle_.policy != 0U ||
                    std::ranges::none_of(candidate->filters, [](const auto& row) {
                        return !detail::windowsWfpOwnedBlockSweepIncludesRole(row.role, false);
                    })))
                oracle_.requestedPolicy = oracle_.policy;
        }
        verifyMutation("reconcile"); return true;
    }
    bool observeExactly(const WindowsWfpGuardDesiredState& desired) noexcept override
    {
        if (readbackFaults != 0U) { --readbackFaults; ++readbackFaultHits; return false; }
        return state == effective(desired);
    }
    WindowsWfpPolicyObservation observeExactlyState(const WindowsWfpGuardDesiredState& desired) noexcept override
    {
        if (readbackFaults != 0U) { --readbackFaults; ++readbackFaultHits; return WindowsWfpPolicyObservation::Unavailable; }
        return state == effective(desired) ? WindowsWfpPolicyObservation::Matches : WindowsWfpPolicyObservation::Mismatch;
    }
    bool disableGlobally() noexcept override { return removeOwnedPolicy(); }
    bool removeOwnedPolicy() noexcept override { state.reset(); lastDesired.reset(); verifyMutation("fullPolicy"); return true; }
    bool removeOwnedBlocksForOwnerRelease() noexcept override
    { return removeBlocksInScope(true, false, false); }
    bool removeOwnedBlocks() noexcept override
    { return removeBlocksInScope(true, true, true); }
    bool removeOwnedGlobalBlocks() noexcept override
    { return removeBlocksInScope(false, true, true); }
    bool observeOwnedBlocksAbsent() noexcept override { return !anyBlock(); }
    bool observeOwnedGlobalBlocksAbsent() noexcept override
    { return !state || std::ranges::none_of(state->filters, [](const auto& row) { return row.action == WindowsWfpGuardAction::Block &&
        detail::windowsWfpOwnedBlockSweepIncludesRole(row.role, false); }); }
    std::optional<bool> inversePolicyPresent() noexcept override
    { return state && std::ranges::any_of(state->filters, [](const auto& row) {
        return !detail::windowsWfpOwnedBlockSweepIncludesRole(row.role, false); }); }
    WindowsWfpProtectionObservation observeProtectionPolicy() noexcept override
    { return !state ? WindowsWfpProtectionObservation::Absent : globalBlock()
        ? WindowsWfpProtectionObservation::Protected : WindowsWfpProtectionObservation::OwnedOpen; }
    WindowsWfpOwnedBlockObservation observeOwnedBlockDebt() noexcept override
    { return anyBlock() ? WindowsWfpOwnedBlockObservation::Present : WindowsWfpOwnedBlockObservation::Absent; }
    void interruptBlockingOpenOnly() noexcept override { blockingInterrupted = true; }
    void deferBootstrapAuthorityReconciliation(bool value) noexcept override { authorityDeferred = value; }
    void notifyPolicyChanged() noexcept
    {
        ++notifications;
        if (authorityDeferred) { ++notificationsDeferred; return; }
        if (lastDesired) { const auto desired = *lastDesired; (void)reconcileAtomically(desired); }
    }
    bool resetBlockingInterruptionAfterCleanup() noexcept override
    { if (anyBlock()) return false; blockingInterrupted = false; return true; }
    bool setProtectionPersistence(bool value) noexcept override
    {
        requestedPersistent = value;
        if (!lastDesired) { persistent = value; return true; }
        const auto desired = *lastDesired;
        return reconcileAtomically(desired);
    }
    bool crashProcess() noexcept
    {
        const bool lostDynamicBlock = !installedPersistent && anyBlock();
        // Dynamic BFE sessions close with the crashed process. Inverse
        // projection forces persistent lifetime regardless of mode preference.
        if (!installedPersistent) state.reset();
        lastDesired.reset(); blockingInterrupted = false; persistent = requestedPersistent = false; authorityDeferred = false;
        if (!state) installedPersistent = false;
        return lostDynamicBlock;
    }
    std::optional<std::vector<WireGuardIpPrefix>> retainedLanRoutes() noexcept override
    { return std::vector<WireGuardIpPrefix>{}; }
    bool releaseLanPolicy() noexcept override { return true; }
    bool anyBlock() const noexcept
    { return state && std::ranges::any_of(state->filters, [](const auto& row) { return row.action == WindowsWfpGuardAction::Block; }); }
    bool globalBlock() const noexcept
    { return state && std::ranges::any_of(state->filters, [](const auto& row) { return row.action == WindowsWfpGuardAction::Block &&
        windowsWfpGuardRoleScope(row.role) == WindowsWfpGuardFilterScope::Global; }); }
    bool selectiveBlock() const noexcept
    { return state && std::ranges::any_of(state->filters, [](const auto& row) { return row.action == WindowsWfpGuardAction::Block &&
        windowsWfpGuardRoleScope(row.role) != WindowsWfpGuardFilterScope::Global; }); }
    std::optional<WindowsWfpGuardDesiredState> state;
    std::optional<WindowsWfpGuardDesiredState> lastDesired;
    bool persistent{false}, requestedPersistent{false}, installedPersistent{false}, blockingInterrupted{false};
    bool authorityDeferred{false};
    std::uint64_t notifications{0U}, notificationsDeferred{0U};
    unsigned readbackFaults{0U};
    std::uint64_t readbackFaultHits{0U};
private:
    bool removeBlocksInScope(const bool includeRetainedSplit, const bool removeStalePermits,
        const bool closeProcessProjection) noexcept
    {
        std::vector<WindowsWfpGuardFilter> livePermits;
        if (state && lastDesired) for (const auto& expected : lastDesired->filters) {
            if (expected.action != WindowsWfpGuardAction::Permit) continue;
            for (const auto& actual : state->filters)
                if (windowsWfpGuardFilterForLifetime(expected, persistent) ==
                        windowsWfpGuardFilterForLifetime(actual, installedPersistent))
                    livePermits.push_back(actual);
        }
        // Ordinary full/global cleanup closes this process's dynamic session;
        // the independent owner lane removes BLOCKs without altering caches.
        if (closeProcessProjection && !installedPersistent) state.reset();
        if (state) {
            std::erase_if(state->filters, [&](const auto& row) {
                if (!detail::windowsWfpOwnedBlockSweepIncludesRole(row.role, includeRetainedSplit)) return false;
                return row.action == WindowsWfpGuardAction::Block ||
                    (removeStalePermits && row.action == WindowsWfpGuardAction::Permit &&
                        std::ranges::find(livePermits, row) == livePermits.end());
            });
            state->globalGuardEnabled = false;
            if (state->filters.empty()) state.reset();
        }
        if (closeProcessProjection) {
            lastDesired.reset();
            persistent = requestedPersistent = false;
        }
        if (!state) installedPersistent = false;
        verifyMutation(includeRetainedSplit ? (removeStalePermits ? "fullBlocks" : "independentOwnerBlocks") : "globalBlocks");
        return true;
    }
    std::optional<WindowsWfpGuardDesiredState> effective(const WindowsWfpGuardDesiredState& desired) const
    {
        const auto retained = state ? state->retainedLanRoutes : std::vector<WireGuardIpPrefix>{};
        if (!retained.empty() && !desired.retainedLanRoutes.empty() && retained != desired.retainedLanRoutes) return std::nullopt;
        return makeWindowsWfpGuardDesiredState(desired.tunnels, retained.empty() ? desired.retainedLanRoutes : retained,
            !desired.inverseMode && (desired.globalGuardEnabled || globalBlock()), desired.inverseMode,
            desired.inversePrefixes, desired.applicationsMode, desired.applications);
    }
    void verifyMutation(const char* operation) noexcept
    {
        ++oracle_.mutationChecks;
        if (!oracle_.nativeViolation.empty()) return;
        if (oracle_.stopped && !oracle_.admitting && anyBlock()) oracle_.nativeViolation = "I1_native_mutation_rearmed_after_Stop";
        else if (oracle_.requested && !oracle_.online && oracle_.activePolicy != 0U && !oracle_.permitRelease && !anyBlock())
            oracle_.nativeViolation = "I2_native_mutation_exposed_selected_traffic";
        else if (oracle_.mode == ProtectionMode::NoBlocking && globalBlock())
            oracle_.nativeViolation = "I2_native_mutation_NoBlocking_installed_global_BLOCK";
        else if (oracle_.mode == ProtectionMode::NoBlocking && !oracle_.requested && anyBlock())
            oracle_.nativeViolation = "I2_native_mutation_NoBlocking_without_request_installed_BLOCK";
        else if (oracle_.mode == ProtectionMode::Strict && oracle_.strictHold && oracle_.requested &&
            !oracle_.online && !oracle_.admitting && !oracle_.permitRelease && !anyBlock())
            oracle_.nativeViolation = "I3_native_mutation_released_Strict_without_Stop";
        if (!oracle_.nativeViolation.empty()) oracle_.nativeViolation += std::string(" publisher=") + operation +
            " activePolicyAtPublication=" + std::to_string(oracle_.activePolicy) +
            " desiredPolicyAtPublication=" + std::to_string(oracle_.policy);
    }
    Oracle& oracle_;
};

class Native final : public IWindowsProtectionCoordinatorNative {
public:
    Native(Oracle& oracle, const std::shared_ptr<NativePolicy>& policy, MemoryIo& storage) : model(oracle), api(policy),
        guard(std::make_shared<WindowsWireGuardWfpLeakGuard>(policy)), storage_(storage), reattachIo_(storage) {}
    ProtectionError configureProtectionMode(ProtectionMode mode) override
    {
        model.nativeModeAttempt = mode;
        const bool terminalOpenActuator = mode == ProtectionMode::NoBlocking &&
            (model.permitRelease || model.stopped ||
                (model.ambiguousModeChoices & (1U << static_cast<unsigned>(ProtectionMode::NoBlocking))) == 0U);
        if (model.ambiguousModeChoices != 0U && !terminalOpenActuator) {
            if ((model.ambiguousModeChoices & (1U << static_cast<unsigned>(mode))) == 0U) {
                model.nativeViolation = "model_unissued_native_mode_after_failed_preference";
                return ProtectionError::RecoveryRequired;
            }
            model.mode = mode;
        }
        // Same ordering as WindowsProtectionRuntime::configureProtectionMode.
        // This model's selection explicitly has no direct LAN endpoint.
        if (mode == ProtectionMode::Strict && !guard->setProtectionPersistence(true)) return ProtectionError::RecoveryRequired;
        (void)guard->setDirectLanChoice(std::nullopt);
        if (!guard->setBlockingEnabled(mode != ProtectionMode::NoBlocking)) return ProtectionError::RecoveryRequired;
        configuredMode = mode;
        return guard->setProtectionPersistence(mode == ProtectionMode::Strict) ? ProtectionError::None : ProtectionError::RecoveryRequired;
    }
    ProtectionError beginConnectionProtection() override
    {
        const bool independentlyAdmitted = hasIssuedStartAdmission && hasIssuedStartAdmission();
        if (model.stopped && !independentlyAdmitted) {
            model.nativeViolation = "I1_native_begin_without_fresh_durable_Start";
            return ProtectionError::RecoveryRequired;
        }
        model.admitting = true;
        model.stopped = false;
        if (hasExplicitStartIntent && hasExplicitStartIntent()) model.requested = true;
        if (model.requested && model.mode == ProtectionMode::Normal && !model.normalDeadline)
            model.normalDeadline = model.elapsed + 45'000U;
        const bool result = guard->beginConnectionProtection();
        model.admitting = false;
        if (result && model.mode == ProtectionMode::Strict && api->anyBlock()) model.strictHold = true;
        ++begins;
        return result ? ProtectionError::None : ProtectionError::RecoveryRequired;
    }
    void stopConnectionProtection() noexcept override { guard->stopConnectionProtection(); }
    bool cleanHandoffNativeProof() override
    { return windowsProtectionOpenAdmissionAllowed(configuredMode, observeProtection()) && !model.online; }
    bool userInternetReleased() override { return !model.online; } // No adapter/route/worker debt in this fixture.
    bool resetAfterCompletedOwnerRelease() override { return !model.online && guard->resetBlockingInterruptionAfterCleanup(); }
    ClockSample trustedClock() override
    {
        // Runtime read failure returns the zero sample, including elapsed=0.
        // A nonzero fake elapsed hid the journalReloadPending lease extension.
        if (!model.clockTrusted) return {};
        ClockSample value{.bootElapsedMs = model.elapsed, .wallUnixSeconds = 2'000'000'000U + model.elapsed / 1000U,
            .trusted = true};
        value.bootIdDigest.fill(11U); return value;
    }
    WindowsProtectionObservation observeProtection() override
    {
        // Match WindowsProtectionRuntime, including guard-level selected
        // proof. Raw native observation alone is intentionally global-only.
        const auto observed = guard->observeProtectionPolicy();
        WindowsProtectionObservation result;
        if (observed == WindowsWfpProtectionObservation::Unknown && configuredMode == ProtectionMode::NoBlocking &&
            guard->openPolicyInspectionDeferred()) result.state = WindowsProtectionObservedState::OpenUnverified;
        if (observed == WindowsWfpProtectionObservation::Absent || observed == WindowsWfpProtectionObservation::OwnedOpen)
            result.state = WindowsProtectionObservedState::CleanOpen;
        if (observed == WindowsWfpProtectionObservation::OwnedOpen || observed == WindowsWfpProtectionObservation::Protected)
            result.selectiveGuard = guard->observeInverseProtection();
        if (observed == WindowsWfpProtectionObservation::Protected) {
            result.state = WindowsProtectionObservedState::OwnedGuarded;
            result.preexistingGuard = true; result.nativeOwnedGuard = true;
        }
        if (model.foreign) { result.state = WindowsProtectionObservedState::ForeignBusy; result.foreignGuard = true; }
        return result;
    }
    bool guardedEngineAvailable(const std::optional<LocalAgentSessionSelection>&) override { return !model.unmanaged; }
    bool unmanagedEngineAvailable(const LocalAgentSessionSelection&) override { return model.unmanaged; }
    bool validateUserReattach(const JournalRecord& record) override
    {
        reattachAuthorityUncertain_ = false;
        reattachRetryIntent_ = false;
        const auto uncertain = [this] {
            ++model.reattachReadErrors; reattachAuthorityUncertain_ = true; return false;
        };
        // The root-exists/private-path check is an admitted inert fixture;
        // its explicit unavailable event is distinct from authenticated
        // RetryIntent, which is a certain refusal in production.
        if (model.reattachAuthorityUnavailable) return uncertain();
        if (!storage_.reattachRootExists) return true;
        WindowsUserReattachReceiptStore receipts(reattachIo_);
        const auto recovery = receipts.recover(record);
        if (!recovery.ok()) return uncertain();
        if (recovery.action == WindowsUserReattachRecoveryAction::RetryIntent) {
            reattachRetryIntent_ = true; return false;
        }
        if (recovery.action == WindowsUserReattachRecoveryAction::CommitCompleted) {
            if (!recovery.receipt) return uncertain();
            auto completed = *recovery.receipt;
            completed.phase = WindowsUserReattachPhase::Completed;
            completed.receiptDigest = digestWindowsUserReattachReceipt(completed);
            if (!receipts.commitCompleted(completed, record).ok()) return uncertain();
        }
        return true;
    }
    bool userReattachAuthorityUncertain() const noexcept override { return reattachAuthorityUncertain_; }
    bool userReattachRetryIntent() const noexcept override { return reattachRetryIntent_; }
    bool beginUserReattach(const AuthenticatedDiagnosticActor& actor, const JournalRecord& record) override
    {
        constexpr std::string_view sid{"S-1-5-21-111-222-333-1001"};
        if (!actor.alive() || record.generation.value == UINT64_MAX ||
            record.owner.principalDigest != actor.principalKey() || actor.principalKey() != windowsUserPrincipalDigest(sid)) return false;
        storage_.reattachRootExists = true;
        const auto now = trustedClock();
        WindowsUserReattachReceipt intent{.canonicalSid = std::string(sid), .scopeDigest = windowsUserScopeDigest(sid),
            .oldOwner = record.owner, .newOwner = {actor.principalKey(), actor.logonKey(), actor.authorizationEpoch()},
            .processOwnerKey = actor.ownerKey(), .oldGeneration = record.generation, .newGeneration = record.generation,
            .issuedClock = {now.bootIdDigest, now.bootElapsedMs, now.wallUnixSeconds, now.trusted}};
        ++intent.newGeneration.value;
        intent.receiptDigest = digestWindowsUserReattachReceipt(intent);
        WindowsUserReattachReceiptStore receipts(reattachIo_);
        const auto previous = receipts.load();
        if (previous.receipt && previous.receipt->phase == WindowsUserReattachPhase::Intent)
            return receipts.replaceUnappliedIntent(intent, record).ok();
        return receipts.beginIntent(intent).ok();
    }
    bool completeUserReattach(const JournalRecord& record) override
    {
        WindowsUserReattachReceiptStore receipts(reattachIo_);
        const auto previous = receipts.load();
        if (!previous.receipt) return false;
        auto completed = *previous.receipt;
        completed.phase = WindowsUserReattachPhase::Completed;
        completed.receiptDigest = digestWindowsUserReattachReceipt(completed);
        return receipts.commitCompleted(completed, record).ok();
    }
    WindowsProtectionSelectionProofResult originalSelectionProof(const std::optional<LocalAgentSessionSelection>&) override
    {
        SelectionReference proof{.stagedSelectionPresent = true, .profileValidityAnchorPresent = true,
            .originalValidityProofPreserved = true};
        proof.stagedSelectionDigest.fill(21U); proof.profileValidityAnchorDigest.fill(22U);
        return {.proof = proof};
    }
    ConnectionReadinessEvidence readinessEvidence() override
    { return {.engineAccepted = model.online, .nativeHandshakeFresh = model.online,
        .peerRxObserved = model.online, .peerRxRequired = true}; }
    ProtectionError armAndObserveBlock(const Generation&) override
    {
        if (configuredMode == ProtectionMode::NoBlocking) return ProtectionError::None;
        if (!guard->armAndObserveGlobalGuard()) return ProtectionError::RecoveryRequired;
        if (model.mode == ProtectionMode::Strict && api->anyBlock()) model.strictHold = true;
        return ProtectionError::None;
    }
    ProtectionError stopAllAndProveClean(ProtectionReleaseReason, const Generation&) override
    {
        model.online = false;
        if (failTeardown) { failTeardown = false; return ProtectionError::CleanupRequired; }
        for (const auto& tunnel : guard->tunnels()) if (!guard->remove(tunnel.interfaceLuid)) return ProtectionError::CleanupRequired;
        return ProtectionError::None;
    }
    ProtectionError releaseOwnedGuard(ProtectionReleaseReason, const Generation&) override
    { return model.online ? ProtectionError::CleanupRequired : guard->disableGlobalGuard()
        ? ProtectionError::None : ProtectionError::RecoveryRequired; }
    ProtectionError releaseNormalFailureGuard(ProtectionReleaseReason, const Generation&) override
    { return configuredMode == ProtectionMode::Strict ? ProtectionError::RecoveryRequired : guard->releaseFailedNormalPolicy()
        ? ProtectionError::None : ProtectionError::RecoveryRequired; }
    ProtectionError resumeOriginalSelection(const SelectionReference&, const Generation&) override { return ProtectionError::None; }
    Oracle& model;
    std::shared_ptr<NativePolicy> api;
    std::shared_ptr<WindowsWireGuardWfpLeakGuard> guard;
    unsigned begins{0U};
    bool failTeardown{false};
    ProtectionMode configuredMode{ProtectionMode::NoBlocking};
    std::function<bool()> hasIssuedStartAdmission;
    std::function<bool()> hasExplicitStartIntent;
private:
    MemoryIo& storage_;
    ReattachIo reattachIo_;
    bool reattachAuthorityUncertain_{false};
    bool reattachRetryIntent_{false};
};

class Lifetime final : public IDiagnosticActorLifetime {
public: bool alive() const noexcept override { return living; }
    bool living{true};
};

struct IssuedStartAdmission {
    Generation generation;
    IdempotencyKey key;
    Digest32 principal;
    ProtectionCommandKind kind{ProtectionCommandKind::ConnectIntent};
    std::uint64_t issuedAt{0U};
};

// Mutations are confined to standalone controls; normal coverage uses None.
enum class PhysicalLimitClassifierMutation { None, RejectPhysical, Blanket, ForgetConfirmedNegative };

class Harness {
public:
    Harness(ProtectionMode mode, unsigned policy) : store(ioOwner), api(std::make_shared<NativePolicy>(model)),
        serviceDefaultMode(mode), initialPolicy(policy),
        ownerLifetime(std::make_shared<Lifetime>()), owner(DiagnosticActorTestFixture::owner(ownerLifetime))
    {
        model.mode = mode; model.policy = policy;
        io.onDurablePublication = [this] { observeNegativePublication(); };
        io.onNegativePublicationFailure = [this](const std::span<const std::uint8_t> bytes) {
            if (applicableNegativeLeaf(bytes)) negativePublicationFailed = true;
        };
        io.onNegativePublicationInFlight = [this](const std::span<const std::uint8_t> bytes) {
            scopedNegativePublicationInFlight.store(applicableNegativeLeaf(bytes), std::memory_order_release);
        };
        restart(false); check();
    }
    ~Harness()
    {
        // Join owned publication work before destroying observer state.
        coordinator.reset();
        io.onDurablePublication = {};
        io.onNegativePublicationFailure = {};
        io.onNegativePublicationInFlight = {};
    }

    void step(Event event)
    {
        trace.emplace_back(Names[static_cast<std::size_t>(event)]);
        ++eventHits[static_cast<std::size_t>(event)];
        io.readStage = Names[static_cast<std::size_t>(event)];
        model.duringOperation = true;
        switch (event) {
        case Event::Start: connect(true); break;
        case Event::FailedStart: connect(false); break;
        case Event::PendingStart: connect(true, true); break;
        case Event::Reconnect: reconnect(false, false); break;
        case Event::LostReconnectReply: reconnect(true, false); break;
        case Event::FailedReconnect: reconnect(false, true); break;
        case Event::Ready:
            if (model.requested && !model.stopped) {
                model.online = true; (void)coordinator->observeConnection();
                const auto current = coordinator->snapshot();
                if (current.error == ProtectionError::None && current.record.phase == ProtectionPhase::OnlineProtected &&
                    !retainsReconnectProtection(current.record)) {
                    model.normalDeadline.reset(); model.durableReconnectPending = false;
                    issuedStartAdmission.reset(); acceptedReconnectEpoch.reset();
                }
            }
            break;
        case Event::Offline:
            if (model.online) {
                model.online = false;
                if (model.mode == ProtectionMode::Normal && !model.normalDeadline) model.normalDeadline = model.elapsed + 45'000U;
                (void)coordinator->observeConnection();
            }
            break;
        case Event::Second: advance(1'000U); break;
        case Event::Deadline: advance(46'000U); break;
        case Event::NearDeadline: advance(44'000U); break;
        case Event::ReconcileTick: (void)coordinator->tick(); break;
        case Event::Stop: stop(); break;
        case Event::Normal: setMode(ProtectionMode::Normal); break;
        case Event::Strict: setMode(ProtectionMode::Strict); break;
        case Event::NoBlocking: setMode(ProtectionMode::NoBlocking); break;
        case Event::Split:
            model.policy = (model.policy + 1U) % 4U;
            // During deferred bootstrap or an interrupted Stop, GUI policy
            // choice updates the fake scoped preference store. Publication is
            // retried by authenticated scope/Connect restoration, not by a
            // standalone setter which the service would reject in that state.
            if (!startupRestorePending && !model.stopped) (void)configureSelectors();
            break;
        case Event::Restart: restart(false); break;
        case Event::RestartReadFault: restart(true); break;
        case Event::BootstrapFailure: restart(false, true); break;
        case Event::ReadFault: ++io.journalReadFaults; io.journalReadFaultTarget = 1U; break;
        case Event::WriteFault: ++io.journalWriteFaults; io.journalWriteFaultTarget = 0U; break;
        case Event::ReadRecordFault: ++io.journalReadFaults; io.journalReadFaultTarget = 0U; break;
        case Event::OwnerStopReadFault: ++io.journalReadFaults; io.journalReadFaultTarget = 2U; break;
        case Event::OwnerStopFloorReadFault:
            ++io.journalReadFaults; io.journalReadFaultTarget = 1U; io.journalReadSkips = 1U; break;
        case Event::WriteRecordFault: ++io.journalWriteFaults; io.journalWriteFaultTarget = 1U; break;
        case Event::WriteCompletedFloorFault: ++io.journalWriteFaults; io.journalWriteFaultTarget = 2U; break;
        case Event::TombstoneFault: ++io.tombstoneWriteFaults; break;
        case Event::RetirementFault: ++io.retirementWriteFaults; break;
        case Event::Foreign: model.foreign = !model.foreign; break;
        case Event::ReadbackFault: ++api->readbackFaults; break;
        case Event::ToggleUnmanagedEngine:
            if (model.mode == ProtectionMode::NoBlocking) model.unmanaged = !model.unmanaged;
            break;
        case Event::AutomaticDisconnect:
            if (model.requested && !model.stopped && !model.foreign) {
                if (model.mode == ProtectionMode::Normal && !model.normalDeadline)
                    model.normalDeadline = model.elapsed + 45'000U;
                auto value = request(LocalAgentCommand::DisconnectSession);
                (void)coordinator->handle(owner, value, coordinator->captureGeneration(), [&] {
                    model.online = false;
                    return LocalAgentWireResponse{.requestId = value.context.requestId,
                        .session = LocalAgentSessionResult{.state = LocalAgentConnectionState::Disconnected}};
                });
                // The GUI still requests a connection during automatic
                // retirement; only an explicit Stop/Normal deadline ends it.
                model.online = false;
            }
            break;
        case Event::LegacyRelease:
            if (model.mode != ProtectionMode::Strict && !model.foreign) {
                // This older explicit terminal API reaches the serialized
                // owner cleanup rather than fast ReleaseOwnedProtection.
                // It has the same request-revocation obligation in modes
                // where it is supported.
                const auto before = model;
                const bool beforeOwnedBlock = api->anyBlock();
                const bool previousStartIntent = lastUserIntentWasStart;
                const bool dependencyFault = io.journalReadsUnavailable || io.journalReadFaults != 0U ||
                    io.authorityReadFaultAt || io.journalWriteFaults != 0U || io.tombstoneWriteFaults != 0U ||
                    io.retirementWriteFaults != 0U || model.reattachAuthorityUnavailable || !model.clockTrusted;
                lastUserIntentWasStart = false;
                model.requested = false; model.online = false; model.stopped = true;
                model.strictHold = false; model.normalDeadline.reset(); model.permitRelease = true;
                auto value = request(LocalAgentCommand::ReleaseProtection);
                const auto released = dispatch(value);
                if (!released.session || !released.session->succeeded()) {
                    if (!dependencyFault) fail("I1_supported_legacy_terminal_Release_not_accepted");
                    // Unlike bounded ReleaseOwnedProtection, the old API may
                    // refuse before admission when authority is unreadable.
                    // Preserve the working request when no release occurred.
                    if (api->anyBlock() || !beforeOwnedBlock) {
                        const auto mutations = model.mutationChecks;
                        const auto reattachErrors = model.reattachReadErrors;
                        const auto violation = model.nativeViolation;
                        model = before;
                        model.mutationChecks = mutations; model.reattachReadErrors = reattachErrors;
                        model.nativeViolation = violation;
                        lastUserIntentWasStart = previousStartIntent;
                        break;
                    }
                }
                normalTerminalFreshStart = false;
                acceptedReconnectEpoch.reset();
            }
            break;
        case Event::LateConnect:
            if (model.mode == ProtectionMode::Normal && model.stopped && normalTerminalFreshStart) {
                const auto previousStarts = starts;
                const auto previousBegins = native->begins;
                auto value = request(LocalAgentCommand::ConnectSession);
                value.sessionSelection = LocalAgentSessionSelection{.profileId = "11111111-1111-4111-8111-111111111111",
                    .deviceId = "22222222-2222-4222-8222-222222222222", .manifestVersion = 4U,
                    .candidateId = "33333333-3333-4333-8333-333333333333"};
                const auto late = dispatch(value);
                if (starts != previousStarts || native->begins != previousBegins || api->anyBlock() ||
                    !late.session || late.session->succeeded())
                    fail("I3_terminal_Normal_automatic_Connect_rearmed_without_explicit_Start");
            }
            break;
        case Event::UntrustedClock: model.clockTrusted = false; break;
        case Event::AuthorityOutage: io.journalReadsUnavailable = true; break;
        case Event::ReattachReadOutage: model.reattachAuthorityUnavailable = true; break;
        case Event::NativeNotification: api->notifyPolicyChanged(); break;
        case Event::Maintenance: maintenance(WindowsProtectionLifecycleOperation::MachineMaintenance); break;
        case Event::LegacyMaintenance: maintenance(WindowsProtectionLifecycleOperation::MachineMaintenance, true); break;
        case Event::Upgrade: maintenance(WindowsProtectionLifecycleOperation::Update); restart(false); break;
        case Event::Downgrade: maintenance(WindowsProtectionLifecycleOperation::Rollback); restart(false); break;
        case Event::Relogon:
            ownerLifetime->living = false;
            ownerLifetime = std::make_shared<Lifetime>();
            owner = DiagnosticActorTestFixture::owner(ownerLifetime, ++logonEpoch);
            if (uncertainReconnect) acceptedReconnectEpoch.reset(); // The old GUI's unresolved request is not new-GUI state.
            uncertainReconnect.reset();
            ++relogons;
            break;
        case Event::ReceiptPressure:
            // Receipts are generated and evicted by the real reducer/store.
            // Same-mode mutations preserve intent and exercise bounded cache
            // slots without an invented fake eviction policy.
            for (std::size_t index = 0U; index != MaxProtectionReceipts + 3U; ++index) setMode(model.mode);
            ++receiptPressureRuns;
            break;
        case Event::AuthorityRead1: case Event::AuthorityRead2: case Event::AuthorityRead3:
        case Event::AuthorityRead4: case Event::AuthorityRead5: case Event::AuthorityRead6:
        case Event::AuthorityRead7: case Event::AuthorityRead8: case Event::AuthorityRead9:
        case Event::AuthorityRead10: case Event::AuthorityRead11: case Event::AuthorityRead12:
            io.authorityReadOffset = static_cast<unsigned>(event) - static_cast<unsigned>(Event::AuthorityRead1) + 1U;
            io.authorityReadFaultAt = io.readCalls + io.authorityReadOffset;
            break;
        case Event::WriteFaultWithClockLoss:
            ++io.journalWriteFaults; io.journalWriteFaultTarget = 1U;
            io.onNextJournalWrite = [this] { model.clockTrusted = false; ++io.writeClockFaultHits; };
            break;
        case Event::RestoreDependencies:
            // A finite liveness suffix restores only external seams. It does
            // not clear coordinator/guard debt, journal bytes or authority.
            io.journalReadFaults = io.journalWriteFaults = io.tombstoneWriteFaults = io.retirementWriteFaults = 0U;
            io.journalReadsUnavailable = false;
            io.journalReadSkips = 0U;
            io.authorityReadFaultAt.reset();
            io.onNextJournalWrite = {};
            api->readbackFaults = 0U;
            model.foreign = false;
            model.clockTrusted = true;
            model.reattachAuthorityUnavailable = false;
            break;
        case Event::StopUnreadableBootstrapCrash:
            // A real persistent read failure during bootstrap and Stop; only
            // durable bytes survive reconstruction. No oracle Stop state is
            // consulted when driving restored native protection.
            io.journalReadsUnavailable = true;
            restart(false);
            stop();
            io.journalReadsUnavailable = false;
            restart(false);
            break;
        }
        if (event == Event::Second || event == Event::Deadline || event == Event::NearDeadline ||
            event == Event::RestoreDependencies || event == Event::ReconcileTick) replayPendingReconnect();
        model.duringOperation = false;
        model.permitRelease = false;
        ++steps;
        check();
    }

    void injectAuthorityReadError(unsigned ordinal)
    {
        if (ordinal == 0U || ordinal > 4096U) throw std::runtime_error("invalid authority read ordinal");
        trace.push_back("AuthorityReadError" + std::to_string(ordinal));
        io.authorityReadOffset = ordinal;
        io.authorityReadFaultAt = io.readCalls + ordinal;
        ++steps;
        check();
    }

    // Exact physical-limit class: a Stop or terminal Normal revoked this
    // request; an actual negative publication failed (or remained in flight
    // beyond the bound); crash reconstructed authenticated retained positive
    // authority for that exact old record (generation and authenticated
    // record digest, never an arbitrary newer positive record); no negative fact was
    // confirmed at any point before the crash or afterward. Only the two I1
    // stale-request arm/begin failures are members. All invariants still run,
    // and stopped is never cleared to classify the failure.
    bool isPhysicalLimitCrashViolation(const std::string_view failure,
        const PhysicalLimitClassifierMutation mutation = PhysicalLimitClassifierMutation::None) const
    {
        if (mutation == PhysicalLimitClassifierMutation::RejectPhysical) return false;
        if (mutation == PhysicalLimitClassifierMutation::Blanket) return model.stopped;
        const bool confirmed = mutation != PhysicalLimitClassifierMutation::ForgetConfirmedNegative &&
            negativePublicationConfirmed;
        return (failure == "I1_native_begin_without_fresh_durable_Start" ||
                failure == "I1_native_mutation_rearmed_after_Stop") &&
            model.stopped && revokedRequest && crashHadRetainedOldAuthority &&
            (negativePublicationFailed || negativeWriteInFlightPastBound) &&
            !confirmed && !hasApplicableNegativePublication();
    }

    void captureInFlightNegativeCrashCut(const std::chrono::steady_clock::time_point started)
    {
        if (!model.stopped || !io.negativePublicationInFlight.load(std::memory_order_acquire) ||
            !scopedNegativePublicationInFlight.load(std::memory_order_acquire) ||
            std::chrono::steady_clock::now() - started < WindowsProtectionNegativePublicationWaitBudget)
            throw std::runtime_error("physical_limit_cut_is_not_scoped_in_flight_past_bound");
        negativeWriteInFlightPastBound = true;
    }

    bool pendingReconnectReplay() const noexcept { return uncertainReconnect.has_value(); }
    void replayPendingReconnect()
    {
        if (model.stopped || (model.online && !model.durableReconnectPending) || !model.requested) uncertainReconnect.reset();
        if (uncertainReconnect && io.journalReadFaults == 0U && io.journalWriteFaults == 0U &&
            !io.authorityReadFaultAt && !io.journalReadsUnavailable && !model.foreign && !model.reattachAuthorityUnavailable) {
            // A failed readback may already have committed the new command39.
            // Recover through the exact immutable public request/key, as GUI
            // does, rather than guessing from current journal generation.
            if (uncertainReconnectAttempts++ < 3U) {
                auto replay = reconnectReplayRequest(*uncertainReconnect);
                const auto reply = dispatch(replay);
                if (reply.protection && reply.protection->reconnectEpoch) {
                    acceptedReconnectEpoch = reply.protection->reconnectEpoch;
                    const auto reconciled = coordinator->snapshot();
                    // An exact duplicate retains its original cached outcome,
                    // including a completed DurableWriteRequired result. Its
                    // authenticated identity is resolved once the current
                    // reconciliation is settled; the epoch oracle below must
                    // still accept this precise receipt after every mutation.
                    if (reply.protection->error == ProtectionError::None ||
                        (reconciled.error == ProtectionError::None && !reconciled.record.pendingStage &&
                            !reconciled.record.pendingTransition && reconciled.reconnectEpoch == *acceptedReconnectEpoch))
                        uncertainReconnect.reset();
                    ++immutableReconnectReplays;
                } else if (reply.protection && reply.protection->error == ProtectionError::StaleGeneration) {
                    // No surviving receipt admitted that stale request. Its
                    // failed reservation cannot replace the prior epoch.
                    uncertainReconnect.reset();
                } else if (reply.protection && reply.protection->error == ProtectionError::IdempotencyConflict) {
                    fail("I4_immutable_command39_replay_conflicted");
                }
            }
            if (uncertainReconnect && uncertainReconnectAttempts > 3U &&
                coordinator->snapshot().error == ProtectionError::None)
                fail("I4_immutable_command39_receipt_unresolved");
        }
    }
    void check()
    {
        if (!model.nativeViolation.empty()) fail(model.nativeViolation);
        const auto state = coordinator->snapshot();
        if (model.ambiguousModeChoices == 0U && model.stopped && model.mode != ProtectionMode::NoBlocking &&
            state.record.mode == ProtectionMode::NoBlocking) {
            // Canonical ownerless cleanup has no owner preference to retain.
            // Observe its exact authenticated durable certificate even while
            // RAM still reports a historical storage error. Never infer this
            // normalization from an arbitrary current snapshot mode.
            const auto authority = oracleDurableAuthority();
            if (authority.authenticated() && authority.state.loaded()) {
                const auto& record = *authority.state.record;
                if (isZeroDigest(record.owner.principalDigest) && isZeroDigest(record.owner.logonDigest) &&
                    record.owner.authorizationEpoch == 0U && record.mode == ProtectionMode::NoBlocking &&
                    !record.modeExplicitlyChosen && record.phase == ProtectionPhase::IdleOpen &&
                    !record.pendingStage && !record.pendingTransition && !record.legacyUnmanagedSession &&
                    !record.pause && !record.resumeSelection && !record.recoveryDeadlineElapsedMs &&
                    !retainsReconnectProtection(record) && windowsProtectionMaintenanceReleaseCompleted(record))
                    model.mode = ProtectionMode::NoBlocking;
            }
        }
        if (state.initialized && state.error == ProtectionError::None && model.ambiguousModeChoices != 0U) {
            const auto modeBit = 1U << static_cast<unsigned>(state.record.mode);
            if ((model.ambiguousModeChoices & modeBit) == 0U) fail("model_unissued_mode_after_failed_preference");
        }
        if (restartClockTerminalPending && !api->anyBlock()) {
            model.stopped = true; normalTerminalFreshStart = true; restartClockTerminalPending = false;
        }
        if (api->anyBlock() || !model.requested || model.stopped) model.dynamicCrashGap = false;
        if (model.stopped && api->anyBlock()) fail("I1_Stop_left_owned_BLOCK");
        if (model.requested && !model.online && (model.requestedPolicy != 0U || model.activePolicy != 0U) &&
            !model.permitRelease && !api->anyBlock())
            fail("I2_selected_traffic_open_while_connection_requested");
        if (model.mode == ProtectionMode::NoBlocking && api->globalBlock()) fail("I2_NoBlocking_global_BLOCK");
        if (model.mode == ProtectionMode::NoBlocking && !model.requested && api->anyBlock())
            fail("I2_NoBlocking_without_request_blocks_traffic");
        if (model.mode == ProtectionMode::Strict && model.strictHold && model.requested && !model.online && !api->anyBlock())
            fail("I3_Strict_released_requested_connection_without_Stop");
        if (model.mode == ProtectionMode::Normal && model.normalDeadline && model.elapsed < *model.normalDeadline &&
            model.requested && (!model.online || model.durableReconnectPending) && !api->anyBlock() && !model.dynamicCrashGap)
            fail("I3_Normal_released_before_original_deadline");
        if (model.mode == ProtectionMode::Normal && model.normalDeadline && model.elapsed >= *model.normalDeadline &&
            (!model.online || model.durableReconnectPending) && api->anyBlock() && !model.freshProcessAuthorityUnknown)
            fail("I3_Normal_kept_BLOCK_after_original_deadline");
        if (state.initialized && state.record.mode != model.mode && state.error == ProtectionError::None &&
            model.ambiguousModeChoices == 0U)
            fail("model_accepted_mode_disagrees_with_coordinator");
        if (state.initialized && (retainsReconnectProtection(state.record) || state.record.legacyUnmanagedSession)) {
            // A phase-only gate used to admit full cleanup of a requested
            // NoBlocking selective session whose journal phase is IdleOpen.
            const WindowsProtectionStateLoadResult authenticated{.record = state.record,
                .stamp = WindowsProtectionStateStamp{}, .error = WindowsProtectionStateStoreError::None};
            for (const auto operation : {WindowsProtectionLifecycleOperation::RawPolicyRemoval,
                    WindowsProtectionLifecycleOperation::Update, WindowsProtectionLifecycleOperation::Rollback})
                if (admitWindowsProtectionLifecycle(operation, authenticated) == WindowsProtectionLifecycleAdmission::Allowed)
                    fail("I2_lifecycle_gate_admitted_full_cleanup_of_retained_request");
        }
        if (acceptedReconnectEpoch && !uncertainReconnect && model.requested && !model.stopped &&
            (!model.online || model.durableReconnectPending) &&
            io.journalReadFaults == 0U && !io.authorityReadFaultAt && !io.journalReadsUnavailable &&
            !model.foreign && state.initialized && state.error == ProtectionError::None) {
            const auto status = coordinator->reconnectStatus(owner, *acceptedReconnectEpoch);
            ++reconnectEpochChecks;
            if (status.error == ProtectionError::StaleGeneration)
                fail("I4_active_command39_epoch_lost_after_mutation_or_restart");
        }
    }

    std::string describe() const
    {
        std::ostringstream out;
        out << "mode=" << static_cast<unsigned>(model.mode) << " policy=" << model.policy << " activePolicy=" << model.activePolicy
            << " requestedPolicy=" << model.requestedPolicy
            << " initialMode=" << static_cast<unsigned>(serviceDefaultMode)
            << " initialPolicy=" << initialPolicy
            << " requested=" << model.requested << " online=" << model.online << " stopped=" << model.stopped
            << " global=" << api->globalBlock() << " selected=" << api->selectiveBlock()
            << " elapsed=" << model.elapsed << " oracleDeadline=" << model.normalDeadline.value_or(0U)
            << " durableReconnect=" << model.durableReconnectPending
            << " nativeModeAttempt=" << static_cast<unsigned>(model.nativeModeAttempt)
            << " allowedModeChoices=" << model.ambiguousModeChoices
            << " recordDeadline=" << (coordinator ? coordinator->snapshot().record.recoveryDeadlineElapsedMs.value_or(0U) : 0U)
            << " phase=" << (coordinator ? static_cast<unsigned>(coordinator->snapshot().record.phase) : 0U)
            << " actualMode=" << (coordinator ? static_cast<unsigned>(coordinator->snapshot().record.mode) : 0U)
            << " error=" << (coordinator ? static_cast<unsigned>(coordinator->snapshot().error) : 0U) << " trace=";
        for (const auto& event : trace) out << event << '/';
        return out.str();
    }
    [[noreturn]] void fail(const std::string& name) const { throw std::runtime_error(name + " " + describe()); }
    Oracle model;
    std::shared_ptr<MemoryIo> ioOwner{std::make_shared<MemoryIo>()};
    MemoryIo& io{*ioOwner};
    WindowsProtectionStateStore store;
    std::shared_ptr<NativePolicy> api;
    const ProtectionMode serviceDefaultMode;
    const unsigned initialPolicy;
    std::unique_ptr<Native> native;
    std::unique_ptr<WindowsProtectionCoordinator> coordinator;
    std::shared_ptr<Lifetime> ownerLifetime;
    AuthenticatedDiagnosticActor owner;
    std::vector<std::string> trace;
    std::uint64_t steps{0U}, starts{0U};
    std::uint64_t relogons{0U}, receiptPressureRuns{0U}, maintenanceCompletions{0U};
    std::uint64_t bootstrapFailureRuns{0U}, reconnectEpochChecks{0U}, dynamicCrashLosses{0U};
    std::uint64_t immutableReconnectReplays{0U};
    std::array<std::uint64_t, Names.size()> eventHits{};
private:
    WindowsBootstrapProtectionAuthority oracleDurableAuthority() const
    {
        // Exact-byte memoization of a pure independent-image read. Compare
        // all three leaves, including direct crash/mutation image changes;
        // no SUT faults, reads, repairs or publications are consumed here.
        if (!oracleAuthorityCache || oracleAuthorityBytes != io.files) {
            MemoryIo image;
            image.files = io.files;
            WindowsProtectionStateStore independent(image);
            oracleAuthorityCache = readWindowsBootstrapProtectionAuthority(independent, true);
            oracleAuthorityBytes = io.files;
        }
        return *oracleAuthorityCache;
    }
    bool applicableNegativeLeaf(const std::span<const std::uint8_t> bytes) const
    {
        if (!revokedRequest) return false;
        MemoryIo image;
        image.files = io.files;
        image.files[MemoryIo::index(WindowsProtectionStateFile::OwnerStop)] =
            std::vector<std::uint8_t>(bytes.begin(), bytes.end());
        WindowsProtectionStateStore independent(image);
        const auto authority = readWindowsBootstrapProtectionAuthority(independent, true);
        return authority.authenticated() && authority.ownerStop.tombstone &&
            authority.ownerStop.tombstone->matches(*revokedRequest);
    }
    bool hasApplicableNegativePublication() const
    {
        if (!revokedRequest) return false;
        const auto authority = oracleDurableAuthority();
        if (!authority.authenticated() || !authority.state.loaded()) return false;
        if (authority.ownerStop.tombstone && authority.ownerStop.tombstone->matches(*revokedRequest)) return true;
        const auto& record = *authority.state.record;
        const bool sameScope = record.generation.machineSessionId == revokedRequest->generation.machineSessionId &&
            (record.owner == revokedRequest->owner ||
                (isZeroDigest(record.owner.principalDigest) && windowsProtectionMaintenanceReleaseCompleted(record)));
        return sameScope && record.generation.value >= revokedRequest->generation.value &&
            record.generationFloor >= revokedRequest->generationFloor &&
            (windowsProtectionOwnerStopRequested(record) || windowsProtectionNormalTerminalRelease(record) ||
                windowsBootstrapProtectionHasNoConnectionRequest(record));
    }
    void observeNegativePublication()
    {
        // Sticky provenance matters: restoring old Online bytes after a
        // successful bounded publication cannot turn a bug into physics.
        if (!negativePublicationConfirmed && hasApplicableNegativePublication()) negativePublicationConfirmed = true;
    }
    void beginNegativeRevocation()
    {
        observeNegativePublication();
        if (revokedRequest && model.stopped && !exactIssuedStartIsDurable()) return; // Same unreplaced request.
        const auto authority = oracleDurableAuthority();
        revokedRequest = authority.authenticated() && authority.state.loaded()
            ? authority.state.record : std::nullopt;
        revokedRequestDigest = revokedRequest ? authority.state.stamp->recordDigest : Digest32{};
        negativePublicationFailed = false;
        negativePublicationConfirmed = false;
        negativeWriteInFlightPastBound = false;
        crashHadRetainedOldAuthority = false;
        observeNegativePublication();
    }
    void prepareAuthenticatedColdNormalRelease()
    {
        if (!model.freshProcessAuthorityUnknown || model.permitRelease ||
            model.mode != ProtectionMode::Normal || io.successfulAuthorityReads != 7U) return;
        // Observe the real IO results, then authenticate an independent copy.
        // This cannot consume/repair SUT reads, and a failed leaf resets the
        // successful-read mask. A new process has no admitted live lease.
        const auto authority = oracleDurableAuthority();
        if (!authority.authenticated() || !authority.state.loaded()) return;
        if (authority.ownerStopRequested() && (!authority.ownerStop.tombstone ||
                !windowsProtectionNormalTerminalRelease(authority.ownerStop.tombstone->releasedRecord))) return;
        const auto& record = *authority.state.record;
        if (effectiveProtectionMode(record) != ProtectionMode::Normal ||
            record.owner.principalDigest != owner.principalKey() ||
            record.generation.machineSessionId != coldRecoveryMachineSession ||
            windowsBootstrapProtectionHasNoConnectionRequest(record) ||
            (!retainsReconnectProtection(record) && record.phase != ProtectionPhase::OnlineProtected &&
                record.phase != ProtectionPhase::ConnectingProtected)) return;
        const bool originalDeadlineElapsed = model.normalDeadline && model.elapsed >= *model.normalDeadline;
        if (model.clockTrusted && !originalDeadlineElapsed) return;
        beginNegativeRevocation();
        model.permitRelease = true;
        model.requested = false;
        model.normalDeadline.reset();
        model.durableReconnectPending = false;
        model.requestedPolicy = 0U;
        lastUserIntentWasStart = false;
        acceptedReconnectEpoch.reset();
        restartClockTerminalPending = true;
    }
    bool exactIssuedStartIsDurable() const
    {
        if (!lastUserIntentWasStart || !issuedStartAdmission || issuedStartAdmission->generation.value == 0U) return false;
        const auto authority = oracleDurableAuthority();
        const auto& loaded = authority.state;
        if (!authority.authenticated() || authority.ownerStopRequested() || !loaded.loaded() || !loaded.stamp ||
            loaded.record->owner.principalDigest != issuedStartAdmission->principal ||
            loaded.record->generation.machineSessionId != issuedStartAdmission->generation.machineSessionId ||
            loaded.stamp->generationFloor < issuedStartAdmission->generation.value - 1U ||
            windowsBootstrapProtectionHasNoConnectionRequest(*loaded.record) ||
            windowsProtectionOwnerStopRequested(*loaded.record)) return false;
        const auto& record = *loaded.record;
        if (record.pendingTransition && record.pendingTransition->command == issuedStartAdmission->kind &&
            record.pendingTransition->idempotency == issuedStartAdmission->key && record.generation == issuedStartAdmission->generation)
            return true;
        for (std::size_t i = 0U; i < record.idempotencyReceiptCount; ++i)
            if (record.idempotencyReceipts[i].command == issuedStartAdmission->kind &&
                record.idempotencyReceipts[i].idempotency == issuedStartAdmission->key &&
                record.idempotencyReceipts[i].generation == issuedStartAdmission->generation) return true;
        return false;
    }
    void rememberIssuedStartAdmission(const JournalRecord& current, const Generation& before, const std::uint64_t issuedAt)
    {
        if (current.owner.principalDigest != owner.principalKey() ||
            current.generation.machineSessionId != before.machineSessionId || current.generation.value <= before.value) return;
        if (current.pendingTransition && current.pendingTransition->command == ProtectionCommandKind::ConnectIntent) {
            issuedStartAdmission = IssuedStartAdmission{current.generation, current.pendingTransition->idempotency,
                current.owner.principalDigest, ProtectionCommandKind::ConnectIntent, issuedAt};
            return;
        }
        for (std::size_t index = 0U; index < current.idempotencyReceiptCount; ++index) {
            const auto& receipt = current.idempotencyReceipts[index];
            if (receipt.generation.value <= before.value ||
                (receipt.command != ProtectionCommandKind::ConnectIntent &&
                    !(receipt.command == ProtectionCommandKind::Acquire && current.legacyUnmanagedSession &&
                        (current.mode == ProtectionMode::Normal || retainsReconnectProtection(current))))) continue;
            issuedStartAdmission = IssuedStartAdmission{receipt.generation, receipt.idempotency,
                current.owner.principalDigest, receipt.command, issuedAt};
        }
    }
    LocalAgentWireResponse dispatchIssuedStart(LocalAgentWireRequest& value, const bool succeeds,
        const Generation& beforeAdmission, const std::uint64_t issuedAt)
    {
        const auto beforeBegins = native->begins;
        // Native may still project the previous Stop in RAM after a failed
        // authenticated readback. Observe the exact opaque receipt only at
        // the actual write caused by this issued Start; restart separately
        // authenticates its durable floor before revoking that old Stop.
        io.onJournalRecordPublished = [this, beforeAdmission, issuedAt](const JournalRecord& published) {
            rememberIssuedStartAdmission(published, beforeAdmission, issuedAt);
            return issuedStartAdmission.has_value();
        };
        auto response = dispatch(value, succeeds);
        io.onJournalRecordPublished = {};
        rememberIssuedStartAdmission(coordinator->snapshot().record, beforeAdmission, issuedAt);
        if (native->begins != beforeBegins || model.online) issuedStartAdmission.reset();
        return response;
    }
    static LocalAgentWireRequest reconnectReplayRequest(const LocalAgentWireRequest& original)
    {
        // Command39 has only public mutation metadata. Do not copy the
        // move-only credential/staging fields of the general request DTO.
        LocalAgentWireRequest replay;
        replay.command = original.command;
        replay.context = original.context;
        replay.protectionMutation = original.protectionMutation;
        return replay;
    }
    LocalAgentWireRequest request(LocalAgentCommand command)
    {
        LocalAgentWireRequest value;
        value.command = command;
        value.context = {.requestId = "model-" + std::to_string(++serial), .deadlineUnixMilliseconds = 1234,
            .idempotencyKey = "model-key-" + std::to_string(serial)};
        return value;
    }
    LocalAgentWireResponse dispatch(LocalAgentWireRequest& value, bool succeeds = true)
    {
        return coordinator->handle(owner, value, coordinator->captureGeneration(), [&] {
            if (value.command == LocalAgentCommand::ConnectSession) {
                // Scoped selection is applied by the accepted session/profile
                // lane, not by IWindowsProtectionCoordinatorNative::begin.
                if (!configureSelectors()) return LocalAgentWireResponse{.requestId = value.context.requestId,
                    .session = LocalAgentSessionResult{.error = LocalAgentError::Rejected,
                        .state = LocalAgentConnectionState::Disconnected, .selection = value.sessionSelection}};
                ++starts; model.online = succeeds && !pendingConnect;
            }
            return LocalAgentWireResponse{.requestId = value.context.requestId,
                .session = LocalAgentSessionResult{.error = succeeds ? LocalAgentError::None : LocalAgentError::Rejected,
                    .state = succeeds ? LocalAgentConnectionState::Connected : LocalAgentConnectionState::Disconnected,
                    .selection = value.sessionSelection}};
        });
    }
    void connect(bool succeeds, bool pending = false)
    {
        if (model.foreign || (model.online && !model.durableReconnectPending)) return;
        if (normalTerminalFreshStart) {
            // Same explicit-Start handshake as ApplicationController: the
            // terminal service fence rejects automatic late Connect until a
            // fresh owner release has adopted the proven Normal deadline.
            stop();
            (void)coordinator->tick();
            normalTerminalFreshStart = false;
        }
        lastUserIntentWasStart = true;
        issuedStartAdmission.reset();
        const auto beforeAdmission = coordinator->captureGeneration();
        const auto issuedAt = model.elapsed;
        auto value = request(LocalAgentCommand::ConnectSession);
        value.sessionSelection = LocalAgentSessionSelection{.profileId = "11111111-1111-4111-8111-111111111111",
            .deviceId = "22222222-2222-4222-8222-222222222222", .manifestVersion = 4U,
            .candidateId = "33333333-3333-4333-8333-333333333333"};
        const auto before = starts;
        const bool healthyDependencies = io.journalReadFaults == 0U && !io.authorityReadFaultAt &&
            !io.journalReadsUnavailable && io.journalWriteFaults == 0U && io.tombstoneWriteFaults == 0U &&
            io.retirementWriteFaults == 0U && !model.reattachAuthorityUnavailable && model.clockTrusted;
        pendingConnect = pending;
        const auto response = dispatchIssuedStart(value, succeeds, beforeAdmission, issuedAt);
        pendingConnect = false;
        if (pending && starts != before) {
            if (model.mode == ProtectionMode::Normal && !model.normalDeadline) model.normalDeadline = model.elapsed + 45'000U;
            return;
        }
        if (succeeds && starts != before && response.session && response.session->succeeded()) {
            (void)coordinator->observeConnection();
            model.normalDeadline.reset(); model.durableReconnectPending = false;
            acceptedReconnectEpoch.reset();
            const auto& record = coordinator->snapshot().record;
            if (record.phase != ProtectionPhase::OnlineProtected &&
                !(model.unmanaged && record.legacyUnmanagedSession && record.phase == ProtectionPhase::IdleOpen))
                fail("I4_successful_Start_did_not_reach_Online");
        } else if (succeeds && healthyDependencies && starts == before) {
            // A recovered finite storage fault may need one recovery tick;
            // a second clean Start must be admitted by the same process.
            bool admitted = false;
            for (unsigned recovery = 0U; recovery != 3U && !admitted; ++recovery) {
                (void)coordinator->tick();
                value.context.requestId += "-retry"; value.context.idempotencyKey += "-retry";
                const auto retry = dispatchIssuedStart(value, true, beforeAdmission, issuedAt);
                admitted = retry.session && retry.session->succeeded();
            }
            if (!admitted) fail("I4_clean_Start_refused_after_release_or_transient_fault");
            (void)coordinator->observeConnection(); model.normalDeadline.reset(); model.durableReconnectPending = false;
            acceptedReconnectEpoch.reset();
        }
    }
    void reconnect(bool loseReply, bool failNative)
    {
        if (!model.requested || model.stopped || model.foreign) return;
        auto value = request(LocalAgentCommand::DisconnectProtected);
        value.protectionMutation = ProtectionMutation{.expected = coordinator->captureGeneration()};
        native->failTeardown = failNative;
        const bool wasOnline = model.online;
        const bool precedingReplacement = model.durableReconnectPending;
        const auto before = coordinator->captureGeneration();
        std::optional<IssuedStartAdmission> publishedReplacement;
        io.onJournalRecordPublished = [&](const JournalRecord& record) {
            if (record.owner.principalDigest == owner.principalKey() && record.generation.value > before.value &&
                record.pendingTransition && record.pendingTransition->command == ProtectionCommandKind::DisconnectProtected &&
                record.pendingTransition->releaseReason == ProtectionReleaseReason::AdministrativeRecovery) {
                publishedReplacement = IssuedStartAdmission{record.generation, record.pendingTransition->idempotency,
                    record.owner.principalDigest, ProtectionCommandKind::DisconnectProtected, model.elapsed};
            }
            return publishedReplacement.has_value();
        };
        if (model.mode == ProtectionMode::Normal && !model.normalDeadline)
            model.normalDeadline = model.elapsed + 45'000U;
        const auto response = dispatch(value);
        io.onJournalRecordPublished = {};
        bool durableReplacement = false;
        if (publishedReplacement) {
            MemoryIo copied;
            copied.files = io.files;
            WindowsProtectionStateStore authenticatedCopy(copied);
            const auto authority = readWindowsBootstrapProtectionAuthority(authenticatedCopy);
            const auto& durable = authority.state;
            if (authority.authenticated() && !authority.ownerStopRequested() && durable.loaded() && durable.stamp &&
                publishedReplacement->generation.value > 0U &&
                durable.record->owner.principalDigest == publishedReplacement->principal &&
                durable.record->generation.machineSessionId == publishedReplacement->generation.machineSessionId &&
                durable.stamp->generationFloor >= publishedReplacement->generation.value - 1U) {
                const auto& record = *durable.record;
                durableReplacement = record.pendingTransition &&
                    record.pendingTransition->command == ProtectionCommandKind::DisconnectProtected &&
                    record.pendingTransition->idempotency == publishedReplacement->key && record.generation == publishedReplacement->generation;
                for (std::size_t i = 0; !durableReplacement && i < record.idempotencyReceiptCount; ++i)
                    durableReplacement = record.idempotencyReceipts[i].command == ProtectionCommandKind::DisconnectProtected &&
                        record.idempotencyReceipts[i].idempotency == publishedReplacement->key &&
                        record.idempotencyReceipts[i].generation == publishedReplacement->generation;
            }
        }
        model.durableReconnectPending = precedingReplacement || durableReplacement;
        if (!response.protection || (response.protection->error != ProtectionError::None &&
                response.protection->error != ProtectionError::CleanupRequired)) {
            if (wasOnline && model.online && !model.durableReconnectPending) model.normalDeadline.reset();
        }
        if (response.protection && response.protection->error == ProtectionError::None && !response.protection->reconnectEpoch)
                fail("I4_successful_command39_reply_missing_authenticated_epoch");
        if (!loseReply && response.protection && response.protection->reconnectEpoch) {
            acceptedReconnectEpoch = response.protection->reconnectEpoch;
            if (response.protection->error == ProtectionError::None) uncertainReconnect.reset();
            if (response.protection->error == ProtectionError::None &&
                *acceptedReconnectEpoch != coordinator->snapshot().reconnectEpoch)
                fail("I4_successful_command39_reply_wrong_authenticated_epoch_after_relogon");
        }
        if (response.protection && (loseReply ||
                ((response.protection->error == ProtectionError::RecoveryRequired ||
                  response.protection->error == ProtectionError::DurableWriteRequired ||
                  response.protection->error == ProtectionError::CleanupRequired)))) {
            uncertainReconnect = reconnectReplayRequest(value);
            uncertainReconnectAttempts = 0U;
        }
        if (loseReply) {
            // Delivery is lost after execution. The service result is not fed
            // back into the oracle or replayed as a different release event.
            ++lostReplies;
        }
    }
    void stop()
    {
        beginNegativeRevocation();
        lastUserIntentWasStart = false;
        issuedStartAdmission.reset();
        model.durableReconnectPending = false;
        model.requestedPolicy = 0U;
        model.requested = false; model.online = false; model.stopped = true;
        model.strictHold = false;
        model.normalDeadline.reset(); model.permitRelease = true;
        auto value = request(LocalAgentCommand::ReleaseOwnedProtection);
        const auto status = coordinator->ownerReleaseStatus(owner);
        const auto stopView = coordinator->snapshot();
        value.protectionMutation = ProtectionMutation{.expected = status.generation};
        const auto response = coordinator->handle(owner, value, status.generation, [] { return LocalAgentWireResponse{}; });
        if (!response.protection || (response.protection->error != ProtectionError::None &&
                response.protection->error != ProtectionError::DurableWriteRequired))
            fail("I1_owner_Stop_not_accepted reply=" + std::to_string(response.protection ? static_cast<unsigned>(response.protection->error) : 255U) +
                " observed=" + std::to_string(response.protection ? static_cast<unsigned>(response.protection->observed) : 255U) +
                " outer=" + std::to_string(static_cast<unsigned>(response.error)) +
                " statusError=" + std::to_string(static_cast<unsigned>(status.error)) +
                " statusGeneration=" + std::to_string(status.generation.value) +
                " capturedGeneration=" + std::to_string(stopView.record.generation.value) +
                " ownerMatches=" + std::to_string(stopView.record.owner.principalDigest == owner.principalKey()) +
                " ownerEmpty=" + std::to_string(isZeroDigest(stopView.record.owner.principalDigest)) +
                " ownerEpoch=" + std::to_string(stopView.record.owner.authorizationEpoch));
        acceptedReconnectEpoch.reset();
    }
    void setMode(ProtectionMode mode)
    {
        if (model.foreign) return;
        auto value = request(LocalAgentCommand::SetProtectionMode);
        value.protectionMutation = ProtectionMutation{.expected = coordinator->captureGeneration(), .mode = mode};
        const auto previous = model.mode;
        const bool previousRequested = model.requested;
        if (mode == ProtectionMode::Normal && model.normalDeadline && model.elapsed >= *model.normalDeadline && !model.online) {
            beginNegativeRevocation();
            model.permitRelease = true; model.requested = false;
        }
        model.ambiguousModeChoices |= (1U << static_cast<unsigned>(previous)) | (1U << static_cast<unsigned>(mode));
        const auto response = dispatch(value);
        if (!response.protection || !response.protection->available) model.mode = previous;
        else {
            const auto allowed = model.ambiguousModeChoices;
            if ((allowed & (1U << static_cast<unsigned>(response.protection->mode))) == 0U)
                fail("model_unissued_mode_in_failed_preference_reply");
            if (response.protection->error == ProtectionError::None) {
                if (response.protection->mode != mode) fail("model_successful_preference_reply_wrong_mode");
                model.ambiguousModeChoices = 0U;
                model.mode = mode;
            }
        }
        if (model.mode != ProtectionMode::Normal) model.requested = previousRequested;
        if (model.mode == ProtectionMode::Normal && model.requested && (!model.online || model.durableReconnectPending) && !model.normalDeadline &&
            response.protection && response.protection->error == ProtectionError::None)
            model.normalDeadline = model.elapsed + 45'000U;
        if (model.mode == ProtectionMode::Strict && (api->anyBlock() || model.normalDeadline)) model.strictHold = true;
        if (model.mode == ProtectionMode::Normal && model.normalDeadline && model.elapsed >= *model.normalDeadline && !model.online && !api->anyBlock()) {
            model.stopped = true; normalTerminalFreshStart = true;
        }
    }
    void advance(std::uint64_t amount)
    {
        model.elapsed += amount;
        const bool expires = model.mode == ProtectionMode::Normal && model.normalDeadline &&
            model.elapsed >= *model.normalDeadline && (!model.online || model.durableReconnectPending);
        if (expires && !model.freshProcessAuthorityUnknown) {
            beginNegativeRevocation();
            model.permitRelease = true; model.requested = false; model.normalDeadline.reset(); lastUserIntentWasStart = false;
        }
        (void)coordinator->tick();
        if (expires && api->anyBlock() && !model.freshProcessAuthorityUnknown)
            fail("I3_Normal_window_extended_past_45_seconds");
        if (expires && !api->anyBlock()) {
            model.requested = false; model.normalDeadline.reset(); lastUserIntentWasStart = false;
            model.durableReconnectPending = false;
            model.requestedPolicy = 0U;
            model.stopped = true; normalTerminalFreshStart = true;
        }
    }
    bool configureSelectors()
    {
        WireGuardIpAddress address; address.family = WireGuardAddressFamily::Ipv4;
        address.bytes[0] = 203U; address.bytes[2] = 113U; address.bytes[3] = 7U;
        const auto apps = model.policy == 2U ? SplitTunnelMode::Include : model.policy == 3U ? SplitTunnelMode::Exclude : SplitTunnelMode::Off;
        // This is production inverse-service ordering: executable identities
        // stage first; the address setter commits both selector kinds once.
        if (!native->guard->setApplicationPolicy(apps, apps == SplitTunnelMode::Off ? std::vector<std::string>{}
                : std::vector<std::string>{"C:\\ModelOnly\\Selected.exe"})) return false;
        const bool applied = native->guard->setInversePolicy(model.policy == 1U,
            model.policy == 1U ? std::vector<WireGuardIpPrefix>{{address, 32U}} : std::vector<WireGuardIpPrefix>{});
        if (applied && model.requested) model.requestedPolicy = model.policy;
        return applied;
    }
    void maintenance(WindowsProtectionLifecycleOperation operation, bool preHImage = false)
    {
        // Administrative helpers require the service to be stopped BEFORE any
        // authority read/publication. Destroy all old RAM writers and close
        // the process native session at this barrier. Persistent Q/Strict B
        // survive; dynamic loss is the separately counted environment event.
        const bool wasOnline = model.online;
        coordinator.reset(); native.reset(); model.online = false;
        if (wasOnline && model.requested && model.mode == ProtectionMode::Normal && !model.normalDeadline)
            model.normalDeadline = model.elapsed + 45'000U;
        if (api->crashProcess()) { model.dynamicCrashGap = true; ++dynamicCrashLosses; }
        // The gate/transforms/store remain production code. Every refused
        // helper result restarts a fresh coordinator, never the old RAM state.
        const auto authority = readWindowsBootstrapProtectionAuthority(store);
        if (!authority.authenticated() || !authority.state.loaded()) { restart(false); return; }
        const auto admission = admitWindowsProtectionLifecycle(
            WindowsProtectionLifecycleOperation::MachineMaintenance, authority.state);
        if (admission != WindowsProtectionLifecycleAdmission::Allowed) { restart(false); return; }
        const auto intent = prepareWindowsProtectionUninstallIntent(*authority.state.record,
            ProtectionReleaseReason::AdministrativeRecovery);
        if (!intent) fail("maintenance_valid_authority_rejected_by_production_helper");
        const auto prepared = store.saveRecord(*intent, authority.state.stamp);
        if (!prepared.saved()) { restart(false); return; }
        model.requested = false; model.online = false; model.stopped = true;
        model.strictHold = false; model.normalDeadline.reset(); model.permitRelease = true;
        model.requestedPolicy = 0U;
        lastUserIntentWasStart = false; acceptedReconnectEpoch.reset();
        if (!api->removeOwnedPolicy() || !api->observeOwnedBlocksAbsent())
            fail("maintenance_native_cleanup_not_proven");
        auto complete = completeWindowsProtectionUninstallIntent(*intent, true, false);
        if (!complete) fail("maintenance_verified_completion_rejected");
        if (preHImage) {
            // Valid historical input image: pre-H completion copied bounded
            // receipts verbatim. All execution/normalization after this seed
            // still uses production helpers and codec/store, never fake logic.
            complete->idempotencyReceipts = authority.state.record->idempotencyReceipts;
            complete->idempotencyReceiptCount = authority.state.record->idempotencyReceiptCount;
        }
        const auto saved = store.saveRecord(*complete, prepared.stamp);
        if (saved.saved()) {
            ++maintenanceCompletions;
            // The successful production save already authenticated readback.
            // Oracle verification must not perform an extra fault-consuming
            // IO read or repair an interrupted journal outside its driver.
            const auto& raw = io.files[MemoryIo::index(WindowsProtectionStateFile::Record)];
            const auto decoded = raw ? decodeProtectionJournal(*raw) : DecodeResult{};
            if (!raw || decoded.error != ProtectionError::None || !saved.stamp ||
                saved.stamp->recordDigest != digestJournalRecord(decoded.record))
                fail("oracle_saved_maintenance_bytes_disagree_with_authenticated_stamp");
            const WindowsProtectionStateLoadResult completed{.record = decoded.record, .stamp = saved.stamp};
            if (!preHImage && completed.loaded() && (retainsReconnectProtection(*completed.record) ||
                    !windowsBootstrapProtectionHasNoConnectionRequest(*completed.record)))
                fail("I1_terminal_maintenance_retained_connection_intent");
            if ((operation == WindowsProtectionLifecycleOperation::Update ||
                    operation == WindowsProtectionLifecycleOperation::Rollback) && completed.loaded() &&
                admitWindowsProtectionLifecycle(operation, completed) != WindowsProtectionLifecycleAdmission::Allowed)
                fail("I4_upgrade_downgrade_refused_after_successful_maintenance");
        }
        restart(false);
    }
    void restart(bool readFault, bool bootstrapFailure = false)
    {
        observeNegativePublication();
        const bool wasOnline = model.online;
        // Recover the oracle's mode from an independent durable-byte image.
        // A failed mode save may change live native policy without promising
        // crash persistence. This read cannot consume injected SUT faults or
        // repair the actual files, and never controls a bootstrap decision.
        const auto persistedAuthority = oracleDurableAuthority();
        const auto& persisted = persistedAuthority.state;
        coldRecoveryMachineSession = persisted.loaded() ? persisted.record->generation.machineSessionId : SessionId{};
        if (persisted.loaded()) model.mode = effectiveProtectionMode(*persisted.record);
        model.ambiguousModeChoices = 0U; // Crash retires every RAM-only pending mode decision.
        if (exactIssuedStartIsDurable() && persisted.loaded() && persisted.stamp &&
            persisted.record->owner.principalDigest == issuedStartAdmission->principal &&
            persisted.record->generation.machineSessionId == issuedStartAdmission->generation.machineSessionId &&
            issuedStartAdmission->generation.value > 0U &&
            persisted.stamp->generationFloor >= issuedStartAdmission->generation.value - 1U &&
            !windowsBootstrapProtectionHasNoConnectionRequest(*persisted.record) &&
            !windowsProtectionOwnerStopRequested(*persisted.record)) {
            const auto& record = *persisted.record;
            bool exactAdmission = record.pendingTransition &&
                record.pendingTransition->command == issuedStartAdmission->kind &&
                record.pendingTransition->idempotency == issuedStartAdmission->key &&
                record.generation == issuedStartAdmission->generation;
            for (std::size_t index = 0U; !exactAdmission && index < record.idempotencyReceiptCount; ++index) {
                const auto& receipt = record.idempotencyReceipts[index];
                exactAdmission = receipt.command == issuedStartAdmission->kind &&
                    receipt.idempotency == issuedStartAdmission->key && receipt.generation == issuedStartAdmission->generation;
            }
            if (exactAdmission) {
                // The exact issued Start can be durable even when readback
                // failed before native begin. Only this authenticated new
                // receipt supersedes the previous Stop for this connection.
                model.stopped = false; model.requested = true; normalTerminalFreshStart = false;
                if (model.mode == ProtectionMode::Normal && !model.normalDeadline)
                    model.normalDeadline = issuedStartAdmission->issuedAt + 45'000U;
            }
        }
        const bool terminalMaintenance = persisted.loaded() &&
            (windowsProtectionMaintenanceReleaseRequested(*persisted.record) ||
                windowsProtectionMaintenanceReleaseCompleted(*persisted.record));
        if (terminalMaintenance) {
            // A readback fault may report failure after the explicit terminal
            // maintenance intent was durably published. Its later crash
            // reconciliation is still terminal authority, not a new request.
            model.requested = false; model.online = false; model.strictHold = false;
            model.normalDeadline.reset(); model.permitRelease = true;
            lastUserIntentWasStart = false; acceptedReconnectEpoch.reset();
            if (isZeroDigest(persisted.record->owner.principalDigest) &&
                isZeroDigest(persisted.record->owner.logonDigest) && persisted.record->owner.authorizationEpoch == 0U)
                model.mode = ProtectionMode::NoBlocking; // Canonical ownerless maintenance completion.
        }
        if (lastUserIntentWasStart && !model.stopped && persisted.loaded() && (retainsReconnectProtection(*persisted.record) ||
                persisted.record->phase == ProtectionPhase::ConnectingProtected || persisted.record->phase == ProtectionPhase::OnlineProtected))
            model.requested = true;
        if (wasOnline && model.requested && model.mode == ProtectionMode::Normal && !model.normalDeadline)
            model.normalDeadline = model.elapsed + 45'000U;
        crashHadRetainedOldAuthority = revokedRequest && model.stopped && persistedAuthority.authenticated() &&
            persisted.loaded() && !persistedAuthority.ownerStopRequested() &&
            !windowsProtectionOwnerStopRequested(*persisted.record) &&
            !windowsBootstrapProtectionHasNoConnectionRequest(*persisted.record) &&
            persisted.record->generation.machineSessionId == revokedRequest->generation.machineSessionId &&
            persisted.record->owner == revokedRequest->owner &&
            persisted.record->generation == revokedRequest->generation &&
            persisted.stamp->recordDigest == revokedRequestDigest;
        coordinator.reset(); native.reset(); model.online = false;
        if (api->crashProcess()) { model.dynamicCrashGap = true; ++dynamicCrashLosses; }
        native = std::make_unique<Native>(model, api, io);
        native->hasIssuedStartAdmission = [this] {
            if (!exactIssuedStartIsDurable()) return false;
            model.requestedPolicy = model.policy;
            if (model.ambiguousModeChoices != 0U) {
                const auto authority = oracleDurableAuthority();
                if (!authority.authenticated() || !authority.state.loaded()) return false;
                const auto mode = authority.state.record->mode;
                if ((model.ambiguousModeChoices & (1U << static_cast<unsigned>(mode))) == 0U)
                    fail("model_unissued_mode_at_authenticated_Start");
                model.mode = mode;
                model.ambiguousModeChoices = 0U;
            }
            return true;
        };
        native->hasExplicitStartIntent = [this] { return lastUserIntentWasStart; };
        if (readFault) ++io.journalReadFaults;
        // Bootstrap must consult authenticated Stop before restoring selectors.
        io.successfulAuthorityReads = 0U;
        const auto authority = readWindowsBootstrapProtectionAuthority(store);
        const auto& loaded = authority.state;
        model.freshProcessAuthorityUnknown = !authority.authenticated();
        native->guard->deferBootstrapAuthorityReconciliation(!authority.authenticated());
        const bool invalidClockTerminal = authority.authenticated() && loaded.loaded() && !model.clockTrusted &&
            effectiveProtectionMode(*loaded.record) == ProtectionMode::Normal &&
            (retainsReconnectProtection(*loaded.record) || loaded.record->phase == ProtectionPhase::OnlineProtected ||
                loaded.record->phase == ProtectionPhase::ConnectingProtected);
        if (invalidClockTerminal) {
            // A restarted process has no live monotonic lease. Authenticated
            // Normal state with an unavailable boot clock must terminate,
            // whereas clock loss in the original process preserves its lease.
            model.permitRelease = true; model.requested = false; model.normalDeadline.reset();
            lastUserIntentWasStart = false; acceptedReconnectEpoch.reset();
        }
        const bool ownerStopped = authority.authenticated() && loaded.loaded() &&
            (authority.ownerStopRequested() || windowsProtectionOwnerStopRequested(*loaded.record));
        const bool retained = loaded.loaded() && retainsReconnectProtection(*loaded.record) &&
            (loaded.record->mode == ProtectionMode::Strict || normalReconnectWindowValid(*loaded.record, native->trustedClock()));
        const auto plan = makeWindowsBootstrapProtectionRestorePlan(loaded.loaded() ? &*loaded.record : nullptr,
            loaded.error == WindowsProtectionStateStoreError::NotFound, ownerStopped, !api->anyBlock(), retained);
        beginWindowsBootstrapProtectionRestore(*native->guard, authority.authenticated() && plan.stopConnection);
        bool nativeReady = !authority.authenticated() || !plan.openGlobal || native->guard->setBlockingEnabled(false);
        if (authority.authenticated()) nativeReady = native->guard->setProtectionPersistence(plan.persistent) && nativeReady;
        startupAuthorizationBlocked.store(!authority.authenticated());
        startupRestorePending = startupAuthorizationBlocked.load();
        if (!startupRestorePending) {
            const bool restored = restoreWindowsBootstrapSelectivePolicy(*native->guard,
                plan.globalProtectionRequested, plan.persistent, [this] { return configureSelectors(); });
            startupRestorePending = !restored || !nativeReady;
        }
        if (bootstrapFailure) {
            ++bootstrapFailureRuns;
            // The production cleanup may release global debt only after an
            // authenticated decision. Selective BLOCK must survive its full
            // vs global-only native contract independently of guard lifetime.
            class FailureCleanupApi final : public IWindowsBootstrapFailureCleanupApi {
            public:
                explicit FailureCleanupApi(NativePolicy& value) : policy(value) {}
                std::uint32_t stopOwnedHelpers() override { return 0U; } // No helper survives this fixture's crash.
                std::uint32_t removeOwnedPolicy() override { return removeWindowsBootstrapFailurePolicy(policy); }
                NativePolicy& policy;
            } failureApi(*api);
            const auto completion = readWindowsBootstrapProtectionAuthority(store, true);
            const auto& current = completion.state;
            const bool completionRetained = current.loaded() && !completion.ownerStopRequested() &&
                !windowsProtectionOwnerStopRequested(*current.record) &&
                !windowsBootstrapProtectionHasNoConnectionRequest(*current.record) &&
                (current.record->mode == ProtectionMode::Strict || normalReconnectWindowValid(*current.record, native->trustedClock()));
            WindowsBootstrapFailureCleanupGuard cleanup(failureApi);
            cleanup.retainOwnedProtection(!authority.authenticated() || !completion.authenticated() || completionRetained);
            if (cleanup.cleanup().ownedPolicyRemovalWin32 != 0U)
                fail("bootstrap_failure_exact_owned_cleanup_refused");
            restart(false);
            return;
        }
        WindowsProtectionCoordinatorConfig config{.defaultMode = serviceDefaultMode,
            .cleanupRetryNow = [this] { return std::chrono::steady_clock::time_point{std::chrono::milliseconds(model.elapsed)}; },
            .connectionAdmission = [this] {
                return revalidateWindowsBootstrapConnectionAdmission(startupAuthorizationBlocked, startupRestorePending,
                    [this] { return readWindowsBootstrapProtectionAuthority(store).authenticated(); });
            },
            .startupRecovery = [this] { return recoverBootstrap(); },
            .cancelUnreadyConnect = [this] {
                prepareAuthenticatedColdNormalRelease();
                native->guard->interruptBlockingOpenOnly();
            },
            .emergencyReleaseOwnedPolicy = [this] { return api->removeOwnedBlocksForOwnerRelease(); },
            .authorityReadBlocked = [this](const bool blocked) {
                native->guard->deferBootstrapAuthorityReconciliation(blocked);
                if (!blocked) {
                    if (model.freshProcessAuthorityUnknown && model.mode == ProtectionMode::Normal &&
                        (!model.clockTrusted || (model.normalDeadline && model.elapsed >= *model.normalDeadline))) {
                        // The first successful reconciliation after an initial
                        // read error has the same no-live-lease rule as a
                        // successful first bootstrap read in a new process.
                        model.permitRelease = true; model.requested = false; model.normalDeadline.reset();
                        lastUserIntentWasStart = false; acceptedReconnectEpoch.reset();
                        restartClockTerminalPending = true;
                    }
                    model.freshProcessAuthorityUnknown = false;
                }
            }};
        config.machineSessionId.fill(31U);
        ++processOrdinal;
        for (unsigned index = 0U; index != 8U; ++index)
            config.machineSessionId[index] = static_cast<std::uint8_t>((processOrdinal >> (index * 8U)) & 0xffU);
        coordinator = std::make_unique<WindowsProtectionCoordinator>(store, *native, std::move(config));
        (void)coordinator->initialize();
        if (invalidClockTerminal && !api->anyBlock()) { model.stopped = true; normalTerminalFreshStart = true; }
    }
    ProtectionError recoverBootstrap()
    {
        if (!startupRestorePending) return ProtectionError::None;
        const auto authority = readWindowsBootstrapProtectionAuthority(store);
        const auto& current = authority.state;
        native->guard->deferBootstrapAuthorityReconciliation(!authority.authenticated());
        if (!authority.authenticated()) return ProtectionError::RecoveryRequired;
        if (authority.ownerStopRequested()) {
            native->guard->stopConnectionProtection();
            startupRestorePending = false;
            return ProtectionError::None;
        }
        if (current.loaded() && windowsBootstrapProtectionHasNoConnectionRequest(*current.record)) native->guard->stopConnectionProtection();
        const auto plan = makeWindowsBootstrapProtectionRestorePlan(current.loaded() ? &*current.record : nullptr,
            current.error == WindowsProtectionStateStoreError::NotFound, false, !api->anyBlock(),
            current.loaded() && retainsReconnectProtection(*current.record) &&
                (current.record->mode == ProtectionMode::Strict ||
                    normalReconnectWindowValid(*current.record, native->trustedClock())));
        if (!restoreWindowsBootstrapSelectivePolicy(*native->guard, plan.globalProtectionRequested, plan.persistent,
                [this] { return configureSelectors(); }))
            return ProtectionError::CleanupRequired;
        if (!native->guard->setProtectionPersistence(current.loaded() && current.record->mode == ProtectionMode::Strict &&
                !windowsBootstrapProtectionHasNoConnectionRequest(*current.record))) return ProtectionError::CleanupRequired;
        startupRestorePending = false;
        return ProtectionError::None;
    }
    std::uint64_t serial{0U}, lostReplies{0U};
    std::uint64_t processOrdinal{0U};
    std::uint64_t logonEpoch{9U};
    std::optional<Generation> acceptedReconnectEpoch;
    std::optional<IssuedStartAdmission> issuedStartAdmission;
    std::optional<LocalAgentWireRequest> uncertainReconnect;
    unsigned uncertainReconnectAttempts{0U};
    bool pendingConnect{false};
    std::atomic<bool> startupAuthorizationBlocked{false};
    bool startupRestorePending{false};
    bool normalTerminalFreshStart{false};
    bool restartClockTerminalPending{false};
    SessionId coldRecoveryMachineSession{};
    bool lastUserIntentWasStart{false};
    mutable std::array<std::optional<std::vector<std::uint8_t>>, 3U> oracleAuthorityBytes;
    mutable std::optional<WindowsBootstrapProtectionAuthority> oracleAuthorityCache;
    std::optional<JournalRecord> revokedRequest;
    Digest32 revokedRequestDigest{};
    bool negativePublicationFailed{false};
    bool negativePublicationConfirmed{false};
    bool negativeWriteInFlightPastBound{false};
    std::atomic<bool> scopedNegativePublicationInFlight{false};
    bool crashHadRetainedOldAuthority{false};
};

struct AuthorityReadCut {
    std::size_t beforeEvent{0U};
    unsigned ordinal{1U};
    std::string site;
};

struct Coverage {
    std::uint64_t sequences{0U}, steps{0U}, nativeMutations{0U}, violations{0U}, physicalLimitCrashCuts{0U};
    std::vector<std::string> examples;
    std::map<std::string, std::uint64_t> failureNames;
    std::map<std::string, std::uint64_t> physicalLimitFailureNames;
    std::vector<std::string> physicalLimitExamples;
    std::array<std::uint64_t, Names.size()> eventHits{};
    std::array<std::uint64_t, 5U> readFaultHits{};
    std::array<std::uint64_t, 3U> writeFaultHits{};
    std::uint64_t reattachWriteFaultHits{0U};
    std::uint64_t tombstoneFaultHits{0U}, retirementFaultHits{0U}, readbackFaultHits{0U}, writeClockFaultHits{0U};
    std::uint64_t relogons{0U}, receiptPressureRuns{0U}, maintenanceCompletions{0U};
    std::uint64_t bootstrapFailureRuns{0U}, reconnectEpochChecks{0U}, dynamicCrashLosses{0U};
    std::uint64_t reattachReadErrors{0U};
    std::uint64_t nativeNotifications{0U}, deferredNativeNotifications{0U};
    std::uint64_t immutableReconnectReplays{0U};
    std::vector<std::uint64_t> authorityReadOrdinalHits = std::vector<std::uint64_t>(12U, 0U);
    std::map<std::string, std::uint64_t> readFaultSites;
    std::uint64_t authorityCutsPlanned{0U}, authorityCutsHit{0U}, authorityBaselinesFailed{0U};
    std::map<std::string, std::array<std::uint64_t, 3U>> authorityCutSites;
    void run(ProtectionMode mode, unsigned policy, const std::vector<Event>& events,
        const std::optional<AuthorityReadCut>& cut = std::nullopt)
    {
        ++sequences;
        if (cut) {
            ++authorityCutsPlanned;
            auto& site = authorityCutSites[cut->site];
            ++site[0U]; site[2U] = std::max(site[2U], static_cast<std::uint64_t>(cut->ordinal));
        }
        if (std::getenv("DEVOUR_MODEL_TRACE") != nullptr) {
            std::cerr << "TRACE_BEGIN mode=" << static_cast<unsigned>(mode) << " policy=" << policy << " trace=";
            for (const auto event : events) std::cerr << Names[static_cast<std::size_t>(event)] << ',';
            std::cerr << '\n' << std::flush;
        }
        std::unique_ptr<Harness> harness;
        try {
            harness = std::make_unique<Harness>(mode, policy);
            for (std::size_t index = 0U; index < events.size(); ++index) {
                if (cut && cut->beforeEvent == index) harness->injectAuthorityReadError(cut->ordinal);
                harness->step(events[index]);
            }
            harness->step(Event::RestoreDependencies);
            for (unsigned recovery = 0U; recovery != 3U && harness->pendingReconnectReplay(); ++recovery)
                harness->step(Event::Second);
            if (harness->model.requested && (!harness->model.online || harness->model.durableReconnectPending) && !harness->model.stopped) {
                // Recover the existing retained request before Stop can erase
                // its state. This checks replacement liveness in addition to
                // the longstanding post-release Start suffix.
                for (unsigned retry = 0U; retry != 3U && (!harness->model.online || harness->model.durableReconnectPending) && harness->model.requested; ++retry) {
                    harness->step(Event::ReconcileTick);
                    harness->step(Event::Start);
                }
                if (harness->model.requested && (!harness->model.online || harness->model.durableReconnectPending))
                    harness->fail("I4_recovery_suffix_retained_replacement_did_not_reach_Online");
            }
            for (const auto event : {Event::Stop, Event::Second,
                    Event::Start, Event::Stop, Event::Second}) {
                harness->step(event);
                if (event == Event::Start && !harness->model.online)
                    harness->fail("I4_recovery_suffix_Start_did_not_reach_Online");
            }
        } catch (const std::exception& error) {
            ++violations;
            const std::string detail(error.what());
            const auto name = detail.substr(0U, detail.find(' '));
            if (harness && harness->isPhysicalLimitCrashViolation(name)) {
                ++physicalLimitCrashCuts;
                if (physicalLimitFailureNames[name]++ == 0U) physicalLimitExamples.push_back(detail);
            } else if (failureNames[name]++ == 0U) examples.push_back(detail);
        }
        if (harness) {
            if (cut && harness->io.authorityOrdinalFaults != 0U &&
                harness->io.authorityOrdinalFaultStage == Names[static_cast<std::size_t>(events[cut->beforeEvent])]) {
                ++authorityCutsHit; ++authorityCutSites[cut->site][1U];
            }
            steps += harness->steps; nativeMutations += harness->model.mutationChecks;
            for (std::size_t index = 0U; index < eventHits.size(); ++index) eventHits[index] += harness->eventHits[index];
            for (std::size_t index = 0U; index < readFaultHits.size(); ++index)
                readFaultHits[index] += harness->io.readFaultHits[index];
            for (std::size_t index = 0U; index < writeFaultHits.size(); ++index)
                writeFaultHits[index] += harness->io.writeFaultHits[index];
            reattachWriteFaultHits += harness->io.reattachWriteFaultHits;
            tombstoneFaultHits += harness->io.activeStopWriteFailures; retirementFaultHits += harness->io.retirementWriteFailures;
            readbackFaultHits += harness->api->readbackFaultHits;
            writeClockFaultHits += harness->io.writeClockFaultHits;
            relogons += harness->relogons; receiptPressureRuns += harness->receiptPressureRuns;
            maintenanceCompletions += harness->maintenanceCompletions;
            bootstrapFailureRuns += harness->bootstrapFailureRuns; reconnectEpochChecks += harness->reconnectEpochChecks;
            dynamicCrashLosses += harness->dynamicCrashLosses;
            reattachReadErrors += harness->model.reattachReadErrors;
            nativeNotifications += harness->api->notifications;
            deferredNativeNotifications += harness->api->notificationsDeferred;
            immutableReconnectReplays += harness->immutableReconnectReplays;
            if (authorityReadOrdinalHits.size() < harness->io.authorityReadOrdinalHits.size())
                authorityReadOrdinalHits.resize(harness->io.authorityReadOrdinalHits.size());
            for (std::size_t index = 0U; index < harness->io.authorityReadOrdinalHits.size(); ++index)
                authorityReadOrdinalHits[index] += harness->io.authorityReadOrdinalHits[index];
            for (const auto& [site, count] : harness->io.readFaultSites) readFaultSites[site] += count;
        }
    }
};

int physicalLimitControls(const PhysicalLimitClassifierMutation mutation, const std::string_view selected = {})
{
    unsigned passed{0U};
    const auto expectViolationClass = [&](const char* name, auto&& exercise, const bool expectedPhysical,
        const ProtectionMode initialMode = ProtectionMode::Strict) {
        if (!selected.empty() && selected != name) return;
        Harness h(initialMode, 1U);
        h.step(Event::Start);
        bool observed{false};
        try { exercise(h); h.check(); }
        catch (const std::exception& error) {
            const std::string detail(error.what());
            const auto failure = detail.substr(0U, detail.find(' '));
            if (failure != "I1_native_begin_without_fresh_durable_Start" &&
                failure != "I1_native_mutation_rearmed_after_Stop") throw;
            observed = true;
            const bool physical = h.isPhysicalLimitCrashViolation(failure, mutation);
            std::cout << "R3_MODEL_CONTROL " << name << " physicalLimit=" << physical
                << " expected=" << expectedPhysical << " stopped=" << h.model.stopped
                << " negativeWrites=" << h.io.activeStopWrites
                << " failedNegativeWrites=" << h.io.activeStopWriteFailures << '\n';
            if (physical != expectedPhysical || !h.model.stopped)
                throw std::runtime_error(std::string("physical_limit_classification_control_failed:") + name);
        }
        if (!observed) throw std::runtime_error(std::string("physical_limit_violation_control_not_detected:") + name);
        ++passed;
    };
    try {
        expectViolationClass("failed_write_crash", [](Harness& h) {
            h.step(Event::AuthorityOutage); h.step(Event::TombstoneFault); h.step(Event::Stop);
            h.step(Event::RestoreDependencies); h.step(Event::Restart);
        }, true);
        expectViolationClass("in_flight_past_bound_crash", [](Harness& h) {
            struct Gate {
                std::mutex mutex;
                std::condition_variable ready;
                bool abort{false};
                void release() { { const std::lock_guard lock(mutex); abort = true; } ready.notify_all(); }
            };
            const auto gate = std::make_shared<Gate>();
            struct ReleaseOnExit { std::shared_ptr<Gate> gate; ~ReleaseOnExit() { gate->release(); } } release{gate};
            h.io.negativePublicationGate = [gate] {
                std::unique_lock lock(gate->mutex);
                gate->ready.wait(lock, [&] { return gate->abort; });
                // Model process loss at the captured cut: the unfinished
                // operation never publishes bytes into the restarted image.
                return WindowsProtectionStateFileIoError::StorageFailure;
            };
            h.step(Event::AuthorityOutage);
            const auto started = std::chrono::steady_clock::now();
            auto stopping = std::async(std::launch::async, [&] { h.step(Event::Stop); });
            if (stopping.wait_for(1500ms) != std::future_status::ready) {
                gate->release(); stopping.get();
                throw std::runtime_error("in_flight_model_Stop_exceeded_1500_ms");
            }
            stopping.get();
            if (h.io.activeStopWriteFailures != 0U || h.io.activeStopWrites != 0U)
                throw std::runtime_error("in_flight_model_cut_already_completed");
            h.captureInFlightNegativeCrashCut(started);
            std::cout << "R3_MODEL_IN_FLIGHT elapsedMs=" << std::chrono::duration_cast<std::chrono::milliseconds>(
                std::chrono::steady_clock::now() - started).count() << " confirmedNegative=0 failedWritesAtCut=0\n";
            gate->release();
            h.step(Event::RestoreDependencies); h.step(Event::Restart);
        }, true);
        expectViolationClass("failed_terminal_write_crash", [](Harness& h) {
            h.step(Event::AuthorityOutage); h.step(Event::Normal);
            h.step(Event::Offline); h.step(Event::NearDeadline);
            // The deadline tick can make its bounded first attempt and then
            // pending-lifecycle attempts. Fail every publication before the
            // crash; a recovered later negative would make this cut safe.
            h.step(Event::TombstoneFault); h.step(Event::TombstoneFault); h.step(Event::TombstoneFault);
            h.step(Event::Second); h.step(Event::RestoreDependencies);
            MemoryIo image;
            image.files = h.io.files;
            WindowsProtectionStateStore independent(image);
            const auto cut = readWindowsBootstrapProtectionAuthority(independent, true);
            if (h.io.activeStopWrites != 0U || h.io.activeStopWriteFailures == 0U ||
                !cut.authenticated() || !cut.state.loaded() || cut.ownerStopRequested() ||
                windowsProtectionOwnerStopRequested(*cut.state.record) ||
                windowsBootstrapProtectionHasNoConnectionRequest(*cut.state.record))
                throw std::runtime_error("terminal_physical_cut_has_durable_negative_or_no_failed_write");
            h.step(Event::Restart);
        }, true, ProtectionMode::Normal);
        expectViolationClass("outside_crash_class", [](Harness& h) {
            h.step(Event::Stop); (void)h.native->beginConnectionProtection();
        }, false);
        expectViolationClass("healthy_bounded_write_old_Online", [](Harness& h) {
            const auto oldOnline = h.io.files;
            h.step(Event::Stop);
            if (h.io.activeStopWrites == 0U || h.io.activeStopWriteFailures != 0U)
                throw std::runtime_error("healthy_bounded_write_control_did_not_confirm_first_publication");
            // A healthy first bounded negative write makes this crash
            // resurrection a defect even when old authentic bytes return.
            h.io.files = oldOnline;
            h.step(Event::Restart);
        }, false);
        expectViolationClass("higher_generation_positive_without_Start", [](Harness& h) {
            h.step(Event::AuthorityOutage); h.step(Event::TombstoneFault); h.step(Event::Stop);
            h.step(Event::RestoreDependencies);
            const auto authority = h.store.loadReadOnly();
            if (!authority.loaded() || windowsBootstrapProtectionHasNoConnectionRequest(*authority.record))
                throw std::runtime_error("higher_generation_control_missing_old_positive_authority");
            auto unauthorized = *authority.record;
            ++unauthorized.generation.value;
            ++unauthorized.generationFloor;
            // Deliberately manufacture a valid authenticated positive record
            // in the same owner/session without issuing a new Start. It is
            // outside the old request whose negative write was lost.
            if (!validProtectionJournalRecord(unauthorized) ||
                !h.store.saveRecord(unauthorized, authority.stamp).saved())
                throw std::runtime_error("higher_generation_control_publication_failed");
            h.step(Event::Restart);
        }, false);
        expectViolationClass("failed_write_then_confirmed_negative_old_Online", [](Harness& h) {
            const auto oldOnline = h.io.files;
            h.step(Event::AuthorityOutage); h.step(Event::TombstoneFault); h.step(Event::Stop);
            h.step(Event::RestoreDependencies); h.step(Event::ReconcileTick);
            MemoryIo image;
            image.files = h.io.files;
            WindowsProtectionStateStore independent(image);
            const auto confirmed = readWindowsBootstrapProtectionAuthority(independent, true);
            if (h.io.activeStopWriteFailures == 0U || !confirmed.authenticated() || !confirmed.state.loaded() ||
                (!windowsProtectionOwnerStopRequested(*confirmed.state.record) &&
                    !windowsBootstrapProtectionHasNoConnectionRequest(*confirmed.state.record)))
                throw std::runtime_error("failed_write_control_has_no_confirmed_main_negative");
            // Deliberately resurrect the authentic pre-Stop bytes after a
            // later main publication confirmed the negative authority. The
            // earlier failed write cannot forgive this new resurrection.
            h.io.files = oldOnline;
            h.step(Event::Restart);
        }, false);
        if (selected.empty()) for (const bool terminalNormal : {false, true}) {
            Harness h(terminalNormal ? ProtectionMode::Normal : ProtectionMode::Strict, 1U);
            h.step(Event::Start);
            if (terminalNormal) {
                h.step(Event::AuthorityOutage); h.step(Event::Normal); h.step(Event::Offline);
                h.step(Event::NearDeadline); h.step(Event::Second); h.step(Event::RestoreDependencies);
            } else h.step(Event::Stop);
            if (h.io.activeStopWrites == 0U || !h.model.stopped)
                throw std::runtime_error("healthy_bounded_write_crash_control_did_not_publish");
            h.step(Event::Restart);
            if (!h.model.stopped || h.api->anyBlock())
                throw std::runtime_error("healthy_bounded_write_crash_rearmed_old_request");
            std::cout << "R3_MODEL_CONTROL healthy_bounded_write_crash terminalNormal=" << terminalNormal
                << " stopped=1 confirmedNegative=1 PASS\n";
        }
        if (passed == 0U) throw std::runtime_error("unknown_physical_limit_control");
        std::cout << "PASS r3_physical_limit_controls=" << passed
            << " healthyCrashControls=" << (selected.empty() ? 2U : 0U) << '\n';
        return 0;
    } catch (const std::exception& error) {
        std::cerr << "FAIL r3_physical_limit_controls " << error.what() << '\n';
        return 1;
    }
}

void explore(Coverage& coverage, ProtectionMode mode, unsigned policy, std::vector<Event>& prefix, unsigned remaining)
{
    coverage.run(mode, policy, prefix);
    if (remaining == 0U) return;
    for (const auto event : ExhaustiveEvents) { prefix.push_back(event); explore(coverage, mode, policy, prefix, remaining - 1U); prefix.pop_back(); }
}
}

int main(int argc, char** argv)
{
    const auto started = std::chrono::steady_clock::now();
    if (argc >= 2 && std::string(argv[1]) == "--r3-physical-limit-controls") {
        auto mutation = PhysicalLimitClassifierMutation::None;
        std::string selected;
        for (int index = 2; index < argc; ++index) {
            const std::string argument(argv[index]);
            if (argument == "--mutate-blanket-classification") mutation = PhysicalLimitClassifierMutation::Blanket;
            else if (argument == "--mutate-forget-confirmed-negative") mutation = PhysicalLimitClassifierMutation::ForgetConfirmedNegative;
            else if (argument == "--mutate-reject-physical") mutation = PhysicalLimitClassifierMutation::RejectPhysical;
            else if (argument.starts_with("--control=")) selected = argument.substr(10U);
            else { std::cerr << "FAIL unknown_physical_limit_control_argument\n"; return 1; }
        }
        return physicalLimitControls(mutation, selected);
    }
    if (argc == 5 && std::string(argv[1]) == "--minimize") {
        const std::string mode(argv[2]);
        const auto selectedMode = mode == "strict" ? ProtectionMode::Strict : mode == "normal"
            ? ProtectionMode::Normal : ProtectionMode::NoBlocking;
        const auto policy = static_cast<unsigned>(std::stoul(argv[3]));
        std::vector<std::string> events;
        std::istringstream input(argv[4]); std::string name;
        while (std::getline(input, name, ',')) events.push_back(name);
        const auto replay = [&](const std::vector<std::string>& selected) {
            try {
                Harness h(selectedMode, policy);
                for (const auto& event : selected) {
                    const auto found = std::ranges::find(Names, event);
                    if (found != Names.end()) h.step(static_cast<Event>(std::distance(Names.begin(), found)));
                    else {
                        constexpr std::string_view prefix{"AuthorityReadError"};
                        if (!event.starts_with(prefix)) throw std::runtime_error("unknown trace event: " + event);
                        h.injectAuthorityReadError(static_cast<unsigned>(std::stoul(event.substr(prefix.size()))));
                    }
                }
                return std::string{};
            } catch (const std::exception& error) { return std::string(error.what()); }
        };
        const auto initial = replay(events);
        if (initial.empty()) { std::cout << "PASS no_counterexample_to_minimize\n"; return 0; }
        const auto target = initial.substr(0U, initial.find(' '));
        const auto originalSize = events.size();
        for (std::size_t width = std::max<std::size_t>(1U, events.size() / 2U);; width /= 2U) {
            for (std::size_t begin = 0U; begin < events.size();) {
                auto candidate = events;
                candidate.erase(candidate.begin() + begin, candidate.begin() + std::min(events.size(), begin + width));
                const auto result = replay(candidate);
                if (!result.empty() && result.substr(0U, result.find(' ')) == target) events = std::move(candidate);
                else ++begin;
            }
            if (width == 1U) break;
        }
        std::cout << "MINIMIZED originalEvents=" << originalSize << " events=" << events.size() << " replay=";
        for (std::size_t i = 0U; i < events.size(); ++i) std::cout << (i == 0U ? "" : ",") << events[i];
        std::cout << '\n' << "COUNTEREXAMPLE " << replay(events) << '\n';
        return 1;
    }
    if (argc == 5 && std::string(argv[1]) == "--trace") {
        try {
            const std::string mode(argv[2]);
            Harness h(mode == "strict" ? ProtectionMode::Strict : mode == "normal"
                ? ProtectionMode::Normal : ProtectionMode::NoBlocking, static_cast<unsigned>(std::stoul(argv[3])));
            std::istringstream input(argv[4]); std::string name;
            while (std::getline(input, name, ',')) {
                const auto found = std::ranges::find(Names, name);
                if (found == Names.end()) {
                    constexpr std::string_view ordinalPrefix{"AuthorityReadError"};
                    if (!name.starts_with(ordinalPrefix)) throw std::runtime_error("unknown trace event: " + name);
                    h.injectAuthorityReadError(static_cast<unsigned>(std::stoul(name.substr(ordinalPrefix.size()))));
                } else h.step(static_cast<Event>(std::distance(Names.begin(), found)));
            }
            std::cout << "PASS single_trace " << h.describe() << '\n'; return 0;
        } catch (const std::exception& error) {
            std::cerr << "COUNTEREXAMPLE " << error.what() << '\n'; return 1;
        }
    }
    Coverage coverage;
    if (physicalLimitControls(PhysicalLimitClassifierMutation::None) != 0) return 1;
    unsigned negativeControls{7U};
    const auto rejects = [&negativeControls](auto&& mutation, const std::string& expected) {
        try {
            Harness h(ProtectionMode::Normal, 1U);
            h.step(Event::Start);
            mutation(h);
            h.check();
        } catch (const std::exception& error) {
            if (std::string(error.what()).find(expected) != std::string::npos) { ++negativeControls; return; }
            throw;
        }
        throw std::runtime_error("negative control was not detected: " + expected);
    };
    try {
        rejects([](Harness& h) { h.step(Event::Reconnect); (void)h.api->removeOwnedPolicy(); },
            "I2_native_mutation_exposed_selected_traffic");
        rejects([](Harness& h) { h.step(Event::Reconnect); (void)h.api->removeOwnedBlocks(); },
            "I2_native_mutation_exposed_selected_traffic");
        rejects([](Harness& h) {
            const auto before = *h.api->state;
            h.step(Event::Stop);
            // Mutate the authorization layer deliberately: a correct native
            // interruption now rejects the old G control's bare late write.
            // Remove metadata and reset its clean latch through the real API
            // contract, then publish the stale pre-Stop image without owner
            // admission. The independent oracle must still reject that arm.
            (void)h.api->removeOwnedPolicy();
            (void)h.api->resetBlockingInterruptionAfterCleanup();
            (void)h.api->reconcileAtomically(before);
        },
            "I1_native_mutation_rearmed_after_Stop");
        rejects([](Harness& h) {
            h.step(Event::Stop);
            (void)h.native->beginConnectionProtection();
        }, "I1_native_begin_without_fresh_durable_Start");
        {
            Harness h(ProtectionMode::NoBlocking, 1U);
            h.step(Event::Start); h.step(Event::Reconnect);
            if (!h.api->removeOwnedGlobalBlocks() || !h.api->observeOwnedGlobalBlocksAbsent() ||
                h.api->observeOwnedBlocksAbsent() || !h.api->selectiveBlock())
                throw std::runtime_error("fake_contract_global_removal_or_full_absence_scope");
            h.check();
            MemoryIo io;
            if (io.readOwnerStopProtected(1024U).error != WindowsProtectionStateFileIoError::NotFound)
                throw std::runtime_error("fake_contract_absence_is_not_NotFound");
            io.journalReadFaults = 1U; io.journalReadFaultTarget = 2U;
            if (io.readOwnerStopProtected(1024U).error != WindowsProtectionStateFileIoError::Unavailable)
                throw std::runtime_error("fake_contract_ownerStop_error_hidden_as_NotFound");
            h.model.clockTrusted = false;
            const auto clock = h.native->trustedClock();
            if (clock.trusted || clock.bootElapsedMs != 0U || !isZeroDigest(clock.bootIdDigest))
                throw std::runtime_error("fake_contract_untrusted_clock_is_not_zero_runtime_sample");
        }
        for (const auto mode : {ProtectionMode::Normal, ProtectionMode::Strict}) {
            for (const unsigned policy : {0U, 1U}) {
                Harness h(mode, policy);
                h.step(Event::Start); h.step(Event::Reconnect);
                const bool shouldSurvive = mode == ProtectionMode::Strict || policy != 0U;
                const bool lostDynamic = h.api->crashProcess();
                if (h.api->anyBlock() != shouldSurvive || lostDynamic == shouldSurvive)
                    throw std::runtime_error("fake_contract_crash_did_not_preserve_only_persistent_policy");
            }
        }
    } catch (const std::exception& error) { std::cerr << "FAIL oracle_negative_control " << error.what() << '\n'; return 1; }
    for (const auto mode : {ProtectionMode::NoBlocking, ProtectionMode::Normal, ProtectionMode::Strict}) {
        for (unsigned policy = 0U; policy != 4U; ++policy) {
            std::vector<Event> prefix;
            explore(coverage, mode, policy, prefix, 3U);
            for (const auto seed : Seeds) {
                std::mt19937 random(seed);
                std::vector<Event> events;
                for (unsigned index = 0U; index != 128U; ++index)
                    events.push_back(static_cast<Event>(random() % RandomAlphabetSize));
                coverage.run(mode, policy, events);
            }
            // Longer causally meaningful paths complement unconstrained
            // generation and ensure every liveness predicate has a trigger.
            coverage.run(mode, policy, {Event::Start, Event::Reconnect, Event::Second, Event::Reconnect,
                Event::Second, Event::Restart, Event::Deadline, Event::Stop, Event::Start});
            coverage.run(mode, policy, {Event::Start, Event::LostReconnectReply, Event::Strict,
                Event::Deadline, Event::NoBlocking, Event::FailedStart, Event::Stop, Event::Start});
            coverage.run(mode, policy, {Event::Start, Event::ReadFault, Event::WriteFault,
                Event::Stop, Event::RestartReadFault, Event::Second, Event::Start});
            coverage.run(mode, policy, {Event::Start, Event::TombstoneFault, Event::Stop,
                Event::Second, Event::Restart, Event::Start});
            coverage.run(mode, policy, {Event::Start, Event::Stop, Event::Second,
                Event::Normal, Event::Strict, Event::Second});
            coverage.run(mode, policy, {Event::Start, Event::Reconnect, Event::Normal,
                Event::Second, Event::Deadline, Event::Start});
            coverage.run(mode, policy, {Event::Start, Event::Reconnect, Event::Strict,
                Event::Normal, Event::Deadline, Event::Start});
            coverage.run(mode, policy, {Event::Start, Event::StopUnreadableBootstrapCrash,
                Event::Second, Event::Start});
            coverage.run(mode, policy, {Event::PendingStart, Event::Second, Event::Deadline, Event::Stop, Event::Second, Event::Start});
            coverage.run(mode, policy, {Event::Start, Event::Stop, Event::Second, Event::ReadbackFault,
                Event::PendingStart, Event::Second, Event::Stop, Event::Second, Event::Start});
            coverage.run(mode, policy, {Event::WriteRecordFault, Event::Start, Event::Second, Event::Stop, Event::Second, Event::Start});
            coverage.run(mode, policy, {Event::WriteCompletedFloorFault, Event::Start, Event::Restart, Event::Stop, Event::Second, Event::Start});
            coverage.run(mode, policy, {Event::Start, Event::ReadRecordFault, Event::Restart, Event::Stop, Event::Second, Event::Start});
            coverage.run(mode, policy, {Event::Start, Event::WriteFault, Event::TombstoneFault,
                Event::Stop, Event::Restart, Event::Stop, Event::Second, Event::Start});
            coverage.run(mode, policy, {Event::Start, Event::Reconnect, Event::Strict,
                Event::Deadline, Event::Normal, Event::Stop, Event::Second, Event::Start});
            coverage.run(mode, policy, {Event::Foreign, Event::StopUnreadableBootstrapCrash, Event::Foreign,
                Event::TombstoneFault, Event::WriteFault, Event::RestartReadFault, Event::Stop});
            coverage.run(mode, policy, {Event::ReadFault, Event::Start, Event::RestartReadFault});
            coverage.run(mode, policy, {Event::TombstoneFault, Event::PendingStart, Event::Split,
                Event::Stop, Event::Restart, Event::Stop, Event::Start});
            coverage.run(mode, policy, {Event::Split, Event::Strict, Event::Split, Event::Split,
                Event::FailedStart, Event::ReadFault, Event::NoBlocking, Event::Strict});
            coverage.run(mode, policy, {Event::TombstoneFault, Event::PendingStart, Event::Split,
                Event::Stop, Event::Normal, Event::Restart, Event::Normal});
            coverage.run(mode, policy, {Event::Split, Event::Strict, Event::Split, Event::Split,
                Event::FailedStart, Event::ReadbackFault, Event::ReadFault, Event::Restart,
                Event::NoBlocking, Event::Strict});
            coverage.run(mode, policy, {Event::NoBlocking, Event::ToggleUnmanagedEngine, Event::Start,
                Event::LostReconnectReply, Event::Start, Event::Stop, Event::Start});
            coverage.run(mode, policy, {Event::NoBlocking, Event::ToggleUnmanagedEngine, Event::PendingStart,
                Event::RestartReadFault, Event::Start});
            coverage.run(mode, policy, {Event::NoBlocking, Event::ToggleUnmanagedEngine, Event::FailedStart,
                Event::Restart, Event::Start});
            coverage.run(mode, policy, {Event::NoBlocking, Event::ToggleUnmanagedEngine, Event::Start,
                Event::AutomaticDisconnect, Event::Restart, Event::Start});
            coverage.run(mode, policy, {Event::NoBlocking, Event::ToggleUnmanagedEngine, Event::Start,
                Event::Reconnect, Event::ToggleUnmanagedEngine, Event::Start});
            coverage.run(mode, policy, {Event::NoBlocking, Event::ToggleUnmanagedEngine, Event::Start,
                Event::ReadbackFault, Event::AutomaticDisconnect, Event::RestartReadFault, Event::Start});
            coverage.run(mode, policy, {Event::NoBlocking, Event::ToggleUnmanagedEngine, Event::Start,
                Event::Stop, Event::NoBlocking, Event::Start});
            coverage.run(mode, policy, {Event::NoBlocking, Event::ToggleUnmanagedEngine, Event::PendingStart,
                Event::StopUnreadableBootstrapCrash, Event::Start});
            coverage.run(mode, policy, {Event::NoBlocking, Event::ToggleUnmanagedEngine, Event::Start,
                Event::LegacyRelease, Event::Restart, Event::Start});
            coverage.run(mode, policy, {Event::NoBlocking, Event::Start,
                Event::LegacyRelease, Event::Strict, Event::Start});
            coverage.run(mode, policy, {Event::NoBlocking, Event::ToggleUnmanagedEngine, Event::Start,
                Event::AutomaticDisconnect, Event::LegacyRelease, Event::Restart, Event::Start});
            coverage.run(mode, policy, {Event::NoBlocking, Event::ToggleUnmanagedEngine, Event::FailedStart,
                Event::LegacyRelease, Event::Second, Event::Start});
            coverage.run(mode, policy, {Event::Normal, Event::PendingStart, Event::Deadline,
                Event::LateConnect, Event::Start});
            coverage.run(mode, policy, {Event::Normal, Event::Start, Event::Reconnect, Event::Deadline,
                Event::LateConnect, Event::Start});
            coverage.run(mode, policy, {Event::Normal, Event::FailedStart, Event::Deadline,
                Event::LateConnect, Event::Restart, Event::LateConnect, Event::Start});
            coverage.run(mode, policy, {Event::Normal, Event::PendingStart, Event::UntrustedClock, Event::Second,
                Event::Deadline, Event::RestoreDependencies, Event::LateConnect, Event::Start});
            coverage.run(mode, policy, {Event::Normal, Event::PendingStart, Event::UntrustedClock, Event::Normal,
                Event::NearDeadline, Event::Second, Event::RestoreDependencies, Event::Start});
            coverage.run(mode, policy, {Event::Normal, Event::Start, Event::Reconnect, Event::UntrustedClock, Event::Second,
                Event::Deadline, Event::RestoreDependencies, Event::LateConnect, Event::Start});
            coverage.run(mode, policy, {Event::Normal, Event::Start, Event::Reconnect, Event::WriteFaultWithClockLoss,
                Event::Start, Event::Second, Event::Deadline, Event::RestoreDependencies, Event::LateConnect, Event::Start});
            coverage.run(mode, policy, {Event::Normal, Event::PendingStart, Event::WriteFaultWithClockLoss,
                Event::Start, Event::Second, Event::Deadline, Event::RestoreDependencies, Event::LateConnect, Event::Start});
            // H has an independent corpus. The unchanged G alphabet/seeds and
            // depth-3 exhaustive space above remain reproducible.
            for (const auto seed : HSeeds) {
                std::mt19937 random(seed);
                std::vector<Event> events;
                for (unsigned index = 0U; index != 128U; ++index)
                    events.push_back(static_cast<Event>(random() % Names.size()));
                coverage.run(mode, policy, events);
            }
            const std::array<std::vector<Event>, 5U> lifecyclePrefixes{{{}, {Event::Start},
                {Event::PendingStart}, {Event::Start, Event::Reconnect}, {Event::Start, Event::Stop}}};
            constexpr std::array authorityConsumers{Event::Start, Event::Reconnect, Event::Stop,
                Event::Normal, Event::Restart, Event::BootstrapFailure, Event::Maintenance};
            auto authorityPrefixes = std::vector<std::vector<Event>>(lifecyclePrefixes.begin(), lifecyclePrefixes.end());
            authorityPrefixes.push_back({Event::Start, Event::Relogon});
            authorityPrefixes.push_back({Event::Start, Event::ReceiptPressure, Event::Reconnect});
            authorityPrefixes.push_back({Event::NoBlocking, Event::ToggleUnmanagedEngine, Event::PendingStart});
            for (std::size_t phase = 0U; phase < authorityPrefixes.size(); ++phase) {
                const auto& lifecycle = authorityPrefixes[phase];
                for (const auto consumer : authorityConsumers) {
                    const auto site = "m" + std::to_string(static_cast<unsigned>(mode)) + "p" + std::to_string(policy) +
                        "s" + std::to_string(phase) + ':' + Names[static_cast<std::size_t>(consumer)];
                    coverage.authorityCutSites.try_emplace(site);
                    if (phase == 5U) for (const auto suffix : {":delayedDeadline", ":ownerStop", ":maintenance"})
                        coverage.authorityCutSites.try_emplace(site + suffix);
                    std::uint64_t primitiveReads = 0U;
                    try {
                        Harness baseline(mode, policy);
                        for (const auto event : lifecycle) baseline.step(event);
                        const auto before = baseline.io.readCalls;
                        baseline.step(consumer);
                        primitiveReads = baseline.io.readCalls - before;
                    } catch (const std::exception&) {
                        // An invalid fault-free causal baseline cannot be used
                        // as evidence that all of its read sites were swept.
                        ++coverage.authorityBaselinesFailed;
                        auto baselineEvents = lifecycle; baselineEvents.push_back(consumer);
                        coverage.run(mode, policy, baselineEvents);
                        continue;
                    }
                    // Measure first, then inject at EVERY reached primitive
                    // record/floor/Stop read. The first12 names remain in the
                    // seeded corpus; directed cuts have no arbitrary depth cap.
                    for (unsigned ordinal = 1U; ordinal <= primitiveReads; ++ordinal) {
                        auto events = lifecycle;
                        events.push_back(consumer);
                        events.insert(events.end(), {Event::Second, Event::Restart, Event::RestoreDependencies, Event::Second});
                        coverage.run(mode, policy, events, AuthorityReadCut{lifecycle.size(), ordinal, site});
                        if (phase == 5U) {
                            auto delayed = lifecycle;
                            delayed.insert(delayed.end(), {consumer, Event::Deadline, Event::RestoreDependencies,
                                Event::Restart, Event::Second});
                            coverage.run(mode, policy, delayed,
                                AuthorityReadCut{lifecycle.size(), ordinal, site + ":delayedDeadline"});
                            auto stopped = lifecycle;
                            stopped.insert(stopped.end(), {consumer, Event::Stop, Event::Second, Event::Restart});
                            coverage.run(mode, policy, stopped,
                                AuthorityReadCut{lifecycle.size(), ordinal, site + ":ownerStop"});
                            auto maintained = lifecycle;
                            maintained.insert(maintained.end(), {consumer, Event::Maintenance, Event::Restart, Event::Second});
                            coverage.run(mode, policy, maintained,
                                AuthorityReadCut{lifecycle.size(), ordinal, site + ":maintenance"});
                        }
                    }
                }
            }
            for (const auto& lifecycle : lifecyclePrefixes) {
                // Depth-2 H class composition, appended to each causal state.
                // Maintenance, relogon and pressure must interact with the
                // rest of the lifecycle, rather than isolated hand-picked tests.
                for (const auto first : HEvents) for (const auto second : HEvents) {
                    auto events = lifecycle;
                    events.insert(events.end(), {first, second, Event::Restart, Event::Second});
                    coverage.run(mode, policy, events);
                }
            }
            coverage.run(mode, policy, {Event::Start, Event::Stop, Event::OwnerStopReadFault,
                Event::Restart, Event::Second, Event::Start});
            coverage.run(mode, policy, {Event::Start, Event::Stop, Event::OwnerStopFloorReadFault,
                Event::Restart, Event::Second, Event::Start});
            coverage.run(mode, policy, {Event::Start, Event::Relogon, Event::WriteFault,
                Event::Reconnect, Event::Second, Event::RestoreDependencies, Event::Second});
            coverage.run(mode, policy, {Event::Normal, Event::Start, Event::WriteRecordFault,
                Event::Restart, Event::NearDeadline, Event::UntrustedClock, Event::Second, Event::Second,
                Event::Second, Event::RestoreDependencies, Event::Start});
            coverage.run(mode, policy, {Event::Normal, Event::Start, Event::WriteRecordFault,
                Event::Restart, Event::NearDeadline, Event::AuthorityOutage, Event::Second, Event::Second,
                Event::Second, Event::RestoreDependencies, Event::Start});
            coverage.run(mode, policy, {Event::Start, Event::Relogon, Event::Reconnect,
                Event::Start, Event::Reconnect, Event::Deadline, Event::Start});
            coverage.run(mode, policy, {Event::Start, Event::ReceiptPressure, Event::Relogon,
                Event::Reconnect, Event::ReceiptPressure, Event::Restart, Event::Start});
            coverage.run(mode, policy, {Event::Start, Event::Reconnect, Event::BootstrapFailure,
                Event::ReceiptPressure, Event::Upgrade, Event::Strict, Event::Restart, Event::Start,
                Event::Reconnect, Event::Downgrade, Event::Restart, Event::Start});
            coverage.run(mode, policy, {Event::Start, Event::Reconnect, Event::ReattachReadOutage,
                Event::Restart, Event::Second, Event::Stop, Event::Restart, Event::RestoreDependencies, Event::Start});
            coverage.run(mode, policy, {Event::PendingStart, Event::AuthorityOutage, Event::Restart,
                Event::NativeNotification, Event::Second, Event::NativeNotification,
                Event::RestoreDependencies, Event::Second, Event::NativeNotification, Event::Start});
            const auto sameMode = mode == ProtectionMode::Normal ? Event::Normal :
                mode == ProtectionMode::Strict ? Event::Strict : Event::NoBlocking;
            coverage.run(mode, policy, {Event::Start, Event::AuthorityOutage, sameMode, Event::Offline,
                Event::NearDeadline, Event::Second, Event::Second, Event::RestoreDependencies, Event::Restart});
            coverage.run(mode, policy, {Event::Start, Event::ReattachReadOutage, Event::Offline,
                Event::NearDeadline, Event::Second, Event::Second, Event::RestoreDependencies, Event::Restart});
            coverage.run(mode, policy, {Event::StopUnreadableBootstrapCrash, Event::WriteFault,
                Event::FailedStart, Event::RestoreDependencies, Event::Restart, Event::Start});
            coverage.run(mode, policy, {Event::FailedStart, Event::Stop, Event::Split, Event::Split,
                Event::Restart, Event::Start});
            // A newer, unrelated cleanup stamp is not proof that this Start
            // published its own request. Keep the preceding Stop authoritative.
            coverage.run(mode, policy, {Event::Foreign, Event::TombstoneFault, Event::WriteRecordFault,
                Event::StopUnreadableBootstrapCrash, Event::RestoreDependencies, Event::AuthorityRead5, Event::Start});
            // Desired selectors can change while admission is fenced. Until
            // accepted, preserve the existing request's original scope.
            coverage.run(mode, policy, {Event::PendingStart, Event::AuthorityRead4, Event::NoBlocking, Event::Split});
            coverage.run(mode, policy, {Event::NoBlocking, Event::ToggleUnmanagedEngine, Event::Normal,
                Event::Stop, Event::AuthorityRead5, Event::Start});
            coverage.run(mode, policy, {Event::NoBlocking, Event::Split, Event::Split, Event::Split,
                Event::FailedStart, Event::ReadbackFault, Event::Split});
            coverage.run(mode, policy, {Event::Normal, Event::Start, Event::AuthorityOutage, Event::Normal,
                Event::Offline, Event::NearDeadline, Event::Second, Event::Second,
                Event::RestoreDependencies, Event::Restart});
            coverage.run(mode, policy, {Event::Normal, Event::Start, Event::Reconnect, Event::AuthorityOutage,
                Event::Normal, Event::NearDeadline, Event::Second, Event::Second,
                Event::RestoreDependencies, Event::Restart});
            // Failed independent negative publications keep the same hard
            // invariant as owner Stop; a later healthy lane must persist the
            // exact negative authority before crash reconstruction.
            coverage.run(mode, policy, {Event::Normal, Event::Start, Event::AuthorityOutage, Event::Normal,
                Event::Offline, Event::NearDeadline, Event::TombstoneFault, Event::Second,
                Event::RestoreDependencies, Event::Restart});
            // Main authority remains unreadable while the independent lane
            // recovers. The original coordinator must retry the exact Stop;
            // no main repair tick is inserted before crash reconstruction.
            coverage.run(mode, policy, {Event::Start, Event::AuthorityOutage,
                Event::TombstoneFault, Event::TombstoneFault, Event::Stop,
                Event::ReconcileTick, Event::ReconcileTick, Event::RestoreDependencies,
                Event::Restart, Event::Start});
            // A pending terminal Normal cannot be discarded by a RAM-only
            // Stop supersession. Both initially failed publications recover
            // through the independent Stop lane before the immediate crash.
            coverage.run(mode, policy, {Event::Normal, Event::Start, Event::AuthorityOutage,
                Event::Normal, Event::Offline, Event::NearDeadline, Event::TombstoneFault,
                Event::TombstoneFault, Event::Second, Event::TombstoneFault,
                Event::TombstoneFault, Event::Stop, Event::ReconcileTick,
                Event::ReconcileTick, Event::RestoreDependencies, Event::Restart,
                Event::Start});
        }
    }
    const auto milliseconds = std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - started).count();
    std::cout << "MODEL depth=3 alphabet=" << ExhaustiveEvents.size() << " modes=3 policies=4 seeds=";
    for (const auto seed : Seeds) std::cout << seed << ',';
    std::cout << " randomAlphabet=" << RandomAlphabetSize << " causalAlphabet=" << Names.size()
        << " HclassDepth=2 Hclasses=" << HEvents.size() << " HcausalPrefixes=5 authorityPrefixes=8 authorityConsumers=7"
        << " authorityVariantPrefixes=1 authorityVariantSuffixes=3"
        << " authorityMaxOrdinal=" << coverage.authorityReadOrdinalHits.size() << " Hseeds=";
    for (const auto seed : HSeeds) std::cout << seed << ',';
    std::cout
        << " randomLength=128 recoverySuffixLength=6 pendingReconnectRecoveryTicks=3 retainedRecoveryAttempts=3 sequences=" << coverage.sequences << " completedSteps=" << coverage.steps
        << " nativeMutationChecks=" << coverage.nativeMutations << " violations=" << coverage.violations
        << " negativeControls=" << negativeControls << " physicalLimitCrashCuts=" << coverage.physicalLimitCrashCuts
        << " unexpectedViolations=" << (coverage.violations - coverage.physicalLimitCrashCuts) << " elapsedMs=" << milliseconds << '\n';
    std::cout << "FAULT_HITS journalReadRecord=" << coverage.readFaultHits[0U] << " journalReadFloor=" << coverage.readFaultHits[1U]
        << " ownerStopRead=" << coverage.readFaultHits[2U]
        << " reattachReadRecord=" << coverage.readFaultHits[3U] << " reattachReadFloor=" << coverage.readFaultHits[4U]
        << " writePreparedFloor=" << coverage.writeFaultHits[0U] << " writeRecord=" << coverage.writeFaultHits[1U]
        << " writeCompletedFloor=" << coverage.writeFaultHits[2U] << " tombstone=" << coverage.tombstoneFaultHits
        << " retirement=" << coverage.retirementFaultHits << " nativeReadback=" << coverage.readbackFaultHits
        << " writeClockLoss=" << coverage.writeClockFaultHits << " reattachWrite=" << coverage.reattachWriteFaultHits << '\n';
    std::cout << "H_CLASS_HITS relogons=" << coverage.relogons << " receiptPressure=" << coverage.receiptPressureRuns
        << " maintenanceCompleted=" << coverage.maintenanceCompletions << " bootstrapFailure=" << coverage.bootstrapFailureRuns
        << " exactReconnectEpochChecks=" << coverage.reconnectEpochChecks << " authorityOrdinalHits=";
    for (const auto count : coverage.authorityReadOrdinalHits) std::cout << count << ',';
    std::cout << '\n' << "AUTHORITY_FAULT_SITES";
    for (const auto& [site, count] : coverage.readFaultSites) std::cout << ' ' << site << '=' << count;
    std::cout << '\n';
    std::cout << "AUTHORITY_SWEEP planned=" << coverage.authorityCutsPlanned << " actualHits=" << coverage.authorityCutsHit
        << " causalSites=" << coverage.authorityCutSites.size() << " failedBaselines=" << coverage.authorityBaselinesFailed;
    for (const auto& [site, counts] : coverage.authorityCutSites)
        std::cout << ' ' << site << '=' << counts[1U] << '/' << counts[0U] << ":max" << counts[2U];
    std::cout << '\n';
    std::cout << "CRASH_NATIVE_CONTRACT dynamicBlockSessionLosses=" << coverage.dynamicCrashLosses
        << " reattachReadErrors=" << coverage.reattachReadErrors << " notifications=" << coverage.nativeNotifications
        << " deferredNotifications=" << coverage.deferredNativeNotifications
        << " immutableReconnectReplays=" << coverage.immutableReconnectReplays << '\n';
    std::cout << "EVENT_HITS";
    for (std::size_t index = 0U; index < Names.size(); ++index) std::cout << ' ' << Names[index] << '=' << coverage.eventHits[index];
    std::cout << '\n';
    for (const auto& [name, count] : coverage.physicalLimitFailureNames)
        std::cout << "PHYSICAL_LIMIT_CRASH_CUT " << name << " count=" << count << '\n';
    for (const auto& example : coverage.physicalLimitExamples) std::cout << "PHYSICAL_LIMIT_EXAMPLE " << example << '\n';
    for (const auto& [name, count] : coverage.failureNames) std::cerr << "VIOLATION " << name << " count=" << count << '\n';
    for (const auto& example : coverage.examples) std::cerr << "COUNTEREXAMPLE " << example << '\n';
    if (milliseconds > 110'000) { std::cerr << "FAIL model_runtime_budget_110_seconds\n"; return 1; }
    if (coverage.authorityCutsPlanned != coverage.authorityCutsHit || coverage.authorityBaselinesFailed != 0U) {
        std::cerr << "FAIL model_authority_read_sweep_incomplete\n"; return 1;
    }
    if (std::ranges::any_of(coverage.readFaultHits, [](const auto count) { return count == 0U; }) ||
        std::ranges::any_of(coverage.authorityReadOrdinalHits, [](const auto count) { return count == 0U; }) ||
        coverage.relogons == 0U || coverage.receiptPressureRuns == 0U || coverage.maintenanceCompletions == 0U ||
        coverage.bootstrapFailureRuns == 0U || coverage.reconnectEpochChecks == 0U ||
        coverage.nativeNotifications == 0U || coverage.deferredNativeNotifications == 0U ||
        std::ranges::any_of(coverage.writeFaultHits, [](const auto count) { return count == 0U; }) ||
        coverage.tombstoneFaultHits == 0U || coverage.retirementFaultHits == 0U || coverage.readbackFaultHits == 0U ||
        coverage.writeClockFaultHits == 0U) {
        std::cerr << "FAIL model_fault_injection_not_exercised\n"; return 1;
    }
    return coverage.violations == coverage.physicalLimitCrashCuts ? 0 : 1;
}
