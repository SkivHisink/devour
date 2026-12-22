#include "agent/WindowsClientUserContract.h"
#include "agent/LocalAgentWire.h"
#include "agent/ProtectionJournalCodec.h"

#include "profile/OpenSslCrypto.h"

#include <array>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <iostream>
#include <memory>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace devour::agent {
class DiagnosticActorTestFixture {
public:
    class Lifetime final : public IDiagnosticActorLifetime {
    public:
        explicit Lifetime(bool alive) : alive_(alive) { }
        [[nodiscard]] bool alive() const noexcept override { return alive_; }
    private:
        bool alive_{false};
    };

    static AuthenticatedDiagnosticActor make(
        AuthenticatedDiagnosticActor::OwnerKey owner,
        const std::uint64_t epoch,
        const bool alive,
        AuthenticatedDiagnosticActor::OwnerKey principal,
        AuthenticatedDiagnosticActor::OwnerKey logon)
    {
        return AuthenticatedDiagnosticActor(
            owner, epoch, std::make_shared<Lifetime>(alive), principal, logon);
    }
};
} // namespace devour::agent

namespace {
using namespace devour::agent;
using namespace devour::agent::protection;

constexpr std::string_view SidA = "S-1-5-21-1111111111-2222222222-3333333333-1001";
constexpr std::string_view SidB = "S-1-5-21-1111111111-2222222222-3333333333-1002";
constexpr std::uint64_t Epoch = 44U;

void expect(const bool condition, const std::string& message)
{
    if (!condition) throw std::runtime_error(message);
}

AuthenticatedDiagnosticActor::OwnerKey digest(char fill)
{
    AuthenticatedDiagnosticActor::OwnerKey value{};
    value.fill(static_cast<std::uint8_t>(fill));
    return value;
}

SessionId session(const std::uint8_t seed)
{
    SessionId value{};
    for (std::size_t i = 0U; i < value.size(); ++i) value[i] = static_cast<std::uint8_t>(seed + i + 1U);
    return value;
}

std::string hex(const std::array<std::uint8_t, 32U>& value)
{
    constexpr char h[] = "0123456789abcdef";
    std::string out;
    out.reserve(64U);
    for (const auto byte : value) {
        out.push_back(h[(byte >> 4U) & 0xfU]);
        out.push_back(h[byte & 0xfU]);
    }
    return out;
}

std::array<std::uint8_t, 32U> independentPrincipalDigest(std::string_view sid)
{
    std::string bytes("Devour protection principal v1");
    bytes.push_back('\0');
    bytes.push_back(static_cast<char>(sid.size() & 0xffU));
    bytes.push_back(static_cast<char>((sid.size() >> 8U) & 0xffU));
    for (const char ch : sid) {
        bytes.push_back(ch);
        bytes.push_back('\0');
    }
    const auto sha = devour::profile::sha256(bytes);
    expect(sha.has_value(), "fixture sha256 failed");
    return *sha;
}

WindowsClientUserPolicy policy()
{
    WindowsClientUserPolicy p;
    p.allowedSids = {std::string(SidA), std::string(SidB)};
    p.knownSids = {std::string(SidA), std::string(SidB)};
    p.legacySid = std::string(SidA);
    p.epoch = Epoch;
    return p;
}

AuthenticatedDiagnosticActor actorFor(std::string_view sid, char logon = 'l', bool alive = true, std::uint64_t epoch = Epoch)
{
    return DiagnosticActorTestFixture::make(
        digest('o'), epoch, alive, windowsUserPrincipalDigest(sid), digest(logon));
}

JournalRecord recordOwnedBy(std::string_view sid, const AuthenticatedDiagnosticActor& actor)
{
    JournalRecord r;
    r.phase = ProtectionPhase::OnlineProtected;
    r.generation = {.machineSessionId = session(20U), .value = 7U};
    r.owner.principalDigest = windowsUserPrincipalDigest(sid);
    r.owner.logonDigest = actor.logonKey();
    r.owner.authorizationEpoch = actor.authorizationEpoch();
    expect(validProtectionJournalRecord(r), "owned journal fixture is invalid");
    return r;
}

JournalRecord idleReleasedBy(std::string_view sid, const AuthenticatedDiagnosticActor& actor)
{
    JournalRecord r;
    r.phase = ProtectionPhase::IdleOpen;
    r.generation.value = 9U;
    r.owner.principalDigest = windowsUserPrincipalDigest(sid);
    r.owner.logonDigest = actor.logonKey();
    r.owner.authorizationEpoch = actor.authorizationEpoch();
    r.idempotencyReceiptCount = 1U;
    r.idempotencyReceipts[0].generation = r.generation;
    r.idempotencyReceipts[0].command = ProtectionCommandKind::Release;
    r.idempotencyReceipts[0].result = ProtectionError::None;
    r.idempotencyReceipts[0].completed = true;
    return r;
}

JournalRecord retiredOwnerAfterRelease()
{
    JournalRecord r;
    r.phase = ProtectionPhase::IdleOpen;
    r.generation.machineSessionId = session(20U);
    r.generation.value = 10U;
    r.generationFloor = 9U;
    r.idempotencyReceiptCount = 1U;
    r.idempotencyReceipts[0].generation = r.generation;
    --r.idempotencyReceipts[0].generation.value;
    r.idempotencyReceipts[0].command = ProtectionCommandKind::Release;
    r.idempotencyReceipts[0].result = ProtectionError::None;
    r.idempotencyReceipts[0].completed = true;
    r.idempotencyReceipts[0].idempotency.keyDigest = digest('k');
    r.idempotencyReceipts[0].idempotency.requestDigest = digest('q');
    r.idempotencyReceipts[0].responseDigest = digest('r');
    return r;
}

void canonicalSidValidation()
{
    expect(isCanonicalWindowsUserSid(SidA), "valid local user SID rejected");
    for (const std::string invalid : {
             "s-1-5-21-1111111111-2222222222-3333333333-1001",
             "S-1-5-21-0111111111-2222222222-3333333333-1001",
             "S-1-5-21-1111111111-2222222222-3333333333-0",
             "S-1-5-21-1111111111-2222222222-3333333333-4294967296",
             "S-1-5-32-544",
             "S-1-5-21-1111111111-2222222222-3333333333-1001-9",
             "S-1-5-21-1111111111-2222222222-3333333333-10A1"}) {
        expect(!isCanonicalWindowsUserSid(invalid), "malformed SID accepted: " + invalid);
    }
}

void multiSzCodecBoundsAndCanonicalShape()
{
    const std::vector<std::string> sids{std::string(SidA), std::string(SidB)};
    const auto encoded = encodeWindowsUserSidMultiSz(std::span<const std::string>(sids.data(), sids.size()));
    expect(encoded.size() > 2U && encoded[encoded.size() - 1U] == u'\0' && encoded[encoded.size() - 2U] == u'\0',
           "REG_MULTI_SZ missing exact double NUL");
    const auto decoded = decodeWindowsUserSidMultiSz(std::span<const char16_t>(encoded.data(), encoded.size()));
    expect(decoded.has_value() && *decoded == sids, "REG_MULTI_SZ roundtrip failed");

    auto missingFinal = encoded;
    missingFinal.pop_back();
    expect(!decodeWindowsUserSidMultiSz(std::span<const char16_t>(missingFinal.data(), missingFinal.size())),
           "missing final NUL accepted");

    auto duplicate = std::vector<std::string>{std::string(SidA), std::string(SidA)};
    expect(encodeWindowsUserSidMultiSz(std::span<const std::string>(duplicate.data(), duplicate.size())).empty(),
           "duplicate SID encoded");

    std::vector<std::string> tooMany;
    for (int i = 0; i < 33; ++i) {
        tooMany.push_back("S-1-5-21-1111111111-2222222222-3333333333-" + std::to_string(2000 + i));
    }
    expect(encodeWindowsUserSidMultiSz(std::span<const std::string>(tooMany.data(), tooMany.size())).empty(),
           "oversized SID allowlist encoded");

    std::vector<char16_t> nonAscii{u'S', u'-', u'1', u'-', u'\u0100', u'\0', u'\0'};
    expect(!decodeWindowsUserSidMultiSz(std::span<const char16_t>(nonAscii.data(), nonAscii.size())),
           "non-ASCII SID accepted");
}

void policyCodecIsStrictAndDeterministic()
{
    const auto p = policy();
    expect(validWindowsClientUserPolicy(p), "valid policy rejected");
    const auto bytes = encodeWindowsClientUserPolicy(p);
    expect(!bytes.empty(), "valid policy did not encode");
    const auto decoded = decodeWindowsClientUserPolicy(std::span<const std::uint8_t>(bytes.data(), bytes.size()));
    expect(decoded.has_value() && decoded->allowedSids == p.allowedSids && decoded->knownSids == p.knownSids &&
               decoded->legacySid == p.legacySid && decoded->epoch == p.epoch,
           "policy roundtrip mismatch");

    std::string text(bytes.begin(), bytes.end());
    text.insert(text.begin(), ' ');
    expect(!decodeWindowsClientUserPolicy(std::span<const std::uint8_t>(
               reinterpret_cast<const std::uint8_t*>(text.data()), text.size())),
           "non-canonical whitespace accepted");

    auto bad = p;
    bad.allowedSids.push_back("S-1-5-21-1111111111-2222222222-3333333333-9009");
    expect(!validWindowsClientUserPolicy(bad), "allowed SID absent from known catalog accepted");

    bad = p;
    bad.legacySid = "S-1-5-21-1111111111-2222222222-3333333333-9009";
    expect(!validWindowsClientUserPolicy(bad), "legacy SID absent from known catalog accepted");

    bad = p;
    bad.epoch = 0U;
    expect(!validWindowsClientUserPolicy(bad), "zero policy epoch accepted");

    bad = p;
    bad.knownSids.push_back(std::string(SidA));
    expect(!validWindowsClientUserPolicy(bad), "duplicate known SID accepted");
}

void digestsMatchNativePrincipalDomainAndScopeDomain()
{
    expect(windowsUserPrincipalDigest(SidA) == independentPrincipalDigest(SidA),
           "principal digest does not match native domain/UTF-16LE evidence layout");
    const auto expectedScope = devour::profile::sha256(std::string("devour-windows-user-scope-v1:") + std::string(SidA));
    expect(expectedScope.has_value(), "fixture scope sha failed");
    expect(windowsUserScopeDigest(SidA) == hex(*expectedScope), "scope digest mismatch");
    expect(windowsUserScopeDigest("S-1-5-32-544").empty(), "invalid SID produced scope digest");
}

void actorAdmissionRequiresPolicyLocalProofAndLiveActor()
{
    const auto p = policy();
    const auto a = actorFor(SidA);
    expect(windowsUserActorAdmitted(p, SidA, a, true), "valid actor rejected");
    expect(!windowsUserActorAdmitted(p, SidA, a, false), "native SidTypeUser proof bypass accepted");
    expect(!windowsUserActorAdmitted(p, SidB, a, true), "principal digest for different SID accepted");
    expect(!windowsUserActorAdmitted(p, SidA, actorFor(SidA, 'l', false), true), "dead held actor accepted");
    expect(!windowsUserActorAdmitted(p, SidA, actorFor(SidA, 'l', true, Epoch + 1U), true), "wrong epoch accepted");

    auto p2 = p;
    p2.allowedSids = {std::string(SidB)};
    expect(!windowsUserActorAdmitted(p2, SidA, a, true), "SID outside allowlist admitted");
}

void commandAdmissionIsolatesOwnersAndGenerations()
{
    expect(windowsUserCommandForAgentCommand(LocalAgentCommand::StageLocalKeys) == WindowsUserCommand::ScopeStage,
        "local key staging acquired machine network mutation authority");
    expect(windowsUserCommandForAgentCommand(LocalAgentCommand::SetDiagnosticsLogging) == WindowsUserCommand::ScopeIdentity,
        "the log switch acquired machine network mutation authority");
    const auto p = policy();
    const auto a = actorFor(SidA, 'a');
    const auto b = actorFor(SidB, 'b');
    const auto activeA = recordOwnedBy(SidA, a);

    expect(admitWindowsUserCommand(p, SidB, b, activeA, WindowsUserCommand::ScopeStage, 0U, false, false) ==
               WindowsUserAdmission::Allowed,
           "B scope stage blocked while A owns machine");
    expect(admitWindowsUserCommand(p, SidB, b, activeA, WindowsUserCommand::ReadNetwork, 7U, false, false) ==
               WindowsUserAdmission::MachineBusy,
           "B read of A-owned network was not redacted as busy");
    expect(admitWindowsUserCommand(p, SidB, b, activeA, WindowsUserCommand::ReadNetwork, 6U, false, false) ==
               WindowsUserAdmission::MachineBusy,
           "B stale read of A-owned network leaked generation instead of busy");
    expect(admitWindowsUserCommand(p, SidB, b, activeA, WindowsUserCommand::MutateNetwork, 7U, false, false) ==
               WindowsUserAdmission::MachineBusy,
           "B mutation of A-owned network was not busy");
    expect(admitWindowsUserCommand(p, SidA, a, activeA, WindowsUserCommand::MutateNetwork, 7U, false, false) ==
               WindowsUserAdmission::Allowed,
           "exact A owner mutation rejected");
    expect(admitWindowsUserCommand(p, SidA, a, activeA, WindowsUserCommand::MutateNetwork, 6U, false, false) ==
               WindowsUserAdmission::StaleGeneration,
           "stale generation did not fail closed");

    const auto sameSidNewLogon = actorFor(SidA, 'z');
    expect(admitWindowsUserCommand(p, SidA, sameSidNewLogon, activeA, WindowsUserCommand::ReadNetwork, 7U, false, false) ==
               WindowsUserAdmission::Allowed,
           "current admitted same-SID relogon could not observe its existing tunnel");
    expect(admitWindowsUserCommand(p, SidA, sameSidNewLogon, activeA, WindowsUserCommand::Reattach, 7U, false, false) ==
               WindowsUserAdmission::Allowed,
           "same-SID reattach with new logon rejected");

    auto missingSession = activeA;
    missingSession.generation.machineSessionId = {};
    expect(!validProtectionJournalRecord(missingSession), "owned zero-session negative fixture is valid");
    for (const auto command : {WindowsUserCommand::ReadNetwork, WindowsUserCommand::MutateNetwork}) {
        expect(admitWindowsUserCommand(p, SidA, sameSidNewLogon, missingSession, command, 7U, false, false) !=
                   WindowsUserAdmission::Allowed,
               "same-SID relogon bypassed the owned journal's machine-session proof");
    }

    auto nextEpochPolicy = p;
    nextEpochPolicy.epoch = Epoch + 1U;
    const auto sameSidNextEpoch = actorFor(SidA, 'n', true, nextEpochPolicy.epoch);
    expect(admitWindowsUserCommand(nextEpochPolicy, SidA, sameSidNextEpoch, activeA, WindowsUserCommand::Reattach, 7U, false, false) ==
               WindowsUserAdmission::Allowed,
           "same-SID reattach after policy epoch rotation rejected");
    expect(admitWindowsUserCommand(nextEpochPolicy, SidA, sameSidNextEpoch, activeA, WindowsUserCommand::MutateNetwork, 7U, false, false) ==
               WindowsUserAdmission::Allowed,
           "current admitted same-SID epoch could not enter durable reattachment for its owned tunnel");

    expect(admitWindowsUserCommand(p, SidA, a, activeA, static_cast<WindowsUserCommand>(255U), 7U, false, false) ==
               WindowsUserAdmission::Unauthorized,
           "unknown command enum accepted");
}

void idleHandoffRequiresCleanReleaseProof()
{
    const auto p = policy();
    const auto a = actorFor(SidA, 'a');
    const auto b = actorFor(SidB, 'b');
    auto released = idleReleasedBy(SidA, a);

    expect(canWindowsUserIdleHandoff(released, true, true), "clean released idle record not handoff-capable");
    expect(admitWindowsUserCommand(p, SidB, b, released, WindowsUserCommand::Connect, 9U, true, true) ==
               WindowsUserAdmission::Allowed,
           "B could not acquire after completed clean release");

    released.idempotencyReceiptCount = 0U;
    expect(!canWindowsUserIdleHandoff(released, true, true), "idle handoff accepted without release receipt");
    expect(admitWindowsUserCommand(p, SidB, b, released, WindowsUserCommand::Connect, 9U, true, true) ==
               WindowsUserAdmission::CleanupRequired,
           "missing cleanup proof did not require cleanup");

    released = idleReleasedBy(SidA, a);
    released.pendingTransition = PendingTransition{};
    expect(!canWindowsUserIdleHandoff(released, true, true), "pending transition did not block handoff");
    released.pendingTransition.reset();
    released.legacyUnmanagedSession = true;
    expect(!canWindowsUserIdleHandoff(released, true, true), "legacy unmanaged session did not block handoff");
}

void retiredOwnerHandoffRequiresExactPreviousReleaseProof()
{
    auto retired = retiredOwnerAfterRelease();
    expect(canWindowsUserIdleHandoff(retired, true, true), "retired owner handoff proof rejected");

    auto wrongGap = retired;
    wrongGap.generation.value = 11U;
    expect(!canWindowsUserIdleHandoff(wrongGap, true, true), "retired owner gap generation accepted");

    auto wrongSession = retired;
    wrongSession.idempotencyReceipts[0].generation.machineSessionId = session(80U);
    expect(!canWindowsUserIdleHandoff(wrongSession, true, true), "retired owner wrong release session accepted");

    auto failedReceipt = retired;
    failedReceipt.idempotencyReceipts[0].result = ProtectionError::MachineBusy;
    expect(!canWindowsUserIdleHandoff(failedReceipt, true, true), "retired owner failed release receipt accepted");
    failedReceipt = retired;
    failedReceipt.idempotencyReceipts[0].completed = false;
    expect(!canWindowsUserIdleHandoff(failedReceipt, true, true), "retired owner incomplete release receipt accepted");

    expect(!canWindowsUserIdleHandoff(retired, false, true), "retired owner native dirty state accepted");
    expect(!canWindowsUserIdleHandoff(retired, true, false), "retired owner machine debt accepted");

    auto unknown = retired;
    unknown.generation.machineSessionId = {};
    expect(!canWindowsUserIdleHandoff(unknown, true, true), "retired owner unknown session accepted");
    unknown = retired;
    unknown.idempotencyReceiptCount = 0U;
    expect(!canWindowsUserIdleHandoff(unknown, true, true), "retired owner without previous release receipt accepted");
}

void cleanUnownedNetworkReadsNeedCanonicalProofAndNeverAuthorizeMutations()
{
    expect(windowsUserCommandForAgentCommand(LocalAgentCommand::SplitTunnelCapabilities) == WindowsUserCommand::ScopeIdentity,
        "inverse capability negotiation acquired network mutation authority");
    expect(windowsUserCommandForAgentCommand(LocalAgentCommand::ApplicationSplitTunnelCapabilities) == WindowsUserCommand::ScopeIdentity,
        "application capability negotiation acquired network mutation authority");
    expect(windowsUserCommandForAgentCommand(LocalAgentCommand::SetSplitTunnelPolicy) == WindowsUserCommand::Connect,
        "disconnected owner inverse policy lost clean unowned admission");
    const auto p = policy();
    const auto caller = actorFor(SidA);
    const auto canonical = retiredOwnerAfterRelease();
    expect(validProtectionJournalRecord(canonical), "canonical read fixture is invalid");
    for (const auto command : {LocalAgentCommand::SessionStatus, LocalAgentCommand::SessionHealth,
             LocalAgentCommand::GetTunnelRoute, LocalAgentCommand::OpenVpnLanStatus,
             LocalAgentCommand::StandbyHealth, LocalAgentCommand::CounterHealth,
             LocalAgentCommand::EgressHealth, LocalAgentCommand::StandbyHealthProof,
             LocalAgentCommand::DiagnosticCapabilities, LocalAgentCommand::PollConnectionDiagnostic,
             LocalAgentCommand::DiagnosticTunnelRoute}) {
        expect(windowsUserCommandForAgentCommand(command) == WindowsUserCommand::ReadNetwork,
            "a read operation still requires network mutation ownership");
        expect(admitWindowsUserCommand(p, SidA, caller, canonical,
            windowsUserCommandForAgentCommand(command), canonical.generation.value, true, true) == WindowsUserAdmission::Allowed,
            "authenticated read of a canonical clean unowned machine was refused");
    }
    for (const auto command : {LocalAgentCommand::DisconnectSession, LocalAgentCommand::ReleaseProtection,
             LocalAgentCommand::ConnectOpenVpnLan, LocalAgentCommand::PrepareStandby,
             LocalAgentCommand::PromoteStandby, LocalAgentCommand::StartConnectionDiagnostic,
             LocalAgentCommand::CancelConnectionDiagnostic, static_cast<LocalAgentCommand>(255)}) {
        expect(windowsUserCommandForAgentCommand(command) == WindowsUserCommand::MutateNetwork,
            "a mutation or unknown command became a read");
        expect(admitWindowsUserCommand(p, SidA, caller, canonical,
            windowsUserCommandForAgentCommand(command), canonical.generation.value, true, true) != WindowsUserAdmission::Allowed,
            "clean unowned observation authorized a mutation");
    }
    for (unsigned failure = 0U; failure < 10U; ++failure) {
        auto record = canonical;
        switch (failure) {
        case 0U: record.mode = ProtectionMode::Strict; break;
        case 1U: record.pendingTransition = PendingTransition{}; break;
        case 2U: record.legacyUnmanagedSession = true; break;
        case 3U: record.idempotencyReceiptCount = 0U; break;
        case 4U: record.generationFloor = record.generation.value; break;
        case 5U: record = recordOwnedBy(SidB, actorFor(SidB)); break;
        default: break;
        }
        const auto actor = failure == 8U ? actorFor(SidA, 'l', false) : caller;
        const auto admission = admitWindowsUserCommand(p, SidA, actor, record, WindowsUserCommand::ReadNetwork,
            record.generation.value - (failure == 9U ? 1U : 0U), failure != 6U, failure != 7U);
        expect(admission != WindowsUserAdmission::Allowed,
            "unsafe, foreign, stale or unauthenticated read bypassed protection admission: " + std::to_string(failure));
    }
}

void sameSidCanDisableBlockingDuringAnUnfinishedTransition()
{
    const auto p = policy();
    const auto oldOwner = actorFor(SidA, 'a');
    auto pending = recordOwnedBy(SidA, oldOwner);
    pending.phase = ProtectionPhase::ReleasePreparing;
    pending.pendingTransition = PendingTransition{.command = ProtectionCommandKind::Release,
        .targetPhase = ProtectionPhase::IdleOpen, .waitingFor = StageKind::Cleanup,
        .releaseReason = ProtectionReleaseReason::ExplicitOwnerRelease};
    pending.pendingStage = StageReceipt{.stage = StageKind::Cleanup, .generation = pending.generation,
        .stageDigest = digest('s'), .durableCommitted = true};
    expect(validProtectionJournalRecord(pending) && pending.pendingTransition && pending.pendingStage,
        "pending transition regression fixture was not a real valid journal");
    const auto newLogon = actorFor(SidA, 'n');
    expect(canWindowsUserDisableBlocking(p, SidA, newLogon, pending, pending.generation),
        "same enrolled SID could not open internet during its own unfinished transition");
    expect(!canWindowsUserDisableBlocking(p, SidB, actorFor(SidB), pending, pending.generation),
        "another enrolled SID could disable the current owner's protection");
    auto stale = pending.generation; --stale.value;
    expect(!canWindowsUserDisableBlocking(p, SidA, newLogon, pending, stale) &&
        !canWindowsUserDisableBlocking(p, SidA, actorFor(SidA, 'n', false), pending, pending.generation),
        "stale or dead caller received the open-only mode escape");
}

void verifiedMaintenanceAndFreshStoreProduceFencedReleaseHandoffs()
{
    JournalRecord fresh;
    fresh.mode = ProtectionMode::Normal;
    fresh.phase = ProtectionPhase::IdleOpen;
    fresh.generation = {.machineSessionId = session(20U), .value = 1U};
    fresh.generationFloor = 0U;
    const auto initialized = initializeWindowsUserIdleHandoff(fresh, true, true);
    expect(initialized && initialized->generation.value == 2U && initialized->generationFloor == 1U &&
        canWindowsUserIdleHandoff(*initialized, true, true), "fresh clean store did not create an explicit release handoff");
    auto openDefault = fresh;
    openDefault.mode = ProtectionMode::NoBlocking;
    const auto openInitialized = initializeWindowsUserIdleHandoff(openDefault, true, true);
    expect(openInitialized && openInitialized->mode == ProtectionMode::NoBlocking &&
        canWindowsUserIdleHandoff(*openInitialized, true, true),
        "fresh NoBlocking default could not publish its first authenticated handoff");
    expect(!initializeWindowsUserIdleHandoff(fresh, false, true) &&
        !initializeWindowsUserIdleHandoff(fresh, true, false), "fresh handoff accepted missing native or machine-debt proof");

    auto complete = fresh;
    complete.generation.value = 16U; complete.generationFloor = 16U;
    complete.stageReceipts[complete.stageReceiptCount++] = {.stage = StageKind::Cleanup,
        .generation = complete.generation, .stageDigest = digest('m'), .result = ProtectionError::None,
        .durableCommitted = true, .nativeApplied = true};
    expect(!canWindowsUserIdleHandoff(complete, true, true), "maintenance fixture did not reproduce the real fenced empty owner");
    const auto normalized = normalizeWindowsUserMaintenanceHandoff(complete, true, true);
    expect(normalized && normalized->generation.value == 17U && normalized->generationFloor == 16U &&
        normalized->stageReceipts[normalized->stageReceiptCount - 1U].generation == complete.generation &&
        canWindowsUserIdleHandoff(*normalized, true, true), "verified maintenance did not advance the fence with a durable release proof");
    expect(!normalizeWindowsUserMaintenanceHandoff(*normalized, true, true), "already normalized handoff was advanced again");
    expect(!normalizeWindowsUserMaintenanceHandoff(complete, false, true) &&
        !normalizeWindowsUserMaintenanceHandoff(complete, true, false), "maintenance handoff accepted dirty native or machine state");
    for (unsigned mutation = 0U; mutation < 8U; ++mutation) {
        auto refused = complete;
        auto& receipt = refused.stageReceipts[refused.stageReceiptCount - 1U];
        switch (mutation) {
        case 0U: refused.owner = recordOwnedBy(SidA, actorFor(SidA)).owner; refused.mode = ProtectionMode::Strict; break;
        case 1U: refused.pendingTransition = PendingTransition{}; break;
        case 2U: receipt.nativeApplied = false; break;
        case 3U: receipt.durableCommitted = false; break;
        case 4U: receipt.result = ProtectionError::RecoveryRequired; break;
        case 5U: receipt.stageDigest = {}; break;
        case 6U: --receipt.generation.value; break;
        case 7U: refused.stageReceiptCount = 0U; break;
        }
        expect(!normalizeWindowsUserMaintenanceHandoff(refused, true, true),
            "unproven/Strict/pending maintenance state gained a new handoff");
    }
    auto unproven = complete; unproven.stageReceiptCount = 0U;
    expect(!canWindowsUserIdleHandoff(unproven, true, true), "blank empty IdleOpen state gained permission");
    auto legacyAdministrative = complete; legacyAdministrative.mode = ProtectionMode::Strict;
    const auto adopted = normalizeWindowsUserMaintenanceHandoff(legacyAdministrative, true, true);
    expect(adopted && adopted->mode == ProtectionMode::NoBlocking && canWindowsUserIdleHandoff(*adopted, true, true),
        "legacy unowned Strict administrative cleanup could not become a normal fenced handoff");
}

void sameSidRelogonReusesOnlyProvenNormalIdleState()
{
    const auto p = policy(); const auto previous = actorFor(SidA, 'a'); const auto caller = actorFor(SidA, 'b');
    auto released = idleReleasedBy(SidA, previous);
    released.generation.machineSessionId = session(20U);
    released.idempotencyReceipts[0].generation = released.generation;
    released.idempotencyReceipts[0].idempotency = {.keyDigest = digest('k'), .requestDigest = digest('q')};
    for (const auto command : {WindowsUserCommand::ReadNetwork, WindowsUserCommand::Connect, WindowsUserCommand::MutateNetwork}) {
        expect(admitWindowsUserCommand(p, SidA, caller, released, command, released.generation.value, true, true) == WindowsUserAdmission::Allowed,
            "same admitted SID could not recover a clean disconnected previous logon");
        const auto debtAdmission = admitWindowsUserCommand(p, SidA, caller, released, command,
            released.generation.value, true, false);
        expect(command == WindowsUserCommand::ReadNetwork ? debtAdmission == WindowsUserAdmission::Allowed :
                debtAdmission != WindowsUserAdmission::Allowed,
            "same SID observation was blocked or a mutation bypassed native machine debt");
        auto strict = released; strict.mode = ProtectionMode::Strict;
        const auto strictAdmission = admitWindowsUserCommand(p, SidA, caller, strict, command,
            strict.generation.value, true, true);
        expect(strictAdmission == WindowsUserAdmission::Allowed,
            "same SID could not preserve its clean stopped Strict preference through relogon");
    }
    auto active = released; active.phase = ProtectionPhase::OnlineProtected;
    auto nextPolicy = p; ++nextPolicy.epoch;
    const auto currentActor = actorFor(SidA, 'c', true, nextPolicy.epoch);
    expect(admitWindowsUserCommand(nextPolicy, SidA, currentActor, active, WindowsUserCommand::ReadNetwork,
        active.generation.value, false, false) == WindowsUserAdmission::Allowed &&
        admitWindowsUserCommand(nextPolicy, SidA, currentActor, active, WindowsUserCommand::MutateNetwork,
        active.generation.value, false, false) == WindowsUserAdmission::Allowed,
        "current allowed same SID could not inspect/release its settled previous-logon Normal tunnel");
    expect(admitWindowsUserCommand(nextPolicy, SidA, caller, active, WindowsUserCommand::ReadNetwork,
        active.generation.value, false, false) == WindowsUserAdmission::Unauthorized,
        "stale actor epoch was admitted while adopting its old owner's epoch");
}

void sameSidRelogonPreservesSettledNoBlockingRequestedConnection()
{
    const auto p = policy(); const auto previous = actorFor(SidA, 'a'); const auto caller = actorFor(SidA, 'b');
    auto requested = recordOwnedBy(SidA, previous);
    requested.mode = ProtectionMode::NoBlocking;
    requested.phase = ProtectionPhase::IdleOpen;
    requested.idempotencyReceiptCount = 1U;
    requested.idempotencyReceipts[0] = {.idempotency = {.keyDigest = digest('k'), .requestDigest = digest('q')},
        .generation = requested.generation, .command = ProtectionCommandKind::DisconnectProtected,
        .deadlineElapsedMs = RetainedReconnectDeadline, .completed = true};
    expect(validProtectionJournalRecord(requested) && canWindowsUserSamePrincipalRelogon(requested, false, false),
        "settled NoBlocking requested connection was mistaken for an unproven idle handoff");
    for (const auto command : {WindowsUserCommand::Connect, WindowsUserCommand::MutateNetwork, WindowsUserCommand::Reattach})
        expect(admitWindowsUserCommand(p, SidA, caller, requested, command, requested.generation.value, false, false) ==
            WindowsUserAdmission::Allowed, "same admitted SID could not reattach its NoBlocking request");
    expect(admitWindowsUserCommand(p, SidB, actorFor(SidB), requested, WindowsUserCommand::Connect,
        requested.generation.value, false, false) != WindowsUserAdmission::Allowed,
        "NoBlocking relogon request granted a different principal handoff");
    auto unsafe = requested; unsafe.pendingTransition = PendingTransition{};
    expect(!canWindowsUserSamePrincipalRelogon(unsafe, false, false), "unfinished NoBlocking request granted settled relogon");
    unsafe = requested; unsafe.legacyUnmanagedSession = true;
    expect(!canWindowsUserSamePrincipalRelogon(unsafe, false, false), "unmanaged NoBlocking request bypassed relogon checks");
    unsafe = requested; unsafe.idempotencyReceipts[0].deadlineElapsedMs = 0U;
    expect(!canWindowsUserSamePrincipalRelogon(unsafe, false, false), "idle NoBlocking without requested ledger granted relogon");
    unsafe = requested; unsafe.mode = ProtectionMode::Strict;
    expect(!canWindowsUserSamePrincipalRelogon(unsafe, false, false), "idle Strict acquired NoBlocking request exception");
}

void stoppedStrictPreferenceAllowsOnlyProvenSamePrincipalRelogon()
{
    const auto p = policy(); const auto previous = actorFor(SidA, 'a'); const auto caller = actorFor(SidA, 'b');
    auto stopped = idleReleasedBy(SidA, previous);
    stopped.mode = ProtectionMode::Strict; stopped.modeExplicitlyChosen = true;
    stopped.generation.machineSessionId = session(20U);
    stopped.idempotencyReceipts[0].generation = stopped.generation;
    stopped.idempotencyReceipts[0].idempotency = {.keyDigest = digest('k'), .requestDigest = digest('q')};
    expect(validProtectionJournalRecord(stopped), "stopped Strict preference fixture invalid");
    const auto original = digestJournalRecord(stopped);
    for (const auto command : {WindowsUserCommand::Connect, WindowsUserCommand::MutateNetwork, WindowsUserCommand::Reattach}) {
        expect(admitWindowsUserCommand(p, SidA, caller, stopped, command, stopped.generation.value, true, true) ==
            WindowsUserAdmission::Allowed, "clean stopped Strict preference blocked the same principal after relogon");
        expect(admitWindowsUserCommand(p, SidB, actorFor(SidB), stopped, command, stopped.generation.value, true, true) !=
            WindowsUserAdmission::Allowed, "same-principal Strict preference exception granted another SID a handoff");
        expect(admitWindowsUserCommand(p, SidA, caller, stopped, command, stopped.generation.value - 1U, true, true) ==
            WindowsUserAdmission::StaleGeneration, "stopped Strict relogon bypassed captured generation fence");
    }
    expect(stopped.mode == ProtectionMode::Strict && digestJournalRecord(stopped) == original,
        "same-principal stopped relogon mutated the Strict preference or invented a request");
    expect(!canWindowsUserIdleHandoff(stopped, true, true), "different-principal Strict handoff gate was weakened");
    expect(!canWindowsUserSamePrincipalRelogon(stopped, false, true) &&
        !canWindowsUserSamePrincipalRelogon(stopped, true, false), "unknown native or machine debt granted stopped Strict relogon");
    auto unsafe = stopped; unsafe.pendingTransition = PendingTransition{};
    expect(!canWindowsUserSamePrincipalRelogon(unsafe, true, true), "unfinished Stop granted canonical Strict relogon");
    unsafe = stopped; unsafe.recoveryDeadlineElapsedMs = 55'000U;
    expect(!canWindowsUserSamePrincipalRelogon(unsafe, true, true), "unretired connection lease granted canonical Strict relogon");
    unsafe = stopped; unsafe.idempotencyReceipts[0].deadlineElapsedMs = RetainedReconnectDeadline;
    expect(!canWindowsUserSamePrincipalRelogon(unsafe, true, true), "retained Strict request was confused with stopped preference");
}

void downgradeRequiresExplicitSingleKnownSidAndCleanMachine()
{
    auto p = policy();
    expect(!canWindowsUsersDowngrade(p, SidA, true, true, true), "multi-user allowlist downgraded without single selection");
    p.allowedSids = {std::string(SidA)};
    expect(canWindowsUsersDowngrade(p, SidA, true, true, true), "valid explicit downgrade rejected");
    expect(!canWindowsUsersDowngrade(p, SidB, true, true, true), "wrong selected SID accepted for downgrade");
    expect(!canWindowsUsersDowngrade(p, SidA, false, true, true), "dirty scopes accepted for downgrade");
    expect(!canWindowsUsersDowngrade(p, SidA, true, false, true), "dirty machine accepted for downgrade");
    expect(!canWindowsUsersDowngrade(p, SidA, true, true, false), "non-normalized strict pause accepted for downgrade");
}

void strictSameSidRelogonKeepsModeAndOwnerIsolation()
{
    const auto p = policy();
    const auto old = actorFor(SidA, 'a');
    const auto caller = actorFor(SidA, 'b');
    for (const auto phase : {ProtectionPhase::OnlineProtected, ProtectionPhase::ConnectingProtected,
            ProtectionPhase::DisconnectedProtected, ProtectionPhase::RecoveryProtected, ProtectionPhase::SafeModeProtected}) {
        auto record = recordOwnedBy(SidA, old);
        record.mode = ProtectionMode::Strict; record.modeExplicitlyChosen = true; record.phase = phase;
        expect(validProtectionJournalRecord(record), "Strict owned journal fixture is invalid");
        const auto original = digestJournalRecord(record);
        expect(original != Digest32{}, "Strict fixture did not produce a valid journal proof");
        for (const auto command : {WindowsUserCommand::ReadNetwork, WindowsUserCommand::Connect, WindowsUserCommand::MutateNetwork}) {
            expect(admitWindowsUserCommand(p, SidA, caller, record, command, record.generation.value, false, false) ==
                WindowsUserAdmission::Allowed, "same admitted SID relogon rejected solely because Strict is selected");
            expect(admitWindowsUserCommand(p, SidB, actorFor(SidB), record, command, record.generation.value, false, false) ==
                WindowsUserAdmission::MachineBusy, "Strict owner was handed to another allowed SID");
            expect(admitWindowsUserCommand(p, SidA, caller, record, command, record.generation.value - 1U, false, false) ==
                WindowsUserAdmission::StaleGeneration, "Strict relogon bypassed generation fencing");
        }
        expect(record.mode == ProtectionMode::Strict && digestJournalRecord(record) == original,
            "same-SID admission changed protection intent or journal proof");
        expect(admitWindowsUserCommand(p, SidA, actorFor(SidA, 'b', false), record,
            WindowsUserCommand::MutateNetwork, record.generation.value, false, false) == WindowsUserAdmission::Unauthorized,
            "dead same-SID caller gained Strict control");
    }
}

void legacyRollbackRetiresOwnerAndPreservesGenerationHistory()
{
    auto old=idleReleasedBy(SidA,actorFor(SidA));
    old.generation.machineSessionId=session(40U);old.generationFloor=old.generation.value-1U;
    old.idempotencyReceipts[0].generation=old.generation;
    old.idempotencyReceipts[0].idempotency={digest('i'),digest('r')};
    old.clockAnchor={digest('b'),10000U,2000000000U,true};
    expect(validProtectionJournalRecord(old),"rollback source fixture invalid");
    const auto normalized=normalizeWindowsUserRollbackOwner(old,true,true);
    expect(normalized && normalized->owner==PrincipalIdentity{} && normalized->generation.value==old.generation.value+1U &&
        normalized->generationFloor==old.generation.value && normalized->idempotencyReceiptCount==old.idempotencyReceiptCount &&
        normalized->idempotencyReceipts[0].generation==old.idempotencyReceipts[0].generation &&
        normalized->idempotencyReceipts[0].idempotency==old.idempotencyReceipts[0].idempotency &&
        normalized->idempotencyReceipts[0].completed,"rollback lost history or retained owner");
    const auto bytes=encodeProtectionJournal(*normalized);
    expect(bytes.error==ProtectionError::None,"frozen unchanged C6 codec rejected normalized record");
    const auto decoded=decodeProtectionJournal(std::span(bytes.bytes.data(),bytes.size));
    expect(decoded.error==ProtectionError::None && decoded.record.owner==PrincipalIdentity{},"normalized owner failed codec roundtrip");
    // The old single-SID path uses epoch 1. It must acquire B without C11
    // handoff/reattach support, while the old A record refuses that actor.
    ProtectionCommand acquire{.kind=ProtectionCommandKind::Acquire,
        .actor={{windowsUserPrincipalDigest(SidB),digest('n'),1U},digest('p'),true},
        .expected=normalized->generation,.idempotency={digest('x'),digest('y')}};
    expect(reduceProtection(old,acquire,old.clockAnchor).error==ProtectionError::MachineBusy,"old owner did not reproduce downgrade blocker");
    expect(reduceProtection(decoded.record,acquire,old.clockAnchor).error==ProtectionError::None,"legacy B epoch1 cannot acquire normalized lease");
    const auto repeated=normalizeWindowsUserRollbackOwner(*normalized,true,true);
    expect(repeated && digestJournalRecord(*repeated)==digestJournalRecord(*normalized),"rollback retirement not idempotent");
    expect(!normalizeWindowsUserRollbackOwner(old,false,true) && !normalizeWindowsUserRollbackOwner(old,true,false),"unknown native debt accepted");
    auto bad=old;bad.idempotencyReceipts[0].completed=false;
    expect(!normalizeWindowsUserRollbackOwner(bad,true,true),"unproven release accepted");
    bad=old;bad.phase=ProtectionPhase::OnlineProtected;
    expect(!normalizeWindowsUserRollbackOwner(bad,true,true),"active owner retired for downgrade");
    bad=old;bad.generation.value=std::numeric_limits<std::uint64_t>::max();
    bad.idempotencyReceipts[0].generation=bad.generation;
    expect(!normalizeWindowsUserRollbackOwner(bad,true,true),"generation overflow accepted");
}

} // namespace

void staleAccountProjection() {
    const auto original=policy();
    const auto bytes=encodeWindowsClientUserPolicy(original);
    const auto projected=projectWindowsActiveUsers(original,[](std::string_view sid){return sid==SidB;});
    expect(projected.activeSids==std::vector<std::string>{std::string(SidB)},"stale A denied healthy B");
    expect(projected.excludedScopeDigests==std::vector<std::string>{windowsUserScopeDigest(SidA)},"exclusion audit missing");
    expect(bytes==encodeWindowsClientUserPolicy(original),"projection changed persisted epoch/floors/known scopes");
    const auto none=projectWindowsActiveUsers(original,[](auto){return false;});
    expect(none.activeSids.empty() && none.excludedScopeDigests.size()==2,"all stale must exclude individually");
    expect(!windowsUserActorAdmitted(original,SidA,actorFor(SidA),false),"disabled account still authorized");
    expect(windowsUserActorAdmitted(original,SidB,actorFor(SidB),true),"healthy B rejected");
}

int main()
{
    const std::vector<std::pair<std::string, std::function<void()>>> tests{
        {"same SID relogon", sameSidRelogonReusesOnlyProvenNormalIdleState},
        {"same SID NoBlocking requested relogon", sameSidRelogonPreservesSettledNoBlockingRequestedConnection},
        {"same SID stopped Strict preference relogon", stoppedStrictPreferenceAllowsOnlyProvenSamePrincipalRelogon},
        {"Strict same SID relogon preserves mode and ownership", strictSameSidRelogonKeepsModeAndOwnerIsolation},
        {"canonical sid", canonicalSidValidation},
        {"multi sz", multiSzCodecBoundsAndCanonicalShape},
        {"policy codec", policyCodecIsStrictAndDeterministic},
        {"digests", digestsMatchNativePrincipalDomainAndScopeDomain},
        {"actor admission", actorAdmissionRequiresPolicyLocalProofAndLiveActor},
        {"command admission", commandAdmissionIsolatesOwnersAndGenerations},
        {"pending same SID disable blocking", sameSidCanDisableBlockingDuringAnUnfinishedTransition},
        {"idle handoff", idleHandoffRequiresCleanReleaseProof},
        {"retired owner handoff", retiredOwnerHandoffRequiresExactPreviousReleaseProof},
        {"clean unowned network reads", cleanUnownedNetworkReadsNeedCanonicalProofAndNeverAuthorizeMutations},
        {"verified maintenance and fresh handoff", verifiedMaintenanceAndFreshStoreProduceFencedReleaseHandoffs},
        {"downgrade", downgradeRequiresExplicitSingleKnownSidAndCleanMachine},
        {"legacy owner retirement",legacyRollbackRetiresOwnerAndPreservesGenerationHistory},
        {"stale account projection",staleAccountProjection},
    };
    std::size_t passed = 0U;
    for (const auto& [name, test] : tests) {
        try {
            test();
            ++passed;
            std::cout << "[PASS] " << name << '\n';
        } catch (const std::exception& ex) {
            std::cerr << "[FAIL] " << name << ": " << ex.what() << '\n';
        }
    }
    return passed == tests.size() ? 0 : 1;
}






