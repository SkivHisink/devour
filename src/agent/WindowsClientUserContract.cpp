#include "agent/WindowsClientUserContract.h"
#include "agent/LocalAgentWire.h"
#include "agent/SplitTunnelPolicyStore.h"

#include "profile/OpenSslCrypto.h"
#include "agent/ProtectionJournalCodec.h"

#include <algorithm>
#include <charconv>
#include <limits>
#include <nlohmann/json.hpp>
#include <set>
#include <string>
#include <system_error>
#include <utility>

namespace devour::agent {
namespace {
using Json = nlohmann::json;
using Digest32 = std::array<std::uint8_t, 32U>;

bool zero(const Digest32& digest) noexcept
{
    return digest == Digest32{};
}

bool asciiSidChar(const char c) noexcept
{
    return (c >= '0' && c <= '9') || c == '-' || c == 'S';
}

bool parseUint32Canonical(std::string_view text, std::uint32_t& value) noexcept
{
    if (text.empty()) return false;
    if (text.size() > 1U && text.front() == '0') return false;
    if (!std::all_of(text.begin(), text.end(), [](const char c) { return c >= '0' && c <= '9'; })) return false;
    std::uint64_t wide = 0U;
    const auto* first = text.data();
    const auto* last = text.data() + text.size();
    const auto result = std::from_chars(first, last, wide, 10);
    if (result.ec != std::errc{} || result.ptr != last || wide > std::numeric_limits<std::uint32_t>::max()) return false;
    value = static_cast<std::uint32_t>(wide);
    return true;
}

std::vector<std::string_view> split(std::string_view text, const char delimiter)
{
    std::vector<std::string_view> parts;
    std::size_t offset = 0U;
    while (offset <= text.size()) {
        const auto next = text.find(delimiter, offset);
        if (next == std::string_view::npos) {
            parts.push_back(text.substr(offset));
            break;
        }
        parts.push_back(text.substr(offset, next - offset));
        offset = next + 1U;
    }
    return parts;
}

bool contains(const std::vector<std::string>& values, std::string_view needle) noexcept
{
    return std::any_of(values.begin(), values.end(), [&](const std::string& value) { return value == needle; });
}

bool uniqueCanonicalSids(const std::vector<std::string>& sids, const std::size_t maximum, const bool allowEmpty) noexcept
{
    if (!allowEmpty && sids.empty()) return false;
    if (sids.size() > maximum) return false;
    std::set<std::string> seen;
    for (const auto& sid : sids) {
        if (!isCanonicalWindowsUserSid(sid)) return false;
        if (!seen.insert(sid).second) return false;
    }
    return true;
}

std::string hexLower(const Digest32& digest)
{
    constexpr char hex[] = "0123456789abcdef";
    std::string out;
    out.reserve(64U);
    for (const auto byte : digest) {
        out.push_back(hex[(byte >> 4U) & 0xfU]);
        out.push_back(hex[byte & 0xfU]);
    }
    return out;
}

Digest32 shaBytes(const std::string_view bytes) noexcept
{
    const auto digest = profile::sha256(bytes);
    if (!digest || zero(*digest)) return {};
    return *digest;
}

Json policyJson(const WindowsClientUserPolicy& policy)
{
    Json j = Json::object();
    j["allowed"] = policy.allowedSids;
    j["epoch"] = policy.epoch;
    j["known"] = policy.knownSids;
    j["legacy_sid"] = policy.legacySid;
    j["magic"] = std::string(WindowsClientUserPolicyMagic.data(), WindowsClientUserPolicyMagic.size());
    return j;
}

std::optional<WindowsClientUserPolicy> policyFromJson(const Json& j) noexcept
{
    try {
        if (!j.is_object() || j.size() != 5U) return std::nullopt;
        if (!j.contains("allowed") || !j.contains("epoch") || !j.contains("known") ||
            !j.contains("legacy_sid") || !j.contains("magic")) return std::nullopt;
        if (!j.at("magic").is_string() || j.at("magic").get<std::string>() != std::string(WindowsClientUserPolicyMagic.data(), WindowsClientUserPolicyMagic.size())) return std::nullopt;
        if (!j.at("allowed").is_array() || !j.at("known").is_array() ||
            !j.at("legacy_sid").is_string() || !j.at("epoch").is_number_unsigned()) return std::nullopt;
        WindowsClientUserPolicy policy;
        policy.allowedSids = j.at("allowed").get<std::vector<std::string>>();
        policy.knownSids = j.at("known").get<std::vector<std::string>>();
        policy.legacySid = j.at("legacy_sid").get<std::string>();
        policy.epoch = j.at("epoch").get<std::uint64_t>();
        if (!validWindowsClientUserPolicy(policy)) return std::nullopt;
        return policy;
    } catch (...) {
        return std::nullopt;
    }
}

bool exactOwner(
    const protection::PrincipalIdentity& owner,
    const AuthenticatedDiagnosticActor& actor) noexcept
{
    return owner.principalDigest == actor.principalKey() && owner.logonDigest == actor.logonKey() &&
        owner.authorizationEpoch == actor.authorizationEpoch();
}

bool samePrincipalDigest(
    const protection::PrincipalIdentity& owner,
    std::string_view sid) noexcept
{
    return owner.principalDigest == windowsUserPrincipalDigest(sid);
}

bool samePrincipal(
    const protection::PrincipalIdentity& owner,
    std::string_view sid,
    const std::uint64_t epoch) noexcept
{
    return samePrincipalDigest(owner, sid) && owner.authorizationEpoch == epoch;
}

bool emptyOwner(const protection::PrincipalIdentity& owner) noexcept
{
    return zero(owner.principalDigest) && zero(owner.logonDigest) && owner.authorizationEpoch == 0U;
}

bool nonzeroSession(const protection::SessionId& session) noexcept
{
    return std::any_of(session.begin(), session.end(), [](const auto byte) { return byte != 0U; });
}

bool cleanIdleRecord(const protection::JournalRecord& record, const bool nativeCleanOpen, const bool allMachineDebtsClean) noexcept
{
    return record.phase == protection::ProtectionPhase::IdleOpen && record.mode != protection::ProtectionMode::Strict &&
        nativeCleanOpen && allMachineDebtsClean && !record.pendingStage.has_value() &&
        !record.pendingTransition.has_value() && !record.pause.has_value() && !record.recoveryDeadlineElapsedMs.has_value() &&
        !record.legacyUnmanagedSession;
}

bool completedReleaseReceipt(const protection::JournalRecord& record) noexcept
{
    for (std::uint8_t i = 0U; i < record.idempotencyReceiptCount && i < record.idempotencyReceipts.size(); ++i) {
        const auto& receipt = record.idempotencyReceipts[i];
        if (receipt.completed && receipt.command == protection::ProtectionCommandKind::Release &&
            !protection::protectionReceiptIsExplicitOwnerStopMarker(receipt) &&
            receipt.result == protection::ProtectionError::None && receipt.generation == record.generation) {
            return true;
        }
    }
    return false;
}

bool completedPreviousGenerationReleaseReceipt(const protection::JournalRecord& record) noexcept
{
    if (!emptyOwner(record.owner) || record.generation.value == 0U ||
        record.generationFloor != record.generation.value - 1U || !nonzeroSession(record.generation.machineSessionId)) {
        return false;
    }
    protection::Generation previous = record.generation;
    --previous.value;
    for (std::uint8_t i = 0U; i < record.idempotencyReceiptCount && i < record.idempotencyReceipts.size(); ++i) {
        const auto& receipt = record.idempotencyReceipts[i];
        if (receipt.completed && receipt.command == protection::ProtectionCommandKind::Release &&
            !protection::protectionReceiptIsExplicitOwnerStopMarker(receipt) &&
            receipt.result == protection::ProtectionError::None && receipt.generation == previous) {
            return true;
        }
    }
    return false;
}

std::optional<protection::JournalRecord> advanceUnownedCleanHandoff(
    const protection::JournalRecord& record, const std::string_view provenance) noexcept
{
    try {
        if (record.generation.value == (std::numeric_limits<std::uint64_t>::max)() ||
            !nonzeroSession(record.generation.machineSessionId)) return {};
        for (std::size_t i = 0U; i < record.idempotencyReceiptCount; ++i)
            if (!record.idempotencyReceipts[i].completed) return {};
        const auto proof = protection::digestJournalRecord(record);
        if (zero(proof)) return {};
        std::string body(provenance);
        body.append(reinterpret_cast<const char*>(proof.data()), proof.size());
        const auto key = shaBytes(std::string("Devour clean handoff key v1:") + body);
        const auto request = shaBytes(std::string("Devour clean handoff request v1:") + body);
        if (zero(key) || zero(request)) return {};
        auto next = record;
        ++next.generation.value;
        next.generationFloor = record.generation.value;
        const protection::IdempotencyReceipt receipt{
            .idempotency = {.keyDigest = key, .requestDigest = request},
            .generation = record.generation,
            .command = protection::ProtectionCommandKind::Release,
            .result = protection::ProtectionError::None,
            .responseDigest = proof, .completed = true};
        if (!protection::retainProtectionReceipt(next, receipt)) return {};
        return protection::validProtectionJournalRecord(next) ? std::optional{next} : std::nullopt;
    } catch (...) { return {}; }
}

bool generationMatches(const protection::JournalRecord& record, const std::uint64_t capturedGeneration) noexcept
{
    return capturedGeneration != 0U && capturedGeneration == record.generation.value;
}

} // namespace

bool isCanonicalWindowsUserSid(std::string_view sid) noexcept
{
    if (sid.size() < 16U || sid.size() > 184U) return false;
    if (!std::all_of(sid.begin(), sid.end(), asciiSidChar)) return false;
    const auto parts = split(sid, '-');
    if (parts.size() != 8U) return false;
    if (parts[0] != "S" || parts[1] != "1") return false;
    const bool entra=parts[2]=="12"&&parts[3]=="1";
    if (!entra && !(parts[2]=="5"&&parts[3]=="21")) return false;
    bool nonzero=false;
    for (std::size_t index = 4U; index < parts.size(); ++index) {
        std::uint32_t value = 0U;
        if (!parseUint32Canonical(parts[index], value)) return false;
        if (value == 0U && !entra) return false;
        nonzero=nonzero||value!=0U;
    }
    return nonzero;
}

std::optional<std::vector<std::string>> decodeWindowsUserSidMultiSz(std::span<const char16_t> multiSz) noexcept
{
    try {
        if (multiSz.size() < 2U) return std::nullopt;
        std::vector<std::string> sids;
        std::string current;
        bool sawFinal = false;
        for (std::size_t i = 0U; i < multiSz.size(); ++i) {
            const auto ch = multiSz[i];
            if (ch == u'\0') {
                if (current.empty()) {
                    if (i + 1U != multiSz.size()) return std::nullopt;
                    sawFinal = true;
                    break;
                }
                if (!isCanonicalWindowsUserSid(current) || contains(sids, current)) return std::nullopt;
                sids.push_back(std::move(current));
                current.clear();
                if (sids.size() > MaximumWindowsClientUserAllowedSids) return std::nullopt;
                continue;
            }
            if (ch > 0x7f) return std::nullopt;
            current.push_back(static_cast<char>(ch));
        }
        if (!sawFinal || current.size() != 0U || sids.empty()) return std::nullopt;
        return sids;
    } catch (...) {
        return std::nullopt;
    }
}

std::vector<char16_t> encodeWindowsUserSidMultiSz(std::span<const std::string> canonicalSids)
{
    if (!uniqueCanonicalSids(std::vector<std::string>(canonicalSids.begin(), canonicalSids.end()),
            MaximumWindowsClientUserAllowedSids, false)) {
        return {};
    }
    std::vector<char16_t> out;
    for (const auto& sid : canonicalSids) {
        for (const char ch : sid) out.push_back(static_cast<char16_t>(ch));
        out.push_back(u'\0');
    }
    out.push_back(u'\0');
    return out;
}

bool validWindowsClientUserPolicy(const WindowsClientUserPolicy& policy) noexcept
{
    try {
        if (policy.epoch == 0U) return false;
        if (!uniqueCanonicalSids(policy.allowedSids, MaximumWindowsClientUserAllowedSids, false)) return false;
        if (!uniqueCanonicalSids(policy.knownSids, MaximumWindowsClientUserKnownSids, false)) return false;
        if (!isCanonicalWindowsUserSid(policy.legacySid) || !contains(policy.knownSids, policy.legacySid)) return false;
        for (const auto& sid : policy.allowedSids) {
            if (!contains(policy.knownSids, sid)) return false;
        }
        return policyJson(policy).dump(-1, ' ', true).size() <= MaximumWindowsClientUserPolicyBytes;
    } catch (...) {
        return false;
    }
}

std::vector<std::uint8_t> encodeWindowsClientUserPolicy(const WindowsClientUserPolicy& policy)
{
    if (!validWindowsClientUserPolicy(policy)) return {};
    const auto text = policyJson(policy).dump(-1, ' ', true);
    if (text.size() > MaximumWindowsClientUserPolicyBytes) return {};
    return {text.begin(), text.end()};
}

std::optional<WindowsClientUserPolicy> decodeWindowsClientUserPolicy(std::span<const std::uint8_t> bytes) noexcept
{
    try {
        if (bytes.empty() || bytes.size() > MaximumWindowsClientUserPolicyBytes) return std::nullopt;
        const std::string text(reinterpret_cast<const char*>(bytes.data()), bytes.size());
        const auto j = Json::parse(text, nullptr, true, true);
        const auto policy = policyFromJson(j);
        if (!policy) return std::nullopt;
        const auto canonical = policyJson(*policy).dump(-1, ' ', true);
        if (canonical != text) return std::nullopt;
        return policy;
    } catch (...) {
        return std::nullopt;
    }
}

std::string windowsUserScopeDigest(std::string_view canonicalSid)
{
    if (!isCanonicalWindowsUserSid(canonicalSid)) return {};
    const auto digest = shaBytes(std::string("devour-windows-user-scope-v1:") + std::string(canonicalSid));
    return zero(digest) ? std::string{} : hexLower(digest);
}

std::array<std::uint8_t, 32U> windowsUserPrincipalDigest(std::string_view canonicalSid)
{
    if (!isCanonicalWindowsUserSid(canonicalSid) || canonicalSid.size() > std::numeric_limits<std::uint16_t>::max()) return {};
    std::string bytes("Devour protection principal v1");
    bytes.push_back('\0');
    bytes.push_back(static_cast<char>(canonicalSid.size() & 0xffU));
    bytes.push_back(static_cast<char>((canonicalSid.size() >> 8U) & 0xffU));
    for (const char ch : canonicalSid) {
        bytes.push_back(ch);
        bytes.push_back('\0');
    }
    return shaBytes(bytes);
}

WindowsActiveUserProjection projectWindowsActiveUsers(const WindowsClientUserPolicy& policy,
    const std::function<bool(std::string_view)>& enabled) {
    WindowsActiveUserProjection result;
    if(!validWindowsClientUserPolicy(policy) || !enabled)return result;
    for(const auto& sid:policy.allowedSids){
        bool active=false;try{active=enabled(sid);}catch(...){active=false;}
        if(active)result.activeSids.push_back(sid);
        else result.excludedScopeDigests.push_back(windowsUserScopeDigest(sid));
    }
    return result;
}

bool windowsUserActorAdmitted(
    const WindowsClientUserPolicy& policy,
    std::string_view canonicalSid,
    const AuthenticatedDiagnosticActor& actor,
    const bool nativeLocalUserVerified) noexcept
{
    if (!nativeLocalUserVerified || !validWindowsClientUserPolicy(policy) || !isCanonicalWindowsUserSid(canonicalSid)) return false;
    if (!contains(policy.allowedSids, canonicalSid)) return false;
    if (!actor.alive() || !actor.hasProtectionScope()) return false;
    return actor.principalKey() == windowsUserPrincipalDigest(canonicalSid) &&
        actor.authorizationEpoch() == policy.epoch;
}

std::optional<protection::JournalRecord> normalizeWindowsUserRollbackOwner(
    const protection::JournalRecord& record,const bool nativeCleanOpen,const bool allMachineDebtsClean) noexcept
{
    if(!protection::validProtectionJournalRecord(record) || !cleanIdleRecord(record,nativeCleanOpen,allMachineDebtsClean))return {};
    if(emptyOwner(record.owner))return record;
    if(!completedReleaseReceipt(record) || record.generation.value==std::numeric_limits<std::uint64_t>::max())return {};
    auto normalized=record;normalized.owner={};++normalized.generation.value;
    normalized.generationFloor=record.generation.value;normalized.resumeSelection.reset();normalized.pause.reset();
    return protection::validProtectionJournalRecord(normalized)?std::optional{normalized}:std::nullopt;
}

bool canWindowsUserIdleHandoff(
    const protection::JournalRecord& record,
    const bool nativeCleanOpen,
    const bool allMachineDebtsClean) noexcept
{
    if (!cleanIdleRecord(record, nativeCleanOpen, allMachineDebtsClean)) return false;
    if (emptyOwner(record.owner) && record.generation.value == 0U) return true;
    if (emptyOwner(record.owner)) return completedPreviousGenerationReleaseReceipt(record);
    return completedReleaseReceipt(record);
}

std::optional<protection::JournalRecord> initializeWindowsUserIdleHandoff(
    const protection::JournalRecord& record, const bool nativeCleanOpen,
    const bool allMachineDebtsClean) noexcept
{
    if (!protection::validProtectionJournalRecord(record) || !emptyOwner(record.owner) ||
        !cleanIdleRecord(record, nativeCleanOpen, allMachineDebtsClean) ||
        protection::effectiveProtectionMode(record) == protection::ProtectionMode::Strict || record.generation.value == 0U ||
        record.generationFloor != record.generation.value - 1U || record.idempotencyReceiptCount != 0U ||
        record.stageReceiptCount != 0U || record.resumeSelection || record.crash.markerOpen ||
        record.crash.incompleteRiskyStarts != 0U || record.lastError != protection::ProtectionError::None) return {};
    return advanceUnownedCleanHandoff(record, "fresh absent store");
}

std::optional<protection::JournalRecord> normalizeWindowsUserMaintenanceHandoff(
    const protection::JournalRecord& record, const bool nativeCleanOpen,
    const bool allMachineDebtsClean) noexcept
{
    auto released = record;
    if (emptyOwner(record.owner) && record.mode == protection::ProtectionMode::Strict) {
        released.schema = protection::ProtectionJournalSchema;
        released.mode = protection::ProtectionMode::NoBlocking;
        released.modeExplicitlyChosen = false;
    }
    if (!protection::validProtectionJournalRecord(record) || !emptyOwner(record.owner) ||
        !cleanIdleRecord(released, nativeCleanOpen, allMachineDebtsClean) ||
        protection::effectiveProtectionMode(released) == protection::ProtectionMode::Strict || record.generation.value == 0U ||
        record.generationFloor != record.generation.value || record.stageReceiptCount == 0U ||
        record.resumeSelection || record.crash.markerOpen ||
        record.lastError != protection::ProtectionError::None) return {};
    const auto& receipt = record.stageReceipts[record.stageReceiptCount - 1U];
    if (receipt.stage != protection::StageKind::Cleanup || receipt.generation != record.generation ||
        receipt.result != protection::ProtectionError::None || !receipt.durableCommitted ||
        !receipt.nativeApplied || zero(receipt.stageDigest)) return {};
    // Pre-.76 administrative repair fabricated unowned Strict. Its exact
    // completed cleanup receipt proves release-only provenance, not a user's
    // Strict preference. Actual owner-bound Strict never enters this path.
    released.schema = protection::ProtectionJournalSchema;
    released.mode = protection::effectiveProtectionMode(released);
    return advanceUnownedCleanHandoff(released, "completed maintenance cleanup");
}

LocalAgentError bindWindowsConnectionSplitPolicy(const LocalAgentWireRequest& request,
    const AuthenticatedDiagnosticActor& actor, SplitTunnelPolicyStore* const store) noexcept
{
    if (request.command == LocalAgentCommand::SetSplitTunnelPolicy)
        return LocalAgentError::CapabilityUnavailable;
    if (request.command != LocalAgentCommand::ConnectSession && request.command != LocalAgentCommand::PrepareStandby)
        return LocalAgentError::None;
    try {
        const auto policy = request.splitTunnelPolicy.value_or(SplitTunnelPolicy{});
        if (!isValidSplitTunnelPolicy(policy)) return LocalAgentError::InvalidRequest;
        if (!store) return policy.mode == SplitTunnelMode::Off ? LocalAgentError::None : LocalAgentError::CapabilityUnavailable;
        if (!actor.authenticated() || !actor.alive() || !actor.hasProtectionScope())
            return LocalAgentError::AuthenticationRequired;
        // A reserve shares the active connection's routing policy. It must
        // not mutate that policy before a replayed or failed prepare. After
        // restart, an unbound non-Off reserve needs a fresh admitted Connect.
        if (request.command == LocalAgentCommand::PrepareStandby)
            return store->matchesConnection(policy, actor.principalKey(), actor.authorizationEpoch())
                ? LocalAgentError::None : LocalAgentError::Rejected;
        return store->bindConnection(policy, actor.principalKey(), actor.authorizationEpoch())
            ? LocalAgentError::None : LocalAgentError::InvalidRequest;
    } catch (...) { return LocalAgentError::Unavailable; }
}

WindowsUserCommand windowsUserCommandForAgentCommand(const LocalAgentCommand command) noexcept
{
    switch (command) {
    case LocalAgentCommand::EncryptionIdentity:
    case LocalAgentCommand::EgressProofCapabilities:
    case LocalAgentCommand::SplitTunnelCapabilities:
    case LocalAgentCommand::LiveRoutingRulesCapabilities:
    case LocalAgentCommand::LiveApplicationPolicyCapabilities:
    case LocalAgentCommand::SetDiagnosticsLogging:
    case LocalAgentCommand::ApplicationSplitTunnelCapabilities: return WindowsUserCommand::ScopeIdentity;
    case LocalAgentCommand::StageProfile:
    case LocalAgentCommand::StageLocalKeys: return WindowsUserCommand::ScopeStage;
    case LocalAgentCommand::ConnectSession:
    case LocalAgentCommand::SetSplitTunnelPolicy:
    case LocalAgentCommand::SetProtectionMode: return WindowsUserCommand::Connect;
    case LocalAgentCommand::ReattachProtectionOwner: return WindowsUserCommand::Reattach;
    case LocalAgentCommand::UpdatePrepare: return WindowsUserCommand::PrepareUpdate;
    case LocalAgentCommand::SessionStatus:
    case LocalAgentCommand::SessionHealth:
    case LocalAgentCommand::GetTunnelRoute:
    case LocalAgentCommand::OpenVpnLanStatus:
    case LocalAgentCommand::StandbyHealth:
    case LocalAgentCommand::CounterHealth:
    case LocalAgentCommand::EgressHealth:
    case LocalAgentCommand::StandbyHealthProof:
    case LocalAgentCommand::DiagnosticCapabilities:
    case LocalAgentCommand::PollConnectionDiagnostic:
    case LocalAgentCommand::DiagnosticTunnelRoute:
    case LocalAgentCommand::TrafficJournal: return WindowsUserCommand::ReadNetwork;
    default: return WindowsUserCommand::MutateNetwork;
    }
}

bool canWindowsUserSamePrincipalRelogon(const protection::JournalRecord& record,
    const bool nativeCleanOpen, const bool allMachineDebtsClean) noexcept
{
    if (!protection::validProtectionJournalRecord(record) || emptyOwner(record.owner) ||
        record.pendingStage || record.pendingTransition ||
        record.legacyUnmanagedSession) return false;
    if (record.phase == protection::ProtectionPhase::IdleOpen && record.mode == protection::ProtectionMode::NoBlocking &&
        protection::retainsReconnectProtection(record) && !record.pause)
        return true; // A settled requested connection is not an idle handoff.
    if (record.phase == protection::ProtectionPhase::IdleOpen)
        return nativeCleanOpen && allMachineDebtsClean && !record.pause && !record.recoveryDeadlineElapsedMs &&
            !protection::retainsReconnectProtection(record);
    // Reattachment replaces no profile/clock/engine proof. A new login of the
    // same allowed SID can inspect or explicitly stop its settled old tunnel,
    // including Strict. Reattachment preserves the persisted mode and all
    // validity proofs; a new logon is never authority to weaken Strict.
    // risky work still passes the reducer's unchanged validity checks.
    return record.phase == protection::ProtectionPhase::ConnectingProtected ||
        record.phase == protection::ProtectionPhase::OnlineProtected ||
        record.phase == protection::ProtectionPhase::DisconnectedProtected ||
        record.phase == protection::ProtectionPhase::PausedOpen ||
        record.phase == protection::ProtectionPhase::RecoveryProtected ||
        record.phase == protection::ProtectionPhase::SafeModeProtected;
}

bool canWindowsUserDisableBlocking(const WindowsClientUserPolicy& policy,
    const std::string_view canonicalSid, const AuthenticatedDiagnosticActor& actor,
    const protection::JournalRecord& record, const protection::Generation& captured) noexcept
{
    return windowsUserActorAdmitted(policy, canonicalSid, actor, true) &&
        protection::validProtectionJournalRecord(record) && record.generation == captured &&
        (emptyOwner(record.owner) || record.owner.principalDigest == actor.principalKey());
}

WindowsUserAdmission admitWindowsUserCommand(
    const WindowsClientUserPolicy& policy,
    std::string_view canonicalSid,
    const AuthenticatedDiagnosticActor& actor,
    const protection::JournalRecord& record,
    const WindowsUserCommand command,
    const std::uint64_t capturedGeneration,
    const bool nativeCleanOpen,
    const bool allMachineDebtsClean) noexcept
{
    if (!windowsUserActorAdmitted(policy, canonicalSid, actor, true)) return WindowsUserAdmission::Unauthorized;

    switch (command) {
    case WindowsUserCommand::ScopeIdentity:
    case WindowsUserCommand::ScopeCache:
    case WindowsUserCommand::ScopeStage:
        return WindowsUserAdmission::Allowed;
    case WindowsUserCommand::Connect:
    case WindowsUserCommand::ReadNetwork:
    case WindowsUserCommand::MutateNetwork:
    case WindowsUserCommand::PrepareUpdate:
    case WindowsUserCommand::Reattach:
        break;
    default:
        return WindowsUserAdmission::Unauthorized;
    }

    const bool principalDigestMatches = samePrincipalDigest(record.owner, canonicalSid);
    const bool currentPolicyPrincipalMatches = samePrincipal(record.owner, canonicalSid, policy.epoch);
    const bool unowned = emptyOwner(record.owner);
    const bool samePrincipalRelogon = principalDigestMatches &&
        canWindowsUserSamePrincipalRelogon(record, nativeCleanOpen, allMachineDebtsClean);
    const bool samePrincipalRead = command == WindowsUserCommand::ReadNetwork && principalDigestMatches &&
        protection::validProtectionJournalRecord(record);

    if (command == WindowsUserCommand::Reattach && !principalDigestMatches) return WindowsUserAdmission::Unauthorized;
    if (command != WindowsUserCommand::Connect && command != WindowsUserCommand::Reattach && !principalDigestMatches && !unowned) {
        return WindowsUserAdmission::MachineBusy;
    }
    if (command != WindowsUserCommand::Connect && command != WindowsUserCommand::Reattach &&
        principalDigestMatches && !currentPolicyPrincipalMatches && !samePrincipalRelogon && !samePrincipalRead) {
        return WindowsUserAdmission::Unauthorized;
    }
    if (command == WindowsUserCommand::Connect && !principalDigestMatches && !unowned &&
        !cleanIdleRecord(record, nativeCleanOpen, allMachineDebtsClean)) {
        return WindowsUserAdmission::MachineBusy;
    }
    if (command == WindowsUserCommand::Connect && principalDigestMatches && !currentPolicyPrincipalMatches &&
        !canWindowsUserIdleHandoff(record, nativeCleanOpen, allMachineDebtsClean) && !samePrincipalRelogon) {
        return WindowsUserAdmission::Unauthorized;
    }

    if (!generationMatches(record, capturedGeneration)) return WindowsUserAdmission::StaleGeneration;

    if (command == WindowsUserCommand::Reattach) return WindowsUserAdmission::Allowed;

    // Observing one's own native state needs no logon takeover, even while a
    // durable recovery stage is pending. Mutation still requires the existing
    // reattach/reducer proofs and cannot replace an incomplete transition.
    if (samePrincipalRead) return WindowsUserAdmission::Allowed;

    if (exactOwner(record.owner, actor)) return WindowsUserAdmission::Allowed;

    // The currently admitted same SID can inspect its settled owned state
    // without a write, and reattach durably before its next explicit mutation.
    // This updates logon/policy identity without extending any old clock or
    // profile lease or changing its protection mode. Dirty/foreign owners
    // retain explicit recovery.
    if (samePrincipalRelogon) return WindowsUserAdmission::Allowed;

    // An authenticated allowed user can observe the canonical unowned release
    // handoff without first connecting. Client API discovery needs this clean
    // disconnected observation before it can fetch the current profile. Native
    // cleanliness and every machine debt are positively checked on each read.
    if (command == WindowsUserCommand::ReadNetwork && unowned &&
        protection::effectiveProtectionMode(record) != protection::ProtectionMode::Strict && record.generation.value != 0U &&
        protection::validProtectionJournalRecord(record) &&
        canWindowsUserIdleHandoff(record, nativeCleanOpen, allMachineDebtsClean)) {
        return WindowsUserAdmission::Allowed;
    }

    if (command == WindowsUserCommand::Connect) {
        if (canWindowsUserIdleHandoff(record, nativeCleanOpen, allMachineDebtsClean)) return WindowsUserAdmission::Allowed;
        if (record.phase == protection::ProtectionPhase::IdleOpen) return WindowsUserAdmission::CleanupRequired;
        return WindowsUserAdmission::MachineBusy;
    }

    if (currentPolicyPrincipalMatches) return WindowsUserAdmission::Unauthorized;
    return WindowsUserAdmission::CleanupRequired;
}

bool canWindowsUsersDowngrade(
    const WindowsClientUserPolicy& policy,
    std::string_view explicitKnownSelectedSid,
    const bool allScopesSane,
    const bool machineClean,
    const bool strictPauseNormalized) noexcept
{
    if (!allScopesSane || !machineClean || !strictPauseNormalized || !validWindowsClientUserPolicy(policy)) return false;
    if (!isCanonicalWindowsUserSid(explicitKnownSelectedSid) || !contains(policy.knownSids, explicitKnownSelectedSid)) return false;
    return policy.allowedSids.size() == 1U && policy.allowedSids.front() == explicitKnownSelectedSid;
}

} // namespace devour::agent








