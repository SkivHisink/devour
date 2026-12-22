#include "agent/AgentEncryptionIdentity.h"
#include "agent/CredentialEnvelope.h"
#include "agent/StageProfileJournal.h"
#include "agent/ProfileValidityProof.h"
#include "agent/windows/WindowsStageProfileJournal.h"
#include "profile/SecretBytes.h"
#include "../helpers/LegacyStageJournalFixture.h"

#ifdef _WIN32

#define NOMINMAX
#include <windows.h>
#include <aclapi.h>

#include <algorithm>
#include <atomic>
#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <functional>
#include <iostream>
#include <iterator>
#include <span>
#include <stdexcept>
#include <string>
#include <thread>
#include <utility>
#include <vector>

namespace {

using devour::agent::AgentEncryptionIdentity;
using devour::agent::AgentHealthProbePolicy;
using devour::agent::LocalAgentError;
using devour::agent::StageProfileJournalError;
using devour::agent::StageProfileJournalPhase;
using devour::agent::StageProfileRequest;
using devour::agent::AgentProfileValidity;
using devour::agent::ProfileValidityClockSample;
using devour::agent::WindowsStageProfileJournal;
using devour::profile::CandidateTransport;
using devour::profile::SecretBytes;

void expect(const bool condition, const std::string& message)
{
    if (!condition) {
        throw std::runtime_error(message);
    }
}

class TemporaryDirectory final {
public:
    TemporaryDirectory()
    {
        std::vector<wchar_t> buffer(32768U, L'\0');
        const DWORD length = GetTempPathW(
            static_cast<DWORD>(buffer.size()),
            buffer.data());
        if (length == 0U || length >= buffer.size()) {
            throw std::runtime_error(
                "unable to locate temp directory");
        }
        static std::atomic<std::uint64_t> sequence{0U};
        root_ = std::filesystem::path(
                    std::wstring(buffer.data(), length)) /
            ("DevourStageJournalTests-" +
             std::to_string(GetCurrentProcessId()) + "-" +
             std::to_string(sequence.fetch_add(1U)));
        std::error_code error;
        if (!std::filesystem::create_directories(root_, error) ||
            error) {
            throw std::runtime_error(
                "unable to create temp directory");
        }
    }

    TemporaryDirectory(const TemporaryDirectory&) = delete;
    TemporaryDirectory& operator=(
        const TemporaryDirectory&) = delete;

    ~TemporaryDirectory()
    {
        std::error_code ignored;
        std::filesystem::remove_all(root_, ignored);
    }

    [[nodiscard]] const std::filesystem::path& path() const
    {
        return root_;
    }

private:
    std::filesystem::path root_;
};

[[nodiscard]] std::vector<std::uint8_t> readAll(
    const std::filesystem::path& path)
{
    std::ifstream stream(path, std::ios::binary);
    if (!stream) {
        throw std::runtime_error(
            "unable to read journal");
    }
    return std::vector<std::uint8_t>(
        std::istreambuf_iterator<char>(stream),
        std::istreambuf_iterator<char>());
}

void writeAll(
    const std::filesystem::path& path,
    const std::vector<std::uint8_t>& bytes)
{
    std::ofstream stream(
        path,
        std::ios::binary | std::ios::trunc);
    if (!stream) {
        throw std::runtime_error(
            "unable to write journal");
    }
    stream.write(
        reinterpret_cast<const char*>(bytes.data()),
        static_cast<std::streamsize>(bytes.size()));
    if (!stream) {
        throw std::runtime_error(
            "unable to corrupt journal");
    }
}

[[nodiscard]] std::vector<std::uint8_t> sameBootOnlyV2Record(std::vector<std::uint8_t> bytes)
{
    // Frozen v2 grammar has no local-policy field. V3 inserts its version,
    // absolute deadline, and original-boot length/data after byte 49.
    expect(bytes.size() > 61U && std::string(bytes.begin(), bytes.begin() + 8U) == "RBSJ0003",
        "acceptance migration fixture is not a v3 journal");
    const std::size_t bootBytes = (static_cast<std::size_t>(bytes[59U]) << 8U) | bytes[60U];
    expect(bytes.size() >= 61U + bootBytes + 32U, "acceptance migration fixture is truncated");
    bytes[7U] = '2';
    bytes.erase(bytes.begin() + 50, bytes.begin() + static_cast<std::ptrdiff_t>(61U + bootBytes));
    devour::tests::refreshLegacyFixtureChecksum(bytes);
    return bytes;
}

[[nodiscard]] bool contains(
    const std::vector<std::uint8_t>& haystack,
    const std::span<const std::uint8_t> needle)
{
    return std::search(
               haystack.begin(),
               haystack.end(),
               needle.begin(),
               needle.end()) != haystack.end();
}

[[nodiscard]] bool daclIsProtected(
    const std::filesystem::path& path)
{
    PSECURITY_DESCRIPTOR descriptor = nullptr;
    std::wstring mutablePath = path.wstring();
    const DWORD result = GetNamedSecurityInfoW(
        mutablePath.data(),
        SE_FILE_OBJECT,
        DACL_SECURITY_INFORMATION,
        nullptr,
        nullptr,
        nullptr,
        nullptr,
        &descriptor);
    if (result != ERROR_SUCCESS || descriptor == nullptr) {
        if (descriptor != nullptr) {
            LocalFree(descriptor);
        }
        return false;
    }
    SECURITY_DESCRIPTOR_CONTROL control = 0U;
    DWORD revision = 0U;
    const bool protectedDacl =
        GetSecurityDescriptorControl(
            descriptor, &control, &revision) &&
        (control & SE_DACL_PROTECTED) != 0U;
    LocalFree(descriptor);
    return protectedDacl;
}

[[nodiscard]] AgentEncryptionIdentity identity()
{
    auto generated =
        devour::agent::generateAgentEncryptionIdentity();
    if (!generated.loaded()) {
        throw std::runtime_error(
            "unable to generate identity");
    }
    return generated.material->identity;
}

[[nodiscard]] StageProfileRequest request(
    const AgentEncryptionIdentity& recipient,
    const std::uint64_t manifestVersion,
    const std::uint8_t marker = 1U,
    const std::optional<AgentProfileValidity> validity = std::nullopt)
{
    StageProfileRequest value{
        .profileId =
            "22222222-2222-4222-8222-222222222222",
        .deviceId =
            "33333333-3333-4333-8333-333333333333",
        .manifestVersion = manifestVersion,
        .expectedExitRegion = "de",
        .connectGraceSeconds = 30U,
    };
    value.validity = validity;
    value.candidates.push_back({
        .id = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
        .entryCode = "enx_01",
        .faultDomain = "enx/rack-a",
        .protocol = "wg_adaptive",
        .priority = 100U,
        .transport = CandidateTransport::Udp,
        .probePolicy =
            AgentHealthProbePolicy::TunnelNativeHttps204,
        .envelopeVersion = 1U,
        .recipientKeyId = recipient.keyId,
    });
    value.candidates.push_back({
        .id = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb",
        .entryCode = "enx_02",
        .faultDomain = "enx/rack-b",
        .protocol = "wg_adaptive",
        .priority = 90U,
        .transport = CandidateTransport::Udp,
        .probePolicy =
            AgentHealthProbePolicy::
                TunnelNativeHttps204ConnectivityOnly,
        .envelopeVersion = 1U,
        .recipientKeyId = recipient.keyId,
    });
    for (std::size_t index = 0U;
         index < value.candidates.size();
         ++index) {
        const std::string plaintextValue =
            "wireguard-private-fixture-secret-" +
            std::to_string(marker) + "-" +
            std::to_string(index);
        const SecretBytes plaintext(
            std::vector<std::uint8_t>(
                plaintextValue.begin(),
                plaintextValue.end()));
        auto sealed =
            devour::agent::sealCredentialEnvelope(
                recipient,
                devour::agent::credentialEnvelopeContext(
                    value, value.candidates[index]),
                plaintext);
        if (!sealed.sealed()) {
            throw std::runtime_error(
                "unable to seal journal fixture");
        }
        value.candidates[index].encryptedConfiguration =
            std::move(*sealed.ciphertext);
    }
    return value;
}

struct JournalInput {
    std::string key;
    devour::agent::LocalAgentPayloadDigest digest{};
};

class FakeValidityClock final : public devour::agent::IProfileValidityClock {
public:
    [[nodiscard]] std::optional<ProfileValidityClockSample> sample() const noexcept override
    {
        return available ? std::optional<ProfileValidityClockSample>{value}
                         : std::nullopt;
    }

    [[nodiscard]] std::optional<std::string> issuanceProof(
        const std::uint64_t elapsed) const noexcept override
    {
        return available && elapsed <= value.elapsedMilliseconds
            ? std::optional<std::string>{value.bootId} : std::nullopt;
    }
    [[nodiscard]] std::optional<bool> verifyAcceptedIssuance(
        const std::string_view originalBootId, std::uint64_t,
        const std::string_view proof) const noexcept override
    {
        return available ? std::optional(originalBootId == proof) : std::nullopt;
    }

    void advance(const std::uint64_t seconds) noexcept
    {
        value.wallUnixSeconds += seconds;
        value.elapsedMilliseconds += seconds * 1000U;
    }

    ProfileValidityClockSample value{
        .wallUnixSeconds = 1000U,
        .elapsedMilliseconds = 500000U,
        .bootId = std::string(64U, 'a'),
    };
    bool available{true};
};

[[nodiscard]] AgentProfileValidity validity(const std::uint64_t epoch = 7U)
{
    return {
        .issuedAtUnixSeconds = 900U,
        .refreshAfterUnixSeconds = 1050U,
        .notBeforeUnixSeconds = 950U,
        .offlineUsableUntilUnixSeconds = 1100U,
        .continueExistingUntilUnixSeconds = 1200U,
        .notAfterUnixSeconds = 1300U,
        .epoch = epoch,
        .bootSessionId = std::string(64U, 'a'),
        .bootElapsedMilliseconds = 400000U,
    };
}

[[nodiscard]] JournalInput input(
    const StageProfileRequest& request)
{
    const auto digest =
        devour::agent::stageProfilePayloadDigest(request);
    if (!digest.has_value()) {
        throw std::runtime_error(
            "unable to digest stage request");
    }
    return {
        .key =
            devour::agent::stageProfileIdempotencyKey(
                request),
        .digest = *digest,
    };
}

[[nodiscard]] StageProfileRequest localRequest(
    const AgentEncryptionIdentity& recipient, const std::uint64_t revision,
    const std::string& serverId = "44444444-4444-4444-8444-444444444444")
{
    auto value = request(recipient, revision);
    value.profileId = serverId;
    value.expectedExitRegion = "local";
    value.localKeySource = devour::agent::LocalKeySource{.serverId = serverId};
    value.candidates.resize(1U);
    auto& candidate = value.candidates.front();
    candidate.protocol = "trojan";
    candidate.transport = devour::profile::CandidateTransport::TcpTls;
    candidate.entryCode = "local";
    candidate.faultDomain = serverId;
    candidate.probePolicy = AgentHealthProbePolicy::TunnelNativeHttps204ConnectivityOnly;
    const std::string plaintextValue = "local-key-pool-fixture-private-value";
    const SecretBytes plaintext(std::vector<std::uint8_t>(plaintextValue.begin(), plaintextValue.end()));
    auto sealed = devour::agent::sealCredentialEnvelope(recipient,
        devour::agent::credentialEnvelopeContext(value, candidate), plaintext);
    expect(sealed.sealed(), "unable to seal local journal fixture");
    candidate.encryptedConfiguration = std::move(*sealed.ciphertext);
    return value;
}

void accept(WindowsStageProfileJournal& journal, const StageProfileRequest& value)
{
    const auto operation = input(value);
    expect(journal.prepare(operation.key, operation.digest, value) == StageProfileJournalError::None &&
        journal.markApplied(operation.key, operation.digest, LocalAgentError::None) == StageProfileJournalError::None &&
        journal.markAcknowledged(operation.key, operation.digest) == StageProfileJournalError::None,
        "unable to accept journal fixture");
}

void retiredManagedProfilesKeepTheirRollbackAndValidityFloor()
{
    TemporaryDirectory temporary;
    const auto recipient = identity();
    const auto clock = std::make_shared<FakeValidityClock>();
    const auto agentRoot = temporary.path() / "agent";
    {
        WindowsStageProfileJournal journal(agentRoot, clock);
        accept(journal, request(recipient, 10U, 1U, validity()));
        auto other = request(recipient, 2U, 1U, validity());
        other.profileId = "99999999-9999-4999-8999-999999999999";
        accept(journal, other);
        accept(journal, localRequest(recipient, 1U));
    }

    WindowsStageProfileJournal restarted(agentRoot, clock);
    const auto prepare = [&](const StageProfileRequest& candidate) {
        const auto operation = input(candidate);
        return restarted.prepare(operation.key, operation.digest, candidate);
    };
    expect(prepare(request(recipient, 9U, 2U, validity())) == StageProfileJournalError::Conflict,
        "retiring a managed profile discarded the agent's version floor");
    expect(prepare(request(recipient, 10U, 2U, validity())) == StageProfileJournalError::Conflict,
        "retiring a managed profile made its previous version first-seen again");
    expect(prepare(request(recipient, 11U, 2U, validity(6U))) == StageProfileJournalError::Conflict,
        "retiring a managed profile discarded the agent's epoch floor");
    expect(prepare(request(recipient, 11U, 2U)) == StageProfileJournalError::Conflict,
        "retiring a managed profile allowed a validity-free schema downgrade");

    auto expired = validity();
    expired.offlineUsableUntilUnixSeconds = 1000U;
    expired.refreshAfterUnixSeconds = 990U;
    expect(prepare(request(recipient, 11U, 2U, expired)) == StageProfileJournalError::InvalidRecord,
        "the agent accepted a higher version after its offline validity window");
    accept(restarted, request(recipient, 11U, 2U, validity()));

    auto oldEnrollment = request(recipient, 10U, 2U, validity());
    oldEnrollment.deviceId = "88888888-8888-4888-8888-888888888888";
    expect(prepare(oldEnrollment) == StageProfileJournalError::Conflict,
        "changing device enrollment reset the profile's version floor");

    auto otherRollback = request(recipient, 1U, 2U, validity());
    otherRollback.profileId = "99999999-9999-4999-8999-999999999999";
    expect(prepare(otherRollback) == StageProfileJournalError::Conflict,
        "replacing the local selection discarded its managed profile's floor");

    auto corrupted = readAll(restarted.journalPath());
    corrupted[corrupted.size() - 33U] ^= 0x01U;
    writeAll(restarted.journalPath(), corrupted);
    expect(prepare(request(recipient, 12U, 2U, validity())) == StageProfileJournalError::InvalidRecord,
        "corrupt retired history was ignored and replaced");
}

void localSourcePersistsAndManagedFloorSurvivesSwitches()
{
    TemporaryDirectory temporary;
    const auto recipient = identity();
    auto clock = std::make_shared<FakeValidityClock>();
    WindowsStageProfileJournal journal(temporary.path(), clock);
    auto managed = request(recipient, 42U, 1U, validity());
    managed.operatorEgressProbe = devour::agent::OperatorEgressProbe{.origin = "https://probe-a.example"};
    accept(journal, managed);
    const auto originalManagedBytes = readAll(journal.journalPath());
    const auto original = journal.load();

    // Deliberately collide managed/local profile and device identifiers. The
    // explicit source, rather than the UUID or revision, owns the namespace.
    const auto local = localRequest(recipient, 1U, managed.profileId);
    clock->advance(10U);
    accept(journal, local);
    auto persisted = readAll(journal.journalPath());
    const std::string plaintext = "local-key-pool-fixture-private-value";
    expect(std::string(persisted.begin(), persisted.begin() + 8U) == "RBSJ0004" &&
        contains(persisted, originalManagedBytes) &&
        !contains(persisted, std::span(reinterpret_cast<const std::uint8_t*>(plaintext.data()), plaintext.size())) &&
        daclIsProtected(journal.journalPath()),
        "local persistence lost the exact managed floor, protection, or encrypted-only payload");

    WindowsStageProfileJournal restarted(temporary.path(), clock);
    const auto loaded = restarted.load();
    const auto floor = restarted.loadManagedFloor();
    expect(loaded.loaded() && loaded.record->request.localKeySource == local.localKeySource &&
        loaded.record->request.candidates.size() == 1U && !loaded.record->validityAnchor &&
        loaded.record->request.candidates.front().faultDomain == managed.profileId &&
        floor.loaded() && floor.record->payloadDigest == original.record->payloadDigest &&
        floor.record->validityAnchor == original.record->validityAnchor &&
        floor.record->validityAcceptancePolicy == original.record->validityAcceptancePolicy,
        "restart lost local source or rejected the one-candidate local stage");
    const auto local2 = localRequest(recipient, 2U, managed.profileId);
    accept(restarted, local2);
    const auto staleLocal = input(local);
    expect(restarted.prepare(staleLocal.key, staleLocal.digest, local) == StageProfileJournalError::Conflict,
        "same-server local revision rollback was admitted");

    for (const auto& rejected : {std::pair{41U, 7U}, std::pair{43U, 6U}}) {
        const auto rollback = request(recipient, rejected.first, 1U, validity(rejected.second));
        const auto operation = input(rollback);
        expect(restarted.prepare(operation.key, operation.digest, rollback) == StageProfileJournalError::Conflict,
            "local selection discarded the managed version/epoch floor");
    }
    const auto changed = request(recipient, 42U, 9U, validity());
    const auto changedOperation = input(changed);
    expect(restarted.prepare(changedOperation.key, changedOperation.digest, changed) == StageProfileJournalError::Conflict,
        "same-version managed ciphertext changed while a local source was selected");
    auto replay = devour::agent::decodeStageProfilePayload(devour::agent::encodeStageProfilePayload(managed));
    expect(replay.decoded(), "managed replay clone failed");
    replay.value->operatorEgressProbe = devour::agent::OperatorEgressProbe{.origin = "https://probe-b.example"};
    const auto replayInput = input(*replay.value);
    expect(restarted.prepare(replayInput.key, replayInput.digest, *replay.value) == StageProfileJournalError::None,
        "exact accepted managed profile could not be selected again");
    const auto restored = restarted.load();
    expect(restored.loaded() && !restored.record->request.localKeySource &&
        restored.record->payloadDigest == original.record->payloadDigest &&
        restored.record->validityAcceptancePolicy == original.record->validityAcceptancePolicy &&
        restored.record->validityAnchor->wallUnixSeconds >= original.record->validityAnchor->wallUnixSeconds &&
        restored.record->request.validity == managed.validity &&
        restored.record->request.operatorEgressProbe == managed.operatorEgressProbe &&
        restored.record->phase == StageProfileJournalPhase::Acknowledged,
        "managed restore changed authority or renewed signed validity");
    persisted = readAll(journal.journalPath());
    expect(std::string(persisted.begin(), persisted.begin() + 8U) == "RBSJ0003",
        "managed-only journal byte grammar changed");
}

void probeHintReplaysRetainStoredDigestAndReceipt()
{
    const auto recipient = identity();
    for (const auto phase : {StageProfileJournalPhase::Prepared,
             StageProfileJournalPhase::Applied, StageProfileJournalPhase::Acknowledged}) {
        TemporaryDirectory temporary;
        auto clock = std::make_shared<FakeValidityClock>();
        WindowsStageProfileJournal journal(temporary.path(), clock);
        auto staged = request(recipient, 530U, 1U, validity());
        staged.operatorEgressProbe = devour::agent::OperatorEgressProbe{.origin = "https://probe-a.example"};
        const auto original = input(staged);
        expect(journal.prepare(original.key, original.digest, staged) == StageProfileJournalError::None,
            "probe journal fixture prepare failed");
        if (phase != StageProfileJournalPhase::Prepared)
            expect(journal.markApplied(original.key, original.digest, LocalAgentError::None) == StageProfileJournalError::None,
                "probe journal fixture apply failed");
        if (phase == StageProfileJournalPhase::Acknowledged)
            expect(journal.markAcknowledged(original.key, original.digest) == StageProfileJournalError::None,
                "probe journal fixture acknowledgement failed");
        WindowsStageProfileJournal restarted(temporary.path(), clock);
        for (const bool withProbe : {true, false}) {
            auto replay = devour::agent::decodeStageProfilePayload(devour::agent::encodeStageProfilePayload(staged));
            expect(replay.decoded(), "probe journal clone failed");
            replay.value->operatorEgressProbe = withProbe
                ? std::optional{devour::agent::OperatorEgressProbe{.origin = "https://probe-b.example"}}
                : std::nullopt;
            const auto replayInput = input(*replay.value);
            expect(replayInput.digest != original.digest &&
                restarted.prepare(replayInput.key, replayInput.digest, *replay.value) == StageProfileJournalError::None,
                "probe-only journal replay was refused");
            const auto loaded = restarted.load();
            expect(loaded.loaded() && loaded.record->payloadDigest == original.digest &&
                loaded.record->idempotencyKey == original.key && loaded.record->phase == phase &&
                loaded.record->request.operatorEgressProbe == staged.operatorEgressProbe &&
                loaded.record->request.validity == staged.validity,
                "probe-only replay replaced durable payload or receipt");
            ++replay.value->validity->notAfterUnixSeconds;
            const auto changed = input(*replay.value);
            expect(restarted.prepare(changed.key, changed.digest, *replay.value) == StageProfileJournalError::Conflict,
                "probe-only journal replay admitted changed validity");
        }
    }
}

void localSelectionCannotRenewExpiredManagedValidity()
{
    TemporaryDirectory temporary;
    const auto recipient = identity();
    auto clock = std::make_shared<FakeValidityClock>();
    WindowsStageProfileJournal journal(temporary.path(), clock);
    const auto managed = request(recipient, 42U, 1U, validity());
    const auto managedOperation = input(managed);
    accept(journal, managed);
    const auto local = localRequest(recipient, 1U);
    accept(journal, local);
    clock->advance(101U);
    expect(journal.prepare(managedOperation.key, managedOperation.digest, managed) == StageProfileJournalError::InvalidRecord,
        "local selection renewed an expired accepted managed lease");
    const auto retainedLocal = journal.load();
    expect(retainedLocal.loaded() && retainedLocal.record->request.localKeySource == local.localKeySource &&
        retainedLocal.record->phase == StageProfileJournalPhase::Acknowledged &&
        retainedLocal.record->result == LocalAgentError::None,
        "rejected expired managed reselect replaced the active local stage");
    const auto local2 = localRequest(recipient, 2U);
    accept(journal, local2);
    // Even a later implausible clock rollback cannot erase a terminal
    // observation saved while the managed profile was in the inactive floor.
    clock->value.wallUnixSeconds = 1000U;
    clock->value.elapsedMilliseconds = 500000U;
    WindowsStageProfileJournal restarted(temporary.path(), clock);
    expect(restarted.prepare(managedOperation.key, managedOperation.digest, managed) == StageProfileJournalError::InvalidRecord &&
        restarted.load().record->request.localKeySource == local.localKeySource &&
        restarted.loadManagedFloor().record->validityFailure == devour::agent::LocalAgentSessionError::ProfileExpired,
        "restart or another local revision erased the managed expiry observation");
}

void firstLocalSourceAndOtherServersHaveIndependentRevisions()
{
    TemporaryDirectory temporary;
    const auto recipient = identity();
    WindowsStageProfileJournal journal(temporary.path());
    const auto first = localRequest(recipient, 42U);
    accept(journal, first);
    expect(journal.loadManagedFloor().error == StageProfileJournalError::NotFound,
        "a local-only installation invented managed authority");
    const auto second = localRequest(recipient, 1U, "55555555-5555-4555-8555-555555555555");
    accept(journal, second);
    WindowsStageProfileJournal restarted(temporary.path());
    const auto loaded = restarted.load();
    expect(loaded.loaded() && loaded.record->request.localKeySource == second.localKeySource &&
        loaded.record->request.manifestVersion == 1U && restarted.loadManagedFloor().error == StageProfileJournalError::NotFound,
        "another server inherited a local revision floor or lost its source on restart");
}

void managedFloorValidityObservationKeepsCollidingLocalSourceActive()
{
    TemporaryDirectory temporary;
    const auto recipient = identity();
    auto clock = std::make_shared<FakeValidityClock>();
    WindowsStageProfileJournal journal(temporary.path(), clock);
    const auto managed = request(recipient, 42U, 1U, validity());
    accept(journal, managed);
    const auto local = localRequest(recipient, 42U, managed.profileId);
    accept(journal, local);
    const devour::agent::LocalAgentSessionSelection selection{managed.profileId,
        managed.deviceId, managed.manifestVersion, managed.candidates.front().id};
    expect(journal.invalidateValidity(selection, devour::agent::LocalAgentSessionError::ProfileExpired) ==
            StageProfileJournalError::None,
        "a managed floor validity observation could not be persisted");
    WindowsStageProfileJournal restarted(temporary.path(), clock);
    const auto active = restarted.load();
    const auto floor = restarted.loadManagedFloor();
    const auto replay = input(managed);
    expect(active.loaded() && active.record->request.localKeySource == local.localKeySource &&
        active.record->validityFailure == devour::agent::LocalAgentSessionError::None &&
        floor.loaded() && floor.record->validityFailure == devour::agent::LocalAgentSessionError::ProfileExpired &&
        restarted.prepare(replay.key, replay.digest, managed) == StageProfileJournalError::InvalidRecord,
        "colliding source identifiers attached managed expiry to the local source or erased it on restart");
}

void sourceSwitchRequiresAcknowledgementOrExplicitRecovery()
{
    TemporaryDirectory temporary;
    const auto recipient = identity();
    auto clock = std::make_shared<FakeValidityClock>();
    WindowsStageProfileJournal journal(temporary.path(), clock);
    const auto managed = request(recipient, 42U, 1U, validity());
    const auto managedOperation = input(managed);
    expect(journal.prepare(managedOperation.key, managedOperation.digest, managed) == StageProfileJournalError::None,
        "pending managed fixture failed");
    const auto local = localRequest(recipient, 1U);
    const auto localOperation = input(local);
    expect(journal.prepare(localOperation.key, localOperation.digest, local) == StageProfileJournalError::Conflict &&
        journal.prepare(localOperation.key, localOperation.digest, local, true) == StageProfileJournalError::None,
        "source switch discarded an outstanding ACK without explicit recovery");
    const auto otherLocal = localRequest(recipient, 1U, "55555555-5555-4555-8555-555555555555");
    const auto otherOperation = input(otherLocal);
    expect(journal.prepare(otherOperation.key, otherOperation.digest, otherLocal) == StageProfileJournalError::Conflict &&
        journal.prepare(otherOperation.key, otherOperation.digest, otherLocal, true) == StageProfileJournalError::None,
        "different local servers lost explicit pending-stage recovery");
    expect(journal.markApplied(otherOperation.key, otherOperation.digest, LocalAgentError::None) == StageProfileJournalError::None &&
        journal.markAcknowledged(otherOperation.key, otherOperation.digest) == StageProfileJournalError::None,
        "recovery local fixture failed");
    expect(journal.prepare(managedOperation.key, managedOperation.digest, managed) == StageProfileJournalError::InvalidTransition,
        "unaccepted managed pending floor became an accepted replay after local selection");
    const auto successor = request(recipient, 43U, 1U, validity());
    const auto successorOperation = input(successor);
    expect(journal.prepare(successorOperation.key, successorOperation.digest, successor) == StageProfileJournalError::Conflict &&
        journal.prepare(successorOperation.key, successorOperation.digest, successor, true) == StageProfileJournalError::None,
        "pending managed floor lost transaction or explicit successor recovery semantics");
}

void localWrapperPreservesLegacyFloorAndRejectsDamagedNestedEvidence()
{
    const auto recipient = identity();
    const auto managed = request(recipient, 42U);
    const auto local = localRequest(recipient, 1U);
    for (unsigned int mode = 0U; mode < 4U; ++mode) {
        TemporaryDirectory temporary;
        auto clock = std::make_shared<FakeValidityClock>();
        WindowsStageProfileJournal journal(temporary.path(), clock);
        const auto legacyBytes = devour::tests::legacyStageJournal(devour::tests::legacyStagePayload(managed),
            devour::agent::stageProfileIdempotencyKey(managed), StageProfileJournalPhase::Acknowledged, LocalAgentError::None);
        writeAll(journal.journalPath(), legacyBytes);
        accept(journal, local);
        auto bytes = readAll(journal.journalPath());
        expect(contains(bytes, legacyBytes), "local source changed retired legacy rollback evidence");
        const auto rollback = input(managed);
        expect(journal.prepare(rollback.key, rollback.digest, managed) == StageProfileJournalError::Conflict,
            "local source resurrected retired legacy managed profile");
        const auto activeBytes = (static_cast<std::uint32_t>(bytes[8]) << 24U) |
            (static_cast<std::uint32_t>(bytes[9]) << 16U) |
            (static_cast<std::uint32_t>(bytes[10]) << 8U) | bytes[11];
        if (mode == 0U) {
            bytes.back() ^= 1U;
        } else if (mode == 1U) {
            bytes[16U + activeBytes + 20U] ^= 1U;
            devour::tests::refreshLegacyFixtureChecksum(bytes);
        } else if (mode == 2U) {
            bytes = std::vector<std::uint8_t>(bytes.begin() + 16,
                bytes.begin() + static_cast<std::ptrdiff_t>(16U + activeBytes));
        } else {
            // A valid local record may never stand in for a managed floor.
            const std::vector<std::uint8_t> active(bytes.begin() + 16,
                bytes.begin() + static_cast<std::ptrdiff_t>(16U + activeBytes));
            bytes.resize(16U + activeBytes);
            std::copy(bytes.begin() + 8, bytes.begin() + 12, bytes.begin() + 12);
            bytes.insert(bytes.end(), active.begin(), active.end());
            bytes.resize(bytes.size() + 32U);
            devour::tests::refreshLegacyFixtureChecksum(bytes);
        }
        writeAll(journal.journalPath(), bytes);
        WindowsStageProfileJournal restarted(temporary.path(), clock);
        const auto next = localRequest(recipient, 2U);
        const auto operation = input(next);
        expect(restarted.load().error == StageProfileJournalError::InvalidRecord &&
            restarted.prepare(operation.key, operation.digest, next) == StageProfileJournalError::InvalidRecord &&
            readAll(journal.journalPath()) == bytes,
            "invalid source/floor wrapper was accepted or silently replaced: " + std::to_string(mode));
    }
}

void transitionsPersistAcrossInstances()
{
    TemporaryDirectory temporary;
    const auto recipient = identity();
    const auto stage = request(recipient, 42U);
    const auto journalInput = input(stage);
    WindowsStageProfileJournal first(temporary.path());

    expect(
        first.load().error ==
            StageProfileJournalError::NotFound,
        "new journal was not empty");
    expect(
        first.prepare(
            journalInput.key,
            journalInput.digest,
            stage) == StageProfileJournalError::None,
        "prepare failed");

    WindowsStageProfileJournal second(temporary.path());
    auto prepared = second.load();
    expect(
        prepared.loaded() &&
            prepared.record->phase ==
                StageProfileJournalPhase::Prepared &&
            prepared.record->result ==
                LocalAgentError::Rejected,
        "prepared state did not persist");
    expect(
        devour::agent::encodeStageProfilePayload(
            prepared.record->request) ==
            devour::agent::encodeStageProfilePayload(stage),
        "prepared payload changed");
    expect(
        prepared.record->request.candidates.size() == 2U &&
            prepared.record->request.candidates.front()
                    .probePolicy ==
                AgentHealthProbePolicy::
                    TunnelNativeHttps204 &&
            prepared.record->request.candidates.back()
                    .probePolicy ==
                AgentHealthProbePolicy::
                    TunnelNativeHttps204ConnectivityOnly,
        "durable record lost the per-candidate probe policy");
    expect(
        second.markAcknowledged(
            journalInput.key,
            journalInput.digest) ==
            StageProfileJournalError::InvalidTransition,
        "prepared record skipped applied phase");
    expect(
        second.markApplied(
            journalInput.key,
            journalInput.digest,
            LocalAgentError::None) ==
            StageProfileJournalError::None,
        "applied transition failed");
    expect(
        second.markApplied(
            journalInput.key,
            journalInput.digest,
            LocalAgentError::None) ==
            StageProfileJournalError::None,
        "applied replay was not idempotent");
    expect(
        second.markAcknowledged(
            journalInput.key,
            journalInput.digest) ==
            StageProfileJournalError::None,
        "acknowledged transition failed");
    expect(
        second.markAcknowledged(
            journalInput.key,
            journalInput.digest) ==
            StageProfileJournalError::None,
        "acknowledgement replay was not idempotent");

    WindowsStageProfileJournal third(temporary.path());
    const auto acknowledged = third.load();
    expect(
        acknowledged.loaded() &&
            acknowledged.record->phase ==
                StageProfileJournalPhase::Acknowledged &&
            acknowledged.record->result ==
                LocalAgentError::None,
        "acknowledged state did not persist");
}

void conflictsAndMonotonicReplacementFailClosed()
{
    TemporaryDirectory temporary;
    const auto recipient = identity();
    const auto stage42 = request(recipient, 42U);
    const auto input42 = input(stage42);
    WindowsStageProfileJournal journal(temporary.path());
    expect(
        journal.prepare(
            input42.key, input42.digest, stage42) ==
            StageProfileJournalError::None,
        "initial prepare failed");

    const auto conflicting = request(recipient, 42U, 9U);
    const auto conflictingInput = input(conflicting);
    expect(
        journal.prepare(
            conflictingInput.key,
            conflictingInput.digest,
            conflicting) ==
            StageProfileJournalError::Conflict,
        "same idempotency key accepted changed payload");

    const auto stage43 = request(recipient, 43U);
    const auto input43 = input(stage43);
    expect(
        journal.prepare(
            input43.key, input43.digest, stage43) ==
            StageProfileJournalError::Conflict,
        "unacknowledged transaction was overwritten");
    expect(
        journal.markApplied(
            input42.key,
            input42.digest,
            LocalAgentError::None) ==
            StageProfileJournalError::None &&
            journal.markAcknowledged(
                input42.key,
                input42.digest) ==
                StageProfileJournalError::None,
        "unable to close initial transaction");
    expect(
        journal.prepare(
            conflictingInput.key,
            conflictingInput.digest,
            conflicting) ==
            StageProfileJournalError::Conflict,
        "same-version replacement was accepted");
    expect(
        journal.prepare(
            input43.key, input43.digest, stage43) ==
            StageProfileJournalError::None,
        "higher acknowledged successor was rejected");
}

void abandoningFailedStageClosesTransactionAndKeepsRollbackFloor()
{
    const auto recipient = identity();
    for (const bool applied : {false, true}) {
        TemporaryDirectory temporary;
        auto clock = std::make_shared<FakeValidityClock>();
        const auto stage = request(recipient, 207U, 1U, validity());
        const auto value = input(stage);
        WindowsStageProfileJournal journal(temporary.path(), clock);
        expect(journal.prepare(value.key, value.digest, stage) == StageProfileJournalError::None,
            "failed-stage fixture prepare failed");
        if (applied) {
            expect(journal.markApplied(value.key, value.digest, LocalAgentError::None) ==
                    StageProfileJournalError::None,
                "failed-stage fixture apply failed");
        }
        const auto original = journal.load();
        expect(journal.abandon(value.key, value.digest, LocalAgentError::Rejected) ==
                StageProfileJournalError::None,
            "known post-prepare failure did not close transaction");
        WindowsStageProfileJournal restarted(temporary.path(), clock);
        const auto failed = restarted.load();
        expect(failed.loaded() && failed.record->phase == StageProfileJournalPhase::Acknowledged &&
            failed.record->result == LocalAgentError::Rejected &&
            failed.record->idempotencyKey == value.key && failed.record->payloadDigest == value.digest &&
            failed.record->request.manifestVersion == 207U &&
            failed.record->request.validity == stage.validity &&
            failed.record->validityAnchor == original.record->validityAnchor &&
            !failed.record->validityAcceptancePolicy &&
            devour::agent::encodeStageProfilePayload(failed.record->request) ==
                devour::agent::encodeStageProfilePayload(stage),
            "abandon did not persist the failed terminal receipt with its original floor and validity");
        const auto failedBytes = readAll(restarted.journalPath());
        expect(restarted.prepare(value.key, value.digest, stage) == StageProfileJournalError::None &&
            restarted.markApplied(value.key, value.digest, LocalAgentError::None) == StageProfileJournalError::Conflict &&
            readAll(restarted.journalPath()) == failedBytes,
            "exact failed replay revived an abandoned stage");
        std::vector<StageProfileRequest> unsafeRequests;
        unsafeRequests.push_back(request(recipient, 206U, 1U, validity()));
        unsafeRequests.push_back(request(recipient, 207U, 9U, validity()));
        unsafeRequests.push_back(request(recipient, 208U, 1U, validity(6U)));
        unsafeRequests.push_back(request(recipient, 208U));
        for (const auto& unsafe : unsafeRequests) {
            const auto unsafeInput = input(unsafe);
            expect(restarted.prepare(unsafeInput.key, unsafeInput.digest, unsafe) ==
                    StageProfileJournalError::Conflict && readAll(restarted.journalPath()) == failedBytes,
                "abandoned record lost its manifest/epoch/schema rollback floor");
        }
        const auto next = request(recipient, 208U, 1U, validity());
        const auto nextInput = input(next);
        expect(restarted.prepare(nextInput.key, nextInput.digest, next) == StageProfileJournalError::None &&
            restarted.markApplied(nextInput.key, nextInput.digest, LocalAgentError::None) == StageProfileJournalError::None &&
            restarted.markAcknowledged(nextInput.key, nextInput.digest) == StageProfileJournalError::None,
            "higher version could not stage after known failure was abandoned");
    }
}

void abandonRequiresExactUnacknowledgedFailedTransaction()
{
    const auto recipient = identity();
    for (const bool applied : {false, true}) {
        TemporaryDirectory temporary;
        const auto stage = request(recipient, 207U);
        const auto value = input(stage);
        WindowsStageProfileJournal journal(temporary.path());
        expect(journal.prepare(value.key, value.digest, stage) == StageProfileJournalError::None,
            "abandon guard fixture prepare failed");
        if (applied) {
            expect(journal.markApplied(value.key, value.digest, LocalAgentError::None) ==
                    StageProfileJournalError::None,
                "abandon guard fixture apply failed");
        }
        const auto before = readAll(journal.journalPath());
        auto wrongDigest = value.digest;
        wrongDigest.front() ^= 1U;
        expect(journal.abandon(value.key + "-other", value.digest, LocalAgentError::Rejected) ==
                StageProfileJournalError::Conflict && readAll(journal.journalPath()) == before &&
            journal.abandon(value.key, wrongDigest, LocalAgentError::Rejected) ==
                StageProfileJournalError::Conflict && readAll(journal.journalPath()) == before,
            "abandon changed a nonmatching key or payload digest");
        expect(journal.abandon(value.key, value.digest, LocalAgentError::None) ==
                StageProfileJournalError::InvalidRecord && readAll(journal.journalPath()) == before,
            "abandon accepted a successful result or changed the pending receipt");
        expect(SetFileAttributesW(journal.journalPath().c_str(), FILE_ATTRIBUTE_READONLY) != FALSE,
            "unable to inject abandon storage failure");
        const auto refused = journal.abandon(value.key, value.digest, LocalAgentError::Rejected);
        const bool restored = SetFileAttributesW(journal.journalPath().c_str(), FILE_ATTRIBUTE_NORMAL) != FALSE;
        expect(restored && refused == StageProfileJournalError::StorageFailure &&
            readAll(journal.journalPath()) == before,
            "failed abandon write replaced original pending evidence or reported success");
        expect(journal.abandon(value.key, value.digest, LocalAgentError::Rejected) ==
                StageProfileJournalError::None,
            "abandon retry failed after storage repair");
        const auto terminal = readAll(journal.journalPath());
        expect(journal.abandon(value.key, value.digest, LocalAgentError::Unavailable) ==
                StageProfileJournalError::InvalidTransition && readAll(journal.journalPath()) == terminal,
            "abandon rewrote an already terminal failed result");
    }

    TemporaryDirectory temporary;
    const auto stage = request(recipient, 208U, 1U, validity());
    const auto value = input(stage);
    WindowsStageProfileJournal successful(temporary.path(), std::make_shared<FakeValidityClock>());
    expect(successful.prepare(value.key, value.digest, stage) == StageProfileJournalError::None &&
        successful.markApplied(value.key, value.digest, LocalAgentError::None) == StageProfileJournalError::None &&
        successful.markAcknowledged(value.key, value.digest) == StageProfileJournalError::None,
        "successful abandon guard fixture failed");
    const auto accepted = readAll(successful.journalPath());
    expect(successful.abandon(value.key, value.digest, LocalAgentError::Rejected) ==
            StageProfileJournalError::InvalidTransition && readAll(successful.journalPath()) == accepted,
        "abandon altered a successful acknowledged record");
}

void restartSupersessionRequiresExplicitConsentAndMonotonicScope()
{
    const auto recipient = identity();
    for (const bool applied : {false, true}) {
        TemporaryDirectory temporary;
        auto clock = std::make_shared<FakeValidityClock>();
        const auto stage = request(recipient, 207U, 1U, validity());
        const auto value = input(stage);
        {
            WindowsStageProfileJournal previousProcess(temporary.path(), clock);
            expect(previousProcess.prepare(value.key, value.digest, stage) == StageProfileJournalError::None,
                "restart supersession fixture prepare failed");
            if (applied) {
                expect(previousProcess.markApplied(value.key, value.digest, LocalAgentError::None) ==
                        StageProfileJournalError::None,
                    "restart supersession fixture apply failed");
            }
        }
        WindowsStageProfileJournal restarted(temporary.path(), clock);
        const auto before = readAll(restarted.journalPath());
        const auto next = request(recipient, 208U, 1U, validity());
        const auto nextInput = input(next);
        expect(restarted.prepare(nextInput.key, nextInput.digest, next) == StageProfileJournalError::Conflict &&
            restarted.prepare(nextInput.key, nextInput.digest, next, false) == StageProfileJournalError::Conflict &&
            readAll(restarted.journalPath()) == before,
            "pending transaction was overwritten without explicit supersession consent");
        std::vector<StageProfileRequest> unsafe;
        unsafe.push_back(request(recipient, 206U, 1U, validity()));
        unsafe.push_back(request(recipient, 207U, 9U, validity()));
        unsafe.push_back(request(recipient, 207U, 1U, validity(8U)));
        unsafe.push_back(request(recipient, 208U, 1U, validity(6U)));
        unsafe.push_back(request(recipient, 208U));
        auto otherProfile = request(recipient, 208U, 1U, validity());
        otherProfile.profileId.front() = '4';
        unsafe.push_back(std::move(otherProfile));
        auto otherDevice = request(recipient, 208U, 1U, validity());
        otherDevice.deviceId.front() = '4';
        unsafe.push_back(std::move(otherDevice));
        for (const auto& denied : unsafe) {
            const auto deniedInput = input(denied);
            expect(restarted.prepare(deniedInput.key, deniedInput.digest, denied, true) ==
                    StageProfileJournalError::Conflict && readAll(restarted.journalPath()) == before,
                "restart supersession changed scope, accepted equivocation or lowered the rollback floor");
        }
        expect(restarted.prepare(nextInput.key, nextInput.digest, next, true) == StageProfileJournalError::None,
            "explicit restart supersession rejected a higher manifest with equal epoch");
        const auto replaced = restarted.load();
        expect(replaced.loaded() && replaced.record->phase == StageProfileJournalPhase::Prepared &&
            replaced.record->request.manifestVersion == 208U &&
            replaced.record->idempotencyKey == nextInput.key && replaced.record->payloadDigest == nextInput.digest &&
            replaced.record->request.validity == next.validity &&
            restarted.markApplied(nextInput.key, nextInput.digest, LocalAgentError::None) == StageProfileJournalError::None &&
            restarted.markAcknowledged(nextInput.key, nextInput.digest) == StageProfileJournalError::None,
            "restart successor could not finish the ordinary stage transaction");
    }
}

void abandonmentAndSupersessionPreserveLegacyRetirement()
{
    const auto recipient = identity();
    const auto old = request(recipient, 207U);
    const auto key = devour::agent::stageProfileIdempotencyKey(old);
    const auto payload = devour::tests::legacyStagePayload(old);
    const auto digest = devour::tests::fixtureDigest(payload);
    for (const auto phase : {StageProfileJournalPhase::Prepared,
             StageProfileJournalPhase::Applied, StageProfileJournalPhase::Acknowledged}) {
        TemporaryDirectory temporary;
        const auto bytes = devour::tests::legacyStageJournal(payload, key, phase,
            phase == StageProfileJournalPhase::Prepared ? LocalAgentError::Rejected : LocalAgentError::None);
        WindowsStageProfileJournal journal(temporary.path(), std::make_shared<FakeValidityClock>());
        writeAll(journal.journalPath(), bytes);
        expect(journal.abandon(key, digest, LocalAgentError::Rejected) == StageProfileJournalError::InvalidTransition &&
            readAll(journal.journalPath()) == bytes,
            "abandon rewrote retired legacy evidence");
        std::vector<StageProfileRequest> unsafe;
        unsafe.push_back(request(recipient, 206U, 1U, validity()));
        unsafe.push_back(request(recipient, 207U, 9U, validity()));
        unsafe.push_back(request(recipient, 208U));
        auto otherProfile = request(recipient, 208U, 1U, validity());
        otherProfile.profileId.front() = '4';
        unsafe.push_back(std::move(otherProfile));
        auto otherDevice = request(recipient, 208U, 1U, validity());
        otherDevice.deviceId.front() = '4';
        unsafe.push_back(std::move(otherDevice));
        for (const auto& denied : unsafe) {
            const auto deniedInput = input(denied);
            expect(journal.prepare(deniedInput.key, deniedInput.digest, denied, true) ==
                    StageProfileJournalError::Conflict && readAll(journal.journalPath()) == bytes,
                "restart supersession bypassed legacy retirement rules");
        }
        const auto next = request(recipient, 208U, 1U, validity());
        const auto nextInput = input(next);
        expect(journal.prepare(nextInput.key, nextInput.digest, next, true) == StageProfileJournalError::None,
            "restart supersession prevented a valid bound legacy upgrade");
    }
}

void checkpointClockFaultTerminalizesPendingStageAndPreservesAcknowledgedSuccess()
{
    using devour::agent::LocalAgentSessionError;
    const auto recipient = identity();
    for (const bool acknowledged : {false, true}) {
        for (const bool expired : {false, true}) {
            TemporaryDirectory temporary;
            auto clock = std::make_shared<FakeValidityClock>();
            const auto stage = request(recipient, 207U, 1U, validity());
            const auto value = input(stage);
            WindowsStageProfileJournal journal(temporary.path(), clock);
            expect(journal.prepare(value.key, value.digest, stage) == StageProfileJournalError::None &&
                journal.markApplied(value.key, value.digest, LocalAgentError::None) == StageProfileJournalError::None,
                "checkpoint terminalization fixture failed");
            if (acknowledged) {
                expect(journal.markAcknowledged(value.key, value.digest) == StageProfileJournalError::None,
                    "checkpoint acknowledged-success fixture failed");
            }
            const auto original = journal.load();
            expect(original.loaded() && original.record->validityAcceptancePolicy.has_value(),
                "checkpoint fault fixture has no real acceptance policy to verify");
            const devour::agent::LocalAgentSessionSelection selected{
                .profileId = stage.profileId, .deviceId = stage.deviceId, .manifestVersion = stage.manifestVersion};
            const auto nominatedCheckpoint = clock->value;
            if (expired) {
                // A stale, valid caller checkpoint must not hide hard expiry
                // observed from the actual clock inside checkpointValidity.
                clock->advance(stage.validity->continueExistingUntilUnixSeconds - clock->value.wallUnixSeconds);
            } else {
                --clock->value.elapsedMilliseconds;
            }
            const auto expectedSessionFailure = expired ? LocalAgentSessionError::ProfileExpired :
                LocalAgentSessionError::ClockUntrusted;
            const auto expectedStageFailure = expired ? LocalAgentError::ProfileExpired : LocalAgentError::ClockUntrusted;
            expect(journal.checkpointValidity(selected, nominatedCheckpoint) == StageProfileJournalError::InvalidRecord,
                "checkpoint trusted the nominated timestamp over the actual expired or regressed clock");
            WindowsStageProfileJournal restarted(temporary.path(), clock);
            const auto terminal = restarted.load();
            expect(terminal.loaded() && terminal.record->phase == StageProfileJournalPhase::Acknowledged &&
                terminal.record->validityFailure == expectedSessionFailure &&
                terminal.record->result == (acknowledged ? LocalAgentError::None : expectedStageFailure) &&
                (acknowledged ? terminal.record->validityAcceptancePolicy == original.record->validityAcceptancePolicy :
                    !terminal.record->validityAcceptancePolicy) &&
                terminal.record->idempotencyKey == value.key && terminal.record->payloadDigest == value.digest &&
                terminal.record->validityAnchor == original.record->validityAnchor &&
                devour::agent::encodeStageProfilePayload(terminal.record->request) ==
                    devour::agent::encodeStageProfilePayload(stage),
                "checkpoint fault lost signed bounds/floor, preserved pending success or changed an acknowledged success");
            const auto terminalBytes = readAll(journal.journalPath());
            std::vector<StageProfileRequest> unsafe;
            unsafe.push_back(request(recipient, 206U, 1U, validity()));
            unsafe.push_back(request(recipient, 207U, 9U, validity()));
            unsafe.push_back(request(recipient, 208U, 1U, validity(6U)));
            for (const auto& denied : unsafe) {
                const auto deniedInput = input(denied);
                expect(restarted.prepare(deniedInput.key, deniedInput.digest, denied, true) ==
                        StageProfileJournalError::Conflict && readAll(journal.journalPath()) == terminalBytes,
                    "checkpoint terminalization discarded the manifest or epoch rollback floor");
            }
            expect(restarted.abandon(value.key, value.digest, LocalAgentError::Rejected) ==
                    StageProfileJournalError::InvalidTransition && readAll(journal.journalPath()) == terminalBytes,
                "abandon changed a checkpoint-terminalized receipt");
        }
    }
}

void journalIsProtectedAndNeverStoresPlaintext()
{
    TemporaryDirectory temporary;
    const auto recipient = identity();
    const auto stage = request(recipient, 42U);
    const auto journalInput = input(stage);
    WindowsStageProfileJournal journal(temporary.path());
    expect(
        journal.prepare(
            journalInput.key,
            journalInput.digest,
            stage) == StageProfileJournalError::None,
        "protected journal prepare failed");

    const auto bytes = readAll(journal.journalPath());
    const std::string secret =
        "wireguard-private-fixture-secret";
    expect(
        !contains(
            bytes,
            std::span<const std::uint8_t>(
                reinterpret_cast<const std::uint8_t*>(
                    secret.data()),
                secret.size())),
        "journal contains plaintext protocol secret");
    expect(
        daclIsProtected(temporary.path()) &&
            daclIsProtected(journal.journalPath()),
        "journal root/file DACL is not protected");
    HANDLE scanner = CreateFileW(journal.journalPath().c_str(), GENERIC_READ,
        FILE_SHARE_READ, nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    expect(scanner != INVALID_HANDLE_VALUE, "stage journal FILE_SHARE_READ scanner fixture failed");
    const auto scanned = journal.load();
    CloseHandle(scanner);
    expect(scanned.loaded() && scanned.record->payloadDigest == journalInput.digest,
        "read-only antivirus scanner prevented service stage-journal load");
    scanner = CreateFileW(journal.journalPath().c_str(), GENERIC_READ,
        0U, nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    expect(scanner != INVALID_HANDLE_VALUE, "stage journal transient scanner fixture failed");
    std::jthread finishScan([scanner] { Sleep(30U); CloseHandle(scanner); });
    const auto afterScan = journal.load();
    finishScan.join();
    expect(afterScan.loaded() && afterScan.record->payloadDigest == journalInput.digest,
        "transient antivirus contention lost the exact stage-journal record");
}

void validityAnchorPersistsAndReplayCannotRenewIt()
{
    TemporaryDirectory temporary;
    const auto recipient = identity();
    auto clock = std::make_shared<FakeValidityClock>();
    const auto stage = request(recipient, 42U, 1U, validity());
    const auto journalInput = input(stage);
    WindowsStageProfileJournal journal(temporary.path(), clock);
    expect(journal.prepare(journalInput.key, journalInput.digest, stage) ==
        StageProfileJournalError::None, "schema2 prepare failed");
    const auto initial = journal.load();
    expect(initial.loaded() && initial.record->validityAnchor == clock->value &&
        initial.record->request.validity == stage.validity,
        "schema2 durable anchor or signed validity was lost");
    const auto persisted = readAll(journal.journalPath());
    expect(std::string(persisted.begin(), persisted.begin() + 8U) == "RBSJ0003",
        "deadline-aware journal did not receive a new record version");
    clock->value.wallUnixSeconds += 10U;
    clock->value.elapsedMilliseconds += 10000U;
    WindowsStageProfileJournal reopened(temporary.path(), clock);
    expect(reopened.prepare(journalInput.key, journalInput.digest, stage) ==
            StageProfileJournalError::None &&
        readAll(journal.journalPath()) == persisted,
        "exact stage replay renewed the durable anchor");
    clock->value.bootId = std::string(64U, 'b');
    expect(reopened.prepare(journalInput.key, journalInput.digest, stage) ==
            StageProfileJournalError::InvalidRecord,
        "cross-boot replay renewed validity");
    const auto invalidated = reopened.load();
    expect(invalidated.loaded() &&
        invalidated.record->validityFailure == devour::agent::LocalAgentSessionError::ClockUntrusted &&
        invalidated.record->validityAnchor == initial.record->validityAnchor,
        "cross-boot failure was not persisted alongside original anchor");
}

void ownedAppliedClockFailureCanBeRevalidatedWithoutRenewingSignedBounds()
{
    using namespace devour::agent;
    for (unsigned scenario = 0U; scenario != 9U; ++scenario) {
        TemporaryDirectory temporary;
        auto clock = std::make_shared<FakeValidityClock>();
        const auto stage = request(identity(), 42U, 1U, validity());
        const auto value = input(stage);
        WindowsStageProfileJournal journal(temporary.path(), clock);
        expect(journal.prepare(value.key, value.digest, stage) == StageProfileJournalError::None,
            "clock revalidation fixture prepare failed");
        if (scenario != 8U)
            expect(journal.markApplied(value.key, value.digest, LocalAgentError::None) == StageProfileJournalError::None,
                "clock revalidation fixture apply failed");
        // Existing same-boot repair is explicitly a legacy/no-policy case.
        // Newly accepted v3 rollback receipts require fresh API authority.
        writeAll(journal.journalPath(), sameBootOnlyV2Record(readAll(journal.journalPath())));
        LocalAgentSessionSelection selected{.profileId = stage.profileId, .deviceId = stage.deviceId,
            .manifestVersion = stage.manifestVersion};
        expect(journal.invalidateValidity(selected, scenario == 7U ? LocalAgentSessionError::ProfileExpired :
                LocalAgentSessionError::ClockUntrusted) == StageProfileJournalError::None,
            "clock revalidation fixture failure receipt missing");
        const auto before = readAll(journal.journalPath());
        auto checkpoint = clock->value;
        checkpoint.wallUnixSeconds += 10U;
        checkpoint.elapsedMilliseconds += 10000U;
        if (scenario == 1U) selected.deviceId = "77777777-7777-4777-8777-777777777777";
        if (scenario == 2U) ++selected.manifestVersion;
        if (scenario == 3U) checkpoint.bootId = std::string(64U, 'b');
        if (scenario == 4U) checkpoint.elapsedMilliseconds = clock->value.elapsedMilliseconds - 1U;
        if (scenario == 5U) checkpoint.wallUnixSeconds = clock->value.wallUnixSeconds;
        if (scenario == 6U) checkpoint.wallUnixSeconds = stage.validity->notAfterUnixSeconds;
        const auto result = journal.revalidateClockFailure(selected, checkpoint);
        if (scenario != 0U) {
            expect(result != StageProfileJournalError::None && readAll(journal.journalPath()) == before,
                "clock repair erased foreign, expired, rejected, boot-invalid or backward-time evidence");
            continue;
        }
        const auto repaired = journal.load();
        expect(result == StageProfileJournalError::None && repaired.loaded() &&
            repaired.record->validityFailure == LocalAgentSessionError::None &&
            repaired.record->validityAnchor == checkpoint && repaired.record->request.validity == stage.validity &&
            repaired.record->request.manifestVersion == stage.manifestVersion &&
            repaired.record->payloadDigest == value.digest && repaired.record->idempotencyKey == value.key &&
            repaired.record->phase == StageProfileJournalPhase::Acknowledged && repaired.record->result == LocalAgentError::None,
            "owned clock repair renewed signed validity, changed credentials/floors or failed to repair");
    }
}

void versionAdvanceCannotRollbackEpochOrSchema()
{
    TemporaryDirectory temporary;
    const auto recipient = identity();
    auto clock = std::make_shared<FakeValidityClock>();
    WindowsStageProfileJournal journal(temporary.path(), clock);
    const auto accept = [&](const StageProfileRequest& stage) {
        const auto value = input(stage);
        expect(journal.prepare(value.key, value.digest, stage) ==
                StageProfileJournalError::None &&
            journal.markApplied(value.key, value.digest, LocalAgentError::None) ==
                StageProfileJournalError::None &&
            journal.markAcknowledged(value.key, value.digest) ==
                StageProfileJournalError::None,
            "epoch fixture advance failed");
    };
    accept(request(recipient, 41U));
    accept(request(recipient, 42U, 1U, validity()));
    for (const auto lowerEpoch : {0U, 6U}) {
        const auto next = request(recipient, 43U, 1U,
            lowerEpoch == 0U ? std::optional<AgentProfileValidity>{}
                            : std::optional<AgentProfileValidity>{validity(lowerEpoch)});
        const auto nextInput = input(next);
        expect(journal.prepare(nextInput.key, nextInput.digest, next) ==
                StageProfileJournalError::Conflict,
            "version advance lowered epoch or downgraded schema");
    }
    const auto equivocation = request(recipient, 42U, 1U, validity(8U));
    const auto equivocationInput = input(equivocation);
    expect(journal.prepare(equivocationInput.key, equivocationInput.digest, equivocation) ==
            StageProfileJournalError::Conflict,
        "same-version epoch equivocation was accepted");
    accept(request(recipient, 43U, 1U, validity(7U)));
    accept(request(recipient, 44U, 1U, validity(8U)));
}

void authenticatedAcceptedJournalReopensAcrossBootsWithoutRenewal()
{
    using namespace devour::agent;
    TemporaryDirectory temporary;
    auto material = generateAgentEncryptionIdentity();
    expect(material.loaded(), "authenticated journal identity fixture failed");
    auto source = std::make_shared<FakeValidityClock>();
    auto clock = std::make_shared<AuthenticatedProfileValidityClock>(source, *material.material);
    const auto capabilities = sampleProfileValidityCapabilities(clock);
    expect(capabilities.has_value(), "authenticated journal challenge fixture failed");
    auto bounds = validity();
    bounds.bootSessionId = capabilities->profileBootId;
    bounds.bootElapsedMilliseconds = capabilities->profileBootElapsedMilliseconds;
    const auto stage = request(material.material->identity, 42U, 1U, bounds);
    const auto value = input(stage);
    const LocalAgentSessionSelection selected{.profileId = stage.profileId, .deviceId = stage.deviceId,
        .manifestVersion = stage.manifestVersion};
    WindowsStageProfileJournal original(temporary.path(), clock);
    expect(original.prepare(value.key, value.digest, stage) == StageProfileJournalError::None &&
        !original.load().record->validityAcceptancePolicy,
        "prepared profile acquired cross-boot authority before successful acceptance");
    expect(original.markApplied(value.key, value.digest, LocalAgentError::None) == StageProfileJournalError::None &&
        original.markAcknowledged(value.key, value.digest) == StageProfileJournalError::None,
        "accepted journal apply fixture failed");
    const auto accepted = original.load();
    expect(accepted.loaded() && accepted.record->validityAcceptancePolicy &&
        accepted.record->validityAcceptancePolicy->version == 1U &&
        accepted.record->validityAcceptancePolicy->originalOfflineUsableUntilUnixSeconds == bounds.offlineUsableUntilUnixSeconds &&
        accepted.record->validityAcceptancePolicy->originalBootId == source->value.bootId,
        "successful acceptance did not persist its separate original-deadline policy");
    source->value.wallUnixSeconds = 1050U;
    source->value.elapsedMilliseconds += 50000U;
    ProfileValidityLease live(clock);
    expect(live.restore(stage.validity, *accepted.record->validityAnchor,
        accepted.record->validityAcceptancePolicy) == LocalAgentSessionError::None &&
        original.checkpointValidity(selected, *live.checkpoint()) == StageProfileJournalError::None &&
        original.load().record->validityAnchor->wallUnixSeconds == 1050U,
        "elapsed-derived high water was not persisted before reboot");

    for (const auto boot : {'b', 'c'}) {
        source->value = {.wallUnixSeconds = boot == 'b' ? 1060U : 1099U,
            .elapsedMilliseconds = 500U, .bootId = std::string(64U, boot)};
        auto reopenedClock = std::make_shared<AuthenticatedProfileValidityClock>(source, *material.material);
        WindowsStageProfileJournal reopened(temporary.path(), reopenedClock);
        expect(reopened.prepare(value.key, value.digest, stage) == StageProfileJournalError::None,
            "accepted original profile did not replay across a real authenticated boot change");
        const auto durable = reopened.load();
        expect(durable.loaded() && durable.record->validityAnchor->bootId == source->value.bootId &&
            durable.record->validityAnchor->wallUnixSeconds == source->value.wallUnixSeconds &&
            durable.record->request.validity == stage.validity && durable.record->payloadDigest == value.digest &&
            durable.record->request.deviceId == stage.deviceId && durable.record->idempotencyKey == value.key &&
            durable.record->validityAcceptancePolicy == accepted.record->validityAcceptancePolicy,
            "cross-boot atomic checkpoint rewrote profile/device/digest, signed proof or original deadline");
        WindowsStageProfileJournal serviceRestart(temporary.path(), reopenedClock);
        const auto restored = serviceRestart.load();
        ProfileValidityLease lease(reopenedClock);
        expect(lease.restore(restored.record->request.validity, *restored.record->validityAnchor,
            restored.record->validityAcceptancePolicy) == LocalAgentSessionError::None,
            "same-boot service restart lost the accepted cross-boot policy");
    }
    source->value.wallUnixSeconds = bounds.offlineUsableUntilUnixSeconds;
    WindowsStageProfileJournal expired(temporary.path(), clock);
    expect(expired.prepare(value.key, value.digest, stage) == StageProfileJournalError::InvalidRecord &&
        expired.load().record->validityFailure == LocalAgentSessionError::ProfileExpired,
        "accepted replay renewed its original offline cutoff after multiple boots");
}

void steadyCheckpointsDoNotRewriteTheJournal()
{
    // 22.12: an idle connected PC rewrote and flushed this protected file every
    // second. Within one boot the running clock alone restores the high water.
    using namespace devour::agent;
    TemporaryDirectory temporary;
    auto material = generateAgentEncryptionIdentity();
    expect(material.loaded(), "steady checkpoint identity fixture failed");
    auto source = std::make_shared<FakeValidityClock>();
    auto clock = std::make_shared<AuthenticatedProfileValidityClock>(source, *material.material);
    const auto capabilities = sampleProfileValidityCapabilities(clock);
    expect(capabilities.has_value(), "steady checkpoint challenge fixture failed");
    auto bounds = validity();
    bounds.bootSessionId = capabilities->profileBootId;
    bounds.bootElapsedMilliseconds = capabilities->profileBootElapsedMilliseconds;
    const auto stage = request(material.material->identity, 42U, 1U, bounds);
    const auto value = input(stage);
    const LocalAgentSessionSelection selected{.profileId = stage.profileId, .deviceId = stage.deviceId,
        .manifestVersion = stage.manifestVersion};
    WindowsStageProfileJournal journal(temporary.path(), clock);
    expect(journal.prepare(value.key, value.digest, stage) == StageProfileJournalError::None &&
        journal.markApplied(value.key, value.digest, LocalAgentError::None) == StageProfileJournalError::None &&
        journal.markAcknowledged(value.key, value.digest) == StageProfileJournalError::None,
        "steady checkpoint stage fixture failed");
    const auto accepted = journal.load();
    const auto start = accepted.record->validityAnchor->wallUnixSeconds;
    ProfileValidityLease live(clock);
    expect(live.restore(stage.validity, *accepted.record->validityAnchor,
        accepted.record->validityAcceptancePolicy) == LocalAgentSessionError::None,
        "steady checkpoint lease fixture failed");
    const auto checkpoint = [&] {
        return live.checkContinuation() == LocalAgentSessionError::None &&
            journal.checkpointValidity(selected, *live.checkpoint()) == StageProfileJournalError::None;
    };
    const auto before = readAll(journal.journalPath());
    for (unsigned second = 0U; second < 29U; ++second) {
        source->advance(1U);
        expect(checkpoint(), "steady checkpoint was refused");
    }
    expect(readAll(journal.journalPath()) == before, "steady checkpoint rewrote the journal");
    source->advance(1U);
    expect(checkpoint() && journal.load().record->validityAnchor->wallUnixSeconds == start + 30U,
        "stored high water trailed the running clock by a whole interval");
    // Whole wall seconds can tick once ahead of elapsed time: still not a jump.
    const auto rounded = readAll(journal.journalPath());
    source->value.wallUnixSeconds += 1U;
    expect(checkpoint() && readAll(journal.journalPath()) == rounded, "wall rounding rewrote the journal");
    // A short forward correction is not explained by elapsed time: a restart
    // after the clock is set back must not forget it.
    source->value.wallUnixSeconds += 24U;
    expect(checkpoint() && journal.load().record->validityAnchor->wallUnixSeconds == start + 55U,
        "short forward clock correction was not stored");
    source->value.wallUnixSeconds -= 25U;
    source->advance(1U);
    ProfileValidityLease restarted(clock);
    const auto kept = journal.load();
    expect(restarted.restore(stage.validity, *kept.record->validityAnchor,
            kept.record->validityAcceptancePolicy) == LocalAgentSessionError::None &&
        restarted.checkpoint()->wallUnixSeconds == start + 56U,
        "a restart after a clock rollback lost observed time");
}

void signedLeadReplayCheckpointIsAcceptedWithoutStoringCallerTime()
{
    // 21.10: the server clock ran ~2 s ahead of the PC. The pipe's lease keeps
    // that signed lead (issuedAt + signed age); the journal's own restore drops
    // it and floors elapsed time once more, so for part of every second the
    // replay checkpoint was one second "ahead" and every replay was Rejected.
    using namespace devour::agent;
    TemporaryDirectory temporary;
    auto material = generateAgentEncryptionIdentity();
    expect(material.loaded(), "signed-lead journal identity fixture failed");
    auto source = std::make_shared<FakeValidityClock>();
    auto clock = std::make_shared<AuthenticatedProfileValidityClock>(source, *material.material);
    const auto capabilities = sampleProfileValidityCapabilities(clock);
    expect(capabilities.has_value(), "signed-lead challenge fixture failed");
    auto bounds = validity();
    bounds.issuedAtUnixSeconds = source->value.wallUnixSeconds + 2U;
    bounds.notBeforeUnixSeconds = bounds.issuedAtUnixSeconds;  // as the server signs it
    bounds.bootSessionId = capabilities->profileBootId;
    bounds.bootElapsedMilliseconds = capabilities->profileBootElapsedMilliseconds;
    const auto stage = request(material.material->identity, 42U, 1U, bounds);
    const auto value = input(stage);
    const LocalAgentSessionSelection selected{.profileId = stage.profileId, .deviceId = stage.deviceId,
        .manifestVersion = stage.manifestVersion};
    // The stage lands 0.6 s after the signed sample; the pipe's lease starts there too.
    source->value.elapsedMilliseconds = bounds.bootElapsedMilliseconds + 600U;
    WindowsStageProfileJournal journal(temporary.path(), clock);
    expect(journal.prepare(value.key, value.digest, stage) == StageProfileJournalError::None &&
        journal.markApplied(value.key, value.digest, LocalAgentError::None) == StageProfileJournalError::None &&
        journal.markAcknowledged(value.key, value.digest) == StageProfileJournalError::None,
        "signed-lead stage fixture failed");
    const auto accepted = journal.load();
    expect(accepted.loaded() && accepted.record->validityAcceptancePolicy &&
        accepted.record->validityAnchor->wallUnixSeconds == bounds.issuedAtUnixSeconds,
        "signed-lead acceptance did not anchor at the signed time");
    ProfileValidityLease pipe(clock);
    expect(pipe.begin(stage.validity) == LocalAgentSessionError::None, "pipe lease fixture failed");
    // 0.9 s later the signed age crosses a whole second, the stored anchor's does not.
    source->value.elapsedMilliseconds += 900U;
    expect(pipe.checkNewConnection() == LocalAgentSessionError::None &&
        pipe.checkpoint()->wallUnixSeconds == bounds.issuedAtUnixSeconds + 1U,
        "fixture did not reproduce the one-second signed lead");
    expect(journal.checkpointValidity(selected, *pipe.checkpoint()) == StageProfileJournalError::None,
        "replay checkpoint with the signed lead was rejected");
    const auto after = journal.load();
    expect(after.loaded() && after.record->validityFailure == LocalAgentSessionError::None &&
        after.record->validityAnchor->wallUnixSeconds == bounds.issuedAtUnixSeconds &&
        after.record->validityAcceptancePolicy == accepted.record->validityAcceptancePolicy,
        "caller time leaked into the durable anchor or the accepted policy changed");
    auto foreign = *pipe.checkpoint();
    foreign.bootId = std::string(64U, 'f');
    expect(journal.checkpointValidity(selected, foreign) == StageProfileJournalError::InvalidRecord,
        "a checkpoint from another boot was accepted");
    auto ahead = *pipe.checkpoint();
    ahead.elapsedMilliseconds += 60000U;
    expect(journal.checkpointValidity(selected, ahead) == StageProfileJournalError::InvalidRecord,
        "a checkpoint ahead of the monotonic clock was accepted");
}

void crossBootAcceptanceRejectsLegacyMissingFailedAndWrongAgentEvidence()
{
    using namespace devour::agent;
    for (const unsigned scenario : {0U, 1U, 2U, 3U, 4U, 5U, 6U, 7U}) {
        TemporaryDirectory temporary;
        auto material = generateAgentEncryptionIdentity();
        expect(material.loaded(), "negative accepted journal identity fixture failed");
        auto source = std::make_shared<FakeValidityClock>();
        auto clock = std::make_shared<AuthenticatedProfileValidityClock>(source, *material.material);
        const auto capabilities = sampleProfileValidityCapabilities(clock);
        expect(capabilities.has_value(), "negative accepted challenge fixture failed");
        auto bounds = validity();
        bounds.bootSessionId = capabilities->profileBootId;
        bounds.bootElapsedMilliseconds = capabilities->profileBootElapsedMilliseconds;
        const auto stage = request(material.material->identity, 42U, 1U, bounds);
        const auto value = input(stage);
        WindowsStageProfileJournal journal(temporary.path(), clock);
        expect(journal.prepare(value.key, value.digest, stage) == StageProfileJournalError::None,
            "negative accepted prepare fixture failed");
        if (scenario != 1U)
            expect(journal.markApplied(value.key, value.digest, scenario == 2U ? LocalAgentError::Rejected : LocalAgentError::None) ==
                StageProfileJournalError::None, "negative accepted apply fixture failed");
        if (scenario == 0U)
            writeAll(journal.journalPath(), sameBootOnlyV2Record(readAll(journal.journalPath())));
        if (scenario == 4U || scenario == 5U) {
            auto bytes = readAll(journal.journalPath());
            if (scenario == 4U) bytes[50U] = 2U;
            else ++bytes[58U]; // different original deadline, valid outer checksum
            devour::tests::refreshLegacyFixtureChecksum(bytes);
            writeAll(journal.journalPath(), bytes);
        }
        source->value = {.wallUnixSeconds = scenario == 3U ? bounds.offlineUsableUntilUnixSeconds : 1060U,
            .elapsedMilliseconds = 500U, .bootId = std::string(64U, 'b')};
        std::shared_ptr<IProfileValidityClock> restoredClock = clock;
        if (scenario == 6U) {
            auto replacement = generateAgentEncryptionIdentity();
            expect(replacement.loaded(), "wrong agent identity fixture failed");
            restoredClock = std::make_shared<AuthenticatedProfileValidityClock>(source, *replacement.material);
        }
        if (scenario == 7U) restoredClock = source; // a raw clock cannot verify accepted authority
        WindowsStageProfileJournal reopened(temporary.path(), restoredClock);
        expect(reopened.prepare(value.key, value.digest, stage) != StageProfileJournalError::None,
            "legacy, prepared, failed, expired, corrupt or wrong-agent record authorized cross-boot replay");
        if (scenario == 3U) {
            const auto failed = reopened.load();
            expect(failed.loaded() && failed.record->validityFailure == LocalAgentSessionError::ProfileExpired,
                "signed cutoff did not persist terminal local evidence");
            source->value.wallUnixSeconds = 999U;
            const LocalAgentSessionSelection selected{.profileId = stage.profileId, .deviceId = stage.deviceId,
                .manifestVersion = stage.manifestVersion};
            expect(reopened.revalidateClockFailure(selected, source->value) == StageProfileJournalError::InvalidRecord &&
                reopened.prepare(value.key, value.digest, stage) == StageProfileJournalError::InvalidRecord,
                "local wall rollback erased observed expiry without a newly accepted API profile");
        }
    }
}

void sameBootAcceptedLegacyAdoptsPolicyAtomicallyBeforeFirstReboot()
{
    using namespace devour::agent;
    for (const bool repeatApplied : {false, true}) {
        TemporaryDirectory temporary;
        auto material = generateAgentEncryptionIdentity();
        expect(material.loaded(), "same-boot migration identity fixture failed");
        auto source = std::make_shared<FakeValidityClock>();
        auto clock = std::make_shared<AuthenticatedProfileValidityClock>(source, *material.material);
        const auto capabilities = sampleProfileValidityCapabilities(clock);
        expect(capabilities.has_value(), "same-boot migration challenge fixture failed");
        auto bounds = validity();
        bounds.bootSessionId = capabilities->profileBootId;
        bounds.bootElapsedMilliseconds = capabilities->profileBootElapsedMilliseconds;
        const auto stage = request(material.material->identity, 42U, 1U, bounds);
        const auto value = input(stage);
        WindowsStageProfileJournal original(temporary.path(), clock);
        expect(original.prepare(value.key, value.digest, stage) == StageProfileJournalError::None &&
            original.markApplied(value.key, value.digest, LocalAgentError::None) == StageProfileJournalError::None,
            "same-boot migration accepted fixture failed");
        const auto legacyBytes = sameBootOnlyV2Record(readAll(original.journalPath()));
        writeAll(original.journalPath(), legacyBytes);
        source->advance(10U);
        WindowsStageProfileJournal upgraded(temporary.path(), clock);
        const auto legacy = upgraded.load();
        expect(legacy.loaded() && !legacy.record->validityAcceptancePolicy && legacy.record->request.validity == stage.validity,
            "legacy load invented cross-boot authority before strict same-boot adoption");
        const auto adopt = [&] {
            return repeatApplied ? upgraded.markApplied(value.key, value.digest, LocalAgentError::None) :
                upgraded.prepare(value.key, value.digest, stage);
        };
        HANDLE scanner = CreateFileW(upgraded.journalPath().c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr,
            OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
        expect(scanner != INVALID_HANDLE_VALUE, "unable to block legacy adoption checkpoint");
        const auto refused = adopt();
        CloseHandle(scanner);
        expect(refused == StageProfileJournalError::StorageFailure && readAll(upgraded.journalPath()) == legacyBytes,
            "failed atomic legacy adoption reported admission or replaced previous accepted evidence");
        expect(adopt() == StageProfileJournalError::None, "strict same-boot accepted legacy state could not adopt policy");
        const auto adopted = upgraded.load();
        const auto bytes = readAll(upgraded.journalPath());
        expect(adopted.loaded() && adopted.record->validityAcceptancePolicy &&
            std::string(bytes.begin(), bytes.begin() + 8U) == "RBSJ0003" &&
            adopted.record->request.validity == stage.validity && adopted.record->payloadDigest == value.digest &&
            adopted.record->idempotencyKey == value.key && adopted.record->request.deviceId == stage.deviceId &&
            adopted.record->validityAcceptancePolicy->originalOfflineUsableUntilUnixSeconds == bounds.offlineUsableUntilUnixSeconds &&
            adopted.record->validityAcceptancePolicy->originalBootId == source->value.bootId,
            "same-boot migration changed the profile, identity, original deadline or signed proof");
        source->value = {.wallUnixSeconds = 1099U, .elapsedMilliseconds = 500U, .bootId = std::string(64U, 'b')};
        WindowsStageProfileJournal rebooted(temporary.path(), clock);
        expect(rebooted.prepare(value.key, value.digest, stage) == StageProfileJournalError::None,
            "same-boot adopted legacy policy failed its first bounded reboot");
        source->value.wallUnixSeconds = 1100U;
        expect(rebooted.prepare(value.key, value.digest, stage) == StageProfileJournalError::InvalidRecord &&
            rebooted.load().record->validityFailure == LocalAgentSessionError::ProfileExpired,
            "same-boot legacy adoption renewed the original deadline");
    }
}

void crossBootCheckpointStorageFailureCannotAdmitOrReplaceAcceptedState()
{
    using namespace devour::agent;
    TemporaryDirectory temporary;
    auto material = generateAgentEncryptionIdentity();
    expect(material.loaded(), "checkpoint failure identity fixture failed");
    auto source = std::make_shared<FakeValidityClock>();
    auto clock = std::make_shared<AuthenticatedProfileValidityClock>(source, *material.material);
    const auto capabilities = sampleProfileValidityCapabilities(clock);
    expect(capabilities.has_value(), "checkpoint failure challenge fixture failed");
    auto bounds = validity();
    bounds.bootSessionId = capabilities->profileBootId;
    bounds.bootElapsedMilliseconds = capabilities->profileBootElapsedMilliseconds;
    const auto stage = request(material.material->identity, 42U, 1U, bounds);
    const auto value = input(stage);
    WindowsStageProfileJournal journal(temporary.path(), clock);
    expect(journal.prepare(value.key, value.digest, stage) == StageProfileJournalError::None &&
        journal.markApplied(value.key, value.digest, LocalAgentError::None) == StageProfileJournalError::None,
        "checkpoint failure accepted fixture failed");
    const auto accepted = journal.load();
    const auto before = readAll(journal.journalPath());
    source->value = {.wallUnixSeconds = 1060U, .elapsedMilliseconds = 500U, .bootId = std::string(64U, 'b')};
    ProfileValidityLease lease(clock);
    expect(lease.restore(stage.validity, *accepted.record->validityAnchor,
        accepted.record->validityAcceptancePolicy) == LocalAgentSessionError::None,
        "checkpoint failure lease fixture failed");
    HANDLE scanner = CreateFileW(journal.journalPath().c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr,
        OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    expect(scanner != INVALID_HANDLE_VALUE, "unable to hold acceptance checkpoint against replacement");
    const LocalAgentSessionSelection selected{.profileId = stage.profileId, .deviceId = stage.deviceId,
        .manifestVersion = stage.manifestVersion};
    const auto failed = journal.checkpointValidity(selected, *lease.checkpoint());
    CloseHandle(scanner);
    expect(failed == StageProfileJournalError::StorageFailure && readAll(journal.journalPath()) == before,
        "failed atomic checkpoint reported admission success or replaced original accepted evidence");
    expect(journal.checkpointValidity(selected, *lease.checkpoint()) == StageProfileJournalError::None &&
        journal.load().record->validityAnchor->bootId == source->value.bootId,
        "transient checkpoint storage failure poisoned safe original-deadline restoration");
    source->advance(90U); // past the 1100 new-connection cutoff, before 1200 continuation cutoff
    expect(lease.checkNewConnection() == LocalAgentSessionError::ProfileExpired &&
        lease.checkContinuation() == LocalAgentSessionError::None &&
        journal.checkpointValidity(selected, *lease.checkpoint()) == StageProfileJournalError::None,
        "accepted checkpoint cut off existing traffic at the new-connection deadline");
    const auto continuing = journal.load();
    expect(continuing.loaded() && continuing.record->validityAnchor->wallUnixSeconds == 1150U &&
        continuing.record->validityFailure == LocalAgentSessionError::None &&
        continuing.record->validityAcceptancePolicy->originalOfflineUsableUntilUnixSeconds == 1100U,
        "continuation checkpoint renewed the offline deadline or lost elapsed high water");
}

void invalidTimeCannotCreateAStageJournal()
{
    for (const auto mode : {0U, 1U, 2U}) {
        TemporaryDirectory temporary;
        const auto recipient = identity();
        auto clock = std::make_shared<FakeValidityClock>();
        auto bounds = validity();
        if (mode == 0U) {
            bounds.notBeforeUnixSeconds = 1001U;
        } else if (mode == 1U) {
            clock->value.wallUnixSeconds = bounds.offlineUsableUntilUnixSeconds;
        } else {
            clock->available = false;
        }
        const auto stage = request(recipient, 42U, 1U, bounds);
        const auto journalInput = input(stage);
        WindowsStageProfileJournal journal(temporary.path(), clock);
        expect(journal.prepare(journalInput.key, journalInput.digest, stage) ==
                StageProfileJournalError::InvalidRecord &&
            journal.load().error == StageProfileJournalError::NotFound,
            "future, expired or untrusted-clock stage was persisted");
    }
}

void corruptionIsNotSilentlyReplaced()
{
    TemporaryDirectory temporary;
    const auto recipient = identity();
    const auto stage = request(recipient, 42U);
    const auto journalInput = input(stage);
    WindowsStageProfileJournal journal(temporary.path());
    expect(
        journal.prepare(
            journalInput.key,
            journalInput.digest,
            stage) == StageProfileJournalError::None,
        "corruption fixture prepare failed");

    auto corrupted = readAll(journal.journalPath());
    expect(
        corrupted.size() > 64U,
        "journal fixture unexpectedly short");
    corrupted[20U] ^= 0x80U;
    writeAll(journal.journalPath(), corrupted);

    WindowsStageProfileJournal reopened(temporary.path());
    expect(
        reopened.load().error ==
            StageProfileJournalError::InvalidRecord,
        "corrupted journal was accepted");
    const auto next = request(recipient, 43U);
    const auto nextInput = input(next);
    expect(
        reopened.prepare(
            nextInput.key, nextInput.digest, next) ==
            StageProfileJournalError::InvalidRecord,
        "corrupted journal was silently replaced");
    expect(
        readAll(journal.journalPath()) == corrupted,
        "failed recovery changed corrupted evidence");
}

void legacyPhasesBecomeReadOnlyRollbackFloors()
{
    const auto recipient = identity();
    const auto old = request(recipient, 42U);
    const auto payload = devour::tests::legacyStagePayload(old);
    const auto key = devour::agent::stageProfileIdempotencyKey(old);
    const auto digest = devour::tests::fixtureDigest(payload);
    expect(!devour::agent::decodeStageProfilePayload(payload).decoded(),
        "v6 wire accepted the v5 payload");
    for (const auto phase : {StageProfileJournalPhase::Prepared,
             StageProfileJournalPhase::Applied, StageProfileJournalPhase::Acknowledged}) {
        TemporaryDirectory temporary;
        const auto bytes = devour::tests::legacyStageJournal(payload, key, phase,
            phase == StageProfileJournalPhase::Prepared ? LocalAgentError::Rejected
                                                       : LocalAgentError::None);
        WindowsStageProfileJournal journal(temporary.path(), std::make_shared<FakeValidityClock>());
        writeAll(journal.journalPath(), bytes);
        const auto loaded = journal.load();
        expect(loaded.loaded() && loaded.record->legacyRetired &&
            loaded.record->phase == StageProfileJournalPhase::Acknowledged &&
            loaded.record->result == LocalAgentError::ProfileExpired &&
            loaded.record->payloadDigest == digest && loaded.record->idempotencyKey == key &&
            loaded.record->request.profileId == old.profileId &&
            loaded.record->request.deviceId == old.deviceId &&
            loaded.record->request.manifestVersion == 42U &&
            loaded.record->request.candidates.empty() && !loaded.record->request.validity,
            "legacy stage escaped retirement or lost its exact rollback metadata");
        expect(journal.markApplied(key, digest, LocalAgentError::None) ==
                StageProfileJournalError::InvalidTransition &&
            journal.markAcknowledged(key, digest) == StageProfileJournalError::InvalidTransition &&
            readAll(journal.journalPath()) == bytes,
            "legacy recovery rewrote evidence or allowed activation transitions");
    }
}

void legacyUpgradeRequiresHigherBoundSchema2AndKeepsPendingFloor()
{
    TemporaryDirectory temporary;
    const auto recipient = identity();
    const auto old = request(recipient, 42U);
    const auto bytes = devour::tests::legacyStageJournal(
        devour::tests::legacyStagePayload(old), devour::agent::stageProfileIdempotencyKey(old),
        StageProfileJournalPhase::Applied, LocalAgentError::None);
    WindowsStageProfileJournal journal(temporary.path(), std::make_shared<FakeValidityClock>());
    writeAll(journal.journalPath(), bytes);
    for (const auto version : {41U, 42U, 43U}) {
        auto next = request(recipient, version, 1U,
            version == 43U ? std::optional<AgentProfileValidity>{} : validity());
        const auto value = input(next);
        expect(journal.prepare(value.key, value.digest, next) == StageProfileJournalError::Conflict &&
            readAll(journal.journalPath()) == bytes,
            "legacy floor accepted rollback, same version or schema1 replacement");
    }
    for (const bool wrongDevice : {false, true}) {
        auto next = request(recipient, 43U, 1U, validity());
        (wrongDevice ? next.deviceId : next.profileId).front() = '4';
        const auto value = input(next);
        expect(journal.prepare(value.key, value.digest, next) == StageProfileJournalError::Conflict,
            "legacy floor was discarded by switching profile/device identity");
    }
    auto expired = validity();
    expired.refreshAfterUnixSeconds = 999U;
    expired.offlineUsableUntilUnixSeconds = 1000U;
    const auto invalidNext = request(recipient, 43U, 1U, expired);
    const auto invalidInput = input(invalidNext);
    expect(journal.prepare(invalidInput.key, invalidInput.digest, invalidNext) ==
            StageProfileJournalError::InvalidRecord && readAll(journal.journalPath()) == bytes,
        "expired successor replaced the old floor");
    const auto next = request(recipient, 43U, 1U, validity());
    const auto nextInput = input(next);
    expect(journal.prepare(nextInput.key, nextInput.digest, next) == StageProfileJournalError::None,
        "valid schema2 successor could not replace retired legacy state");
    for (const bool applied : {false, true}) {
        if (applied) {
            expect(journal.markApplied(nextInput.key, nextInput.digest, LocalAgentError::None) ==
                StageProfileJournalError::None, "upgraded apply failed");
        }
        WindowsStageProfileJournal restarted(temporary.path(), std::make_shared<FakeValidityClock>());
        const auto loaded = restarted.load();
        const auto lower = request(recipient, 42U, 1U, validity());
        const auto lowerInput = input(lower);
        const auto higher = request(recipient, 44U, 1U, validity());
        const auto higherInput = input(higher);
        expect(loaded.loaded() && !loaded.record->legacyRetired &&
            loaded.record->request.manifestVersion == 43U &&
            restarted.prepare(lowerInput.key, lowerInput.digest, lower) == StageProfileJournalError::Conflict &&
            restarted.prepare(higherInput.key, higherInput.digest, higher) == StageProfileJournalError::Conflict,
            "restart before upgrade ACK discarded the new rollback/transaction floor");
    }
    expect(journal.markAcknowledged(nextInput.key, nextInput.digest) == StageProfileJournalError::None,
        "upgraded stage ACK failed");
}

void malformedOrMixedLegacyRecordsRemainEvidence()
{
    const auto recipient = identity();
    const auto old = request(recipient, 42U);
    const auto key = devour::agent::stageProfileIdempotencyKey(old);
    const auto payload = devour::tests::legacyStagePayload(old);
    const auto next = request(recipient, 43U, 1U, validity());
    const auto nextInput = input(next);
    for (unsigned int mode = 0U; mode < 10U; ++mode) {
        TemporaryDirectory temporary;
        auto changedPayload = payload;
        if (mode == 0U) {
            changedPayload = devour::agent::encodeStageProfilePayload(old); // v6 in v1 wrapper
        } else if (mode == 1U) {
            changedPayload.push_back(0U); // trailing CBOR
        } else if (mode == 2U) {
            changedPayload.front() = 0x85U; // v4/wrong arity
        } else if (mode == 3U) {
            changedPayload.front() = 0x98U;
            changedPayload.insert(changedPayload.begin() + 1, 6U); // noncanonical length
        }
        auto bytes = devour::tests::legacyStageJournal(changedPayload,
            mode == 4U ? "stage-profile:wrong:42" : key,
            mode == 5U ? StageProfileJournalPhase::Prepared : StageProfileJournalPhase::Applied,
            LocalAgentError::None, mode == 6U ? '2' : '1');
        if (mode == 7U) {
            bytes[10U] = 1U; // legacy reserved/modern anchor bit
            devour::tests::refreshLegacyFixtureChecksum(bytes);
        } else if (mode == 8U) {
            bytes[12U] ^= 1U; // wrong payload digest, valid wrapper checksum
            devour::tests::refreshLegacyFixtureChecksum(bytes);
        } else if (mode == 9U) {
            bytes.back() ^= 1U;
        }
        WindowsStageProfileJournal journal(temporary.path(), std::make_shared<FakeValidityClock>());
        writeAll(journal.journalPath(), bytes);
        expect(journal.load().error == StageProfileJournalError::InvalidRecord &&
            journal.prepare(nextInput.key, nextInput.digest, next) == StageProfileJournalError::InvalidRecord &&
            readAll(journal.journalPath()) == bytes,
            "malformed/mixed legacy record was accepted or silently replaced: " + std::to_string(mode));
    }
}

void failedUpgradeStoragePreservesLegacyFloor()
{
    TemporaryDirectory temporary;
    const auto recipient = identity();
    const auto old = request(recipient, 42U);
    const auto bytes = devour::tests::legacyStageJournal(devour::tests::legacyStagePayload(old),
        devour::agent::stageProfileIdempotencyKey(old), StageProfileJournalPhase::Acknowledged,
        LocalAgentError::None);
    WindowsStageProfileJournal journal(temporary.path(), std::make_shared<FakeValidityClock>());
    writeAll(journal.journalPath(), bytes);
    const auto next = request(recipient, 43U, 1U, validity());
    const auto nextInput = input(next);
    expect(SetFileAttributesW(journal.journalPath().c_str(), FILE_ATTRIBUTE_READONLY) != FALSE,
        "unable to inject upgrade replace failure");
    const auto result = journal.prepare(nextInput.key, nextInput.digest, next);
    const bool restored = SetFileAttributesW(journal.journalPath().c_str(), FILE_ATTRIBUTE_NORMAL) != FALSE;
    const auto retained = journal.load();
    expect(restored && result == StageProfileJournalError::StorageFailure &&
        readAll(journal.journalPath()) == bytes && retained.loaded() && retained.record->legacyRetired,
        "failed upgrade replacement lost the old rollback floor");
    expect(journal.prepare(nextInput.key, nextInput.digest, next) == StageProfileJournalError::None,
        "retry after storage repair could not safely upgrade");
}

void concurrentPrepareHasSingleWinner()
{
    TemporaryDirectory temporary;
    const auto recipient = identity();
    const auto firstRequest = request(recipient, 42U);
    const auto secondRequest = request(recipient, 43U);
    const auto firstInput = input(firstRequest);
    const auto secondInput = input(secondRequest);
    WindowsStageProfileJournal first(temporary.path());
    WindowsStageProfileJournal second(temporary.path());
    std::atomic<bool> start{false};
    StageProfileJournalError firstResult{
        StageProfileJournalError::StorageFailure};
    StageProfileJournalError secondResult{
        StageProfileJournalError::StorageFailure};

    std::thread firstThread([&] {
        while (!start.load(std::memory_order_acquire)) {
            std::this_thread::yield();
        }
        firstResult = first.prepare(
            firstInput.key,
            firstInput.digest,
            firstRequest);
    });
    std::thread secondThread([&] {
        while (!start.load(std::memory_order_acquire)) {
            std::this_thread::yield();
        }
        secondResult = second.prepare(
            secondInput.key,
            secondInput.digest,
            secondRequest);
    });
    start.store(true, std::memory_order_release);
    firstThread.join();
    secondThread.join();

    const std::size_t successes =
        (firstResult == StageProfileJournalError::None ? 1U
                                                       : 0U) +
        (secondResult == StageProfileJournalError::None ? 1U
                                                        : 0U);
    const std::size_t conflicts =
        (firstResult == StageProfileJournalError::Conflict ? 1U
                                                           : 0U) +
        (secondResult == StageProfileJournalError::Conflict ? 1U
                                                            : 0U);
    expect(
        successes == 1U && conflicts == 1U,
        "concurrent prepare did not serialize to one winner");
    expect(
        WindowsStageProfileJournal(temporary.path())
            .load()
            .loaded(),
        "winning concurrent record was not durable");
}

void configurationIsBounded()
{
    bool relativeRejected = false;
    try {
        WindowsStageProfileJournal relative(
            std::filesystem::path("relative"));
        static_cast<void>(relative);
    } catch (const std::invalid_argument&) {
        relativeRejected = true;
    }
    expect(
        relativeRejected,
        "relative journal root was accepted");

    TemporaryDirectory temporary;
    const auto rootFile = temporary.path() / "not-a-directory";
    writeAll(rootFile, {0x01U});
    WindowsStageProfileJournal invalidRoot(rootFile);
    expect(
        invalidRoot.load().error ==
            StageProfileJournalError::StorageFailure,
        "regular file was accepted as journal root");
}

} // namespace

int main()
{
    const std::vector<
        std::pair<std::string, std::function<void()>>>
        tests{
            {"retired managed profiles keep rollback and validity floors", retiredManagedProfilesKeepTheirRollbackAndValidityFloor},
            {"probe hint replay retains durable digest and receipt", probeHintReplaysRetainStoredDigestAndReceipt},
            {"managed floor validity keeps colliding local source active", managedFloorValidityObservationKeepsCollidingLocalSourceActive},
            {"local-only servers have independent revisions", firstLocalSourceAndOtherServersHaveIndependentRevisions},
            {"local source restart and managed rollback floor", localSourcePersistsAndManagedFloorSurvivesSwitches},
            {"local selection cannot renew managed validity", localSelectionCannotRenewExpiredManagedValidity},
            {"source switches preserve pending acknowledgements", sourceSwitchRequiresAcknowledgementOrExplicitRecovery},
            {"local wrappers retain legacy floor and reject damaged evidence", localWrapperPreservesLegacyFloorAndRejectsDamagedNestedEvidence},
            {
                "durable journal transitions",
                transitionsPersistAcrossInstances,
            },
            {
                "conflict and monotonic replacement",
                conflictsAndMonotonicReplacementFailClosed,
            },
            {"known failed stages become terminal and retain rollback floor",
                abandoningFailedStageClosesTransactionAndKeepsRollbackFloor},
            {"abandon guards exact pending transaction and accepted success",
                abandonRequiresExactUnacknowledgedFailedTransaction},
            {"explicit restart supersession keeps scope and monotonic floor",
                restartSupersessionRequiresExplicitConsentAndMonotonicScope},
            {"abandon and supersession retain legacy rules",
                abandonmentAndSupersessionPreserveLegacyRetirement},
            {"checkpoint faults terminalize pending stages and preserve acknowledged success",
                checkpointClockFaultTerminalizesPendingStageAndPreservesAcknowledgedSuccess},
            {
                "protected encrypted-only persistence",
                journalIsProtectedAndNeverStoresPlaintext,
            },
            {"durable validity anchor replay", validityAnchorPersistsAndReplayCannotRenewIt},
            {"accepted authenticated profile reopens across boots", authenticatedAcceptedJournalReopensAcrossBootsWithoutRenewal},
            {"steady checkpoints do not rewrite the journal", steadyCheckpointsDoNotRewriteTheJournal},
            {"signed-lead replay checkpoint is accepted without storing caller time",
                signedLeadReplayCheckpointIsAcceptedWithoutStoringCallerTime},
            {"cross-boot acceptance rejects missing and wrong authority", crossBootAcceptanceRejectsLegacyMissingFailedAndWrongAgentEvidence},
            {"same-boot accepted legacy policy adoption is atomic", sameBootAcceptedLegacyAdoptsPolicyAtomicallyBeforeFirstReboot},
            {"cross-boot checkpoint fails closed on storage failure", crossBootCheckpointStorageFailureCannotAdmitOrReplaceAcceptedState},
            {"owned applied clock failure repair preserves bounds and rejects unsafe states",
                ownedAppliedClockFailureCanBeRevalidatedWithoutRenewingSignedBounds},
            {"epoch and schema rollback floor", versionAdvanceCannotRollbackEpochOrSchema},
            {"stage time admission", invalidTimeCannotCreateAStageJournal},
            {"legacy stages retire without rewriting", legacyPhasesBecomeReadOnlyRollbackFloors},
            {"legacy upgrade and pending rollback floor", legacyUpgradeRequiresHigherBoundSchema2AndKeepsPendingFloor},
            {"malformed and mixed legacy evidence", malformedOrMixedLegacyRecordsRemainEvidence},
            {"upgrade storage failure preserves legacy floor", failedUpgradeStoragePreservesLegacyFloor},
            {
                "corruption fails closed",
                corruptionIsNotSilentlyReplaced,
            },
            {
                "concurrent prepare serialization",
                concurrentPrepareHasSingleWinner,
            },
            {
                "bounded configuration",
                configurationIsBounded,
            },
        };

    std::size_t passed = 0U;
    for (const auto& [name, test] : tests) {
        try {
            test();
            ++passed;
            std::cout << "[PASS] " << name << '\n';
        } catch (const std::exception& error) {
            std::cerr << "[FAIL] " << name << ": "
                      << error.what() << '\n';
        }
    }
    std::cout << passed << "/" << tests.size()
              << " tests passed\n";
    return passed == tests.size() ? 0 : 1;
}

#else

int main()
{
    return 77;
}

#endif
