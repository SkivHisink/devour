#include "agent/windows/WindowsWireGuardStandbyJournal.h"
#include "profile/OpenSslCrypto.h"

#ifdef _WIN32

#define NOMINMAX
#include <windows.h>

#include <atomic>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <iterator>
#include <stdexcept>
#include <string>
#include <thread>
#include <vector>

namespace {

using devour::agent::LocalAgentSessionError;
using devour::agent::LocalAgentSessionSelection;
using devour::agent::LocalAgentTunnelIdentity;
using devour::agent::VpnAdapterError;
using devour::agent::WindowsWireGuardStandbyJournal;
using devour::agent::WindowsWireGuardStandbyJournalError;
using devour::agent::WindowsWireGuardStandbyJournalPhase;
using devour::agent::WindowsWireGuardStandbyOperation;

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
        const DWORD length =
            GetTempPathW(static_cast<DWORD>(buffer.size()), buffer.data());
        if (length == 0U || length >= buffer.size()) {
            throw std::runtime_error("unable to locate temp directory");
        }
        static std::atomic<std::uint64_t> sequence{0U};
        root_ = std::filesystem::path(std::wstring(buffer.data(), length)) /
            ("DevourStandbyJournalTests-" +
             std::to_string(GetCurrentProcessId()) + "-" +
             std::to_string(sequence.fetch_add(1U)));
        std::error_code error;
        if (!std::filesystem::create_directories(root_, error) || error) {
            throw std::runtime_error("unable to create temp directory");
        }
    }

    TemporaryDirectory(const TemporaryDirectory&) = delete;
    TemporaryDirectory& operator=(const TemporaryDirectory&) = delete;

    ~TemporaryDirectory()
    {
        std::error_code ignored;
        std::filesystem::remove_all(root_, ignored);
    }

    [[nodiscard]] const std::filesystem::path& path() const noexcept
    {
        return root_;
    }

private:
    std::filesystem::path root_;
};

[[nodiscard]] LocalAgentSessionSelection selection(
    const char marker,
    const std::uint64_t manifestVersion = 42U)
{
    return {
        .profileId =
            "22222222-2222-4222-8222-222222222222",
        .deviceId =
            "33333333-3333-4333-8333-333333333333",
        .manifestVersion = manifestVersion,
        .candidateId = std::string(8U, marker) + "-" +
            std::string(4U, marker) + "-4" +
            std::string(3U, marker) + "-8" +
            std::string(3U, marker) + "-" +
            std::string(12U, marker),
    };
}

[[nodiscard]] LocalAgentTunnelIdentity identity(
    const char marker,
    const std::uint64_t generation,
    const std::uint64_t interfaceId)
{
    return {
        .selection = selection(marker),
        .generation = generation,
        .interfaceId = interfaceId,
    };
}

void protocolBindingsRoundTripAndCannotChangeDuringPromotion()
{
    TemporaryDirectory temporary;
    WindowsWireGuardStandbyJournal journal(temporary.path());
    const auto active = identity('2', 10U, 100U);
    auto reserve = identity('4', 11U, 0U);
    const std::string prepare = "prepare-standby:11111111-1111-4111-8111-111111111111";
    const std::string promote = "promote-standby:11111111-1111-4111-8111-111111111111";
    expect(journal.prepareReserveForProtocols(prepare, reserve, "amneziawg", "amneziawg") ==
        WindowsWireGuardStandbyJournalError::None, "protocol-bound reserve prepare failed");
    reserve.interfaceId = 200U;
    expect(journal.markReserveReady(prepare, reserve) == WindowsWireGuardStandbyJournalError::None,
        "protocol-bound reserve ready failed");
    expect(journal.load().record->activeProtocol == "amneziawg" &&
        journal.load().record->reserveProtocol == "amneziawg", "prepare role protocols did not round trip");
    expect(journal.preparePromotionForProtocols(promote, active, reserve, "amneziawg", "wg_adaptive") ==
        WindowsWireGuardStandbyJournalError::Conflict, "promotion rebound reserve to another engine");
    expect(journal.preparePromotionForProtocols(promote, active, reserve, "amneziawg", "amneziawg") ==
        WindowsWireGuardStandbyJournalError::None, "mixed protocol promotion prepare failed");
    const auto loaded = journal.load();
    expect(loaded.loaded() && loaded.record->activeProtocol == "amneziawg" &&
        loaded.record->reserveProtocol == "amneziawg", "promotion protocol bindings did not round trip");
    expect(journal.preparePromotionForProtocols(promote, active, reserve, "wg_adaptive", "amneziawg") ==
        WindowsWireGuardStandbyJournalError::Conflict, "same receipt rebound old active to another engine");
}

void legacyWireGuardVersionOneRecordRemainsReadable()
{
    TemporaryDirectory temporary;
    WindowsWireGuardStandbyJournal journal(temporary.path());
    expect(journal.prepareReserve("prepare-standby:11111111-1111-4111-8111-111111111111",
        identity('4', 11U, 0U)) == WindowsWireGuardStandbyJournalError::None, "legacy fixture prepare failed");
    expect(journal.markProtectedTerminal("prepare-standby:11111111-1111-4111-8111-111111111111",
        LocalAgentSessionError::CleanupFailure, VpnAdapterError::EndpointResolutionFailure) ==
            WindowsWireGuardStandbyJournalError::None, "legacy error fixture could not be persisted");
    std::ifstream input(journal.journalPath(), std::ios::binary);
    std::vector<std::uint8_t> bytes{std::istreambuf_iterator<char>(input), std::istreambuf_iterator<char>()};
    input.close();
    // V1 ends after the key; V2 appends two length-prefixed protocol codes.
    constexpr std::size_t ProtocolSuffixBytes = 2U * (1U + sizeof("wg_adaptive") - 1U);
    expect(bytes.size() > ProtocolSuffixBytes + 32U, "legacy fixture is too short");
    bytes.resize(bytes.size() - ProtocolSuffixBytes - 32U);
    bytes[7] = '1';
    const auto checksum = devour::profile::sha256(std::string_view(
        reinterpret_cast<const char*>(bytes.data()), bytes.size()));
    expect(checksum.has_value(), "legacy fixture checksum failed");
    bytes.insert(bytes.end(), checksum->begin(), checksum->end());
    std::ofstream output(journal.journalPath(), std::ios::binary | std::ios::trunc);
    output.write(reinterpret_cast<const char*>(bytes.data()), static_cast<std::streamsize>(bytes.size()));
    output.close();
    const auto loaded = journal.load();
    expect(loaded.loaded() && loaded.record->activeProtocol == "wg_adaptive" &&
        loaded.record->reserveProtocol == "wg_adaptive" &&
        loaded.record->adapterError == VpnAdapterError::EndpointResolutionFailure &&
        loaded.record->protectedTerminal, "version-1 WG WAL lost its old error or cleanup obligation");
}

void promotionPhasesAreStrict()
{
    TemporaryDirectory temporary;
    WindowsWireGuardStandbyJournal journal(temporary.path());
    const auto active = identity('2', 10U, 100U);
    const auto reserve = identity('4', 11U, 200U);
    const std::string key =
        "promote-standby:11111111-1111-4111-8111-111111111111";

    expect(
        journal.preparePromotion(key, active, reserve) ==
            WindowsWireGuardStandbyJournalError::None,
        "prepare promotion failed");
    expect(
        journal.markReserveCommitted(key) ==
            WindowsWireGuardStandbyJournalError::InvalidTransition,
        "promotion skipped freshness and old suspend");
    expect(
        journal.markFreshnessVerified(key) ==
            WindowsWireGuardStandbyJournalError::None,
        "freshness phase failed");
    expect(
        journal.markOldSuspended(key) ==
            WindowsWireGuardStandbyJournalError::None,
        "old suspended phase failed");
    expect(
        journal.markReserveCommitted(key) ==
            WindowsWireGuardStandbyJournalError::None,
        "reserve committed phase failed");
    expect(
        journal.markActivePublished(key) ==
            WindowsWireGuardStandbyJournalError::None,
        "active published phase failed");
    expect(
        journal.markOldDestroyed(key) ==
            WindowsWireGuardStandbyJournalError::None,
        "old destroyed phase failed");
    expect(
        journal.markAcknowledged(key) ==
            WindowsWireGuardStandbyJournalError::None,
        "ack phase failed");
    const auto loaded = journal.load();
    expect(loaded.loaded(), "journal did not load");
    expect(
        loaded.record->phase ==
            WindowsWireGuardStandbyJournalPhase::Acknowledged,
        "unexpected final promotion phase");
    expect(
        loaded.record->operation ==
            WindowsWireGuardStandbyOperation::Promote,
        "unexpected final promotion operation");
}

void staleOperationConflicts()
{
    TemporaryDirectory temporary;
    WindowsWireGuardStandbyJournal journal(temporary.path());
    const auto active = identity('2', 10U, 100U);
    const auto reserve = identity('4', 11U, 200U);
    const std::string key =
        "promote-standby:11111111-1111-4111-8111-111111111111";
    const std::string other =
        "promote-standby:99999999-9999-4999-8999-999999999999";

    expect(
        journal.preparePromotion(key, active, reserve) ==
            WindowsWireGuardStandbyJournalError::None,
        "prepare promotion failed");
    expect(
        journal.markFreshnessVerified(other) ==
            WindowsWireGuardStandbyJournalError::Conflict,
        "stale idempotency key was accepted");
    expect(
        journal.preparePromotion(other, active, reserve) ==
            WindowsWireGuardStandbyJournalError::Conflict,
        "concurrent promotion replaced live WAL");
}

void identicalPromotionRolesAreRejected()
{
    TemporaryDirectory temporary;
    WindowsWireGuardStandbyJournal journal(temporary.path());
    const auto active = identity('2', 10U, 100U);
    const std::string key =
        "promote-standby:11111111-1111-4111-8111-111111111111";

    expect(
        journal.preparePromotion(key, active, active) ==
            WindowsWireGuardStandbyJournalError::InvalidRecord,
        "identical promotion roles were accepted");

    auto sameCandidate = identity('2', 11U, 200U);
    expect(
        journal.preparePromotion(key, active, sameCandidate) ==
            WindowsWireGuardStandbyJournalError::InvalidRecord,
        "promotion roles with the same candidate were accepted");

    auto otherProfile = identity('4', 11U, 200U);
    otherProfile.selection.profileId =
        "99999999-9999-4999-8999-999999999999";
    expect(
        journal.preparePromotion(key, active, otherProfile) ==
            WindowsWireGuardStandbyJournalError::InvalidRecord,
        "promotion roles from different profiles were accepted");
}

void protectedTerminalRetainsObligation()
{
    TemporaryDirectory temporary;
    WindowsWireGuardStandbyJournal journal(temporary.path());
    const auto active = identity('2', 10U, 100U);
    const auto reserve = identity('4', 11U, 200U);
    const std::string key =
        "promote-standby:11111111-1111-4111-8111-111111111111";

    expect(
        journal.preparePromotion(key, active, reserve) ==
            WindowsWireGuardStandbyJournalError::None,
        "prepare promotion failed");
    expect(
        journal.markProtectedTerminal(
            key,
            LocalAgentSessionError::CleanupFailure,
            VpnAdapterError::CleanupFailure) ==
            WindowsWireGuardStandbyJournalError::None,
        "protected terminal failed");
    const auto loaded = journal.load();
    expect(loaded.loaded(), "journal did not load");
    expect(
        loaded.record->phase ==
            WindowsWireGuardStandbyJournalPhase::ProtectedTerminal,
        "protected terminal phase not retained");
    expect(
        loaded.record->protectedTerminal,
        "protected terminal flag not retained");
    expect(
        journal.markAcknowledged(key) ==
            WindowsWireGuardStandbyJournalError::None,
        "protected terminal ACK failed");
    const auto acknowledged = journal.load();
    expect(acknowledged.loaded(), "ACKed protected WAL did not load");
    expect(
        acknowledged.record->phase ==
                WindowsWireGuardStandbyJournalPhase::
                    ProtectedTerminal &&
            acknowledged.record->acknowledged &&
            acknowledged.record->protectedTerminal &&
            acknowledged.record->result ==
                LocalAgentSessionError::CleanupFailure,
        "protected terminal ACK erased cleanup obligation");
    expect(
        journal.prepareReserve(
            "prepare-standby:22222222-2222-4222-8222-222222222222",
            identity('6', 12U, 0U)) ==
            WindowsWireGuardStandbyJournalError::Conflict,
        "protected terminal ACK allowed new operation before cleanup");
}

void rolledBackReceiptGatesNewOperation()
{
    TemporaryDirectory temporary;
    WindowsWireGuardStandbyJournal journal(temporary.path());
    const auto active = identity('2', 10U, 100U);
    const auto reserve = identity('4', 11U, 200U);
    const std::string key =
        "promote-standby:11111111-1111-4111-8111-111111111111";

    expect(
        journal.preparePromotion(key, active, reserve) ==
            WindowsWireGuardStandbyJournalError::None,
        "prepare promotion failed");
    expect(
        journal.markRolledBack(key, true) ==
            WindowsWireGuardStandbyJournalError::None,
        "rollback phase failed");
    expect(
        journal.prepareReserve(
            "prepare-standby:22222222-2222-4222-8222-222222222222",
            identity('6', 12U, 0U)) ==
            WindowsWireGuardStandbyJournalError::Conflict,
        "unacknowledged rollback allowed new operation");
    expect(
        journal.markAcknowledged(key) ==
            WindowsWireGuardStandbyJournalError::None,
        "rollback ACK failed");
    const auto acknowledged = journal.load();
    expect(acknowledged.loaded(), "ACKed rollback WAL did not load");
    expect(
        acknowledged.record->phase ==
                WindowsWireGuardStandbyJournalPhase::RolledBack &&
            acknowledged.record->acknowledged &&
            acknowledged.record->oldActiveRetained &&
            acknowledged.record->result ==
                LocalAgentSessionError::AdapterFailure,
        "rollback ACK erased rollback evidence");
    expect(
        journal.prepareReserve(
            "prepare-standby:33333333-3333-4333-8333-333333333333",
            identity('6', 12U, 0U)) ==
            WindowsWireGuardStandbyJournalError::None,
        "acknowledged rollback did not allow successor operation");
}

void rolledBackReceiptPreservesExactSemanticFailureThroughAck()
{
    TemporaryDirectory temporary;
    WindowsWireGuardStandbyJournal journal(temporary.path());
    const auto active = identity('2', 10U, 100U);
    const auto reserve = identity('4', 11U, 200U);
    const std::string key = "promote-standby:11111111-1111-4111-8111-111111111111";
    expect(journal.preparePromotion(key, active, reserve) == WindowsWireGuardStandbyJournalError::None &&
        journal.markRolledBack(key, true, LocalAgentSessionError::HealthUnavailable,
            VpnAdapterError::EgressProbeFailed) == WindowsWireGuardStandbyJournalError::None &&
        journal.markAcknowledged(key) == WindowsWireGuardStandbyJournalError::None,
        "typed rollback receipt could not be durably acknowledged");
    const auto receipt = WindowsWireGuardStandbyJournal(temporary.path()).load();
    expect(receipt.loaded() && receipt.record->phase == WindowsWireGuardStandbyJournalPhase::RolledBack &&
        receipt.record->acknowledged && receipt.record->oldActiveRetained &&
        receipt.record->result == LocalAgentSessionError::HealthUnavailable &&
        receipt.record->adapterError == VpnAdapterError::EgressProbeFailed &&
        receipt.record->active == active && receipt.record->reserve == reserve,
        "reloaded rollback ACK changed the exact semantic failure or identity");
}

void downgradeFinalizeRequiresReadableWal()
{
    TemporaryDirectory temporary;
    WindowsWireGuardStandbyJournal journal(temporary.path());
    const auto reserve = identity('4', 11U, 0U);
    const std::string key =
        "prepare-standby:11111111-1111-4111-8111-111111111111";

    expect(
        journal.prepareReserve(key, reserve) ==
            WindowsWireGuardStandbyJournalError::None,
        "prepare reserve failed");
    expect(std::filesystem::exists(journal.journalPath()), "WAL missing");
    expect(
        journal.prepareReserve(
            "prepare-standby:22222222-2222-4222-8222-222222222222",
            identity('6', 12U, 0U)) ==
            WindowsWireGuardStandbyJournalError::Conflict,
        "new reserve replaced WAL before cleanup proof");
    expect(
        WindowsWireGuardStandbyJournal::
            finalizeCleanupForDowngrade(temporary.path()) ==
            WindowsWireGuardStandbyJournalError::None,
        "downgrade finalization failed");
    expect(
        !std::filesystem::exists(journal.journalPath()),
        "downgrade finalization kept WAL after cleanup proof");
    expect(
        journal.prepareReserve(
            "prepare-standby:33333333-3333-4333-8333-333333333333",
            identity('6', 12U, 0U)) ==
            WindowsWireGuardStandbyJournalError::None,
        "new reserve after cleanup proof failed");
    expect(
        journal.markRecoveredAfterCleanup() ==
            WindowsWireGuardStandbyJournalError::None,
        "recovery cleanup hook failed");
    expect(
        !std::filesystem::exists(journal.journalPath()),
        "recovery cleanup hook kept WAL");
}

void prepareAckAndReadyAreSerialized()
{
    for (unsigned iteration = 0U; iteration < 64U;
         ++iteration) {
        TemporaryDirectory temporary;
        WindowsWireGuardStandbyJournal journal(temporary.path());
        const auto reserve = identity('4', 11U, 0U);
        const auto readyReserve = identity('4', 11U, 200U);
        const std::string key =
            "prepare-standby:11111111-1111-4111-8111-111111111111";

        expect(
            journal.prepareReserve(key, reserve) ==
                WindowsWireGuardStandbyJournalError::None,
            "prepare reserve failed");

        std::atomic<bool> go{false};
        WindowsWireGuardStandbyJournalError ack =
            WindowsWireGuardStandbyJournalError::StorageFailure;
        WindowsWireGuardStandbyJournalError ready =
            WindowsWireGuardStandbyJournalError::StorageFailure;
        std::jthread ackThread([&] {
            while (!go.load(std::memory_order_acquire)) {
                std::this_thread::yield();
            }
            ack = journal.markAcknowledged(key);
        });
        std::jthread readyThread([&] {
            while (!go.load(std::memory_order_acquire)) {
                std::this_thread::yield();
            }
            ready = journal.markReserveReady(key, readyReserve);
        });
        go.store(true, std::memory_order_release);
        ackThread.join();
        readyThread.join();

        expect(
            ack == WindowsWireGuardStandbyJournalError::None &&
                ready == WindowsWireGuardStandbyJournalError::None,
            "concurrent prepare ACK/ready failed");
        const auto loaded = journal.load();
        expect(loaded.loaded(), "journal did not load after race");
        expect(
            loaded.record->phase ==
                WindowsWireGuardStandbyJournalPhase::ReserveReady,
            "prepare ACK regressed reserve ready phase");
        expect(
            loaded.record->acknowledged,
            "prepare ACK flag missing after race");
        expect(
            loaded.record->reserve == readyReserve,
            "prepare ACK/ready race lost ready reserve LUID");
    }
}

void prepareReceiptDoesNotCompleteWorkerPhase()
{
    TemporaryDirectory temporary;
    WindowsWireGuardStandbyJournal journal(temporary.path());
    const auto reserve = identity('4', 11U, 0U);
    const auto readyReserve = identity('4', 11U, 200U);
    const std::string key =
        "prepare-standby:11111111-1111-4111-8111-111111111111";

    expect(
        journal.prepareReserve(key, reserve) ==
            WindowsWireGuardStandbyJournalError::None,
        "prepare reserve failed");
    expect(
        journal.markAcknowledged(key) ==
            WindowsWireGuardStandbyJournalError::None,
        "prepare receipt ACK failed");
    auto loaded = journal.load();
    expect(loaded.loaded(), "journal did not load after ACK");
    expect(
        loaded.record->phase ==
            WindowsWireGuardStandbyJournalPhase::ReservePreparing,
        "prepare ACK advanced runtime phase");
    expect(loaded.record->acknowledged, "prepare ACK flag missing");
    expect(
        journal.prepareReserve(key, reserve) ==
            WindowsWireGuardStandbyJournalError::None,
        "prepare replay after ACK was not idempotent");
    expect(
        journal.markReserveReady(key, readyReserve) ==
            WindowsWireGuardStandbyJournalError::None,
        "worker completion after ACK failed");
    loaded = journal.load();
    expect(loaded.loaded(), "journal did not load after ready");
    expect(
        loaded.record->phase ==
            WindowsWireGuardStandbyJournalPhase::ReserveReady,
        "worker completion did not write ready phase");
    expect(
        loaded.record->reserve == readyReserve,
        "worker completion did not publish ready reserve LUID");
    expect(
        journal.prepareReserve(key, reserve) ==
            WindowsWireGuardStandbyJournalError::None,
        "prepare replay after ready was not idempotent");
    expect(
        loaded.record->acknowledged,
        "worker completion lost prepare ACK flag");
}

void dropCancelsAcknowledgedPreparingReserveAndRetriesCleanup()
{
    TemporaryDirectory temporary;
    WindowsWireGuardStandbyJournal journal(temporary.path());
    const auto reserve = identity('4', 11U, 0U);
    const std::string prepare =
        "prepare-standby:11111111-1111-4111-8111-111111111111";
    const std::string drop =
        "drop-standby:22222222-2222-4222-8222-222222222222";
    expect(journal.prepareReserve(prepare, reserve) ==
            WindowsWireGuardStandbyJournalError::None &&
        journal.markAcknowledged(prepare) ==
            WindowsWireGuardStandbyJournalError::None,
        "preparing reserve receipt failed");
    expect(journal.prepareDrop(drop, identity('6', 12U, 0U)) ==
            WindowsWireGuardStandbyJournalError::Conflict,
        "drop canceled a different preparing reserve");
    expect(journal.prepareDrop(drop, reserve) ==
            WindowsWireGuardStandbyJournalError::None,
        "ACKed preparing reserve could not be canceled");
    expect(journal.markReserveReady(prepare, identity('4', 11U, 200U)) ==
            WindowsWireGuardStandbyJournalError::Conflict,
        "late worker rewrote cancel WAL as ReserveReady");
    expect(journal.markProtectedTerminal(drop,
            LocalAgentSessionError::CleanupFailure,
            VpnAdapterError::CleanupFailure) ==
            WindowsWireGuardStandbyJournalError::None &&
        journal.markAcknowledged(drop) ==
            WindowsWireGuardStandbyJournalError::None,
        "failed drop receipt failed");
    expect(journal.prepareDrop(drop, reserve) ==
            WindowsWireGuardStandbyJournalError::None,
        "same drop did not retry protected cleanup debt");
    const auto retried = journal.load();
    expect(retried.loaded() && retried.record->phase ==
            WindowsWireGuardStandbyJournalPhase::DropPrepared &&
        !retried.record->protectedTerminal && !retried.record->acknowledged,
        "cleanup retry did not durably start a new protected attempt");
    expect(journal.markDropApplied(drop) ==
            WindowsWireGuardStandbyJournalError::None,
        "retried drop could not record proven cleanup");
}

void failedPrepareCanOnlyDropItsExactReserveBeforeReplenishment()
{
    TemporaryDirectory temporary;
    WindowsWireGuardStandbyJournal journal(temporary.path());
    const auto reserve = identity('4', 11U, 200U);
    const std::string prepare = "prepare-standby:11111111-1111-4111-8111-111111111111";
    const std::string drop = "drop-standby:22222222-2222-4222-8222-222222222222";
    expect(journal.prepareReserve(prepare, reserve) == WindowsWireGuardStandbyJournalError::None &&
        journal.markProtectedTerminal(prepare, LocalAgentSessionError::AdapterFailure,
            VpnAdapterError::NetworkGuardFailure) == WindowsWireGuardStandbyJournalError::None &&
        journal.markAcknowledged(prepare) == WindowsWireGuardStandbyJournalError::None,
        "failed prepare fixture failed");
    expect(journal.prepareReserve("prepare-standby:33333333-3333-4333-8333-333333333333",
            identity('6', 12U, 0U)) == WindowsWireGuardStandbyJournalError::Conflict,
        "failed prepare allowed replenishment before cleanup");
    auto wrong = reserve;
    ++wrong.generation;
    expect(journal.prepareDrop(drop, wrong) == WindowsWireGuardStandbyJournalError::Conflict,
        "failed prepare cleanup accepted another generation");
    wrong = reserve;
    ++wrong.interfaceId;
    expect(journal.prepareDrop(drop, wrong) == WindowsWireGuardStandbyJournalError::Conflict &&
        journal.prepareDropForProtocol(drop, reserve, "amneziawg") == WindowsWireGuardStandbyJournalError::Conflict,
        "failed prepare cleanup accepted another interface or protocol");
    expect(journal.prepareDrop(drop, reserve) == WindowsWireGuardStandbyJournalError::None &&
        journal.markDropApplied(drop) == WindowsWireGuardStandbyJournalError::None &&
        journal.markAcknowledged(drop) == WindowsWireGuardStandbyJournalError::None &&
        journal.prepareReserve("prepare-standby:33333333-3333-4333-8333-333333333333",
            identity('6', 12U, 0U)) == WindowsWireGuardStandbyJournalError::None,
        "exact failed prepare cleanup did not release its WAL for replenishment");
}

void deliveredCleanupFailureIsRetriedForItsReserveOnly()
{
    TemporaryDirectory temporary;
    WindowsWireGuardStandbyJournal journal(temporary.path());
    const auto reserve = identity('4', 11U, 200U);
    const std::string prepare = "prepare-standby:11111111-1111-4111-8111-111111111111";
    const std::string first = "drop-standby:22222222-2222-4222-8222-222222222222";
    const std::string second = "drop-standby:33333333-3333-4333-8333-333333333333";
    expect(journal.prepareReserve(prepare, identity('4', 11U, 0U)) == WindowsWireGuardStandbyJournalError::None &&
        journal.markReserveReady(prepare, reserve) == WindowsWireGuardStandbyJournalError::None &&
        journal.markAcknowledged(prepare) == WindowsWireGuardStandbyJournalError::None &&
        journal.prepareDrop(first, reserve) == WindowsWireGuardStandbyJournalError::None &&
        journal.markProtectedTerminal(first, LocalAgentSessionError::CleanupFailure,
            VpnAdapterError::CleanupFailure) == WindowsWireGuardStandbyJournalError::None,
        "failed cleanup fixture failed");
    expect(journal.prepareDrop(second, reserve) == WindowsWireGuardStandbyJournalError::Conflict,
        "a cleanup failure was replaced before its receipt was delivered");
    expect(journal.markAcknowledged(first) == WindowsWireGuardStandbyJournalError::None &&
        journal.prepareDrop(second, identity('4', 12U, 200U)) == WindowsWireGuardStandbyJournalError::Conflict,
        "another reserve took over a cleanup failure");
    expect(journal.prepareDrop(second, reserve) == WindowsWireGuardStandbyJournalError::None &&
        journal.markDropApplied(second) == WindowsWireGuardStandbyJournalError::None,
        "a delivered cleanup failure could not be finished");
}

void readyReserveIsReboundOnceAndRetiredByEitherVersion()
{
    TemporaryDirectory temporary;
    WindowsWireGuardStandbyJournal journal(temporary.path());
    const auto reserve = identity('4', 11U, 200U);
    const std::string prepare = "prepare-standby:11111111-1111-4111-8111-111111111111";
    const std::string drop = "drop-standby:22222222-2222-4222-8222-222222222222";
    expect(journal.prepareReserve(prepare, identity('4', 11U, 0U)) == WindowsWireGuardStandbyJournalError::None &&
        journal.markReserveReady(prepare, reserve) == WindowsWireGuardStandbyJournalError::None,
        "ready reserve fixture failed");
    expect(journal.rebindReadyReserve(prepare, reserve, 43U) == WindowsWireGuardStandbyJournalError::Conflict,
        "a reserve without a delivered receipt was rebound");
    expect(journal.markAcknowledged(prepare) == WindowsWireGuardStandbyJournalError::None &&
        journal.rebindReadyReserve(prepare, reserve, 42U) == WindowsWireGuardStandbyJournalError::InvalidRecord &&
        journal.rebindReadyReserve(drop, reserve, 43U) == WindowsWireGuardStandbyJournalError::Conflict &&
        journal.rebindReadyReserve(prepare, identity('4', 12U, 200U), 43U) ==
            WindowsWireGuardStandbyJournalError::Conflict,
        "a rebind accepted the same version, another operation or another generation");
    expect(journal.rebindReadyReserve(prepare, reserve, 43U) == WindowsWireGuardStandbyJournalError::None,
        "a ready reserve was not rebound");
    auto rebound = reserve;
    rebound.selection.manifestVersion = 43U;
    const auto kept = journal.load();
    expect(kept.loaded() && kept.record->reserve == rebound && kept.record->acknowledged &&
        kept.record->phase == WindowsWireGuardStandbyJournalPhase::ReserveReady,
        "a rebind changed more than the profile version");
    auto wrong = reserve;
    ++wrong.generation;
    expect(journal.prepareDrop(drop, wrong) == WindowsWireGuardStandbyJournalError::Conflict,
        "a rebound reserve was retired by another generation");
    // The session keeps the old version when it could not verify the rebind.
    expect(journal.prepareDrop(drop, reserve) == WindowsWireGuardStandbyJournalError::None &&
        journal.markDropApplied(drop) == WindowsWireGuardStandbyJournalError::None,
        "an unverified rebind blocked the cleanup of its reserve");
}

void sharedReaderAndTransientScannerPreserveStandbyJournal()
{
    TemporaryDirectory temporary;WindowsWireGuardStandbyJournal journal(temporary.path());
    const auto active=identity('2',10U,100U),reserve=identity('4',11U,200U);
    const std::string key="promote-standby:11111111-1111-4111-8111-111111111111";
    expect(journal.preparePromotion(key,active,reserve)==WindowsWireGuardStandbyJournalError::None,
        "standby scanner fixture save failed");
    HANDLE observer=CreateFileW(journal.journalPath().c_str(),GENERIC_READ,
        FILE_SHARE_READ|FILE_SHARE_WRITE|FILE_SHARE_DELETE,nullptr,OPEN_EXISTING,FILE_ATTRIBUTE_NORMAL,nullptr);
    expect(observer!=INVALID_HANDLE_VALUE,"standby observer fixture failed");
    const auto shared=journal.load();CloseHandle(observer);
    expect(shared.loaded()&&shared.record->idempotencyKey==key,"harmless observer blocked standby recovery");
    HANDLE scanner=CreateFileW(journal.journalPath().c_str(),GENERIC_READ,0U,nullptr,OPEN_EXISTING,FILE_ATTRIBUTE_NORMAL,nullptr);
    expect(scanner!=INVALID_HANDLE_VALUE,"standby scanner fixture failed");
    std::thread finish([scanner]{Sleep(30U);CloseHandle(scanner);});
    const auto transient=journal.load();finish.join();
    expect(transient.loaded()&&transient.record->idempotencyKey==key,"transient scanner poisoned standby journal");
}

void engineExitErrorAppendsWithoutChangingExistingStandbyWireValues()
{
    static_assert(static_cast<unsigned>(VpnAdapterError::EndpointResolutionFailure)==12U);
    static_assert(static_cast<unsigned>(VpnAdapterError::EngineExited)==13U);
    static_assert(static_cast<unsigned>(VpnAdapterError::EngineStartFailure)==14U);
    static_assert(static_cast<unsigned>(VpnAdapterError::SharedDriverUpgradeRequired)==15U);
    constexpr auto lastKnown=static_cast<std::uint8_t>(VpnAdapterError::ForeignVpnInventoryUnavailable);
    for(std::uint8_t ordinal=1U;ordinal<=lastKnown;++ordinal){
        const auto error=static_cast<VpnAdapterError>(ordinal);
        TemporaryDirectory temporary;WindowsWireGuardStandbyJournal journal(temporary.path());
        const auto active=identity('2',10U,100U),reserve=identity('4',11U,200U);
        const std::string key="promote-standby:11111111-1111-4111-8111-111111111111";
        expect(journal.preparePromotion(key,active,reserve)==WindowsWireGuardStandbyJournalError::None,
            "append-only error fixture prepare failed");
        expect(journal.markProtectedTerminal(key,LocalAgentSessionError::CleanupFailure,error)==WindowsWireGuardStandbyJournalError::None,
            "defined legacy/appended adapter error was rejected as an invalid standby record");
        const auto loaded=WindowsWireGuardStandbyJournal(temporary.path()).load();
        expect(loaded.loaded()&&loaded.record->adapterError==error&&loaded.record->protectedTerminal,
            "serialized old/new adapter error lost its exact value or cleanup obligation");
        expect(journal.markProtectedTerminal(key,LocalAgentSessionError::CleanupFailure,static_cast<VpnAdapterError>(lastKnown+1U))==WindowsWireGuardStandbyJournalError::InvalidRecord,
            "an undefined future adapter error was accepted into the standby journal");
        expect(journal.load().record->adapterError==error,"rejected future error changed the previous cleanup obligation");
    }
}

} // namespace

int main()
{
    try {
        protocolBindingsRoundTripAndCannotChangeDuringPromotion();
        legacyWireGuardVersionOneRecordRemainsReadable();
        promotionPhasesAreStrict();
        staleOperationConflicts();
        identicalPromotionRolesAreRejected();
        protectedTerminalRetainsObligation();
        rolledBackReceiptGatesNewOperation();
        rolledBackReceiptPreservesExactSemanticFailureThroughAck();
        downgradeFinalizeRequiresReadableWal();
        prepareAckAndReadyAreSerialized();
        prepareReceiptDoesNotCompleteWorkerPhase();
        dropCancelsAcknowledgedPreparingReserveAndRetriesCleanup();
        failedPrepareCanOnlyDropItsExactReserveBeforeReplenishment();
        readyReserveIsReboundOnceAndRetiredByEitherVersion();
        deliveredCleanupFailureIsRetriedForItsReserveOnly();
        sharedReaderAndTransientScannerPreserveStandbyJournal();
        engineExitErrorAppendsWithoutChangingExistingStandbyWireValues();
    } catch (const std::exception& error) {
        std::cerr << error.what() << '\n';
        return 1;
    }
    return 0;
}

#else

int main()
{
    return 0;
}

#endif
