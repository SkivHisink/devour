#include "agent/windows/WindowsWireGuardSessionJournal.h"

#ifdef _WIN32

#define NOMINMAX
#include <aclapi.h>
#include <windows.h>

#include <atomic>
#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <functional>
#include <iostream>
#include <iterator>
#include <stdexcept>
#include <string>
#include <thread>
#include <vector>

namespace {

using devour::agent::WindowsWireGuardAdapterError;
using devour::agent::WindowsWireGuardConnectionState;
using devour::agent::WindowsWireGuardSessionError;
using devour::agent::WindowsWireGuardSessionJournal;
using devour::agent::WindowsWireGuardSessionJournalError;
using devour::agent::WindowsWireGuardSessionJournalPhase;
using devour::agent::WindowsWireGuardSessionOperation;
using devour::agent::WindowsWireGuardSessionSelection;

void expect(
    const bool condition, const std::string& message)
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
                ("DevourSessionJournalTests-" +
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

[[nodiscard]] WindowsWireGuardSessionSelection selection(
    const std::uint64_t version = 42U)
{
    return {
        .profileId = "22222222-2222-4222-8222-222222222222",
        .deviceId = "33333333-3333-4333-8333-333333333333",
        .manifestVersion = version,
        .candidateId = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
    };
}

[[nodiscard]] std::string connectKey(
    const char suffix = '1')
{
    return "connect-session:"
           "11111111-1111-4111-8111-11111111111" +
           std::string(1U, suffix);
}

[[nodiscard]] std::string disconnectKey(
    const char suffix = '1')
{
    return "disconnect-session:"
           "99999999-9999-4999-8999-99999999999" +
           std::string(1U, suffix);
}

[[nodiscard]] std::vector<std::uint8_t> readAll(
    const std::filesystem::path& path)
{
    std::ifstream stream(path, std::ios::binary);
    if (!stream) {
        throw std::runtime_error("unable to read session journal");
    }
    return std::vector<std::uint8_t>(std::istreambuf_iterator<char>(stream),
                                     std::istreambuf_iterator<char>());
}

void writeAll(
    const std::filesystem::path& path, const std::vector<std::uint8_t>& bytes)
{
    std::ofstream stream(path, std::ios::binary | std::ios::trunc);
    if (!stream) {
        throw std::runtime_error("unable to write session journal");
    }
    stream.write(reinterpret_cast<const char*>(bytes.data()),
                 static_cast<std::streamsize>(bytes.size()));
    if (!stream) {
        throw std::runtime_error("unable to corrupt session journal");
    }
}

[[nodiscard]] bool daclIsProtected(
    const std::filesystem::path& path)
{
    PSECURITY_DESCRIPTOR descriptor = nullptr;
    std::wstring mutablePath = path.wstring();
    const DWORD result = GetNamedSecurityInfoW(mutablePath.data(),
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
        GetSecurityDescriptorControl(descriptor, &control, &revision) &&
        (control & SE_DACL_PROTECTED) != 0U;
    LocalFree(descriptor);
    return protectedDacl;
}

void connectDisconnectTransitionsRoundTrip()
{
    TemporaryDirectory temporary;
    WindowsWireGuardSessionJournal journal(temporary.path());
    expect(journal.load().error ==
               WindowsWireGuardSessionJournalError::NotFound,
           "empty session journal was not missing");
    const auto selected = selection();
    expect(journal.prepare(WindowsWireGuardSessionOperation::Connect,
                           connectKey(),
                           selected) ==
               WindowsWireGuardSessionJournalError::None,
           "connect prepare failed");
    auto loaded = journal.load();
    expect(loaded.loaded() &&
               loaded.record->phase ==
                   WindowsWireGuardSessionJournalPhase::Prepared &&
               loaded.record->state ==
                   WindowsWireGuardConnectionState::Disconnected,
           "prepared connect did not round trip");
    expect(journal.markApplied(connectKey(),
                               WindowsWireGuardSessionError::None,
                               WindowsWireGuardAdapterError::None,
                               WindowsWireGuardConnectionState::Connected) ==
                   WindowsWireGuardSessionJournalError::None &&
               journal.markAcknowledged(connectKey()) ==
                   WindowsWireGuardSessionJournalError::None,
           "connect completion failed");
    expect(journal.prepare(WindowsWireGuardSessionOperation::Disconnect,
                           disconnectKey(),
                           selected) ==
                   WindowsWireGuardSessionJournalError::None &&
               journal.markApplied(
                   disconnectKey(),
                   WindowsWireGuardSessionError::None,
                   WindowsWireGuardAdapterError::None,
                   WindowsWireGuardConnectionState::Disconnected) ==
                   WindowsWireGuardSessionJournalError::None &&
               journal.markAcknowledged(disconnectKey()) ==
                   WindowsWireGuardSessionJournalError::None,
           "disconnect lifecycle failed");
    expect(journal.prepare(WindowsWireGuardSessionOperation::Connect,
                           connectKey('2'),
                           selected) ==
               WindowsWireGuardSessionJournalError::None,
           "acknowledged disconnect did not permit connect");
    expect(daclIsProtected(temporary.path()) &&
               daclIsProtected(journal.journalPath()),
           "session journal DACL was not protected");
}

void endpointResolutionFailureRoundTrips()
{
    static_assert(static_cast<std::uint8_t>(
                      WindowsWireGuardAdapterError::CleanupFailure) == 11U);
    static_assert(
        static_cast<std::uint8_t>(
            WindowsWireGuardAdapterError::EndpointResolutionFailure) == 12U);

    TemporaryDirectory temporary;
    WindowsWireGuardSessionJournal journal(temporary.path());
    expect(journal.prepare(WindowsWireGuardSessionOperation::Connect,
                           connectKey(),
                           selection()) ==
                   WindowsWireGuardSessionJournalError::None &&
               journal.markApplied(
                   connectKey(),
                   WindowsWireGuardSessionError::AdapterFailure,
                   WindowsWireGuardAdapterError::EndpointResolutionFailure,
                   WindowsWireGuardConnectionState::Disconnected) ==
                   WindowsWireGuardSessionJournalError::None,
           "endpoint-resolution outcome could not be persisted");
    const auto loaded = journal.load();
    expect(loaded.loaded() &&
               loaded.record->result ==
                   WindowsWireGuardSessionError::AdapterFailure &&
               loaded.record->adapterError ==
                   WindowsWireGuardAdapterError::EndpointResolutionFailure &&
               loaded.record->state ==
                   WindowsWireGuardConnectionState::Disconnected,
           "endpoint-resolution outcome did not round trip");
}

void engineExitedOutcomeAppendsWithoutChangingOldCodes()
{
    static_assert(static_cast<std::uint8_t>(WindowsWireGuardAdapterError::EndpointResolutionFailure) == 12U);
    static_assert(static_cast<std::uint8_t>(WindowsWireGuardAdapterError::EngineExited) == 13U);
    TemporaryDirectory temporary;
    WindowsWireGuardSessionJournal journal(temporary.path());
    expect(journal.prepare(WindowsWireGuardSessionOperation::Connect, connectKey(), selection()) ==
            WindowsWireGuardSessionJournalError::None &&
        journal.markApplied(connectKey(), WindowsWireGuardSessionError::None,
            WindowsWireGuardAdapterError::None, WindowsWireGuardConnectionState::Connected) ==
            WindowsWireGuardSessionJournalError::None &&
        journal.markConnectTerminated(connectKey(), WindowsWireGuardSessionError::AdapterFailure,
            WindowsWireGuardAdapterError::EngineExited, WindowsWireGuardConnectionState::Disconnected) ==
            WindowsWireGuardSessionJournalError::None,
        "positive child exit was refused by the terminal journal boundary");
    const auto loaded = journal.load();
    expect(loaded.loaded() && loaded.record->adapterError == WindowsWireGuardAdapterError::EngineExited,
        "engine exit cause did not survive the journal round trip");
}

void appendedAdapterErrorsRoundTripWithoutRenumberingLegacyValues()
{
    static_assert(static_cast<std::uint8_t>(WindowsWireGuardAdapterError::EndpointResolutionFailure) == 12U);
    static_assert(static_cast<std::uint8_t>(WindowsWireGuardAdapterError::EngineExited) == 13U);
    static_assert(static_cast<std::uint8_t>(WindowsWireGuardAdapterError::EngineStartFailure) == 14U);
    static_assert(static_cast<std::uint8_t>(WindowsWireGuardAdapterError::SharedDriverUpgradeRequired) == 15U);
    // The successful None/0 record is exercised by transitions. Every old
    // native failure and every appended value must retain their wire byte.
    constexpr auto lastKnown = static_cast<std::uint8_t>(WindowsWireGuardAdapterError::ForeignVpnInventoryUnavailable);
    for (std::uint8_t ordinal = 1U; ordinal <= lastKnown; ++ordinal) {
        TemporaryDirectory temporary;
        WindowsWireGuardSessionJournal journal(temporary.path());
        expect(journal.prepare(WindowsWireGuardSessionOperation::Connect, connectKey(), selection()) ==
            WindowsWireGuardSessionJournalError::None, "adapter error fixture prepare failed");
        const auto prepared = readAll(journal.journalPath());
        expect(journal.markApplied(connectKey(), WindowsWireGuardSessionError::AdapterFailure,
            static_cast<WindowsWireGuardAdapterError>(lastKnown + 1U), WindowsWireGuardConnectionState::Disconnected) ==
                WindowsWireGuardSessionJournalError::InvalidRecord && readAll(journal.journalPath()) == prepared,
            "undefined future error was persisted or changed the prepared operation");
        const auto error = static_cast<WindowsWireGuardAdapterError>(ordinal);
        expect(journal.markApplied(connectKey(), WindowsWireGuardSessionError::AdapterFailure, error,
            WindowsWireGuardConnectionState::Disconnected) == WindowsWireGuardSessionJournalError::None,
            "defined legacy/appended adapter error was rejected");
        const auto loaded = WindowsWireGuardSessionJournal(temporary.path()).load();
        expect(loaded.loaded() && loaded.record->result == WindowsWireGuardSessionError::AdapterFailure &&
            static_cast<std::uint8_t>(loaded.record->adapterError) == ordinal &&
            loaded.record->state == WindowsWireGuardConnectionState::Disconnected,
            "legacy/appended adapter error did not retain its serialized ordinal");
    }
}

void pendingOperationIsIdempotentAndExclusive()
{
    TemporaryDirectory temporary;
    WindowsWireGuardSessionJournal journal(temporary.path());
    const auto selected = selection();
    expect(journal.prepare(WindowsWireGuardSessionOperation::Connect,
                           connectKey(),
                           selected) ==
                   WindowsWireGuardSessionJournalError::None &&
               journal.prepare(WindowsWireGuardSessionOperation::Connect,
                               connectKey(),
                               selected) ==
                   WindowsWireGuardSessionJournalError::None,
           "exact connect prepare was not idempotent");
    auto changed = selected;
    changed.manifestVersion = 43U;
    expect(
        journal.prepare(
            WindowsWireGuardSessionOperation::Connect, connectKey(), changed) ==
                WindowsWireGuardSessionJournalError::Conflict &&
            journal.prepare(WindowsWireGuardSessionOperation::Connect,
                            connectKey('2'),
                            selected) ==
                WindowsWireGuardSessionJournalError::Conflict &&
            journal.markApplied(connectKey('2'),
                                WindowsWireGuardSessionError::None,
                                WindowsWireGuardAdapterError::None,
                                WindowsWireGuardConnectionState::Connected) ==
                WindowsWireGuardSessionJournalError::Conflict &&
            journal.markAcknowledged(connectKey()) ==
                WindowsWireGuardSessionJournalError::InvalidTransition,
        "pending session operation accepted conflict");
}

void connectRecoveryReturnsTypedLostSession()
{
    for (const bool applied : {false, true}) {
        TemporaryDirectory temporary;
        WindowsWireGuardSessionJournal journal(temporary.path());
        expect(journal.prepare(WindowsWireGuardSessionOperation::Connect,
                               connectKey(),
                               selection()) ==
                   WindowsWireGuardSessionJournalError::None,
               "connect prepare failed");
        if (applied) {
            expect(journal.markApplied(
                       connectKey(),
                       WindowsWireGuardSessionError::None,
                       WindowsWireGuardAdapterError::None,
                       WindowsWireGuardConnectionState::Connected) ==
                       WindowsWireGuardSessionJournalError::None,
                   "connect apply failed");
        }
        expect(journal.markRecovered(connectKey()) ==
                   WindowsWireGuardSessionJournalError::None,
               "connect recovery transition failed");
        const auto loaded = journal.load();
        expect(loaded.loaded() &&
                   loaded.record->phase ==
                       WindowsWireGuardSessionJournalPhase::Recovered &&
                   loaded.record->state ==
                       WindowsWireGuardConnectionState::Disconnected &&
                   loaded.record->result ==
                       WindowsWireGuardSessionError::RecoveryFailure,
               "connect recovery did not retain lost-session outcome");
    }
}

void disconnectRecoveryCompletesDesiredCleanup()
{
    TemporaryDirectory temporary;
    WindowsWireGuardSessionJournal journal(temporary.path());
    const auto selected = selection();
    expect(
        journal.prepare(WindowsWireGuardSessionOperation::Connect,
                        connectKey(),
                        selected) ==
                WindowsWireGuardSessionJournalError::None &&
            journal.markApplied(connectKey(),
                                WindowsWireGuardSessionError::None,
                                WindowsWireGuardAdapterError::None,
                                WindowsWireGuardConnectionState::Connected) ==
                WindowsWireGuardSessionJournalError::None &&
            journal.markAcknowledged(connectKey()) ==
                WindowsWireGuardSessionJournalError::None &&
            journal.prepare(WindowsWireGuardSessionOperation::Disconnect,
                            disconnectKey(),
                            selected) ==
                WindowsWireGuardSessionJournalError::None &&
            journal.markRecovered(disconnectKey()) ==
                WindowsWireGuardSessionJournalError::None,
        "disconnect recovery transition failed");
    const auto loaded = journal.load();
    expect(loaded.loaded() &&
               loaded.record->phase ==
                   WindowsWireGuardSessionJournalPhase::Recovered &&
               loaded.record->state ==
                   WindowsWireGuardConnectionState::Disconnected &&
               loaded.record->result == WindowsWireGuardSessionError::None,
           "recovered disconnect was not successful");
}

void acknowledgedConnectionCanBeReconciled()
{
    TemporaryDirectory temporary;
    WindowsWireGuardSessionJournal journal(temporary.path());
    const auto selected = selection();
    expect(
        journal.prepare(WindowsWireGuardSessionOperation::Connect,
                        connectKey(),
                        selected) ==
                WindowsWireGuardSessionJournalError::None &&
            journal.markApplied(connectKey(),
                                WindowsWireGuardSessionError::None,
                                WindowsWireGuardAdapterError::None,
                                WindowsWireGuardConnectionState::Connected) ==
                WindowsWireGuardSessionJournalError::None &&
            journal.markAcknowledged(connectKey()) ==
                WindowsWireGuardSessionJournalError::None &&
            journal.markRecovered(connectKey()) ==
                WindowsWireGuardSessionJournalError::None,
        "acknowledged connection recovery failed");
    const auto loaded = journal.load();
    expect(loaded.loaded() &&
               loaded.record->phase ==
                   WindowsWireGuardSessionJournalPhase::Acknowledged &&
               loaded.record->result == WindowsWireGuardSessionError::None &&
               loaded.record->state ==
                   WindowsWireGuardConnectionState::Disconnected,
           "acknowledged outcome was not preserved");
    expect(journal.prepare(WindowsWireGuardSessionOperation::Connect,
                           connectKey('2'),
                           selected) ==
               WindowsWireGuardSessionJournalError::None,
           "reconciled acknowledged connect blocked replacement");
}

void connectWatchdogTerminalOutcomeIsAtomic()
{
    for (const bool acknowledged : {false, true}) {
        TemporaryDirectory temporary;
        WindowsWireGuardSessionJournal journal(temporary.path());
        expect(journal.prepare(WindowsWireGuardSessionOperation::Connect,
                               connectKey(),
                               selection()) ==
                       WindowsWireGuardSessionJournalError::None &&
                   journal.markApplied(
                       connectKey(),
                       WindowsWireGuardSessionError::None,
                       WindowsWireGuardAdapterError::None,
                       WindowsWireGuardConnectionState::Connected) ==
                       WindowsWireGuardSessionJournalError::None,
               "watchdog connect fixture failed");
        if (acknowledged) {
            expect(journal.markAcknowledged(connectKey()) ==
                       WindowsWireGuardSessionJournalError::None,
                   "watchdog fixture acknowledgement failed");
        }

        expect(journal.markConnectTerminated(
                   connectKey(),
                   WindowsWireGuardSessionError::ConnectDeadlineExceeded,
                   WindowsWireGuardAdapterError::None,
                   WindowsWireGuardConnectionState::Disconnected) ==
                       WindowsWireGuardSessionJournalError::None &&
                   journal.markConnectTerminated(
                       connectKey(),
                       WindowsWireGuardSessionError::ConnectDeadlineExceeded,
                       WindowsWireGuardAdapterError::None,
                       WindowsWireGuardConnectionState::Disconnected) ==
                       WindowsWireGuardSessionJournalError::None,
               "watchdog terminal transition was not idempotent");
        const auto loaded = journal.load();
        expect(loaded.loaded() &&
                   loaded.record->phase ==
                       (acknowledged
                            ? WindowsWireGuardSessionJournalPhase::Acknowledged
                            : WindowsWireGuardSessionJournalPhase::Applied) &&
                   loaded.record->result ==
                       WindowsWireGuardSessionError::ConnectDeadlineExceeded &&
                   loaded.record->state ==
                       WindowsWireGuardConnectionState::Disconnected &&
                   loaded.record->adapterError ==
                       WindowsWireGuardAdapterError::None,
               "watchdog terminal outcome was not durable");
        expect(journal.markConnectTerminated(
                   connectKey(),
                   WindowsWireGuardSessionError::HealthUnavailable,
                   WindowsWireGuardAdapterError::None,
                   WindowsWireGuardConnectionState::Disconnected) ==
                   WindowsWireGuardSessionJournalError::InvalidTransition,
               "watchdog terminal outcome was overwritten");
    }
}

void connectWatchdogTerminalTransitionIsStrict()
{
    TemporaryDirectory temporary;
    WindowsWireGuardSessionJournal journal(temporary.path());
    expect(journal.prepare(WindowsWireGuardSessionOperation::Connect,
                           connectKey(),
                           selection()) ==
               WindowsWireGuardSessionJournalError::None,
           "strict watchdog fixture prepare failed");
    expect(journal.markConnectTerminated(
               connectKey(),
               WindowsWireGuardSessionError::ConnectDeadlineExceeded,
               WindowsWireGuardAdapterError::None,
               WindowsWireGuardConnectionState::Disconnected) ==
                   WindowsWireGuardSessionJournalError::InvalidTransition &&
               journal.markConnectTerminated(
                   connectKey(),
                   WindowsWireGuardSessionError::CleanupFailure,
                   WindowsWireGuardAdapterError::None,
                   WindowsWireGuardConnectionState::CleanupRequired) ==
                   WindowsWireGuardSessionJournalError::InvalidRecord,
           "prepared or contradictory watchdog outcome was accepted");

    expect(journal.markApplied(connectKey(),
                               WindowsWireGuardSessionError::None,
                               WindowsWireGuardAdapterError::None,
                               WindowsWireGuardConnectionState::Connected) ==
                   WindowsWireGuardSessionJournalError::None &&
               journal.markConnectTerminated(
                   connectKey(),
                   WindowsWireGuardSessionError::CleanupFailure,
                   WindowsWireGuardAdapterError::CleanupFailure,
                   WindowsWireGuardConnectionState::CleanupRequired) ==
                   WindowsWireGuardSessionJournalError::None,
           "cleanup-required watchdog outcome was rejected");
    const auto loaded = journal.load();
    expect(loaded.loaded() &&
               loaded.record->result ==
                   WindowsWireGuardSessionError::CleanupFailure &&
               loaded.record->adapterError ==
                   WindowsWireGuardAdapterError::CleanupFailure &&
               loaded.record->state ==
                   WindowsWireGuardConnectionState::CleanupRequired,
           "cleanup-required watchdog outcome changed");
}

void corruptionIsPreservedAndCannotBeReplaced()
{
    TemporaryDirectory temporary;
    WindowsWireGuardSessionJournal journal(temporary.path());
    expect(journal.prepare(WindowsWireGuardSessionOperation::Connect,
                           connectKey(),
                           selection()) ==
               WindowsWireGuardSessionJournalError::None,
           "session fixture save failed");
    auto corrupted = readAll(journal.journalPath());
    corrupted.back() ^= 0x01U;
    writeAll(journal.journalPath(), corrupted);
    expect(journal.load().error ==
                   WindowsWireGuardSessionJournalError::InvalidRecord &&
               journal.prepare(WindowsWireGuardSessionOperation::Connect,
                               connectKey('2'),
                               selection()) ==
                   WindowsWireGuardSessionJournalError::InvalidRecord &&
               readAll(journal.journalPath()) == corrupted,
           "corrupt session evidence was replaced");
}

void concurrentPreparesHaveOneWinner()
{
    TemporaryDirectory temporary;
    WindowsWireGuardSessionJournal first(temporary.path());
    WindowsWireGuardSessionJournal second(temporary.path());
    std::atomic<bool> start{false};
    WindowsWireGuardSessionJournalError firstResult{
        WindowsWireGuardSessionJournalError::StorageFailure};
    WindowsWireGuardSessionJournalError secondResult{
        WindowsWireGuardSessionJournalError::StorageFailure};
    std::thread firstThread([&] {
        while (!start.load(std::memory_order_acquire)) {
            std::this_thread::yield();
        }
        firstResult = first.prepare(WindowsWireGuardSessionOperation::Connect,
                                    connectKey(),
                                    selection());
    });
    std::thread secondThread([&] {
        while (!start.load(std::memory_order_acquire)) {
            std::this_thread::yield();
        }
        secondResult = second.prepare(WindowsWireGuardSessionOperation::Connect,
                                      connectKey('2'),
                                      selection());
    });
    start.store(true, std::memory_order_release);
    firstThread.join();
    secondThread.join();
    const std::size_t successes =
        (firstResult == WindowsWireGuardSessionJournalError::None ? 1U : 0U) +
        (secondResult == WindowsWireGuardSessionJournalError::None ? 1U : 0U);
    const std::size_t conflicts =
        (firstResult == WindowsWireGuardSessionJournalError::Conflict ? 1U
                                                                      : 0U) +
        (secondResult == WindowsWireGuardSessionJournalError::Conflict ? 1U
                                                                       : 0U);
    expect(successes == 1U && conflicts == 1U &&
               WindowsWireGuardSessionJournal(temporary.path()).load().loaded(),
           "concurrent session prepares were not serialized");
}

void readersAndBriefSharingConflictsDoNotPoisonTheJournal()
{
    TemporaryDirectory temporary;
    WindowsWireGuardSessionJournal journal(temporary.path());
    expect(journal.prepare(WindowsWireGuardSessionOperation::Connect,
        connectKey(), selection()) == WindowsWireGuardSessionJournalError::None,
        "unable to create sharing regression journal");
    const auto original = readAll(journal.journalPath());
    HANDLE reader = CreateFileW(journal.journalPath().c_str(), GENERIC_READ,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr,
        OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    expect(reader != INVALID_HANDLE_VALUE, "unable to hold shared diagnostic reader");
    const auto shared = journal.load();
    CloseHandle(reader);
    expect(shared.loaded() && shared.record->idempotencyKey == connectKey(),
        "a diagnostic reader made the owned journal unavailable");

    HANDLE exclusive = CreateFileW(journal.journalPath().c_str(), GENERIC_READ,
        0U, nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    expect(exclusive != INVALID_HANDLE_VALUE, "unable to hold transient external lock");
    std::thread release([exclusive] {
        Sleep(30U);
        CloseHandle(exclusive);
    });
    const auto retried = journal.load();
    release.join();
    expect(retried.loaded() && retried.record->selection == selection() &&
        readAll(journal.journalPath()) == original,
        "brief antivirus sharing conflict refused or changed a valid journal");
}

void configurationAndStateAreStrict()
{
    bool relativeRejected = false;
    try {
        WindowsWireGuardSessionJournal relative(
            std::filesystem::path("relative"));
        static_cast<void>(relative);
    } catch (const std::invalid_argument&) {
        relativeRejected = true;
    }
    expect(relativeRejected, "relative session-journal root was accepted");

    TemporaryDirectory temporary;
    WindowsWireGuardSessionJournal journal(temporary.path());
    auto invalid = selection();
    invalid.candidateId = "not-a-uuid";
    expect(journal.prepare(WindowsWireGuardSessionOperation::Connect,
                           "connect-session:not-a-uuid",
                           selection()) ==
                   WindowsWireGuardSessionJournalError::InvalidRecord &&
               journal.prepare(WindowsWireGuardSessionOperation::Connect,
                               connectKey(),
                               invalid) ==
                   WindowsWireGuardSessionJournalError::InvalidRecord &&
               journal.prepare(WindowsWireGuardSessionOperation::Disconnect,
                               disconnectKey(),
                               selection()) ==
                   WindowsWireGuardSessionJournalError::InvalidTransition,
           "invalid session state was accepted");
}

} // namespace

int main()
{
    const std::vector<std::pair<std::string, std::function<void()>>> tests{
        {"transitions", connectDisconnectTransitionsRoundTrip},
        {
            "endpoint resolution outcome",
            endpointResolutionFailureRoundTrips,
        },
        {"appended engine exited outcome", engineExitedOutcomeAppendsWithoutChangingOldCodes},
        {"legacy and appended adapter error ordinals", appendedAdapterErrorsRoundTripWithoutRenumberingLegacyValues},
        {"idempotency", pendingOperationIsIdempotentAndExclusive},
        {"connect recovery", connectRecoveryReturnsTypedLostSession},
        {
            "disconnect recovery",
            disconnectRecoveryCompletesDesiredCleanup,
        },
        {
            "acknowledged recovery",
            acknowledgedConnectionCanBeReconciled,
        },
        {
            "watchdog terminal outcome",
            connectWatchdogTerminalOutcomeIsAtomic,
        },
        {
            "watchdog strict transition",
            connectWatchdogTerminalTransitionIsStrict,
        },
        {
            "corruption",
            corruptionIsPreservedAndCannotBeReplaced,
        },
        {"concurrency", concurrentPreparesHaveOneWinner},
        {"shared reader and bounded retry", readersAndBriefSharingConflictsDoNotPoisonTheJournal},
        {"configuration", configurationAndStateAreStrict},
    };

    std::size_t passed = 0U;
    for (const auto& [name, test] : tests) {
        try {
            test();
            ++passed;
            std::cout << "[PASS] " << name << '\n';
        } catch (const std::exception& error) {
            std::cerr << "[FAIL] " << name << ": " << error.what() << '\n';
        }
    }
    std::cout << passed << '/' << tests.size() << " tests passed\n";
    return passed == tests.size() ? 0 : 1;
}

#else

int main()
{
    return 77;
}

#endif
