#include "agent/windows/WindowsManagedAwgPhaseStore.h"
#ifdef _WIN32
#include "profile/OpenSslCrypto.h"
#include "agent/windows/WindowsPrivateReceipt.h"
#include "agent/windows/WindowsManagedAwgDiagnostics.h"
#include "agent/windows/WindowsClientUsersPolicy.h"
#include <nlohmann/json.hpp>
#include <limits>
#include <stdexcept>
#include <system_error>
#define NOMINMAX
#include <windows.h>

namespace devour::agent {
namespace {
using Json = nlohmann::json;
using File = WindowsProtectionStateFile;
using IoError = WindowsProtectionStateFileIoError;
bool phaseFailure(const std::uint32_t step, const std::uint32_t status = 0U) noexcept
{ return windowsManagedAwgDiagnosticFailure(static_cast<WindowsManagedAwgDiagnosticStep>(step), status); }
std::uint32_t nativePhaseStatus(const std::error_code& error) noexcept
{ return error.category() == std::system_category() ? static_cast<std::uint32_t>(error.value()) : 0U; }
void phaseReadFailure(const WindowsProtectionStateFileRead& read, const std::uint32_t base) noexcept
{
    if (!read.loaded() && read.error != IoError::NotFound)
        (void)phaseFailure(base + static_cast<std::uint32_t>(read.diagnostic.operation), read.diagnostic.win32Error);
}
bool namespaceKnown(const std::filesystem::path& root) noexcept
{
    try {
        const auto directory = root / L"protection-v2";
        std::error_code error;
        if (!std::filesystem::exists(directory, error)) {
            if (error) (void)phaseFailure(5014U, nativePhaseStatus(error));
            return !error;
        }
        if (error) return phaseFailure(5014U, nativePhaseStatus(error));
        for (const auto& entry : std::filesystem::directory_iterator(directory)) {
            const auto name = entry.path().filename().wstring();
            // Native state IO removes these under its writer lock. Root
            // admission is observational and must tolerate only exact private
            // unpublished files; their bytes never replace record/floor data.
            if((isWindowsPrivateWriterTemporary(name,L"protection-state-v2.dpapi")&&
                    windowsPrivateWriterTemporaryIsSafe(entry.path(),L"protection-state-v2.dpapi"))||
                (isWindowsPrivateWriterTemporary(name,L"protection-floor-v2.dpapi")&&
                    windowsPrivateWriterTemporaryIsSafe(entry.path(),L"protection-floor-v2.dpapi")))continue;
            if (entry.is_directory() || entry.is_symlink() ||
                (name != L"protection-state-v2.dpapi" && name != L"protection-floor-v2.dpapi" &&
                 name != L".protection-state-v2.lock")) return false;
        }
        return true;
    } catch (const std::system_error& error) { return phaseFailure(5015U, nativePhaseStatus(error.code())); }
    catch (...) { return phaseFailure(5015U); }
}
class NativeRootIo final : public IWindowsManagedAwgPhaseRootIo {
public:
    WindowsManagedAwgNativeDirectory directory(const std::filesystem::path& path, std::uint32_t& error) noexcept override
    {
        const auto attributes = GetFileAttributesW(path.c_str());
        if (attributes == INVALID_FILE_ATTRIBUTES) {
            error = GetLastError();
            if (error != ERROR_FILE_NOT_FOUND && error != ERROR_PATH_NOT_FOUND) (void)phaseFailure(5011U, error);
            return error == ERROR_FILE_NOT_FOUND || error == ERROR_PATH_NOT_FOUND
                ? WindowsManagedAwgNativeDirectory::Missing : WindowsManagedAwgNativeDirectory::Refused;
        }
        if ((attributes & FILE_ATTRIBUTE_DIRECTORY) == 0U || (attributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0U) {
            error = ERROR_INVALID_DATA;
            return WindowsManagedAwgNativeDirectory::Refused;
        }
        if (windowsSystemPrivatePath(path, true)) { error = ERROR_SUCCESS; return WindowsManagedAwgNativeDirectory::Private; }
        if (windowsSystemPrivateOrInheritedPath(path, true)) { error = ERROR_SUCCESS; return WindowsManagedAwgNativeDirectory::InheritedPrivate; }
        error = ERROR_ACCESS_DENIED;
        return WindowsManagedAwgNativeDirectory::Refused;
    }
    bool knownNamespace(const std::filesystem::path& root) noexcept override { return namespaceKnown(root); }
    bool ensurePrivateDirectory(const std::filesystem::path& path) noexcept override
    { return ensureWindowsPrivateStateDirectory(path); }
};
bool safeRootSyntax(const std::filesystem::path& path)
{
    return path.is_absolute() && path != path.root_path() && path.lexically_normal() == path &&
        !path.native().starts_with(L"\\\\") && path.native().find(L':', 2U) == std::wstring::npos;
}
bool reserveIdentity(const std::filesystem::path& identity)
{ return _wcsicmp(identity.filename().c_str(), L"awg-reserve") == 0; }
std::vector<std::uint8_t> floorBytes(const AgentManagedAwgJournalRecord& record)
{
    const auto text = Json{{"magic", "RBAWGF1"}, {"generation", record.request.generation},
        {"revision", record.revision}, {"phase", static_cast<unsigned>(record.phase)},
        {"requestDigest", digestAgentManagedAwgStartRequest(record.request)}, {"recordDigest", record.recordDigest}}.dump();
    return {text.begin(), text.end()};
}
WindowsManagedAwgPhaseLoad decodePair(const WindowsProtectionStateFileRead& recordRead,
    const WindowsProtectionStateFileRead& floorRead)
{
    if (recordRead.error == IoError::NotFound && floorRead.error == IoError::NotFound)
        return {.error = WindowsManagedAwgStoreError::NotFound};
    if (!recordRead.loaded() || (floorRead.error != IoError::NotFound && !floorRead.loaded()))
        return {.error = WindowsManagedAwgStoreError::StorageFailure};
    auto decoded = decodeAgentManagedAwgJournal(recordRead.bytes);
    if (!decoded.loaded()) return {.error = WindowsManagedAwgStoreError::InvalidRecord};
    auto record = std::move(*decoded.record);
    if (floorRead.error == IoError::NotFound) {
        if (record.phase != AgentManagedAwgJournalPhase::Prepared || record.request.generation != 1U || record.revision != 1U)
            return {.error = WindowsManagedAwgStoreError::InvalidRecord};
        return {.record = std::move(record), .generationFloor = 0U, .interruptedWrite = true};
    }
    auto floor = Json::parse(floorRead.bytes);
    if (floor.dump() != std::string(floorRead.bytes.begin(), floorRead.bytes.end()))
        return {.error = WindowsManagedAwgStoreError::InvalidRecord};
    if (!floor.is_object() || floor.size() != 6U || floor.at("magic") != "RBAWGF1" ||
        !floor.at("generation").is_number_unsigned() || !floor.at("revision").is_number_unsigned() ||
        !floor.at("phase").is_number_unsigned() || !floor.at("requestDigest").is_string() || !floor.at("recordDigest").is_string())
        return {.error = WindowsManagedAwgStoreError::InvalidRecord};
    const auto generation = floor.at("generation").get<std::uint64_t>();
    const auto revision = floor.at("revision").get<std::uint64_t>();
    const auto phase = floor.at("phase").get<unsigned>();
    const auto requestDigest = floor.at("requestDigest").get<std::string>();
    const auto recordDigest = floor.at("recordDigest").get<std::string>();
    if (!generation || !revision || phase < 1U || phase > 14U || requestDigest.size() != 64U || recordDigest.size() != 64U)
        return {.error = WindowsManagedAwgStoreError::InvalidRecord};
    const auto actualRequest = digestAgentManagedAwgStartRequest(record.request);
    if (record.request.generation == generation && record.revision == revision &&
        static_cast<unsigned>(record.phase) == phase && record.recordDigest == recordDigest && actualRequest == requestDigest)
        return {.record = std::move(record), .generationFloor = generation};
    const bool sameOperationNextWrite = generation == record.request.generation &&
        actualRequest == requestDigest && revision != (std::numeric_limits<std::uint64_t>::max)() && record.revision == revision + 1U;
    const bool sameOperationCleanupWrite = generation == record.request.generation && actualRequest == requestDigest &&
        record.revision > revision && record.phase >= AgentManagedAwgJournalPhase::StopRequested;
    const bool newPrepared = phase == static_cast<unsigned>(AgentManagedAwgJournalPhase::Completed) &&
        generation != (std::numeric_limits<std::uint64_t>::max)() && record.request.generation == generation + 1U &&
        record.revision == 1U && record.phase == AgentManagedAwgJournalPhase::Prepared;
    if (sameOperationNextWrite || sameOperationCleanupWrite || newPrepared)
        return {.record = std::move(record), .generationFloor = generation, .interruptedWrite = true};
    return {.error = WindowsManagedAwgStoreError::InvalidRecord};
}
}
WindowsManagedAwgPhaseStore::WindowsManagedAwgPhaseStore(std::filesystem::path identity)
    : io_(std::make_shared<WindowsProtectionStateFileIo>(identity / L"managed-awg-v1")),
      nativeRoot_(identity / L"managed-awg-v1"), rootIo_(std::make_shared<NativeRootIo>()) {}
WindowsManagedAwgPhaseStore::WindowsManagedAwgPhaseStore(std::shared_ptr<IWindowsProtectionStateFileIo> io)
    : io_(std::move(io)) { if (!io_) throw std::invalid_argument("AWG phase IO required"); }
WindowsManagedAwgPhaseStore::WindowsManagedAwgPhaseStore(std::filesystem::path identity,
    std::shared_ptr<IWindowsProtectionStateFileIo> io, std::shared_ptr<IWindowsManagedAwgPhaseRootIo> rootIo)
    : io_(std::move(io)), nativeRoot_(identity / L"managed-awg-v1"), rootIo_(std::move(rootIo))
{ if (!io_ || !rootIo_) throw std::invalid_argument("AWG phase/root IO required"); }
WindowsManagedAwgNativeRootAdmission WindowsManagedAwgPhaseStore::admitNativeRoot(
    const std::filesystem::path& identity, std::uint32_t* error) noexcept
{
    NativeRootIo io;
    return admitNativeRoot(identity, io, error);
}
WindowsManagedAwgNativeRootAdmission WindowsManagedAwgPhaseStore::admitNativeRoot(
    const std::filesystem::path& identity, IWindowsManagedAwgPhaseRootIo& io, std::uint32_t* outputError) noexcept
{
    using Admission = WindowsManagedAwgNativeRootAdmission;
    using Directory = WindowsManagedAwgNativeDirectory;
    std::uint32_t error = ERROR_SUCCESS;
    const auto refused = [&](std::uint32_t reason) { if (outputError) *outputError = reason; return Admission::Refused; };
    try {
        if (outputError) *outputError = ERROR_SUCCESS;
        if (!safeRootSyntax(identity)) return refused(ERROR_INVALID_NAME);
        const bool reserve = reserveIdentity(identity);
        const auto base = reserve ? identity.parent_path() : identity;
        const auto baseState = io.directory(base, error);
        // The caller's existing identity is authority. Never synthesize it
        // from an arbitrary older ancestor or adopt an untrusted directory.
        if (baseState != Directory::Private && baseState != Directory::InheritedPrivate)
            return refused(error ? error : ERROR_PATH_NOT_FOUND);
        bool missing = baseState == Directory::InheritedPrivate;
        if (missing && io.directory(base.parent_path(), error) != Directory::Private)
            return refused(error ? error : ERROR_ACCESS_DENIED);
        if (reserve) {
            const auto state = io.directory(identity, error);
            if (state == Directory::Refused) return refused(error ? error : ERROR_ACCESS_DENIED);
            missing = missing || state != Directory::Private;
        }
        const auto root = identity / L"managed-awg-v1";
        const auto rootState = io.directory(root, error);
        if (rootState == Directory::Refused) return refused(error ? error : ERROR_ACCESS_DENIED);
        missing = missing || rootState != Directory::Private;
        if (rootState != Directory::Missing) {
            const auto state = io.directory(root / L"protection-v2", error);
            if (state == Directory::Refused) return refused(error ? error : ERROR_ACCESS_DENIED);
            missing = missing || state != Directory::Private;
            if (!io.knownNamespace(root)) return refused(ERROR_INVALID_DATA);
        }
        return missing ? Admission::Missing : Admission::Existing;
    } catch (...) { return refused(ERROR_INVALID_DATA); }
}
bool WindowsManagedAwgPhaseStore::initializeNativeRoot()
{
    if (!nativeRoot_) return true;
    const auto identity = nativeRoot_->parent_path();
    std::uint32_t admissionError{};
    if (!rootIo_) return phaseFailure(5000U);
    if (admitNativeRoot(identity, *rootIo_, &admissionError) == WindowsManagedAwgNativeRootAdmission::Refused)
        return phaseFailure(5001U);
    const auto ensure = [&](const std::filesystem::path& path) {
        std::uint32_t error{};
        if (rootIo_->directory(path, error) == WindowsManagedAwgNativeDirectory::Private) return true;
        return rootIo_->ensurePrivateDirectory(path) || phaseFailure(5002U);
    };
    // Only the actual writer initializes precisely named owned descendants.
    // The reserve's intermediate root must precede its phase-store root.
    const auto base = reserveIdentity(identity) ? identity.parent_path() : identity;
    return ensure(base) && (!reserveIdentity(identity) || ensure(identity)) && ensure(*nativeRoot_) &&
        (rootIo_->knownNamespace(*nativeRoot_) || phaseFailure(5003U));
}
WindowsManagedAwgPhaseLoad WindowsManagedAwgPhaseStore::loadLocked()
{
    if (!initializeNativeRoot())
        return {.error = WindowsManagedAwgStoreError::StorageFailure};
    if (io_->lock() != IoError::None) {
        (void)phaseFailure(5004U); return {.error = WindowsManagedAwgStoreError::StorageFailure};
    }
    const auto record = io_->readProtected(File::Record, MaximumAgentManagedAwgJournalBytes);
    phaseReadFailure(record, 5030U);
    const auto floor = io_->readProtected(File::Floor, 1024U);
    phaseReadFailure(floor, 5050U);
    auto decoded = decodePair(record, floor);
    if (!decoded.loaded() && decoded.error != WindowsManagedAwgStoreError::NotFound)
        (void)phaseFailure(5005U);
    return decoded;
}
WindowsManagedAwgPhaseLoad WindowsManagedAwgPhaseStore::load() noexcept
{
    try { std::scoped_lock lock(mutex_); return loadLocked(); }
    catch (const std::system_error& error) { (void)phaseFailure(5006U, nativePhaseStatus(error.code())); return {.error = WindowsManagedAwgStoreError::InvalidRecord}; }
    catch (...) { (void)phaseFailure(5006U); return {.error = WindowsManagedAwgStoreError::InvalidRecord}; }
}
WindowsManagedAwgStoreError WindowsManagedAwgPhaseStore::writeLocked(AgentManagedAwgJournalRecord record)
{
    record.recordDigest = digestAgentManagedAwgJournalRecord(record);
    const auto encoded = encodeAgentManagedAwgJournal(record);
    if (!encoded.encoded()) { (void)phaseFailure(5007U); return WindowsManagedAwgStoreError::InvalidRecord; }
    const auto floor = floorBytes(record);
    if (io_->writeAtomicProtected(File::Record, encoded.bytes) != IoError::None) {
        (void)phaseFailure(5008U); return WindowsManagedAwgStoreError::StorageFailure;
    }
    if (io_->writeAtomicProtected(File::Floor, floor) != IoError::None) {
        (void)phaseFailure(5009U); return WindowsManagedAwgStoreError::StorageFailure;
    }
    const auto check = loadLocked();
    if (check.loaded() && !check.interruptedWrite && check.record->recordDigest == record.recordDigest)
        return WindowsManagedAwgStoreError::None;
    (void)phaseFailure(5010U); return WindowsManagedAwgStoreError::StorageFailure;
}
WindowsManagedAwgStoreError WindowsManagedAwgPhaseStore::prepare(const AgentManagedAwgStartRequest& request) noexcept
{
    try {
        std::scoped_lock lock(mutex_);
        if (validateAgentManagedAwgStartRequest(request) != AgentManagedAwgValidationError::None) return WindowsManagedAwgStoreError::InvalidRecord;
        const auto prior = loadLocked();
        if (prior.loaded() && !prior.interruptedWrite && prior.record->phase == AgentManagedAwgJournalPhase::Prepared &&
            digestAgentManagedAwgStartRequest(prior.record->request) == digestAgentManagedAwgStartRequest(request)) return WindowsManagedAwgStoreError::None;
        if (prior.error != WindowsManagedAwgStoreError::NotFound &&
            (!prior.loaded() || prior.interruptedWrite || prior.record->phase != AgentManagedAwgJournalPhase::Completed)) return WindowsManagedAwgStoreError::Conflict;
        if (prior.generationFloor == (std::numeric_limits<std::uint64_t>::max)() || request.generation != prior.generationFloor + 1U)
            return WindowsManagedAwgStoreError::Conflict;
        return writeLocked({.phase = AgentManagedAwgJournalPhase::Prepared, .request = request, .revision = 1U});
    } catch (const std::system_error& error) { (void)phaseFailure(5012U, nativePhaseStatus(error.code())); return WindowsManagedAwgStoreError::StorageFailure; }
    catch (...) { (void)phaseFailure(5012U); return WindowsManagedAwgStoreError::StorageFailure; }
}
WindowsManagedAwgStoreError WindowsManagedAwgPhaseStore::replace(const AgentManagedAwgJournalRecord& expected,
    AgentManagedAwgJournalRecord next) noexcept
{
    try {
        std::scoped_lock lock(mutex_);
        const auto current = loadLocked();
        if (!current.loaded() || current.record->recordDigest != expected.recordDigest ||
            digestAgentManagedAwgStartRequest(next.request) != digestAgentManagedAwgStartRequest(expected.request)) return WindowsManagedAwgStoreError::Conflict;
        auto transition = next;
        transition.phase = expected.phase;
        transition.revision = expected.revision;
        const bool payloadCheckpoint = next.request.agentOwnsPayload && next.phase == expected.phase &&
            (next.phase == AgentManagedAwgJournalPhase::TunnelPermitsCommitted || next.phase == AgentManagedAwgJournalPhase::PublishedOnline);
        if (next.phase == AgentManagedAwgJournalPhase::PublishedOnline && expected.phase != next.phase &&
            (!next.observation || !next.observation->payloadActive || !next.observation->nativeAuthenticated || !next.observation->rxObserved))
            return WindowsManagedAwgStoreError::InvalidRecord;
        if ((!payloadCheckpoint && advanceAgentManagedAwgJournalRecord(transition, next.phase) != AgentManagedAwgValidationError::None) ||
            expected.revision == (std::numeric_limits<std::uint64_t>::max)()) return WindowsManagedAwgStoreError::InvalidRecord;
        // Interrupted records authorize only forward cleanup, never a launch.
        if (current.interruptedWrite && next.phase < AgentManagedAwgJournalPhase::StopRequested)
            return WindowsManagedAwgStoreError::Conflict;
        next.revision = expected.revision + 1U;
        return writeLocked(std::move(next));
    } catch (const std::system_error& error) { (void)phaseFailure(5013U, nativePhaseStatus(error.code())); return WindowsManagedAwgStoreError::StorageFailure; }
    catch (...) { (void)phaseFailure(5013U); return WindowsManagedAwgStoreError::StorageFailure; }
}
WindowsManagedAwgPhaseLoad WindowsManagedAwgPhaseStore::readOnlySnapshot(const std::filesystem::path& identity) noexcept
{
    try {
        const auto root = identity / L"managed-awg-v1";
        if (admitNativeRoot(identity) == WindowsManagedAwgNativeRootAdmission::Refused)
            return {.error = WindowsManagedAwgStoreError::InvalidRecord};
        WindowsProtectionStateFileIo io(root);
        return decodePair(io.readOnlySnapshotProtected(File::Record, MaximumAgentManagedAwgJournalBytes),
            io.readOnlySnapshotProtected(File::Floor, 1024U));
    } catch (...) { return {.error = WindowsManagedAwgStoreError::InvalidRecord}; }
}
} // namespace devour::agent
#endif
