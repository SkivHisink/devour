#pragma once

#include "client/DiagnosticsContract.h"
#include "profile/SecretBytes.h"

#include <chrono>
#include <cstddef>
#include <filesystem>
#include <functional>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace devour::app {

struct DiagnosticsPendingScope {
    std::string accountScope; // Empty is the original slot, never substituted.
    std::string audience; // Protected credential identity; worker-only.
    [[nodiscard]] bool operator==(const DiagnosticsPendingScope&) const = default;
};
enum class DiagnosticsPendingStoreError { None, NotFound, Unavailable, Busy, InvalidRecord, ScopeMismatch, PendingConflict, StorageFailure };
struct StoredDiagnosticsReceipt {
    client::DiagnosticsTicket ticket;
    std::chrono::system_clock::time_point acceptedAt;
};
struct DiagnosticsSavedOperation {
    client::PreparedDiagnosticsRequest request;
    std::string operationId;
    std::uint64_t consentRevision{0};
    std::chrono::system_clock::time_point createdAt;
    std::optional<StoredDiagnosticsReceipt> acceptedReceipt;
};
struct DiagnosticsPendingLoad {
    std::optional<DiagnosticsSavedOperation> operation;
    DiagnosticsPendingStoreError error{DiagnosticsPendingStoreError::None};
    [[nodiscard]] bool loaded() const noexcept { return operation.has_value() && error==DiagnosticsPendingStoreError::None; }
};
class IDiagnosticsPendingStore {
public:
    virtual ~IDiagnosticsPendingStore()=default;
    [[nodiscard]] virtual DiagnosticsPendingLoad load(const DiagnosticsPendingScope&)=0;
    // Atomic before every POST. An unresolved different request cannot replace
    // existing state; exact retry can record a new explicit consent revision.
    [[nodiscard]] virtual DiagnosticsPendingStoreError savePending(const DiagnosticsPendingScope&,const DiagnosticsSavedOperation&)=0;
    [[nodiscard]] virtual DiagnosticsPendingStoreError commitAccepted(const DiagnosticsPendingScope&,
        std::string_view operationId,const client::PreparedDiagnosticsRequest&,
        const client::DiagnosticsTicket&,std::chrono::system_clock::time_point acceptedAt)=0;
    [[nodiscard]] virtual DiagnosticsPendingStoreError discard(const DiagnosticsPendingScope&,std::string_view operationId)=0;
};

struct DiagnosticsProtectedRead {
    std::vector<std::uint8_t> bytes;
    DiagnosticsPendingStoreError error{DiagnosticsPendingStoreError::None};
};
class IDiagnosticsPendingStorage {
public:
    virtual ~IDiagnosticsPendingStorage()=default;
    [[nodiscard]] virtual DiagnosticsPendingStoreError lock()=0;
    virtual void unlock() noexcept=0;
    [[nodiscard]] virtual DiagnosticsProtectedRead read(std::size_t maximumBytes)=0;
    [[nodiscard]] virtual bool storeAtomically(std::span<const std::uint8_t>)=0;
    [[nodiscard]] virtual bool remove()=0;
};
class IDiagnosticsPendingProtector {
public:
    virtual ~IDiagnosticsPendingProtector()=default;
    [[nodiscard]] virtual std::optional<profile::SecretBytes> protect(
        std::span<const std::uint8_t> plaintext,std::string_view scopeBinding)=0;
    [[nodiscard]] virtual std::optional<profile::SecretBytes> unprotect(
        std::span<const std::uint8_t> protectedBytes,std::string_view scopeBinding)=0;
};
// Shared storage/protection primitives only. Device mutations use a distinct
// fixed filename, entropy namespace and typed codec; diagnostic records stay
// unchanged. Unsupported platforms return no protector and fail closed.
[[nodiscard]] std::shared_ptr<IDiagnosticsPendingStorage> makeDeviceMutationStorage(const std::filesystem::path&,
    std::function<bool(const std::function<void()>&)> storageMutationAdmission = {});
[[nodiscard]] std::shared_ptr<IDiagnosticsPendingProtector> makeCurrentUserRecordProtector();
struct DiagnosticsPendingStoreOptions {
    std::filesystem::path rootDirectory;
    std::shared_ptr<IDiagnosticsPendingStorage> storage;
    std::shared_ptr<IDiagnosticsPendingProtector> protector;
    std::size_t maximumProtectedBytes{64U*1024U};
    std::function<bool(const std::function<void()>&)> storageMutationAdmission;
};
// Default Windows protection is current-user DPAPI + per-account/audience
// entropy; unsupported platforms deny until an authenticated protector exists.
// Tests must inject storage/protection; they never invoke native DPAPI.
class DiagnosticsPendingStore final:public IDiagnosticsPendingStore {
public:
    explicit DiagnosticsPendingStore(DiagnosticsPendingStoreOptions);
    ~DiagnosticsPendingStore() override;
    [[nodiscard]] DiagnosticsPendingLoad load(const DiagnosticsPendingScope&) override;
    [[nodiscard]] DiagnosticsPendingStoreError savePending(const DiagnosticsPendingScope&,const DiagnosticsSavedOperation&) override;
    [[nodiscard]] DiagnosticsPendingStoreError commitAccepted(const DiagnosticsPendingScope&,std::string_view,
        const client::PreparedDiagnosticsRequest&,const client::DiagnosticsTicket&,std::chrono::system_clock::time_point) override;
    [[nodiscard]] DiagnosticsPendingStoreError discard(const DiagnosticsPendingScope&,std::string_view) override;
private:
    class Impl;
    std::unique_ptr<Impl> impl_;
};
} // namespace devour::app
