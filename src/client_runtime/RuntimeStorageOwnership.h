#pragma once

#include "client_runtime/RuntimeAdmission.h"

#include <filesystem>
#include <functional>
#include <memory>
#include <mutex>
#include <string>

namespace devour::client_runtime {

enum class RuntimeStorageFamily {
    Stage, Credential, Pending, Schedule, Floors, KeyPool, Room, Diagnostic,
    Account, Failover, RuntimeState
};
enum class RuntimeProfileState { LoadedUnlocked, Locked, Unloaded, Unavailable };
enum class RuntimeStorageEvidence { ContractOnly, NativeCurrentUser };
enum class RuntimeStorageError {
    None, OwnerRequired, OwnerLost, InvalidRoot, IdentityMismatch,
    ProfileLocked, ProfileUnloaded, ProfileUnavailable, MaintenanceFrozen, AccountUnavailable
};
struct RuntimeStorageIdentity {
    std::string sid;
    std::string processSid;
    std::uint64_t logonId{};
    std::uint32_t sessionId{};
    bool runtimeOwner{true};
    RuntimeProfileState profile{RuntimeProfileState::LoadedUnlocked};
    RuntimeStorageEvidence evidence{RuntimeStorageEvidence::ContractOnly};
    std::filesystem::path rootDirectory;
    std::shared_ptr<void> held;
};
using RuntimeStorageAdmission = std::function<bool(const std::function<void()>&)>;
struct RuntimeStorageOwnershipResult;

// A permanent A3 owner ticket, separate from A4 Start/cancel generations.
// Admission wraps short concrete storage operations, never API/native work.
class RuntimeStorageOwnership final : public std::enable_shared_from_this<RuntimeStorageOwnership> {
public:
    using ProfileProbe = std::function<RuntimeProfileState()>;
    [[nodiscard]] static RuntimeStorageOwnershipResult create(
        RuntimeMutationTicket, RuntimeStorageIdentity, ProfileProbe = {});
#ifdef _WIN32
    // Captures the process primary token and checks the loaded user hive and
    // existing canonical root. This is admission, not DPAPI restart evidence.
    [[nodiscard]] static RuntimeStorageOwnershipResult createForCurrentWindowsUser(
        RuntimeMutationTicket, const std::filesystem::path&);
#endif
    [[nodiscard]] bool runMutation(RuntimeStorageFamily, const std::function<void()>&);
    [[nodiscard]] RuntimeStorageAdmission admission(RuntimeStorageFamily);
    void freezeForMaintenance();
    [[nodiscard]] bool frozen() const;
    [[nodiscard]] RuntimeStorageError lastError() const;
    [[nodiscard]] const RuntimeStorageIdentity& identity() const noexcept { return identity_; }
    void protectionUnavailable();
private:
    RuntimeStorageOwnership(RuntimeMutationTicket, RuntimeStorageIdentity, ProfileProbe);
    RuntimeMutationTicket ticket_;
    RuntimeStorageIdentity identity_;
    ProfileProbe profileProbe_;
    mutable std::recursive_mutex mutex_;
    RuntimeStorageError lastError_{RuntimeStorageError::OwnerRequired};
    bool frozen_{};
};
struct RuntimeStorageOwnershipResult {
    RuntimeStorageError error{RuntimeStorageError::OwnerRequired};
    std::shared_ptr<RuntimeStorageOwnership> ownership;
};
[[nodiscard]] const char* runtimeStorageErrorCode(RuntimeStorageError) noexcept;

} // namespace devour::client_runtime
