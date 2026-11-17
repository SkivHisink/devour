#pragma once

#include "client/UpdateAuthorizationStore.h"
#include "client/UpdateReleaseManifest.h"

#include <array>
#include <cstdint>
#include <functional>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace devour::client {

enum class UpdateVerifierError {
    None,
    InvalidOperationId,
    PendingNotFound,
    ReverifyFailed,
    UnsafeMachineState,
    StageFailed,
    MsiIdentityMismatch,
    AuthorizationFailed,
    LaunchFailed,
    InstalledTupleMismatch,
};

struct UpdateMachineStateSnapshot {
    bool cleanOpen{false};
    bool strictActive{false};
    bool pauseActive{false};
    bool cleanupDebt{false};
    bool awgMappedProcess{false};
};

struct UpdatePendingOperation {
    std::string operationId;
    UpdateReleaseManifest manifest;
    std::string previousVersion;
    std::vector<std::uint8_t> signedManifestBytes;
    std::string artifactSourcePath;
    std::array<std::uint8_t, 32U> artifactDigest{};
    std::array<std::uint8_t, 32U> callerPrincipalDigest{};
    std::array<std::uint8_t, 32U> callerLogonDigest{};
};

struct UpdateStagedArtifact {
    std::string protectedPath;
    std::uint64_t size{0U};
    std::string sha256;
};

struct UpdateMsiIdentity {
    std::string productCode;
    std::string upgradeCode;
    std::string productVersion;
    std::string arch{"x64"};
};

struct UpdateVerifierEffects {
    std::function<std::optional<UpdatePendingOperation>(std::string_view operationId)> loadPending;
    std::function<UpdateMachineStateSnapshot()> machineState;
    std::function<std::optional<UpdateStagedArtifact>(const UpdatePendingOperation&)> stageHeldSource;
    std::function<bool(const UpdatePendingOperation&, const UpdateStagedArtifact&)> reverifyRelease;
    std::function<std::optional<UpdateMsiIdentity>(const UpdateStagedArtifact&)> readMsiIdentity;
    // Native launcher creates a suspended child in a kill-on-close job, then
    // invokes authorize immediately before resume. A prelaunch crash therefore
    // cannot leave a running installer under FloorReserved.
    std::function<bool(const std::string&, const std::function<bool(std::uint64_t,std::uint64_t)>& authorize)> launchFixedMsiexec;
    std::function<bool()> installerRunningOrUnknown;
    std::function<bool()> installerWasResumed;

};

struct UpdateVerifierResult {
    UpdateVerifierError error{UpdateVerifierError::None};
    bool launched{false};
    [[nodiscard]] bool succeeded() const noexcept { return error == UpdateVerifierError::None && launched; }
};

class UpdatePrivilegedVerifierModel final {
public:
    UpdatePrivilegedVerifierModel(UpdateAuthorizationStore& store, UpdateVerifierEffects effects);
    [[nodiscard]] UpdateVerifierResult verifyAndLaunch(std::string_view operationId);
private:
    UpdateAuthorizationStore& store_;
    UpdateVerifierEffects effects_;
};

[[nodiscard]] bool isSafeProtectedUpdateMsiPath(std::string_view protectedMsiPath) noexcept;
[[nodiscard]] std::optional<std::string> fixedMsiexecArgumentForUpdate(std::string_view protectedMsiPath);

} // namespace devour::client
