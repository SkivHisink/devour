#pragma once
#include "client/UpdatePrivilegedVerifierModel.h"
#include <filesystem>
#include <memory>
#include <optional>

namespace devour::agent {
bool windowsInstallerExecutionIdle() noexcept;
// All methods with native effects are used only by the fixed elevated verifier;
// offline tests exercise UpdateVerifierEffects substitutes instead.
class WindowsUpdateArtifactStage final {
public:
    WindowsUpdateArtifactStage();
    ~WindowsUpdateArtifactStage();
    WindowsUpdateArtifactStage(const WindowsUpdateArtifactStage&) = delete;
    WindowsUpdateArtifactStage& operator=(const WindowsUpdateArtifactStage&) = delete;
    std::optional<client::UpdateStagedArtifact> stage(const std::filesystem::path& untrustedSource,
        const std::filesystem::path& protectedRoot, std::string_view operationId,
        const client::UpdateArtifactIdentity& expected);
    bool rehashMatches(const client::UpdateStagedArtifact&);
    std::optional<client::UpdateMsiIdentity> readIdentity(const client::UpdateStagedArtifact&);
    // Uses System32/msiexec.exe and fixed arguments only. Retains the protected
    // handle and the caller's authorization lock until installation exits.
    bool install(const client::UpdateStagedArtifact&, const std::function<bool(std::uint64_t,std::uint64_t)>& authorizeBeforeResume);
    bool installerRunningOrUnknown() const noexcept;
    bool installerWasResumed() const noexcept;
    bool adoptProtectedStage(const client::UpdateStagedArtifact&);
    std::optional<client::UpdateInstalledProof> installedProof(const client::UpdateStagedArtifact&,
        const client::UpdatePendingOperation&);
    unsigned long installerExitCode() const noexcept;
private:
    class Impl;
    std::unique_ptr<Impl> impl_;
};
bool isSafeWindowsUpdateLocalPath(const std::filesystem::path&) noexcept;
} // namespace devour::agent
