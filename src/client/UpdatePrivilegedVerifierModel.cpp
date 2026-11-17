#include "client/UpdatePrivilegedVerifierModel.h"

#include <utility>

namespace devour::client {
namespace {
[[nodiscard]] bool safeState(const UpdateMachineStateSnapshot& state) noexcept
{ return state.cleanOpen && !state.strictActive && !state.pauseActive && !state.cleanupDebt && !state.awgMappedProcess; }
} // namespace

UpdatePrivilegedVerifierModel::UpdatePrivilegedVerifierModel(UpdateAuthorizationStore& store, UpdateVerifierEffects effects)
    : store_(store), effects_(std::move(effects))
{
}

UpdateVerifierResult UpdatePrivilegedVerifierModel::verifyAndLaunch(const std::string_view operationId)
{
    if (!isValidUpdateOperationId(operationId)) return {.error = UpdateVerifierError::InvalidOperationId};
    if (!effects_.loadPending || !effects_.machineState || !effects_.stageHeldSource || !effects_.reverifyRelease ||
        !effects_.readMsiIdentity || !effects_.launchFixedMsiexec) return {.error = UpdateVerifierError::ReverifyFailed};
    const auto pending = effects_.loadPending(operationId);
    if (!pending || pending->operationId != operationId) return {.error = UpdateVerifierError::PendingNotFound};
    if (pending->manifest.version != pending->manifest.artifact.productVersion) return {.error = UpdateVerifierError::MsiIdentityMismatch};
    const auto existing = store_.load();
    if (!existing.loaded() || existing.record.operationId != operationId) return {.error = UpdateVerifierError::AuthorizationFailed};
    if (existing.record.pendingPhase == UpdateAuthorizationPhase::Installing) return {.error = UpdateVerifierError::AuthorizationFailed};
    if (existing.record.pendingPhase != UpdateAuthorizationPhase::PendingPrepared && existing.record.pendingPhase != UpdateAuthorizationPhase::FailedRecoverable &&
        existing.record.pendingPhase != UpdateAuthorizationPhase::FloorReserved) return {.error = UpdateVerifierError::AuthorizationFailed};
    if (existing.record.pendingSeq != pending->manifest.releaseSeq ||
        existing.record.pendingDigest != pending->manifest.canonicalUnsignedSha256 ||
        existing.record.previousVersion != pending->previousVersion || existing.record.channel != pending->manifest.channel ||
        existing.record.pendingManifestBytes != pending->signedManifestBytes ||
        existing.record.artifactSourcePath != pending->artifactSourcePath ||
        existing.record.artifactDigest != pending->artifactDigest ||
        existing.record.callerPrincipalDigest != pending->callerPrincipalDigest ||
        existing.record.callerLogonDigest != pending->callerLogonDigest) return {.error = UpdateVerifierError::AuthorizationFailed};
    const auto refuseAdmission=[&](UpdateVerifierError error) {
        // Only exact reserved operations can be demoted, after positive idle
        // proof. Keep FailedRecoverable throughout admission/reverification.
        if (existing.record.pendingPhase == UpdateAuthorizationPhase::FloorReserved &&
            effects_.installerRunningOrUnknown && !effects_.installerRunningOrUnknown() &&
            store_.markLaunchFailed(operationId,true,true)!=UpdateAuthorizationStoreError::None)
            return UpdateVerifierResult{.error=UpdateVerifierError::AuthorizationFailed};
        return UpdateVerifierResult{.error=error};
    };
    if (!safeState(effects_.machineState())) return refuseAdmission(UpdateVerifierError::UnsafeMachineState);
    const auto staged = effects_.stageHeldSource(*pending);
    if (!staged || staged->size != pending->manifest.artifact.size || staged->sha256 != pending->manifest.artifact.sha256) return refuseAdmission(UpdateVerifierError::StageFailed);
    if (!effects_.reverifyRelease(*pending, *staged)) return refuseAdmission(UpdateVerifierError::ReverifyFailed);
    if (!isSafeProtectedUpdateMsiPath(staged->protectedPath)) return refuseAdmission(UpdateVerifierError::StageFailed);
    const auto msi = effects_.readMsiIdentity(*staged);
    if (!msi || msi->productCode != pending->manifest.artifact.productCode || msi->upgradeCode != pending->manifest.artifact.upgradeCode ||
        msi->productVersion != pending->manifest.artifact.productVersion || msi->arch != UpdateReleaseArch) return refuseAdmission(UpdateVerifierError::MsiIdentityMismatch);
    if (!safeState(effects_.machineState())) return refuseAdmission(UpdateVerifierError::UnsafeMachineState);
    // A corrupt retained stage can be replaced by a fresh random protected
    // filename only after exact re-verification and positive idle proof.
    // Keep the floor; clear the stale stage binding through the retry codec.
    if (existing.record.pendingPhase==UpdateAuthorizationPhase::FloorReserved &&
        !existing.record.protectedStagedFilename.empty() && existing.record.protectedStagedFilename!=staged->protectedPath) {
        if (!effects_.installerRunningOrUnknown || effects_.installerRunningOrUnknown() ||
            store_.markLaunchFailed(operationId,true,true)!=UpdateAuthorizationStoreError::None ||
            store_.resumeFailed(operationId,true)!=UpdateAuthorizationStoreError::None)
            return {.error=UpdateVerifierError::AuthorizationFailed};
    }
    if (existing.record.pendingPhase==UpdateAuthorizationPhase::FailedRecoverable &&
        (!effects_.installerRunningOrUnknown || effects_.installerRunningOrUnknown() ||
         store_.resumeFailed(operationId,true)!=UpdateAuthorizationStoreError::None)) return {.error=UpdateVerifierError::AuthorizationFailed};
    const UpdateAuthorizationReserveRequest request{.releaseSeq = pending->manifest.releaseSeq,
        .manifestDigest = pending->manifest.canonicalUnsignedSha256, .operationId = pending->operationId,
        .previousVersion = pending->previousVersion, .channel = pending->manifest.channel,
        .manifestBytes = pending->signedManifestBytes, .artifactSourcePath = pending->artifactSourcePath,
        .protectedStagedFilename = staged->protectedPath, .artifactDigest = pending->artifactDigest,
        .callerPrincipalDigest = pending->callerPrincipalDigest,
        .callerLogonDigest = pending->callerLogonDigest};
    const auto reserved = store_.reserve(request);
    if (!reserved.reserved()) return {.error = UpdateVerifierError::AuthorizationFailed};
    const auto refuseBeforeLaunch=[&](UpdateVerifierError error){
        // A late unsafe snapshot can coincide with another Installer
        // transaction. Unknown/active is not authority to release the latch.
        if(effects_.installerRunningOrUnknown && !effects_.installerRunningOrUnknown() &&
            store_.markLaunchFailed(operationId,true,true)!=UpdateAuthorizationStoreError::None)
            return UpdateVerifierResult{.error=UpdateVerifierError::AuthorizationFailed};
        return UpdateVerifierResult{.error=error};
    };
    if (!safeState(effects_.machineState())) return refuseBeforeLaunch(UpdateVerifierError::UnsafeMachineState);
    const auto fixedArgs = fixedMsiexecArgumentForUpdate(staged->protectedPath);
    if (!fixedArgs) return refuseBeforeLaunch(UpdateVerifierError::StageFailed);
    bool authorized=false;
    const auto authorize=[&](std::uint64_t pid,std::uint64_t creation){
        if(authorized || !safeState(effects_.machineState()))return false;
        authorized=store_.markInstalling(operationId,pid,creation)==UpdateAuthorizationStoreError::None;
        return authorized;
    };
    if (!effects_.launchFixedMsiexec(*fixedArgs,authorize)) {
        const bool absent=effects_.installerRunningOrUnknown && !effects_.installerRunningOrUnknown();
        if(absent && (!effects_.installerWasResumed || !effects_.installerWasResumed()) && store_.markLaunchFailed(operationId,true,effects_.installerWasResumed && !effects_.installerWasResumed())!=UpdateAuthorizationStoreError::None)
            return {.error=UpdateVerifierError::AuthorizationFailed};
        return {.error = UpdateVerifierError::LaunchFailed};
    }
    if(!authorized)return {.error=UpdateVerifierError::AuthorizationFailed};
    return {.error = UpdateVerifierError::None, .launched = true};
}

bool isSafeProtectedUpdateMsiPath(const std::string_view protectedMsiPath) noexcept
{
    if (protectedMsiPath.size() < 8U || protectedMsiPath.size() > 260U) return false;
    if (!((protectedMsiPath[0] >= 'A' && protectedMsiPath[0] <= 'Z') || (protectedMsiPath[0] >= 'a' && protectedMsiPath[0] <= 'z')) ||
        protectedMsiPath[1] != ':' || protectedMsiPath[2] != '\\') return false;
    if (protectedMsiPath.starts_with("\\\\") || !protectedMsiPath.ends_with(".msi")) return false;
    for (std::size_t i = 0; i < protectedMsiPath.size(); ++i) {
        const unsigned char ch = static_cast<unsigned char>(protectedMsiPath[i]);
        if (ch < 0x20U || ch == '"' || ch == '\n' || ch == '\r') return false;
        if (ch == ':' && i != 1U) return false;
    }
    return true;
}

std::optional<std::string> fixedMsiexecArgumentForUpdate(const std::string_view protectedMsiPath)
{
    if (!isSafeProtectedUpdateMsiPath(protectedMsiPath)) return std::nullopt;
    std::string argument("/i ");
    argument.push_back('"');
    argument.append(protectedMsiPath);
    argument.append("\" /passive /norestart");
    return argument;
}

} // namespace devour::client
