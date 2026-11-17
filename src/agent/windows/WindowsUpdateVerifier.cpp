#include "agent/windows/WindowsUpdateVerifier.h"
#include "../../../packaging/windows/WindowsMinimumBuild.h"
#include "agent/windows/WindowsAgentManagedAwgRuntime.h"
#include "agent/windows/WindowsClientUserScopeRouter.h"
#include "agent/windows/WindowsUpdateAuthorizationBackend.h"
#include "agent/windows/WindowsUpdateArtifactStage.h"
#include "agent/windows/WindowsProtectionStateStore.h"
#include "agent/windows/WindowsWireGuardSessionJournal.h"
#include "agent/windows/WindowsWireGuardStandbyJournal.h"
#include "agent/windows/WindowsWireGuardNetworkJournal.h"
#include "agent/windows/WindowsWireGuardWfpLeakGuard.h"
#include "client/UpdateProductionTrustConfiguration.h"
#include "client/UpdateReleaseTrust.h"
#include <algorithm>
#include <chrono>
#ifdef _WIN32
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#endif
namespace devour::agent {
#ifdef _WIN32
namespace {
class UpdateClock final : public profile::IWallClock {
public: std::chrono::system_clock::time_point now() const override {return std::chrono::system_clock::now();}
};
std::optional<std::filesystem::path> protectedIdentityDirectory() {
    wchar_t value[1025]{}; DWORD size=sizeof(value);
    if(RegGetValueW(HKEY_LOCAL_MACHINE,L"SOFTWARE\\Devour\\VpnAgent",L"IdentityDirectory",RRF_RT_REG_SZ,
        nullptr,value,&size)!=ERROR_SUCCESS || size<sizeof(wchar_t)*4 || size>sizeof(value)) return std::nullopt;
    const std::filesystem::path path(value);
    return isSafeWindowsUpdateLocalPath(path) ? std::optional{path} : std::nullopt;
}
bool serviceStopped(const wchar_t* name) {
    SC_HANDLE manager=OpenSCManagerW(nullptr,nullptr,SC_MANAGER_CONNECT);
    if(!manager)return false;
    SC_HANDLE service=OpenServiceW(manager,name,SERVICE_QUERY_STATUS);
    if(!service){const auto e=GetLastError();CloseServiceHandle(manager);return e==ERROR_SERVICE_DOES_NOT_EXIST;}
    SERVICE_STATUS_PROCESS state{};DWORD bytes=0;
    const bool ok=QueryServiceStatusEx(service,SC_STATUS_PROCESS_INFO,reinterpret_cast<LPBYTE>(&state),sizeof(state),&bytes)!=FALSE &&
        state.dwCurrentState==SERVICE_STOPPED && state.dwProcessId==0;
    CloseServiceHandle(service);CloseServiceHandle(manager);return ok;
}
class ReadOnlyProtectionSnapshotIo final : public IWindowsProtectionStateFileIo {
public:
    explicit ReadOnlyProtectionSnapshotIo(std::filesystem::path path):io_(std::move(path)){}
    WindowsProtectionStateFileIoError lock()override{return WindowsProtectionStateFileIoError::None;}
    WindowsProtectionStateFileRead readProtected(WindowsProtectionStateFile f,std::size_t cap)override{return io_.readOnlySnapshotProtected(f,cap);}
    WindowsProtectionStateFileIoError writeAtomicProtected(WindowsProtectionStateFile,std::span<const std::uint8_t>)override{return WindowsProtectionStateFileIoError::LockFailure;}
private:WindowsProtectionStateFileIo io_;
};
bool stopCleanAgentService() {
    SC_HANDLE manager=OpenSCManagerW(nullptr,nullptr,SC_MANAGER_CONNECT);if(!manager)return false;
    SC_HANDLE service=OpenServiceW(manager,L"DevourVpnAgent",SERVICE_STOP|SERVICE_QUERY_STATUS);
    if(!service){CloseServiceHandle(manager);return false;}
    SERVICE_STATUS status{};
    const bool requested=ControlService(service,SERVICE_CONTROL_STOP,&status)!=FALSE || GetLastError()==ERROR_SERVICE_NOT_ACTIVE;
    CloseServiceHandle(service);CloseServiceHandle(manager);
    if(!requested)return false;
    const auto deadline=std::chrono::steady_clock::now()+std::chrono::seconds(30);
    while(std::chrono::steady_clock::now()<deadline){if(serviceStopped(L"DevourVpnAgent"))return true;Sleep(100);}
    return false;
}
client::UpdateMachineStateSnapshot machineState(const std::filesystem::path& identity,bool requireStopped) {
    client::UpdateMachineStateSnapshot result;
    result.cleanupDebt=true;
    if(!WindowsClientUserScopeRouter::allScopesSaneReadOnly(identity))return result;
    if((requireStopped && !serviceStopped(L"DevourVpnAgent")) ||
        !serviceStopped(WindowsAmneziaWireGuardServiceName.data()) ||
        !serviceStopped(WindowsAmneziaWireGuardReserveServiceName.data())) return result;
    ReadOnlyProtectionSnapshotIo io(identity); WindowsProtectionStateStore protection(io);
    const auto state=protection.load();
    if(!state.loaded()) return result;
    const auto& p=*state.record;
    result.strictActive=p.mode==protection::ProtectionMode::Strict;
    result.pauseActive=p.pause.has_value();
    if(result.strictActive || result.pauseActive || p.phase!=protection::ProtectionPhase::IdleOpen ||
        p.pendingStage || p.pendingTransition || p.stageReceiptCount || p.legacyUnmanagedSession) return result;
    WindowsWireGuardSessionJournal journal(identity); const auto session=journal.load();
    if(!session.loaded() || session.record->state!=LocalAgentConnectionState::Disconnected ||
        (session.record->phase!=WindowsWireGuardSessionJournalPhase::Acknowledged &&
         session.record->phase!=WindowsWireGuardSessionJournalPhase::Recovered)) return result;
    for (const auto& directory : {identity, identity/L"awg-reserve",
            identity/L"hysteria-network", identity/L"hysteria-reserve-network",
            identity/L"xray-network", identity/L"xray-reserve-network",
            identity/L"openvpn-network", identity/L"openvpn-lan-network"}) {
        WindowsWireGuardNetworkJournal network(directory);
        const auto net = network.load();
        if (!net.loaded() || !net.records.empty()) return result;
    }
    WindowsWireGuardStandbyJournal standby(identity);const auto reserve=standby.load();
    if(reserve.error!=WindowsWireGuardStandbyJournalError::NotFound &&
        (!reserve.loaded() || reserve.record->active || reserve.record->reserve || reserve.record->protectedTerminal || reserve.record->oldActiveRetained)) return result;
    // RAWG0005 phase debt blocks installation even with AWG disabled. An
    // encrypted runtime record still means a potentially mapped helper.
    for (const auto& directory : {identity, identity/L"awg-reserve"}) {
        if(!windowsManagedAwgDebtClean(directory))return result;
        const DWORD awg=GetFileAttributesW((directory/L"amnezia-wireguard-runtime.dpapi").c_str());
        if(awg!=INVALID_FILE_ATTRIBUTES){result.awgMappedProcess=true;return result;}
        const DWORD awgError=GetLastError();
        if(awgError!=ERROR_FILE_NOT_FOUND && awgError!=ERROR_PATH_NOT_FOUND)return result;
    }
    WindowsSystemWfpNativeApi wfp;
    if(wfp.observeProtectionPolicy()!=WindowsWfpProtectionObservation::Absent)return result;
    result.cleanOpen=true;result.cleanupDebt=false;return result;
}
std::filesystem::path utf8Path(std::string_view text) {
    if(text.empty() || text.size()>1024)return {};
    const int count=MultiByteToWideChar(CP_UTF8,MB_ERR_INVALID_CHARS,text.data(),static_cast<int>(text.size()),nullptr,0);
    if(count<=0)return {};
    std::wstring value(static_cast<std::size_t>(count),L'\0');
    if(MultiByteToWideChar(CP_UTF8,MB_ERR_INVALID_CHARS,text.data(),static_cast<int>(text.size()),value.data(),count)!=count)return {};
    return std::filesystem::path(value);
}
}
#endif

#ifdef _WIN32
static bool recordedInstallerAbsent(const client::UpdateAuthorizationRecord& record) {
    if(!record.installerProcessId || !record.installerCreationFileTime)return record.pendingPhase!=client::UpdateAuthorizationPhase::Installing;
    HANDLE process=OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION|SYNCHRONIZE,FALSE,static_cast<DWORD>(record.installerProcessId));
    if(!process)return GetLastError()==ERROR_INVALID_PARAMETER;
    FILETIME creation{},exit{},kernel{},user{};ULARGE_INTEGER id{};
    const bool observed=GetProcessTimes(process,&creation,&exit,&kernel,&user)!=FALSE;
    id.LowPart=creation.dwLowDateTime;id.HighPart=creation.dwHighDateTime;
    const bool absent=observed && (id.QuadPart!=record.installerCreationFileTime || WaitForSingleObject(process,0)==WAIT_OBJECT_0);
    CloseHandle(process);return absent;
}
class ReservedRefusalGuard {
public:
    ReservedRefusalGuard(client::UpdateAuthorizationStore& store, std::string_view operation)
        : store_(store), operation_(operation) {}
    ~ReservedRefusalGuard() {
        try {
            const auto state = store_.load();
            if (state.loaded() && state.record.operationId == operation_ &&
                state.record.pendingPhase == client::UpdateAuthorizationPhase::FloorReserved &&
                recordedInstallerAbsent(state.record) && windowsInstallerExecutionIdle())
                (void)store_.markLaunchFailed(operation_, true, true);
        } catch (...) {} // storage/idle uncertainty retains the floor and latch
    }
private:
    client::UpdateAuthorizationStore& store_;
    std::string operation_;
};
#endif
int runWindowsUpdateVerifier(std::string_view operation) noexcept {
    try {
#ifdef _WIN32
        if (!installer::windowsBuildSupported(installer::currentWindowsBuild())) return ERROR_OLD_WIN_VERSION;
#endif
        if(!client::isValidUpdateOperationId(operation))return 2;
        const auto keys=client::compiledUpdateReleaseKeys();
        if(keys.empty())return 3;
#ifdef _WIN32
        const auto identity=protectedIdentityDirectory();if(!identity)return 4;
        WindowsUpdateAuthorizationBackend backend(*identity,true);client::UpdateAuthorizationStore store(backend);
        const auto loaded=store.load();if(!loaded.loaded())return 5;
        auto record=loaded.record;
        if(record.operationId!=operation)return 6;
        ReservedRefusalGuard refusalGuard(store, operation);
        if(record.pendingPhase==client::UpdateAuthorizationPhase::Installing || record.pendingPhase==client::UpdateAuthorizationPhase::FailedIndeterminate ||
            (record.pendingPhase==client::UpdateAuthorizationPhase::FailedRecoverable && record.installerProcessId)){
            const bool legacy = !record.installerProcessId &&
                (record.pendingPhase==client::UpdateAuthorizationPhase::Installing || record.pendingPhase==client::UpdateAuthorizationPhase::FailedIndeterminate);
            if((!legacy && !recordedInstallerAbsent(record)) || !windowsInstallerExecutionIdle())return 6;
            // Never invent a PID or permit blind replay. Preserve the exact
            // sealed operation/floor while allowing installed tuple proof.
            if(legacy && store.markLegacyIndeterminate(operation,true)!=client::UpdateAuthorizationStoreError::None)return 6;
            const std::string raw(record.pendingManifestBytes.begin(),record.pendingManifestBytes.end());
            const auto parsed=client::parseUpdateReleaseManifest(raw);
            if(!parsed.parsed() || parsed.manifest->canonicalUnsignedSha256!=record.pendingDigest)return 6;
            client::UpdateReleaseTrustPolicy recoveryPolicy;
            recoveryPolicy.expectedChannel=record.channel;recoveryPolicy.installedVersion=record.previousVersion;
            recoveryPolicy.currentAuthorizedFloor=record.authorizedFloor-1U;
            recoveryPolicy.rolloutDeviceId=record.machineRolloutId;recoveryPolicy.policyRolloutAllowed=true;
            recoveryPolicy.trustedUpdateKeys=keys;recoveryPolicy.lastTrustedUnixSeconds=record.lastTrustedUnixSeconds;
            UpdateClock recoveryClock;client::UpdateReleaseTrustService recoveryTrust(recoveryPolicy,recoveryClock);
            const auto accepted=recoveryTrust.accept(raw);
            WindowsUpdateArtifactStage recoveredStage;
            const client::UpdateStagedArtifact artifact{record.protectedStagedFilename,parsed.manifest->artifact.size,parsed.manifest->artifact.sha256};
            const client::UpdatePendingOperation pending{.operationId=record.operationId,.manifest=*parsed.manifest};
            if(accepted.accepted() && recoveredStage.adoptProtectedStage(artifact)){
                auto proof=recoveredStage.installedProof(artifact,pending);
                const auto history=backend.readInstallHistory();
                if(proof)proof->receiptMatches=history.loaded() && history.bytes==std::vector<std::uint8_t>{'R','B','U','H','I','S','T','1'};
                if(proof && store.complete(*proof)==client::UpdateAuthorizationStoreError::None)return 0;
            }
            // Unknown/partial tuple needs explicit controller recovery; normal
            // clean VPN operations are no longer trapped by Installing.
            if(!legacy)(void)store.markLaunchFailed(operation,true);
            return 6;
        }
        if(record.pendingPhase==client::UpdateAuthorizationPhase::FailedRecoverable){
            if(!recordedInstallerAbsent(record) || !windowsInstallerExecutionIdle())return 6;
        }
        if(!verifyWindowsUserUpdatePolicy(*identity,operation,record.callerPrincipalDigest,record.callerLogonDigest))return 5;
        if(record.operationId!=operation || record.pendingManifestBytes.empty() ||
            record.previousVersion!=client::compiledUpdateInstalledVersion() ||
            (record.pendingPhase!=client::UpdateAuthorizationPhase::PendingPrepared &&
             record.pendingPhase!=client::UpdateAuthorizationPhase::FloorReserved &&
             record.pendingPhase!=client::UpdateAuthorizationPhase::FailedRecoverable))return 6;
        UpdateClock clock;
        const auto now=std::chrono::duration_cast<std::chrono::seconds>(clock.now().time_since_epoch()).count();
        if(now<0 || static_cast<std::uint64_t>(now)<record.lastTrustedUnixSeconds)return 7;
        const std::string document(record.pendingManifestBytes.begin(),record.pendingManifestBytes.end());
        client::UpdateReleaseTrustPolicy policy;
        policy.expectedChannel=std::string(client::compiledUpdateReleaseChannel());
        policy.installedVersion=record.previousVersion;
        // Same already-reserved operation/digest is reverified, never a lower or
        // different release. The durable floor itself is never reduced.
        policy.currentAuthorizedFloor=(record.pendingPhase==client::UpdateAuthorizationPhase::FloorReserved || record.pendingPhase==client::UpdateAuthorizationPhase::FailedRecoverable) && record.authorizedFloor==record.pendingSeq
            ? record.authorizedFloor-1U : record.authorizedFloor;
        policy.policyRolloutAllowed=true; // policy can narrow at prepare; repeat signed cap is always enforced here.
        policy.rolloutDeviceId=record.machineRolloutId;policy.trustedUpdateKeys=keys;
        policy.lastTrustedUnixSeconds=record.lastTrustedUnixSeconds;
        client::UpdateReleaseTrustService trust(std::move(policy),clock);
        const auto accepted=trust.accept(document);
        if(!accepted.accepted() || accepted.manifest->canonicalUnsignedSha256!=record.pendingDigest ||
            accepted.manifest->releaseSeq!=record.pendingSeq)return 8;
        const auto release=*accepted.manifest;
        WindowsUpdateArtifactStage native;
        std::optional<client::UpdateStagedArtifact> stagedArtifact;
        bool serviceQuiesced=false;
        client::UpdateVerifierEffects effects;
        effects.loadPending=[&](std::string_view id)->std::optional<client::UpdatePendingOperation>{
            if(id!=record.operationId)return std::nullopt;
            return client::UpdatePendingOperation{record.operationId,release,record.previousVersion,
                record.pendingManifestBytes,record.artifactSourcePath,record.artifactDigest,
                record.callerPrincipalDigest,record.callerLogonDigest};
        };
        effects.machineState=[&]{return machineState(*identity,serviceQuiesced);};
        effects.stageHeldSource=[&](const client::UpdatePendingOperation& pending){
            if((record.pendingPhase==client::UpdateAuthorizationPhase::FloorReserved || record.pendingPhase==client::UpdateAuthorizationPhase::FailedRecoverable) && !record.protectedStagedFilename.empty()){
                client::UpdateStagedArtifact retained{record.protectedStagedFilename,pending.manifest.artifact.size,pending.manifest.artifact.sha256};
                if(native.adoptProtectedStage(retained))stagedArtifact=std::move(retained);
            }
            if(!stagedArtifact)stagedArtifact=native.stage(utf8Path(pending.artifactSourcePath),backend.protectedDirectory(),pending.operationId,pending.manifest.artifact);
            return stagedArtifact;
        };
        effects.reverifyRelease=[&](const client::UpdatePendingOperation& pending,const client::UpdateStagedArtifact& staged){
            const auto again=trust.accept(std::string(pending.signedManifestBytes.begin(),pending.signedManifestBytes.end()));
            if(!again.accepted() || again.manifest->canonicalUnsignedSha256!=record.pendingDigest || !native.rehashMatches(staged))return false;
            const auto msi=native.readIdentity(staged);
            if(!msi || msi->productCode!=release.artifact.productCode || msi->upgradeCode!=release.artifact.upgradeCode ||
                msi->productVersion!=release.artifact.productVersion || msi->arch!="x64")return false;
            const auto clean=machineState(*identity,false);
            if(!clean.cleanOpen || clean.strictActive || clean.pauseActive || clean.cleanupDebt || clean.awgMappedProcess)return false;
            if(!serviceStopped(L"DevourVpnAgent") && !stopCleanAgentService())return false;
            serviceQuiesced=true;
            return store.recordTrustedClock(static_cast<std::uint64_t>(std::chrono::duration_cast<std::chrono::seconds>(clock.now().time_since_epoch()).count()))==client::UpdateAuthorizationStoreError::None;
        };
        effects.readMsiIdentity=[&](const client::UpdateStagedArtifact& staged){return native.readIdentity(staged);};
        effects.installerRunningOrUnknown=[&]{return native.installerRunningOrUnknown() || !windowsInstallerExecutionIdle();};
        effects.installerWasResumed=[&]{return native.installerWasResumed();};
        effects.launchFixedMsiexec=[&](const std::string& arguments,const std::function<bool(std::uint64_t,std::uint64_t)>& authorize){
            if(!verifyWindowsUserUpdatePolicy(*identity,operation,record.callerPrincipalDigest,record.callerLogonDigest))return false;
            if(!stagedArtifact)return false;
            const auto expected=client::fixedMsiexecArgumentForUpdate(stagedArtifact->protectedPath);
            return expected && *expected==arguments && native.install(*stagedArtifact,[&](std::uint64_t pid,std::uint64_t creation){
                if(!authorize(pid,creation))return false;
                backend.releaseForInstaller();return true;
            });
        };
        const auto finalPending=effects.loadPending(operation);
        if(!finalPending)return 9;
        client::UpdatePrivilegedVerifierModel model(store,std::move(effects));
        const auto result=model.verifyAndLaunch(operation);
        if(!result.succeeded() && (!native.installerWasResumed() || native.installerRunningOrUnknown() || !windowsInstallerExecutionIdle()))return 9;
        auto proof=native.installedProof(*stagedArtifact,*finalPending);
        const auto finalRecord=store.load();const auto history=backend.readInstallHistory();
        if(proof)proof->receiptMatches=finalRecord.loaded() && finalRecord.record.operationId==operation &&
            finalRecord.record.pendingDigest==record.pendingDigest && finalRecord.record.authorizedFloor==record.pendingSeq &&
            history.loaded() && history.bytes==std::vector<std::uint8_t>{'R','B','U','H','I','S','T','1'};
        if(!proof || store.complete(*proof)!=client::UpdateAuthorizationStoreError::None){
            if(native.installerWasResumed() && !native.installerRunningOrUnknown() && windowsInstallerExecutionIdle())
                (void)store.markLaunchFailed(operation,true);
            return 10;
        }
        return native.installerExitCode()==ERROR_SUCCESS_REBOOT_REQUIRED ? 11 : 0;
#else
        return 3;
#endif
    }catch(...){return 12;}
}
} // namespace devour::agent
