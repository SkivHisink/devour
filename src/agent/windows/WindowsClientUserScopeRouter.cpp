#include "agent/windows/WindowsClientUserScopeRouter.h"
#include "agent/windows/WindowsPrivateReceipt.h"
#ifdef _WIN32
#include "agent/windows/WindowsClientUsersPolicy.h"
#include "agent/windows/WindowsDpapiAgentEncryptionIdentityStore.h"
#include "agent/windows/WindowsStageProfileJournal.h"
#include "agent/windows/WindowsUpdateAuthorizationFileIo.h"
#include "agent/windows/WindowsProcessIdentity.h"
#include "agent/windows/WindowsProtectionStateStore.h"
#include "agent/WindowsUserReattachReceipt.h"
#include "agent/ProfileValidityProof.h"
#include "agent/CredentialEnvelope.h"
#include "agent/ProtocolConfiguration.h"
#include "client/UpdateDownloadPlan.h"
#include "profile/OpenSslCrypto.h"
#include "profile/StorageSupport.h"
#include <algorithm>
#include <fstream>
#include <set>
#include <stdexcept>
namespace devour::agent {
namespace {
class ReadOnlyUserProtectionIo final:public IWindowsProtectionStateFileIo {
public:
    explicit ReadOnlyUserProtectionIo(const std::filesystem::path& root):io_(root){}
    WindowsProtectionStateFileIoError lock()override{return WindowsProtectionStateFileIoError::None;}
    WindowsProtectionStateFileRead readProtected(WindowsProtectionStateFile file,std::size_t limit)override{return io_.readOnlySnapshotProtected(file,limit);}
    WindowsProtectionStateFileIoError writeAtomicProtected(WindowsProtectionStateFile,std::span<const std::uint8_t>)override{return WindowsProtectionStateFileIoError::LockFailure;}
private:WindowsProtectionStateFileIo io_;
};
class ReadOnlyUserReattachIo final:public IWindowsUpdateAuthorizationFileIo {
public:
    explicit ReadOnlyUserReattachIo(const std::filesystem::path& root):io_(root){}
    WindowsUpdateAuthorizationFileIoError lock()override{return WindowsUpdateAuthorizationFileIoError::None;}
    WindowsUpdateAuthorizationFileRead readProtected(WindowsUpdateAuthorizationFile file,std::size_t limit)override{return io_.readOnlySnapshotProtected(file,limit);}
    WindowsUpdateAuthorizationFileIoError writeAtomicProtected(WindowsUpdateAuthorizationFile,std::span<const std::uint8_t>)override{return WindowsUpdateAuthorizationFileIoError::LockFailure;}
private:WindowsUpdateAuthorizationFileIo io_;
};
bool readOnlyReattachSane(const std::filesystem::path& root)
{
    const auto path=root/L"user-reattach-v1";
    if(!std::filesystem::exists(path))return true;
    if(!windowsSystemPrivateOrInheritedPath(path,true))return false;
    ReadOnlyUserProtectionIo mainIo(root);WindowsProtectionStateStore main(mainIo);
    const auto state=main.load();if(!state.loaded())return false;
    ReadOnlyUserReattachIo receiptIo(path);WindowsUserReattachReceiptStore receipt(receiptIo);
    const auto result=receipt.recover(*state.record);
    // Pending, missing-after-namespace-creation, conflicting and corrupt
    // authority need current service recovery, never an old-reader downgrade.
    return result.ok() && result.action==WindowsUserReattachRecoveryAction::CompletedHistory;
}
bool migrationReceipt(const std::filesystem::path& path,const std::string& expected)
{
    return inspectWindowsPrivateReceipt(path,expected)==WindowsPrivateReceiptObservation::Protected;
}
std::string hex(const std::array<std::uint8_t,32U>& digest)
{
    constexpr char digits[]="0123456789abcdef";std::string result;
    for(auto b:digest){result+=digits[b>>4U];result+=digits[b&15U];}return result;
}
std::optional<std::array<std::uint8_t,32U>> encryptedIdentityHash(const std::filesystem::path& path)
{
    if(!windowsSystemPrivateOrInheritedPath(path,false))return {};
    const auto text=fileSha256(path);if(!text || text->size()!=64U)return {};
    const auto nibble=[](char c)->int{if(c>='0' && c<='9')return c-'0';if(c>='A' && c<='F')return c-'A'+10;if(c>='a' && c<='f')return c-'a'+10;return -1;};
    std::array<std::uint8_t,32U> hash{};
    for(std::size_t i=0;i<hash.size();++i){const auto a=nibble((*text)[2U*i]),b=nibble((*text)[2U*i+1U]);if(a<0 || b<0)return {};hash[i]=static_cast<std::uint8_t>((a<<4)|b);}
    return hash;
}
std::optional<WindowsUserScopeBinding> readPublicBindingRecord(const std::filesystem::path& path,const std::string& sid)
{
    const auto root=path/L"public-binding-v1";
    if(!windowsSystemPrivateOrInheritedPath(root,true))return {};
    WindowsUpdateAuthorizationFileIo io(root);
    std::size_t roots=0U;for(const auto& child:std::filesystem::directory_iterator(root)){
        if(++roots>1U || child.path()!=io.stateDirectory() || !windowsSystemPrivateOrInheritedPath(child.path(),true))return {};
    }
    if(roots!=1U)return {};
    const std::set<std::string> names={"update-operation-v1.dpapi",".update-authorization-v1.lock"};
    std::size_t files=0U;for(const auto& child:std::filesystem::directory_iterator(io.stateDirectory())){
        if(isWindowsPrivateWriterTemporary(child.path().filename().wstring(),L"update-operation-v1.dpapi")&&
            windowsPrivateWriterTemporaryIsSafe(child.path(),L"update-operation-v1.dpapi"))continue;
        if(++files>names.size() || !names.contains(child.path().filename().string()) || !windowsSystemPrivateOrInheritedPath(child.path(),false))return {};
    }
    const auto bytes=io.readOnlySnapshotProtected(WindowsUpdateAuthorizationFile::Record,4096U);if(!bytes.loaded())return {};
    const auto binding=decodeWindowsUserScopeBinding(bytes.bytes);
    if(!binding || binding->sid!=sid)return {};
    return binding;
}
std::optional<WindowsUserScopeBinding> readPublicBinding(const std::filesystem::path& path,const std::string& sid)
{
    const auto binding=readPublicBindingRecord(path,sid);
    const auto hash=encryptedIdentityHash(path/L"agent-encryption-identity.dpapi");
    if(!binding || !hash || binding->encryptedIdentityDigest!=*hash)return {};
    return binding;
}
bool sealPublicBinding(const std::filesystem::path& path,const std::string& sid,const AgentEncryptionIdentity& identity)
{
    if(currentProcessUserSid()!=std::optional<std::wstring>{L"S-1-5-18"})return false;
    const auto hash=encryptedIdentityHash(path/L"agent-encryption-identity.dpapi");if(!hash)return false;
    const auto existing=readPublicBinding(path,sid);
    const WindowsUserScopeBinding binding{sid,windowsUserScopeDigest(sid),identity,*hash};
    const auto bytes=encodeWindowsUserScopeBinding(binding);if(bytes.empty())return false;
    if(existing)return encodeWindowsUserScopeBinding(*existing)==bytes;
    const auto root=path/L"public-binding-v1";
    if(!ensureWindowsSystemPrivateDirectory(root))return false;
    WindowsUpdateAuthorizationFileIo io(root);
    if(io.lock()!=WindowsUpdateAuthorizationFileIoError::None)return false;
    std::size_t roots=0U;for(const auto& child:std::filesystem::directory_iterator(root)){
        if(++roots>1U || child.path()!=io.stateDirectory() || !windowsSystemPrivateOrInheritedPath(child.path(),true))return false;
        std::size_t files=0U;for(const auto& file:std::filesystem::directory_iterator(child.path())){
            if(isWindowsPrivateWriterTemporary(file.path().filename().wstring(),L"update-operation-v1.dpapi")){
                if(!removeWindowsPrivateWriterTemporary(file.path(),L"update-operation-v1.dpapi"))return false;
                continue;
            }
            if(++files>1U || file.path().filename()!=L".update-authorization-v1.lock" || !windowsSystemPrivateOrInheritedPath(file.path(),false))return false;
        }
    }
    if(std::filesystem::exists(io.filePath(WindowsUpdateAuthorizationFile::Record)))return false;
    if(io.writeAtomicProtected(WindowsUpdateAuthorizationFile::Record,bytes)!=WindowsUpdateAuthorizationFileIoError::None)return false;
    const auto checked=io.readProtected(WindowsUpdateAuthorizationFile::Record,4096U);
    return checked.loaded() && checked.bytes==bytes;
}
std::string updatePolicyReceipt(const WindowsClientUserPolicy& policy,std::string_view operation,
    const std::array<std::uint8_t,32U>& principal,const std::array<std::uint8_t,32U>& logon)
{
    if(!client::isValidUpdateOperationId(operation) || !std::ranges::any_of(policy.allowedSids,
        [&](const auto& sid){return windowsUserPrincipalDigest(sid)==principal;}))return {};
    const auto bytes=encodeWindowsClientUserPolicy(policy);
    const auto hash=profile::sha256(std::string_view(reinterpret_cast<const char*>(bytes.data()),bytes.size()));if(!hash)return {};
    return "RBUUPDATE1\n"+std::string(operation)+"\n"+std::to_string(policy.epoch)+"\n"+hex(*hash)+"\n"+hex(principal)+"\n"+hex(logon)+"\n";
}
}
bool sealWindowsUserUpdatePolicy(const std::filesystem::path& root,std::string_view operation,
    const AuthenticatedDiagnosticActor& actor)
{
    const auto policy=readWindowsClientUsersPolicy();if(!policy || !windowsClientUserActorCurrent(actor) ||
        !windowsSystemPrivateOrInheritedPath(root,true))return false;
    const auto receipt=updatePolicyReceipt(*policy,operation,actor.principalKey(),actor.logonKey());if(receipt.empty())return false;
    const auto path=root/L"update-user-policy-v1.receipt";
    return writeWindowsPrivateReceipt(path,receipt) &&
        migrationReceipt(path,receipt) && windowsClientUserActorCurrent(actor);
}
bool verifyWindowsUserUpdatePolicy(const std::filesystem::path& root,std::string_view operation,
    const std::array<std::uint8_t,32U>& principal,const std::array<std::uint8_t,32U>& logon)
{
    const auto policy=readWindowsClientUsersPolicy();if(!policy)return false;
    const auto expected=updatePolicyReceipt(*policy,operation,principal,logon);
    if(expected.empty())return false;
    const auto path=root/L"update-user-policy-v1.receipt";
    if(migrationReceipt(path,expected))return true;
    // Privileged verifier only. Exact old policy/principal/logon bytes are
    // checked before resealing; readonly scope audits never call this path.
    if(currentProcessUserSid()!=std::optional<std::wstring>{L"S-1-5-18"} && !windowsCurrentAccountIsAdministrator())return false;
    return ensureWindowsPrivateReceipt(path,expected);
}
WindowsClientUserScopeRouter::WindowsClientUserScopeRouter(std::filesystem::path root)
    : machineRoot_(std::move(root))
    , queryAccess_{refreshWindowsClientIdentityQueryAccess,windowsSidIsIndividualUserForPolicy,
        windowsIndividualUserObservationGeneration, std::chrono::steady_clock::now}
{
    if(!machineRoot_.is_absolute() || machineRoot_.lexically_normal()!=machineRoot_ ||
        machineRoot_.native().starts_with(L"\\\\"))throw std::invalid_argument("invalid user scope root");
}
WindowsClientUserScopeRouter::WindowsClientUserScopeRouter(std::filesystem::path root,
    PolicyReader policyReader,ScopeLoader scopeLoader)
    : WindowsClientUserScopeRouter(std::move(root))
{
    if(!policyReader||!scopeLoader)throw std::invalid_argument("scope dependencies required");
    policyReader_=std::move(policyReader);scopeLoader_=std::move(scopeLoader);
    queryAccess_={}; // Existing isolated scope fixtures perform no native ACL writes.
}
WindowsClientUserScopeRouter::WindowsClientUserScopeRouter(std::filesystem::path root,
    PolicyReader policyReader,ScopeLoader scopeLoader,QueryAccessDependencies queryAccess)
    : WindowsClientUserScopeRouter(std::move(root),std::move(policyReader),std::move(scopeLoader))
{
    if(!queryAccess.refresh||!queryAccess.individualUser||!queryAccess.generation||!queryAccess.now)
        throw std::invalid_argument("query access dependencies required");
    queryAccess_=std::move(queryAccess);
}
struct WindowsClientUserScopeRouter::RequestState {
    WindowsClientUserScopeRouter* owner;
    RequestState* previous;
    bool evaluated{false};
    std::optional<WindowsClientUserPolicy> snapshot;
    std::optional<std::vector<std::string>> activeSids;
    std::uint64_t evaluations{0U};
    explicit RequestState(WindowsClientUserScopeRouter* router)
        : owner(router), previous(activeRequest_) { activeRequest_ = this; }
    ~RequestState() { activeRequest_ = previous; }
};
thread_local WindowsClientUserScopeRouter::RequestState*
    WindowsClientUserScopeRouter::activeRequest_ = nullptr;

WindowsClientUserScopeRouter::RequestState* WindowsClientUserScopeRouter::requestState() const
{
    for (auto* state = activeRequest_; state; state = state->previous)
        if (state->owner == this) return state;
    return nullptr;
}
std::shared_ptr<void> WindowsClientUserScopeRouter::beginRequest()
{
    return std::make_shared<RequestState>(this);
}
void WindowsClientUserScopeRouter::revalidateRequest()
{
    if (auto* state = requestState()) {
        state->evaluated = false; state->snapshot.reset(); state->activeSids.reset();
    }
}
std::uint64_t WindowsClientUserScopeRouter::requestPolicyEvaluationCount() const
{
    const auto* state = requestState();
    return state ? state->evaluations : 0U;
}
std::optional<WindowsClientUserPolicy> WindowsClientUserScopeRouter::pipePolicy()
{
    const auto snapshot=policyReader_ ? policyReader_() : readWindowsClientUsersPolicyReadOnly();
    if(!snapshot || !queryAccess_.refresh)return snapshot;
    const auto generation=queryAccess_.generation();
    const auto now=queryAccess_.now();
    {
        std::lock_guard lock(queryMutex_);
        if(queryPolicy_ && queryPolicy_->epoch==snapshot->epoch &&
            queryPolicy_->allowedSids==snapshot->allowedSids && generation && queryGeneration_==generation &&
            now>=queryObservedAt_ && now-queryObservedAt_<std::chrono::seconds(30))return snapshot;
    }
    // A newly allowed client verifies the server token before the handshake.
    // Reconcile its query ACL BEFORE exposing the pipe; stable policy needs
    // only the cheap registry read above. Admission after accept is separate.
    return evaluatePolicy();
}
std::optional<WindowsClientUserPolicy> WindowsClientUserScopeRouter::policy()
{
    auto* state = requestState();
    if (!state) return evaluatePolicy();
    if (!state->evaluated) {
        ++state->evaluations;
        state->snapshot = evaluatePolicy();
        state->evaluated = true;
    }
    return state->snapshot;
}
std::optional<WindowsClientUserPolicy> WindowsClientUserScopeRouter::evaluatePolicy()
{
    const auto generationBefore=queryAccess_.generation ? queryAccess_.generation() : std::nullopt;
    WindowsActiveUserProjection projection;
    const auto snapshot=policyReader_ ? policyReader_() : readWindowsClientUsersPolicy(&projection);
    if(!snapshot)return {};
    if(policyReader_){
        if(!queryAccess_.refresh)return snapshot;
        projection=projectWindowsActiveUsers(*snapshot,[&](std::string_view sid){
            return queryAccess_.individualUser(snapshot->epoch,sid);
        });
    }
    std::lock_guard lock(queryMutex_);
    const auto generationAfter=queryAccess_.generation();
    if(generationBefore && generationBefore!=generationAfter){
        queryPolicy_.reset();return {};
    }
    const auto& active=projection.activeSids;
    if(querySids_!=active){
        if(!queryAccess_.refresh(querySids_,active))return {};
        querySids_=active;
    }
    queryPolicy_=snapshot;
    queryGeneration_=generationAfter;
    queryObservedAt_=queryAccess_.now();
    if(auto* state=requestState())state->activeSids=active;
    return snapshot;
}
bool WindowsClientUserScopeRouter::individualUserCurrent(
    const WindowsClientUserPolicy& snapshot,std::string_view sid)
{
    if(auto* state=requestState()){
        if(!state->activeSids)state->activeSids=projectWindowsActiveUsers(snapshot,
            [&](std::string_view candidate){return windowsSidIsIndividualUserForPolicy(snapshot.epoch,candidate);}).activeSids;
        return std::ranges::find(*state->activeSids,sid)!=state->activeSids->end();
    }
    return windowsSidIsIndividualUserForPolicy(snapshot.epoch,sid);
}
bool WindowsClientUserScopeRouter::current(const AuthenticatedDiagnosticActor& actor)
{
    const auto snapshot=policy();if(!snapshot)return false;
    for(const auto& sid:snapshot->allowedSids)
        if(windowsUserActorAdmitted(*snapshot,sid,actor,
            individualUserCurrent(*snapshot,sid)))return true;
    return false;
}
std::shared_ptr<const WindowsClientUserScope> WindowsClientUserScopeRouter::loadScope(
    const WindowsClientUserPolicy& policy,const std::string& sid)
{
    try {
    if(scopeLoader_)return scopeLoader_(policy,sid);
    if(std::ranges::find(policy.knownSids,sid)==policy.knownSids.end())return {};
    const auto digest=windowsUserScopeDigest(sid);
    const auto path=machineRoot_/L"users"/digest;
    if(!ensureWindowsSystemPrivateDirectory(machineRoot_/L"users") ||
        !ensureWindowsSystemPrivateDirectory(path))return {};
    WindowsDpapiAgentEncryptionIdentityStore store(path);
    const auto receiptPath=path/L"legacy-import-v1.receipt";
    const bool imported=std::filesystem::exists(receiptPath);
    // An exact origin import is resumable. No other user can inherit the
    // installer recipient, including a removed and subsequently re-added SID.
    if(sid==policy.legacySid && !imported){
        const auto legacy=WindowsDpapiAgentEncryptionIdentityStore(machineRoot_).loadReadOnly();
        if(legacy.loaded()){
            if(store.importLegacyFrom(machineRoot_)!=AgentEncryptionIdentityError::None)return {};
        }else if(legacy.error!=AgentEncryptionIdentityError::NotFound)return {};
    }
    auto loaded=store.loadOrCreate();if(!loaded.loaded())return {};
    auto identity=std::make_shared<const AgentEncryptionIdentityMaterial>(std::move(*loaded.material));
    if(!sealPublicBinding(path,sid,identity->identity))return {};
    auto clock=std::make_shared<AuthenticatedProfileValidityClock>(std::make_shared<SystemProfileValidityClock>(),*identity);
    auto journal=std::make_shared<WindowsStageProfileJournal>(path,clock);
    if(sid==policy.legacySid){
        const auto receipt="RBUIMPORT1\n"+digest+"\n"+identity->identity.keyId+"\n";
        if(imported){if(!ensureWindowsPrivateReceipt(receiptPath,receipt))return {};}
        else {
            // A cached profile is not recipient identity authority. Preserve a
            // failed import for retry and never claim its migration completed.
            if(journal->importLegacyFrom(machineRoot_)==StageProfileJournalError::None &&
                (!writeWindowsPrivateReceipt(receiptPath,receipt) ||
                    !migrationReceipt(receiptPath,receipt)))return {};
        }
    }
    // Pipe stage recovery refuses only commands that need that cached profile.
    // Read/status/release must remain available for a valid recipient identity.
    return std::make_shared<WindowsClientUserScope>(WindowsClientUserScope{
        .scopeDigest=digest,.principalDigest=windowsUserPrincipalDigest(sid),
        .identity=std::move(identity),.stageJournal=std::move(journal),.clock=std::move(clock)});
    } catch(...) {return {};}
}
bool WindowsClientUserScopeRouter::initialize()
{
    std::lock_guard lock(mutex_);const auto snapshot=policy();if(!snapshot)return false;
    for(const auto& sid:snapshot->allowedSids){
        if(scopes_.contains(sid))continue;
        // An unrelated historical scope is not machine liveness authority.
        // Its bytes/floors remain untouched; the exact owner/current caller is
        // still required by startupScope/resolve and may retry it later.
        const auto scope=loadScope(*snapshot,sid);if(!scope)continue;
        if(std::ranges::any_of(scopes_,[&](const auto& other){return other.second->identity->identity.keyId==scope->identity->identity.keyId;}))continue;
        scopes_[sid]=scope;
    }
    return true;
}
bool WindowsClientUserScopeRouter::inspectBootstrapReceiptsReadOnly(
    const std::filesystem::path& root,const WindowsClientUserPolicy& policy,
    bool isolateUserFailures)
{
    try{
        if(!windowsSystemPrivateOrInheritedPath(root,true))return false;
        const auto users=root/L"users";
        if(!std::filesystem::exists(users))return true;
        if(!windowsSystemPrivateOrInheritedPath(users,true))return false;
        for(const auto& sid:policy.knownSids){
            if(std::ranges::find(policy.allowedSids,sid)==policy.allowedSids.end())continue;
            const auto inspect=[&]()->bool{try{
            const auto path=users/windowsUserScopeDigest(sid);
            if(!std::filesystem::exists(path))return true;
            if(!windowsSystemPrivateOrInheritedPath(path,true))return false;
            const auto receipt=path/L"legacy-import-v1.receipt";
            if(!std::filesystem::exists(receipt))return true;
            if(sid!=policy.legacySid)return false;
            const auto binding=readPublicBindingRecord(path,sid);if(!binding)return false;
            const auto expected="RBUIMPORT1\n"+windowsUserScopeDigest(sid)+"\n"+binding->identity.keyId+"\n";
            const auto observation=inspectWindowsPrivateReceipt(receipt,expected);
            if(observation!=WindowsPrivateReceiptObservation::Protected&&observation!=WindowsPrivateReceiptObservation::InheritedNeedsSeal)return false;
            return true;
            }catch(...){return false;}};
            if(!inspect()&&!isolateUserFailures)return false;
        }
        return true;
    }catch(...){return false;}
}
bool WindowsClientUserScopeRouter::inspectBootstrapIdentitiesReadOnly(
    const std::filesystem::path& root,const WindowsClientUserPolicy& policy)
{
    try{
        std::set<std::string> ids;
        if(std::filesystem::exists(root/L"agent-encryption-identity.dpapi")){
            if(!WindowsDpapiAgentEncryptionIdentityStore(root).loadReadOnly().loaded())return false;
        }
        for(const auto& sid:policy.knownSids){
            if(std::ranges::find(policy.allowedSids,sid)==policy.allowedSids.end())continue;
            const auto path=root/L"users"/windowsUserScopeDigest(sid);
            const auto cipher=path/L"agent-encryption-identity.dpapi";
            if(!std::filesystem::exists(cipher)){
                if(std::filesystem::exists(path/L"legacy-import-v1.receipt")||std::filesystem::exists(path/L"public-binding-v1"))return false;
                continue; // future private scope; no creation/RNG/lock here
            }
            const auto identity=WindowsDpapiAgentEncryptionIdentityStore(path).loadReadOnly();
            if(!identity.loaded()||!ids.insert(identity.material->identity.keyId).second)return false;
            const auto bindingPath=path/L"public-binding-v1";
            if(std::filesystem::exists(bindingPath)){
                const auto binding=readPublicBinding(path,sid);
                if(!binding||binding->identity.keyId!=identity.material->identity.keyId||binding->identity.publicKey!=identity.material->identity.publicKey)return false;
            }
            // Stage-profile recovery cannot deny valid recipient identity.
        }
        return true;
    }catch(...){return false;}
}
std::shared_ptr<const WindowsClientUserScope> WindowsClientUserScopeRouter::startupScope(
    const std::array<std::uint8_t,32U>& principal)
{
    std::lock_guard lock(mutex_);const auto snapshot=policy();if(!snapshot)return {};
    const bool unowned=std::ranges::all_of(principal,[](auto b){return b==0U;});
    const auto load=[&](const std::string& sid)->std::shared_ptr<const WindowsClientUserScope>{
        const auto found=scopes_.find(sid);if(found!=scopes_.end())return found->second;
        const auto scope=loadScope(*snapshot,sid);
        if(scope&&std::ranges::none_of(scopes_,[&](const auto& other){return other.second->identity->identity.keyId==scope->identity->identity.keyId;})){
            scopes_[sid]=scope;return scope;
        }
        return {};
    };
    if(!unowned){
        for(const auto& sid:snapshot->knownSids)
            if(windowsUserPrincipalDigest(sid)==principal)return load(sid);
        return {}; // exact durable ownership never falls back to another user
    }
    // With no durable owner any healthy admitted scope is sufficient. Prefer
    // the original installer user, but never require an unrelated broken cache.
    if(std::ranges::find(snapshot->allowedSids,snapshot->legacySid)!=snapshot->allowedSids.end())
        if(const auto scope=load(snapshot->legacySid))return scope;
    for(const auto& sid:snapshot->allowedSids)
        if(sid!=snapshot->legacySid)if(const auto scope=load(sid))return scope;
    return {}; // an unknown durable owner never falls back to the installer
}
std::shared_ptr<const WindowsClientUserScope> WindowsClientUserScopeRouter::resolve(const AuthenticatedDiagnosticActor& actor)
{
    std::lock_guard lock(mutex_);const auto snapshot=policy();if(!snapshot)return {};
    for(const auto& sid:snapshot->allowedSids){
        if(!windowsUserActorAdmitted(*snapshot,sid,actor,individualUserCurrent(*snapshot,sid)))continue;
        const auto found=scopes_.find(sid);if(found!=scopes_.end())return found->second;
        const auto scope=loadScope(*snapshot,sid);
        if(scope && std::ranges::any_of(scopes_,[&](const auto& other){return other.second->identity->identity.keyId==scope->identity->identity.keyId;}))return {};
        if(scope)scopes_[sid]=scope;return scope;
    }
    return {};
}
bool WindowsClientUserScopeRouter::exportLegacyScope(const std::filesystem::path& root,std::string_view selectedSid)
{
    try{
        const auto policy=readWindowsClientUsersPolicy();
        if(!policy || std::ranges::find(policy->allowedSids,selectedSid)==policy->allowedSids.end() ||
            !allScopesSaneReadOnly(root))return false;
        const auto path=root/L"users"/windowsUserScopeDigest(selectedSid);
        const auto binding=readPublicBinding(path,std::string(selectedSid));
        const auto origin=readPublicBinding(root/L"users"/windowsUserScopeDigest(policy->legacySid),policy->legacySid);
        if(!binding || !origin)return false;
        const auto existing=encryptedIdentityHash(root/L"agent-encryption-identity.dpapi");
        if(!existing || (*existing!=origin->encryptedIdentityDigest && *existing!=binding->encryptedIdentityDigest))return false;
        const auto oldStage=WindowsStageProfileJournal(root).loadReadOnly();
        if(!oldStage.loaded() && oldStage.error!=StageProfileJournalError::NotFound)return false;
        if(oldStage.loaded() && !oldStage.record->legacyRetired)
            for(const auto& candidate:oldStage.record->request.candidates){
                const auto key=credentialEnvelopeContext(oldStage.record->request,candidate).recipientKeyId;
                if(key!=origin->identity.keyId && key!=binding->identity.keyId)return false;
            }
        const auto identity=profile::storage::readFileBounded(path/L"agent-encryption-identity.dpapi",65536U);
        if(!identity.loaded() || identity.bytes.empty())return false;
        const auto stage=WindowsStageProfileJournal(path).loadReadOnly();
        if(!stage.loaded() && stage.error!=StageProfileJournalError::NotFound)return false;
        // A legacy export actually copies this profile, so its recipient must
        // match the selected identity. This validation belongs to export, not
        // to identity/status/update admission for every unrelated user scope.
        if(stage.loaded() && !stage.record->legacyRetired){
            const bool system=currentProcessUserSid()==std::optional<std::wstring>{L"S-1-5-18"};
            auto material=system?WindowsDpapiAgentEncryptionIdentityStore(path).loadReadOnly():AgentEncryptionIdentityLoad{};
            if(system&&!material.loaded())return false;
            for(const auto& candidate:stage.record->request.candidates){
                const auto context=credentialEnvelopeContext(stage.record->request,candidate);
                if(context.recipientKeyId!=binding->identity.keyId)return false;
                if(system){
                    const auto opened=openCredentialEnvelope(*material.material,context,candidate.encryptedConfiguration);
                    if (!opened.opened() || !validateProtocolConfiguration(candidate, *opened.plaintext,
                            stage.record->request.localKeySource ? WireGuardReservedPolicy::Refuse :
                                WireGuardReservedPolicy::Allow).validated()) return false;
                }
            }
        }
        const auto stageBytes=profile::storage::readFileBounded(path/L"stage-profile.journal",16U*1024U*1024U);
        if(stage.loaded()!=stageBytes.loaded() || (stage.loaded() && stageBytes.bytes.empty()) ||
            (!stage.loaded() && stageBytes.error!=profile::storage::BoundedReadError::NotFound))return false;
        // Opaque SYSTEM-user-DPAPI bytes are copied exactly. Elevated code
        // never decrypts the recipient and never deletes a scoped floor.
        if(!writeWindowsSystemPrivateBlobAtomic(root/L"agent-encryption-identity.dpapi",identity.bytes))return false;
        if(stage.loaded()){
            if(!writeWindowsSystemPrivateBlobAtomic(root/L"stage-profile.journal",stageBytes.bytes))return false;
        }else if(std::filesystem::exists(root/L"stage-profile.journal")){
            if(!windowsSystemPrivateOrInheritedPath(root/L"stage-profile.journal",false) ||
                profile::storage::removeFile(root/L"stage-profile.journal")!=profile::storage::RemoveFileError::None)return false;
        }
        const auto receipt="RBUIMPORT1\n"+binding->scopeDigest+"\n"+binding->identity.keyId+"\n";
        if(!writeWindowsPrivateReceipt(path/L"legacy-import-v1.receipt",receipt))return false;
        const auto checkedIdentity=encryptedIdentityHash(root/L"agent-encryption-identity.dpapi");
        const auto checkedStage=WindowsStageProfileJournal(root).loadReadOnly();
        const auto checkedBytes=profile::storage::readFileBounded(root/L"stage-profile.journal",16U*1024U*1024U);
        return checkedIdentity && *checkedIdentity==binding->encryptedIdentityDigest &&
            stage.loaded()==checkedStage.loaded() && (stage.loaded()?checkedBytes.loaded() && checkedBytes.bytes==stageBytes.bytes:
                checkedStage.error==StageProfileJournalError::NotFound && checkedBytes.error==profile::storage::BoundedReadError::NotFound) &&
            migrationReceipt(path/L"legacy-import-v1.receipt",receipt);
    }catch(...){return false;}
}
bool WindowsClientUserScopeRouter::allScopesSane(){return allScopesSaneReadOnly(machineRoot_);}
bool WindowsClientUserScopeRouter::allScopesSaneReadOnly(const std::filesystem::path& root)
{
    try{
        const auto snapshot=readWindowsClientUsersPolicyReadOnly();if(!snapshot || !windowsSystemPrivateOrInheritedPath(root,true) || !readOnlyReattachSane(root))return false;
        // Legacy single-SID state remains a read-only compatibility input.
        const bool scoped=std::filesystem::exists(root/L"users");
        if(scoped && !windowsSystemPrivateOrInheritedPath(root/L"users",true))return false;
        std::set<std::string> recipientKeys;
        if(scoped){
            std::set<std::string> expected;for(const auto& sid:snapshot->knownSids)expected.insert(windowsUserScopeDigest(sid));
            std::size_t count=0U;for(const auto& child:std::filesystem::directory_iterator(root/L"users")){
                if(++count>256U || !expected.contains(child.path().filename().string()) || !windowsSystemPrivateOrInheritedPath(child.path(),true))return false;
            }
            if(count!=expected.size())return false;
        }
        for(const auto& sid:snapshot->knownSids){
            const auto path=scoped?root/L"users"/windowsUserScopeDigest(sid):root;
            if(!scoped && (snapshot->knownSids.size()!=1U || sid!=snapshot->legacySid))return false;
            if(!windowsSystemPrivateOrInheritedPath(path,true))return false;
            if(scoped){
                const std::set<std::string> names={"agent-encryption-identity.dpapi",".agent-encryption-identity.lock",
                    "stage-profile.journal",".stage-profile-journal.lock","legacy-import-v1.receipt","public-binding-v1"};
                std::size_t count=0U;for(const auto& file:std::filesystem::directory_iterator(path)){
                    const auto name=file.path().filename().string();
                    if(isWindowsPrivateWriterTemporary(file.path().filename().wstring(),L"legacy-import-v1.receipt")&&
                        windowsPrivateWriterTemporaryIsSafe(file.path(),L"legacy-import-v1.receipt"))continue;
                    if(++count>names.size() || !names.contains(name) || !windowsSystemPrivateOrInheritedPath(file.path(),name=="public-binding-v1"))return false;
                }
            }
            const auto binding=scoped?readPublicBinding(path,sid):std::nullopt;
            if(scoped && !binding)return false;
            const bool system=currentProcessUserSid()==std::optional<std::wstring>{L"S-1-5-18"};
            auto identity=system?WindowsDpapiAgentEncryptionIdentityStore(path).loadReadOnly():AgentEncryptionIdentityLoad{};
            if(system && (!identity.loaded() || (binding &&
                (identity.material->identity.keyId!=binding->identity.keyId || identity.material->identity.publicKey!=binding->identity.publicKey))))return false;
            if(!system && !binding)return false;
            const auto& publicIdentity=binding?binding->identity:identity.material->identity;
            if(!recipientKeys.insert(publicIdentity.keyId).second)return false;
            if(scoped && sid==snapshot->legacySid && !migrationReceipt(path/L"legacy-import-v1.receipt",
                "RBUIMPORT1\n"+windowsUserScopeDigest(sid)+"\n"+publicIdentity.keyId+"\n"))return false;
            // Cached stage profiles are recovered independently. Recipient and
            // envelope checks happen only when a profile is consumed/exported.
        }
        return true;
    }catch(...){return false;}
}
} // namespace devour::agent
#endif
