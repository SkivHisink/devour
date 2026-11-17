#include "agent/windows/WindowsAgentBootstrap.h"
#include "agent/windows/WindowsClientRuntimeTrust.h"
#ifdef _WIN32
#include "agent/windows/WindowsClientUsersPolicy.h"
#include "agent/windows/WindowsProcessIdentity.h"
#include "agent/windows/WindowsUpdateLaunch.h"
#include "agent/windows/WindowsClientUserScopeRouter.h"
#include "agent/windows/WindowsProtectionStateStore.h"
#include "agent/windows/WindowsProtectionLifecycleGate.h"
#include "failover/NetworkScope.h"
#include <fstream>
#include <algorithm>
#include <span>
#include <set>
#include <aclapi.h>

namespace devour::agent {
std::optional<std::wstring> windowsPreparedBootstrapString(const WindowsPreparedBootstrap& d,std::wstring_view name) noexcept {
    try {
        const auto& e=d.values.at(std::string(name.begin(),name.end()));if(e.at("type")!="String")return {};
        const auto text=e.at("value").get<std::string>();
        if(text.size()>32767 || text.find('\0')!=std::string::npos)return {};
        const int n=MultiByteToWideChar(CP_UTF8,MB_ERR_INVALID_CHARS,text.data(),static_cast<int>(text.size()),nullptr,0);
        if(n<=0)return {};std::wstring value(n,L'\0');
        if(MultiByteToWideChar(CP_UTF8,MB_ERR_INVALID_CHARS,text.data(),static_cast<int>(text.size()),value.data(),n)!=n)return {};return value;
    }catch(...){return {};}
}
std::optional<std::array<std::uint8_t,16>> windowsPreparedBootstrapOwnedGuid(const WindowsPreparedBootstrap& d,std::wstring_view name) noexcept {
    const auto text=windowsPreparedBootstrapString(d,name);
    if(!text || text->size()!=38 || text->front()!=L'{' || text->back()!=L'}' ||
        std::ranges::any_of(*text,[](wchar_t c){return c>127;}))return {};
    const std::string ascii(text->begin()+1,text->end()-1);
    auto guid=failover::parseCanonicalNetworkGuid(ascii);if(!guid)return {};
    std::reverse(guid->begin(),guid->begin()+4);std::reverse(guid->begin()+4,guid->begin()+6);std::reverse(guid->begin()+6,guid->begin()+8);return guid;
}
const char* windowsBootstrapReasonCode(WindowsBootstrapReason r) noexcept {
    switch(r) {
    case WindowsBootstrapReason::None:return "RB_BOOT_OK";
    case WindowsBootstrapReason::PreparedDocument:return "RB_BOOT_DOCUMENT";
    case WindowsBootstrapReason::Configuration:return "RB_BOOT_CONFIGURATION";
    case WindowsBootstrapReason::Policy:return "RB_BOOT_POLICY";
    case WindowsBootstrapReason::IndividualUser:return "RB_BOOT_INDIVIDUAL_USER";
    case WindowsBootstrapReason::Namespace:return "RB_BOOT_NAMESPACE";
    case WindowsBootstrapReason::Pin:return "RB_BOOT_PIN";
    case WindowsBootstrapReason::Identity:return "RB_BOOT_IDENTITY";
    case WindowsBootstrapReason::UserScopes:return "RB_BOOT_USER_SCOPES";
    case WindowsBootstrapReason::ProtectionState:return "RB_BOOT_PROTECTION_STATE";
    case WindowsBootstrapReason::OwnerScope:return "RB_BOOT_OWNER_SCOPE";
    case WindowsBootstrapReason::RuntimeInitialization:return "RB_BOOT_RUNTIME_INITIALIZATION";
    case WindowsBootstrapReason::RuntimeRecovery:return "RB_BOOT_RUNTIME_RECOVERY";
    case WindowsBootstrapReason::Pipe:return "RB_BOOT_PIPE";
    case WindowsBootstrapReason::Environment:return "RB_BOOT_ENVIRONMENT";
    case WindowsBootstrapReason::ScopeReceipt:return "RB_BOOT_SCOPE_RECEIPT";
    }
    return "RB_BOOT_RUNTIME_INITIALIZATION";
}
unsigned windowsBootstrapServiceExit(WindowsBootstrapReason r) noexcept {
    return r==WindowsBootstrapReason::None ? 0U : 0x52420000U|static_cast<unsigned>(r);
}
std::optional<WindowsPreparedBootstrap> decodeWindowsPreparedBootstrap(std::string_view text,bool preflightMode) noexcept {
    try {
        if(text.empty()||text.size()>131072)return {};
        // Reject duplicate members, including inside typed values/pin maps.
        std::vector<std::set<std::string>> keys;
        bool duplicate=false;
        const auto j=nlohmann::json::parse(text,[&](int,nlohmann::json::parse_event_t e,nlohmann::json& v){
            if(e==nlohmann::json::parse_event_t::object_start)keys.emplace_back();
            if(e==nlohmann::json::parse_event_t::key&&!keys.back().insert(v.get<std::string>()).second)duplicate=true;
            if(e==nlohmann::json::parse_event_t::object_end)keys.pop_back();return true;
        });
        if(preflightMode && !duplicate && j.is_object() && j.size()==3 && j.value("magic","")=="RBOVINT1" &&
            j.value("phase","")=="Pending" && j.contains("preflight"))
            return decodeWindowsPreparedBootstrap(j.at("preflight").dump(),true);
        const bool preflight=j.is_object()&&j.contains("magic")&&j.at("magic")=="RBPF1";
        if(duplicate||!j.is_object()||(j.at("magic")!="RBPREP1"&&j.at("magic")!="RBPREP2"&&!(preflightMode&&preflight))||!j.at("values").is_object()||!j.at("pins").is_object())return {};
        const std::set<std::string> common{"magic","root","phase","policy","values","agent","agent_sha256","client","script","pins"};
        auto fields=common;if(j.at("magic")=="RBPREP2"||preflight)fields.insert({"source_agent","previous_agent_sha256","bootstrap_reason"});
        if(preflight)fields.insert("openvpn_pending");
        if(j.size()!=fields.size())return {};for(const auto& [k,v]:j.items())if(!fields.contains(k))return {};
        if(preflight ? j.at("phase")!="Preflight" : (j.at("phase")!="Prepared"&&j.at("phase")!="StartFailed"&&j.at("phase")!="Completed"))return {};
        const auto encoded=j.at("policy").get<std::string>();
        const auto policy=decodeWindowsClientUserPolicy(std::span<const std::uint8_t>(
            reinterpret_cast<const std::uint8_t*>(encoded.data()),encoded.size()));
        if(!policy)return {};
        for(const auto& entry:j.at("values")){
            if(!entry.is_object()||entry.size()!=2||!entry.contains("type")||!entry.contains("value"))return {};
            const auto type=entry.at("type").get<std::string>();const auto& v=entry.at("value");
            if(type=="String"){if(!v.is_string()||v.get_ref<const std::string&>().size()>32767||v.get_ref<const std::string&>().find('\0')!=std::string::npos)return {};}
            else if(type=="DWord"){if(!v.is_number_integer()||v.get<int>()<0||v.get<int>()>1)return {};}
            else if(type=="MultiString"){if(!v.is_array()||v.size()>MaximumWindowsClientUserAllowedSids)return {};for(const auto& s:v)if(!s.is_string())return {};}
            else if(type=="Binary"){if(!v.is_array()||v.size()!=16)return {};for(const auto& b:v)if(!b.is_number_integer()||b.get<int>()<0||b.get<int>()>255)return {};}
            else return {};
        }
        const auto& values=j.at("values");
        if(values.at("AllowedClientSids").at("value").get<std::vector<std::string>>()!=policy->allowedSids||
            values.at("AllowedClientSid").at("value")!=policy->legacySid)return {};
        WindowsPreparedBootstrap result{values,j.at("pins"),*policy,std::filesystem::u8path(j.at("root").get<std::string>())};
        result.targetAgent=std::filesystem::u8path(j.at("agent").get<std::string>());
        result.sourceAgent=result.targetAgent;
        result.preflightOnly=preflight;
        if(preflight){
            result.pendingOpenVpn=j.at("openvpn_pending");
            if(!result.pendingOpenVpn.is_null()){
                const std::set<std::string> required{"installer","installer_sha256","installer_bytes","manifest","manifest_sha256"};
                if(!result.pendingOpenVpn.is_object()||result.pendingOpenVpn.size()!=required.size()||values.at("EnableOpenVpn").at("value")!=1)return {};
                for(const auto& [k,v]:result.pendingOpenVpn.items())if(!required.contains(k))return {};
            }
        }
        if(j.at("magic")=="RBPREP2"||preflight){
            result.sourceAgent=std::filesystem::u8path(j.at("source_agent").get<std::string>());
            if(j.at("phase")=="Prepared"||preflight)result.previousAgentHash=j.at("previous_agent_sha256").get<std::string>();
            const auto source=result.sourceAgent.u8string();
            if(result.pins.at(std::string(source.begin(),source.end()))!=j.at("agent_sha256"))return {};
        }
        const auto target=result.targetAgent.u8string();
        if(result.pins.at(std::string(target.begin(),target.end()))!=j.at("agent_sha256")||
            result.pins.at(j.at("client").get<std::string>())!=values.at("AllowedClientSha256").at("value"))return {};
        if (values.contains("AgentCallerTrustV1")) {
            const auto& entry = values.at("AgentCallerTrustV1");
            if (entry.at("type") != "String" || !entry.at("value").is_string()) return {};
            const auto trust = decodeWindowsClientRuntimeTrust(entry.at("value").get<std::string>(),
                values.at("AllowedClientSha256").at("value").get<std::string>());
            const auto service = (result.root / L"DevourVpnAgent.exe").u8string();
            if (!trust || trust->guiPath != j.at("client").get<std::string>() ||
                trust->servicePath != std::string(service.begin(), service.end()) ||
                trust->serviceSha256 != j.at("agent_sha256").get<std::string>() ||
                !result.pins.contains(trust->guiPath) || result.pins.at(trust->guiPath) != trust->guiSha256 ||
                !result.pins.contains(trust->daemonPath) || result.pins.at(trust->daemonPath) != trust->daemonSha256) return {};
            // Preflight proves source_agent bytes before Stop; service_path
            // names the final protected target, which may still be old.
        }
        if(!result.root.is_absolute()||result.root.lexically_normal()!=result.root||
            std::filesystem::u8path(values.at("IdentityDirectory").at("value").get<std::string>())!=result.root/L"identity")return {};
        return result;
    }catch(...){return {};}
}
WindowsBootstrapReason validateWindowsPreparedBootstrap(const WindowsPreparedBootstrap& d,const WindowsBootstrapObservations& o,const WindowsOpenVpnPreflightTrust* trust) noexcept {
    try {
        if(!o.privateDirectory||!o.pinnedFile||!o.individual)return WindowsBootstrapReason::Configuration;
        if(!o.privateDirectory(d.root)||!o.privateDirectory(d.root/L"identity"))return WindowsBootstrapReason::Namespace;
        if(d.pins.size()<3||d.pins.size()>32)return WindowsBootstrapReason::Pin;
        std::set<std::filesystem::path> pendingPaths;
        if(!d.pendingOpenVpn.is_null()){
            if(!d.preflightOnly||!trust||!o.protectedText||!o.fileSize||!o.pendingPathSafe||trust->installerBytes==0||!isCanonicalSha256(trust->installerSha256))return WindowsBootstrapReason::Pin;
            const auto& p=d.pendingOpenVpn;
            const auto installer=std::filesystem::u8path(p.at("installer").get<std::string>());
            const auto manifest=std::filesystem::u8path(p.at("manifest").get<std::string>());
            const auto pathKey=[](const auto& path){auto s=path.u8string();return std::string(s.begin(),s.end());};
            if(installer.filename()!=L"OpenVPN-2.7.5-I001-amd64.msi"||manifest.filename()!=L"openvpn.manifest.json"||installer.parent_path()!=manifest.parent_path()||
                p.at("installer_sha256")!=trust->installerSha256||p.at("installer_bytes")!=trust->installerBytes||o.fileSize(installer)!=trust->installerBytes||
                !d.pins.contains(pathKey(installer))||d.pins.at(pathKey(installer))!=trust->installerSha256||
                !d.pins.contains(pathKey(manifest))||d.pins.at(pathKey(manifest))!=p.at("manifest_sha256"))return WindowsBootstrapReason::Pin;
            const auto text=o.protectedText(manifest);if(!text||text->size()>131072)return WindowsBootstrapReason::Pin;
            const auto m=nlohmann::json::parse(*text);
            for(const auto& [k,v]:trust->manifestExpected.items())if(!m.contains(k)||m.at(k)!=v)return WindowsBootstrapReason::Pin;
            const auto& payload=trust->manifestExpected.at("runtimePayload");
            if(payload.size()!=6||trust->runtimeDirectory.empty()||
                std::filesystem::u8path(d.values.at("OpenVpnExecutablePath").at("value").get<std::string>())!=trust->runtimeDirectory/L"openvpn.exe")return WindowsBootstrapReason::Pin;
            for(const auto& [name,v]:payload.items()){
                const auto path=trust->runtimeDirectory/std::filesystem::u8path(name);
                if(std::filesystem::u8path(name).has_parent_path()||!d.pins.contains(pathKey(path))||d.pins.at(pathKey(path))!=v.at("sha256")||!o.pendingPathSafe(path))return WindowsBootstrapReason::Pin;
                pendingPaths.insert(path);
            }
            for(const auto& [name,key]:std::array<std::pair<const char*,const char*>,5>{{
                {"openvpn.exe","OpenVpnExecutableSha256"},{"libcrypto-3-x64.dll","OpenVpnLibCryptoSha256"},{"libssl-3-x64.dll","OpenVpnLibSslSha256"},
                {"libpkcs11-helper-1.dll","OpenVpnPkcs11HelperSha256"},{"vcruntime140.dll","OpenVpnVcRuntimeSha256"}}})
                if(d.values.at(key).at("value")!=payload.at(name).at("sha256"))return WindowsBootstrapReason::Pin;
        }
        for(const auto& [p,h]:d.pins.items()){
            if(!h.is_string()||!isCanonicalSha256(h.get<std::string>()))return WindowsBootstrapReason::Pin;
            const auto path=std::filesystem::u8path(p);
            if(!pendingPaths.contains(path)&&!o.pinnedFile(path,h.get<std::string>())&&
                !(path==d.targetAgent&&isCanonicalSha256(d.previousAgentHash)&&o.pinnedFile(path,d.previousAgentHash)))return WindowsBootstrapReason::Pin;
        }
        const auto& v=d.values;
        for(const auto& [name,entry]:v.items()){
            if(name.ends_with("DllPath")||name.ends_with("ExecutablePath")||name.ends_with("WintunPath")){
                const auto hashKey=name.substr(0,name.size()-4)+"Sha256";
                const auto path=entry.at("value").get<std::string>();
                if(!d.pins.contains(path)||d.pins.at(path)!=v.at(hashKey).at("value"))return WindowsBootstrapReason::Pin;
            }
        }
        const auto proofs=nlohmann::json::parse(v.at("IndividualUserProofsV1").at("value").get<std::string>());
        if(!proofs.is_object()||proofs.size()!=2||proofs.at("magic")!="RBUACCT1"||!proofs.at("sids").is_array())return WindowsBootstrapReason::IndividualUser;
        std::set<std::string> proved;
        for(const auto& sid:proofs.at("sids")){const auto s=sid.get<std::string>();if(!isCanonicalWindowsUserSid(s)||!proved.insert(s).second)return WindowsBootstrapReason::IndividualUser;}
        // Retained proof is authority ONLY from this protected prepared document.
        // System/session-0 does not need an interactive user or reachable DC.
        // Preserve the per-SID degrade rule: disabled/removed accounts are not
        // authority for requests, but must not prevent other users/recovery.
        (void)projectWindowsActiveUsers(d.policy,[&](std::string_view sid){auto e=o.individual(sid);
            e.retainedUserProof=proved.contains(std::string(sid));return individualWindowsUserAdmitted(e);});
        return WindowsBootstrapReason::None;
    }catch(...){return WindowsBootstrapReason::PreparedDocument;}
}
bool inspectWindowsBootstrapNamespace(const std::filesystem::path& identity,std::wstring* aclRefusalDetail) noexcept {
    try {
        const auto root=identity.parent_path();if(root.filename()!=L"DevourAgent"||identity.filename()!=L"identity")return false;
        const auto held=holdWindowsProtectedPath(root/L".devour-agent-namespace-v1",false,aclRefusalDetail);if(!held)return false;
        // Keep the complete marker chain held. ProgramData is an ancestor,
        // not a product leaf: its ordinary CreateDirectory ACE is permitted.
        // Separately require the namespace itself to have the private DACL.
        const HANDLE rootHandle=CreateFileW(root.c_str(),READ_CONTROL|FILE_READ_ATTRIBUTES,
            FILE_SHARE_READ|FILE_SHARE_WRITE,nullptr,OPEN_EXISTING,
            FILE_FLAG_OPEN_REPARSE_POINT|FILE_FLAG_BACKUP_SEMANTICS,nullptr);
        if(rootHandle==INVALID_HANDLE_VALUE)return false;
        PSECURITY_DESCRIPTOR sd{};
        const auto status=GetSecurityInfo(rootHandle,SE_FILE_OBJECT,OWNER_SECURITY_INFORMATION|DACL_SECURITY_INFORMATION,
            nullptr,nullptr,nullptr,nullptr,&sd);
        const bool privateRoot=status==ERROR_SUCCESS&&validWindowsProtectionStateSecurityDescriptor(sd);
        if(sd)LocalFree(sd);CloseHandle(rootHandle);if(!privateRoot)return false;
        std::ifstream marker(root/L".devour-agent-namespace-v1",std::ios::binary);
        std::string text((std::istreambuf_iterator<char>(marker)),{});
        if(text!="RBAGENTNS1:DevourAgent\n")return false;
        if(std::filesystem::exists(identity))return windowsSystemPrivatePath(identity,true);
        return true; // future private child; this check never creates it
    }catch(...){return false;}
}
WindowsBootstrapReason inspectWindowsBootstrapProtectionSnapshotReadOnly(IWindowsProtectionStateFileIo& source,const WindowsClientUserPolicy& policy,WindowsBootstrapProtectionDiagnostic* diagnostic,const bool permitUninstalledOwner) noexcept {
    try {
        struct Snapshot final:IWindowsProtectionStateFileIo {
            IWindowsProtectionStateFileIo& io;
            struct Observation{WindowsProtectionStateFileIoError error{};WindowsProtectionStateReadDiagnostic detail{};};
            Observation floor,record;
            explicit Snapshot(IWindowsProtectionStateFileIo& source):io(source){}
            WindowsProtectionStateFileIoError lock()override{return WindowsProtectionStateFileIoError::None;}
            WindowsProtectionStateFileRead readProtected(WindowsProtectionStateFile f,std::size_t n)override{
                auto result=io.readProtected(f,n);
                (f==WindowsProtectionStateFile::Floor?floor:record)={result.error,result.diagnostic};return result;
            }
            WindowsProtectionStateFileIoError writeAtomicProtected(WindowsProtectionStateFile,std::span<const std::uint8_t>)override{return WindowsProtectionStateFileIoError::LockFailure;}
        } snapshot(source);
        if(diagnostic)*diagnostic={};
        WindowsProtectionStateStore store(snapshot);const auto state=store.loadReadOnly();
        if(state.error==WindowsProtectionStateStoreError::NotFound)return WindowsBootstrapReason::None;
        if(!state.loaded()){
            if(diagnostic){
                diagnostic->store_error=static_cast<unsigned>(state.error);
                const auto& observation=state.issue==WindowsProtectionStateLoadIssue::RecordRead?snapshot.record:snapshot.floor;
                const bool recordIssue=state.issue==WindowsProtectionStateLoadIssue::RecordRead||state.issue==WindowsProtectionStateLoadIssue::RecordCodec||
                    state.issue==WindowsProtectionStateLoadIssue::RecordDigest||state.issue==WindowsProtectionStateLoadIssue::GenerationFloor;
                diagnostic->object=recordIssue?"identity/protection-v2/protection-state-v2.dpapi":"identity/protection-v2/protection-floor-v2.dpapi";
                switch(state.issue){
                case WindowsProtectionStateLoadIssue::FloorCodec:diagnostic->operation="FloorCodec";break;
                case WindowsProtectionStateLoadIssue::FloorIncomplete:diagnostic->operation="FloorIncomplete";break;
                case WindowsProtectionStateLoadIssue::RecordCodec:diagnostic->operation="RecordCodec";break;
                case WindowsProtectionStateLoadIssue::RecordDigest:diagnostic->operation="RecordDigest";break;
                case WindowsProtectionStateLoadIssue::GenerationFloor:diagnostic->operation="GenerationFloor";break;
                default:{
                    diagnostic->io_error=static_cast<unsigned>(observation.error);diagnostic->win32_error=observation.detail.win32Error;
                    switch(observation.detail.operation){
                    case WindowsProtectionStateReadOperation::Lock:diagnostic->operation="Lock";break;
                    case WindowsProtectionStateReadOperation::Ancestors:diagnostic->operation="Ancestors";break;
                    case WindowsProtectionStateReadOperation::ParentPath:diagnostic->object="identity/protection-v2";diagnostic->operation="ParentPath";break;
                    case WindowsProtectionStateReadOperation::IdentityDirectory:diagnostic->object="identity";diagnostic->operation="PrivateMetadata";break;
                    case WindowsProtectionStateReadOperation::StateDirectory:diagnostic->object="identity/protection-v2";diagnostic->operation="PrivateMetadata";break;
                    case WindowsProtectionStateReadOperation::Open:diagnostic->operation="Open";break;
                    case WindowsProtectionStateReadOperation::ObjectMetadata:diagnostic->operation="PrivateMetadata";break;
                    case WindowsProtectionStateReadOperation::Size:diagnostic->operation="Size";break;
                    case WindowsProtectionStateReadOperation::Read:diagnostic->operation="Read";break;
                    case WindowsProtectionStateReadOperation::Unprotect:diagnostic->operation="Unprotect";break;
                    case WindowsProtectionStateReadOperation::PlaintextSize:diagnostic->operation="PlaintextSize";break;
                    case WindowsProtectionStateReadOperation::None:diagnostic->operation=recordIssue?"RecordRead":"FloorRead";break;
                    }break;
                }}
            }
            return WindowsBootstrapReason::ProtectionState;
        }
        const auto& owner=state.record->owner.principalDigest;
        if(std::ranges::any_of(owner,[](auto b){return b!=0;})&&!std::ranges::any_of(policy.knownSids,[&](const auto& sid){return windowsUserPrincipalDigest(sid)==owner;})&&
            !(permitUninstalledOwner && canRetireWindowsUninstalledProtectionOwnerReadOnly(*state.record))){
            if(diagnostic){diagnostic->object="identity/protection-v2/protection-state-v2.dpapi";diagnostic->operation="OwnerScope";}
            return WindowsBootstrapReason::OwnerScope;
        }
        return WindowsBootstrapReason::None;
    }catch(...){if(diagnostic){*diagnostic={};diagnostic->operation="SnapshotException";}return WindowsBootstrapReason::ProtectionState;}
}
WindowsBootstrapReason inspectWindowsBootstrapProtectionReadOnly(const std::filesystem::path& root,const WindowsClientUserPolicy& policy,WindowsBootstrapProtectionDiagnostic* diagnostic,const bool permitUninstalledOwner) noexcept {
    try {
        struct NativeSnapshot final:IWindowsProtectionStateFileIo {
            WindowsProtectionStateFileIo io;explicit NativeSnapshot(const std::filesystem::path& root):io(root){}
            WindowsProtectionStateFileIoError lock()override{return WindowsProtectionStateFileIoError::LockFailure;}
            WindowsProtectionStateFileRead readProtected(WindowsProtectionStateFile f,std::size_t n)override{return io.readOnlySnapshotProtected(f,n);}
            WindowsProtectionStateFileIoError writeAtomicProtected(WindowsProtectionStateFile,std::span<const std::uint8_t>)override{return WindowsProtectionStateFileIoError::LockFailure;}
        } snapshot(root);
        return inspectWindowsBootstrapProtectionSnapshotReadOnly(snapshot,policy,diagnostic,permitUninstalledOwner);
    }catch(...){if(diagnostic){*diagnostic={};diagnostic->operation="SnapshotException";}return WindowsBootstrapReason::ProtectionState;}
}
WindowsBootstrapReason inspectWindowsPreparedBootstrap(const WindowsPreparedBootstrap& d,bool permitIdentityRead,const WindowsOpenVpnPreflightTrust* trust,WindowsBootstrapProtectionDiagnostic* diagnostic,const bool permitUninstalledOwner) noexcept {
    auto* aclDetail=diagnostic?&diagnostic->aclDetail:nullptr;
    if(aclDetail)aclDetail->clear();
    if(!inspectWindowsBootstrapNamespace(d.root/L"identity",aclDetail))return WindowsBootstrapReason::Namespace;
    if(!WindowsClientUserScopeRouter::inspectBootstrapReceiptsReadOnly(d.root/L"identity",d.policy))return WindowsBootstrapReason::ScopeReceipt;
    const auto protection=inspectWindowsBootstrapProtectionReadOnly(d.root/L"identity",d.policy,diagnostic,permitUninstalledOwner);
    if(protection!=WindowsBootstrapReason::None)return protection;
    if(permitIdentityRead&&!WindowsClientUserScopeRouter::inspectBootstrapIdentitiesReadOnly(d.root/L"identity",d.policy))return WindowsBootstrapReason::Identity;
    return validateWindowsPreparedBootstrap(d,{
        .privateDirectory=[&](const auto& p){return p==d.root||inspectWindowsBootstrapNamespace(p,aclDetail);},
        .pinnedFile=[&](const auto& p,std::string_view hash){const auto hold=holdWindowsProtectedPath(p,false,aclDetail);const auto actual=hold?fileSha256(p):std::nullopt;return actual&&sha256Equals(*actual,hash);},
        .individual=[](std::string_view sid){return observeWindowsIndividualUser(sid);},
        .protectedText=[&](const auto& path){return readWindowsProtectedBootstrapDocument(path,aclDetail);},
        .fileSize=[&](const auto& path)->std::optional<std::uint64_t>{const auto held=holdWindowsProtectedPath(path,false,aclDetail);std::error_code e;const auto n=held?std::filesystem::file_size(path,e):0;return held&&!e?std::optional<std::uint64_t>{n}:std::nullopt;},
        .pendingPathSafe=[&](const auto& path){
            for(auto p=path;!p.empty();p=p.parent_path()){
                const auto attributes=GetFileAttributesW(p.c_str());
                if(attributes!=INVALID_FILE_ATTRIBUTES)return bool(holdWindowsProtectedPath(p,(attributes&FILE_ATTRIBUTE_DIRECTORY)!=0,aclDetail));
                const auto error=GetLastError();if(error!=ERROR_FILE_NOT_FOUND&&error!=ERROR_PATH_NOT_FOUND)return false;
                if(p==p.root_path())break;
            }return false;
        }
    },trust);
}
std::optional<std::string> readWindowsProtectedBootstrapDocument(const std::filesystem::path& p,std::wstring* aclRefusalDetail) noexcept {
    try {const auto held=holdWindowsProtectedPath(p,false,aclRefusalDetail);if(!held||std::filesystem::file_size(p)>131072)return {};
        std::ifstream f(p,std::ios::binary);if(!f)return {};return std::string((std::istreambuf_iterator<char>(f)),{});
    }catch(...){return {};}
}
} // namespace devour::agent
#endif
