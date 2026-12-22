// Privileged MSI boundary. Public CustomActionData is an attempt UUID only for
// transaction/cleanup actions; executable paths and pins never come from it.
#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#define UNICODE
#define _UNICODE
#include <windows.h>
#include <msi.h>
#include <msiquery.h>
#include <tlhelp32.h>
#include <shlobj.h>
#include <shellapi.h>
#include <string>
#include <string_view>
#include <vector>
#include <algorithm>
#include <array>
#include <sddl.h>
#include <aclapi.h>
#include <filesystem>
#include <cstring>
#include <bcrypt.h>
#include <nlohmann/json.hpp>
#include <map>
#include <optional>
#include <set>
#include <optional>
#include <utility>
#include <cstdint>
#include "DevourMsiGuardContract.h"
#include "DesktopUpdateHandoff.h"
#include "InteractiveUserLaunch.h"
#include "InstallerFailureAdvice.h"
#include "InstallerCleanupPolicy.h"
#include "WindowsMinimumBuild.h"
#include "WindowsInstallerAcl.h"

namespace {
struct Msi {MSIHANDLE h{};~Msi(){if(h)MsiCloseHandle(h);} operator MSIHANDLE()const{return h;}};
std::wstring property(MSIHANDLE h,const wchar_t* key){DWORD n=0;wchar_t x{};MsiGetPropertyW(h,key,&x,&n);if(n>32767)throw 1;std::wstring s(n+1,L'\0');++n;if(MsiGetPropertyW(h,key,s.data(),&n)!=ERROR_SUCCESS)throw 1;s.resize(n);return s;}
std::wstring field(MSIHANDLE db,const std::wstring& query){Msi view,record;if(MsiDatabaseOpenViewW(db,query.c_str(),&view.h)!=ERROR_SUCCESS||MsiViewExecute(view,0)!=ERROR_SUCCESS||MsiViewFetch(view,&record.h)!=ERROR_SUCCESS)throw 1;DWORD n=0;wchar_t x{};MsiRecordGetStringW(record,1,&x,&n);if(n>32767)throw 1;std::wstring s(n+1,L'\0');++n;if(MsiRecordGetStringW(record,1,s.data(),&n)!=ERROR_SUCCESS)throw 1;s.resize(n);Msi extra;if(MsiViewFetch(view,&extra.h)!=ERROR_NO_MORE_ITEMS)throw 1;return s;}
std::wstring authored(MSIHANDLE db,const wchar_t* key){return field(db,std::wstring(L"SELECT `Value` FROM `Property` WHERE `Property`='")+key+L"'");}
bool guid(const std::wstring& s){GUID g{};return s.size()==38&&s.front()==L'{'&&s.back()==L'}'&&CLSIDFromString(s.c_str(),&g)==S_OK;}
bool leaf(const std::wstring& s){return !s.empty()&&s.size()<=96&&s!=L"."&&s!=L".."&&std::all_of(s.begin(),s.end(),[](wchar_t c){return (c>=L'a'&&c<=L'z')||(c>=L'A'&&c<=L'Z')||(c>=L'0'&&c<=L'9')||c==L'-'||c==L'_'||c==L'.';});}
bool same(const std::wstring&a,const std::wstring&b){return CompareStringOrdinal(a.c_str(),-1,b.c_str(),-1,TRUE)==CSTR_EQUAL;}
bool userSid(const std::wstring& s){if(s.size()<16||s.size()>184||!std::all_of(s.begin(),s.end(),[](wchar_t c){return c==L'S'||c==L'-'||(c>=L'0'&&c<=L'9');}))return false;PSID raw{};if(!ConvertStringSidToSidW(s.c_str(),&raw))return false;LPWSTR canonical{};bool ok=ConvertSidToStringSidW(raw,&canonical)&&s==canonical&&*GetSidSubAuthorityCount(raw)==5;auto* authority=GetSidIdentifierAuthority(raw);for(size_t i=0;i<5;i++)ok=ok&&authority->Value[i]==0;if(ok){const bool local=authority->Value[5]==5&&*GetSidSubAuthority(raw,0)==21,entra=authority->Value[5]==12&&*GetSidSubAuthority(raw,0)==1;ok=local||entra;bool nonzero=false;for(DWORD i=1;i<5&&ok;i++){DWORD value=*GetSidSubAuthority(raw,i);nonzero=nonzero||value!=0;if(local&&value==0)ok=false;}ok=ok&&nonzero;}if(canonical)LocalFree(canonical);LocalFree(raw);return ok;}
void message(MSIHANDLE h,const std::wstring& text,INSTALLMESSAGE kind){Msi r;r.h=MsiCreateRecord(0);if(!r.h)throw 1;MsiRecordSetStringW(r,0,text.c_str());MsiProcessMessage(h,kind,r);}
UINT refuse(MSIHANDLE h,const wchar_t* code,const wchar_t* detail){MsiSetPropertyW(h,L"DevourFailureReason",code);message(h,std::wstring(L"RB_INSTALL_FAILURE_CODE: ")+code+L"; "+detail,INSTALLMESSAGE_INFO);message(h,devour::installer::plainInstallFailure(code),static_cast<INSTALLMESSAGE>(INSTALLMESSAGE_ERROR|MB_OK|MB_ICONERROR));return ERROR_INSTALL_FAILURE;}

bool waitForDesktopUpdateExit(MSIHANDLE h)
{
    const auto identity = property(h, L"DEVOUR_UPDATE_GUI_PROCESS");
    if (identity.empty()) return true;
    const auto targetSid = property(h, L"DEVOUR_TARGET_USER_SID");
    if (!userSid(targetSid)) return false;
    const auto separator = identity.find(L':');
    if (separator == 0 || separator > 10 || separator + 1 == identity.size() || identity.size() > 31 ||
        identity.find_first_not_of(L"0123456789:", 0) != std::wstring::npos ||
        identity.find(L':', separator + 1) != std::wstring::npos) return false;
    const auto pid = std::stoul(identity.substr(0, separator));
    const auto expectedCreation = std::stoull(identity.substr(separator + 1));
    if (!pid || !expectedCreation) return false;
    const auto process = OpenProcess(SYNCHRONIZE | PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
    if (process) {
        FILETIME created{}, exited{}, kernel{}, user{};
        const bool queried = GetProcessTimes(process, &created, &exited, &kernel, &user) != FALSE;
        const auto observedCreation = (static_cast<ULONGLONG>(created.dwHighDateTime) << 32) | created.dwLowDateTime;
        const bool exitedOrReused = queried && (expectedCreation != observedCreation ||
            WaitForSingleObject(process, 30'000) == WAIT_OBJECT_0);
        CloseHandle(process);
        if (!exitedOrReused) return false;
    } else if (GetLastError() != ERROR_INVALID_PARAMETER) {
        return false;
    }
    // The owner GUI has to acknowledge cutover even if it already exited.
    return devour::installer::desktopUpdateExitAcknowledged(targetSid, identity);
}
#ifdef DEVOUR_MSI_GUARD_TEST
std::wstring guardTestProgramFiles;
#endif
std::wstring known(REFKNOWNFOLDERID id){
#ifdef DEVOUR_MSI_GUARD_TEST
 if(IsEqualGUID(id,FOLDERID_ProgramFiles)&&!guardTestProgramFiles.empty())return guardTestProgramFiles;
#endif
 PWSTR raw{};if(SHGetKnownFolderPath(id,0,nullptr,&raw)!=S_OK||!raw)throw 1;std::wstring s(raw);CoTaskMemFree(raw);return s;}
std::array<unsigned,3> version(const std::wstring& s){std::array<unsigned,3> result{};size_t pos=0;for(size_t i=0;i<3;i++){size_t start=pos;while(pos<s.size()&&s[pos]>=L'0'&&s[pos]<=L'9'){result[i]=result[i]*10+static_cast<unsigned>(s[pos++]-L'0');if(result[i]>(i==2?65535U:255U))throw 1;}if(pos==start)throw 1;if(i<2){if(pos==s.size()||s[pos++]!=L'.')throw 1;}}if(pos!=s.size())throw 1;return result;}
std::wstring productVersion(const std::wstring& code){DWORD size=0;wchar_t x{};MsiGetProductInfoExW(code.c_str(),nullptr,MSIINSTALLCONTEXT_MACHINE,INSTALLPROPERTY_VERSIONSTRING,&x,&size);if(size>128)throw 1;std::wstring s(size+1,L'\0');++size;if(MsiGetProductInfoExW(code.c_str(),nullptr,MSIINSTALLCONTEXT_MACHINE,INSTALLPROPERTY_VERSIONSTRING,s.data(),&size)!=ERROR_SUCCESS)throw 1;s.resize(size);return s;}
struct UpgradePolicy {bool sameVersionUpgrade{};bool sameVersionDowngrade{};};
enum class RelatedProduct {Repair,Upgrade,Downgrade,Unmatched};
// Only immutable Upgrade rows decide equality; public WIX_* flags never do.
UpgradePolicy immutableUpgradePolicy(MSIHANDLE db,const std::wstring& upgrade,const std::wstring& ours){
 auto value=[&](const wchar_t* column,const wchar_t* action){return field(db,std::wstring(L"SELECT `")+column+L"` FROM `Upgrade` WHERE `ActionProperty`='"+action+L"'");};
 auto flags=[&](const wchar_t* action){const auto s=value(L"Attributes",action);if(s.empty()||s.size()>5||!std::all_of(s.begin(),s.end(),[](wchar_t c){return c>=L'0'&&c<=L'9';}))throw 1;return std::stoul(s);};
 constexpr auto up=L"WIX_UPGRADE_DETECTED",down=L"WIX_DOWNGRADE_DETECTED";
 if(!same(value(L"UpgradeCode",up),upgrade)||!same(value(L"UpgradeCode",down),upgrade)||!value(L"VersionMin",up).empty()||version(value(L"VersionMax",up))!=version(ours)||version(value(L"VersionMin",down))!=version(ours)||!value(L"VersionMax",down).empty())throw 1;
 const auto uf=flags(up),df=flags(down);
 if((uf&2U)||(df&2U)==0)throw 1; // upgrade removes; downgrade detects only
 UpgradePolicy policy{.sameVersionUpgrade=(uf&512U)!=0,.sameVersionDowngrade=(df&256U)!=0};
 if(policy.sameVersionUpgrade&&policy.sameVersionDowngrade)throw 1;
 return policy;
}
RelatedProduct classifyRelatedProduct(const std::array<unsigned,3>& installed,const std::array<unsigned,3>& ours,bool sameProduct,const UpgradePolicy& policy){
 if(sameProduct)return RelatedProduct::Repair;
 if(installed<ours||(installed==ours&&policy.sameVersionUpgrade))return RelatedProduct::Upgrade;
 if(installed>ours||(installed==ours&&policy.sameVersionDowngrade))return RelatedProduct::Downgrade;
 return RelatedProduct::Unmatched;
}
bool needsEarlyUpgradeRelocation(const std::array<unsigned,3>& installed,const std::array<unsigned,3>& incoming) noexcept {
 const std::array<unsigned,3> currentLayout{0,6,11};
 return installed<currentLayout||installed>=incoming;
}
const wchar_t* secondSequenceLiteral(std::wstring_view value) noexcept {
 if(value.empty())return L"absent";
 if(value==L"0")return L"0";
 if(value==L"1")return L"1";
 return L"invalid";
}
struct Handle{HANDLE h{INVALID_HANDLE_VALUE};~Handle(){if(h!=INVALID_HANDLE_VALUE)CloseHandle(h);}};
// Explicit owner is required even under a protected directory: elevated
// domain users may have TokenOwner=their individual SID.
struct ProtectedFileSecurity {
 PSECURITY_DESCRIPTOR descriptor{};
 SECURITY_ATTRIBUTES attributes{sizeof(SECURITY_ATTRIBUTES),nullptr,FALSE};
 ProtectedFileSecurity(){if(!ConvertStringSecurityDescriptorToSecurityDescriptorW(L"O:BAG:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)",SDDL_REVISION_1,&descriptor,nullptr))throw 1;attributes.lpSecurityDescriptor=descriptor;}
 ~ProtectedFileSecurity(){if(descriptor)LocalFree(descriptor);}
 ProtectedFileSecurity(const ProtectedFileSecurity&)=delete;ProtectedFileSecurity& operator=(const ProtectedFileSecurity&)=delete;
};
bool trustedSid(PSID s){if(!s||!IsValidSid(s))return false;for(const auto* text:{L"S-1-5-18",L"S-1-5-32-544",L"S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464"}){PSID p{};if(!ConvertStringSidToSidW(text,&p))return false;const bool equal=EqualSid(s,p);LocalFree(p);if(equal)return true;}return false;}
bool immutableVolumeRoot(const std::wstring& p,HANDLE h){wchar_t fs[32]{};DWORD serial{},max{},flags{};FILE_ID_INFO id{};ULONGLONG low{},high{};if(p.size()!=3||p[1]!=L':'||p[2]!=L'\\'||GetDriveTypeW(p.c_str())!=DRIVE_FIXED||!GetVolumeInformationByHandleW(h,nullptr,0,&serial,&max,&flags,fs,32)||std::wstring(fs)!=L"NTFS"||!GetFileInformationByHandleEx(h,FileIdInfo,&id,sizeof(id)))return false;memcpy(&low,id.FileId.Identifier,8);memcpy(&high,id.FileId.Identifier+8,8);return (low&0x0000FFFFFFFFFFFFULL)==5&&high==0;}
bool safeDescriptor(PSECURITY_DESCRIPTOR sd,bool parent,bool immutable=false){
 PSID owner{};PACL dacl{};BOOL present{},defaulted{};
 if(!sd||!IsValidSecurityDescriptor(sd)||!GetSecurityDescriptorOwner(sd,&owner,&defaulted)||!GetSecurityDescriptorDacl(sd,&present,&dacl,&defaulted)||!present)return false;
 return devour::installer::acl::inspectDescriptor(owner,dacl,immutable?devour::installer::acl::Scope::VolumeRoot:parent?devour::installer::acl::Scope::Ancestor:devour::installer::acl::Scope::Own).allowed;
}
bool safe(HANDLE h,bool parent,bool immutable=false,const std::wstring& path={},std::wstring* detail=nullptr){FILE_ATTRIBUTE_TAG_INFO tag{};if(h==INVALID_HANDLE_VALUE||!GetFileInformationByHandleEx(h,FileAttributeTagInfo,&tag,sizeof(tag))||(tag.FileAttributes&FILE_ATTRIBUTE_REPARSE_POINT))return false;
 PSECURITY_DESCRIPTOR sd{};if(GetSecurityInfo(h,SE_FILE_OBJECT,OWNER_SECURITY_INFORMATION|DACL_SECURITY_INFORMATION,nullptr,nullptr,nullptr,nullptr,&sd)!=ERROR_SUCCESS)return false;
 const auto result=devour::installer::acl::inspectSecurityDescriptor(sd,immutable?devour::installer::acl::Scope::VolumeRoot:parent?devour::installer::acl::Scope::Ancestor:devour::installer::acl::Scope::Own);
 if(detail&&!result.allowed)*detail=devour::installer::acl::diagnostic(path,result);LocalFree(sd);return result.allowed;
}
bool protectedInstallChain(const std::wstring& root,std::wstring* detail=nullptr){
 std::vector<std::filesystem::path> paths;auto leaf=std::filesystem::path(root).lexically_normal();if(leaf.filename().empty())leaf=leaf.parent_path();
 for(auto p=leaf;;p=p.parent_path()){paths.push_back(p);if(p==p.root_path())break;}std::reverse(paths.begin(),paths.end());
 std::vector<HANDLE> handles;struct Cleanup{std::vector<HANDLE>& h;~Cleanup(){for(auto v:h)CloseHandle(v);}} cleanup{handles};
 for(size_t i=0;i<paths.size();i++){
  const auto h=CreateFileW(paths[i].c_str(),READ_CONTROL|FILE_READ_ATTRIBUTES,FILE_SHARE_READ|FILE_SHARE_WRITE,nullptr,OPEN_EXISTING,FILE_FLAG_OPEN_REPARSE_POINT|FILE_FLAG_BACKUP_SEMANTICS,nullptr);
  if(h==INVALID_HANDLE_VALUE&&i+1==paths.size()&&(GetLastError()==ERROR_FILE_NOT_FOUND||GetLastError()==ERROR_PATH_NOT_FOUND))break;
  if(h!=INVALID_HANDLE_VALUE)handles.push_back(h);const bool volume=immutableVolumeRoot(paths[i].wstring(),h);
  if(!safe(h,i+1<paths.size()||volume,volume,paths[i].wstring(),detail))return false;
 }
 return true;
}
bool safeScriptFile(HANDLE h){FILE_ATTRIBUTE_TAG_INFO tag{};return h!=INVALID_HANDLE_VALUE&&GetFileInformationByHandleEx(h,FileAttributeTagInfo,&tag,sizeof(tag))&&!(tag.FileAttributes&FILE_ATTRIBUTE_DIRECTORY)&&safe(h,false);}
bool knownInstallFailureCode(std::string_view code){
 constexpr std::string_view allowed[]={
  "RB_INSTALL_FAILED",
  "RB_CLIENT_REBOOT_REQUIRED",
  "RB_PROVISION_FAILED",
  "RB_ACCOUNT_NOT_INDIVIDUAL",
  "RB_ACCOUNT_PROOF_CORRUPT",
  "RB_TARGET_USER_REQUIRED",
  "RB_TARGET_USER_INVALID",
  "RB_INSTALL_NOT_ACKNOWLEDGED",
  "RB_INSTALL_LOG_UNSAFE",
  "RB_CUTOVER_PREFLIGHT",
  "RB_PREFLIGHT_BOOTSTRAP",
  "RB_CUTOVER_RECEIPT",
  "RB_CUTOVER_STOP",
  "RB_CUTOVER_OWNED_CLEANUP",
  "RB_CUTOVER_HELPER_REMOVE",
  "RB_CUTOVER_AGENT_COPY",
  "RB_CUTOVER_REGISTRY",
  "RB_CUTOVER_HISTORY",
  "RB_CUTOVER_SCM",
  "RB_AGENT_START_FAILED",
  "RB_AGENT_IMAGE_ACCESS",
  "RB_AGENT_ADMISSION",
  "RB_OPENVPN_CANDIDATE",
  "RB_OPENVPN_EXISTING_REQUIRED",
  "RB_OPENVPN_INSTALL_FAILED",
  "RB_OPENVPN_VERIFY_FAILED",
  "RB_OPENVPN_ADAPTER_REFUSED",
  "RB_OPENVPN_INTENT",
  "RB_PREFLIGHT_SCRATCH",
 };
 return std::find(std::begin(allowed),std::end(allowed),code)!=std::end(allowed);
}
std::wstring decodeInstallFailureBytes(std::string_view bytes){
 if(bytes.empty()||bytes.size()>4096||bytes.find("\"magic\":\"RBINSTALLRESULT1\"")==bytes.npos)return L"RB_INSTALL_SCRIPT_FAILED";
 // The first line is the immutable typed primary; later lines are bounded
 // auxiliary outcomes and cannot supply/replace a primary field.
 bytes=bytes.substr(0,bytes.find('\n'));
 if(bytes.empty()||bytes.find("\"magic\":\"RBINSTALLRESULT1\"")==bytes.npos)return L"RB_INSTALL_SCRIPT_FAILED";
 if(bytes.find("\"state\":\"PENDING\"")!=bytes.npos)return L"RB_INSTALL_SCRIPT_FAILED";
 if(bytes.find("\"state\":")!=bytes.npos&&bytes.find("\"state\":\"TERMINAL\"")==bytes.npos)return L"RB_INSTALL_SCRIPT_FAILED";
 if(bytes.front()!='{'||bytes.back()!='}')return L"RB_INSTALL_SCRIPT_FAILED";
 const std::string key="\"code\":\"";auto start=bytes.find(key);if(start==bytes.npos||bytes.find(key,start+key.size())!=bytes.npos)return L"RB_INSTALL_SCRIPT_FAILED";start+=key.size();auto end=bytes.find('"',start);if(end==bytes.npos||end-start>64)return L"RB_INSTALL_SCRIPT_FAILED";auto code=bytes.substr(start,end-start);if(!code.starts_with("RB_")||!std::all_of(code.begin(),code.end(),[](char c){return (c>='A'&&c<='Z')||(c>='0'&&c<='9')||c=='_';}))return L"RB_INSTALL_SCRIPT_FAILED";
 if(!knownInstallFailureCode(code))return L"RB_INSTALL_SCRIPT_FAILED";
 std::wstring result(code.begin(),code.end());
 const std::string reason="\"bootstrap_reason\":";start=bytes.find(reason);
 if(start==bytes.npos)return L"RB_INSTALL_SCRIPT_FAILED";
 if(start!=bytes.npos){if(bytes.find(reason,start+reason.size())!=bytes.npos)return L"RB_INSTALL_SCRIPT_FAILED";
  start+=reason.size();end=bytes.find_first_of(",}",start);if(end==bytes.npos||end==start||end-start>2)return L"RB_INSTALL_SCRIPT_FAILED";
  unsigned value{};for(char c:bytes.substr(start,end-start)){if(c<'0'||c>'9')return L"RB_INSTALL_SCRIPT_FAILED";value=value*10+static_cast<unsigned>(c-'0');}
  const wchar_t* codes[]={L"RB_BOOT_OK",L"RB_BOOT_DOCUMENT",L"RB_BOOT_CONFIGURATION",L"RB_BOOT_POLICY",L"RB_BOOT_INDIVIDUAL_USER",L"RB_BOOT_NAMESPACE",L"RB_BOOT_PIN",L"RB_BOOT_IDENTITY",L"RB_BOOT_USER_SCOPES",L"RB_BOOT_PROTECTION_STATE",L"RB_BOOT_OWNER_SCOPE",L"RB_BOOT_RUNTIME_INITIALIZATION",L"RB_BOOT_RUNTIME_RECOVERY",L"RB_BOOT_PIPE",L"RB_BOOT_ENVIRONMENT",L"RB_BOOT_SCOPE_RECEIPT"};
  if(value>15)return L"RB_INSTALL_SCRIPT_FAILED";
  if(bytes.find("\"state\":")!=bytes.npos&&bytes!="{\"magic\":\"RBINSTALLRESULT1\",\"state\":\"TERMINAL\",\"code\":\""+std::string(code)+"\",\"bootstrap_reason\":"+std::to_string(value)+"}")return L"RB_INSTALL_SCRIPT_FAILED";
  if(value)result+=std::wstring(L"/")+codes[value];
 }
 return result;
}
std::wstring scriptFailureCode(MSIHANDLE h){
 const auto attempt=property(h,L"DevourInstallAttempt");if(!guid(attempt))return L"RB_INSTALL_SCRIPT_FAILED";
 auto id=attempt.substr(1,36);const auto pf=known(FOLDERID_ProgramFiles),root=pf+L"\\DevourInstallLogs";
 std::vector<HANDLE> held;struct Cleanup{std::vector<HANDLE>& h;~Cleanup(){for(auto x:h)CloseHandle(x);}} cleanup{held};
 std::vector<std::wstring> dirs;for(auto p=std::filesystem::path(root);;p=p.parent_path()){dirs.push_back(p.wstring());if(p==p.root_path())break;}std::reverse(dirs.begin(),dirs.end());for(const auto& dir:dirs){auto handle=CreateFileW(dir.c_str(),READ_CONTROL|FILE_READ_ATTRIBUTES,FILE_SHARE_READ|FILE_SHARE_WRITE,nullptr,OPEN_EXISTING,FILE_FLAG_OPEN_REPARSE_POINT|FILE_FLAG_BACKUP_SEMANTICS,nullptr);if(handle!=INVALID_HANDLE_VALUE)held.push_back(handle);const bool volume=immutableVolumeRoot(dir,handle);if(!safe(handle,!same(dir,root)||volume,volume))return L"RB_INSTALL_SCRIPT_FAILED";}
 Handle file;file.h=CreateFileW((root+L"\\"+id+L".json").c_str(),GENERIC_READ|READ_CONTROL,FILE_SHARE_READ,nullptr,OPEN_EXISTING,FILE_FLAG_OPEN_REPARSE_POINT,nullptr);if(!safe(file.h,false))return L"RB_INSTALL_SCRIPT_FAILED";
 LARGE_INTEGER size{};if(!GetFileSizeEx(file.h,&size)||size.QuadPart<=0||size.QuadPart>4096)return L"RB_INSTALL_SCRIPT_FAILED";std::string bytes(static_cast<size_t>(size.QuadPart),'\0');DWORD n{};if(!ReadFile(file.h,bytes.data(),static_cast<DWORD>(bytes.size()),&n,nullptr)||n!=bytes.size())return L"RB_INSTALL_SCRIPT_FAILED";
 return decodeInstallFailureBytes(bytes);
}

struct NativeFailure {
 std::wstring code,operation,path;DWORD error;
};
[[noreturn]] void nativeFailure(const wchar_t* code,const wchar_t* operation,const std::wstring& path,DWORD error=GetLastError()){
 throw NativeFailure{code,operation,path,error?error:ERROR_ACCESS_DENIED};
}
std::string utf8(const std::wstring& value){
 if(value.empty())return {};const int n=WideCharToMultiByte(CP_UTF8,WC_ERR_INVALID_CHARS,value.data(),static_cast<int>(value.size()),nullptr,0,nullptr,nullptr);
 if(n<=0)throw 1;std::string result(static_cast<size_t>(n),'\0');if(WideCharToMultiByte(CP_UTF8,WC_ERR_INVALID_CHARS,value.data(),static_cast<int>(value.size()),result.data(),n,nullptr,nullptr)!=n)throw 1;return result;
}
std::wstring wide(std::string_view value){
 if(value.empty())return {};const int n=MultiByteToWideChar(CP_UTF8,MB_ERR_INVALID_CHARS,value.data(),static_cast<int>(value.size()),nullptr,0);
 if(n<=0)throw 1;std::wstring result(static_cast<size_t>(n),L'\0');if(MultiByteToWideChar(CP_UTF8,MB_ERR_INVALID_CHARS,value.data(),static_cast<int>(value.size()),result.data(),n)!=n)throw 1;return result;
}
std::string attemptId(std::wstring raw){
 // MSI's native GUID property has braces; bridge metadata uses canonical D.
 if(raw.size()==38&&raw.front()==L'{'&&raw.back()==L'}')raw=raw.substr(1,36);
 for(auto& c:raw)if(c>=L'A'&&c<=L'F')c+=L'a'-L'A';
 const auto value=utf8(raw);if(!devour::installer::canonicalAttempt(value))nativeFailure(L"RB_MSI_ATTEMPT_REFUSED",L"ValidateAttempt",L"CustomActionData",ERROR_INVALID_DATA);return value;
}
struct RetainedPaths {
 std::vector<HANDLE> handles;
 RetainedPaths()=default;RetainedPaths(const RetainedPaths&)=delete;RetainedPaths& operator=(const RetainedPaths&)=delete;
  ~RetainedPaths(){for(const auto h:handles)if(h!=INVALID_HANDLE_VALUE)CloseHandle(h);}
 HANDLE add(HANDLE h){handles.push_back(h);return h;}
};
bool isMissing(DWORD error){return error==ERROR_FILE_NOT_FOUND||error==ERROR_PATH_NOT_FOUND;}
bool retainDirectoryChain(RetainedPaths& retained,const std::wstring& path,bool allowMissing=false,bool finalAncestor=false){
 std::vector<std::filesystem::path> parts;auto current=std::filesystem::path(path).lexically_normal();
 if(current.filename().empty())current=current.parent_path();
 for(;;current=current.parent_path()){parts.push_back(current);if(current==current.root_path())break;}
 std::reverse(parts.begin(),parts.end());
 for(size_t i=0;i<parts.size();++i){
  const auto h=CreateFileW(parts[i].c_str(),READ_CONTROL|FILE_READ_ATTRIBUTES,FILE_SHARE_READ|FILE_SHARE_WRITE,nullptr,OPEN_EXISTING,FILE_FLAG_OPEN_REPARSE_POINT|FILE_FLAG_BACKUP_SEMANTICS,nullptr);
  if(h==INVALID_HANDLE_VALUE){const auto e=GetLastError();if(allowMissing&&isMissing(e))return false;nativeFailure(L"RB_MSI_PATH_REFUSED",L"OpenDirectory",parts[i].wstring(),e);}
  retained.add(h);FILE_ATTRIBUTE_TAG_INFO tag{};
  const bool volume=immutableVolumeRoot(parts[i].wstring(),h);
  // Ancestors may allow creating unrelated children. They may never permit
  // replacement/deletion of this already retained canonical child.
  std::wstring detail;
  if(!GetFileInformationByHandleEx(h,FileAttributeTagInfo,&tag,sizeof(tag))||!(tag.FileAttributes&FILE_ATTRIBUTE_DIRECTORY)||!safe(h,i+1<parts.size()||volume||finalAncestor,volume,parts[i].wstring(),&detail))
   nativeFailure(L"RB_MSI_PATH_REFUSED",(L"VerifyDirectoryDescriptor; "+detail).c_str(),parts[i].wstring(),ERROR_ACCESS_DENIED);
 }
 return true;
}
HANDLE retainFile(RetainedPaths& retained,const std::wstring& path,bool allowMissing=false){
 const auto h=CreateFileW(path.c_str(),GENERIC_READ|READ_CONTROL|FILE_READ_ATTRIBUTES,FILE_SHARE_READ,nullptr,OPEN_EXISTING,FILE_FLAG_OPEN_REPARSE_POINT,nullptr);
 if(h==INVALID_HANDLE_VALUE){const auto e=GetLastError();if(allowMissing&&isMissing(e))return INVALID_HANDLE_VALUE;nativeFailure(L"RB_MSI_FILE_REFUSED",L"OpenFile",path,e);}
 retained.add(h);if(!safeScriptFile(h))nativeFailure(L"RB_MSI_FILE_REFUSED",L"VerifyFileDescriptor",path,ERROR_ACCESS_DENIED);return h;
}
HANDLE retainMutableTransaction(RetainedPaths& retained,const std::wstring& path,bool allowMissing){
 // The journal is protected but mutable. The scoped reader closes before the
 // child writer: share-DELETE alone does not make MoveFileEx replacement safe
 // with an open target. Immutable payload handles remain pinned independently.
 const auto h=CreateFileW(path.c_str(),GENERIC_READ|READ_CONTROL|FILE_READ_ATTRIBUTES,FILE_SHARE_READ|FILE_SHARE_WRITE|FILE_SHARE_DELETE,nullptr,OPEN_EXISTING,FILE_FLAG_OPEN_REPARSE_POINT,nullptr);
 if(h==INVALID_HANDLE_VALUE){const auto error=GetLastError();if(allowMissing&&isMissing(error))return h;nativeFailure(L"RB_MSI_TRANSACTION_REFUSED",L"OpenTransaction",path,error);}
 retained.add(h);if(!safeScriptFile(h))nativeFailure(L"RB_MSI_TRANSACTION_REFUSED",L"VerifyTransactionDescriptor",path,ERROR_ACCESS_DENIED);return h;
}
struct MutableTransactionRead {
 RetainedPaths retained;HANDLE file;
 MutableTransactionRead(const std::wstring& path,bool allowMissing):file(retainMutableTransaction(retained,path,allowMissing)){}
};
std::string readHeld(HANDLE h,const std::wstring& path,size_t maximum){
 LARGE_INTEGER size{},zero{};if(!GetFileSizeEx(h,&size)||size.QuadPart<=0||static_cast<unsigned long long>(size.QuadPart)>maximum||!SetFilePointerEx(h,zero,nullptr,FILE_BEGIN))
  nativeFailure(L"RB_MSI_DOCUMENT_REFUSED",L"ReadBoundedFile",path,ERROR_INVALID_DATA);
 std::string result(static_cast<size_t>(size.QuadPart),'\0');DWORD read{};
 if(!ReadFile(h,result.data(),static_cast<DWORD>(result.size()),&read,nullptr)||read!=result.size())nativeFailure(L"RB_MSI_DOCUMENT_REFUSED",L"ReadFile",path);
 return result;
}
std::string hashHeld(HANDLE file,const std::wstring& path){
 BCRYPT_ALG_HANDLE algorithm{};BCRYPT_HASH_HANDLE hash{};
 struct Release {BCRYPT_ALG_HANDLE& a;BCRYPT_HASH_HANDLE& h;~Release(){if(h)BCryptDestroyHash(h);if(a)BCryptCloseAlgorithmProvider(a,0);}} cleanup{algorithm,hash};
 DWORD objectSize{},copied{};LARGE_INTEGER zero{};
 if(BCryptOpenAlgorithmProvider(&algorithm,BCRYPT_SHA256_ALGORITHM,nullptr,0)<0||BCryptGetProperty(algorithm,BCRYPT_OBJECT_LENGTH,reinterpret_cast<PUCHAR>(&objectSize),sizeof(objectSize),&copied,0)<0||objectSize>1024*1024)
  nativeFailure(L"RB_MSI_PIN_REFUSED",L"CreateSha256",path,ERROR_INVALID_DATA);
 std::vector<unsigned char> object(objectSize);std::array<unsigned char,65536> buffer{};std::array<unsigned char,32> digest{};
 if(BCryptCreateHash(algorithm,&hash,object.data(),objectSize,nullptr,0,0)<0||!SetFilePointerEx(file,zero,nullptr,FILE_BEGIN))nativeFailure(L"RB_MSI_PIN_REFUSED",L"InitializeSha256",path,ERROR_INVALID_DATA);
 for(;;){DWORD count{};if(!ReadFile(file,buffer.data(),static_cast<DWORD>(buffer.size()),&count,nullptr))nativeFailure(L"RB_MSI_PIN_REFUSED",L"HashReadFile",path);if(!count)break;if(BCryptHashData(hash,buffer.data(),count,0)<0)nativeFailure(L"RB_MSI_PIN_REFUSED",L"HashData",path,ERROR_INVALID_DATA);}
 if(BCryptFinishHash(hash,digest.data(),static_cast<ULONG>(digest.size()),0)<0)nativeFailure(L"RB_MSI_PIN_REFUSED",L"FinishSha256",path,ERROR_INVALID_DATA);
 constexpr char hex[]="0123456789abcdef";std::string result;for(const auto c:digest){result+=hex[c>>4];result+=hex[c&15];}return result;
}

struct MsiRepinFile {
 std::wstring_view id;
 std::wstring_view relative;
};
constexpr MsiRepinFile msiRepinFiles[]={
#define DEVOUR_MSI_REPIN(id, relative, component) {id,relative},
#include "DevourMsiRepinFiles.inc"
#undef DEVOUR_MSI_REPIN
};

struct MsiRepinDigests {
 std::string incoming;
 std::string prior;
};
std::map<std::wstring_view,MsiRepinDigests> parseMsiRepinPins(std::wstring_view pins,bool includesPrior){
 std::map<std::wstring_view,MsiRepinDigests> digests;
 while(!pins.empty()){
  const auto separator=pins.find(L',');
  const auto entry=pins.substr(0,separator);
  const auto colon=entry.find(L':');
  if(colon==entry.npos)throw 1;
  const auto id=entry.substr(0,colon);
  const auto value=entry.substr(colon+1);
  const auto split=value.find(L':');
  if(includesPrior!=(split!=value.npos))throw 1;
  MsiRepinDigests digest{utf8(std::wstring(value.substr(0,split))),
   includesPrior?utf8(std::wstring(value.substr(split+1))):std::string{}};
  if(!devour::installer::lowerHex(digest.incoming,64)||
     (includesPrior&&!devour::installer::lowerHex(digest.prior,64))||
     std::none_of(std::begin(msiRepinFiles),std::end(msiRepinFiles),[&](const auto& file){return file.id==id;})||
     !digests.emplace(id,digest).second)throw 1;
  if(separator==pins.npos)break;
  if(separator+1==pins.size())throw 1;
  pins.remove_prefix(separator+1);
 }
 return digests;
}

template<class InstalledDigest,class RequestRemoval>
std::wstring selectMsiRepinFiles(std::wstring_view pins,InstalledDigest installedDigest,RequestRemoval requestRemoval){
 const auto digests=parseMsiRepinPins(pins,false);
 std::wstring required;
 for(const auto& file:msiRepinFiles){
  const auto incoming=digests.find(file.id);
  if(incoming==digests.end())continue;
  const auto installed=installedDigest(file);
  if(installed&&*installed!=incoming->second.incoming){
   requestRemoval(file);
   if(!required.empty())required+=L',';
   required+=std::wstring(file.id)+L":"+wide(incoming->second.incoming)+L":"+wide(*installed);
  }
 }
 return required;
}

std::optional<std::string> msiRepinDigest(const std::wstring& root,const MsiRepinFile& file){
 const auto path=(std::filesystem::path(root)/file.relative).make_preferred();
 RetainedPaths retained;
 if(!retainDirectoryChain(retained,path.parent_path().wstring(),true))return std::nullopt;
 const auto handle=retainFile(retained,path.wstring(),true);
 if(handle==INVALID_HANDLE_VALUE)return std::nullopt;
 return hashHeld(handle,path.wstring());
}

bool pendingMsiRepinChange(std::wstring_view entries,const std::wstring& path){
 while(!entries.empty()){
  const auto end=entries.find(L'\0');
  if(end==entries.npos)throw 1;
  auto entry=entries.substr(0,end);
  if(entry.starts_with(L'!'))entry.remove_prefix(1);
  if(entry.starts_with(L"\\??\\"))entry.remove_prefix(4);
  if(same(std::wstring(entry),path))return true;
  entries.remove_prefix(end+1);
 }
 return false;
}

bool canKeepOptionalMsiRepinFile(const std::wstring& root,const MsiRepinFile& file){
 const auto path=(std::filesystem::path(root)/file.relative).make_preferred().wstring();
 std::vector<wchar_t> entries(32768);
 for(const auto name:{L"PendingFileRenameOperations",L"PendingFileRenameOperations2"}){
  DWORD bytes=static_cast<DWORD>(entries.size()*sizeof(wchar_t));
  const auto status=RegGetValueW(HKEY_LOCAL_MACHINE,L"SYSTEM\\CurrentControlSet\\Control\\Session Manager",
   name,RRF_RT_REG_MULTI_SZ,nullptr,entries.data(),&bytes);
  if(status==ERROR_FILE_NOT_FOUND)continue;
  if(status!=ERROR_SUCCESS||bytes%sizeof(wchar_t)||
     pendingMsiRepinChange(std::wstring_view(entries.data(),bytes/sizeof(wchar_t)),path))return false;
 }
 return true;
}

template<class InstalledDigest,class CanKeepOptional>
bool verifyMsiRepinFiles(std::wstring_view required,InstalledDigest installedDigest,CanKeepOptional canKeepOptional){
 if(required.size()>2048)return false;
 const auto digests=parseMsiRepinPins(required,true);
 for(const auto& file:msiRepinFiles){
  const auto pin=digests.find(file.id);
  if(pin==digests.end())continue;
  const auto installed=installedDigest(file);
  if(installed&&*installed==pin->second.incoming)continue;
  // An optional copy can fail harmlessly if the original survived both removals.
  if(!installed||*installed!=pin->second.prior||file.id==L"WireGuard"||file.id==L"ClientApiUdp"||
     !canKeepOptional(file))return false;
 }
 return true;
}

void prepareMsiRepinFiles(MSIHANDLE h,MSIHANDLE db,const std::wstring& root){
 constexpr auto query=L"SELECT `Value` FROM `Property` WHERE `Property`='DevourRepinPins'";
 Msi view,record;
 if(MsiDatabaseOpenViewW(db,query,&view.h)!=ERROR_SUCCESS||MsiViewExecute(view,0)!=ERROR_SUCCESS)throw 1;
 const auto status=MsiViewFetch(view,&record.h);
 if(status==ERROR_NO_MORE_ITEMS)return; // Older and inert packages have no repin rows.
 if(status!=ERROR_SUCCESS)throw 1;
 const auto pins=authored(db,L"DevourRepinPins");
 if(pins.empty()||pins.size()>1024)throw 1;
 const auto required=selectMsiRepinFiles(pins,[&](const auto& file){
  return msiRepinDigest(root,file);
 },[&](const auto& file){
  const auto key=L"DevourRepin"+std::wstring(file.id)+L"Directory";
  const auto directory=(std::filesystem::path(root)/file.relative).parent_path().make_preferred().wstring();
  if(MsiSetPropertyW(h,key.c_str(),directory.c_str())!=ERROR_SUCCESS)throw 1;
 });
 if(MsiSetPropertyW(h,L"DevourRequiredRepinPins",required.c_str())!=ERROR_SUCCESS)throw 1;
}

std::wstring windowsDirectory(){wchar_t buffer[32768]{};const auto n=GetWindowsDirectoryW(buffer,32768);if(!n||n>=32768)throw 1;return std::wstring(buffer,n);}
std::wstring systemDirectory(){wchar_t buffer[32768]{};const auto n=GetSystemDirectoryW(buffer,32768);if(!n||n>=32768)throw 1;return std::wstring(buffer,n);}
void requireSystem(){
 Handle token;token.h=nullptr;if(!OpenProcessToken(GetCurrentProcess(),TOKEN_QUERY,&token.h))nativeFailure(L"RB_MSI_SYSTEM_REQUIRED",L"OpenProcessToken",L"SYSTEM");
 DWORD count{};GetTokenInformation(token.h,TokenUser,nullptr,0,&count);std::vector<unsigned char> bytes(count);
 if(count>4096||!GetTokenInformation(token.h,TokenUser,bytes.data(),count,&count)||!IsWellKnownSid(reinterpret_cast<TOKEN_USER*>(bytes.data())->User.Sid,WinLocalSystemSid))
  nativeFailure(L"RB_MSI_SYSTEM_REQUIRED",L"VerifyToken",L"SYSTEM",ERROR_ACCESS_DENIED);
}
bool policyRefused(HKEY hive){
 HKEY raw{};const auto opened=RegOpenKeyExW(hive,L"SOFTWARE\\Policies\\Microsoft\\Windows\\PowerShell",0,KEY_QUERY_VALUE|KEY_WOW64_64KEY,&raw);
 if(opened==ERROR_FILE_NOT_FOUND)return false;if(opened!=ERROR_SUCCESS)nativeFailure(L"RB_POWERSHELL_POLICY_REFUSED",L"OpenPolicy",L"SOFTWARE\\Policies\\Microsoft\\Windows\\PowerShell",opened);
 struct Close{HKEY h;~Close(){RegCloseKey(h);}} close{raw};DWORD enabled{},size=sizeof(enabled),type{};
 auto status=RegQueryValueExW(raw,L"EnableScripts",nullptr,&type,reinterpret_cast<BYTE*>(&enabled),&size);
 const bool present=status==ERROR_SUCCESS;if(status!=ERROR_SUCCESS&&status!=ERROR_FILE_NOT_FOUND)nativeFailure(L"RB_POWERSHELL_POLICY_REFUSED",L"ReadPolicy",L"EnableScripts",status);
 if(present&&(type!=REG_DWORD||size!=sizeof(DWORD)))return true;
 wchar_t value[64]{};size=sizeof(value);status=RegQueryValueExW(raw,L"ExecutionPolicy",nullptr,&type,reinterpret_cast<BYTE*>(value),&size);
 if(status!=ERROR_SUCCESS&&status!=ERROR_FILE_NOT_FOUND)nativeFailure(L"RB_POWERSHELL_POLICY_REFUSED",L"ReadPolicy",L"ExecutionPolicy",status);
 if(status==ERROR_SUCCESS&&(type!=REG_SZ||size<sizeof(wchar_t)||size>sizeof(value)||value[size/sizeof(wchar_t)-1]!=0))return true;
 return devour::installer::policyRefusesScript(present,enabled,status==ERROR_SUCCESS?std::wstring_view(value):std::wstring_view{});
}
void requireScriptPolicy(){
 if(policyRefused(HKEY_LOCAL_MACHINE)||policyRefused(HKEY_CURRENT_USER))nativeFailure(L"RB_POWERSHELL_POLICY_REFUSED",L"ReadGroupPolicy",L"MachinePolicy/UserPolicy",ERROR_ACCESS_DISABLED_BY_POLICY);
}
template<class CheckPolicy>
void requireProvisioningScriptPolicy(bool removing,bool upgrading,CheckPolicy checkPolicy){
 // A major upgrade still provisions through PowerShell. A full uninstall has
 // its own pinned native cleanup route and must remain reachable under GPO.
 if(!removing||upgrading)checkPolicy();
}
template<class CheckPolicy,class Refused>
bool uninstallScriptsAllowed(CheckPolicy checkPolicy,Refused refused){
 try{checkPolicy();return true;}
 catch(const NativeFailure& failure){
  if(failure.code!=L"RB_POWERSHELL_POLICY_REFUSED")throw;
  refused(failure);return false;
 }
}
template<class CheckPolicy,class ScriptCleanup,class NativeCleanup,class Refused>
bool executeUninstallCleanup(bool nativeOnly,CheckPolicy checkPolicy,ScriptCleanup scriptCleanup,NativeCleanup nativeCleanup,Refused refused){
 if(!nativeOnly&&uninstallScriptsAllowed(checkPolicy,refused)){
  try{scriptCleanup();return true;}
  catch(const NativeFailure& failure){
   // runProvisioner rechecks policy at its execution boundary. A policy
   // change after selection must still reach complete native preparation.
   if(failure.code!=L"RB_POWERSHELL_POLICY_REFUSED")throw;
   refused(failure);
  }
 }
 nativeCleanup();return false;
}
bool rollbackPolicyDisabled(HKEY hive){
 HKEY raw{};const auto opened=RegOpenKeyExW(hive,L"SOFTWARE\\Policies\\Microsoft\\Windows\\Installer",0,KEY_QUERY_VALUE|KEY_WOW64_64KEY,&raw);
 if(opened==ERROR_FILE_NOT_FOUND)return false;if(opened!=ERROR_SUCCESS)nativeFailure(L"RB_MSI_ROLLBACK_DISABLED",L"OpenInstallerPolicy",L"DisableRollback",opened);
 DWORD value{},size=sizeof(value),type{};const auto status=RegQueryValueExW(raw,L"DisableRollback",nullptr,&type,reinterpret_cast<BYTE*>(&value),&size);RegCloseKey(raw);
 return status!=ERROR_FILE_NOT_FOUND&&(status!=ERROR_SUCCESS||type!=REG_DWORD||size!=sizeof(DWORD)||value!=0);
}
std::wstring logRoot(){return known(FOLDERID_ProgramFiles)+L"\\DevourInstallLogs";}
void createProtectedLogRoot(RetainedPaths& retained){
 const auto root=logRoot();retainDirectoryChain(retained,known(FOLDERID_ProgramFiles),false,true);
 PSECURITY_DESCRIPTOR sd{};if(!ConvertStringSecurityDescriptorToSecurityDescriptorW(L"O:BAG:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)",SDDL_REVISION_1,&sd,nullptr))throw 1;
 SECURITY_ATTRIBUTES attributes{sizeof(attributes),sd,FALSE};const bool created=CreateDirectoryW(root.c_str(),&attributes)!=FALSE;const auto error=GetLastError();LocalFree(sd);
 if(!created&&error!=ERROR_ALREADY_EXISTS)nativeFailure(L"RB_INSTALL_LOG_UNSAFE",L"CreateLogDirectory",root,error);
 retainDirectoryChain(retained,root);
 // Publish the namespace identity before the first guard leaf. Older markerless
 // roots are adopted only by the managed writer's bounded inventory checks.
 const auto marker=root+L"\\namespace.marker";
 if(created){
  ProtectedFileSecurity security;Handle file;file.h=CreateFileW(marker.c_str(),GENERIC_WRITE|READ_CONTROL|FILE_READ_ATTRIBUTES,FILE_SHARE_READ,&security.attributes,CREATE_NEW,FILE_FLAG_OPEN_REPARSE_POINT,nullptr);
  if(!safeScriptFile(file.h))nativeFailure(L"RB_INSTALL_LOG_UNSAFE",L"CreateLogNamespaceMarker",marker);
  constexpr char bytes[]="RBINSTALLLOG1\n";DWORD written{};
  if(!WriteFile(file.h,bytes,sizeof(bytes)-1,&written,nullptr)||written!=sizeof(bytes)-1||!FlushFileBuffers(file.h))nativeFailure(L"RB_INSTALL_LOG_UNSAFE",L"FlushLogNamespaceMarker",marker);
 }
 const auto file=retainFile(retained,marker,true);
 if(file!=INVALID_HANDLE_VALUE&&readHeld(file,marker,64)!="RBINSTALLLOG1\n")nativeFailure(L"RB_INSTALL_LOG_UNSAFE",L"VerifyLogNamespaceMarker",marker,ERROR_INVALID_DATA);
}
bool guardLog(std::string_view attempt,const wchar_t* operation,const std::wstring& path,DWORD nativeError,const wchar_t* outcome) noexcept {
 try{
   if(!devour::installer::canonicalAttempt(attempt))return false;RetainedPaths retained;createProtectedLogRoot(retained);
  const auto target=logRoot()+L"\\"+wide(attempt)+L".guard.jsonl";
  ProtectedFileSecurity fileSecurity;
  const auto file=CreateFileW(target.c_str(),GENERIC_WRITE|READ_CONTROL|FILE_READ_ATTRIBUTES,FILE_SHARE_READ,&fileSecurity.attributes,OPEN_ALWAYS,FILE_FLAG_OPEN_REPARSE_POINT,nullptr);
   if(file==INVALID_HANDLE_VALUE)return false;retained.add(file);if(!safeScriptFile(file))return false;LARGE_INTEGER size{};if(!GetFileSizeEx(file,&size)||size.QuadPart>65536)return false;
   LARGE_INTEGER zero{};if(!SetFilePointerEx(file,zero,nullptr,FILE_END))return false;
  const auto bytes=nlohmann::json{{"magic","RBMSIGUARD1"},{"operation",utf8(operation)},{"path",utf8(path)},{"native_error",nativeError},{"outcome",utf8(outcome)}}.dump()+"\n";
   DWORD written{};return WriteFile(file,bytes.data(),static_cast<DWORD>(bytes.size()),&written,nullptr)&&written==bytes.size()&&FlushFileBuffers(file);
  }catch(...){return false;}
}
void logNativeUninstallPolicy(std::string_view attempt,const NativeFailure& failure){
 guardLog(attempt,failure.operation.c_str(),failure.path,failure.error,L"NativeUninstallSelectedScriptPolicyRefused");
}
std::wstring quoteArgument(const std::wstring& value){
 std::wstring result=L"\"";size_t slashes{};for(const auto c:value){if(c==L'\\'){++slashes;continue;}if(c==L'"'){result.append(slashes*2+1,L'\\');result+=c;}else{result.append(slashes,L'\\');result+=c;}slashes=0;}result.append(slashes*2,L'\\');return result+L'"';
}
constexpr auto retainedNativeJobName=L"Global\\DevourInstallerNativePending-v1";
bool retainedNativeJobPending(){
 Handle job;job.h=OpenJobObjectW(JOB_OBJECT_QUERY,FALSE,retainedNativeJobName);
 if(!job.h){const auto error=GetLastError();if(error==ERROR_FILE_NOT_FOUND)return false;nativeFailure(L"RB_MSI_PROCESS_FAILED",L"OpenRetainedNativeJob",retainedNativeJobName,error);}
 JOBOBJECT_BASIC_ACCOUNTING_INFORMATION accounting{};if(!QueryInformationJobObject(job.h,JobObjectBasicAccountingInformation,&accounting,sizeof(accounting),nullptr))nativeFailure(L"RB_MSI_PROCESS_FAILED",L"QueryRetainedNativeJob",retainedNativeJobName);
 return accounting.ActiveProcesses!=0;
}
struct NativeOperationOwner {std::string boot,lease;DWORD process;ULONGLONG birth;bool terminal;};
bool legacyNativeOperationQuiescent(std::string_view attempt);
template<class ObserveProcess,class ObserveJob>
bool observeNativeOperationOwner(const NativeOperationOwner& owner,std::string_view boot,ObserveProcess processActive,ObserveJob jobActive){
 if(owner.boot!=boot)return false;
 if(!owner.terminal&&processActive())return true;
 return jobActive();
}
bool nativeOperationOwnerActive(const NativeOperationOwner& owner){
 using QuerySystemInformation=LONG(WINAPI*)(ULONG,PVOID,ULONG,PULONG);
 const auto query=reinterpret_cast<QuerySystemInformation>(GetProcAddress(GetModuleHandleW(L"ntdll.dll"),"NtQuerySystemInformation"));
 std::array<unsigned char,32> environment{};ULONG returned{};
 if(!query||query(90,environment.data(),static_cast<ULONG>(environment.size()),&returned)<0||returned<sizeof(GUID))
  nativeFailure(L"RB_MSI_TRANSACTION_REFUSED",L"ReadNativeOperationBootIdentity",L"kernel boot identity",ERROR_INVALID_DATA);
 GUID boot{};std::memcpy(&boot,environment.data(),sizeof(boot));if(IsEqualGUID(boot,GUID_NULL))nativeFailure(L"RB_MSI_TRANSACTION_REFUSED",L"VerifyNativeOperationBootIdentity",L"kernel boot identity",ERROR_INVALID_DATA);
 wchar_t value[39]{};if(StringFromGUID2(boot,value,39)!=39)nativeFailure(L"RB_MSI_TRANSACTION_REFUSED",L"FormatNativeOperationBootIdentity",L"kernel boot identity",ERROR_INVALID_DATA);
 auto currentBoot=utf8(std::wstring(value+1,36));for(auto& c:currentBoot)if(c>='A'&&c<='F')c+=static_cast<char>('a'-'A');
 return observeNativeOperationOwner(owner,currentBoot,[&]{
  Handle process;process.h=OpenProcess(SYNCHRONIZE|PROCESS_QUERY_LIMITED_INFORMATION,FALSE,owner.process);
  if(!process.h){const auto error=GetLastError();if(error!=ERROR_INVALID_PARAMETER)nativeFailure(L"RB_MSI_TRANSACTION_REFUSED",L"ObserveNativeOperationOwner",std::to_wstring(owner.process),error);}
  else {const auto wait=WaitForSingleObject(process.h,0);if(wait!=WAIT_TIMEOUT&&wait!=WAIT_OBJECT_0)nativeFailure(L"RB_MSI_TRANSACTION_REFUSED",L"WaitNativeOperationOwner",std::to_wstring(owner.process),wait==WAIT_FAILED?GetLastError():ERROR_INVALID_DATA);
   if(wait==WAIT_TIMEOUT){FILETIME creation{},exit{},kernel{},user{};if(!GetProcessTimes(process.h,&creation,&exit,&kernel,&user))nativeFailure(L"RB_MSI_TRANSACTION_REFUSED",L"ReadNativeOperationOwnerBirth",std::to_wstring(owner.process));
    const auto birth=(static_cast<ULONGLONG>(creation.dwHighDateTime)<<32)|creation.dwLowDateTime;if(!birth)nativeFailure(L"RB_MSI_TRANSACTION_REFUSED",L"VerifyNativeOperationOwnerBirth",std::to_wstring(owner.process),ERROR_INVALID_DATA);if(birth==owner.birth)return true;}
  }
  return false;
 },[&]{const auto name=L"Global\\Devour.NativeOperation."+wide(owner.lease);Handle job;job.h=OpenJobObjectW(JOB_OBJECT_QUERY|READ_CONTROL,FALSE,name.c_str());
 if(!job.h){const auto error=GetLastError();if(error==ERROR_FILE_NOT_FOUND)return false;nativeFailure(L"RB_MSI_TRANSACTION_REFUSED",L"ObserveNativeOperationJob",name,error);}
 PSECURITY_DESCRIPTOR descriptor{};const auto security=GetSecurityInfo(job.h,SE_KERNEL_OBJECT,OWNER_SECURITY_INFORMATION|DACL_SECURITY_INFORMATION,nullptr,nullptr,nullptr,nullptr,&descriptor);
 const bool trusted=security==ERROR_SUCCESS&&safeDescriptor(descriptor,false);if(descriptor)LocalFree(descriptor);
 if(!trusted)nativeFailure(L"RB_MSI_TRANSACTION_REFUSED",L"VerifyNativeOperationJobDescriptor",name,security==ERROR_SUCCESS?ERROR_ACCESS_DENIED:security);
 JOBOBJECT_BASIC_ACCOUNTING_INFORMATION accounting{};if(!QueryInformationJobObject(job.h,JobObjectBasicAccountingInformation,&accounting,sizeof(accounting),nullptr))nativeFailure(L"RB_MSI_TRANSACTION_REFUSED",L"QueryNativeOperationJob",name);
 return accounting.ActiveProcesses!=0;});
}
template<class ObserveOwner>
bool nativeOperationDebtBlocks(std::string_view text,std::string_view attempt,bool includeTerminal,bool coordinator,ObserveOwner observe){
 auto doc=nlohmann::json::parse(text);
  if(!doc.is_object()||doc.value("magic",std::string{})!="RBNATIVE1"||!doc.at("mutated").is_boolean()||!doc.at("attempt").is_string()||!devour::installer::canonicalAttempt(doc.at("attempt").get<std::string>()))throw 1;
  const auto state=doc.at("state").get<std::string>();const bool terminal=state=="TERMINAL";
  const bool knownOwner=doc.contains("boot");
  if((state!="PENDING"&&!terminal)||doc.size()!=(terminal?5U:4U)+(knownOwner?4U:0U)||(terminal&&!doc.at("exit").is_number_integer()))throw 1;
  std::string identity;std::optional<NativeOperationOwner> owner;
  if(knownOwner){
   if(!doc.at("boot").is_string()||!devour::installer::canonicalAttempt(doc.at("boot").get<std::string>())||!doc.at("lease").is_string()||!devour::installer::canonicalAttempt(doc.at("lease").get<std::string>())||!doc.at("owner").is_number_integer()||!doc.at("birth").is_number_integer())throw 1;
   const auto pid=doc.at("owner").get<std::int64_t>(),birth=doc.at("birth").get<std::int64_t>();if(pid<=0||pid>MAXLONG||birth<=0)throw 1;
   owner=NativeOperationOwner{doc.at("boot").get<std::string>(),doc.at("lease").get<std::string>(),static_cast<DWORD>(pid),static_cast<ULONGLONG>(birth),terminal};
   identity=",\"boot\":\""+owner->boot+"\",\"owner\":"+std::to_string(pid)+",\"birth\":"+std::to_string(birth)+",\"lease\":\""+owner->lease+"\"";
  }
  const auto canonical=std::string("{\"magic\":\"RBNATIVE1\",\"state\":\"")+state+"\",\"attempt\":\""+doc.at("attempt").get<std::string>()+"\",\"mutated\":"+(doc.at("mutated").get<bool>()?"true":"false")+identity+(terminal?",\"exit\":"+std::to_string(doc.at("exit").get<int>()):"")+"}";
  if(canonical!=text)throw 1;
  if(owner){if(observe(*owner))return true;}
  else if(!terminal)return !coordinator; // Only PS can census/reconcile legacy debt.
  return terminal?includeTerminal&&doc.at("attempt").get<std::string>()==attempt:false;
}
bool hasNativeOperationDebt(std::string_view attempt,bool includeTerminal,bool coordinator=false){
 const auto path=logRoot()+L"\\NativeOperations\\native-operation-v1.json";MutableTransactionRead read(path,true);if(read.file==INVALID_HANDLE_VALUE)return false;
 const auto text=readHeld(read.file,path,768);
 try{
  // A dead owner alone is insufficient: its native descendant may still be
  // running in the exact retained job. Unknown observation always refuses.
  const bool blocked=nativeOperationDebtBlocks(text,attempt,includeTerminal,coordinator,[&](const NativeOperationOwner& owner){
   const bool active=nativeOperationOwnerActive(owner);
   if(!active&&!owner.terminal)guardLog(attempt,L"ObserveNativeOperationOwner",path,ERROR_SUCCESS,L"OrphanedNativeOperationOwnershipProvedDebtRetained");
   return active;
  });
  if(blocked&&!coordinator){const auto doc=nlohmann::json::parse(text);if(doc.at("state")=="PENDING"&&!doc.contains("boot"))return !legacyNativeOperationQuiescent(attempt);}
  return blocked;
 }catch(...){nativeFailure(L"RB_MSI_TRANSACTION_REFUSED",L"VerifyNativeOperationDebt",path,ERROR_INVALID_DATA);}
}
bool preservePreflightWorkingTuple(const std::wstring& transactionRoot,std::string_view attempt){
 const auto path=transactionRoot+L"\\preflight-preserve-working-v092-v1";RetainedPaths retained;const auto file=retainFile(retained,path,true);
 if(file==INVALID_HANDLE_VALUE)return false;
 if(readHeld(file,path,64)!=std::string(attempt)+"\n")nativeFailure(L"RB_MSI_TRANSACTION_REFUSED",L"VerifyPreflightPreserveMarker",path,ERROR_INVALID_DATA);
 return true;
}
bool waitNativeProcessTree(HANDLE child,HANDLE job,ULONGLONG deadline,DWORD& waitError){
 for(;;){
  const auto beforeWait=GetTickCount64();const auto remaining=beforeWait>=deadline?0:static_cast<DWORD>(std::min<ULONGLONG>(1000,deadline-beforeWait));
  const auto waited=WaitForSingleObject(child,remaining);bool childTerminal=waited==WAIT_OBJECT_0;
  if(waited==WAIT_FAILED){if(!waitError)waitError=GetLastError();DWORD observed{};childTerminal=GetExitCodeProcess(child,&observed)&&observed!=STILL_ACTIVE;}
  JOBOBJECT_BASIC_ACCOUNTING_INFORMATION accounting{};
  const bool jobObserved=QueryInformationJobObject(job,JobObjectBasicAccountingInformation,&accounting,sizeof(accounting),nullptr)!=FALSE;
  const auto now=GetTickCount64();const auto disposition=devour::installer::nativeWaitDisposition(now,deadline,childTerminal,jobObserved,accounting.ActiveProcesses);
  if(disposition==devour::installer::NativeWaitDisposition::Terminal)return true;
  if(disposition==devour::installer::NativeWaitDisposition::RetainedPending)return false;
  if(childTerminal||waited==WAIT_FAILED)Sleep(static_cast<DWORD>(std::min<ULONGLONG>(100,deadline-now)));
 }
}
enum class NativeJob { Provisioning, IndependentPolicyCleanup };
DWORD runBounded(std::string_view attempt,const std::wstring& executable,const std::vector<std::wstring>& arguments,const std::wstring& directory,DWORD budget=devour::installer::provisionerWaitBudgetMs,bool coordinator=false,NativeJob jobKind=NativeJob::Provisioning){
 requireSystem();RetainedPaths platform;retainDirectoryChain(platform,systemDirectory(),false,true);
 const bool independent=jobKind==NativeJob::IndependentPolicyCleanup;
 if(independent&&(coordinator||arguments.size()!=1||arguments.front()!=L"--remove-owned-network-policy"))
  nativeFailure(L"RB_MSI_TRANSACTION_REFUSED",L"VerifyIndependentNetworkCleanupCommand",executable,ERROR_INVALID_PARAMETER);
 if(!independent&&hasNativeOperationDebt(attempt,false,coordinator))nativeFailure(L"RB_MSI_PROCESS_TIMEOUT",L"NativeOperationStillPending",executable,ERROR_TIMEOUT);
 PSECURITY_DESCRIPTOR jobDescriptor{};if(!ConvertStringSecurityDescriptorToSecurityDescriptorW(L"O:SYG:SYD:P(A;;GA;;;SY)(A;;GA;;;BA)S:(ML;;NWNRNX;;;HI)",SDDL_REVISION_1,&jobDescriptor,nullptr))nativeFailure(L"RB_MSI_PROCESS_FAILED",L"CreateRetainedJobDescriptor",executable);
 const auto jobName=independent?L"Global\\DevourInstallerNetworkCleanup-v1":retainedNativeJobName;
 SECURITY_ATTRIBUTES jobAttributes{sizeof(jobAttributes),jobDescriptor,FALSE};Handle job;job.h=CreateJobObjectW(&jobAttributes,jobName);const auto jobError=GetLastError();LocalFree(jobDescriptor);if(!job.h)nativeFailure(L"RB_MSI_PROCESS_FAILED",L"CreateJobObject",executable,jobError);
 PSECURITY_DESCRIPTOR observedDescriptor{};const auto descriptorError=GetSecurityInfo(job.h,SE_KERNEL_OBJECT,OWNER_SECURITY_INFORMATION|DACL_SECURITY_INFORMATION,nullptr,nullptr,nullptr,nullptr,&observedDescriptor);
 const bool trustedJob=descriptorError==ERROR_SUCCESS&&safeDescriptor(observedDescriptor,false);if(observedDescriptor)LocalFree(observedDescriptor);if(!trustedJob)nativeFailure(L"RB_MSI_PROCESS_FAILED",L"VerifyRetainedNativeJobDescriptor",executable,descriptorError==ERROR_SUCCESS?ERROR_ACCESS_DENIED:descriptorError);
 JOBOBJECT_BASIC_ACCOUNTING_INFORMATION previous{};if(!QueryInformationJobObject(job.h,JobObjectBasicAccountingInformation,&previous,sizeof(previous),nullptr))nativeFailure(L"RB_MSI_PROCESS_FAILED",L"QueryRetainedNativeJob",executable);
 if(previous.ActiveProcesses!=0)nativeFailure(L"RB_MSI_PROCESS_TIMEOUT",L"RetainedNativeOperationStillPending",executable,ERROR_TIMEOUT);
 JOBOBJECT_EXTENDED_LIMIT_INFORMATION limits{};limits.BasicLimitInformation.LimitFlags=JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
 if(!SetInformationJobObject(job.h,JobObjectExtendedLimitInformation,&limits,sizeof(limits)))nativeFailure(L"RB_MSI_PROCESS_FAILED",L"SetJobLimits",executable);
 SECURITY_ATTRIBUTES attributes{sizeof(attributes),nullptr,TRUE};Handle nul;nul.h=CreateFileW(L"NUL",GENERIC_READ|GENERIC_WRITE,FILE_SHARE_READ|FILE_SHARE_WRITE,&attributes,OPEN_EXISTING,0,nullptr);
 if(nul.h==INVALID_HANDLE_VALUE)nativeFailure(L"RB_MSI_PROCESS_FAILED",L"OpenNullOutput",L"NUL");
 std::wstring command=quoteArgument(executable);for(const auto& argument:arguments)command+=L" "+quoteArgument(argument);
 const auto values=devour::installer::systemProcessEnvironment(windowsDirectory(),systemDirectory(),
  known(FOLDERID_ProgramData),known(FOLDERID_ProgramFiles));
 std::vector<std::wstring> entries;for(const auto& [key,value]:values)entries.push_back(key+L"="+value);
 std::sort(entries.begin(),entries.end(),[](const auto& a,const auto& b){return CompareStringOrdinal(a.c_str(),-1,b.c_str(),-1,TRUE)==CSTR_LESS_THAN;});
 std::wstring environment;for(const auto& entry:entries){environment+=entry;environment.push_back(0);}environment.push_back(0);
 SIZE_T attributesBytes{};InitializeProcThreadAttributeList(nullptr,1,0,&attributesBytes);std::vector<unsigned char> attributesStorage(attributesBytes);
 STARTUPINFOEXW startup{};startup.StartupInfo.cb=sizeof(startup);startup.StartupInfo.dwFlags=STARTF_USESHOWWINDOW|STARTF_USESTDHANDLES;startup.StartupInfo.wShowWindow=SW_HIDE;startup.StartupInfo.hStdInput=nul.h;startup.StartupInfo.hStdOutput=nul.h;startup.StartupInfo.hStdError=nul.h;
 startup.lpAttributeList=reinterpret_cast<PPROC_THREAD_ATTRIBUTE_LIST>(attributesStorage.data());
 if(!InitializeProcThreadAttributeList(startup.lpAttributeList,1,0,&attributesBytes))nativeFailure(L"RB_MSI_PROCESS_FAILED",L"InitializeProcessAttributes",executable);
 struct DeleteAttributes{PPROC_THREAD_ATTRIBUTE_LIST value;~DeleteAttributes(){DeleteProcThreadAttributeList(value);}} deleteAttributes{startup.lpAttributeList};
 HANDLE inherited[]{nul.h};if(!UpdateProcThreadAttribute(startup.lpAttributeList,0,PROC_THREAD_ATTRIBUTE_HANDLE_LIST,inherited,sizeof(inherited),nullptr,nullptr))nativeFailure(L"RB_MSI_PROCESS_FAILED",L"RestrictInheritedHandles",executable);
 PROCESS_INFORMATION process{};
 if(!CreateProcessW(executable.c_str(),command.data(),nullptr,nullptr,TRUE,CREATE_NO_WINDOW|CREATE_SUSPENDED|CREATE_UNICODE_ENVIRONMENT|EXTENDED_STARTUPINFO_PRESENT,environment.data(),directory.c_str(),&startup.StartupInfo,&process))nativeFailure(L"RB_MSI_PROCESS_FAILED",L"CreateProcess",executable);
  Handle child;child.h=process.hProcess;Handle thread;thread.h=process.hThread;
  if(!AssignProcessToJobObject(job.h,child.h)){const auto error=GetLastError();TerminateProcess(child.h,error);WaitForSingleObject(child.h,5000);nativeFailure(L"RB_MSI_PROCESS_FAILED",L"AssignProcessToJob",executable,error);}
  // Before any privileged code runs, remove the destructive close policy.
  // A provisioner/tapctl may be in a non-cancellable PnP call; killing that
  // resumed process tree can strand native adapter state shared with other VPNs.
  // The independent verb only uses transactional WFP and NRPT policy APIs.
  // Closing its job on timeout aborts uncommitted writes without orphaning PnP.
  if(!independent){
   limits.BasicLimitInformation.LimitFlags=0;
   if(!SetInformationJobObject(job.h,JobObjectExtendedLimitInformation,&limits,sizeof(limits))){const auto error=GetLastError();TerminateJobObject(job.h,error);WaitForSingleObject(child.h,5000);nativeFailure(L"RB_MSI_PROCESS_FAILED",L"ClearUnresumedJobKillPolicy",executable,error);}
  }
  if(ResumeThread(thread.h)==static_cast<DWORD>(-1)){const auto error=GetLastError();TerminateJobObject(job.h,error);WaitForSingleObject(child.h,5000);nativeFailure(L"RB_MSI_PROCESS_FAILED",L"ResumeProcess",executable,error);}
   const auto deadline=GetTickCount64()+budget;DWORD waitError{};
  if(!waitNativeProcessTree(child.h,job.h,deadline,waitError)){
    // The detached provisioner keeps its pins/leases and process membership.
    // A timed-out independent sweep releases its private job on return.
     guardLog(attempt,L"WaitForProcessDeadline",executable,ERROR_TIMEOUT,independent?L"IndependentNetworkCleanupTimedOut":L"RetainedNativeOperationPendingNoKillNoCompensation");return ERROR_TIMEOUT;
  }
 DWORD exit{};if(!GetExitCodeProcess(child.h,&exit))nativeFailure(L"RB_MSI_PROCESS_FAILED",L"GetProcessExitCode",executable);
 // A terminal successful uninstall must not be undone after its destructive
 // service/file steps merely because its diagnostic budget was exceeded.
 if(waitError&&exit!=0)nativeFailure(L"RB_MSI_PROCESS_FAILED",L"WaitForTerminalProcessTree",executable,waitError);
 guardLog(attempt,L"ProcessExit",executable,exit,exit==0?L"Succeeded":L"Failed");return exit;
}
struct VerifiedBridge {
 RetainedPaths retained;std::wstring transactionRoot,bridgeRoot;std::vector<devour::installer::BridgePin> pins;nlohmann::json transaction;
 bool available{};
};
nlohmann::json strictTransactionJson(const std::string& bytes){
 std::vector<std::set<std::string>> objects;
 const auto callback=[&](int depth,nlohmann::json::parse_event_t event,nlohmann::json& value){
  if(depth>24)throw std::runtime_error("transaction nesting bound");
  if(event==nlohmann::json::parse_event_t::object_start)objects.emplace_back();
  else if(event==nlohmann::json::parse_event_t::key){if(objects.empty()||!objects.back().insert(value.get<std::string>()).second)throw std::runtime_error("duplicate transaction key");}
  else if(event==nlohmann::json::parse_event_t::object_end){if(objects.empty())throw std::runtime_error("transaction structure");objects.pop_back();}
  return true;
 };
 return nlohmann::json::parse(bytes,callback);
}
void verifyBridge(VerifiedBridge& verified,const std::string& attempt,bool allowAbsent){
 verified.transactionRoot=known(FOLDERID_ProgramData)+L"\\DevourAgent\\maintenance\\msi-transactions\\"+wide(attempt);verified.bridgeRoot=verified.transactionRoot+L"\\bridge";
 if(!retainDirectoryChain(verified.retained,verified.transactionRoot,allowAbsent))return;
 const auto path=verified.transactionRoot+L"\\transaction-v1.json";
 const auto snapshot=devour::installer::readMutableTransactionSnapshot(
  [&]{return MutableTransactionRead(path,allowAbsent);},[&](const auto& read)->std::optional<nlohmann::json>{
   if(read.file==INVALID_HANDLE_VALUE)return std::nullopt;
   try{return strictTransactionJson(readHeld(read.file,path,262144));}
   catch(...){nativeFailure(L"RB_MSI_TRANSACTION_REFUSED",L"ParseTransaction",path,ERROR_INVALID_DATA);}
  });
 if(!snapshot){
  // A staged bridge can precede baseline publication. The service writer
  // publishes this separate marker before its first live private mutation.
  const auto marker=verified.transactionRoot+L"\\private-mutation-started-v1";
  if(retainFile(verified.retained,marker,true)!=INVALID_HANDLE_VALUE)nativeFailure(L"RB_MSI_TRANSACTION_MISSING",L"VerifyMutationMarker",marker,ERROR_INVALID_DATA);
  return;
 }
 verified.transaction=*snapshot;
 const auto& doc=verified.transaction;const auto privateRoot=known(FOLDERID_ProgramData)+L"\\DevourAgent";
 if(!doc.is_object()||doc.value("magic",std::string{})!="RBMSITXN1"||doc.value("attempt",std::string{})!=attempt||doc.value("root",std::string{})!=utf8(privateRoot)||
    !doc.contains("phase")||!doc["phase"].is_string()||!devour::installer::lowerHex(doc.value("incoming_agent_sha256",std::string{}),64))nativeFailure(L"RB_MSI_TRANSACTION_REFUSED",L"VerifyTransactionIdentity",path,ERROR_INVALID_DATA);
 const auto phase=doc["phase"].get<std::string>();if(phase!="Prepared"&&phase!="Provisioned"&&phase!="RollbackPending"&&phase!="RolledBack"&&phase!="Committed")nativeFailure(L"RB_MSI_TRANSACTION_REFUSED",L"VerifyTransactionPhase",path,ERROR_INVALID_DATA);
 const auto manifestPath=verified.transactionRoot+L"\\bridge-manifest-v1.txt";const auto manifest=retainFile(verified.retained,manifestPath);
 try{verified.pins=devour::installer::parseBridgeManifest(readHeld(manifest,manifestPath,65536),attempt);}catch(...){nativeFailure(L"RB_MSI_BRIDGE_MANIFEST_REFUSED",L"ParseBridgeManifest",manifestPath,ERROR_INVALID_DATA);}
 retainDirectoryChain(verified.retained,verified.bridgeRoot);
 for(const auto& pin:verified.pins){auto relative=wide(pin.path);std::replace(relative.begin(),relative.end(),L'/',L'\\');const auto target=verified.bridgeRoot+L"\\"+relative;
  retainDirectoryChain(verified.retained,std::filesystem::path(target).parent_path().wstring());const auto held=retainFile(verified.retained,target);
  if(hashHeld(held,target)!=pin.sha256)nativeFailure(L"RB_MSI_PIN_REFUSED",L"VerifyBridgeSha256",target,ERROR_CRC);
 }
 const auto agent=std::find_if(verified.pins.begin(),verified.pins.end(),[](const auto& pin){return pin.path=="bin/devour-vpn-agent.exe";});
 if(agent==verified.pins.end()||agent->sha256!=doc["incoming_agent_sha256"].get<std::string>())nativeFailure(L"RB_MSI_PIN_REFUSED",L"VerifyBridgeAgentIdentity",manifestPath,ERROR_CRC);
 verified.available=true;
}
void verifyBridgeInventory(VerifiedBridge& verified){
 std::set<std::wstring> expected;for(const auto& pin:verified.pins){auto value=wide(pin.path);std::replace(value.begin(),value.end(),L'/',L'\\');expected.insert(value);}
 size_t count{};std::vector<std::wstring> directories{L""};
 for(size_t i=0;i<directories.size();++i){
  if(directories.size()>128)nativeFailure(L"RB_MSI_BRIDGE_MANIFEST_REFUSED",L"BoundBridgeDirectories",verified.bridgeRoot,ERROR_INVALID_DATA);
  const auto directory=verified.bridgeRoot+(directories[i].empty()?L"":L"\\"+directories[i]);WIN32_FIND_DATAW data{};
  const auto search=FindFirstFileW((directory+L"\\*").c_str(),&data);
  if(search==INVALID_HANDLE_VALUE)nativeFailure(L"RB_MSI_BRIDGE_MANIFEST_REFUSED",L"EnumerateBridge",directory);
  struct Search{HANDLE h;~Search(){FindClose(h);}} close{search};
  for(;;){
   const std::wstring name=data.cFileName;
   if(name!=L"."&&name!=L".."){
    const auto relative=directories[i].empty()?name:directories[i]+L"\\"+name;const auto path=verified.bridgeRoot+L"\\"+relative;
    if(data.dwFileAttributes&FILE_ATTRIBUTE_REPARSE_POINT)nativeFailure(L"RB_MSI_FILE_REFUSED",L"VerifyBridgeInventory",path,ERROR_ACCESS_DENIED);
    if(data.dwFileAttributes&FILE_ATTRIBUTE_DIRECTORY){retainDirectoryChain(verified.retained,path);directories.push_back(relative);}
    else if(++count>128||!expected.erase(relative))nativeFailure(L"RB_MSI_BRIDGE_MANIFEST_REFUSED",L"VerifyUnlistedBridgeFile",path,ERROR_INVALID_DATA);
   }
   if(FindNextFileW(search,&data))continue;const auto error=GetLastError();if(error!=ERROR_NO_MORE_FILES)nativeFailure(L"RB_MSI_BRIDGE_MANIFEST_REFUSED",L"EnumerateBridge",directory,error);break;
  }
 }
 if(!expected.empty())nativeFailure(L"RB_MSI_BRIDGE_MANIFEST_REFUSED",L"VerifyMissingBridgeFile",verified.bridgeRoot,ERROR_FILE_NOT_FOUND);
}
bool retainInstalledProvisioner(RetainedPaths& retained,const std::wstring& root){
 if(!retainDirectoryChain(retained,root,true))return false;bool complete=true;
 for(const auto leaf:{L"provision-agent.ps1",L"devour-install-diagnostics.ps1",L"devour-user-account.ps1",L"devour-installer-native.ps1",L"DevourInstallerNative.dll"}){
  const auto path=root+L"\\"+leaf;const auto file=retainFile(retained,path,true);
  if(file==INVALID_HANDLE_VALUE)complete=false;else (void)hashHeld(file,path);
 }
 return complete;
}
std::string compiledAgentPin(){
#ifdef DEVOUR_MSI_AGENT_EXPECTED_SHA256
 const std::string pin=DEVOUR_MSI_AGENT_EXPECTED_SHA256;
 if(devour::installer::lowerHex(pin,64))return pin;
#endif
 nativeFailure(L"RB_MSI_AGENT_PIN_REQUIRED",L"VerifyCompiledAgentPin",L"DevourMsiGuard",ERROR_INVALID_DATA);
}
void retainSystemImports(RetainedPaths& retained,HANDLE file,const std::wstring& path){
 // The packaged agent is statically linked and uses System32 import search
 // (/DEPENDENTLOADFLAG:0x800). Refuse a changed linkage layout rather than
 // launch a pinned EXE with unpinned side-by-side DLLs after PS quarantine.
 const auto image=readHeld(file,path,128*1024*1024);
 auto fits=[&](size_t offset,size_t size){return offset<=image.size()&&size<=image.size()-offset;};
 auto invalid=[&](){nativeFailure(L"RB_MSI_AGENT_IMPORT_REFUSED",L"VerifySystemImports",path,ERROR_BAD_EXE_FORMAT);};
 if(!fits(0,sizeof(IMAGE_DOS_HEADER)))invalid();IMAGE_DOS_HEADER dos{};std::memcpy(&dos,image.data(),sizeof(dos));
 if(dos.e_magic!=IMAGE_DOS_SIGNATURE||dos.e_lfanew<0||!fits(static_cast<size_t>(dos.e_lfanew),sizeof(IMAGE_NT_HEADERS64)))invalid();
 IMAGE_NT_HEADERS64 nt{};std::memcpy(&nt,image.data()+dos.e_lfanew,sizeof(nt));
 if(nt.Signature!=IMAGE_NT_SIGNATURE||nt.OptionalHeader.Magic!=IMAGE_NT_OPTIONAL_HDR64_MAGIC||nt.FileHeader.NumberOfSections>96||nt.OptionalHeader.NumberOfRvaAndSizes<=IMAGE_DIRECTORY_ENTRY_IMPORT)invalid();
 const auto sectionOffset=static_cast<size_t>(dos.e_lfanew)+sizeof(DWORD)+sizeof(IMAGE_FILE_HEADER)+nt.FileHeader.SizeOfOptionalHeader;
 if(!fits(sectionOffset,static_cast<size_t>(nt.FileHeader.NumberOfSections)*sizeof(IMAGE_SECTION_HEADER)))invalid();
 std::vector<IMAGE_SECTION_HEADER> sections(nt.FileHeader.NumberOfSections);std::memcpy(sections.data(),image.data()+sectionOffset,sections.size()*sizeof(IMAGE_SECTION_HEADER));
 auto offset=[&](DWORD rva,size_t size)->size_t{
  for(const auto& section:sections){if(rva>=section.VirtualAddress){const auto delta=static_cast<unsigned long long>(rva)-section.VirtualAddress;
   if(delta<=section.SizeOfRawData&&size<=section.SizeOfRawData-delta){const auto value=static_cast<size_t>(section.PointerToRawData)+static_cast<size_t>(delta);if(fits(value,size))return value;}
  }}invalid();return 0;
 };
 const auto imports=nt.OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT];
 const auto configDirectory=nt.OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_LOAD_CONFIG];
 constexpr auto dependentEnd=offsetof(IMAGE_LOAD_CONFIG_DIRECTORY64,DependentLoadFlags)+sizeof(WORD);
 if(!configDirectory.VirtualAddress||configDirectory.Size<dependentEnd)invalid();
 const auto configOffset=offset(configDirectory.VirtualAddress,dependentEnd);WORD dependentFlags{};
 std::memcpy(&dependentFlags,image.data()+configOffset+offsetof(IMAGE_LOAD_CONFIG_DIRECTORY64,DependentLoadFlags),sizeof(dependentFlags));
 if(dependentFlags!=LOAD_LIBRARY_SEARCH_SYSTEM32)invalid();
 if(!imports.VirtualAddress||imports.Size<sizeof(IMAGE_IMPORT_DESCRIPTOR)||imports.Size>65536)invalid();
 const auto start=offset(imports.VirtualAddress,imports.Size);bool ended=false;std::set<std::wstring> names;
 for(size_t at=0;at+sizeof(IMAGE_IMPORT_DESCRIPTOR)<=imports.Size;at+=sizeof(IMAGE_IMPORT_DESCRIPTOR)){
  IMAGE_IMPORT_DESCRIPTOR entry{};std::memcpy(&entry,image.data()+start+at,sizeof(entry));if(!entry.Name){ended=true;break;}
  std::string name;for(DWORD i=0;i<96;++i){const auto location=offset(entry.Name+i,1);const auto c=image[location];if(!c)break;name+=c;}
  if(name.empty()||name.size()>=96||!leaf(wide(name))||(!name.ends_with(".dll")&&!name.ends_with(".DLL")))invalid();
  std::wstring folded=wide(name);for(auto& c:folded)if(c>=L'A'&&c<=L'Z')c+=L'a'-L'A';
  // API-set contracts are resolved by the OS loader, never a package path.
  if(folded.starts_with(L"api-ms-win-")||folded.starts_with(L"ext-ms-win-"))continue;
  names.insert(folded);
 }
 if(!ended)invalid();retainDirectoryChain(retained,systemDirectory(),false,true);
 for(const auto& name:names)retainFile(retained,systemDirectory()+L"\\"+name);
}
template<std::size_t Count,class Verify,class Rejected>
std::wstring selectCleanupAgentCandidate(const std::array<std::wstring,Count>& candidates,Verify verify,Rejected rejected){
 std::optional<NativeFailure> primary;
 for(const auto& path:candidates){
  if(path.empty())continue;
  try{if(verify(path))return path;}
  catch(const NativeFailure& failure){if(!primary)primary=failure;rejected(failure);continue;}
  rejected(NativeFailure{L"RB_MSI_CLEANUP_AGENT_MISSING",L"LocateCleanupAgentCandidate",path,ERROR_FILE_NOT_FOUND});
 }
 // A damaged or foreign first copy is never run, but cannot mask a separately
 // trusted second copy. Preserve precise refusal evidence if neither qualifies.
 if(primary)throw *primary;
 nativeFailure(L"RB_MSI_CLEANUP_AGENT_MISSING",L"LocateCleanupAgent",candidates[0],ERROR_FILE_NOT_FOUND);
}
std::wstring retainCleanupAgent(RetainedPaths& retained,const std::wstring& root,std::string_view attempt,bool includeRollbackBridge=false){
 const auto pin=compiledAgentPin();
 const auto privateRoot=known(FOLDERID_ProgramData)+L"\\DevourAgent";
 const auto rollbackAgent=includeRollbackBridge
  ?privateRoot+L"\\maintenance\\msi-transactions\\"+wide(attempt)+L"\\bridge\\bin\\devour-vpn-agent.exe"
  :std::wstring{};
 const std::array candidates{root+L"\\bin\\devour-vpn-agent.exe",rollbackAgent,privateRoot+L"\\DevourVpnAgent.exe"};
 return selectCleanupAgentCandidate(candidates,[&](const auto& path){
  // Rejected handles are scoped to this candidate. Only a fully verified
  // owner/path/hash/import set is transferred to the caller's retained lease.
  RetainedPaths candidate;
  if(!retainDirectoryChain(candidate,std::filesystem::path(path).parent_path().wstring(),true))return false;
  const auto file=retainFile(candidate,path,true);if(file==INVALID_HANDLE_VALUE)return false;
  if(hashHeld(file,path)!=pin)nativeFailure(L"RB_MSI_PIN_REFUSED",L"VerifyCleanupAgentSha256",path,ERROR_CRC);
  retainSystemImports(candidate,file,path);
  retained.handles.insert(retained.handles.end(),candidate.handles.begin(),candidate.handles.end());candidate.handles.clear();return true;
 },[&](const NativeFailure& failure){guardLog(attempt,failure.operation.c_str(),failure.path,failure.error,L"CleanupAgentCandidateRejected");});
}
struct ServiceHandle {
 SC_HANDLE h{};ServiceHandle()=default;ServiceHandle(const ServiceHandle&)=delete;ServiceHandle& operator=(const ServiceHandle&)=delete;
 ServiceHandle(ServiceHandle&& other)noexcept:h(std::exchange(other.h,nullptr)){};
 ~ServiceHandle(){if(h)CloseServiceHandle(h);}
};
bool safeServiceDescriptor(PSECURITY_DESCRIPTOR sd){
 PSID owner{};PACL dacl{};BOOL present{},defaulted{};
 if(!sd||!GetSecurityDescriptorOwner(sd,&owner,&defaulted)||!trustedSid(owner)||!GetSecurityDescriptorDacl(sd,&present,&dacl,&defaulted)||!present||!dacl)return false;
 for(DWORD i=0;i<dacl->AceCount;++i){void* raw{};if(!GetAce(dacl,i,&raw))return false;const auto* header=static_cast<ACE_HEADER*>(raw);if(header->AceFlags&INHERIT_ONLY_ACE||header->AceType==ACCESS_DENIED_ACE_TYPE)continue;
  if(header->AceType!=ACCESS_ALLOWED_ACE_TYPE)return false;const auto* ace=static_cast<ACCESS_ALLOWED_ACE*>(raw);
  if(!trustedSid(const_cast<DWORD*>(&ace->SidStart))&&(ace->Mask&(GENERIC_ALL|GENERIC_WRITE|WRITE_DAC|WRITE_OWNER|DELETE|SERVICE_CHANGE_CONFIG)))return false;
 }
 return true;
}
struct OwnedService {
 ServiceHandle handle;std::wstring name;DWORD originalStart{};bool changedStart{};
};
std::vector<OwnedService> openOwnedServices(SC_HANDLE manager,const std::wstring& agent){
 std::vector<OwnedService> services;
 for(const auto name:{L"DevourVpnAgent",L"DevourAmneziaWireGuardTunnel",L"DevourAmneziaWireGuardReserveTunnel"}){
   OwnedService service;service.name=name;service.handle.h=OpenServiceW(manager,name,SERVICE_QUERY_CONFIG|SERVICE_QUERY_STATUS|SERVICE_STOP|SERVICE_START|SERVICE_CHANGE_CONFIG|DELETE|READ_CONTROL);
  if(!service.handle.h){const auto error=GetLastError();if(error==ERROR_SERVICE_DOES_NOT_EXIST)continue;nativeFailure(L"RB_MSI_SERVICE_REFUSED",L"OpenOwnedService",name,error);}
  DWORD size{};QueryServiceConfigW(service.handle.h,nullptr,0,&size);if(size>65536||size<sizeof(QUERY_SERVICE_CONFIGW))nativeFailure(L"RB_MSI_SERVICE_REFUSED",L"BoundServiceConfiguration",name,ERROR_INVALID_DATA);
  std::vector<unsigned char> config(size);if(!QueryServiceConfigW(service.handle.h,reinterpret_cast<QUERY_SERVICE_CONFIGW*>(config.data()),size,&size))nativeFailure(L"RB_MSI_SERVICE_REFUSED",L"ReadServiceConfiguration",name);
  const auto* value=reinterpret_cast<QUERY_SERVICE_CONFIGW*>(config.data());
  if(!value->lpBinaryPathName||!value->lpServiceStartName||!devour::installer::exactOwnedService(name,value->lpBinaryPathName,value->lpServiceStartName,value->dwServiceType,agent))nativeFailure(L"RB_MSI_SERVICE_REFUSED",L"VerifyExactServiceOwnership",name,ERROR_ACCESS_DENIED);
  service.originalStart=value->dwStartType;size=0;QueryServiceObjectSecurity(service.handle.h,OWNER_SECURITY_INFORMATION|DACL_SECURITY_INFORMATION,nullptr,0,&size);
  if(size<SECURITY_DESCRIPTOR_MIN_LENGTH||size>65536)nativeFailure(L"RB_MSI_SERVICE_REFUSED",L"BoundServiceDescriptor",name,ERROR_INVALID_DATA);
  std::vector<unsigned char> descriptor(size);
  if(!QueryServiceObjectSecurity(service.handle.h,OWNER_SECURITY_INFORMATION|DACL_SECURITY_INFORMATION,reinterpret_cast<PSECURITY_DESCRIPTOR>(descriptor.data()),size,&size)||!safeServiceDescriptor(reinterpret_cast<PSECURITY_DESCRIPTOR>(descriptor.data())))nativeFailure(L"RB_MSI_SERVICE_REFUSED",L"VerifyServiceDescriptor",name,ERROR_ACCESS_DENIED);
  services.push_back(std::move(service));
 }
 return services;
}
struct LegacyNativeProcess {DWORD id{},parent{};ULONGLONG birth{};std::wstring name,image,command;bool readable{};DWORD session{MAXDWORD};};
std::wstring folded(std::wstring value){for(auto& c:value)if(c>=L'A'&&c<=L'Z')c+=L'a'-L'A';return value;}
std::vector<std::wstring> commandTokens(const std::wstring& command){
 if(command.empty()||command.size()>32768||command.find(L'\0')!=command.npos)throw 1;
 int count{};auto raw=CommandLineToArgvW(command.c_str(),&count);if(!raw)throw 1;
 struct Release{LPWSTR* raw;~Release(){LocalFree(raw);}} release{raw};if(count<1||count>256)throw 1;
 std::vector<std::wstring> result;for(int i=0;i<count;++i)result.push_back(raw[i]);return result;
}
std::wstring expandLegacyCommand(const std::wstring& command){
 auto result=folded(command);const auto args=commandTokens(command);
 for(size_t i=1;i<args.size();++i){const auto option=folded(args[i]);if(option!=L"-ec"&&(option.size()<2||!std::wstring_view(L"-encodedcommand").starts_with(option)))continue;
  if(++i==args.size()||args[i].empty()||args[i].size()>65536||args[i].size()%4)throw 1;
  std::vector<unsigned char> bytes;unsigned accumulator{};unsigned bits{};bool padding=false;unsigned pads{};
  for(const auto c:args[i]){if(c==L'='){padding=true;if(++pads>2)throw 1;continue;}if(padding)throw 1;
   unsigned value{};if(c>=L'A'&&c<=L'Z')value=static_cast<unsigned>(c-L'A');else if(c>=L'a'&&c<=L'z')value=static_cast<unsigned>(c-L'a'+26);else if(c>=L'0'&&c<=L'9')value=static_cast<unsigned>(c-L'0'+52);else if(c==L'+')value=62;else if(c==L'/')value=63;else throw 1;
   accumulator=(accumulator<<6)|value;bits+=6;if(bits>=8){bits-=8;bytes.push_back(static_cast<unsigned char>(accumulator>>bits));}
  }
  if(bytes.empty()||bytes.size()%2||bytes.size()>65536||(bits&&((accumulator&((1U<<bits)-1U))!=0))||(pads==1&&bits!=2)||(pads==2&&bits!=4))throw 1;
  std::wstring decoded;for(size_t at=0;at<bytes.size();at+=2){const auto c=static_cast<wchar_t>(bytes[at]|(static_cast<unsigned>(bytes[at+1])<<8));if(!c)throw 1;decoded+=c;}
  result+=L" "+folded(decoded);
 }
 return result;
}
bool legacyMsiServerCommand(const std::wstring& command){
 const auto args=commandTokens(command);for(size_t i=1;i<args.size();++i){const auto arg=folded(args[i]);if(arg==L"/v"&&i+1==args.size())return true;
  if(arg==L"-embedding"&&i+1<args.size()&&args[i+1].size()==32&&std::all_of(args[i+1].begin(),args[i+1].end(),[](wchar_t c){return (c>=L'0'&&c<=L'9')||(c>=L'a'&&c<=L'f')||(c>=L'A'&&c<=L'F');}))return true;
 }return false;
}
bool legacyNativeInventoryQuiescent(const std::vector<LegacyNativeProcess>& processes,DWORD current,const std::wstring& systemMsi,const std::wstring& wowMsi){
 if(processes.empty()||processes.size()>8192)throw 1;std::map<DWORD,const LegacyNativeProcess*> byId;
 for(const auto& process:processes)if(!byId.emplace(process.id,&process).second)throw 1;
 auto found=byId.find(current);if(found==byId.end())throw 1;std::set<DWORD> ancestors;auto cursor=found->second;bool ownMsiServer=false;
 for(size_t depth=0;;++depth){
  if(depth>=64||!ancestors.insert(cursor->id).second)throw 1;
  if(cursor->readable&&cursor->session==0&&folded(cursor->name)==L"msiexec.exe"&&(same(cursor->image,systemMsi)||same(cursor->image,wowMsi))&&legacyMsiServerCommand(cursor->command))ownMsiServer=true;
  if(!cursor->parent)break;found=byId.find(cursor->parent);if(found==byId.end()||!cursor->birth||!found->second->birth||found->second->birth>cursor->birth)break;cursor=found->second;
 }
 // This guard runs in MSI's deferred/commit/rollback server. Its proven
 // canonical server owns MSI execution; generic RPC clients may be waiting
 // outside its parent chain. Product OpenVPN commands remain explicit debt.
 if(!ownMsiServer)throw 1;
 for(const auto& process:processes){if(process.id==current)continue;const auto name=folded(process.name);
  if(name==L"tapctl.exe"||name==L"pnputil.exe"||name==L"devcon.exe"||name==L"dism.exe"||name==L"sc.exe")return false;
  if(name==L"msiexec.exe"){
   if(!process.readable||(!same(process.image,systemMsi)&&!same(process.image,wowMsi))||process.command.empty())return false;
   if(folded(process.command).find(L"openvpn-2.7.5-i001-amd64.msi")!=std::wstring::npos)return false;
   continue;
  }
  if(name!=L"powershell.exe"&&name!=L"pwsh.exe"&&name!=L"devourvpnagent.exe"&&name!=L"devour-vpn-agent.exe")continue;
  if(!process.readable||process.command.empty())return false;const auto command=expandLegacyCommand(process.command);
  if(name==L"powershell.exe"||name==L"pwsh.exe"){
   if(command.find(L"runretainedchild")!=command.npos||command.find(L"devour-installer-native")!=command.npos||command.find(L"provision-agent.ps1")!=command.npos)return false;
  }else if(command.find(L"--")!=command.npos)return false;
 }
 return true;
}
ULONGLONG processBirth(HANDLE process){FILETIME creation{},exit{},kernel{},user{};if(!GetProcessTimes(process,&creation,&exit,&kernel,&user))throw 1;const auto result=(static_cast<ULONGLONG>(creation.dwHighDateTime)<<32)|creation.dwLowDateTime;if(!result)throw 1;return result;}
std::wstring processCommandLine(HANDLE process){
 using QueryProcessInformation=LONG(WINAPI*)(HANDLE,ULONG,PVOID,ULONG,PULONG);const auto query=reinterpret_cast<QueryProcessInformation>(GetProcAddress(GetModuleHandleW(L"ntdll.dll"),"NtQueryInformationProcess"));
 if(!query)throw 1;ULONG size{};query(process,60,nullptr,0,&size);if(size<sizeof(void*)*2||size>65536)throw 1;
 std::vector<unsigned char> bytes(size);ULONG copied{};if(query(process,60,bytes.data(),size,&copied)<0||copied>size)throw 1;
 struct NativeString{USHORT length,maximum;PWSTR data;};NativeString value{};if(bytes.size()<sizeof(value))throw 1;std::memcpy(&value,bytes.data(),sizeof(value));
 const auto start=reinterpret_cast<std::uintptr_t>(bytes.data()),data=reinterpret_cast<std::uintptr_t>(value.data);
 if(!value.length||value.length%sizeof(wchar_t)||value.length>value.maximum||data<start||data-start>bytes.size()||value.length>bytes.size()-(data-start))throw 1;
 return std::wstring(value.data,value.length/sizeof(wchar_t));
}
std::vector<LegacyNativeProcess> legacyNativeProcessInventory(){
 Handle snapshot;snapshot.h=CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS,0);if(snapshot.h==INVALID_HANDLE_VALUE)throw 1;
 std::vector<LegacyNativeProcess> result;PROCESSENTRY32W item{};item.dwSize=sizeof(item);if(!Process32FirstW(snapshot.h,&item))throw 1;
 for(;;){if(result.size()>=8192)throw 1;result.push_back({item.th32ProcessID,item.th32ParentProcessID,0,item.szExeFile});if(!Process32NextW(snapshot.h,&item)){if(GetLastError()!=ERROR_NO_MORE_FILES)throw 1;break;}}
 std::set<DWORD> ancestry;DWORD cursor=GetCurrentProcessId();for(size_t depth=0;cursor&&depth<64;++depth){if(!ancestry.insert(cursor).second)throw 1;const auto parent=std::find_if(result.begin(),result.end(),[&](const auto& p){return p.id==cursor;});if(parent==result.end())break;cursor=parent->parent;}
 const auto deadline=GetTickCount64()+3000;
 for(auto& item:result){if(GetTickCount64()>deadline)throw 1;const auto name=folded(item.name);
  if(!ancestry.contains(item.id)&&name!=L"msiexec.exe"&&name!=L"powershell.exe"&&name!=L"pwsh.exe"&&name!=L"devourvpnagent.exe"&&name!=L"devour-vpn-agent.exe")continue;
  Handle process;process.h=OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION|SYNCHRONIZE,FALSE,item.id);
  if(!process.h){if(GetLastError()==ERROR_INVALID_PARAMETER){item.name.clear();continue;}if(item.id==GetCurrentProcessId())throw 1;continue;}
  if(WaitForSingleObject(process.h,0)==WAIT_OBJECT_0){item.name.clear();continue;}
  try{item.birth=processBirth(process.h);wchar_t image[32768]{};DWORD count=32768;if(!QueryFullProcessImageNameW(process.h,0,image,&count)||!ProcessIdToSessionId(item.id,&item.session))throw 1;item.image.assign(image,count);item.command=processCommandLine(process.h);item.readable=true;}catch(...){if(item.id==GetCurrentProcessId())throw;}
 }
 return result;
}
bool legacyNativeOperationQuiescent(std::string_view attempt){
 requireSystem();
 if(retainedNativeJobPending())return false;
 PSECURITY_DESCRIPTOR descriptor{};if(!ConvertStringSecurityDescriptorToSecurityDescriptorW(L"O:BAG:BAD:P(A;;GA;;;SY)(A;;GA;;;BA)",SDDL_REVISION_1,&descriptor,nullptr))throw 1;
 SECURITY_ATTRIBUTES attributes{sizeof(attributes),descriptor,FALSE};Handle mutex;mutex.h=CreateMutexW(&attributes,FALSE,L"Global\\DevourNetworkAdapterMutation-v1");const auto error=GetLastError();LocalFree(descriptor);if(!mutex.h)nativeFailure(L"RB_MSI_TRANSACTION_REFUSED",L"OpenLegacyNativeMutationLease",L"adapter mutation lease",error);
 PSECURITY_DESCRIPTOR observed{};const auto security=GetSecurityInfo(mutex.h,SE_KERNEL_OBJECT,OWNER_SECURITY_INFORMATION|DACL_SECURITY_INFORMATION,nullptr,nullptr,nullptr,nullptr,&observed);const bool trusted=security==ERROR_SUCCESS&&safeDescriptor(observed,false);if(observed)LocalFree(observed);if(!trusted)throw 1;
 const auto wait=WaitForSingleObject(mutex.h,2000);if(wait!=WAIT_OBJECT_0&&wait!=WAIT_ABANDONED)return false;
 struct Release{HANDLE mutex;~Release(){ReleaseMutex(mutex);}} release{mutex.h};
 const auto module=LoadLibraryExW((systemDirectory()+L"\\cfgmgr32.dll").c_str(),nullptr,LOAD_LIBRARY_SEARCH_SYSTEM32);if(!module)throw 1;
 struct Library{HMODULE value;~Library(){FreeLibrary(value);}} library{module};using WaitPnp=ULONG(WINAPI*)(ULONG);const auto idle=reinterpret_cast<WaitPnp>(GetProcAddress(module,"CMP_WaitNoPendingInstallEvents"));if(!idle||idle(0)!=0)return false;
 const auto system=systemDirectory(),windows=windowsDirectory();
 if(!legacyNativeInventoryQuiescent(legacyNativeProcessInventory(),GetCurrentProcessId(),system+L"\\msiexec.exe",windows+L"\\SysWOW64\\msiexec.exe"))return false;
 RetainedPaths canonical;const auto root=known(FOLDERID_ProgramData)+L"\\DevourAgent";retainDirectoryChain(canonical,root,true);
 HKEY key{};const auto opened=RegOpenKeyExW(HKEY_LOCAL_MACHINE,L"SOFTWARE\\Devour\\VpnAgent",0,READ_CONTROL|KEY_QUERY_VALUE|KEY_WOW64_64KEY,&key);
 if(opened!=ERROR_FILE_NOT_FOUND){if(opened!=ERROR_SUCCESS)throw 1;struct Key{HKEY value;~Key(){RegCloseKey(value);}} keyLease{key};DWORD size{};RegGetKeySecurity(key,OWNER_SECURITY_INFORMATION|DACL_SECURITY_INFORMATION,nullptr,&size);if(size<SECURITY_DESCRIPTOR_MIN_LENGTH||size>65536)throw 1;
  std::vector<unsigned char> bytes(size);if(RegGetKeySecurity(key,OWNER_SECURITY_INFORMATION|DACL_SECURITY_INFORMATION,reinterpret_cast<PSECURITY_DESCRIPTOR>(bytes.data()),&size)!=ERROR_SUCCESS)throw 1;
  PSID owner{};PACL dacl{};BOOL present{},defaulted{};const auto sd=reinterpret_cast<PSECURITY_DESCRIPTOR>(bytes.data());
  if(!GetSecurityDescriptorOwner(sd,&owner,&defaulted)||!trustedSid(owner)||!GetSecurityDescriptorDacl(sd,&present,&dacl,&defaulted)||!present||!dacl||!dacl->AceCount)throw 1;
  for(DWORD i=0;i<dacl->AceCount;++i){void* raw{};if(!GetAce(dacl,i,&raw))throw 1;const auto* header=static_cast<ACE_HEADER*>(raw);if(header->AceFlags&INHERIT_ONLY_ACE||header->AceType==ACCESS_DENIED_ACE_TYPE)continue;if(header->AceType!=ACCESS_ALLOWED_ACE_TYPE)throw 1;const auto* ace=static_cast<ACCESS_ALLOWED_ACE*>(raw);if(!trustedSid(const_cast<DWORD*>(&ace->SidStart))&&(ace->Mask&(GENERIC_ALL|GENERIC_WRITE|WRITE_DAC|WRITE_OWNER|DELETE|KEY_SET_VALUE|KEY_CREATE_SUB_KEY|KEY_CREATE_LINK)))throw 1;}
 }
 ServiceHandle manager;manager.h=OpenSCManagerW(nullptr,nullptr,SC_MANAGER_CONNECT);if(!manager.h)throw 1;const auto services=openOwnedServices(manager.h,root+L"\\DevourVpnAgent.exe");
 if(retainedNativeJobPending()||idle(0)!=0)return false;
 guardLog(attempt,L"ReconcileLegacyNativeOperation",root,ERROR_SUCCESS,L"LegacyProcessCensusMutationLeasePnpAndOwnedNamespaceProvedDebtRetained");return true;
}
DWORD serviceState(SC_HANDLE service,const std::wstring& name){
 SERVICE_STATUS_PROCESS status{};DWORD bytes{};if(!QueryServiceStatusEx(service,SC_STATUS_PROCESS_INFO,reinterpret_cast<BYTE*>(&status),sizeof(status),&bytes))nativeFailure(L"RB_MSI_SERVICE_FAILED",L"QueryServiceStatus",name);return status.dwCurrentState;
}
void stopOwnedService(OwnedService& service){
 if(!ChangeServiceConfigW(service.handle.h,SERVICE_NO_CHANGE,SERVICE_DISABLED,SERVICE_NO_CHANGE,nullptr,nullptr,nullptr,nullptr,nullptr,nullptr,nullptr))nativeFailure(L"RB_MSI_SERVICE_FAILED",L"DisableOwnedService",service.name);
 service.changedStart=true;const auto until=GetTickCount64()+15000;bool sent=false;
 for(;;){const auto state=serviceState(service.handle.h,service.name);if(state==SERVICE_STOPPED)return;
  if(state!=SERVICE_STOP_PENDING&&!sent){SERVICE_STATUS status{};if(ControlService(service.handle.h,SERVICE_CONTROL_STOP,&status))sent=true;
   else {const auto error=GetLastError();if(error!=ERROR_SERVICE_NOT_ACTIVE&&error!=ERROR_SERVICE_CANNOT_ACCEPT_CTRL)nativeFailure(L"RB_MSI_SERVICE_FAILED",L"StopOwnedService",service.name,error);}}
  if(GetTickCount64()>=until)nativeFailure(L"RB_MSI_SERVICE_STOP_TIMEOUT",L"WaitOwnedServiceStopped",service.name,ERROR_TIMEOUT);Sleep(100);
 }
}
void restoreServiceStarts(std::string_view attempt,std::vector<OwnedService>& services)noexcept{
 try{if(retainedNativeJobPending()||hasNativeOperationDebt(attempt,false)){guardLog(attempt,L"RestoreServiceStartType",L"retained native operation",ERROR_TIMEOUT,L"RestoreDeferredWhileNativeOwnerRuns");return;}}
 catch(...){guardLog(attempt,L"RestoreServiceStartType",L"retained native operation",ERROR_INVALID_DATA,L"RestoreRefusedUnverifiedNativeDebt");return;}
 for(auto& service:services)if(service.changedStart&&service.handle.h){const auto restored=ChangeServiceConfigW(service.handle.h,SERVICE_NO_CHANGE,service.originalStart,SERVICE_NO_CHANGE,nullptr,nullptr,nullptr,nullptr,nullptr,nullptr,nullptr);const auto error=restored?ERROR_SUCCESS:GetLastError();guardLog(attempt,L"RestoreServiceStartType",service.name,error,restored?L"Restored":L"RecoveryRequired");if(restored)service.changedStart=false;}
}
void removeServicesNative(std::string_view attempt,const std::wstring& agent,bool& irreversible){
 if(retainedNativeJobPending()||hasNativeOperationDebt(attempt,false))nativeFailure(L"RB_MSI_PROCESS_TIMEOUT",L"NativeUninstallOwnerStillPending",L"SCM",ERROR_TIMEOUT);
 ServiceHandle manager;manager.h=OpenSCManagerW(nullptr,nullptr,SC_MANAGER_CONNECT);if(!manager.h)nativeFailure(L"RB_MSI_SERVICE_FAILED",L"OpenServiceManager",L"SCM");
 const auto canonicalAgent=known(FOLDERID_ProgramData)+L"\\DevourAgent\\DevourVpnAgent.exe";
 auto services=openOwnedServices(manager.h,canonicalAgent);
 struct RestoreOnFailure {std::string_view attempt;std::vector<OwnedService>& services;~RestoreOnFailure(){restoreServiceStarts(attempt,services);}} restore{attempt,services};
 std::optional<NativeFailure> primary;
 for(auto& service:services){try{stopOwnedService(service);}catch(const NativeFailure& error){guardLog(attempt,error.operation.c_str(),error.path,error.error,error.code.c_str());if(!primary)primary=error;}catch(...){if(!primary)primary=NativeFailure{L"RB_MSI_SERVICE_FAILED",L"StopOwnedService",service.name,ERROR_GEN_FAILURE};}}
 DWORD narrow=ERROR_GEN_FAILURE;try{narrow=runBounded(attempt,agent,{L"--remove-owned-network-policy"},std::filesystem::path(agent).parent_path().wstring(),30000);}catch(const NativeFailure& error){if(!primary)primary=error;guardLog(attempt,error.operation.c_str(),error.path,error.error,error.code.c_str());}
 // Stop failure never suppresses the independent narrow cleanup attempt. The
 // agent itself refuses unsafe running-service cases and reports that result.
 if(primary||narrow!=0){restoreServiceStarts(attempt,services);if(primary)throw *primary;nativeFailure(L"RB_MSI_OWNED_CLEANUP_PENDING",L"RemoveExactlyOwnedNetworkPolicy",agent,narrow);}
 DWORD full{};try{full=runBounded(attempt,agent,{L"--prepare-protection-uninstall"},std::filesystem::path(agent).parent_path().wstring(),60000);}
 catch(...){restoreServiceStarts(attempt,services);throw;}
 if(full!=0){restoreServiceStarts(attempt,services);nativeFailure(L"RB_MSI_OWNED_CLEANUP_PENDING",L"PrepareProtectionUninstall",agent,full);}
 // Repeat absence proof after full debt/adapter cleanup. No foreign adapter,
 // route, product, driver, or service name is ever enumerated for deletion here.
 const auto proof=runBounded(attempt,agent,{L"--remove-owned-network-policy"},std::filesystem::path(agent).parent_path().wstring(),30000);
  if(proof!=0){restoreServiceStarts(attempt,services);nativeFailure(L"RB_MSI_OWNED_CLEANUP_PENDING",L"VerifyExactlyOwnedNetworkPolicyAbsent",agent,proof);}
  std::vector<std::wstring> names;
  // Verify every service before the first irreversible deletion. Once entered,
  // retain Disabled start types and independently attempt every remaining name.
  for(auto& service:services)if(serviceState(service.handle.h,service.name)!=SERVICE_STOPPED)nativeFailure(L"RB_MSI_SERVICE_STOP_TIMEOUT",L"VerifyOwnedServiceStillStopped",service.name,ERROR_SERVICE_NOT_ACTIVE);
  if(!guardLog(attempt,L"NativeUninstallCommitBoundary",canonicalAgent,ERROR_SUCCESS,L"ForwardCleanupDebtPrivateRecordsRetained"))nativeFailure(L"RB_INSTALL_LOG_UNSAFE",L"FlushNativeUninstallCommitDebt",canonicalAgent,ERROR_WRITE_FAULT);
  irreversible=true;for(auto& service:services)service.changedStart=false;
  std::optional<NativeFailure> deleteFailure;
  for(auto& service:services){
   if(!DeleteService(service.handle.h)){const auto error=GetLastError();guardLog(attempt,L"DeleteOwnedService",service.name,error,L"CommittedUninstallCleanupPending");if(!deleteFailure)deleteFailure=NativeFailure{L"RB_MSI_SERVICE_DELETE_PENDING",L"DeleteOwnedService",service.name,error};}names.push_back(service.name);
 }
  services.clear(); // Release our SCM handles before verifying actual absence.
  if(deleteFailure)throw *deleteFailure;
 const auto until=GetTickCount64()+15000;
 for(const auto& name:names){for(;;){const auto check=OpenServiceW(manager.h,name.c_str(),SERVICE_QUERY_STATUS);if(!check){const auto error=GetLastError();if(error==ERROR_SERVICE_DOES_NOT_EXIST)break;if(error!=ERROR_SERVICE_MARKED_FOR_DELETE)nativeFailure(L"RB_MSI_SERVICE_DELETE_PENDING",L"VerifyServiceAbsent",name,error);}else CloseServiceHandle(check);
   if(GetTickCount64()>=until)nativeFailure(L"RB_MSI_SERVICE_DELETE_PENDING",L"WaitServiceAbsent",name,ERROR_TIMEOUT);Sleep(100);
  }}
 // Native-only cleanup leaves the registry and file cleanup pending. Keep the
 // installed maintenance image for a later full recovery with the provisioner.
 guardLog(attempt,L"NativeUninstall",canonicalAgent,ERROR_SUCCESS,L"ExactlyOwnedServicesAndNetworkPolicyAbsentPrivateRecordsRetained");
}
DWORD runProvisioner(std::string_view attempt,const std::wstring& root,const wchar_t* operation,const std::wstring& cleanupAgent={}){
 requireScriptPolicy();RetainedPaths platform;const auto powershell=systemDirectory()+L"\\WindowsPowerShell\\v1.0\\powershell.exe";
 retainDirectoryChain(platform,std::filesystem::path(powershell).parent_path().wstring());retainFile(platform,powershell);
 std::vector<std::wstring> arguments{L"-NoLogo",L"-NoProfile",L"-NonInteractive",L"-ExecutionPolicy",L"Bypass",L"-File",root+L"\\provision-agent.ps1",operation,L"-InstallAttemptId",wide(attempt)};
 if(!cleanupAgent.empty()){arguments.push_back(L"-CleanupAgentExecutable");arguments.push_back(cleanupAgent);}
 return runBounded(attempt,powershell,arguments,root,devour::installer::provisionerWaitBudgetMs,true);
}
std::vector<std::string> provisionerFailureDetails(std::string_view bytes){
 // Display-only diagnostics from the already protected attempt record. They
 // never select a binary, grant recovery authority or change the first code.
 std::vector<std::string> result;
 if(bytes.empty()||bytes.size()>4096||decodeInstallFailureBytes(bytes)==L"RB_INSTALL_SCRIPT_FAILED")return result;
 size_t begin=bytes.find('\n');
 while(begin!=bytes.npos&&result.size()<4){
  ++begin;const auto end=bytes.find('\n',begin);const auto line=bytes.substr(begin,end==bytes.npos?bytes.size()-begin:end-begin);begin=end;
  if(line.empty())continue;
  const auto record=nlohmann::json::parse(line,nullptr,false);
  if(record.is_discarded()||!record.is_object()||!record.contains("magic")||!record["magic"].is_string()||record["magic"]!="RBINSTALLAUX1")continue;
  for(const auto* kind:{"failure_details","failure_cleanup_details"}){
   if(!record.contains(kind)||!record[kind].is_object())continue;
   const auto& detail=record[kind];nlohmann::json projected{{"kind",kind}};
   for(const auto* field:{"operation","step","exception_type","message","source_file","function","native_operation","native_path"}){
    if(!detail.contains(field)||!detail[field].is_string())continue;
    const auto value=detail[field].get<std::string>();
    if(value.empty()||value.size()>768||std::any_of(value.begin(),value.end(),[](unsigned char c){return c<32||c==127;}))continue;
    projected[field]=value;
   }
   for(const auto* field:{"win32_error","native_error","hresult","source_line"})if(detail.contains(field)&&detail[field].is_number_integer())projected[field]=detail[field];
   if(detail.contains("native_command")&&detail["native_command"].is_string()){
    const auto command=detail["native_command"].get<std::string>();
    if(command=="--remove-owned-wfp-policy"||command=="--remove-legacy-owned-wfp-policy"||command=="--remove-owned-network-policy")projected["native_command"]=command;
   }
   if(detail.contains("native_exit_code")){
    const auto& exit=detail["native_exit_code"];
    const bool bounded=exit.is_number_unsigned()?exit.get<std::uint64_t>()<=2147483647ULL:
     exit.is_number_integer()&&exit.get<std::int64_t>()>=-2147483648LL&&exit.get<std::int64_t>()<=2147483647LL;
    if(bounded)projected["native_exit_code"]=exit.get<std::int32_t>();
   }
   if(projected.size()>1){const auto text=projected.dump();if(text.size()<=2048)result.push_back(text);}
   if(result.size()>=4)break;
  }
 }
 return result;
}
void reportProvisionerFailure(MSIHANDLE h,std::string_view attempt,const wchar_t* operation) noexcept {
 try{
  RetainedPaths retained;retainDirectoryChain(retained,logRoot());
  const auto path=logRoot()+L"\\"+wide(attempt)+L".json";
  const auto file=retainFile(retained,path);const auto bytes=readHeld(file,path,4096);
  for(const auto& detail:provisionerFailureDetails(bytes)){
   const auto text=wide(detail);
   guardLog(attempt,operation,text,ERROR_SUCCESS,L"ProtectedProvisionerFailureDetail");
   message(h,L"RB_PROVISIONER_DETAIL1 "+text,INSTALLMESSAGE_INFO);
  }
 }catch(...){guardLog(attempt,operation,L"protected attempt diagnostics",ERROR_INVALID_DATA,L"FailureDetailsUnavailable");}
}
DWORD runUninstallWithSafety(std::string_view attempt,const std::wstring& root,const std::wstring& agent){
 try{
  const auto exit=runProvisioner(attempt,root,L"-Uninstall",agent);
  if(exit==0)return exit;
  nativeFailure(L"RB_MSI_UNINSTALL_SCRIPT_FAILED",L"InstalledProvisionerUninstall",root+L"\\provision-agent.ps1",exit);
 }catch(...){
  // Preserve the primary failure. A timed-out/quarantined script still gets
  // an independent pinned-agent attempt to remove exactly owned WFP and NRPT.
  try{const auto result=runBounded(attempt,agent,{L"--remove-owned-network-policy"},std::filesystem::path(agent).parent_path().wstring(),15000,false,NativeJob::IndependentPolicyCleanup);
   guardLog(attempt,L"UninstallFailureOwnedWfpCleanup",agent,result,result==0?L"OwnedPolicyAbsent":L"RecoveryRequired");
  }catch(const NativeFailure& error){guardLog(attempt,error.operation.c_str(),error.path,error.error,L"UninstallSafetyCleanupFailed");}catch(...){}
  throw;
 }
}
void rollbackOwnedWfpSafety(MSIHANDLE h,std::string_view attempt,VerifiedBridge& bridge) noexcept {
 try {
  RetainedPaths installed;
  // The bridge image has already passed the immutable bridge manifest/pin.
  // When the mutable snapshot is unavailable, the fixed bridge agent or
  // installed agent still qualifies by the same compiled pin.
  const auto agent=bridge.available?bridge.bridgeRoot+L"\\bin\\devour-vpn-agent.exe":
   retainCleanupAgent(installed,known(FOLDERID_ProgramFiles)+L"\\Devour",attempt,true);
  if(bridge.available){const auto file=retainFile(bridge.retained,agent);
   if(hashHeld(file,agent)!=compiledAgentPin())nativeFailure(L"RB_MSI_PIN_REFUSED",L"VerifyRollbackCleanupAgentSha256",agent,ERROR_CRC);
   retainSystemImports(bridge.retained,file,agent);
  }
  const auto result=runBounded(attempt,agent,{L"--remove-owned-network-policy"},std::filesystem::path(agent).parent_path().wstring(),15000,false,NativeJob::IndependentPolicyCleanup);
  guardLog(attempt,L"RollbackFailureOwnedWfpCleanup",agent,result,result==0?L"OwnedPolicyAbsentStrictNeedsReconnect":L"RecoveryRequired");
  if(result==0){message(h,L"RB_ROLLBACK_PROTECTION_RELEASED",INSTALLMESSAGE_INFO);message(h,L"При откате блокировка интернета Devour снята, в том числе в строгом режиме. После устранения ошибки подключите VPN заново.",INSTALLMESSAGE_WARNING);}
  if(result==0)return;
 }catch(const NativeFailure& error){guardLog(attempt,error.operation.c_str(),error.path,error.error,L"RollbackSafetyCleanupFailed");}
 catch(...){guardLog(attempt,L"RollbackFailureOwnedWfpCleanup",L"pinned Devour agent",ERROR_INVALID_DATA,L"RollbackSafetyCleanupFailed");}
 try{message(h,L"Devour network cleanup during rollback could not be verified. Retry with the trusted installer.",INSTALLMESSAGE_WARNING);}catch(...){}
}
bool terminalTransactionForCleanup(const nlohmann::json& doc,std::string_view attempt,const std::string& root){
 return doc.is_object()&&doc.value("magic",std::string{})=="RBMSITXN1"&&doc.value("attempt",std::string{})==attempt&&
  doc.value("root",std::string{})==root&&(doc.value("phase",std::string{})=="Committed"||doc.value("phase",std::string{})=="RolledBack");
}
bool obsoleteTransactionForCleanup(const nlohmann::json& doc,std::string_view attempt,const std::string& root,bool aged,bool newerCommit){
 if(!aged)return false;
 if(terminalTransactionForCleanup(doc,attempt,root))return true;
 // MSI serializes execution. Only a *later verified commit* supersedes an old
 // own RollbackPending snapshot; age alone never discards rollback authority.
 return newerCommit&&doc.is_object()&&doc.value("magic",std::string{})=="RBMSITXN1"&&doc.value("attempt",std::string{})==attempt&&
  doc.value("root",std::string{})==root&&doc.value("phase",std::string{})=="RollbackPending"&&
  devour::installer::lowerHex(doc.value("incoming_agent_sha256",std::string{}),64);
}
bool agedHandle(HANDLE file,unsigned days)noexcept{
 FILETIME modified{},now{};GetSystemTimeAsFileTime(&now);
 if(!GetFileTime(file,nullptr,nullptr,&modified))return false;
 const auto ticks=[](const FILETIME& value){return(static_cast<std::uint64_t>(value.dwHighDateTime)<<32U)|value.dwLowDateTime;};
 return devour::installer::olderThanDays(ticks(now),ticks(modified),days);
}
void removeTerminalTransactionTree(const std::wstring& root){
 // Validate and retain the whole bounded tree before deleting anything.
 // Handle disposition never follows a path after validation. A reparse,
 // untrusted, over-limit or locked entry leaves the transaction for retry.
 RetainedPaths retained;std::vector<HANDLE> removal;std::vector<std::pair<std::wstring,unsigned>> directories{{root,0}};
 const auto open=[&](const std::wstring& path,bool directory){
  const auto h=CreateFileW(path.c_str(),DELETE|READ_CONTROL|FILE_READ_ATTRIBUTES,FILE_SHARE_READ|FILE_SHARE_WRITE,nullptr,OPEN_EXISTING,
   FILE_FLAG_OPEN_REPARSE_POINT|(directory?FILE_FLAG_BACKUP_SEMANTICS:0),nullptr);
  if(h==INVALID_HANDLE_VALUE)nativeFailure(L"RB_MSI_PATH_REFUSED",L"OpenTerminalCleanupEntry",path);
  retained.add(h);if(!safe(h,false))nativeFailure(L"RB_MSI_PATH_REFUSED",L"VerifyTerminalCleanupEntry",path,ERROR_ACCESS_DENIED);
  return h;
 };
 removal.push_back(open(root,true));
 for(size_t i=0;i<directories.size();++i){
  if(directories[i].second>12||directories.size()>128||removal.size()>384)throw 1;
  WIN32_FIND_DATAW data{};const auto search=FindFirstFileW((directories[i].first+L"\\*").c_str(),&data);
  if(search==INVALID_HANDLE_VALUE)throw 1;struct Search{HANDLE h;~Search(){FindClose(h);}} close{search};
  for(;;){const std::wstring name=data.cFileName;
   if(name!=L"."&&name!=L".."){
    if((data.dwFileAttributes&FILE_ATTRIBUTE_REPARSE_POINT)||removal.size()>=384)throw 1;
    const auto path=directories[i].first+L"\\"+name;const bool directory=(data.dwFileAttributes&FILE_ATTRIBUTE_DIRECTORY)!=0;
    removal.push_back(open(path,directory));if(directory)directories.push_back({path,directories[i].second+1});
   }
   if(FindNextFileW(search,&data))continue;if(GetLastError()!=ERROR_NO_MORE_FILES)throw 1;break;
  }
 }
 for(auto i=removal.rbegin();i!=removal.rend();++i){FILE_DISPOSITION_INFO remove{TRUE};
  if(!SetFileInformationByHandle(*i,FileDispositionInfo,&remove,sizeof(remove)))nativeFailure(L"RB_MSI_PATH_REFUSED",L"RemoveTerminalCleanupEntry",root);
  CloseHandle(*i);const auto at=std::find(retained.handles.begin(),retained.handles.end(),*i);if(at!=retained.handles.end())*at=INVALID_HANDLE_VALUE;
 }
}
void cleanupTerminalTransactions(std::string_view current,bool uninstall=false)noexcept{
 try{
  RetainedPaths parent;const auto root=known(FOLDERID_ProgramData)+L"\\DevourAgent\\maintenance\\msi-transactions";
  if(!retainDirectoryChain(parent,root,true))return;WIN32_FIND_DATAW data{};
  bool newerCommit=false;
  if(!uninstall){try{RetainedPaths proof;const auto path=root+L"\\"+wide(current)+L"\\transaction-v1.json";
   const auto file=retainFile(proof,path);const auto doc=strictTransactionJson(readHeld(file,path,262144));
   newerCommit=terminalTransactionForCleanup(doc,current,utf8(known(FOLDERID_ProgramData)+L"\\DevourAgent"))&&doc.value("phase",std::string{})=="Committed";
  }catch(...){}}
  const auto search=FindFirstFileW((root+L"\\*").c_str(),&data);if(search==INVALID_HANDLE_VALUE)return;
  struct Search{HANDLE h;~Search(){FindClose(h);}} close{search};std::vector<std::string> attempts;size_t entries{};
  for(;;){if(++entries>128)break;const auto name=utf8(data.cFileName);
   if(devour::installer::canonicalAttempt(name)&&name!=current&&(data.dwFileAttributes&FILE_ATTRIBUTE_DIRECTORY)&&!(data.dwFileAttributes&FILE_ATTRIBUTE_REPARSE_POINT))attempts.push_back(name);
   if(FindNextFileW(search,&data))continue;if(GetLastError()!=ERROR_NO_MORE_FILES)return;break;
  }
  size_t removed{};for(const auto& attempt:attempts){if(removed>=8)return;const auto directory=root+L"\\"+wide(attempt);
   try{
    bool terminal=false;{
     RetainedPaths candidate;if(!retainDirectoryChain(candidate,directory,true))continue;const auto path=directory+L"\\transaction-v1.json";
     const auto file=retainFile(candidate,path,true);if(file==INVALID_HANDLE_VALUE)continue;
     terminal=obsoleteTransactionForCleanup(strictTransactionJson(readHeld(file,path,262144)),attempt,utf8(known(FOLDERID_ProgramData)+L"\\DevourAgent"),agedHandle(file,7U),newerCommit);
    }
    if(!terminal)continue;removeTerminalTransactionTree(directory);++removed;
    guardLog(current,L"RemoveTerminalTransaction",directory,ERROR_SUCCESS,uninstall?L"RemovedAfterOwnedUninstall":L"RemovedAfterNewCommit");
   }catch(...){guardLog(current,L"RemoveTerminalTransaction",directory,ERROR_ACCESS_DENIED,L"RetainedForRetry");}
  }
 }catch(...){}
}
void cleanupOldAttemptLogs(std::string_view current)noexcept{
 try{
  RetainedPaths parent;const auto root=logRoot();if(!retainDirectoryChain(parent,root,true))return;
  WIN32_FIND_DATAW data{};const auto search=FindFirstFileW((root+L"\\*.json").c_str(),&data);if(search==INVALID_HANDLE_VALUE)return;
  struct Search{HANDLE h;~Search(){FindClose(h);}} close{search};size_t checked{},removed{};
  do{
   if(++checked>128||removed>=8)break;const auto leaf=utf8(data.cFileName);
   if(leaf.size()!=41||!leaf.ends_with(".json")||(data.dwFileAttributes&(FILE_ATTRIBUTE_DIRECTORY|FILE_ATTRIBUTE_REPARSE_POINT)))continue;
   const auto attempt=leaf.substr(0,36);if(attempt==current||!devour::installer::canonicalAttempt(attempt))continue;
   try{
    RetainedPaths files;std::vector<HANDLE> handles;bool primaryProven=false;
    for(const auto* suffix:{L".json",L".guard.jsonl",L".native.json"}){
     const auto path=root+L"\\"+wide(attempt)+suffix;
     const auto file=CreateFileW(path.c_str(),GENERIC_READ|DELETE|READ_CONTROL|FILE_READ_ATTRIBUTES,FILE_SHARE_READ,nullptr,OPEN_EXISTING,FILE_FLAG_OPEN_REPARSE_POINT,nullptr);
     if(file==INVALID_HANDLE_VALUE){if(GetLastError()==ERROR_FILE_NOT_FOUND)continue;throw 1;}
     files.add(file);if(!safe(file,false)||!agedHandle(file,30U))throw 1;handles.push_back(file);
     if(std::wstring_view(suffix)==L".json"){
      const auto body=readHeld(file,path,262144);
      const auto primary=strictTransactionJson(body.substr(0,body.find('\n')));
      const auto code=primary.value("code",std::string{});
      if(!primary.is_object()||primary.value("magic",std::string{})!="RBINSTALLRESULT1"||primary.value("state",std::string{})!="TERMINAL"||
       (code!="RB_INSTALL_OK"&&!knownInstallFailureCode(code)))throw 1;
      primaryProven=true;
     }
    }
    // The exact terminal primary and all known auxiliaries are held against
    // writers/deletion first. Active/foreign/unproved groups are retained.
    if(handles.empty()||!primaryProven)continue;
    for(const auto file:handles){FILE_DISPOSITION_INFO remove{TRUE};if(!SetFileInformationByHandle(file,FileDispositionInfo,&remove,sizeof(remove)))throw 1;}
    ++removed;
   }catch(...){guardLog(current,L"RemoveOldAttemptLog",root+L"\\"+wide(attempt),ERROR_ACCESS_DENIED,L"RetainedForRetry");}
  }while(FindNextFileW(search,&data));
 }catch(...){}
}
void requireAttemptLog(std::string_view attempt){
 RetainedPaths retained;createProtectedLogRoot(retained);const auto path=logRoot()+L"\\"+wide(attempt)+L".guard.jsonl";
 ProtectedFileSecurity fileSecurity;
 const auto file=CreateFileW(path.c_str(),GENERIC_WRITE|READ_CONTROL|FILE_READ_ATTRIBUTES,FILE_SHARE_READ,&fileSecurity.attributes,OPEN_ALWAYS,FILE_FLAG_OPEN_REPARSE_POINT,nullptr);
 if(file==INVALID_HANDLE_VALUE)nativeFailure(L"RB_INSTALL_LOG_UNSAFE",L"OpenGuardAttemptLog",path);retained.add(file);
 if(!safeScriptFile(file))nativeFailure(L"RB_INSTALL_LOG_UNSAFE",L"VerifyGuardAttemptLog",path,ERROR_ACCESS_DENIED);
 LARGE_INTEGER size{},zero{};if(!GetFileSizeEx(file,&size)||size.QuadPart>65536||!SetFilePointerEx(file,zero,nullptr,FILE_END))nativeFailure(L"RB_INSTALL_LOG_UNSAFE",L"BoundGuardAttemptLog",path,ERROR_FILE_TOO_LARGE);
 const auto line=std::string("{\"magic\":\"RBMSIGUARD1\",\"operation\":\"BeginNativeAction\"}\n");DWORD written{};
 if(!WriteFile(file,line.data(),static_cast<DWORD>(line.size()),&written,nullptr)||written!=line.size()||!FlushFileBuffers(file))nativeFailure(L"RB_INSTALL_LOG_UNSAFE",L"WriteGuardAttemptLog",path);
}
bool uninstallFromRetainedBridge(std::string_view uninstallAttempt){
 RetainedPaths parent;const auto root=known(FOLDERID_ProgramData)+L"\\DevourAgent\\maintenance\\msi-transactions";
 if(!retainDirectoryChain(parent,root,true))return false;
 WIN32_FIND_DATAW data{};const auto search=FindFirstFileW((root+L"\\*").c_str(),&data);
 if(search==INVALID_HANDLE_VALUE){const auto error=GetLastError();if(isMissing(error))return false;nativeFailure(L"RB_MSI_PATH_REFUSED",L"EnumerateRetainedAttempts",root,error);}
 struct Search{HANDLE h;~Search(){FindClose(h);}} close{search};std::vector<std::string> attempts;
 for(;;){const auto name=utf8(data.cFileName);if(devour::installer::canonicalAttempt(name)){
   if((data.dwFileAttributes&FILE_ATTRIBUTE_REPARSE_POINT)||!(data.dwFileAttributes&FILE_ATTRIBUTE_DIRECTORY))nativeFailure(L"RB_MSI_PATH_REFUSED",L"VerifyRetainedAttemptDirectory",root+L"\\"+wide(name),ERROR_ACCESS_DENIED);
   if(attempts.size()>=128)nativeFailure(L"RB_MSI_TRANSACTION_REFUSED",L"BoundRetainedAttempts",root,ERROR_INVALID_DATA);attempts.push_back(name);
  }
  if(FindNextFileW(search,&data))continue;const auto error=GetLastError();if(error!=ERROR_NO_MORE_FILES)nativeFailure(L"RB_MSI_PATH_REFUSED",L"EnumerateRetainedAttempts",root,error);break;
 }
 std::sort(attempts.begin(),attempts.end());const auto expected=compiledAgentPin();
 for(const auto& attempt:attempts){VerifiedBridge bridge;verifyBridge(bridge,attempt,true);if(!bridge.available||bridge.transaction["phase"]!="Committed"||bridge.transaction["incoming_agent_sha256"]!=expected)continue;
   verifyBridgeInventory(bridge);const auto exit=runUninstallWithSafety(uninstallAttempt,bridge.bridgeRoot,bridge.bridgeRoot+L"\\bin\\devour-vpn-agent.exe");
  if(exit!=0)nativeFailure(L"RB_MSI_UNINSTALL_SCRIPT_FAILED",L"RetainedBridgeUninstall",bridge.bridgeRoot+L"\\provision-agent.ps1",exit);return true;
 }
 return false;
}
std::wstring installFailureAdvice(std::wstring_view code){
 return devour::installer::plainInstallFailure(code);
}
UINT guardedFailure(MSIHANDLE h,std::string_view attempt,const NativeFailure& failure) noexcept {
 guardLog(attempt,failure.operation.c_str(),failure.path,failure.error,failure.code.c_str());
 try{
  if(devour::installer::canonicalAttempt(attempt)){
   RetainedPaths retained;createProtectedLogRoot(retained);const auto path=logRoot()+L"\\"+wide(attempt)+L".native.json";
   ProtectedFileSecurity fileSecurity;
   const auto file=CreateFileW(path.c_str(),GENERIC_WRITE|READ_CONTROL|FILE_READ_ATTRIBUTES,FILE_SHARE_READ,&fileSecurity.attributes,CREATE_NEW,FILE_FLAG_OPEN_REPARSE_POINT,nullptr);
   if(file!=INVALID_HANDLE_VALUE){retained.add(file);if(safeScriptFile(file)){
    const auto bytes=nlohmann::json{{"magic","RBMSIGUARDRESULT1"},{"code",utf8(failure.code)}}.dump();DWORD written{};
    if(WriteFile(file,bytes.data(),static_cast<DWORD>(bytes.size()),&written,nullptr)&&written==bytes.size())FlushFileBuffers(file);
   }}
  }
 }catch(...){}
  try{message(h,L"RB_INSTALL_FAILURE_CODE: "+failure.code+L"; "+failure.operation+L" (Win32 "+std::to_wstring(failure.error)+L").",INSTALLMESSAGE_INFO);message(h,installFailureAdvice(failure.code),INSTALLMESSAGE_ERROR);}catch(...){}
 return ERROR_INSTALL_FAILURE;
}
std::wstring failureCode(MSIHANDLE h){
 const auto script=scriptFailureCode(h);if(script!=L"RB_INSTALL_SCRIPT_FAILED")return script;
 try{
  const auto attempt=attemptId(property(h,L"DevourInstallAttempt"));RetainedPaths retained;retainDirectoryChain(retained,logRoot());
  const auto path=logRoot()+L"\\"+wide(attempt)+L".native.json";const auto file=retainFile(retained,path);
  const auto doc=strictTransactionJson(readHeld(file,path,1024));if(!doc.is_object()||doc.size()!=2||doc.value("magic",std::string{})!="RBMSIGUARDRESULT1")return script;
  const auto code=doc.value("code",std::string{});
  constexpr std::string_view allowed[]{"RB_MSI_ATTEMPT_REFUSED","RB_MSI_SYSTEM_REQUIRED","RB_MSI_PATH_REFUSED","RB_MSI_FILE_REFUSED","RB_MSI_DOCUMENT_REFUSED","RB_MSI_PIN_REFUSED",
   "RB_POWERSHELL_POLICY_REFUSED","RB_MSI_ROLLBACK_DISABLED","RB_INSTALL_LOG_UNSAFE","RB_MSI_PROCESS_FAILED","RB_MSI_PROCESS_TIMEOUT","RB_MSI_BRIDGE_MANIFEST_REFUSED","RB_MSI_TRANSACTION_MISSING",
   "RB_MSI_TRANSACTION_REFUSED","RB_MSI_AGENT_PIN_REQUIRED","RB_MSI_AGENT_IMPORT_REFUSED","RB_MSI_CLEANUP_AGENT_MISSING","RB_MSI_SERVICE_REFUSED","RB_MSI_SERVICE_FAILED","RB_MSI_SERVICE_STOP_TIMEOUT",
   "RB_MSI_OWNED_CLEANUP_PENDING","RB_MSI_SERVICE_DELETE_PENDING","RB_MSI_UNINSTALL_SCRIPT_FAILED","RB_MSI_ROLLBACK_FAILED","RB_MSI_COMMIT_FAILED","RB_MSI_UNINSTALL_FAILED"};
  if(std::find(std::begin(allowed),std::end(allowed),code)!=std::end(allowed))return wide(code);
 }catch(...){}
 return script;
}
void launchAfterCommittedTransaction(std::string_view attempt,const std::wstring& transactionRoot)noexcept{
 const auto path=transactionRoot+L"\\transaction-v1.json";
 try{
  RetainedPaths retained;retainDirectoryChain(retained,transactionRoot);
  const auto doc=devour::installer::readMutableTransactionSnapshot(
   [&]{return MutableTransactionRead(path,false);},[&](const auto& read){return strictTransactionJson(readHeld(read.file,path,262144));});
  if(!doc.is_object()||doc.value("magic",std::string{})!="RBMSITXN1"||doc.value("attempt",std::string{})!=attempt||doc.value("phase",std::string{})!="Committed"||
     doc.value("root",std::string{})!=utf8(known(FOLDERID_ProgramData)+L"\\DevourAgent")){
   guardLog(attempt,L"OptionalDesktopRestart",path,ERROR_INVALID_DATA,L"CommittedMetadataUnavailable");return;
  }
  if(!doc.contains("setup_launches_app")||!doc["setup_launches_app"].is_boolean()||!doc.contains("launch_target_sid")||!doc["launch_target_sid"].is_string()){
   guardLog(attempt,L"OptionalDesktopRestart",path,ERROR_INVALID_DATA,L"LaunchMetadataUnavailable");return;
  }
  if(doc["setup_launches_app"].get<bool>()){guardLog(attempt,L"OptionalDesktopRestart",path,ERROR_SUCCESS,L"SetupOwnsPostMsiRestart");return;}
  const auto target=wide(doc["launch_target_sid"].get<std::string>());
  if(!userSid(target)){guardLog(attempt,L"OptionalDesktopRestart",path,ERROR_INVALID_SID,L"TargetSidRefused");return;}
#ifdef DEVOUR_MSI_GUARD_TEST
  guardLog(attempt,L"OptionalDesktopRestart",path,ERROR_SUCCESS,L"InertFixtureNeverLaunchesGui");
#else
  DWORD session{};if(!ProcessIdToSessionId(GetCurrentProcessId(),&session)){guardLog(attempt,L"OptionalDesktopRestart",path,GetLastError(),L"CurrentSessionUnavailable");return;}
  // Every checked commit operation has returned successfully. Restart is
  // optional; the shared broker verifies the pinned GUI and launches only its
  // intended Explorer desktop user, with --after-install, outside the MSI job.
  const auto result=devour::setup::launchInstalledClientForInteractiveUser(target,session);
  const auto detail=std::wstring(result.launched?L"InteractiveUserStartedAfterCommit":L"OptionalRestartUnavailable")+
   (result.diagnostic.empty()?std::wstring{}:L"; "+result.diagnostic);
  guardLog(attempt,L"OptionalDesktopRestart",known(FOLDERID_ProgramFiles)+L"\\Devour\\bin\\Devour.exe",result.win32,detail.c_str());
#endif
 }catch(const NativeFailure& error){guardLog(attempt,error.operation.c_str(),error.path,error.error,L"OptionalRestartUnavailable");}
 catch(...){guardLog(attempt,L"OptionalDesktopRestart",path,ERROR_INVALID_DATA,L"OptionalRestartUnavailable");}
}
}

// Pure read-only export: the real-OS regression exercises the exact shipped
// Guard implementation without opening an install transaction or invoking UI.
extern "C" __declspec(dllexport) UINT __stdcall DevourCheckWindowsVersion(DWORD* major, DWORD* build, DWORD* error) noexcept {
 if(!major || !build || !error)return ERROR_INVALID_PARAMETER;
 const auto os=devour::installer::currentWindowsBuild();
 *major=os.major;*build=os.build;*error=os.error;
 return os.error?os.error:(devour::installer::windowsBuildSupported(os)?ERROR_SUCCESS:ERROR_OLD_WIN_VERSION);
}

extern "C" __declspec(dllexport) UINT __stdcall DevourValidateCanonicalRoot(MSIHANDLE h) noexcept {
 const wchar_t* phase=L"database";
 try {
  MsiSetPropertyW(h,L"DevourRootGuardPassed",L"");MsiSetPropertyW(h,L"DevourSetupLaunchOption",L"");Msi db;db.h=MsiGetActiveDatabase(h);if(!db.h)throw 1;
  if(MsiSetPropertyW(h,L"DevourRequiredRepinPins",L"")!=ERROR_SUCCESS)throw 1;
  const auto setupLaunchesApp=property(h,L"DEVOUR_SETUP_LAUNCHES_APP");
  if(!setupLaunchesApp.empty()&&setupLaunchesApp!=L"0"&&setupLaunchesApp!=L"1")return refuse(h,L"RB_SETUP_LAUNCH_PROPERTY",L"DEVOUR_SETUP_LAUNCHES_APP must be exactly 0 or 1.");
  if(setupLaunchesApp==L"1")MsiSetPropertyW(h,L"DevourSetupLaunchOption",L"-SetupLaunchesApp");
  const bool removing=same(property(h,L"REMOVE"),L"ALL");
  const bool upgrading=!property(h,L"UPGRADINGPRODUCTCODE").empty();
  phase=L"desktop update exit";
  if(!removing&&!waitForDesktopUpdateExit(h)) return refuse(h,L"RB_DESKTOP_UPDATE_STOP_PENDING",
      L"Devour is still closing or finishing a requested Disconnect. Wait for Devour and try the update again.");
  if(!removing){DWORD major{},build{},error{};const auto result=DevourCheckWindowsVersion(&major,&build,&error);
   message(h,L"RB_WINDOWS_BUILD_CHECK: source=RtlGetNtVersionNumbers; major="+std::to_wstring(major)+L"; build="+std::to_wstring(build)+L"; win32="+std::to_wstring(error)+L"; supported="+(result==ERROR_SUCCESS?L"1":L"0"),INSTALLMESSAGE_INFO);
   if(error)return refuse(h,L"RB_WINDOWS_VERSION_QUERY_FAILED",L"Не удалось определить версию Windows. Точная причина записана в журнале установки. Работающая служба не остановлена.");
   if(result!=ERROR_SUCCESS)return refuse(h,L"RB_WINDOWS_VERSION_UNSUPPORTED",devour::installer::minimumWindowsMessage);}
  phase=L"PowerShell Group Policy";requireProvisioningScriptPolicy(removing,upgrading,[]{requireScriptPolicy();});
   if(devour::installer::requiresRollbackInfrastructure(removing,!property(h,L"UPGRADINGPRODUCTCODE").empty())){const auto disabled=property(h,L"RollbackDisabled"),disableRequest=property(h,L"DISABLEROLLBACK");
   if((!disabled.empty()&&disabled!=L"0")||(!disableRequest.empty()&&disableRequest!=L"0")||!MsiGetMode(h,MSIRUNMODE_ROLLBACKENABLED)||rollbackPolicyDisabled(HKEY_LOCAL_MACHINE)||rollbackPolicyDisabled(HKEY_CURRENT_USER))
     return refuse(h,L"RB_MSI_ROLLBACK_DISABLED",L"Windows Installer rollback is disabled. Enable rollback through the responsible policy before provisioning or full uninstall; no private state was changed.");
  }
  // This metadata is interpolated into a later SYSTEM command. Secure/Hidden
  // transport is insufficient: reject non-hex, quotes, whitespace and overflow
  // before either UI or execute sequence can construct CustomActionData.
  const auto openVpnFailureHex=property(h,L"DEVOUR_OPENVPN_FAILURE_HEX");
  if(openVpnFailureHex.size()>1200||openVpnFailureHex.size()%2!=0||
     !std::all_of(openVpnFailureHex.begin(),openVpnFailureHex.end(),[](wchar_t c){return (c>=L'0'&&c<=L'9')||(c>=L'a'&&c<=L'f')||(c>=L'A'&&c<=L'F');}))
   return refuse(h,L"RB_OPENVPN_SETUP_PROPERTY",L"OpenVPN component failure metadata must be bounded hexadecimal data.");
  if(!openVpnFailureHex.empty())MsiSetPropertyW(h,L"DEVOUR_ENABLE_OPENVPN",L"0");
  // Read immutable database authoring, never public client-supplied search values.
  const auto dir=authored(db,L"DevourGuardDirectory"),file=authored(db,L"DevourGuardFile");
  const auto component=field(db,L"SELECT `ComponentId` FROM `CompLocator` WHERE `Signature_`='DevourProvisionerSignature'");
  const auto upgrade=authored(db,L"UpgradeCode"),product=authored(db,L"ProductCode");
  phase=L"authored metadata";
  if(!leaf(dir)||!leaf(file)||!guid(component)||!guid(upgrade)||!guid(product))throw 1;
  const auto root=known(FOLDERID_ProgramFiles)+L"\\"+dir+L"\\";
  std::wstring aclDetail;if(!protectedInstallChain(root,&aclDetail))return refuse(h,L"RB_INSTALL_ROOT_ACL_REFUSED",(L"The canonical installation ancestor is writable or redirected. "+aclDetail).c_str());
  phase=L"session root";
  const auto requested=property(h,L"INSTALL_ROOT");
  if(!requested.empty()&&!same(requested,root))return refuse(h,L"RB_INSTALL_ROOT_REFUSED",L"Use the canonical protected Program Files directory. Custom INSTALL_ROOT is refused.");
  std::vector<std::wstring> products;
  phase=L"related enumeration";
  if(MsiQueryProductStateW(product.c_str())!=INSTALLSTATE_UNKNOWN)products.push_back(product);
  for(DWORD i=0;i<64;++i){wchar_t code[39]{};const auto status=MsiEnumRelatedProductsW(upgrade.c_str(),0,i,code);if(status==ERROR_NO_MORE_ITEMS)break;if(status!=ERROR_SUCCESS||i==63)throw 1;if(std::find(products.begin(),products.end(),code)==products.end())products.emplace_back(code);}
  std::wstring upgrades,downgrades;const auto oursText=authored(db,L"ProductVersion");const auto ours=version(oursText);
  bool legacyUpgrade=false;
  const auto upgradePolicy=immutableUpgradePolicy(db,upgrade,oursText);
  phase=L"installed component paths";
  for(const auto& code:products){DWORD size=32768;std::wstring path(size,L'\0');const auto state=MsiGetComponentPathExW(code.c_str(),component.c_str(),nullptr,MSIINSTALLCONTEXT_MACHINE,path.data(),&size);
   if(size>=32768)return refuse(h,L"RB_EXISTING_ROOT_UNVERIFIED",L"The existing product location cannot be verified. Use trusted recovery before repair or upgrade.");
   path.resize(size);if(!same(path,root+file))return refuse(h,L"RB_EXISTING_ROOT_REFUSED",L"The existing product is outside the canonical protected directory. Use trusted recovery before repair or upgrade.");
   RetainedPaths existing;const auto registered=retainFile(existing,path,true);const bool missing=registered==INVALID_HANDLE_VALUE;
   if(!devour::installer::missingRegisteredComponentAllowed(static_cast<int>(state),true,missing))return refuse(h,L"RB_EXISTING_ROOT_UNVERIFIED",L"The registered canonical component cannot be verified. A missing own script may be restored by repair; an unsafe existing file is refused.");
   if(!same(code,product)){
    const auto installedVersion=version(productVersion(code));
    const auto kind=classifyRelatedProduct(installedVersion,ours,false,upgradePolicy);
    if(kind==RelatedProduct::Upgrade||kind==RelatedProduct::Downgrade){auto& list=kind==RelatedProduct::Upgrade?upgrades:downgrades;if(!list.empty())list+=L';';list+=code;}
    if(kind==RelatedProduct::Upgrade&&needsEarlyUpgradeRelocation(installedVersion,ours))legacyUpgrade=true;
   }
  }
  if(!removing&&!upgrades.empty()){
   phase=L"pinned file replacement";
   prepareMsiRepinFiles(h,db,root);
  }
  // Recomputed on each UI/execute invocation; no SECONDSEQUENCE/AppSearch dependency.
  phase=L"session publication";
  MsiSetPropertyW(h,L"DevourCanonicalGuiRoot",root.c_str());MsiSetPropertyW(h,L"INSTALL_ROOT",root.c_str());MsiSetPropertyW(h,L"DevourRootGuardPassed",L"1");
  // SecureCustomProperties is transport, not provenance. Recompute both lists
  // before remove/stage conditions, including when FindRelatedProducts is skipped.
  MsiSetPropertyW(h,L"WIX_UPGRADE_DETECTED",upgrades.c_str());MsiSetPropertyW(h,L"WIX_DOWNGRADE_DETECTED",downgrades.c_str());
  MsiSetPropertyW(h,L"DevourLegacyUpgradeDetected",legacyUpgrade?L"1":L"");
  if(same(property(h,L"REMOVE"),L"ALL"))MsiSetPropertyW(h,L"WIX_DOWNGRADE_DETECTED",L"");
  GUID attempt{};if(CoCreateGuid(&attempt)!=S_OK)throw 1;wchar_t id[39]{};StringFromGUID2(attempt,id,39);MsiSetPropertyW(h,L"DevourInstallAttempt",id);
  const auto explicitSid=property(h,L"DEVOUR_TARGET_USER_SID");const auto target=explicitSid.empty()?property(h,L"UserSID"):explicitSid;
  if(!same(property(h,L"REMOVE"),L"ALL")&&!userSid(target))return refuse(h,L"RB_TARGET_USER_REQUIRED",L"Specify DEVOUR_TARGET_USER_SID for the intended individual desktop user. SYSTEM/service/group or command text is refused.");
  MsiSetPropertyW(h,L"DevourTargetUserSid",target.c_str());
  if(products.empty()&&explicitSid.empty()&&!same(property(h,L"REMOVE"),L"ALL"))message(h,L"RB_TARGET_FROM_INITIATING_USER: Fresh MSI uses its initiating user's UserSID as the intended desktop user. For another desktop user specify DEVOUR_TARGET_USER_SID. UAC/SYSTEM credentials are not an enrollment target.",INSTALLMESSAGE_INFO);
  message(h,L"RB_ROOT_GUARD_OK: canonical root and every installed related component verified; SECONDSEQUENCE="+std::wstring(secondSequenceLiteral(property(h,L"SECONDSEQUENCE"))),INSTALLMESSAGE_INFO);
  return ERROR_SUCCESS;
 }catch(const NativeFailure& error){try{return refuse(h,error.code.c_str(),(error.operation+L" was refused before provisioning (Win32 "+std::to_wstring(error.error)+L"). No policy was changed.").c_str());}catch(...){return ERROR_INSTALL_FAILURE;}}
 catch(...){try{return refuse(h,L"RB_ROOT_GUARD_QUERY_FAILED",(std::wstring(L"Windows Installer could not verify the canonical product location (phase: ")+phase+L").").c_str());}catch(...){return ERROR_INSTALL_FAILURE;}}
}

extern "C" __declspec(dllexport) UINT __stdcall DevourVerifyScriptLeaves(MSIHANDLE h) noexcept {
 try {
  const auto data=property(h,L"CustomActionData");
  const auto separator=data.find(L'|');
  const auto root=data.substr(0,separator);
  const auto pf=known(FOLDERID_ProgramFiles)+L"\\";
  bool canonical=same(root,pf+L"Devour\\");
  std::vector<std::wstring> files{L"install-devour.ps1",L"provision-agent.ps1",L"devour-user-account.ps1",L"devour-install-diagnostics.ps1",L"devour-installer-native.ps1",L"DevourInstallerNative.dll"};
#ifdef DEVOUR_MSI_GUARD_TEST
  // Only the isolated inert DLL; never embedded by the product builder.
  const auto prefix=pf+L"DevourGuardRegression-";
  canonical=root.starts_with(prefix)&&root.size()==prefix.size()+13&&root.back()==L'\\'&&std::all_of(root.begin()+prefix.size(),root.end()-1,[](wchar_t c){return (c>=L'a'&&c<=L'f')||(c>=L'0'&&c<=L'9');});
  files={L"guard.txt"};
#endif
  if(!canonical||!protectedInstallChain(root))return refuse(h,L"RB_PRIVILEGED_SCRIPT_REFUSED",L"The protected script root cannot be verified. No SYSTEM script is executed.");
  std::vector<HANDLE> held;struct Cleanup{std::vector<HANDLE>& h;~Cleanup(){for(auto x:h)CloseHandle(x);}} cleanup{held};
  for(const auto& file:files){const auto path=root+file;const auto handle=CreateFileW(path.c_str(),GENERIC_READ|READ_CONTROL|FILE_READ_ATTRIBUTES,FILE_SHARE_READ,nullptr,OPEN_EXISTING,FILE_FLAG_OPEN_REPARSE_POINT,nullptr);if(handle!=INVALID_HANDLE_VALUE)held.push_back(handle);if(!safeScriptFile(handle))return refuse(h,L"RB_PRIVILEGED_SCRIPT_REFUSED",L"A privileged script is missing, redirected or writable by an ordinary user. Trusted recovery is required.");}
  if(separator!=data.npos){
   bool verified=false;
   try{verified=verifyMsiRepinFiles(std::wstring_view(data).substr(separator+1),[&](const auto& file){
    return msiRepinDigest(root,file);
   },[&](const auto& file){return canKeepOptionalMsiRepinFile(root,file);});}
   catch(...){}
   if(!verified)return refuse(h,L"RB_MSI_REPIN_REQUIRED",L"The replacement for a selected installed binary is missing or does not match the package pin. Windows Installer will roll back the upgrade.");
  }
  message(h,L"RB_SCRIPT_LEAVES_OK: fixed script/helper leaves and canonical protected chain verified at the deferred execution boundary.",INSTALLMESSAGE_INFO);
  return ERROR_SUCCESS;
 }catch(...){try{return refuse(h,L"RB_PRIVILEGED_SCRIPT_REFUSED",L"Privileged script verification failed. No SYSTEM script is executed.");}catch(...){return ERROR_INSTALL_FAILURE;}}
}

extern "C" __declspec(dllexport) UINT __stdcall DevourRollbackInstallerTransaction(MSIHANDLE h) noexcept {
 std::string attempt;
 VerifiedBridge bridge;
  bool allowSafety=true;
  struct Safety {MSIHANDLE h;std::string& attempt;VerifiedBridge& bridge;bool& allowed;~Safety(){if(allowed&&devour::installer::canonicalAttempt(attempt))rollbackOwnedWfpSafety(h,attempt,bridge);}} safety{h,attempt,bridge,allowSafety};
 try{
  attempt=attemptId(property(h,L"CustomActionData"));requireSystem();requireAttemptLog(attempt);
  if(retainedNativeJobPending()||hasNativeOperationDebt(attempt,true)){
   guardLog(attempt,L"RollbackTransaction",L"retained native operation",ERROR_TIMEOUT,L"CompensationRefusedNativeOwnerAndProtectedDebtRetained");
   message(h,L"Windows ещё завершает операцию с драйвером или сетью Devour. Защищённые файлы и записи сохранены; повторите установку после завершения операции. Незавершённая операция не прерывалась.",INSTALLMESSAGE_WARNING);return ERROR_SUCCESS;
  }
  verifyBridge(bridge,attempt,true);
  if(!bridge.available){guardLog(attempt,L"RollbackTransaction",bridge.transactionRoot,ERROR_SUCCESS,L"NoPublishedPrivateMutation");return ERROR_SUCCESS;}
  if(preservePreflightWorkingTuple(bridge.transactionRoot,attempt)){
   allowSafety=false;guardLog(attempt,L"RollbackTransaction",bridge.transactionRoot,ERROR_SUCCESS,L"PreflightRefusalWorkingPrivateTupleUntouched");return ERROR_SUCCESS;
  }
  verifyBridgeInventory(bridge);
  const auto exit=runProvisioner(attempt,bridge.bridgeRoot,L"-RollbackInstallerTransaction");
  if(exit!=0){reportProvisionerFailure(h,attempt,L"RollbackInstallerTransaction");nativeFailure(L"RB_MSI_ROLLBACK_FAILED",L"RollbackInstallerTransaction",bridge.bridgeRoot+L"\\provision-agent.ps1",exit);}
  // The provisioner already verified the owned network policy was absent
  // before restoring the stopped service's original running state.
  allowSafety=false;guardLog(attempt,L"RollbackTransaction",bridge.transactionRoot,ERROR_SUCCESS,L"ScriptCompensationSucceeded");return ERROR_SUCCESS;
 }catch(const NativeFailure& error){return guardedFailure(h,attempt,error);}
 catch(...){return guardedFailure(h,attempt,{L"RB_MSI_ROLLBACK_FAILED",L"VerifyRollbackTransaction",L"protected transaction",ERROR_INVALID_DATA});}
}

extern "C" __declspec(dllexport) UINT __stdcall DevourCommitInstallerTransaction(MSIHANDLE h) noexcept {
 std::string attempt;
 try{
  attempt=attemptId(property(h,L"CustomActionData"));requireSystem();requireAttemptLog(attempt);
  VerifiedBridge bridge;verifyBridge(bridge,attempt,false);
  if(!bridge.available)nativeFailure(L"RB_MSI_TRANSACTION_MISSING",L"CommitInstallerTransaction",bridge.transactionRoot,ERROR_FILE_NOT_FOUND);
  verifyBridgeInventory(bridge);
  const auto exit=runProvisioner(attempt,bridge.bridgeRoot,L"-CommitInstallerTransaction");
  if(exit!=0){reportProvisionerFailure(h,attempt,L"CommitInstallerTransaction");nativeFailure(L"RB_MSI_COMMIT_FAILED",L"CommitInstallerTransaction",bridge.bridgeRoot+L"\\provision-agent.ps1",exit);}
  guardLog(attempt,L"CommitTransaction",bridge.transactionRoot,ERROR_SUCCESS,L"CheckedCommitSucceeded");
   launchAfterCommittedTransaction(attempt,bridge.transactionRoot);
   cleanupTerminalTransactions(attempt);
   cleanupOldAttemptLogs(attempt);
  return ERROR_SUCCESS;
 }catch(const NativeFailure& error){return guardedFailure(h,attempt,error);}
 catch(...){return guardedFailure(h,attempt,{L"RB_MSI_COMMIT_FAILED",L"VerifyCommitTransaction",L"protected transaction",ERROR_INVALID_DATA});}
}

// Full uninstall has a reversible deferred phase and an irreversible COMMIT
// phase. Its complete cleanup program and first SCM snapshot survive removal
// of every Program Files payload leaf. CAData is still only the attempt UUID.
std::wstring uninstallTransactionRoot(std::string_view attempt){return logRoot()+L"\\NativeOperations\\uninstall-"+wide(attempt);}
void createPrivateUninstallDirectory(const std::wstring& path){
 RetainedPaths parent;retainDirectoryChain(parent,std::filesystem::path(path).parent_path().wstring());
 PSECURITY_DESCRIPTOR sd{};if(!ConvertStringSecurityDescriptorToSecurityDescriptorW(L"O:BAG:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)",SDDL_REVISION_1,&sd,nullptr))nativeFailure(L"RB_MSI_PATH_REFUSED",L"CreateUninstallDirectoryDescriptor",path);
 SECURITY_ATTRIBUTES attributes{sizeof(attributes),sd,FALSE};const bool created=CreateDirectoryW(path.c_str(),&attributes)!=FALSE;const auto error=GetLastError();LocalFree(sd);
 if(!created&&error!=ERROR_ALREADY_EXISTS)nativeFailure(L"RB_MSI_PATH_REFUSED",L"CreateUninstallDirectory",path,error);
 retainDirectoryChain(parent,path);
}
void writeUninstallPrivate(const std::wstring& path,std::string_view bytes,bool replace){
 if(bytes.empty()||bytes.size()>128U*1024U*1024U)nativeFailure(L"RB_MSI_DOCUMENT_REFUSED",L"BoundUninstallPrivateWrite",path,ERROR_INVALID_DATA);
 RetainedPaths parent;retainDirectoryChain(parent,std::filesystem::path(path).parent_path().wstring());
 {RetainedPaths previous;(void)retainFile(previous,path,true);} // close before atomic replacement
 const auto temporary=path+L".writing.tmp";PSECURITY_DESCRIPTOR sd{};
 if(!ConvertStringSecurityDescriptorToSecurityDescriptorW(L"O:BAG:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)",SDDL_REVISION_1,&sd,nullptr))nativeFailure(L"RB_MSI_PATH_REFUSED",L"CreateUninstallFileDescriptor",path);
 SECURITY_ATTRIBUTES attributes{sizeof(attributes),sd,FALSE};HANDLE file=CreateFileW(temporary.c_str(),GENERIC_WRITE|READ_CONTROL|FILE_READ_ATTRIBUTES,FILE_SHARE_READ,&attributes,CREATE_NEW,FILE_FLAG_OPEN_REPARSE_POINT|FILE_FLAG_WRITE_THROUGH,nullptr);const auto error=GetLastError();LocalFree(sd);
 if(file==INVALID_HANDLE_VALUE)nativeFailure(L"RB_MSI_FILE_REFUSED",L"CreateUninstallPrivateFile",temporary,error);
 {Handle held;held.h=file;if(!safeScriptFile(file))nativeFailure(L"RB_MSI_FILE_REFUSED",L"VerifyUninstallPrivateFile",temporary,ERROR_ACCESS_DENIED);
  DWORD written{};if(!WriteFile(file,bytes.data(),static_cast<DWORD>(bytes.size()),&written,nullptr)||written!=bytes.size()||!FlushFileBuffers(file))nativeFailure(L"RB_MSI_FILE_REFUSED",L"FlushUninstallPrivateFile",temporary);}
 if(!MoveFileExW(temporary.c_str(),path.c_str(),MOVEFILE_WRITE_THROUGH|(replace?MOVEFILE_REPLACE_EXISTING:0)))nativeFailure(L"RB_MSI_FILE_REFUSED",L"PublishUninstallPrivateFile",path);
 RetainedPaths verify;(void)retainFile(verify,path);
}
struct UninstallTransaction {VerifiedBridge bridge;nlohmann::json document;bool available{};};
bool uninstallServiceName(std::string_view name){return name=="DevourVpnAgent"||name=="DevourAmneziaWireGuardTunnel"||name=="DevourAmneziaWireGuardReserveTunnel";}
bool uninstallAgentImagePresent(const nlohmann::json& doc){
 // Old snapshots always required the original image. New ones record absence
 // explicitly; absence never grants permission to restart that SCM ImagePath.
 return doc.contains("agent_image_present")?doc.at("agent_image_present").get<bool>():!doc.at("services").empty();
}
bool validUninstallAgentSnapshot(const nlohmann::json& doc){
 if(doc.contains("agent_image_present")&&!doc.at("agent_image_present").is_boolean())return false;
 const bool present=uninstallAgentImagePresent(doc);const auto hash=doc.at("agent_sha256").get<std::string>();
 return present?!doc.at("services").empty()&&devour::installer::lowerHex(hash,64):hash.empty();
}
template<class ReadImage> std::string snapshotUninstallAgent(bool hasServices,ReadImage readImage){
 return hasServices?readImage():std::string{};
}
template<class Stop,class Release,class Publish> void prepareUninstallProtection(Stop stop,Release release,Publish publish){
 stop();release();publish();
}
void readUninstallTransaction(UninstallTransaction& transaction,std::string_view attempt,bool allowAbsent){
 const auto root=uninstallTransactionRoot(attempt);transaction.bridge.transactionRoot=root;transaction.bridge.bridgeRoot=root+L"\\bridge";
 if(!retainDirectoryChain(transaction.bridge.retained,root,allowAbsent))return;
 const auto path=root+L"\\uninstall-v1.json";
 const auto snapshot=devour::installer::readMutableTransactionSnapshot([&]{return MutableTransactionRead(path,allowAbsent);},[&](const auto& read)->std::optional<nlohmann::json>{if(read.file==INVALID_HANDLE_VALUE)return std::nullopt;return strictTransactionJson(readHeld(read.file,path,65536));});
 if(!snapshot)return;transaction.document=*snapshot;const auto& doc=transaction.document;
 const auto refuse=[&](){nativeFailure(L"RB_MSI_TRANSACTION_REFUSED",L"VerifyUninstallTransaction",path,ERROR_INVALID_DATA);};
 if(!doc.is_object()||doc.size()!=(doc.contains("agent_image_present")?8U:7U)||doc.value("magic",std::string{})!="RBUNINSTALLTXN1"||doc.value("attempt",std::string{})!=attempt||!doc.at("native_only").is_boolean()||!doc.at("services").is_array()||doc.at("services").size()>3||!doc.at("pins").is_object()||!doc.at("agent_sha256").is_string())refuse();
 const auto phase=doc.value("phase",std::string{});if(phase!="Prepared"&&phase!="Stopped"&&phase!="RolledBack"&&phase!="CleanupPending"&&phase!="Complete")refuse();
 if(!validUninstallAgentSnapshot(doc))refuse();
 std::set<std::string> services;for(const auto& service:doc.at("services")){if(!service.is_object()||service.size()!=3||!service.at("name").is_string()||!uninstallServiceName(service.at("name").get<std::string>())||!services.insert(service.at("name").get<std::string>()).second||!service.at("running").is_boolean()||!service.at("start").is_number_unsigned())refuse();const auto start=service.at("start").get<unsigned>();if(start!=SERVICE_AUTO_START&&start!=SERVICE_DEMAND_START&&start!=SERVICE_DISABLED)refuse();}
 std::set<std::string> expected{"bin/devour-vpn-agent.exe"};if(!doc.at("native_only").get<bool>())for(const auto name:{"provision-agent.ps1","devour-install-diagnostics.ps1","devour-user-account.ps1","devour-installer-native.ps1","DevourInstallerNative.dll"})expected.insert(name);
 if(doc.at("pins").size()!=expected.size())refuse();retainDirectoryChain(transaction.bridge.retained,transaction.bridge.bridgeRoot);
 for(const auto& [relative,pin]:doc.at("pins").items()){
  if(!expected.erase(relative)||!pin.is_string()||!devour::installer::lowerHex(pin.get<std::string>(),64))refuse();
  auto leaf=wide(relative);std::replace(leaf.begin(),leaf.end(),L'/',L'\\');const auto target=transaction.bridge.bridgeRoot+L"\\"+leaf;
  retainDirectoryChain(transaction.bridge.retained,std::filesystem::path(target).parent_path().wstring());const auto file=retainFile(transaction.bridge.retained,target);
  if(hashHeld(file,target)!=pin.get<std::string>())nativeFailure(L"RB_MSI_PIN_REFUSED",L"VerifyUninstallBridgeSha256",target,ERROR_CRC);
  transaction.bridge.pins.push_back({relative,pin.get<std::string>()});if(relative=="bin/devour-vpn-agent.exe"){if(pin.get<std::string>()!=compiledAgentPin())refuse();retainSystemImports(transaction.bridge.retained,file,target);}
 }
 verifyBridgeInventory(transaction.bridge);transaction.bridge.available=true;transaction.available=true;
}
void saveUninstallPhase(UninstallTransaction& transaction,const char* phase){transaction.document["phase"]=phase;writeUninstallPrivate(transaction.bridge.transactionRoot+L"\\uninstall-v1.json",transaction.document.dump(),true);}
struct UninstallProcessApi {
    ULONGLONG now() const { return GetTickCount64(); }

    std::optional<std::wstring> image(HANDLE process) const
    {
        wchar_t path[32768];
        DWORD length = static_cast<DWORD>(std::size(path));
        if (!QueryFullProcessImageNameW(process, 0, path, &length)) return std::nullopt;
        return std::wstring(path, length);
    }

    bool waitForExit(HANDLE process, DWORD timeout) const
    {
        const auto result = WaitForSingleObject(process, timeout);
        if (result == WAIT_FAILED && timeout != 0) Sleep(std::min<DWORD>(timeout, 100));
        return result == WAIT_OBJECT_0;
    }
};
template<class ProcessApi>
void waitUninstallAgentProcess(HANDLE process, const std::wstring& expected, ULONGLONG deadline,
    const ProcessApi& api)
{
    constexpr DWORD VerificationIntervalMs = 100;
    bool verifiedOwned = false;
    for (;;) {
        if (!verifiedOwned) {
            if (const auto image = api.image(process)) {
                if (!same(*image, expected)) return;
                verifiedOwned = true;
            }
        }
        const auto now = api.now();
        const DWORD remaining = now >= deadline ? 0 : static_cast<DWORD>(deadline - now);
        const auto wait = verifiedOwned ? remaining : std::min(remaining, VerificationIntervalMs);
        if (api.waitForExit(process, wait)) return;
        if (remaining == 0) {
            nativeFailure(L"RB_MSI_PROCESS_TIMEOUT",
                verifiedOwned ? L"WaitUninstallAgentProcessExit" : L"VerifyUninstallAgentProcess",
                expected, ERROR_TIMEOUT);
        }
    }
}
void waitUninstallAgentProcesses(DWORD budget){
 // SCM STOPPED can precede retirement, when an image query can be denied.
 // Keep the handle across retries so PID reuse cannot change the observation.
 // A basename only selects candidates. A verified foreign image is skipped.
 const UninstallProcessApi api;const auto deadline=api.now()+budget;
 const auto expected=known(FOLDERID_ProgramData)+L"\\DevourAgent\\DevourVpnAgent.exe";Handle snapshot;snapshot.h=CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS,0);if(snapshot.h==INVALID_HANDLE_VALUE)nativeFailure(L"RB_MSI_PROCESS_FAILED",L"SnapshotUninstallAgentProcesses",expected);
 RetainedPaths processes;PROCESSENTRY32W entry{};entry.dwSize=sizeof(entry);if(!Process32FirstW(snapshot.h,&entry)){const auto error=GetLastError();if(error==ERROR_NO_MORE_FILES)return;nativeFailure(L"RB_MSI_PROCESS_FAILED",L"EnumerateUninstallAgentProcesses",expected,error);}
 size_t count{};for(;;){if(++count>32768)nativeFailure(L"RB_MSI_PROCESS_FAILED",L"BoundUninstallProcessSnapshot",expected,ERROR_INVALID_DATA);
  if(same(entry.szExeFile,L"DevourVpnAgent.exe")){
   const auto opened=OpenProcess(SYNCHRONIZE|PROCESS_QUERY_LIMITED_INFORMATION,FALSE,entry.th32ProcessID);
   if(!opened){const auto error=GetLastError();if(error!=ERROR_INVALID_PARAMETER)nativeFailure(L"RB_MSI_PROCESS_FAILED",L"OpenUninstallAgentProcess",expected,error);}
   else {Handle process{opened};processes.add(process.h);process.h=INVALID_HANDLE_VALUE;}
  }
  if(Process32NextW(snapshot.h,&entry))continue;const auto error=GetLastError();if(error!=ERROR_NO_MORE_FILES)nativeFailure(L"RB_MSI_PROCESS_FAILED",L"EnumerateUninstallAgentProcesses",expected,error);break;
 }
 for(const auto process:processes.handles)waitUninstallAgentProcess(process,expected,deadline,api);
}
void stageUninstallTransaction(UninstallTransaction& transaction,std::string_view attempt){
 readUninstallTransaction(transaction,attempt,true);if(transaction.available)return;
 const auto root=uninstallTransactionRoot(attempt),sourceRoot=known(FOLDERID_ProgramFiles)+L"\\Devour";RetainedPaths source;
 const bool scripts=uninstallScriptsAllowed([]{requireScriptPolicy();},[&](const NativeFailure& failure){logNativeUninstallPolicy(attempt,failure);})&&retainInstalledProvisioner(source,sourceRoot);
 const auto agent=retainCleanupAgent(source,sourceRoot,attempt);
 guardLog(attempt,L"PrepareUninstallCleanup",sourceRoot,ERROR_SUCCESS,scripts?L"ScriptBridgeRetained":L"NativeOnlyBridgeRetainedProtectedCleanupDebtExpected");
 createPrivateUninstallDirectory(logRoot()+L"\\NativeOperations");createPrivateUninstallDirectory(root);createPrivateUninstallDirectory(root+L"\\bridge");createPrivateUninstallDirectory(root+L"\\bridge\\bin");
 std::map<std::string,std::wstring> inputs{{"bin/devour-vpn-agent.exe",agent}};if(scripts)for(const auto leaf:{"provision-agent.ps1","devour-install-diagnostics.ps1","devour-user-account.ps1","devour-installer-native.ps1","DevourInstallerNative.dll"})inputs.emplace(leaf,sourceRoot+L"\\"+wide(leaf));
 nlohmann::json pins=nlohmann::json::object();for(const auto& [relative,path]:inputs){const auto file=retainFile(source,path);const auto hash=hashHeld(file,path);auto leaf=wide(relative);std::replace(leaf.begin(),leaf.end(),L'/',L'\\');const auto target=root+L"\\bridge\\"+leaf;
  bool exists=false;{RetainedPaths previous;const auto existing=retainFile(previous,target,true);if(existing!=INVALID_HANDLE_VALUE){if(hashHeld(existing,target)!=hash)nativeFailure(L"RB_MSI_PIN_REFUSED",L"VerifyPartialUninstallBridge",target,ERROR_CRC);exists=true;}}
  if(!exists)writeUninstallPrivate(target,readHeld(file,path,128U*1024U*1024U),false);pins[relative]=hash;}
 ServiceHandle manager;manager.h=OpenSCManagerW(nullptr,nullptr,SC_MANAGER_CONNECT);if(!manager.h)nativeFailure(L"RB_MSI_SERVICE_FAILED",L"OpenServiceManager",L"SCM");
 const auto privateAgent=known(FOLDERID_ProgramData)+L"\\DevourAgent\\DevourVpnAgent.exe";auto services=openOwnedServices(manager.h,privateAgent);nlohmann::json snapshot=nlohmann::json::array();
 for(const auto& service:services){if(service.originalStart!=SERVICE_AUTO_START&&service.originalStart!=SERVICE_DEMAND_START&&service.originalStart!=SERVICE_DISABLED)nativeFailure(L"RB_MSI_SERVICE_REFUSED",L"VerifyUninstallServiceStart",service.name,ERROR_INVALID_DATA);snapshot.push_back({{"name",utf8(service.name)},{"start",service.originalStart},{"running",serviceState(service.handle.h,service.name)!=SERVICE_STOPPED}});}
 const auto originalAgent=snapshotUninstallAgent(!services.empty(),[&]{const auto image=retainFile(source,privateAgent,true);if(image==INVALID_HANDLE_VALUE)return std::string{};const auto hash=hashHeld(image,privateAgent);retainSystemImports(source,image,privateAgent);return hash;});
 if(!services.empty()&&originalAgent.empty())guardLog(attempt,L"SnapshotUninstallMissingAgent",privateAgent,ERROR_FILE_NOT_FOUND,L"TrustedCleanupBackupRetainedRollbackNeverStartsMissingImage");
 const auto doc=nlohmann::json{{"magic","RBUNINSTALLTXN1"},{"attempt",std::string(attempt)},{"phase","Prepared"},{"native_only",!scripts},{"services",snapshot},{"pins",pins},{"agent_sha256",originalAgent},{"agent_image_present",!originalAgent.empty()}};
 writeUninstallPrivate(root+L"\\uninstall-v1.json",doc.dump(),false);readUninstallTransaction(transaction,attempt,false);
}
void prepareUninstallServices(UninstallTransaction& transaction){
 const auto phase=transaction.document.at("phase").get<std::string>();if(phase!="Prepared"&&phase!="Stopped")nativeFailure(L"RB_MSI_TRANSACTION_REFUSED",L"PrepareUninstallPhase",transaction.bridge.transactionRoot,ERROR_INVALID_DATA);
 ServiceHandle manager;manager.h=OpenSCManagerW(nullptr,nullptr,SC_MANAGER_CONNECT);if(!manager.h)nativeFailure(L"RB_MSI_SERVICE_FAILED",L"OpenServiceManager",L"SCM");
 auto services=openOwnedServices(manager.h,known(FOLDERID_ProgramData)+L"\\DevourAgent\\DevourVpnAgent.exe");std::set<std::string> expected;for(const auto& service:transaction.document.at("services"))expected.insert(service.at("name").get<std::string>());
 prepareUninstallProtection([&]{
  for(auto& service:services){if(!expected.erase(utf8(service.name)))nativeFailure(L"RB_MSI_SERVICE_REFUSED",L"VerifyUninstallSnapshotServices",service.name,ERROR_INVALID_DATA);stopOwnedService(service);}if(!expected.empty())nativeFailure(L"RB_MSI_SERVICE_REFUSED",L"VerifyUninstallSnapshotServicePresent",L"SCM",ERROR_SERVICE_DOES_NOT_EXIST);
  waitUninstallAgentProcesses(30000);
 },[&]{
  // MSI has not removed any payload yet. Release only exactly owned persistent
  // WFP and NRPT policy while a fully pinned cleanup program is still available. A later
  // commit read/hash failure can retain cleanup debt without stranding Strict.
  const auto agent=transaction.bridge.bridgeRoot+L"\\bin\\devour-vpn-agent.exe";
  const auto result=runBounded(transaction.document.at("attempt").get<std::string>(),agent,{L"--remove-owned-network-policy"},transaction.bridge.bridgeRoot+L"\\bin",30000);
  if(result!=0)nativeFailure(L"RB_MSI_OWNED_CLEANUP_PENDING",L"ReleaseOwnedNetworkBeforePayloadRemoval",agent,result);
 },[&]{saveUninstallPhase(transaction,"Stopped");});
}
void rollbackUninstallServices(UninstallTransaction& transaction){
 const auto phase=transaction.document.at("phase").get<std::string>();
 if(phase=="RolledBack")return;
 if(phase!="Prepared"&&phase!="Stopped")nativeFailure(L"RB_MSI_TRANSACTION_REFUSED",L"RollbackUninstallPhase",transaction.bridge.transactionRoot,ERROR_INVALID_DATA);
 const auto attempt=transaction.document.at("attempt").get<std::string>();
 RetainedPaths image;const auto privateAgent=known(FOLDERID_ProgramData)+L"\\DevourAgent\\DevourVpnAgent.exe";
 const bool imagePresent=uninstallAgentImagePresent(transaction.document);
 if(imagePresent){retainDirectoryChain(image,std::filesystem::path(privateAgent).parent_path().wstring());const auto held=retainFile(image,privateAgent);if(hashHeld(held,privateAgent)!=transaction.document.at("agent_sha256").get<std::string>())nativeFailure(L"RB_MSI_PIN_REFUSED",L"VerifyUninstallRollbackAgentSha256",privateAgent,ERROR_CRC);retainSystemImports(image,held,privateAgent);}
 ServiceHandle manager;manager.h=OpenSCManagerW(nullptr,nullptr,SC_MANAGER_CONNECT);if(!manager.h)nativeFailure(L"RB_MSI_SERVICE_FAILED",L"OpenServiceManager",L"SCM");auto services=openOwnedServices(manager.h,privateAgent);
 std::set<std::string> expected;for(const auto& entry:transaction.document.at("services"))expected.insert(entry.at("name").get<std::string>());
 for(const auto& service:services)if(!expected.erase(utf8(service.name)))nativeFailure(L"RB_MSI_SERVICE_REFUSED",L"VerifyUninstallRollbackServices",service.name,ERROR_INVALID_DATA);
 if(!expected.empty())nativeFailure(L"RB_MSI_SERVICE_REFUSED",L"VerifyUninstallRollbackServicePresent",L"SCM",ERROR_SERVICE_DOES_NOT_EXIST);
 const bool allStopped=std::ranges::all_of(services,[](const auto& service){return serviceState(service.handle.h,service.name)==SERVICE_STOPPED;});
 if(allStopped){
  // Preparation can have stopped every owner and failed its first policy
  // sweep before "Stopped" was published. Retry before restoring service start.
  waitUninstallAgentProcesses(15000);
  const auto agent=transaction.bridge.bridgeRoot+L"\\bin\\devour-vpn-agent.exe";
  const auto result=runBounded(attempt,agent,{L"--remove-owned-network-policy"},transaction.bridge.bridgeRoot+L"\\bin",15000,false,NativeJob::IndependentPolicyCleanup);
  if(result!=0)nativeFailure(L"RB_MSI_OWNED_CLEANUP_PENDING",L"ReleaseOwnedNetworkBeforeUninstallRollback",agent,result);
 }else if(phase=="Stopped"){
  nativeFailure(L"RB_MSI_SERVICE_STOP_TIMEOUT",L"VerifyUninstallRollbackStillStopped",L"SCM",ERROR_SERVICE_NOT_ACTIVE);
 }
 if(retainedNativeJobPending()||hasNativeOperationDebt(attempt,false))nativeFailure(L"RB_MSI_PROCESS_TIMEOUT",L"RollbackUninstallNativeOwnerPending",transaction.bridge.transactionRoot,ERROR_TIMEOUT);
 for(auto& service:services){
  const auto entry=std::find_if(transaction.document.at("services").begin(),transaction.document.at("services").end(),[&](const auto& value){return value.at("name")==utf8(service.name);});const auto start=entry->at("start").get<DWORD>();
  const bool temporaryDemand=imagePresent&&service.name==L"DevourVpnAgent"&&entry->at("running").get<bool>()&&start==SERVICE_DISABLED;
  if(!ChangeServiceConfigW(service.handle.h,SERVICE_NO_CHANGE,imagePresent?(temporaryDemand?SERVICE_DEMAND_START:start):SERVICE_DISABLED,SERVICE_NO_CHANGE,nullptr,nullptr,nullptr,nullptr,nullptr,nullptr,nullptr))nativeFailure(L"RB_MSI_SERVICE_FAILED",L"RestoreUninstallServiceStart",service.name);
 }
 for(auto& service:services){const auto entry=std::find_if(transaction.document.at("services").begin(),transaction.document.at("services").end(),[&](const auto& value){return value.at("name")==utf8(service.name);});const auto start=entry->at("start").get<DWORD>();
  // Helpers remain demand-started, as in the existing product rollback path.
  if(imagePresent&&service.name==L"DevourVpnAgent"&&entry->at("running").get<bool>()){
   const auto stopDeadline=GetTickCount64()+105000;while(serviceState(service.handle.h,service.name)==SERVICE_STOP_PENDING){if(GetTickCount64()>=stopDeadline)nativeFailure(L"RB_MSI_SERVICE_STOP_TIMEOUT",L"WaitUninstallRollbackStopped",service.name,ERROR_TIMEOUT);Sleep(100);}
   if(serviceState(service.handle.h,service.name)!=SERVICE_RUNNING){waitUninstallAgentProcesses(105000);if(!StartServiceW(service.handle.h,0,nullptr)){const auto error=GetLastError();if(error!=ERROR_SERVICE_ALREADY_RUNNING)nativeFailure(L"RB_MSI_SERVICE_FAILED",L"StartUninstallRollbackAgent",service.name,error);}const auto startDeadline=GetTickCount64()+105000;while(serviceState(service.handle.h,service.name)!=SERVICE_RUNNING){if(GetTickCount64()>=startDeadline)nativeFailure(L"RB_MSI_SERVICE_FAILED",L"WaitUninstallRollbackRunning",service.name,ERROR_TIMEOUT);Sleep(100);}}
   if(start==SERVICE_DISABLED&&!ChangeServiceConfigW(service.handle.h,SERVICE_NO_CHANGE,SERVICE_DISABLED,SERVICE_NO_CHANGE,nullptr,nullptr,nullptr,nullptr,nullptr,nullptr,nullptr))nativeFailure(L"RB_MSI_SERVICE_FAILED",L"RestoreRunningDisabledUninstallAgent",service.name);
  }
 }
 saveUninstallPhase(transaction,"RolledBack");
}
extern "C" __declspec(dllexport) UINT __stdcall DevourPrepareUninstallTransaction(MSIHANDLE h) noexcept {
 std::string attempt;try{attempt=attemptId(property(h,L"CustomActionData"));requireSystem();requireAttemptLog(attempt);
  if(!MsiGetMode(h,MSIRUNMODE_SCHEDULED)||MsiGetMode(h,MSIRUNMODE_COMMIT)||MsiGetMode(h,MSIRUNMODE_ROLLBACK))nativeFailure(L"RB_MSI_TRANSACTION_REFUSED",L"RequireUninstallPreparationMode",L"MSI",ERROR_INVALID_STATE);
  if(retainedNativeJobPending()||hasNativeOperationDebt(attempt,false))nativeFailure(L"RB_MSI_PROCESS_TIMEOUT",L"PrepareUninstallNativeOwnerPending",L"SCM",ERROR_TIMEOUT);
  UninstallTransaction transaction;stageUninstallTransaction(transaction,attempt);prepareUninstallServices(transaction);guardLog(attempt,L"PrepareUninstallTransaction",transaction.bridge.transactionRoot,ERROR_SUCCESS,L"ReversibleStopOnlyNoOwnedDeletion");return ERROR_SUCCESS;
 }catch(const NativeFailure& error){return guardedFailure(h,attempt,error);}catch(...){return guardedFailure(h,attempt,{L"RB_MSI_UNINSTALL_FAILED",L"PrepareUninstallTransaction",L"protected uninstall transaction",ERROR_INVALID_DATA});}
}
extern "C" __declspec(dllexport) UINT __stdcall DevourRollbackUninstallTransaction(MSIHANDLE h) noexcept {
 std::string attempt;try{attempt=attemptId(property(h,L"CustomActionData"));requireSystem();requireAttemptLog(attempt);if(!MsiGetMode(h,MSIRUNMODE_ROLLBACK))nativeFailure(L"RB_MSI_TRANSACTION_REFUSED",L"RequireUninstallRollbackMode",L"MSI",ERROR_INVALID_STATE);UninstallTransaction transaction;readUninstallTransaction(transaction,attempt,true);if(!transaction.available)return ERROR_SUCCESS;
  rollbackUninstallServices(transaction);guardLog(attempt,L"RollbackUninstallTransaction",transaction.bridge.transactionRoot,ERROR_SUCCESS,uninstallAgentImagePresent(transaction.document)?L"OriginalServiceStartAndAgentRunningStateRestored":L"MissingOriginalImageOwnedServicesRemainDisabled");return ERROR_SUCCESS;
 }catch(const NativeFailure& error){return guardedFailure(h,attempt,error);}catch(...){return guardedFailure(h,attempt,{L"RB_MSI_ROLLBACK_FAILED",L"RollbackUninstallTransaction",L"protected uninstall transaction",ERROR_INVALID_DATA});}
}
bool matchesUninstallCleanupDebt(const nlohmann::json& doc, std::string_view attempt, bool requireComplete)
{
    const bool tracksSignIn = doc.contains("sign_in_pending") || doc.contains("sign_in_detail");
    const bool tracksNetwork = doc.contains("network_pending") || doc.contains("nrpt_pending");
    if (!doc.is_object() || doc.size() != 7U + (tracksSignIn ? 2U : 0U) + (tracksNetwork ? 2U : 0U) ||
        doc.value("magic", std::string{}) != "RBUNINSTALLDEBT1" ||
        doc.value("attempt", std::string{}) != attempt ||
        !doc.at("registry_remaining").is_boolean() || !doc.at("files_pending").is_boolean() ||
        !doc.at("recovery_pending").is_boolean()) return false;
    if (tracksSignIn && (!doc.contains("sign_in_pending") || !doc.contains("sign_in_detail") ||
        !doc.at("sign_in_pending").is_boolean() || !doc.at("sign_in_detail").is_string())) return false;
    if (tracksNetwork && (!doc.contains("network_pending") || !doc.contains("nrpt_pending") ||
        !doc.at("network_pending").is_boolean() || !doc.at("nrpt_pending").is_boolean())) return false;

    const auto& services = doc.at("services_remaining");
    if (!services.is_array() || services.size() > 3U) return false;
    for (const auto& service : services) {
        if (!service.is_string() || (service != "DevourVpnAgent" &&
            service != "DevourAmneziaWireGuardTunnel" && service != "DevourAmneziaWireGuardReserveTunnel")) {
            return false;
        }
    }

    const auto state = doc.value("state", std::string{});
    if (state == "PENDING") return !requireComplete;
    return state == "COMPLETE" && services.empty() && !doc.at("registry_remaining").get<bool>() &&
        !doc.at("files_pending").get<bool>() && !doc.at("recovery_pending").get<bool>() &&
        (!tracksSignIn || !doc.at("sign_in_pending").get<bool>()) &&
        (!tracksNetwork || (!doc.at("network_pending").get<bool>() && !doc.at("nrpt_pending").get<bool>()));
}
bool uninstallCleanupCommitted(std::string_view attempt,bool requireComplete=false) noexcept {
 try{
  const auto path=logRoot()+L"\\NativeOperations\\uninstall-cleanup-debt-v1.json";MutableTransactionRead read(path,true);if(read.file==INVALID_HANDLE_VALUE)return false;
  return matchesUninstallCleanupDebt(strictTransactionJson(readHeld(read.file,path,8192)),attempt,requireComplete);
 }catch(...){return false;}
}
extern "C" __declspec(dllexport) UINT __stdcall DevourRemoveInstallerService(MSIHANDLE h) noexcept {
 std::string attempt;
 bool irreversible=false;
 try{
   attempt=attemptId(property(h,L"CustomActionData"));requireSystem();requireAttemptLog(attempt);
   if(!MsiGetMode(h,MSIRUNMODE_COMMIT))nativeFailure(L"RB_MSI_TRANSACTION_REFUSED",L"RequireUninstallCommitMode",L"MSI",ERROR_INVALID_STATE);
   // The irreversible phase runs only in MSI COMMIT and is authored with
   // Return=ignore. Protected debt/warnings report failures without requesting
   // restoration over services/files/keys which have already been removed.
   irreversible=true;UninstallTransaction transaction;readUninstallTransaction(transaction,attempt,false);
   if(!transaction.available||(transaction.document.at("phase")!="Stopped"&&transaction.document.at("phase")!="CleanupPending"))nativeFailure(L"RB_MSI_TRANSACTION_REFUSED",L"RequirePreparedUninstallBridge",uninstallTransactionRoot(attempt),ERROR_INVALID_DATA);
   saveUninstallPhase(transaction,"CleanupPending");const auto agent=transaction.bridge.bridgeRoot+L"\\bin\\devour-vpn-agent.exe";
   const bool scriptCleanup=executeUninstallCleanup(transaction.document.at("native_only").get<bool>(),[]{requireScriptPolicy();},
    [&]{const auto exit=runUninstallWithSafety(attempt,transaction.bridge.bridgeRoot,agent);if(exit!=0)nativeFailure(L"RB_MSI_UNINSTALL_SCRIPT_FAILED",L"CommittedBridgeUninstall",transaction.bridge.bridgeRoot+L"\\provision-agent.ps1",exit);},
    [&]{removeServicesNative(attempt,agent,irreversible);},[&](const NativeFailure& failure){logNativeUninstallPolicy(attempt,failure);});
   const bool complete=scriptCleanup&&uninstallCleanupCommitted(attempt,true);
   saveUninstallPhase(transaction,complete?"Complete":"CleanupPending");guardLog(attempt,L"CommittedUninstallTransaction",transaction.bridge.transactionRoot,ERROR_SUCCESS,complete?L"OwnedCleanupComplete":L"OwnedCleanupDebtRetained");
   if(!complete)message(h,L"Удаление Devour завершено; часть защищённых записей или остановленных компонентов ожидает повторной очистки доверенным установщиком. Сохранённый пакет восстановления позволяет завершить очистку после удаления файлов программы.",INSTALLMESSAGE_WARNING);
   return ERROR_SUCCESS;
  }catch(const NativeFailure& error){
   if(!devour::installer::uninstallFailureCanRollback(irreversible,uninstallCleanupCommitted(attempt))){guardLog(attempt,error.operation.c_str(),error.path,error.error,L"UninstallCommittedCleanupPendingNoRollback");
    try{message(h,L"Удаление Devour завершено с незавершённой очисткой служб. Службы оставлены остановленными, защищённые записи сохранены. Повторите очистку доверенным установщиком; удалённые компоненты не восстанавливаются.",INSTALLMESSAGE_WARNING);}catch(...){}return ERROR_SUCCESS;}
   return guardedFailure(h,attempt,error);}
  catch(...){
   if(!devour::installer::uninstallFailureCanRollback(irreversible,uninstallCleanupCommitted(attempt))){guardLog(attempt,L"NativeUninstall",L"canonical Devour namespace",ERROR_INVALID_DATA,L"UninstallCommittedCleanupPendingNoRollback");return ERROR_SUCCESS;}
   return guardedFailure(h,attempt,{L"RB_MSI_UNINSTALL_FAILED",L"VerifyOwnedUninstall",L"canonical Devour namespace",ERROR_INVALID_DATA});}
}

extern "C" __declspec(dllexport) UINT __stdcall DevourCleanupUninstallTransactions(MSIHANDLE h) noexcept {
 try{const auto attempt=attemptId(property(h,L"CustomActionData"));requireSystem();cleanupTerminalTransactions(attempt,true);cleanupOldAttemptLogs(attempt);}catch(...){}
 return ERROR_SUCCESS;
}

extern "C" __declspec(dllexport) UINT __stdcall DevourReportInstallFailure(MSIHANDLE h) noexcept {
 try {
  // Root guard already sent its precise error. Avoid a duplicate error dialog.
  if(!property(h,L"DevourFailureReason").empty())return ERROR_SUCCESS;
  const auto code=failureCode(h);
  MsiSetPropertyW(h,L"DEVOUR_INSTALL_FAILURE_REASON",code.c_str());
  message(h,L"RB_INSTALL_FAILURE_CODE: "+code,INSTALLMESSAGE_INFO);
  message(h,installFailureAdvice(code),static_cast<INSTALLMESSAGE>(INSTALLMESSAGE_ERROR|MB_OK|MB_ICONERROR));
 }catch(...){}
 return ERROR_SUCCESS;
}
#ifdef DEVOUR_MSI_GUARD_TEST
// Only in the inert regression DLL (never installed/embedded by the product).
// Reuses an actual sanitized early-wrapper failure; no script/code launch.
extern "C" __declspec(dllexport) UINT __stdcall DevourForceDiagnosticFailure(MSIHANDLE h) noexcept {
 try{const auto id=property(h,L"DEVOUR_TEST_FAILURE_SEED");if(!guid(id))return ERROR_INSTALL_FAILURE;MsiSetPropertyW(h,L"DevourInstallAttempt",id.c_str());return ERROR_INSTALL_FAILURE;}catch(...){return ERROR_INSTALL_FAILURE;}
}
#endif
