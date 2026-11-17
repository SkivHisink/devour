#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include "agent/windows/WindowsIndividualUserAccount.h"
#include "agent/WindowsClientUserContract.h"
#include <windows.h>
#include <sddl.h>
#include <aclapi.h>
#include <lm.h>
#include <ntsecapi.h>
#include <nlohmann/json.hpp>
#include <algorithm>
#include <array>
#include <set>
#include <optional>
#include "../../../packaging/windows/WindowsInstallerAcl.h"

namespace devour::agent {
namespace {
constexpr auto Policy=L"SOFTWARE\\Devour\\VpnAgent";
constexpr auto Proof=L"IndividualUserProofsV1";
struct Key{HKEY h{};~Key(){if(h)RegCloseKey(h);}};
struct Local{void* p{};~Local(){if(p)LocalFree(p);}};
struct Net{void* p{};~Net(){if(p)NetApiBufferFree(p);}};
std::wstring wide(std::string_view s){return {s.begin(),s.end()};}
bool protectedKey(HKEY h,bool systemObject=false){PSECURITY_DESCRIPTOR sd{};if(GetSecurityInfo(h,SE_REGISTRY_KEY,OWNER_SECURITY_INFORMATION|DACL_SECURITY_INFORMATION,nullptr,nullptr,nullptr,nullptr,&sd)!=ERROR_SUCCESS)return false;Local held{sd};
 namespace acl=devour::installer::acl;
 return acl::inspectSecurityDescriptor(sd,systemObject?acl::Scope::Ancestor:acl::Scope::Own,true).allowed;
}
std::optional<std::wstring> text(HKEY h,const wchar_t* name){DWORD type{},bytes{};if(RegQueryValueExW(h,name,nullptr,&type,nullptr,&bytes)!=ERROR_SUCCESS||type!=REG_SZ||bytes<2||bytes>65534||bytes%2)return std::nullopt;std::wstring value(bytes/2,L'\0');if(RegQueryValueExW(h,name,nullptr,&type,reinterpret_cast<BYTE*>(value.data()),&bytes)!=ERROR_SUCCESS||value.back()!=L'\0')return std::nullopt;value.pop_back();if(value.find(L'\0')!=value.npos)return std::nullopt;return value;}
bool profile(std::string_view sid){Key key;auto path=L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\ProfileList\\"+wide(sid);if(RegOpenKeyExW(HKEY_LOCAL_MACHINE,path.c_str(),0,KEY_READ|KEY_WOW64_64KEY,&key.h)!=ERROR_SUCCESS||!protectedKey(key.h,true))return false;
 DWORD type{},bytes{};if(RegQueryValueExW(key.h,L"ProfileImagePath",nullptr,&type,nullptr,&bytes)!=ERROR_SUCCESS||(type!=REG_SZ&&type!=REG_EXPAND_SZ)||bytes<4||bytes>65534||bytes%2)return false;
 std::wstring p(bytes/2,L'\0');if(RegQueryValueExW(key.h,L"ProfileImagePath",nullptr,&type,reinterpret_cast<BYTE*>(p.data()),&bytes)!=ERROR_SUCCESS||p.back()!=L'\0')return false;p.pop_back();while(!p.empty()&&p.back()==L'\\')p.pop_back();auto name=p.substr(p.find_last_of(L'\\')+1);
 if(name.empty()||name.back()==L'$')return false;for(const auto* special:{L"systemprofile",L"LocalService",L"NetworkService"})if(CompareStringOrdinal(name.c_str(),-1,special,-1,TRUE)==CSTR_EQUAL)return false;return true;
}
std::optional<std::set<std::string>> proofs(HKEY h){DWORD type{},size{};const auto result=RegQueryValueExW(h,Proof,nullptr,&type,nullptr,&size);if(result==ERROR_FILE_NOT_FOUND)return std::set<std::string>{};const auto raw=text(h,Proof);if(!raw)return std::nullopt;std::string ascii;for(wchar_t c:*raw){if(c>127)return std::nullopt;ascii.push_back(static_cast<char>(c));}
 auto doc=nlohmann::json::parse(ascii);if(!doc.is_object()||doc.size()!=2||doc.value("magic","")!="RBUACCT1"||!doc.contains("sids")||!doc["sids"].is_array()||doc["sids"].size()>256)return std::nullopt;std::set<std::string> sids;std::string previous;
 for(const auto& row:doc["sids"]){if(!row.is_string())return std::nullopt;auto s=row.get<std::string>();if(!isCanonicalWindowsUserSid(s)||(!previous.empty()&&s<=previous)||!sids.insert(s).second)return std::nullopt;previous=s;}return sids;
}
bool retained(std::string_view sid){Key k;if(RegOpenKeyExW(HKEY_LOCAL_MACHINE,Policy,0,KEY_READ|KEY_WOW64_64KEY,&k.h)!=ERROR_SUCCESS||!protectedKey(k.h))return false;const auto p=proofs(k.h);return p&&p->contains(std::string(sid));}
}
bool individualWindowsUserAdmitted(const WindowsIndividualUserEvidence& e) noexcept {if(!e.canonical||e.disabled||e.nonUser)return false;if(e.local)return e.normalSamUser;return e.protectedProfile&&(e.interactiveUser||e.retainedUserProof);}
WindowsIndividualUserEvidence observeWindowsIndividualUser(std::string_view sid) noexcept {
 WindowsIndividualUserEvidence e;e.canonical=isCanonicalWindowsUserSid(sid);if(!e.canonical)return e;
 try {Local target;if(!ConvertStringSidToSidW(wide(sid).c_str(),&target.p))return e;
  LSA_OBJECT_ATTRIBUTES attributes{};LSA_HANDLE policy{};if(LsaOpenPolicy(nullptr,&attributes,POLICY_VIEW_LOCAL_INFORMATION,&policy)!=0)return e;
  PPOLICY_ACCOUNT_DOMAIN_INFO domain{};const auto status=LsaQueryInformationPolicy(policy,PolicyAccountDomainInformation,reinterpret_cast<void**>(&domain));LsaClose(policy);if(status!=0||!domain)return e;
  Local domainText;bool converted=domain->DomainSid&&ConvertSidToStringSidW(domain->DomainSid,reinterpret_cast<LPWSTR*>(&domainText.p));if(converted){const std::wstring prefix=static_cast<wchar_t*>(domainText.p);e.local=wide(sid).starts_with(prefix+L"-");}LsaFreeMemory(domain);if(!converted)return e;
  if(e.local){DWORD resume{},read{},total{},pages{};do{Net users;const auto result=NetUserEnum(nullptr,0,FILTER_NORMAL_ACCOUNT,reinterpret_cast<LPBYTE*>(&users.p),32768,&read,&total,&resume);if((result!=NERR_Success&&result!=ERROR_MORE_DATA)||read>1024||total>1024||++pages>32)return e;
   auto* rows=static_cast<USER_INFO_0*>(users.p);for(DWORD i=0;i<read;i++){Net info;if(!rows[i].usri0_name||NetUserGetInfo(nullptr,rows[i].usri0_name,23,reinterpret_cast<LPBYTE*>(&info.p))!=NERR_Success)continue;auto* u=static_cast<USER_INFO_23*>(info.p);if(u->usri23_user_sid&&EqualSid(u->usri23_user_sid,target.p)){e.normalSamUser=(u->usri23_flags&UF_NORMAL_ACCOUNT)!=0;e.disabled=(u->usri23_flags&UF_ACCOUNTDISABLE)!=0;e.nonUser=!e.normalSamUser;return e;}}
   if(result==NERR_Success)break;}while(true);e.nonUser=true;return e;
  }
  e.protectedProfile=profile(sid);if(!e.protectedProfile)return e;e.retainedUserProof=retained(sid);
  ULONG count{};PLUID sessions{};if(LsaEnumerateLogonSessions(&count,&sessions)!=0)return e;
  if(count<=65536){for(ULONG i=0;i<count;i++){PSECURITY_LOGON_SESSION_DATA data{};if(LsaGetLogonSessionData(&sessions[i],&data)!=0||!data)continue;
   if(data->Sid&&EqualSid(data->Sid,target.p)){const std::wstring name=data->UserName.Buffer?std::wstring(data->UserName.Buffer,data->UserName.Length/sizeof(wchar_t)):L"";if(!name.empty()&&name.back()==L'$')e.nonUser=true;else if(!name.empty()&&(data->LogonType==Interactive||data->LogonType==RemoteInteractive||data->LogonType==CachedInteractive||data->LogonType==CachedRemoteInteractive||data->LogonType==CachedUnlock))e.interactiveUser=true;}
   LsaFreeReturnBuffer(data);}}
  LsaFreeReturnBuffer(sessions);return e;
 }catch(...){return {};}
}
bool windowsSidIsIndividualUser(std::string_view sid) noexcept{return individualWindowsUserAdmitted(observeWindowsIndividualUser(sid));}
bool retainWindowsIndividualUserProof(std::string_view sid) noexcept {
 try{const auto e=observeWindowsIndividualUser(sid);if(!individualWindowsUserAdmitted(e))return false;if(e.local||e.retainedUserProof)return true;if(!e.interactiveUser)return false;
  Key k;if(RegOpenKeyExW(HKEY_LOCAL_MACHINE,Policy,0,KEY_READ|KEY_SET_VALUE|KEY_WOW64_64KEY,&k.h)!=ERROR_SUCCESS||!protectedKey(k.h))return false;auto values=proofs(k.h);if(!values||values->size()>=256)return false;values->insert(std::string(sid));auto raw=nlohmann::json{{"magic","RBUACCT1"},{"sids",*values}}.dump();auto w=wide(raw);return RegSetValueExW(k.h,Proof,0,REG_SZ,reinterpret_cast<const BYTE*>(w.c_str()),static_cast<DWORD>((w.size()+1)*sizeof(wchar_t)))==ERROR_SUCCESS&&RegFlushKey(k.h)==ERROR_SUCCESS;
 }catch(...){return false;}
}
}
