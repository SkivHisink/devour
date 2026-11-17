#include "agent/windows/WindowsIndividualUserAccount.h"
#include "agent/windows/WindowsClientUsersPolicy.h"
#include "agent/windows/WindowsClientUserScopeRouter.h"
#include "agent/WindowsClientUserContract.h"
#include <windows.h>
#include <sddl.h>
#include <array>
#include <iostream>
#include <stdexcept>
#include <algorithm>
using namespace devour::agent;
void expect(bool ok,const char* m){if(!ok)throw std::runtime_error(m);}
void preacceptQueryAccessTests()
{
    using Router=WindowsClientUserScopeRouter;
    const std::string first="S-1-5-21-100-200-300-1001";
    const std::string second="S-1-5-21-100-200-300-1002";
    WindowsClientUserPolicy policy{.allowedSids={first},.knownSids={first,second},.legacySid=first,.epoch=1U};
    auto now=std::chrono::steady_clock::time_point{};
    std::optional<std::uint64_t> generation=1U;
    bool secondEnabled=true,refreshSucceeds=true;
    unsigned observations{},refreshes{};
    std::vector<std::string> granted;
    Router router(std::filesystem::temp_directory_path(),[&]{return std::optional{policy};},
        [](const auto&,const auto&)->std::shared_ptr<const WindowsClientUserScope>{return {};},
        {.refresh=[&](const auto&,const auto& next){++refreshes;if(!refreshSucceeds)return false;granted=next;return true;},
         .individualUser=[&](std::uint64_t,std::string_view sid){++observations;return sid!=second||secondEnabled;},
         .generation=[&]{return generation;},.now=[&]{return now;}});
    expect(router.pipePolicy().has_value()&&granted==std::vector{first},"initial query ACL must precede pipe exposure");
    expect(router.pipePolicy().has_value()&&observations==1U&&refreshes==1U,"stable preaccept policy avoids repeated account evaluation");
    policy.allowedSids.push_back(second);++policy.epoch;
    expect(router.pipePolicy().has_value()&&granted==policy.allowedSids&&refreshes==2U,
        "new allowed SID receives identity-query access before pipe is exposed");
    secondEnabled=false;++*generation;
    expect(router.pipePolicy().has_value()&&granted==std::vector{first}&&refreshes==3U,
        "notification removes inactive SID from query ACL before pipe exposure");
    secondEnabled=true;now+=std::chrono::seconds(30);
    expect(router.pipePolicy().has_value()&&granted==policy.allowedSids&&refreshes==4U,
        "query ACL reconciliation has a thirty-second backstop");
    policy.allowedSids={first};++policy.epoch;refreshSucceeds=false;
    expect(!router.pipePolicy(),"failed query ACL reconciliation cannot expose a pipe");
    refreshSucceeds=true;
    expect(router.pipePolicy().has_value()&&granted==std::vector{first},"failed query ACL reconciliation must retry");
    generation.reset();const auto observed=observations;
    expect(router.pipePolicy().has_value()&&router.pipePolicy().has_value()&&observations==observed+2U,
        "unavailable notification watcher keeps query ACL observations live");
    std::cout<<"[PASS] preaccept query ACL reconciles new users, notification/TTL, failure and unavailable watcher\n";
}
void observationCacheTests()
{
    using Cache=WindowsIndividualUserObservationCache;
    constexpr std::string_view sid="S-1-5-21-100-200-300-1001";
    constexpr std::string_view other="S-1-5-21-100-200-300-1002";
    auto now=Cache::Clock::time_point{};
    std::optional<std::uint64_t> generation=1U;
    bool allowed=true;
    int observations{};
    Cache cache([&]{return generation;},[&](std::string_view){++observations;return allowed;},[&]{return now;});
    expect(cache.evaluate(1U,sid),"first individual observation admitted");
    for(int i=0;i<10;++i)expect(cache.evaluate(1U,sid),"same epoch and SID cache hit");
    expect(observations==1,"one native observation for repeated policy evaluations");
    expect(cache.evaluate(1U,other)&&observations==2,"observations keyed by SID");
    allowed=false;
    expect(!cache.evaluate(2U,sid)&&observations==3,"policy epoch change reevaluates revocation");
    ++*generation;
    expect(!cache.evaluate(1U,sid)&&observations==4,"notification invalidates older positive proof before next lookup");
    expect(!cache.evaluate(1U,sid)&&observations==4,"negative observation remains a denial on cache hit");
    generation.reset();
    expect(!cache.evaluate(1U,sid)&&!cache.evaluate(1U,sid)&&observations==6,"watcher unavailable always observes live");
    generation=3U;allowed=true;
    expect(cache.evaluate(1U,sid)&&observations==7,"watcher recovery starts a fresh proof");
    allowed=false;now+=std::chrono::milliseconds(29999);
    expect(cache.evaluate(1U,sid)&&observations==7,"proof is bounded by the configured thirty-second TTL");
    now+=std::chrono::milliseconds(1);
    expect(!cache.evaluate(1U,sid)&&observations==8,"revocation effective exactly at TTL boundary without notification");
    now-=std::chrono::seconds(60);
    expect(!cache.evaluate(1U,sid)&&observations==9,"clock rollback never prolongs an observation");
    expect(!cache.evaluate(0U,sid)&&!cache.evaluate(1U,"S-1-5-18")&&observations==9,"invalid policy epoch and non-user SID remain denied");
    bool changeDuringObservation=true;
    Cache racing([&]{return generation;},[&](std::string_view){if(changeDuringObservation){++*generation;changeDuringObservation=false;}return true;},[&]{return now;});
    expect(!racing.evaluate(1U,sid),"notification during observation cannot publish a stale admission");
    expect(racing.evaluate(1U,sid),"stable retry after notification obtains a fresh proof");
    std::cout<<"[PASS] observation cache hit count, SID/epoch isolation, notification/TTL revocation, watcher failure, race denial\n";
}
int main(){try {
    preacceptQueryAccessTests();
    observationCacheTests();
    WindowsIndividualUserEvidence local{.canonical=true,.local=true,.normalSamUser=true};
    expect(individualWindowsUserAdmitted(local),"enabled local user");local.disabled=true;expect(!individualWindowsUserAdmitted(local),"disabled local user");
    WindowsIndividualUserEvidence domain{.canonical=true,.protectedProfile=true,.interactiveUser=true};
    expect(individualWindowsUserAdmitted(domain),"cached domain/Entra interactive user");
    domain.interactiveUser=false;expect(!individualWindowsUserAdmitted(domain),"unknown SID without positive user proof");domain.retainedUserProof=true;expect(individualWindowsUserAdmitted(domain),"retained offline individual proof");
    domain.nonUser=true;expect(!individualWindowsUserAdmitted(domain),"group/alias/computer/service override");domain.nonUser=false;domain.protectedProfile=false;expect(!individualWindowsUserAdmitted(domain),"missing profile");
    expect(isCanonicalWindowsUserSid("S-1-12-1-0-0-1-0"),"Entra zero DWORD valid");expect(!isCanonicalWindowsUserSid("S-1-12-1-0-0-0-0"),"zero Entra object");
    for(auto sid:{"S-1-5-18","S-1-5-19","S-1-5-20","S-1-5-32-544","S-1-5-80-1-2-3-4-5","S-1-12-2-1-2-3-4"})expect(!isCanonicalWindowsUserSid(sid),"non-user SID family");
    WindowsClientUserPolicy policy{.allowedSids={"S-1-5-21-100-200-300-1001","S-1-12-1-100-200-300-400"},.knownSids={"S-1-5-21-100-200-300-1001","S-1-12-1-100-200-300-400"},.legacySid="S-1-5-21-100-200-300-1001",.epoch=1};
    std::sort(policy.allowedSids.begin(),policy.allowedSids.end());std::sort(policy.knownSids.begin(),policy.knownSids.end());expect(validWindowsClientUserPolicy(policy),"N mixed users policy");auto projected=projectWindowsActiveUsers(policy,[](std::string_view sid){return sid.starts_with("S-1-5-");});expect(projected.activeSids.size()==1&&projected.excludedScopeDigests.size()==1,"per SID degrade");policy.allowedSids.clear();expect(!validWindowsClientUserPolicy(policy)&&projectWindowsActiveUsers(policy,[](std::string_view){return true;}).activeSids.empty(),"zero-user normal authority must remain disabled");
    // Real current account READ ONLY: no service/agent/ACL/WFP/process launch.
    HANDLE token{};expect(OpenProcessToken(GetCurrentProcess(),TOKEN_QUERY,&token),"token query");DWORD n{};GetTokenInformation(token,TokenUser,nullptr,0,&n);std::vector<BYTE> data(n);expect(GetTokenInformation(token,TokenUser,data.data(),n,&n),"token user");CloseHandle(token);LPWSTR text{};expect(ConvertSidToStringSidW(reinterpret_cast<TOKEN_USER*>(data.data())->User.Sid,&text),"SID string");std::wstring w(text);LocalFree(text);std::string sid(w.begin(),w.end());const auto e=observeWindowsIndividualUser(sid);expect(individualWindowsUserAdmitted(e),"real cached Windows user refused");std::cout<<"[PASS] real current user read-only local="<<e.local<<" profile="<<e.protectedProfile<<" interactive="<<e.interactiveUser<<" (SID/name omitted)\n";
    std::cout<<"[PASS] local/domain/Entra kinds, disabled/unknown/group/service, 0/1/N projection\n";return 0;
}catch(const std::exception& e){std::cerr<<"[FAIL] "<<e.what()<<'\n';return 1;}}
