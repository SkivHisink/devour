#include "client/UpdateDownloadPlan.h"

#include <functional>
#include <iostream>
#include <stdexcept>
#include <string>
#include <vector>

namespace {
void expect(bool condition, const std::string& message){ if(!condition) throw std::runtime_error(message); }
devour::client::UpdateReleaseManifest manifest(){ devour::client::UpdateReleaseManifest m; m.artifact.size=1024; m.artifact.sha256=std::string(64,'c'); m.urls={"https://updates.example.com/a.msi", "https://mirror.example.org/a.msi"}; return m; }
void validatesMirrorsRedirectsAddressesAndDigest()
{
    const auto plan=devour::client::makeUpdateDownloadPlan(manifest()); expect(plan.has_value(),"plan rejected fixture");
    expect(devour::client::validateUpdateRedirect(*plan,"https://updates.example.com/a.msi","https://mirror.example.org/a.msi",0).accepted(),"signed mirror redirect rejected");
    expect(devour::client::validateUpdateRedirect(*plan,"https://updates.example.com/a.msi","https://updates.example.com/b.msi",0).error==devour::client::UpdateDownloadPlanError::RedirectNotAllowlisted,"unsigned same-host redirect accepted");
    expect(devour::client::validateUpdateRedirect(*plan,"https://updates.example.com/a.msi","https://evil.example.net/b.msi",0).error==devour::client::UpdateDownloadPlanError::RedirectNotAllowlisted,"foreign redirect accepted");
    expect(devour::client::validateUpdateRedirect(*plan,"https://updates.example.com/a.msi","https://mirror.example.org/a.msi",3).error==devour::client::UpdateDownloadPlanError::RedirectLimitExceeded,"redirect limit ignored");
    expect(devour::client::validateUpdateResolvedAddress("10.0.0.1")==devour::client::UpdateDownloadPlanError::UnsafeResolvedAddress,"private IP accepted");
    expect(devour::client::validateUpdateResolvedAddress("127.0.0.1")==devour::client::UpdateDownloadPlanError::UnsafeResolvedAddress,"loopback IPv4 accepted");
    expect(devour::client::validateUpdateResolvedAddress("100.64.0.1")==devour::client::UpdateDownloadPlanError::UnsafeResolvedAddress,"CGNAT IPv4 accepted");
    expect(devour::client::validateUpdateResolvedAddress("192.0.2.1")==devour::client::UpdateDownloadPlanError::UnsafeResolvedAddress,"documentation IPv4 accepted");
    expect(devour::client::validateUpdateResolvedAddress("198.18.0.1")==devour::client::UpdateDownloadPlanError::UnsafeResolvedAddress,"benchmark IPv4 accepted");
    expect(devour::client::validateUpdateResolvedAddress("93.184.216.34")==devour::client::UpdateDownloadPlanError::None,"public IPv4 rejected");
    expect(devour::client::validateUpdateResolvedAddress("FE80::1")==devour::client::UpdateDownloadPlanError::UnsafeResolvedAddress,"uppercase link-local IPv6 accepted");
    expect(devour::client::validateUpdateResolvedAddress("FD00::1")==devour::client::UpdateDownloadPlanError::UnsafeResolvedAddress,"uppercase unique-local IPv6 accepted");
    expect(devour::client::validateUpdateResolvedAddress("FEC0::1")==devour::client::UpdateDownloadPlanError::UnsafeResolvedAddress,"site-local IPv6 accepted");
    expect(devour::client::validateUpdateResolvedAddress("2001:db8::1")==devour::client::UpdateDownloadPlanError::UnsafeResolvedAddress,"documentation IPv6 accepted");
    expect(devour::client::validateUpdateResolvedAddress("2002:5db8:d822::1")==devour::client::UpdateDownloadPlanError::UnsafeResolvedAddress,"6to4 IPv6 accepted");
    expect(devour::client::validateUpdateResolvedAddress("2001::1")==devour::client::UpdateDownloadPlanError::UnsafeResolvedAddress,"Teredo IPv6 accepted");
    expect(devour::client::validateUpdateResolvedAddress("64:ff9b::0a00:1")==devour::client::UpdateDownloadPlanError::UnsafeResolvedAddress,"NAT64 well-known private embed accepted");
    expect(devour::client::validateUpdateResolvedAddress("64:ff9b:1::0808:0808")==devour::client::UpdateDownloadPlanError::UnsafeResolvedAddress,"NAT64 local-use embed accepted");
    expect(devour::client::validateUpdateResolvedAddress("::ffff:127.0.0.1")==devour::client::UpdateDownloadPlanError::UnsafeResolvedAddress,"mapped loopback IPv4 accepted");
    expect(devour::client::validateUpdateResolvedAddress("::FFFF:10.0.0.1")==devour::client::UpdateDownloadPlanError::UnsafeResolvedAddress,"mapped private IPv4 accepted");
    expect(devour::client::validateUpdateResolvedAddress("::ffff:7f00:1")==devour::client::UpdateDownloadPlanError::UnsafeResolvedAddress,"hex mapped loopback IPv4 accepted");
    expect(devour::client::validateUpdateResolvedAddress("::ffff:a00:1")==devour::client::UpdateDownloadPlanError::UnsafeResolvedAddress,"hex mapped private IPv4 accepted");
    expect(devour::client::validateUpdateResolvedAddress("::a00:1")==devour::client::UpdateDownloadPlanError::UnsafeResolvedAddress,"IPv4-compatible private accepted");
    expect(devour::client::validateUpdateResolvedAddress("2001:4860:4860::8888")==devour::client::UpdateDownloadPlanError::None,"public IPv6 rejected");
    expect(devour::client::validateUpdateResolvedAddress("2606:4700:4700::1111")==devour::client::UpdateDownloadPlanError::None,"public 2606 IPv6 rejected");
    expect(devour::client::validateUpdateResolvedAddress("::ffff:93.184.216.34")==devour::client::UpdateDownloadPlanError::None,"mapped public IPv4 rejected");
    expect(devour::client::validateUpdateResolvedAddress("::ffff:5db8:d822")==devour::client::UpdateDownloadPlanError::None,"hex mapped public IPv4 rejected");
    expect(devour::client::validateCompletedUpdateDownload(plan->mirrors.front(),1024,std::string(64,'c'))==devour::client::UpdateDownloadPlanError::None,"completed digest rejected");
    expect(devour::client::validateCompletedUpdateDownload(plan->mirrors.front(),1025,std::string(64,'c'))==devour::client::UpdateDownloadPlanError::SizeMismatch,"size mismatch accepted");
}
void rejectsUnsafeUrls()
{
    auto m=manifest(); m.urls={"file://local/a.msi"}; expect(!devour::client::makeUpdateDownloadPlan(m),"file URL accepted");
    m=manifest(); m.urls={"https://localhost/a.msi"}; expect(!devour::client::makeUpdateDownloadPlan(m),"localhost URL accepted");
    for (const auto* url : {"https://127.0.0.1/a.msi", "https://10.0.0.1/a.msi", "https://127.1/a.msi", "https://012.0.0.1/a.msi", "https://0177.0.0.1/a.msi", "https://example.com%00/a.msi", "https://example.com\\evil/a.msi", "https://-example.com/a.msi"}) {
        m=manifest(); m.urls={url}; expect(!devour::client::makeUpdateDownloadPlan(m),"unsafe literal/authority URL accepted");
    }
}
}
int main(){ const std::vector<std::pair<std::string,std::function<void()>>> tests{{"plan validation",validatesMirrorsRedirectsAddressesAndDigest},{"unsafe url",rejectsUnsafeUrls}}; std::size_t passed=0; for(const auto&[n,t]:tests){try{t();++passed;std::cout<<"[PASS] "<<n<<'\n';}catch(const std::exception&e){std::cerr<<"[FAIL] "<<n<<": "<<e.what()<<'\n';}} return passed==tests.size()?0:1; }
