#include "control/RuntimeIdentity.h"
#include <charconv>
#include <limits>
#include <stdexcept>
#include <utility>
namespace devour::control {
namespace {
bool unsignedPart(std::string_view text,std::uint64_t maximum) noexcept {
    if(text.empty() || (text.size()>1U && text.front()=='0')) return false;
    std::uint64_t value{};const auto r=std::from_chars(text.data(),text.data()+text.size(),value);
    return r.ec==std::errc{} && r.ptr==text.data()+text.size() && value<=maximum;
}
bool utf8(std::string_view text) noexcept {
    for(std::size_t i=0;i<text.size();) {
        const auto first=static_cast<unsigned char>(text[i++]);
        if(first<0x80U) { if(first<0x20U || first==0x7fU) return false;continue; }
        unsigned count{};std::uint32_t point{},minimum{};
        if(first>=0xc2U && first<=0xdfU) {count=1;point=first&31U;minimum=0x80U;}
        else if(first>=0xe0U && first<=0xefU) {count=2;point=first&15U;minimum=0x800U;}
        else if(first>=0xf0U && first<=0xf4U) {count=3;point=first&7U;minimum=0x10000U;}
        else return false;
        if(i+count>text.size()) return false;
        while(count--) {const auto next=static_cast<unsigned char>(text[i++]);if((next&0xc0U)!=0x80U)return false;point=(point<<6U)|(next&63U);}
        if(point<minimum || point>0x10ffffU || (point>=0xd800U && point<=0xdfffU))return false;
    }
    return true;
}
}
bool canonicalRuntimeSid(std::string_view sid) noexcept {
    if(!sid.starts_with("S-1-"))return false;
    std::size_t offset=4U,fields=0U;
    while(offset<sid.size()) {
        const auto end=sid.find('-',offset);const auto part=sid.substr(offset,end==sid.npos ? sid.size()-offset : end-offset);
        if(!unsignedPart(part,fields==0U ? ((std::uint64_t{1}<<48U)-1U) : std::numeric_limits<std::uint32_t>::max()) || ++fields>16U)return false;
        if(end==sid.npos)break;offset=end+1U;if(offset==sid.size())return false;
    }
    return fields>=2U;
}
bool canonicalRuntimeImagePath(std::string_view path) noexcept {
    if(path.size()<4U || path.size()>4096U || path[0]<'A' || path[0]>'Z' || path[1]!=':' || path[2]!='\\' || !utf8(path))return false;
    std::size_t offset=3U;
    while(offset<path.size()) {
        const auto end=path.find('\\',offset);const auto part=path.substr(offset,end==path.npos ? path.size()-offset : end-offset);
        if(part.empty() || part.size()>255U || part=="." || part==".." || part.back()=='.' || part.back()==' ' || part.find_first_of("/<>:\"|?*")!=part.npos)return false;
        const auto stem=part.substr(0,part.find('.'));
        const auto is=[stem](std::string_view candidate) noexcept {
            if(stem.size()!=candidate.size())return false;
            for(std::size_t i=0;i<stem.size();++i) {
                const auto c=stem[i];if((c>='a' && c<='z' ? static_cast<char>(c-'a'+'A') : c)!=candidate[i])return false;
            }
            return true;
        };
        if(is("CON") || is("PRN") || is("AUX") || is("NUL"))return false;
        if(stem.size()==4U && stem[3]>='1' && stem[3]<='9') {
            const auto prefix=stem.substr(0,3U);
            const auto upper=[](char c) noexcept {return c>='a' && c<='z' ? static_cast<char>(c-'a'+'A') : c;};
            if((upper(prefix[0])=='C' && upper(prefix[1])=='O' && upper(prefix[2])=='M') ||
                (upper(prefix[0])=='L' && upper(prefix[1])=='P' && upper(prefix[2])=='T'))return false;
        }
        if(end==path.npos)return true;offset=end+1U;
    }
    return false;
}
bool canonicalRuntimeImageVersion(std::string_view version) noexcept {
    if(version.size()>23U)return false;std::size_t offset=0U,count=0U;
    while(offset<version.size()) {
        const auto end=version.find('.',offset);const auto part=version.substr(offset,end==version.npos ? version.size()-offset : end-offset);
        if(!unsignedPart(part,65535U) || ++count>4U)return false;
        if(end==version.npos)return count==4U;offset=end+1U;
    }
    return false;
}
bool canonicalRuntimeSha256(std::string_view hash) noexcept {
    if(hash.size()!=64U)return false;
    for(const auto c:hash)if(!((c>='0' && c<='9') || (c>='a' && c<='f')))return false;
    return true;
}
std::string runtimePipeName(const RuntimePrincipal& principal) {
    if(!canonicalRuntimeSid(principal.sid) || principal.logonId==0U)throw std::invalid_argument("invalid runtime principal");
    return "\\\\.\\pipe\\Devour.ClientRuntime.Control.v1."+principal.sid+"."+std::to_string(principal.logonId)+"."+std::to_string(principal.sessionId);
}
bool validRuntimeEndpointPolicy(const RuntimeEndpointPolicy& policy) noexcept {
    try {return policy.firstInstance && policy.localOnly && policy.sidAndSystemOnly &&
        policy.maxFrameBytes>0U && policy.maxFrameBytes<=RuntimeMaximumPipeFrameBytes &&
        policy.pipeName.size()<=256U && policy.pipeName==runtimePipeName(policy.principal);}
    catch(...) {return false;}
}
AuthenticatedRuntimePeer::AuthenticatedRuntimePeer(RuntimeIdentity identity,
    std::shared_ptr<const RuntimePeerLifetime> lifetime,bool contract)
    :identity_(std::move(identity)),lifetime_(std::move(lifetime)),contractOnly_(contract) {}
bool AuthenticatedRuntimePeer::current() const noexcept {
    try {const auto observed=lifetime_ ? lifetime_->observe() : std::nullopt;return observed && *observed==identity_;}
    catch(...) {return false;}
}
}
