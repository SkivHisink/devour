#include "control/windows/WindowsFrontendReceipt.h"
namespace devour::control {
namespace {
bool valid(const WindowsFrontendReceipt& value) noexcept {
    const bool binding=(value.trustEpoch==0U && value.trustedServiceSha256.empty()) ||
        (value.trustEpoch!=0U && canonicalRuntimeSha256(value.trustedServiceSha256));
    return binding && (value.role==RuntimePeerRole::Frontend || value.role==RuntimePeerRole::Runtime) &&
        canonicalRuntimeImagePath(value.installedImagePath) && canonicalRuntimeSha256(value.imageSha256) && canonicalRuntimeImageVersion(value.imageVersion);
}
}
std::vector<std::uint8_t> encodeWindowsFrontendReceipt(const WindowsFrontendReceipt& value) {
    if(!valid(value))return {};
    // An omitted trust binding preserves every RBF1 byte and its old default.
    const bool bound=value.trustEpoch!=0U;
    std::vector<std::uint8_t> bytes={'R','B','F',static_cast<std::uint8_t>(bound?'2':'1'),static_cast<std::uint8_t>(value.role)};
    for(const auto* field:{&value.installedImagePath,&value.imageSha256,&value.imageVersion}) {
        const auto size=field->size();bytes.push_back(static_cast<std::uint8_t>(size>>8U));bytes.push_back(static_cast<std::uint8_t>(size));
        bytes.insert(bytes.end(),field->begin(),field->end());
    }
    if(bound) {
        for(unsigned shift=64U;shift!=0U;shift-=8U)bytes.push_back(static_cast<std::uint8_t>(value.trustEpoch>>(shift-8U)));
        bytes.insert(bytes.end(),value.trustedServiceSha256.begin(),value.trustedServiceSha256.end());
    }
    return bytes.size()<=WindowsFrontendReceiptMaximumBytes ? bytes : std::vector<std::uint8_t>{};
}
std::optional<WindowsFrontendReceipt> decodeWindowsFrontendReceipt(std::span<const std::uint8_t> bytes) {
    if(bytes.size()<11U || bytes.size()>WindowsFrontendReceiptMaximumBytes || bytes[0]!='R' || bytes[1]!='B' || bytes[2]!='F' || (bytes[3]!='1'&&bytes[3]!='2'))return {};
    const bool bound=bytes[3]=='2';
    WindowsFrontendReceipt value;value.role=static_cast<RuntimePeerRole>(bytes[4]);std::size_t offset=5U;
    for(auto* field:{&value.installedImagePath,&value.imageSha256,&value.imageVersion}) {
        if(bytes.size()-offset<2U)return {};
        const auto length=(static_cast<std::size_t>(bytes[offset])<<8U)|bytes[offset+1U];offset+=2U;
        if(length>bytes.size()-offset)return {};
        field->assign(reinterpret_cast<const char*>(bytes.data()+offset),length);offset+=length;
    }
    if(bound) {
        if(bytes.size()-offset!=72U)return {};
        for(unsigned i=0;i<8U;++i)value.trustEpoch=(value.trustEpoch<<8U)|bytes[offset++];
        value.trustedServiceSha256.assign(reinterpret_cast<const char*>(bytes.data()+offset),64U);offset+=64U;
        if(value.trustEpoch==0U)return {};
    }
    if(offset!=bytes.size() || !valid(value))return {};return value;
}
bool runtimeImageMatchesReceipt(const RuntimeIdentity& identity,const WindowsFrontendReceipt& receipt) noexcept {
    return valid(receipt) && identity.role==receipt.role && identity.imagePath==receipt.installedImagePath &&
        identity.imageSha256==receipt.imageSha256 && identity.imageVersion==receipt.imageVersion;
}
bool windowsFrontendReceiptTrustMatches(const WindowsFrontendReceipt& receipt,std::uint64_t epoch,
    std::string_view serviceSha256) noexcept {
    return valid(receipt)&&receipt.trustEpoch==epoch&&receipt.trustedServiceSha256==serviceSha256&&
        ((epoch==0U&&serviceSha256.empty())||(epoch!=0U&&canonicalRuntimeSha256(serviceSha256)));
}
}
