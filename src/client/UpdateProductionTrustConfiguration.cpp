#include "client/UpdateProductionTrustConfiguration.h"
#include "client/UpdateAuthorizationRecordCodec.h"
#include "profile/SigningTrustConfiguration.h"
#include <stdexcept>
#include <algorithm>
#ifndef DEVOUR_UPDATE_CURRENT_KEY_ID
#define DEVOUR_UPDATE_CURRENT_KEY_ID ""
#define DEVOUR_UPDATE_CURRENT_PUBLIC_KEY ""
#define DEVOUR_UPDATE_NEXT_KEY_ID ""
#define DEVOUR_UPDATE_NEXT_PUBLIC_KEY ""
#endif
#ifndef DEVOUR_UPDATE_CHANNEL
#define DEVOUR_UPDATE_CHANNEL "canary"
#endif
#ifndef DEVOUR_UPDATE_INSTALLED_VERSION
#define DEVOUR_UPDATE_INSTALLED_VERSION "0.3.47"
#endif
namespace devour::client {
profile::TrustedSigningKeys compiledUpdateReleaseKeys() {
    constexpr std::string_view id=DEVOUR_UPDATE_CURRENT_KEY_ID, key=DEVOUR_UPDATE_CURRENT_PUBLIC_KEY;
    constexpr std::string_view nextId=DEVOUR_UPDATE_NEXT_KEY_ID, nextKey=DEVOUR_UPDATE_NEXT_PUBLIC_KEY;
    if(id.empty() && key.empty() && nextId.empty() && nextKey.empty()) return {};
    auto allowed=[](std::string_view name,std::string_view publicKey) {
        std::string normalized(publicKey);
        std::ranges::transform(normalized,normalized.begin(),[](char c){return c>='A' && c<='F' ? static_cast<char>(c+('a'-'A')):c;});
        return name.starts_with("rb-update-") && name.find("fixture")==std::string_view::npos &&
            name.find("test")==std::string_view::npos &&
            normalized!="d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a" &&
            normalized!="79b5562e8fe654f94078b112e8a98ba7901f853ae695bed7e0e3910bad049664";
    };
    if(!allowed(id,key) || (!nextId.empty() && !allowed(nextId,nextKey))) throw std::invalid_argument("invalid production update authority");
    return profile::trustedSigningKeysFromConfiguration(id,key,nextId,nextKey);
}
bool productionUpdateReleaseKeysConfigured() noexcept { try{return !compiledUpdateReleaseKeys().empty();}catch(...){return false;} }
std::string_view compiledUpdateReleaseChannel() noexcept { return DEVOUR_UPDATE_CHANNEL; }
std::string_view compiledUpdateInstalledVersion() noexcept { return DEVOUR_UPDATE_INSTALLED_VERSION; }
std::optional<std::string> parseUpdateVerifierOperationArguments(std::span<const std::string_view> args) noexcept {
    try {
        if(args.size()!=2 || args[0]!="--operation-id" || !isValidUpdateOperationId(args[1])) return std::nullopt;
        return std::string(args[1]);
    } catch(...) {return std::nullopt;}
}
} // namespace devour::client
