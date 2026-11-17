#include "agent/WindowsClientUserScope.h"
#include <algorithm>
#include <nlohmann/json.hpp>
namespace devour::agent {
namespace {
bool valid(const WindowsUserScopeBinding& b)
{
    return isCanonicalWindowsUserSid(b.sid) && b.scopeDigest==windowsUserScopeDigest(b.sid) &&
        isValidAgentEncryptionIdentity(b.identity) &&
        std::ranges::any_of(b.encryptedIdentityDigest,[](auto v){return v!=0U;});
}
bool array(const nlohmann::json& j,std::array<std::uint8_t,32U>& result)
{
    if(!j.is_array() || j.size()!=result.size())return false;
    for(std::size_t i=0U;i<result.size();++i){if(!j[i].is_number_unsigned() || j[i].get<std::uint64_t>()>255U)return false;result[i]=j[i].get<std::uint8_t>();}
    return true;
}
}
std::vector<std::uint8_t> encodeWindowsUserScopeBinding(const WindowsUserScopeBinding& b)
{
    if(!valid(b))return {};
    const auto text=nlohmann::json{{"cipher_digest",b.encryptedIdentityDigest},{"key_id",b.identity.keyId},
        {"magic","RBUBIND1"},{"public_key",b.identity.publicKey},{"scope",b.scopeDigest},{"sid",b.sid}}.dump();
    return {text.begin(),text.end()};
}
std::optional<WindowsUserScopeBinding> decodeWindowsUserScopeBinding(std::span<const std::uint8_t> bytes)
{
    try{
        if(bytes.empty() || bytes.size()>4096U)return {};
        const std::string text(reinterpret_cast<const char*>(bytes.data()),bytes.size());
        const auto j=nlohmann::json::parse(text);if(!j.is_object() || j.size()!=6U || j.dump()!=text || j.at("magic")!="RBUBIND1")return {};
        WindowsUserScopeBinding b{.sid=j.at("sid").get<std::string>(),.scopeDigest=j.at("scope").get<std::string>(),
            .identity={.keyId=j.at("key_id").get<std::string>()}};
        if(!array(j.at("public_key"),b.identity.publicKey) || !array(j.at("cipher_digest"),b.encryptedIdentityDigest) || !valid(b))return {};
        return b;
    }catch(...){return {};}
}
} // namespace devour::agent
