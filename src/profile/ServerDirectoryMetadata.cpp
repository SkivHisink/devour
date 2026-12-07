#include "profile/ServerDirectoryMetadata.h"

#include "agent/WireGuardConfiguration.h"

#include <nlohmann/json.hpp>
#include <openssl/x509v3.h>

#include <algorithm>
#include <memory>

namespace devour::profile {
namespace {

[[nodiscard]] bool readOptionalString(const nlohmann::json& object, const char* field,
    bool (*valid)(std::string_view), std::string& value)
{
    const auto member = object.find(field);
    if (member == object.end()) {
        value.clear();
        return true;
    }
    if (!member->is_string()) return false;
    const auto& text = member->get_ref<const std::string&>();
    if (!valid(text)) return false;
    value = text;
    return true;
}

} // namespace

bool isServerCountryCode(const std::string_view value)
{
    return value.size() == 2U && std::ranges::all_of(value, [](const char character) {
        return character >= 'a' && character <= 'z';
    });
}

bool isServerPingHost(const std::string_view value)
{
    if (value.empty() || value.size() > 253U) return false;
    if (agent::isCanonicalWireGuardEndpointHostname(value)) return true;

    // IP literals are bare addresses. The ping implementation separately
    // validates whether an address is public, including after DNS resolution.
    constexpr auto maxIpLiteralLength = 45U;
    if (value.size() > maxIpLiteralLength || !std::ranges::all_of(value, [](const char character) {
            return (character >= '0' && character <= '9') ||
                (character >= 'a' && character <= 'f') ||
                (character >= 'A' && character <= 'F') || character == '.' || character == ':';
        })) return false;
    const std::string terminated(value);
    const std::unique_ptr<ASN1_OCTET_STRING, decltype(&ASN1_OCTET_STRING_free)> address(
        a2i_IPADDRESS(terminated.c_str()), ASN1_OCTET_STRING_free);
    return static_cast<bool>(address);
}

bool readOptionalServerCountry(const nlohmann::json& object, std::string& value)
{
    return readOptionalString(object, "country_code", isServerCountryCode, value);
}

bool readOptionalServerPingHost(const nlohmann::json& object, std::string& value)
{
    return readOptionalString(object, "ping_host", isServerPingHost, value);
}

} // namespace devour::profile
