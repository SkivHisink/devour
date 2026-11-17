#include "client/LocalNetworkApi.h"
#include "client/LocalNetworkInvite.h"
#include "profile/StorageSupport.h"
#include <nlohmann/json.hpp>
#include <algorithm>
#include <charconv>
#include <set>
namespace devour::client {
namespace {
using Json = nlohmann::json;
bool text(const std::string& value, const std::size_t limit)
{
    return !value.empty() && value.size() <= limit && std::ranges::none_of(value,
        [](const unsigned char c) { return c < 32U || c == 127U; });
}
bool entry(const std::string& value)
{
    return !value.empty() && value.size() <= 32U && std::ranges::all_of(value,
        [](const char c) { return (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_' || c == '-'; });
}
bool ipv4(const std::string& value)
{
    std::string_view remaining(value); unsigned first = 0;
    for (int index = 0; index < 4; ++index) {
        const auto dot = remaining.find('.');
        const auto part = remaining.substr(0, dot);
        unsigned number = 0;
        const auto parsed = std::from_chars(part.data(), part.data() + part.size(), number);
        if (part.empty() || part.size() > 3U || (part.size() > 1U && part[0] == '0') ||
            parsed.ec != std::errc{} || parsed.ptr != part.data() + part.size() || number > 255U ||
            (index < 3 && dot == std::string_view::npos) || (index == 3 && dot != std::string_view::npos)) return false;
        if (index == 0) first = number;
        if (index < 3) remaining.remove_prefix(dot + 1U);
    }
    return first != 0U && first != 127U && first < 224U;
}
std::optional<int> boundedInteger(const Json& value, const int maximum)
{
    if (!value.is_number_integer() || value < 0 || value > maximum) return {};
    return value.get<int>();
}
bool optionalBoolean(const Json& object, const char* key, bool& target)
{
    if (!object.contains(key)) return true;
    if (!object.at(key).is_boolean()) return false;
    target = object.at(key).get<bool>();
    return true;
}
}
std::optional<std::string> localNetworkRequestBody(const LocalNetworkCommand& command) noexcept
{
    try {
        if (!localNetworkRequestPath(command)) return {};
        switch (command.action) {
        case LocalNetworkAction::Refresh: return std::string{};
        case LocalNetworkAction::Create:
            if (!entry(command.entryCode) || !text(command.name, 256U)) return {};
            return Json{{"entry_code",command.entryCode},{"name",command.name}}.dump();
        case LocalNetworkAction::Join: {
            auto parsed = parseLocalNetworkInvite(command.invite);
            if (!parsed.parsed()) return {};
            const auto key = renderLocalNetworkInviteKey(*parsed.invite);
            if (!key) return {};
            return Json{{"invite",*key}}.dump();
        }
        case LocalNetworkAction::Kick:
            if (!profile::storage::isCanonicalUuid(command.targetDeviceId)) return {};
            return Json{{"device_id",command.targetDeviceId}}.dump();
        case LocalNetworkAction::SetActive:
            return Json{{"active",command.active}}.dump();
        case LocalNetworkAction::Rename:
            if (!text(command.name, 256U)) return {};
            return Json{{"name",command.name}}.dump();
        case LocalNetworkAction::Leave: case LocalNetworkAction::RotateInvite: case LocalNetworkAction::Close:
            return "{}";
        }
    } catch (...) {}
    return {};
}
std::optional<LocalNetworks> parseLocalNetworksDocument(const std::string_view document) noexcept
{
    try {
        if (document.empty() || document.size() > 256U * 1024U) return {};
        std::set<std::string> keys;
        bool duplicate = false;
        // Duplicate keys are rejected independently at every object depth.
        std::vector<std::set<std::string>> objectKeys;
        const auto json = Json::parse(document, [&](int depth, Json::parse_event_t event, Json& value) {
            if (depth > 32) throw std::invalid_argument("local network depth");
            if (event == Json::parse_event_t::object_start) objectKeys.emplace_back();
            else if (event == Json::parse_event_t::key && !objectKeys.empty() && !objectKeys.back().insert(value.get<std::string>()).second) duplicate = true;
            else if (event == Json::parse_event_t::object_end && !objectKeys.empty()) objectKeys.pop_back();
            return true;
        });
        if (duplicate || !json.is_object() || !json.at("schema").is_number_integer() || json.at("schema") != 1 || !json.at("networks").is_array() || json.at("networks").size() > 128U) return {};
        LocalNetworks result{.available = true};
        if (json.contains("supported_actions")) {
            const auto& actions = json.at("supported_actions");
            if (!actions.is_array() || actions.size() > 32U) return {};
            std::set<std::string> seen;
            for (const auto& action : actions) {
                if (!action.is_string()) return {};
                const auto value = action.get<std::string>();
                if (value.empty() || value.size() > 32U || !seen.insert(value).second ||
                    !std::ranges::all_of(value, [](const char c) {
                        return (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '_';
                    })) return {};
                if (value == "activation") result.activationSupported = true;
                if (value == "rename") result.renameSupported = true;
                // Bounded unknown operations stay harmless for forward compatibility.
            }
        }
        if (json.contains("limits") || json.contains("usage")) {
            if (!json.contains("limits") || !json.at("limits").is_object() ||
                !json.contains("usage") || !json.at("usage").is_object()) return {};
            const auto& limits = json.at("limits");
            const auto& usage = json.at("usage");
            const auto& ownedLimit = limits.at("owned_room_limit");
            const auto& savedLimit = limits.at("saved_membership_limit");
            if (!ownedLimit.is_null()) {
                result.ownedRoomLimit = boundedInteger(ownedLimit, 128);
                if (!result.ownedRoomLimit) return {};
            }
            if (!savedLimit.is_null()) {
                result.savedMembershipLimit = boundedInteger(savedLimit, 128);
                if (!result.savedMembershipLimit) return {};
            }
            const auto ownedRooms = boundedInteger(usage.at("owned_rooms"), 4096);
            const auto savedMemberships = boundedInteger(usage.at("saved_memberships"), 4096);
            if (!ownedRooms || !savedMemberships || !limits.at("tariff_exempt").is_boolean()) return {};
            result.ownedRooms = *ownedRooms;
            result.savedMemberships = *savedMemberships;
            result.tariffExempt = limits.at("tariff_exempt").get<bool>();
            result.limitsKnown = true;
        }
        for (const auto& item : json.at("networks")) {
            LocalNetwork network{.id=item.at("id").get<std::string>(),.name=item.at("name").get<std::string>(),
                .entryCode=item.at("entry_code").get<std::string>(),.ownerDeviceId=item.at("owner_device_id").get<std::string>()};
            if (!optionalBoolean(item, "active", network.active)) return {};
            if (!profile::storage::isCanonicalUuid(network.id) || !keys.insert(network.id).second || !text(network.name,256U) ||
                !entry(network.entryCode) || !profile::storage::isCanonicalUuid(network.ownerDeviceId) ||
                !item.at("members").is_array() || item.at("members").size() > 16U) return {};
            std::set<std::string> devices, addresses;
            for (const auto& row : item.at("members")) {
                LocalNetworkMember member{.deviceId=row.at("device_id").get<std::string>(),.name=row.at("name").get<std::string>(),
                    .online=row.at("online").get<bool>(),.availableOnEntry=row.value("available_on_entry",false)};
                if (!row.at("online").is_boolean() ||
                    !optionalBoolean(row, "available_on_entry", member.availableOnEntry) ||
                    !optionalBoolean(row, "active", member.active) ||
                    !optionalBoolean(row, "online_known", member.onlineKnown)) return {};
                if (!profile::storage::isCanonicalUuid(member.deviceId) || !devices.insert(member.deviceId).second || !text(member.name,256U) ||
                    !row.at("tunnel_addresses").is_array() || row.at("tunnel_addresses").size() > 2U) return {};
                for (const auto& address : row.at("tunnel_addresses")) {
                    auto value=address.get<std::string>();
                    if (!ipv4(value) || !addresses.insert(value).second) return {};
                    member.tunnelAddresses.push_back(std::move(value));
                }
                network.members.push_back(std::move(member));
            }
            if (!devices.contains(network.ownerDeviceId)) return {};
            result.networks.push_back(std::move(network));
        }
        if (json.contains("invite") && !json.at("invite").is_null()) {
            result.invite=json.at("invite").get<std::string>();
            auto invitation=parseLocalNetworkInvite(result.invite);
            if (!invitation.parsed() || std::ranges::none_of(result.networks,[&](const auto& network) {
                return network.id == invitation.invite->networkId && network.entryCode == invitation.invite->entryCode;
            })) return {};
        }
        return result;
    } catch (...) { return {}; }
}
}
