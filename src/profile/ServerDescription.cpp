#include "profile/ServerDescriptionJson.h"

#include <nlohmann/json.hpp>

#include <algorithm>
#include <cstdint>
#include <utility>

namespace devour::profile {
namespace {

using Json = nlohmann::json;

bool isTrimSpace(const std::uint32_t point)
{
    return point == 0x20U || point == 0xa0U || point == 0x1680U ||
        (point >= 0x2000U && point <= 0x200aU) || point == 0x202fU ||
        point == 0x205fU || point == 0x3000U;
}

bool isDescriptionText(const std::string_view text)
{
    // The JSON reader has already validated UTF-8 and paired any escaped surrogates.
    std::size_t count = 0;
    for (std::size_t offset = 0; offset < text.size();) {
        const auto first = static_cast<unsigned char>(text[offset++]);
        std::uint32_t point = first;
        if (first >= 0xc0U) {
            const int continuation = first < 0xe0U ? 1 : first < 0xf0U ? 2 : 3;
            point &= 0x3fU >> continuation;
            for (int i = 0; i < continuation; ++i) {
                point = (point << 6U) | (static_cast<unsigned char>(text[offset++]) & 0x3fU);
            }
        }
        if (point < 0x20U || (point >= 0x7fU && point <= 0x9fU) ||
            point == 0x2028U || point == 0x2029U ||
            ((count == 0U || offset == text.size()) && isTrimSpace(point)) ||
            ++count > 48U) {
            return false;
        }
    }
    return count != 0U;
}

bool ascii(const std::string_view text)
{
    return std::ranges::all_of(text, [](const unsigned char byte) { return byte < 0x80U; });
}

bool asciiJson(const Json& value)
{
    if (value.is_string()) return ascii(value.get_ref<const std::string&>());
    if (value.is_array()) return std::ranges::all_of(value, asciiJson);
    if (value.is_object()) {
        for (const auto& field : value.items()) {
            if (!ascii(field.key()) || !asciiJson(field.value())) return false;
        }
    }
    return true;
}

} // namespace

bool readServerDescription(const nlohmann::json& object, ServerDescription& description)
{
    const auto value = object.find("description");
    if (value == object.end()) {
        description.clear();
        return true;
    }
    if (!value->is_object() || value->size() > 8U || !value->contains("en")) return false;
    ServerDescription parsed;
    for (const auto& field : value->items()) {
        const auto& language = field.key();
        if (language.size() != 2U || !std::ranges::all_of(language, [](const char c) {
                return c >= 'a' && c <= 'z';
            }) || !field.value().is_string()) return false;
        const auto& text = field.value().get_ref<const std::string&>();
        if (!isDescriptionText(text)) return false;
        parsed.emplace(language, text);
    }
    description = std::move(parsed);
    return true;
}

std::string_view localizedServerDescription(
    const ServerDescription& description, const std::string_view language)
{
    const auto localized = description.find(language);
    if (localized != description.end()) return localized->second;
    const auto english = description.find("en");
    return english == description.end() ? std::string_view{} : std::string_view{english->second};
}

bool hasAsciiOutsideServerDescriptions(const nlohmann::json& document, const std::string_view rowsKey)
{
    if (!document.is_object()) return false;
    for (const auto& field : document.items()) {
        if (field.key() == rowsKey && field.value().is_array()) {
            for (const auto& row : field.value()) {
                if (!row.is_object()) return false;
                for (const auto& member : row.items()) {
                    if (member.key() != "description" &&
                        (!ascii(member.key()) || !asciiJson(member.value()))) return false;
                }
            }
        } else if (!ascii(field.key()) || !asciiJson(field.value())) {
            return false;
        }
    }
    return true;
}

} // namespace devour::profile
