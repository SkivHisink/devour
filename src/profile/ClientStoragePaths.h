#pragma once
#include <filesystem>
#include <string_view>
namespace devour::profile::storage {
inline constexpr std::string_view ClientOrganization = "Devour";
inline constexpr std::string_view ClientApplication = "Devour";
// Input is Qt AppLocalDataLocation, which already includes organization/app.
inline std::filesystem::path clientRootFromAppLocalData(const std::filesystem::path& location) {
    return location.empty()?std::filesystem::path{}:location/"client";
}
}
