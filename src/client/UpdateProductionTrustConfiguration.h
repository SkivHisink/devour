#pragma once
#include "profile/ManifestTrust.h"
#include <optional>
#include <span>
#include <string>
#include <string_view>
namespace devour::client {
profile::TrustedSigningKeys compiledUpdateReleaseKeys();
bool productionUpdateReleaseKeysConfigured() noexcept;
std::string_view compiledUpdateReleaseChannel() noexcept;
std::string_view compiledUpdateInstalledVersion() noexcept;
// Fixed verifier CLI has exactly one operation id. No path, public key,
// URL, MSI property, command option or manifest is taken from its command line.
std::optional<std::string> parseUpdateVerifierOperationArguments(std::span<const std::string_view>) noexcept;
} // namespace devour::client
