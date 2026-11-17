#include "client/UpdateReleaseTrust.h"

#include "profile/OpenSslCrypto.h"

#include <algorithm>
#include <array>
#include <charconv>
#include <stdexcept>
#include <string>
#include <utility>

#include <nlohmann/json.hpp>

namespace devour::client {
namespace {
[[nodiscard]] bool keyId(const std::string_view value) noexcept
{
    return !value.empty() && value.size() <= 64U && std::ranges::all_of(value, [](const char ch) {
        return (ch >= 'a' && ch <= 'z') || (ch >= '0' && ch <= '9') || ch == '-' || ch == '_' || ch == '.';
    });
}
[[nodiscard]] std::optional<std::array<unsigned, 4U>> parseVersionComponents(const std::string_view value) noexcept
{
    std::array<unsigned, 4U> parts{};
    unsigned count = 0U;
    std::size_t start = 0U;
    while (start <= value.size()) {
        if (count == parts.size()) return std::nullopt;
        const auto end = value.find('.', start);
        const auto stop = end == std::string_view::npos ? value.size() : end;
        if (stop == start) return std::nullopt;
        unsigned part = 0U;
        const auto parsed = std::from_chars(value.data() + start, value.data() + stop, part);
        if (parsed.ec != std::errc{} || parsed.ptr != value.data() + stop) return std::nullopt;
        parts[count++] = part;
        if (end == std::string_view::npos) break;
        start = end + 1U;
    }
    return count >= 3U ? std::optional<std::array<unsigned, 4U>>{parts} : std::nullopt;
}
[[nodiscard]] bool validVersion(const std::string_view value) noexcept
{ return parseVersionComponents(value).has_value(); }
[[nodiscard]] bool versionLess(const std::string_view left, const std::string_view right) noexcept
{
    const auto lhs = parseVersionComponents(left);
    const auto rhs = parseVersionComponents(right);
    if (!lhs || !rhs) return true;
    return *lhs < *rhs;
}
[[nodiscard]] bool versionAtLeast(const std::string_view value, const std::string_view minimum) noexcept
{ return validVersion(value) && validVersion(minimum) && !versionLess(value, minimum); }

[[nodiscard]] bool validRolloutNamespace(const std::string_view value) noexcept
{
    return !value.empty() && value.size() <= 48U && std::ranges::all_of(value, [](const char ch) {
        return (ch >= 'a' && ch <= 'z') || (ch >= '0' && ch <= '9') || ch == '-' || ch == '_' || ch == '.';
    });
}
[[nodiscard]] std::string base64Encode(const std::array<std::uint8_t, 64U>& bytes)
{
    static constexpr char alphabet[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    std::string out;
    out.reserve(88U);
    for (std::size_t i = 0; i < bytes.size(); i += 3U) {
        const unsigned first = bytes[i];
        const unsigned second = i + 1U < bytes.size() ? bytes[i + 1U] : 0U;
        const unsigned third = i + 2U < bytes.size() ? bytes[i + 2U] : 0U;
        out.push_back(alphabet[first >> 2U]);
        out.push_back(alphabet[((first & 0x03U) << 4U) | (second >> 4U)]);
        out.push_back(i + 1U < bytes.size() ? alphabet[((second & 0x0FU) << 2U) | (third >> 6U)] : '=');
        out.push_back(i + 2U < bytes.size() ? alphabet[third & 0x3FU] : '=');
    }
    return out;
}
[[nodiscard]] std::optional<std::string> reconstructSignedDocument(const UpdateReleaseManifest& manifest)
{
    try {
        auto document = nlohmann::json::parse(manifest.canonicalUnsignedPayload.begin(), manifest.canonicalUnsignedPayload.end(), nullptr, true, false);
        if (!document.is_object() || document.contains("signature")) return std::nullopt;
        document["signature"] = nlohmann::json{{"alg", "ed25519"}, {"canonicalization", "devour-json-v1"},
            {"key_id", manifest.signature.keyId}, {"value", base64Encode(manifest.signature.signature)}};
        return document.dump(-1, ' ', false, nlohmann::json::error_handler_t::strict);
    } catch (...) {
        return std::nullopt;
    }
}
} // namespace

UpdateReleaseTrustService::UpdateReleaseTrustService(UpdateReleaseTrustPolicy policy, const profile::IWallClock& clock)
    : policy_(std::move(policy)), clock_(clock)
{
    if (policy_.expectedAudience != UpdateReleaseAudience || !isSupportedUpdateChannel(policy_.expectedChannel) ||
        policy_.expectedPlatform != UpdateReleasePlatform || policy_.expectedArch != UpdateReleaseArch ||
        policy_.expectedUpgradeCode != DevourWindowsUpgradeCode || policy_.maxForwardClockSkew < std::chrono::seconds::zero() ||
        policy_.maxValidity <= std::chrono::seconds::zero() || policy_.maxValidity > MaxUpdateReleaseValidity ||
        (policy_.policyRolloutAllowed && !isCanonicalUpdateUuid(policy_.rolloutDeviceId))) {
        throw std::invalid_argument("invalid update release trust policy");
    }
    for (const auto& [id, key] : policy_.trustedUpdateKeys) {
        static_cast<void>(key);
        if (!keyId(id)) throw std::invalid_argument("invalid update signing key id");
    }
}

UpdateReleaseAcceptance UpdateReleaseTrustService::accept(const std::string_view document) const noexcept
{
    auto parsed = parseUpdateReleaseManifest(document);
    if (!parsed.parsed()) return {.error = parsed.error};
    return acceptAuthoritativeParsed(std::move(*parsed.manifest));
}

UpdateReleaseAcceptance UpdateReleaseTrustService::acceptParsed(UpdateReleaseManifest manifest) const noexcept
{
    const auto reconstructed = reconstructSignedDocument(manifest);
    if (!reconstructed) return {.error = UpdateReleaseError::InvalidShape};
    auto authoritative = parseUpdateReleaseManifest(*reconstructed);
    if (!authoritative.parsed()) return {.error = authoritative.error};
    return acceptAuthoritativeParsed(std::move(*authoritative.manifest));
}

UpdateReleaseAcceptance UpdateReleaseTrustService::acceptAuthoritativeParsed(UpdateReleaseManifest manifest) const noexcept
{
    if (manifest.version != manifest.artifact.productVersion) return {.error = UpdateReleaseError::InvalidArtifact};
    if (!policy_.trustedClock) return {.error = UpdateReleaseError::InvalidTimestamp};
    const auto key = policy_.trustedUpdateKeys.find(manifest.signature.keyId);
    if (key == policy_.trustedUpdateKeys.end()) return {.error = UpdateReleaseError::UnknownSigningKey};
    const auto verified = profile::verifyEd25519(key->second, manifest.signature.signature, manifest.canonicalUnsignedPayload);
    if (verified == profile::SignatureVerification::Invalid) return {.error = UpdateReleaseError::BadSignature};
    if (verified == profile::SignatureVerification::Error) return {.error = UpdateReleaseError::CryptoFailure};
    if (manifest.channel != policy_.expectedChannel) return {.error = UpdateReleaseError::WrongChannel};
    if (manifest.platform != policy_.expectedPlatform) return {.error = UpdateReleaseError::WrongPlatform};
    if (manifest.arch != policy_.expectedArch) return {.error = UpdateReleaseError::WrongArch};
    if (manifest.artifact.upgradeCode != policy_.expectedUpgradeCode) return {.error = UpdateReleaseError::InvalidArtifact};
    if (!validVersion(policy_.installedVersion) || !versionAtLeast(policy_.installedVersion, manifest.minInstalledVersion)) return {.error = UpdateReleaseError::VersionStoreFailure};
    if (manifest.releaseSeq <= policy_.currentAuthorizedFloor && !manifest.rollback.allowed) return {.error = UpdateReleaseError::RollbackNotNewer};
    if (manifest.rollback.allowed && manifest.releaseSeq <= policy_.currentAuthorizedFloor) return {.error = UpdateReleaseError::RollbackNotNewer};
    if (!manifest.rollback.allowed && versionLess(manifest.version, policy_.installedVersion)) {
        return {.error = UpdateReleaseError::RollbackNotNewer};
    }
    const auto issuedSeconds = std::chrono::duration_cast<std::chrono::seconds>(manifest.issuedAt.time_since_epoch()).count();
    const auto expiresSeconds = std::chrono::duration_cast<std::chrono::seconds>(manifest.expiresAt.time_since_epoch()).count();
    if (expiresSeconds <= issuedSeconds || expiresSeconds - issuedSeconds > policy_.maxValidity.count()) return {.error = UpdateReleaseError::InvalidValidityWindow};
    const auto now = clock_.now();
    const auto nowSeconds = std::chrono::duration_cast<std::chrono::seconds>(now.time_since_epoch()).count();
    if (policy_.lastTrustedUnixSeconds != 0U) {
        if (nowSeconds < 0 || static_cast<std::uint64_t>(nowSeconds) < policy_.lastTrustedUnixSeconds) return {.error = UpdateReleaseError::InvalidTimestamp};
    }
    if (issuedSeconds > nowSeconds && static_cast<std::uint64_t>(issuedSeconds - nowSeconds) > static_cast<std::uint64_t>(policy_.maxForwardClockSkew.count())) return {.error = UpdateReleaseError::IssuedInFuture};
    if (now >= manifest.expiresAt) return {.error = UpdateReleaseError::Expired};
    if (!policy_.policyRolloutAllowed) return {.error = UpdateReleaseError::RolloutBlocked};
    const auto bucket = updateReleaseRolloutBucket(manifest.rollout.nameSpace, policy_.rolloutDeviceId);
    if (!bucket || *bucket >= manifest.rollout.pct) return {.error = UpdateReleaseError::RolloutBlocked};
    return {.manifest = std::move(manifest), .error = UpdateReleaseError::None};
}

std::optional<std::uint32_t> updateReleaseRolloutBucket(const std::string_view rolloutNamespace, const std::string_view canonicalDeviceId) noexcept
{
    if (!validRolloutNamespace(rolloutNamespace) || !isCanonicalUpdateUuid(canonicalDeviceId)) return std::nullopt;
    std::string message("devour-update-rollout-v1\0", 25U);
    message.append(rolloutNamespace);
    message.push_back('\0');
    message.append(canonicalDeviceId);
    const auto digest = profile::sha256(message);
    if (!digest) return std::nullopt;
    const std::uint32_t value = (static_cast<std::uint32_t>((*digest)[0]) << 24U) |
        (static_cast<std::uint32_t>((*digest)[1]) << 16U) |
        (static_cast<std::uint32_t>((*digest)[2]) << 8U) |
        static_cast<std::uint32_t>((*digest)[3]);
    return value % 100U;
}

} // namespace devour::client
