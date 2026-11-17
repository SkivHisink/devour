#include "agent/ProfileValidityProof.h"

#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/hmac.h>

#include <algorithm>
#include <array>
#include <stdexcept>
#include <utility>
#include <vector>

namespace devour::agent {
namespace {

constexpr std::string_view IssuanceDomain = "Devour.ProfileValidity.Issuance.v1";
constexpr std::string_view Hex = "0123456789abcdef";

std::optional<std::string> calculateIssuanceProof(const profile::SecretBytes& key,
    const std::string_view bootId, const std::uint64_t elapsedMilliseconds)
{
    if (key.size() != AgentEncryptionKeyBytes || !isValidProfileBootSessionId(bootId)) return std::nullopt;
    std::array<std::uint8_t, IssuanceDomain.size() + 64U + 8U> input{};
    auto cursor = std::copy(IssuanceDomain.begin(), IssuanceDomain.end(), input.begin());
    cursor = std::copy(bootId.begin(), bootId.end(), cursor);
    for (std::size_t index = 0U; index < 8U; ++index)
        *cursor++ = static_cast<std::uint8_t>(elapsedMilliseconds >> ((7U - index) * 8U));
    std::array<std::uint8_t, 32U> digest{};
    unsigned int size = 0U;
    if (HMAC(EVP_sha256(), key.bytes().data(), static_cast<int>(key.size()), input.data(), input.size(),
        digest.data(), &size) == nullptr || size != digest.size()) {
        profile::secureWipe(digest);
        return std::nullopt;
    }
    std::string proof(64U, '0');
    for (std::size_t index = 0U; index < digest.size(); ++index) {
        proof[index * 2U] = Hex[digest[index] >> 4U];
        proof[index * 2U + 1U] = Hex[digest[index] & 15U];
    }
    profile::secureWipe(digest);
    return proof;
}

} // namespace

AuthenticatedProfileValidityClock::AuthenticatedProfileValidityClock(
    std::shared_ptr<IProfileValidityClock> source,
    const AgentEncryptionIdentityMaterial& identity)
    : source_(std::move(source))
{
    if (!source_ || !isValidAgentEncryptionIdentityMaterial(identity)) {
        throw std::invalid_argument("authenticated profile clock requires valid identity and source");
    }
    key_ = profile::SecretBytes(std::vector<std::uint8_t>(
        identity.privateKey.bytes().begin(), identity.privateKey.bytes().end()));
}

std::optional<ProfileValidityClockSample>
AuthenticatedProfileValidityClock::sample() const noexcept
{
    try {
        std::lock_guard lock(mutex_);
        lastSample_.reset();
        auto observed = source_->sample();
        if (!observed || !isValidProfileValidityClockSample(*observed)) {
            lastSample_.reset();
            return std::nullopt;
        }
        lastSample_ = observed;
        return observed;
    } catch (...) {
        // The caller sees no time evidence. A lease must never continue on
        // cached evidence after an unsuccessful sample.
        return std::nullopt;
    }
}

std::optional<std::string>
AuthenticatedProfileValidityClock::issuanceProof(
    const std::uint64_t elapsedMilliseconds) const noexcept
{
    try {
        std::lock_guard lock(mutex_);
        if (!lastSample_ || elapsedMilliseconds > lastSample_->elapsedMilliseconds ||
            key_.size() != AgentEncryptionKeyBytes) {
            return std::nullopt;
        }
        return calculateIssuanceProof(key_, lastSample_->bootId, elapsedMilliseconds);
    } catch (...) {
        return std::nullopt;
    }
}

std::optional<bool> AuthenticatedProfileValidityClock::verifyAcceptedIssuance(
    const std::string_view originalBootId, const std::uint64_t elapsedMilliseconds,
    const std::string_view proof) const noexcept
{
    try {
        std::lock_guard lock(mutex_);
        if (!isValidProfileBootSessionId(proof)) return false;
        const auto expected = calculateIssuanceProof(key_, originalBootId, elapsedMilliseconds);
        if (!expected) return std::nullopt;
        return profileValidityProofEquals(*expected, proof);
    } catch (...) { return std::nullopt; }
}

std::optional<ProfileValidityCapabilities>
sampleProfileValidityCapabilities(const IProfileValidityClock& clock) noexcept
{
    try {
        const auto observed = clock.sample();
        if (!observed || !isValidProfileValidityClockSample(*observed)) {
            return std::nullopt;
        }
        auto proof = clock.issuanceProof(observed->elapsedMilliseconds);
        if (!proof || !isValidProfileBootSessionId(*proof)) {
            return std::nullopt;
        }
        return ProfileValidityCapabilities{
            .profileBootId = std::move(*proof),
            .profileBootElapsedMilliseconds = observed->elapsedMilliseconds,
        };
    } catch (...) {
        return std::nullopt;
    }
}

bool profileValidityProofEquals(
    const std::string_view expected, const std::string_view actual) noexcept
{
    return isValidProfileBootSessionId(expected) && isValidProfileBootSessionId(actual) &&
        CRYPTO_memcmp(expected.data(), actual.data(), expected.size()) == 0;
}

std::optional<ProfileValidityCapabilities>
sampleProfileValidityCapabilities(
    const std::shared_ptr<IProfileValidityClock>& clock) noexcept
{
    return clock ? sampleProfileValidityCapabilities(*clock) : std::nullopt;
}

} // namespace devour::agent
