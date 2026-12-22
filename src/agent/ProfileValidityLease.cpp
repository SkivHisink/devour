#include "agent/ProfileValidityLease.h"

#include "profile/OpenSslCrypto.h"
#include <openssl/crypto.h>

#if defined(_WIN32)
#include "agent/windows/WindowsProfileValidityBootAnchor.h"
#include "failover/windows/WindowsFailoverSessionTime.h"
#elif defined(__APPLE__)
#include <mach/mach_time.h>
#include <sys/sysctl.h>
#elif defined(__linux__) && !defined(__ANDROID__)
#include <time.h>
#endif

#include <algorithm>
#include <array>
#include <chrono>
#include <fstream>
#include <limits>
#include <stdexcept>
#include <string_view>
#include <utility>

namespace devour::agent {
namespace {

constexpr std::uint64_t MaximumUnixSeconds = 4102444800ULL;

[[nodiscard]] std::optional<bool> proofMatches(const IProfileValidityClock& clock,
    const AgentProfileValidity& validity) noexcept
{
    const auto proof = clock.issuanceProof(validity.bootElapsedMilliseconds);
    if (!proof) return std::nullopt;
    return proof->size() == 64U && validity.bootSessionId.size() == 64U &&
        CRYPTO_memcmp(proof->data(), validity.bootSessionId.data(), 64U) == 0;
}

[[nodiscard]] std::optional<std::uint64_t> wallSeconds() noexcept
{
    const auto value = std::chrono::duration_cast<std::chrono::seconds>(
        std::chrono::system_clock::now().time_since_epoch()).count();
    if (value <= 0 || static_cast<std::uint64_t>(value) > MaximumUnixSeconds) {
        return std::nullopt;
    }
    return static_cast<std::uint64_t>(value);
}

#if defined(__APPLE__) || (defined(__linux__) && !defined(__ANDROID__))
[[nodiscard]] std::optional<std::string> hashBootId(
    const std::string_view domain, const std::string_view identity)
{
    if (identity.size() != 36U || identity[8] != '-' ||
        identity[13] != '-' || identity[18] != '-' || identity[23] != '-') {
        return std::nullopt;
    }
    std::string normalized(identity);
    for (std::size_t index = 0; index < normalized.size(); ++index) {
        if (index == 8U || index == 13U || index == 18U || index == 23U) {
            continue;
        }
        char& character = normalized[index];
        if (character >= 'A' && character <= 'F') {
            character = static_cast<char>(character - 'A' + 'a');
        }
        if (!((character >= '0' && character <= '9') ||
              (character >= 'a' && character <= 'f'))) {
            return std::nullopt;
        }
    }
    const auto digest = profile::sha256(std::string(domain) + normalized);
    if (!digest) {
        return std::nullopt;
    }
    constexpr std::string_view Hex = "0123456789abcdef";
    std::string result;
    result.reserve(64U);
    for (const auto byte : *digest) {
        result.push_back(Hex[byte >> 4U]);
        result.push_back(Hex[byte & 15U]);
    }
    return result;
}
#endif

} // namespace

bool isValidProfileValidityClockSample(
    const ProfileValidityClockSample& sample) noexcept
{
    return sample.wallUnixSeconds > 0U &&
        sample.wallUnixSeconds <= MaximumUnixSeconds &&
        sample.bootId.size() == 64U &&
        std::ranges::all_of(sample.bootId, [](const char character) {
            return (character >= '0' && character <= '9') ||
                (character >= 'a' && character <= 'f');
        });
}

bool isElapsedProfileValidityAdvance(
    const ProfileValidityClockSample& stored,
    const ProfileValidityClockSample& current) noexcept
{
    return current.bootId == stored.bootId &&
        current.elapsedMilliseconds >= stored.elapsedMilliseconds &&
        current.wallUnixSeconds >= stored.wallUnixSeconds &&
        current.wallUnixSeconds - stored.wallUnixSeconds <=
            (current.elapsedMilliseconds - stored.elapsedMilliseconds) / 1000U + 1U;
}

bool isValidProfileValidityAcceptancePolicy(
    const ProfileValidityAcceptancePolicy& policy,
    const AgentProfileValidity& validity) noexcept
{
    return policy.version == 1U && isValidAgentProfileValidity(validity) &&
        isValidProfileBootSessionId(policy.originalBootId) &&
        policy.originalOfflineUsableUntilUnixSeconds == validity.offlineUsableUntilUnixSeconds;
}

std::optional<ProfileValidityClockSample>
SystemProfileValidityClock::sample() const noexcept
{
    try {
        const auto wall = wallSeconds();
        if (!wall) {
            return std::nullopt;
        }
#if defined(_WIN32)
        const auto system = isWindowsCurrentProcessLocalSystem();
        if (!system) {
            return std::nullopt;
        }
        if (*system) {
            // LocalSystem has no real logon timestamp. A protected volatile
            // machine marker survives service restarts, never a full OS boot.
            const auto boot = WindowsProfileValidityBootAnchor{}.readOrCreate();
            if (!boot) {
                return std::nullopt;
            }
            return ProfileValidityClockSample{
                .wallUnixSeconds = *wall,
                .elapsedMilliseconds = static_cast<std::uint64_t>(GetTickCount64()),
                .bootId = *boot,
            };
        }
        const auto platform = failover::WindowsFailoverSessionTimeSource{}.sample();
        if (!platform) {
            return std::nullopt;
        }
        return ProfileValidityClockSample{
            .wallUnixSeconds = *wall,
            .elapsedMilliseconds = platform->monotonicMilliseconds,
            .bootId = platform->sessionAnchorId,
        };
#elif defined(__APPLE__)
        std::array<char, 64U> identity{};
        std::size_t length = identity.size();
        if (sysctlbyname("kern.bootsessionuuid", identity.data(), &length,
                         nullptr, 0) != 0 || length != 37U ||
            identity[36] != '\0') {
            return std::nullopt;
        }
        const auto boot = hashBootId("Devour.ProfileValidity.AppleBoot.v1:",
            std::string_view(identity.data(), 36U));
        mach_timebase_info_data_t timebase{};
        if (!boot || mach_timebase_info(&timebase) != KERN_SUCCESS ||
            timebase.denom == 0U) {
            return std::nullopt;
        }
        const long double milliseconds =
            static_cast<long double>(mach_continuous_time()) *
            static_cast<long double>(timebase.numer) /
            static_cast<long double>(timebase.denom) / 1000000.0L;
        if (milliseconds < 0.0L || milliseconds >= static_cast<long double>(
                (std::numeric_limits<std::uint64_t>::max)())) {
            return std::nullopt;
        }
        return ProfileValidityClockSample{
            .wallUnixSeconds = *wall,
            .elapsedMilliseconds = static_cast<std::uint64_t>(milliseconds),
            .bootId = *boot,
        };
#elif defined(__linux__) && !defined(__ANDROID__)
        std::ifstream source("/proc/sys/kernel/random/boot_id");
        std::array<char, 37U> identity{};
        source.read(identity.data(), static_cast<std::streamsize>(identity.size()));
        if (source.gcount() != static_cast<std::streamsize>(identity.size()) ||
            identity[36] != '\n') {
            return std::nullopt;
        }
        const auto boot = hashBootId("Devour.ProfileValidity.LinuxBoot.v1:",
            std::string_view(identity.data(), 36U));
        struct timespec elapsed {};
        if (!boot || clock_gettime(CLOCK_BOOTTIME, &elapsed) != 0 ||
            elapsed.tv_sec < 0 || elapsed.tv_nsec < 0 ||
            elapsed.tv_nsec >= 1000000000L ||
            static_cast<std::uint64_t>(elapsed.tv_sec) >
                (std::numeric_limits<std::uint64_t>::max)() / 1000U) {
            return std::nullopt;
        }
        return ProfileValidityClockSample{
            .wallUnixSeconds = *wall,
            .elapsedMilliseconds =
                static_cast<std::uint64_t>(elapsed.tv_sec) * 1000U +
                static_cast<std::uint64_t>(elapsed.tv_nsec) / 1000000U,
            .bootId = *boot,
        };
#else
        // Android composes SessionTimeProfileValidityClock with its JNI
        // boot-count source. A missing platform source must fail closed.
        return std::nullopt;
#endif
    } catch (...) {
        return std::nullopt;
    }
}

SessionTimeProfileValidityClock::SessionTimeProfileValidityClock(
    std::shared_ptr<failover::IFailoverSessionTimeSource> source)
    : source_(std::move(source))
{
    if (!source_) {
        throw std::invalid_argument("profile validity clock source required");
    }
}

std::optional<ProfileValidityClockSample>
SessionTimeProfileValidityClock::sample() const noexcept
{
    try {
        const auto wall = wallSeconds();
        const auto platform = source_->sample();
        if (!wall || !platform) {
            return std::nullopt;
        }
        ProfileValidityClockSample result{
            .wallUnixSeconds = *wall,
            .elapsedMilliseconds = platform->monotonicMilliseconds,
            .bootId = platform->sessionAnchorId,
        };
        return isValidProfileValidityClockSample(result)
            ? std::optional<ProfileValidityClockSample>(std::move(result))
            : std::nullopt;
    } catch (...) {
        return std::nullopt;
    }
}

ProfileValidityLease::ProfileValidityLease(
    std::shared_ptr<IProfileValidityClock> clock)
    : clock_(clock ? std::move(clock) :
        std::make_shared<SystemProfileValidityClock>())
{
}

LocalAgentSessionError ProfileValidityLease::begin(
    const std::optional<AgentProfileValidity>& validity) noexcept try
{
    if (!validity) {
        return validity_ ? LocalAgentSessionError::ClockUntrusted :
            LocalAgentSessionError::None;
    }
    if (!isValidAgentProfileValidity(*validity)) {
        return LocalAgentSessionError::ProfileExpired;
    }
    if (validity_ == validity && anchor_) {
        return checkNewConnection();
    }
    // A new signed version does not erase evidence of a clock rollback.
    if (anchor_) {
        std::uint64_t observed = 0U;
        const auto result = observe(observed);
        if (result != LocalAgentSessionError::None) {
            return result;
        }
    }
    const auto sample = clock_->sample();
    if (clockUntrusted_) return LocalAgentSessionError::ClockUntrusted;
    if (!sample) return LocalAgentSessionError::JournalFailure;
    if (!isValidProfileValidityClockSample(*sample) ||
        validity->bootElapsedMilliseconds > sample->elapsedMilliseconds) {
        clockUntrusted_ = true;
        return LocalAgentSessionError::ClockUntrusted;
    }
    const auto proof = proofMatches(*clock_, *validity);
    if (!proof) return LocalAgentSessionError::JournalFailure;
    if (!*proof) { clockUntrusted_ = true; return LocalAgentSessionError::ClockUntrusted; }
    const auto signedAge =
        (sample->elapsedMilliseconds - validity->bootElapsedMilliseconds) / 1000U;
    if (signedAge > MaximumUnixSeconds - validity->issuedAtUnixSeconds) {
        clockUntrusted_ = true;
        return LocalAgentSessionError::ClockUntrusted;
    }
    validity_ = validity;
    acceptancePolicy_.reset();
    acceptedProofVerified_ = false;
    anchor_ = sample;
    lastSample_ = sample;
    lastEffectiveUnixSeconds_ = std::max({lastEffectiveUnixSeconds_, sample->wallUnixSeconds,
        validity->issuedAtUnixSeconds + signedAge});
    // Carry elapsed-derived time forward across renewal even when wall time
    // has stalled. Otherwise a renewal could restart elapsed aging behind
    // the already observed time and extend the replacement's lifetime.
    anchor_->wallUnixSeconds = lastEffectiveUnixSeconds_;
    return checkNewConnection();
}
catch (...) {
    return LocalAgentSessionError::JournalFailure;
}

LocalAgentSessionError ProfileValidityLease::restore(
    const std::optional<AgentProfileValidity>& validity,
    const ProfileValidityClockSample& anchor,
    const std::optional<ProfileValidityAcceptancePolicy>& acceptancePolicy) noexcept try
{
    if (!validity || !isValidAgentProfileValidity(*validity) ||
        !isValidProfileValidityClockSample(anchor) ||
        anchor.wallUnixSeconds < validity->notBeforeUnixSeconds ||
        anchor.wallUnixSeconds >= (acceptancePolicy ?
            std::min(validity->continueExistingUntilUnixSeconds, validity->notAfterUnixSeconds) :
            validity->offlineUsableUntilUnixSeconds) ||
        (acceptancePolicy && !isValidProfileValidityAcceptancePolicy(*acceptancePolicy, *validity))) {
        clockUntrusted_ = true;
        return LocalAgentSessionError::ClockUntrusted;
    }
    if (validity_ == validity && anchor_ == anchor && acceptancePolicy_ == acceptancePolicy &&
        (!acceptancePolicy_ || acceptedProofVerified_)) {
        return checkNewConnection();
    }
    if (anchor_ && (!acceptancePolicy_ || acceptedProofVerified_)) {
        std::uint64_t observed = 0U;
        const auto result = observe(observed);
        if (result != LocalAgentSessionError::None) {
            return result;
        }
    }
    validity_ = validity;
    acceptancePolicy_ = acceptancePolicy;
    acceptedProofVerified_ = false;
    anchor_ = anchor;
    lastSample_ = anchor;
    lastEffectiveUnixSeconds_ = std::max(lastEffectiveUnixSeconds_, anchor.wallUnixSeconds);
    if (acceptancePolicy_) {
        const auto originalProof = clock_->verifyAcceptedIssuance(acceptancePolicy_->originalBootId,
            validity_->bootElapsedMilliseconds, validity_->bootSessionId);
        if (!originalProof) return LocalAgentSessionError::JournalFailure;
        if (!*originalProof) {
            clockUntrusted_ = true;
            return LocalAgentSessionError::ClockUntrusted;
        }
        acceptedProofVerified_ = true;
        const auto sample = clock_->sample();
        if (!sample) return LocalAgentSessionError::JournalFailure;
        if (!isValidProfileValidityClockSample(*sample) ||
            (sample->bootId == anchor.bootId && sample->elapsedMilliseconds < anchor.elapsedMilliseconds)) {
            clockUntrusted_ = true;
            return LocalAgentSessionError::ClockUntrusted;
        }
        if (sample->bootId != anchor.bootId) {
            // The accepted document retains its original signed proof/bounds.
            // Count time proved by the new boot clock even if the RTC lags
            // the protected effective time. A forward RTC can only age it more.
            const auto bootSeconds = sample->elapsedMilliseconds / 1000U;
            if (bootSeconds > MaximumUnixSeconds - lastEffectiveUnixSeconds_) {
                clockUntrusted_ = true;
                return LocalAgentSessionError::ClockUntrusted;
            }
            anchor_ = sample;
            anchor_->wallUnixSeconds = std::max(lastEffectiveUnixSeconds_ + bootSeconds, sample->wallUnixSeconds);
            lastSample_ = sample;
            lastEffectiveUnixSeconds_ = anchor_->wallUnixSeconds;
        } else {
            // Elapsed time continues to age the lease against the protected
            // floor even when the local wall clock was corrected backwards.
            lastSample_ = sample;
        }
    }
    return checkNewConnection();
}
catch (...) {
    return LocalAgentSessionError::JournalFailure;
}

LocalAgentSessionError ProfileValidityLease::observe(
    std::uint64_t& effectiveUnixSeconds) noexcept try
{
    if (clockUntrusted_ || !anchor_ || !lastSample_) {
        return LocalAgentSessionError::ClockUntrusted;
    }
    if (acceptancePolicy_ && !acceptedProofVerified_) return LocalAgentSessionError::JournalFailure;
    const auto sample = clock_->sample();
    if (!sample) return LocalAgentSessionError::JournalFailure;
    if (!isValidProfileValidityClockSample(*sample) ||
        sample->bootId != anchor_->bootId ||
        (validity_ && !acceptancePolicy_ && sample->elapsedMilliseconds < validity_->bootElapsedMilliseconds) ||
        sample->elapsedMilliseconds < lastSample_->elapsedMilliseconds) {
        clockUntrusted_ = true;
        return LocalAgentSessionError::ClockUntrusted;
    }
    const auto proof = validity_ && !acceptancePolicy_ ? proofMatches(*clock_, *validity_) : std::optional<bool>{true};
    if (!proof) return LocalAgentSessionError::JournalFailure;
    if (!*proof) { clockUntrusted_ = true; return LocalAgentSessionError::ClockUntrusted; }
    const auto elapsedSeconds =
        (sample->elapsedMilliseconds - anchor_->elapsedMilliseconds) / 1000U;
    if (elapsedSeconds > MaximumUnixSeconds - anchor_->wallUnixSeconds) {
        clockUntrusted_ = true;
        return LocalAgentSessionError::ClockUntrusted;
    }
    const auto elapsedEffective = anchor_->wallUnixSeconds + elapsedSeconds;
    effectiveUnixSeconds = std::max({sample->wallUnixSeconds, elapsedEffective, lastEffectiveUnixSeconds_});
    if (acceptancePolicy_ && sample->wallUnixSeconds > elapsedEffective &&
        sample->wallUnixSeconds >= lastEffectiveUnixSeconds_) {
        // A later correction must still consume monotonic time from this
        // newer floor. The durable checkpoint preserves this same bound.
        anchor_ = sample;
    }
    if (validity_ && !acceptancePolicy_) {
        const auto signedAge =
            (sample->elapsedMilliseconds - validity_->bootElapsedMilliseconds) / 1000U;
        if (signedAge > MaximumUnixSeconds - validity_->issuedAtUnixSeconds) {
            clockUntrusted_ = true;
            return LocalAgentSessionError::ClockUntrusted;
        }
        effectiveUnixSeconds = std::max(effectiveUnixSeconds,
            validity_->issuedAtUnixSeconds + signedAge);
    }
    lastSample_ = sample;
    lastEffectiveUnixSeconds_ = effectiveUnixSeconds;
    return LocalAgentSessionError::None;
}
catch (...) {
    return LocalAgentSessionError::JournalFailure;
}

LocalAgentSessionError ProfileValidityLease::revalidateClockFailure(
    const std::optional<AgentProfileValidity>& validity,
    const ProfileValidityClockSample& anchor) noexcept
{
    try {
        if (acceptancePolicy_) return LocalAgentSessionError::ClockUntrusted;
        const auto sample = clock_->sample();
        if (!sample) return LocalAgentSessionError::JournalFailure;
        if (lastSample_ && sample->bootId == lastSample_->bootId &&
            sample->elapsedMilliseconds < lastSample_->elapsedMilliseconds)
            return LocalAgentSessionError::ClockUntrusted;
        ProfileValidityLease fresh(clock_);
        fresh.lastEffectiveUnixSeconds_ = lastEffectiveUnixSeconds_;
        const auto restored = fresh.restore(validity, anchor);
        if (restored == LocalAgentSessionError::None) *this = std::move(fresh);
        return restored;
    } catch (...) { return LocalAgentSessionError::JournalFailure; }
}

LocalAgentSessionError ProfileValidityLease::check(const bool newConnection) noexcept
{
    if (!validity_) {
        return clockUntrusted_ ? LocalAgentSessionError::ClockUntrusted :
            LocalAgentSessionError::None;
    }
    std::uint64_t effective = 0U;
    const auto result = observe(effective);
    if (result != LocalAgentSessionError::None) {
        return result;
    }
    if (effective < validity_->notBeforeUnixSeconds) {
        return LocalAgentSessionError::ProfileNotYetValid;
    }
    const auto deadline = newConnection ? validity_->offlineUsableUntilUnixSeconds :
        std::min(validity_->continueExistingUntilUnixSeconds, validity_->notAfterUnixSeconds);
    return effective >= deadline ? LocalAgentSessionError::ProfileExpired :
        LocalAgentSessionError::None;
}

LocalAgentSessionError ProfileValidityLease::checkNewConnection() noexcept
{
    return check(true);
}

LocalAgentSessionError ProfileValidityLease::checkContinuation() noexcept
{
    return check(false);
}

const std::optional<ProfileValidityClockSample>&
ProfileValidityLease::anchor() const noexcept
{
    return anchor_;
}

std::optional<ProfileValidityClockSample>
ProfileValidityLease::checkpoint() const noexcept try
{
    if (!validity_ || !lastSample_ || clockUntrusted_) {
        return std::nullopt;
    }
    auto result = *lastSample_;
    result.wallUnixSeconds = lastEffectiveUnixSeconds_;
    return result;
}
catch (...) {
    return std::nullopt;
}

std::optional<std::uint64_t>
ProfileValidityLease::continuationDeadlineElapsedMilliseconds() const noexcept
{
    if (!validity_ || !anchor_ || clockUntrusted_) {
        return std::nullopt;
    }
    const auto deadline = std::min(validity_->continueExistingUntilUnixSeconds,
        validity_->notAfterUnixSeconds);
    if (deadline <= anchor_->wallUnixSeconds ||
        deadline - anchor_->wallUnixSeconds >
            ((std::numeric_limits<std::uint64_t>::max)() -
                anchor_->elapsedMilliseconds) / 1000U) {
        return std::nullopt;
    }
    return anchor_->elapsedMilliseconds + (deadline - anchor_->wallUnixSeconds) * 1000U;
}

void ProfileValidityLease::clear() noexcept
{
    validity_.reset();
    anchor_.reset();
    lastSample_.reset();
    acceptancePolicy_.reset();
    acceptedProofVerified_ = false;
    lastEffectiveUnixSeconds_ = 0U;
    clockUntrusted_ = false;
}

} // namespace devour::agent
