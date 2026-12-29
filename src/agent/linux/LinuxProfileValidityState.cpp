#include "agent/linux/LinuxProfileValidityState.h"

#include <algorithm>
#include <limits>
#include <utility>

namespace devour::agent {
namespace {

// Unix time this record has proved by `sample`, from boot time alone. Both the
// first anchor and the last stored observation count; `sample` is not older.
[[nodiscard]] std::uint64_t provedUnixSeconds(const LinuxProfileValidityRecord& record,
    const ProfileValidityClockSample& sample) noexcept
{
    auto proved = record.anchor->wallUnixSeconds +
        (sample.elapsedMilliseconds - record.anchor->elapsedMilliseconds) / 1000U;
    if (record.lastSample && record.lastSample->bootId == sample.bootId &&
        sample.elapsedMilliseconds >= record.lastSample->elapsedMilliseconds)
        proved = std::max(proved, record.effectiveUnixSeconds +
            (sample.elapsedMilliseconds - record.lastSample->elapsedMilliseconds) / 1000U);
    return std::max(proved, record.effectiveUnixSeconds);
}

} // namespace

LinuxProfileValidityState::LinuxProfileValidityState(
    std::shared_ptr<IProfileValidityClock> clock,
    std::shared_ptr<ILinuxProfileValidityStore> store)
    : clock_(clock ? std::move(clock) : std::make_shared<SystemProfileValidityClock>())
    , store_(std::move(store))
{
    if (!store_) {
        return;
    }
    try {
        const auto loaded = store_->load();
        if (!loaded || loaded->size() > MaximumLinuxProfileValidityRecords) {
            healthy_ = false;
            return;
        }
        for (const auto& record : *loaded) {
            ProfileValidityLease lease(clock_);
            if (record.validity) {
                if (!record.anchor) {
                    healthy_ = false;
                    return;
                }
                static_cast<void>(lease.restore(record.validity, *record.anchor));
            }
            if (!entries_.emplace(record.profileId, Entry{record, std::move(lease)}).second) {
                healthy_ = false;
                return;
            }
        }
        static_cast<void>(observe());
    } catch (...) {
        healthy_ = false;
    }
}

bool LinuxProfileValidityState::healthy() const noexcept
{
    return healthy_;
}

bool LinuxProfileValidityState::isCurrent(
    const std::string& profileId, const std::uint64_t version) const noexcept
{
    const auto entry = entries_.find(profileId);
    return entry != entries_.end() && entry->second.record.version == version;
}

LocalAgentSessionError LinuxProfileValidityState::failure(
    const std::string& profileId, const std::uint64_t version) const noexcept
{
    const auto entry = entries_.find(profileId);
    return entry != entries_.end() && entry->second.record.version == version
        ? entry->second.record.failure : LocalAgentSessionError::None;
}

bool LinuxProfileValidityState::invalidate(const std::string& profileId,
    const std::uint64_t version, const LocalAgentSessionError failure) noexcept
{
    if (!healthy_) {
        return false;
    }
    if (failure != LocalAgentSessionError::ClockUntrusted &&
        failure != LocalAgentSessionError::ProfileExpired) {
        return true;
    }
    const auto entry = entries_.find(profileId);
    if (entry == entries_.end() || entry->second.record.version != version ||
        !entry->second.record.validity ||
        entry->second.record.failure == LocalAgentSessionError::ClockUntrusted ||
        entry->second.record.failure == failure) {
        return true;
    }
    entry->second.record.failure = failure;
    return persist();
}

bool LinuxProfileValidityState::persist() noexcept
{
    if (!store_) {
        return true;
    }
    try {
        std::vector<LinuxProfileValidityRecord> records;
        records.reserve(entries_.size());
        for (const auto& [id, entry] : entries_) {
            static_cast<void>(id);
            records.push_back(entry.record);
        }
        healthy_ = store_->save(records);
    } catch (...) {
        healthy_ = false;
    }
    return healthy_;
}

bool LinuxProfileValidityState::observe() noexcept
{
    if (!healthy_) {
        return false;
    }
    bool dirty = false;
    const auto sample = clock_->sample();
    for (auto& [id, entry] : entries_) {
        static_cast<void>(id);
        auto& record = entry.record;
        if (!record.validity || record.failure == LocalAgentSessionError::ClockUntrusted) {
            continue;
        }
        auto error = entry.lease.checkNewConnection();
        if (!sample || !isValidProfileValidityClockSample(*sample) || !record.anchor ||
            sample->bootId != record.anchor->bootId ||
            sample->wallUnixSeconds < record.anchor->wallUnixSeconds ||
            sample->elapsedMilliseconds < record.anchor->elapsedMilliseconds ||
            (record.lastSample &&
             (sample->wallUnixSeconds < record.lastSample->wallUnixSeconds ||
              sample->elapsedMilliseconds < record.lastSample->elapsedMilliseconds))) {
            error = LocalAgentSessionError::ClockUntrusted;
        }
        if (error == LocalAgentSessionError::ClockUntrusted) {
            // Keep elapsed-derived progress even when raw wall time has just
            // rolled back; a newer cached issuance must not erase this floor.
            if (sample && record.anchor && sample->bootId == record.anchor->bootId &&
                sample->elapsedMilliseconds >= record.anchor->elapsedMilliseconds) {
                const auto proved = provedUnixSeconds(record, *sample);
                if (proved <= 4102444800ULL) {
                    record.effectiveUnixSeconds = proved;
                }
            }
            record.failure = error;
            dirty = true;
            continue;
        }
        const auto proved = provedUnixSeconds(record, *sample);
        const auto effective = std::max(sample->wallUnixSeconds, proved);
        if (effective >= record.validity->offlineUsableUntilUnixSeconds &&
            record.failure == LocalAgentSessionError::None) {
            record.failure = LocalAgentSessionError::ProfileExpired;
            dirty = true;
        }
        // Boot time accounts for ordinary time and suspend from the stored pair.
        // Persist forward wall jumps independently, including before the signed
        // expiry, so a subsequent daemon restart cannot forget their floor.
        // Whole wall seconds tick up to one ahead of boot time: not a jump.
        const bool forwardJump = sample->wallUnixSeconds > proved + 1U;
        if (forwardJump || (dirty && effective > record.effectiveUnixSeconds)) {
            record.lastSample = sample;
            record.effectiveUnixSeconds = effective;
            dirty = true;
        }
    }
    return !dirty || persist();
}

LinuxProfileValidityPrepare LinuxProfileValidityState::prepare(
    const StageProfileRequest& request)
{
    if (!observe() || (request.validity && !store_)) {
        return {.error = LocalAgentError::Unavailable};
    }
    const auto digest = stageProfilePayloadDigest(request);
    if (!digest) {
        return {};
    }
    const auto previous = entries_.find(request.profileId);
    const auto currentSample = clock_->sample();
    const auto epoch = request.validity ? request.validity->epoch : 0U;
    if (previous != entries_.end()) {
        const auto& record = previous->second.record;
        if (request.manifestVersion < record.version || epoch < record.epoch ||
            (request.manifestVersion == record.version &&
             (epoch != record.epoch || *digest != record.digest))) {
            return {};
        }
        if (request.manifestVersion == record.version &&
            record.failure != LocalAgentSessionError::None) {
            return {.error = localAgentStageValidityError(record.failure)};
        }
        if (record.failure == LocalAgentSessionError::ClockUntrusted &&
            record.anchor && request.validity &&
            currentSample && currentSample->bootId == record.anchor->bootId &&
            (request.validity->issuedAtUnixSeconds < record.effectiveUnixSeconds ||
             (record.lastSample && request.validity->bootElapsedMilliseconds <
                 record.lastSample->elapsedMilliseconds))) {
            return {.error = LocalAgentError::ClockUntrusted};
        }
    } else if (entries_.size() >= MaximumLinuxProfileValidityRecords) {
        return {.error = LocalAgentError::Unavailable};
    }

    ProfileValidityLease lease(clock_);
    if (previous != entries_.end() &&
        previous->second.record.failure != LocalAgentSessionError::ClockUntrusted) {
        lease = previous->second.lease;
    }
    const auto begun = lease.begin(request.validity);
    if (begun != LocalAgentSessionError::None) {
        if (begun == LocalAgentSessionError::ClockUntrusted && previous != entries_.end() &&
            !invalidate(previous->second.record.profileId, previous->second.record.version, begun)) {
            return {.error = LocalAgentError::Unavailable};
        }
        return {.error = localAgentStageValidityError(begun)};
    }
    LinuxProfileValidityRecord record;
    record.profileId = request.profileId;
    record.version = request.manifestVersion;
    record.epoch = epoch;
    record.digest = *digest;
    record.validity = request.validity;
    if (request.validity) {
        record.anchor = lease.anchor();
        record.lastSample = clock_->sample();
        if (!record.anchor || !record.lastSample ||
            !isValidProfileValidityClockSample(*record.lastSample) ||
            record.lastSample->bootId != record.anchor->bootId ||
            record.lastSample->wallUnixSeconds < record.anchor->wallUnixSeconds ||
            record.lastSample->elapsedMilliseconds < record.anchor->elapsedMilliseconds) {
            if (previous != entries_.end() && !invalidate(previous->second.record.profileId,
                    previous->second.record.version, LocalAgentSessionError::ClockUntrusted)) {
                return {.error = LocalAgentError::Unavailable};
            }
            return {.error = LocalAgentError::ClockUntrusted};
        }
        record.effectiveUnixSeconds = std::max(record.lastSample->wallUnixSeconds,
            record.anchor->wallUnixSeconds +
                (record.lastSample->elapsedMilliseconds - record.anchor->elapsedMilliseconds) / 1000U);
        if (previous != entries_.end() && request.manifestVersion == previous->second.record.version) {
            record.effectiveUnixSeconds = std::max(record.effectiveUnixSeconds,
                provedUnixSeconds(previous->second.record, *record.lastSample));
        }
    }
    entries_.insert_or_assign(request.profileId, Entry{std::move(record), lease});
    if (!persist()) {
        return {.error = LocalAgentError::Unavailable};
    }
    return {.lease = std::move(lease), .error = LocalAgentError::None};
}

} // namespace devour::agent
