#include "agent/linux/LinuxProfileValidityStore.h"

#include <algorithm>
#include <array>
#include <span>
#include <stdexcept>
#include <utility>

namespace devour::agent {
namespace {

constexpr std::array<std::uint8_t, 8U> PlaintextMagic{
    'R', 'B', 'V', 'P', '0', '0', '0', '1'};
constexpr std::uint64_t MaximumUnixSeconds = 4102444800ULL;
constexpr std::size_t ProfileIdBytes = 36U;
constexpr std::size_t BootIdBytes = 64U;
constexpr std::size_t MaximumRecordBytes =
    ProfileIdBytes + 16U + 32U + 1U + 56U + BootIdBytes + 8U + 2U * 80U + 8U + 1U;
constexpr std::size_t MaximumPlaintextBytes = PlaintextMagic.size() + 1U +
    MaximumLinuxProfileValidityRecords * MaximumRecordBytes;
static_assert(MaximumPlaintextBytes < MaximumLinuxJournalPlaintextBytes);

[[nodiscard]] bool canonicalProfileId(const std::string_view value) noexcept
{
    if (value.size() != ProfileIdBytes) {
        return false;
    }
    for (std::size_t index = 0U; index < value.size(); ++index) {
        if (index == 8U || index == 13U || index == 18U || index == 23U) {
            if (value[index] != '-') {
                return false;
            }
        } else if (!((value[index] >= '0' && value[index] <= '9') ||
                       (value[index] >= 'a' && value[index] <= 'f'))) {
            return false;
        }
    }
    return true;
}

[[nodiscard]] std::optional<std::uint8_t> failureCode(
    const LocalAgentSessionError error) noexcept
{
    switch (error) {
    case LocalAgentSessionError::None:
        return std::uint8_t{0U};
    case LocalAgentSessionError::ProfileExpired:
        return std::uint8_t{1U};
    case LocalAgentSessionError::ClockUntrusted:
        return std::uint8_t{2U};
    case LocalAgentSessionError::ProfileNotYetValid:
        return std::uint8_t{3U};
    default:
        return std::nullopt;
    }
}

[[nodiscard]] bool validRecord(const LinuxProfileValidityRecord& record) noexcept
{
    if (!canonicalProfileId(record.profileId) || record.version == 0U ||
        !failureCode(record.failure) ||
        record.effectiveUnixSeconds > MaximumUnixSeconds) {
        return false;
    }
    if (!record.validity) {
        return record.epoch == 0U && !record.anchor && !record.lastSample &&
            record.effectiveUnixSeconds == 0U;
    }
    if (!isValidAgentProfileValidity(*record.validity) ||
        record.epoch != record.validity->epoch || !record.anchor ||
        !isValidProfileValidityClockSample(*record.anchor) ||
        record.anchor->elapsedMilliseconds < record.validity->bootElapsedMilliseconds ||
        record.effectiveUnixSeconds < record.anchor->wallUnixSeconds) {
        return false;
    }
    if (!record.lastSample) {
        return true;
    }
    if (!isValidProfileValidityClockSample(*record.lastSample) ||
        record.lastSample->bootId != record.anchor->bootId ||
        record.lastSample->elapsedMilliseconds < record.anchor->elapsedMilliseconds ||
        record.lastSample->wallUnixSeconds < record.anchor->wallUnixSeconds ||
        record.effectiveUnixSeconds < record.lastSample->wallUnixSeconds) {
        return false;
    }
    const auto elapsedSeconds =
        (record.lastSample->elapsedMilliseconds - record.anchor->elapsedMilliseconds) /
        1000U;
    return elapsedSeconds <= MaximumUnixSeconds - record.anchor->wallUnixSeconds &&
        record.effectiveUnixSeconds >= record.anchor->wallUnixSeconds + elapsedSeconds;
}

void appendU64(std::vector<std::uint8_t>& output, const std::uint64_t value)
{
    for (int shift = 56; shift >= 0; shift -= 8) {
        output.push_back(static_cast<std::uint8_t>(
            value >> static_cast<unsigned int>(shift)));
    }
}

void appendSample(
    std::vector<std::uint8_t>& output,
    const ProfileValidityClockSample& sample)
{
    appendU64(output, sample.wallUnixSeconds);
    appendU64(output, sample.elapsedMilliseconds);
    output.insert(output.end(), sample.bootId.begin(), sample.bootId.end());
}

[[nodiscard]] std::optional<profile::SecretBytes> encodeRecords(
    const std::vector<LinuxProfileValidityRecord>& records)
{
    if (records.size() > MaximumLinuxProfileValidityRecords) {
        return std::nullopt;
    }
    // Validate everything before producing any plaintext or attempting a write.
    for (std::size_t index = 0U; index < records.size(); ++index) {
        if (!validRecord(records[index])) {
            return std::nullopt;
        }
        for (std::size_t previous = 0U; previous < index; ++previous) {
            if (records[previous].profileId == records[index].profileId) {
                return std::nullopt;
            }
        }
    }
    std::vector<std::uint8_t> output;
    output.reserve(PlaintextMagic.size() + 1U + records.size() * MaximumRecordBytes);
    output.insert(output.end(), PlaintextMagic.begin(), PlaintextMagic.end());
    output.push_back(static_cast<std::uint8_t>(records.size()));
    for (const auto& record : records) {
        output.insert(output.end(), record.profileId.begin(), record.profileId.end());
        appendU64(output, record.version);
        appendU64(output, record.epoch);
        output.insert(output.end(), record.digest.begin(), record.digest.end());
        const std::uint8_t flags = static_cast<std::uint8_t>(
            (record.validity ? 1U : 0U) | (record.anchor ? 2U : 0U) |
            (record.lastSample ? 4U : 0U));
        output.push_back(flags);
        if (record.validity) {
            const auto& validity = *record.validity;
            appendU64(output, validity.issuedAtUnixSeconds);
            appendU64(output, validity.refreshAfterUnixSeconds);
            appendU64(output, validity.notBeforeUnixSeconds);
            appendU64(output, validity.offlineUsableUntilUnixSeconds);
            appendU64(output, validity.continueExistingUntilUnixSeconds);
            appendU64(output, validity.notAfterUnixSeconds);
            appendU64(output, validity.epoch);
            output.insert(output.end(), validity.bootSessionId.begin(), validity.bootSessionId.end());
            appendU64(output, validity.bootElapsedMilliseconds);
        }
        if (record.anchor) {
            appendSample(output, *record.anchor);
        }
        if (record.lastSample) {
            appendSample(output, *record.lastSample);
        }
        appendU64(output, record.effectiveUnixSeconds);
        output.push_back(*failureCode(record.failure));
    }
    return profile::SecretBytes(std::move(output));
}

class Reader final {
public:
    explicit Reader(const std::span<const std::uint8_t> input) : input_(input) {}

    [[nodiscard]] bool readU8(std::uint8_t& value)
    {
        if (remaining() < 1U) {
            return false;
        }
        value = input_[offset_++];
        return true;
    }

    [[nodiscard]] bool readU64(std::uint64_t& value)
    {
        if (remaining() < 8U) {
            return false;
        }
        value = 0U;
        for (std::size_t index = 0U; index < 8U; ++index) {
            value = (value << 8U) | input_[offset_++];
        }
        return true;
    }

    [[nodiscard]] bool readString(std::string& value, const std::size_t size)
    {
        if (remaining() < size) {
            return false;
        }
        value.assign(reinterpret_cast<const char*>(input_.data() + offset_), size);
        offset_ += size;
        return true;
    }

    [[nodiscard]] bool readDigest(LocalAgentPayloadDigest& value)
    {
        if (remaining() < value.size()) {
            return false;
        }
        std::copy_n(input_.begin() + static_cast<std::ptrdiff_t>(offset_),
            value.size(), value.begin());
        offset_ += value.size();
        return true;
    }

    [[nodiscard]] bool readSample(ProfileValidityClockSample& value)
    {
        return readU64(value.wallUnixSeconds) &&
            readU64(value.elapsedMilliseconds) && readString(value.bootId, BootIdBytes);
    }

    [[nodiscard]] bool atEnd() const noexcept { return remaining() == 0U; }

private:
    [[nodiscard]] std::size_t remaining() const noexcept
    {
        return input_.size() - offset_;
    }
    std::span<const std::uint8_t> input_;
    std::size_t offset_{0U};
};

[[nodiscard]] std::optional<std::vector<LinuxProfileValidityRecord>> decodeRecords(
    const profile::SecretBytes& plaintext)
{
    if (plaintext.size() < PlaintextMagic.size() + 1U ||
        plaintext.size() > MaximumPlaintextBytes ||
        !std::ranges::equal(PlaintextMagic, plaintext.bytes().first(PlaintextMagic.size()))) {
        return std::nullopt;
    }
    Reader reader(plaintext.bytes().subspan(PlaintextMagic.size()));
    std::uint8_t count = 0U;
    if (!reader.readU8(count) || count > MaximumLinuxProfileValidityRecords) {
        return std::nullopt;
    }
    std::vector<LinuxProfileValidityRecord> records;
    records.reserve(count);
    for (std::uint8_t index = 0U; index < count; ++index) {
        LinuxProfileValidityRecord record;
        std::uint8_t flags = 0U;
        std::uint8_t failure = 0U;
        if (!reader.readString(record.profileId, ProfileIdBytes) ||
            !reader.readU64(record.version) || !reader.readU64(record.epoch) ||
            !reader.readDigest(record.digest) || !reader.readU8(flags) ||
            (flags != 0U && flags != 3U && flags != 7U)) {
            return std::nullopt;
        }
        if ((flags & 1U) != 0U) {
            auto& validity = record.validity.emplace();
            if (!reader.readU64(validity.issuedAtUnixSeconds) ||
                !reader.readU64(validity.refreshAfterUnixSeconds) ||
                !reader.readU64(validity.notBeforeUnixSeconds) ||
                !reader.readU64(validity.offlineUsableUntilUnixSeconds) ||
                !reader.readU64(validity.continueExistingUntilUnixSeconds) ||
                !reader.readU64(validity.notAfterUnixSeconds) ||
                !reader.readU64(validity.epoch) ||
                !reader.readString(validity.bootSessionId, BootIdBytes) ||
                !reader.readU64(validity.bootElapsedMilliseconds)) {
                return std::nullopt;
            }
        }
        if ((flags & 2U) != 0U && !reader.readSample(record.anchor.emplace())) {
            return std::nullopt;
        }
        if ((flags & 4U) != 0U && !reader.readSample(record.lastSample.emplace())) {
            return std::nullopt;
        }
        if (!reader.readU64(record.effectiveUnixSeconds) ||
            !reader.readU8(failure) || failure > 3U) {
            return std::nullopt;
        }
        constexpr std::array<LocalAgentSessionError, 4U> Failures{
            LocalAgentSessionError::None, LocalAgentSessionError::ProfileExpired,
            LocalAgentSessionError::ClockUntrusted, LocalAgentSessionError::ProfileNotYetValid};
        record.failure = Failures[failure];
        if (!validRecord(record) || std::ranges::any_of(records, [&](const auto& previous) {
                return previous.profileId == record.profileId;
            })) {
            return std::nullopt;
        }
        records.push_back(std::move(record));
    }
    return reader.atEnd() ? std::optional(std::move(records)) : std::nullopt;
}

} // namespace

LinuxSealedProfileValidityStore::LinuxSealedProfileValidityStore(
    std::shared_ptr<ILinuxSealedRecordStore> store, profile::SecretBytes key)
    : store_(std::move(store)), key_(std::move(key))
{
    if (!store_ || key_.size() != LinuxJournalKeyBytes) {
        throw std::invalid_argument("invalid sealed Linux profile validity store");
    }
}

std::optional<std::vector<LinuxProfileValidityRecord>>
LinuxSealedProfileValidityStore::load()
{
    try {
        std::scoped_lock lock(mutex_);
        auto loaded = store_->load(std::string(LinuxProfileValidityRecordName));
        if (loaded.error == LinuxSealedRecordStoreError::NotFound && loaded.record.empty()) {
            return std::vector<LinuxProfileValidityRecord>{};
        }
        if (!loaded.loaded()) {
            return std::nullopt;
        }
        auto opened = openLinuxJournalRecord(key_, LinuxProfileValidityRecordBinding, loaded.record);
        return opened.opened() ? decodeRecords(*opened.plaintext) : std::nullopt;
    } catch (...) {
        return std::nullopt;
    }
}

bool LinuxSealedProfileValidityStore::save(
    const std::vector<LinuxProfileValidityRecord>& records)
{
    try {
        std::scoped_lock lock(mutex_);
        auto plaintext = encodeRecords(records);
        if (!plaintext) {
            return false;
        }
        auto sealed = sealLinuxJournalRecord(key_, LinuxProfileValidityRecordBinding, *plaintext);
        return sealed.sealed() && store_->save(std::string(LinuxProfileValidityRecordName),
            sealed.record) == LinuxSealedRecordStoreError::None;
    } catch (...) {
        return false;
    }
}

} // namespace devour::agent
