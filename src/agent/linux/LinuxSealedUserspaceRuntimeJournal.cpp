#include "agent/linux/LinuxSealedUserspaceRuntimeJournal.h"
#include "agent/linux/LinuxConnectProtection.h"

#include "agent/linux/LinuxEncryptedJournal.h"

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <stdexcept>
#include <string_view>
#include <utility>
#include <vector>

namespace devour::agent {
namespace {

constexpr std::array<std::uint8_t, 8U> PlaintextMagic{
    'R', 'B', 'U', 'T', '0', '0', '0', '2',
};
constexpr std::string_view RecordNamePrefix = "userspace-runtime-v2-";
constexpr std::string_view RecordBindingPrefix =
    "devour-linux-userspace-runtime-v2-";

void appendU16(std::vector<std::uint8_t>& output, const std::uint16_t value)
{
    output.push_back(static_cast<std::uint8_t>(value >> 8U));
    output.push_back(static_cast<std::uint8_t>(value & 0xffU));
}

[[nodiscard]] bool appendString(
    std::vector<std::uint8_t>& output,
    const std::string& value)
{
    if (value.size() > 255U) {
        return false;
    }
    output.push_back(static_cast<std::uint8_t>(value.size()));
    output.insert(output.end(), value.begin(), value.end());
    return true;
}

[[nodiscard]] std::optional<profile::SecretBytes> encodeRecord(
    const LinuxUserspaceRuntimeJournalRecord& record)
{
    if (!isValidLinuxUserspaceRuntimeJournalRecord(record)) {
        return std::nullopt;
    }
    std::vector<std::uint8_t> output;
    output.reserve(128U);
    output.insert(output.end(), PlaintextMagic.begin(), PlaintextMagic.end());
    if (!appendString(output, record.candidateId) ||
        !appendString(output, record.plan.guardId) ||
        !appendString(output, record.plan.interfaceName)) {
        return std::nullopt;
    }
    output.push_back(static_cast<std::uint8_t>(record.phase) |
        (record.plan.killSwitchRequested ? 0U : LinuxRuntimeJournalNoKillSwitch));
    output.push_back(static_cast<std::uint8_t>(record.plan.endpoint.address.family));
    output.insert(
        output.end(), record.plan.endpoint.address.bytes.begin(),
        record.plan.endpoint.address.bytes.end());
    appendU16(output, record.plan.endpoint.port);
    output.push_back(static_cast<std::uint8_t>(record.plan.transport));
    appendU16(output, record.plan.mtu);
    // Optional trailer: plans without a direct permit keep the exact older
    // record, so recovery of sessions without device rules is unchanged.
    if (record.plan.directMark != 0U) {
        appendU16(output, static_cast<std::uint16_t>(record.plan.directMark >> 16U));
        appendU16(output, static_cast<std::uint16_t>(record.plan.directMark & 0xffffU));
    }
    if (output.size() > MaximumLinuxJournalPlaintextBytes) {
        return std::nullopt;
    }
    return profile::SecretBytes(std::move(output));
}

class Reader final {
public:
    explicit Reader(const std::span<const std::uint8_t> input)
        : input_(input)
    {
    }

    [[nodiscard]] bool readU8(std::uint8_t& value) noexcept
    {
        if (remaining() < 1U) {
            return false;
        }
        value = input_[offset_++];
        return true;
    }

    [[nodiscard]] bool readU16(std::uint16_t& value) noexcept
    {
        if (remaining() < 2U) {
            return false;
        }
        value = static_cast<std::uint16_t>(
            (static_cast<std::uint16_t>(input_[offset_]) << 8U) |
            input_[offset_ + 1U]);
        offset_ += 2U;
        return true;
    }

    [[nodiscard]] bool readString(std::string& value)
    {
        std::uint8_t length = 0U;
        if (!readU8(length) || remaining() < length) {
            return false;
        }
        value.assign(
            reinterpret_cast<const char*>(input_.data() + offset_), length);
        offset_ += length;
        return true;
    }

    template <std::size_t Size>
    [[nodiscard]] bool readArray(
        std::array<std::uint8_t, Size>& value) noexcept
    {
        if (remaining() < Size) {
            return false;
        }
        std::copy_n(
            input_.begin() + static_cast<std::ptrdiff_t>(offset_), Size,
            value.begin());
        offset_ += Size;
        return true;
    }

    [[nodiscard]] bool atEnd() const noexcept
    {
        return offset_ == input_.size();
    }

private:
    [[nodiscard]] std::size_t remaining() const noexcept
    {
        return input_.size() - offset_;
    }

    std::span<const std::uint8_t> input_;
    std::size_t offset_{0U};
};

[[nodiscard]] std::optional<LinuxUserspaceRuntimeJournalRecord> decodeRecord(
    const profile::SecretBytes& plaintext)
{
    if (plaintext.size() < PlaintextMagic.size() + 1U ||
        plaintext.size() > MaximumLinuxJournalPlaintextBytes ||
        !std::equal(
            PlaintextMagic.begin(), PlaintextMagic.end(),
            plaintext.bytes().begin())) {
        return std::nullopt;
    }
    Reader reader(plaintext.bytes().subspan(PlaintextMagic.size()));
    LinuxUserspaceRuntimeJournalRecord record;
    std::uint8_t phase = 0U;
    std::uint8_t family = 0U;
    std::uint8_t transport = 0U;
    if (!reader.readString(record.candidateId) ||
        !reader.readString(record.plan.guardId) ||
        !reader.readString(record.plan.interfaceName) ||
        !reader.readU8(phase) ||
        !reader.readU8(family) ||
        !reader.readArray(record.plan.endpoint.address.bytes) ||
        !reader.readU16(record.plan.endpoint.port) ||
        !reader.readU8(transport) || !reader.readU16(record.plan.mtu)) {
        return std::nullopt;
    }
    if (!reader.atEnd()) {
        std::uint16_t high = 0U;
        std::uint16_t low = 0U;
        if (!reader.readU16(high) || !reader.readU16(low) || !reader.atEnd()) {
            return std::nullopt;
        }
        record.plan.directMark = (static_cast<std::uint32_t>(high) << 16U) | low;
        if (record.plan.directMark == 0U) {
            return std::nullopt;
        }
    }
    record.plan.killSwitchRequested = (phase & LinuxRuntimeJournalNoKillSwitch) == 0U;
    record.phase = static_cast<LinuxUserspaceRuntimePhase>(phase & ~LinuxRuntimeJournalNoKillSwitch);
    record.plan.endpoint.address.family =
        static_cast<WireGuardAddressFamily>(family);
    record.plan.transport =
        static_cast<LinuxUserspaceEndpointTransport>(transport);
    if (!isValidLinuxUserspaceRuntimeJournalRecord(record)) {
        return std::nullopt;
    }
    return record;
}

[[nodiscard]] LinuxUserspaceRuntimeJournalError storeError(
    const LinuxSealedRecordStoreError error) noexcept
{
    switch (error) {
    case LinuxSealedRecordStoreError::None:
        return LinuxUserspaceRuntimeJournalError::None;
    case LinuxSealedRecordStoreError::NotFound:
        return LinuxUserspaceRuntimeJournalError::NotFound;
    case LinuxSealedRecordStoreError::InvalidRecord:
        return LinuxUserspaceRuntimeJournalError::InvalidRecord;
    case LinuxSealedRecordStoreError::StorageFailure:
        return LinuxUserspaceRuntimeJournalError::StorageFailure;
    }
    return LinuxUserspaceRuntimeJournalError::StorageFailure;
}

} // namespace

LinuxSealedUserspaceRuntimeJournal::LinuxSealedUserspaceRuntimeJournal(
    std::shared_ptr<ILinuxSealedRecordStore> store,
    profile::SecretBytes key,
    std::string guardId)
    : store_(std::move(store))
    , key_(std::move(key))
    , guardId_(std::move(guardId))
    , recordName_(std::string(RecordNamePrefix) + guardId_)
    , recordBinding_(std::string(RecordBindingPrefix) + guardId_)
{
    if (!store_ || key_.size() != LinuxJournalKeyBytes ||
        !isCanonicalLinuxUserspaceGuardId(guardId_)) {
        throw std::invalid_argument(
            "invalid sealed Linux userspace runtime journal");
    }
}

LinuxUserspaceRuntimeJournalLoad
LinuxSealedUserspaceRuntimeJournal::load()
{
    std::scoped_lock lock(mutex_);
    return loadUnlocked();
}

LinuxUserspaceRuntimeJournalError
LinuxSealedUserspaceRuntimeJournal::save(
    const LinuxUserspaceRuntimeJournalRecord& record)
{
    std::scoped_lock lock(mutex_);
    if (!isValidLinuxUserspaceRuntimeJournalRecord(record) ||
        record.plan.guardId != guardId_) {
        return LinuxUserspaceRuntimeJournalError::InvalidRecord;
    }
    auto loaded = loadUnlocked();
    if (!loaded.loaded()) {
        return loaded.error;
    }
    if (loaded.records.empty()) {
        if (record.phase != LinuxUserspaceRuntimePhase::Prepared) {
            return LinuxUserspaceRuntimeJournalError::Conflict;
        }
    } else {
        const auto& previous = loaded.records.front();
        const auto current = static_cast<std::uint8_t>(previous.phase);
        const auto next = static_cast<std::uint8_t>(record.phase);
        const bool replacement = previous.phase == LinuxUserspaceRuntimePhase::ProtectedIdle &&
            record.phase == LinuxUserspaceRuntimePhase::Prepared &&
            previous.plan.guardId == record.plan.guardId &&
            previous.plan.interfaceName == record.plan.interfaceName;
        if (!replacement && (previous.candidateId != record.candidateId ||
            previous.plan != record.plan ||
            (record.phase != LinuxUserspaceRuntimePhase::ProtectedIdle &&
             next != current && next != current + 1U))) {
            return LinuxUserspaceRuntimeJournalError::Conflict;
        }
    }
    return persistUnlocked(record);
}

LinuxUserspaceRuntimeJournalError
LinuxSealedUserspaceRuntimeJournal::clear(const std::string& guardId)
{
    std::scoped_lock lock(mutex_);
    if (guardId != guardId_) {
        return LinuxUserspaceRuntimeJournalError::InvalidRecord;
    }
    const auto removed = store_->remove(recordName_);
    return removed == LinuxSealedRecordStoreError::NotFound
        ? LinuxUserspaceRuntimeJournalError::None
        : storeError(removed);
}

LinuxUserspaceRuntimeJournalLoad
LinuxSealedUserspaceRuntimeJournal::loadUnlocked()
{
    try {
        auto loaded = store_->load(recordName_);
        if (loaded.error == LinuxSealedRecordStoreError::NotFound) {
            return {.records = {}};
        }
        if (!loaded.loaded()) {
            return {.error = storeError(loaded.error)};
        }
        auto opened = openLinuxJournalRecord(
            key_, recordBinding_, loaded.record);
        if (!opened.opened()) {
            return {.error = LinuxUserspaceRuntimeJournalError::InvalidRecord};
        }
        auto record = decodeRecord(*opened.plaintext);
        if (!record || record->plan.guardId != guardId_) {
            return {.error = LinuxUserspaceRuntimeJournalError::InvalidRecord};
        }
        return {.records = {std::move(*record)}};
    } catch (...) {
        return {.error = LinuxUserspaceRuntimeJournalError::StorageFailure};
    }
}

LinuxUserspaceRuntimeJournalError
LinuxSealedUserspaceRuntimeJournal::persistUnlocked(
    const LinuxUserspaceRuntimeJournalRecord& record)
{
    auto plaintext = encodeRecord(record);
    if (!plaintext) {
        return LinuxUserspaceRuntimeJournalError::InvalidRecord;
    }
    auto sealed = sealLinuxJournalRecord(key_, recordBinding_, *plaintext);
    if (!sealed.sealed()) {
        return LinuxUserspaceRuntimeJournalError::StorageFailure;
    }
    return storeError(store_->save(recordName_, sealed.record));
}

} // namespace devour::agent
