#include "agent/linux/LinuxSealedRuntimeJournal.h"
#include "agent/linux/LinuxConnectProtection.h"

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <optional>
#include <stdexcept>
#include <string_view>
#include <utility>

namespace devour::agent {
namespace {

constexpr std::array<std::uint8_t, 8> PlaintextMagic{
    'R', 'B', 'W', 'J', '0', '0', '0', '1',
};
[[nodiscard]] bool validJournalLabel(
    const std::string_view value) noexcept
{
    return value.size() >= 8U && value.size() <= 64U &&
        std::ranges::all_of(value, [](const char character) {
            return (character >= 'a' && character <= 'z') ||
                (character >= '0' && character <= '9') ||
                character == '-';
        });
}

void appendU16(std::vector<std::uint8_t>& output, const std::uint16_t value)
{
    output.push_back(static_cast<std::uint8_t>(value >> 8U));
    output.push_back(static_cast<std::uint8_t>(value & 0xffU));
}

void appendU32(std::vector<std::uint8_t>& output, const std::uint32_t value)
{
    for (int shift = 24; shift >= 0; shift -= 8) {
        output.push_back(static_cast<std::uint8_t>(
            (value >> static_cast<unsigned int>(shift)) & 0xffU));
    }
}

[[nodiscard]] bool appendString(
    std::vector<std::uint8_t>& output,
    const std::string& value)
{
    if (value.size() > (std::numeric_limits<std::uint16_t>::max)()) {
        return false;
    }
    appendU16(output, static_cast<std::uint16_t>(value.size()));
    output.insert(output.end(), value.begin(), value.end());
    return true;
}

void appendAddress(
    std::vector<std::uint8_t>& output,
    const WireGuardIpAddress& address)
{
    output.push_back(static_cast<std::uint8_t>(address.family));
    output.insert(output.end(), address.bytes.begin(), address.bytes.end());
}

void appendPrefix(
    std::vector<std::uint8_t>& output,
    const WireGuardIpPrefix& prefix)
{
    appendAddress(output, prefix.address);
    output.push_back(prefix.prefixLength);
}

template <typename Value, typename Append>
[[nodiscard]] bool appendVector(
    std::vector<std::uint8_t>& output,
    const std::vector<Value>& values,
    Append append)
{
    if (values.size() > (std::numeric_limits<std::uint8_t>::max)()) {
        return false;
    }
    output.push_back(static_cast<std::uint8_t>(values.size()));
    for (const auto& value : values) {
        append(output, value);
    }
    return true;
}

[[nodiscard]] std::optional<profile::SecretBytes> encodeRecords(
    const std::vector<LinuxWireGuardRuntimeJournalRecord>& records)
{
    if (records.size() > MaximumWireGuardTunnelLegs) {
        return std::nullopt;
    }
    std::vector<std::uint8_t> output;
    output.reserve(4096U);
    output.insert(output.end(), PlaintextMagic.begin(), PlaintextMagic.end());
    output.push_back(static_cast<std::uint8_t>(records.size()));
    for (const auto& record : records) {
        if (!isValidLinuxWireGuardRuntimeJournalRecord(record) ||
            !appendString(output, record.sessionId) ||
            !appendString(output, record.plan.interfaceName)) {
            return std::nullopt;
        }
        output.push_back(static_cast<std::uint8_t>(record.phase) |
            (record.plan.killSwitchRequested ? 0U : LinuxRuntimeJournalNoKillSwitch));
        appendU32(output, record.plan.firewallMark);
        appendU32(output, record.plan.routingTable);
        appendU16(output, record.plan.listenPort);
        appendU16(output, record.plan.mtu);
        output.insert(
            output.end(),
            record.plan.peerPublicKey.begin(),
            record.plan.peerPublicKey.end());
        appendAddress(output, record.plan.endpoint.address);
        appendU16(output, record.plan.endpoint.port);
        if (!appendVector(
                output,
                record.plan.interfaceAddresses,
                appendPrefix) ||
            !appendVector(output, record.plan.dnsServers, appendAddress) ||
            !appendVector(output, record.plan.routes, appendPrefix) ||
            output.size() > MaximumLinuxJournalPlaintextBytes) {
            return std::nullopt;
        }
    }
    return profile::SecretBytes(std::move(output));
}

class Reader final {
public:
    explicit Reader(const std::span<const std::uint8_t> input)
        : input_(input)
    {
    }

    [[nodiscard]] bool readU8(std::uint8_t& value)
    {
        if (remaining() < 1U) {
            return false;
        }
        value = input_[offset_++];
        return true;
    }

    [[nodiscard]] bool readU16(std::uint16_t& value)
    {
        if (remaining() < 2U) {
            return false;
        }
        value = static_cast<std::uint16_t>(
            (static_cast<std::uint16_t>(input_[offset_]) << 8U) |
            static_cast<std::uint16_t>(input_[offset_ + 1U]));
        offset_ += 2U;
        return true;
    }

    [[nodiscard]] bool readU32(std::uint32_t& value)
    {
        if (remaining() < 4U) {
            return false;
        }
        value = 0U;
        for (std::size_t index = 0U; index < 4U; ++index) {
            value = (value << 8U) | input_[offset_ + index];
        }
        offset_ += 4U;
        return true;
    }

    [[nodiscard]] bool readString(std::string& value)
    {
        std::uint16_t length = 0U;
        if (!readU16(length) || remaining() < length) {
            return false;
        }
        value.assign(
            reinterpret_cast<const char*>(input_.data() + offset_),
            length);
        offset_ += length;
        return true;
    }

    template <std::size_t Size>
    [[nodiscard]] bool readArray(std::array<std::uint8_t, Size>& value)
    {
        if (remaining() < Size) {
            return false;
        }
        std::copy_n(input_.begin() + static_cast<std::ptrdiff_t>(offset_),
                    Size,
                    value.begin());
        offset_ += Size;
        return true;
    }

    [[nodiscard]] bool readAddress(WireGuardIpAddress& address)
    {
        std::uint8_t family = 0U;
        if (!readU8(family) || !readArray(address.bytes) ||
            (family != static_cast<std::uint8_t>(WireGuardAddressFamily::Ipv4) &&
             family != static_cast<std::uint8_t>(WireGuardAddressFamily::Ipv6))) {
            return false;
        }
        address.family = static_cast<WireGuardAddressFamily>(family);
        return true;
    }

    [[nodiscard]] bool readPrefix(WireGuardIpPrefix& prefix)
    {
        return readAddress(prefix.address) && readU8(prefix.prefixLength);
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

template <typename Value, typename Read>
[[nodiscard]] bool readVector(
    Reader& reader,
    std::vector<Value>& values,
    const std::size_t maximum,
    Read read)
{
    std::uint8_t count = 0U;
    if (!reader.readU8(count) || count > maximum) {
        return false;
    }
    values.clear();
    values.reserve(count);
    for (std::uint8_t index = 0U; index < count; ++index) {
        Value value;
        if (!read(reader, value)) {
            return false;
        }
        values.push_back(std::move(value));
    }
    return true;
}

[[nodiscard]] std::optional<std::vector<LinuxWireGuardRuntimeJournalRecord>>
decodeRecords(const profile::SecretBytes& plaintext)
{
    if (plaintext.size() < PlaintextMagic.size() + 1U ||
        plaintext.size() > MaximumLinuxJournalPlaintextBytes ||
        !std::equal(
            PlaintextMagic.begin(),
            PlaintextMagic.end(),
            plaintext.bytes().begin())) {
        return std::nullopt;
    }
    Reader reader(plaintext.bytes().subspan(PlaintextMagic.size()));
    std::uint8_t count = 0U;
    if (!reader.readU8(count) || count > MaximumWireGuardTunnelLegs) {
        return std::nullopt;
    }
    std::vector<LinuxWireGuardRuntimeJournalRecord> records;
    records.reserve(count);
    for (std::uint8_t index = 0U; index < count; ++index) {
        LinuxWireGuardRuntimeJournalRecord record;
        std::uint8_t phase = 0U;
        if (!reader.readString(record.sessionId) ||
            !reader.readString(record.plan.interfaceName) ||
            !reader.readU8(phase)) return std::nullopt;
        record.plan.killSwitchRequested = (phase & LinuxRuntimeJournalNoKillSwitch) == 0U;
        phase = static_cast<std::uint8_t>(phase & ~LinuxRuntimeJournalNoKillSwitch);
        if (phase < static_cast<std::uint8_t>(LinuxWireGuardRuntimePhase::Prepared) ||
            phase > static_cast<std::uint8_t>(LinuxWireGuardRuntimePhase::ProtectedIdle) ||
            !reader.readU32(record.plan.firewallMark) ||
            !reader.readU32(record.plan.routingTable) ||
            !reader.readU16(record.plan.listenPort) ||
            !reader.readU16(record.plan.mtu) ||
            !reader.readArray(record.plan.peerPublicKey) ||
            !reader.readAddress(record.plan.endpoint.address) ||
            !reader.readU16(record.plan.endpoint.port) ||
            !readVector(
                reader,
                record.plan.interfaceAddresses,
                MaximumWireGuardInterfaceAddresses,
                [](Reader& input, WireGuardIpPrefix& value) {
                    return input.readPrefix(value);
                }) ||
            !readVector(
                reader,
                record.plan.dnsServers,
                MaximumWireGuardDnsServers,
                [](Reader& input, WireGuardIpAddress& value) {
                    return input.readAddress(value);
                }) ||
            !readVector(
                reader,
                record.plan.routes,
                MaximumWireGuardAllowedNetworks,
                [](Reader& input, WireGuardIpPrefix& value) {
                    return input.readPrefix(value);
                })) {
            return std::nullopt;
        }
        record.phase = static_cast<LinuxWireGuardRuntimePhase>(phase);
        if (!isValidLinuxWireGuardRuntimeJournalRecord(record) ||
            std::ranges::any_of(records, [&](const auto& existing) {
                return existing.sessionId == record.sessionId ||
                    existing.plan.interfaceName == record.plan.interfaceName;
            })) {
            return std::nullopt;
        }
        records.push_back(std::move(record));
    }
    if (!reader.atEnd()) {
        return std::nullopt;
    }
    return records;
}

[[nodiscard]] LinuxWireGuardRuntimeJournalError storeError(
    const LinuxSealedRecordStoreError error) noexcept
{
    switch (error) {
    case LinuxSealedRecordStoreError::None:
        return LinuxWireGuardRuntimeJournalError::None;
    case LinuxSealedRecordStoreError::NotFound:
        return LinuxWireGuardRuntimeJournalError::NotFound;
    case LinuxSealedRecordStoreError::InvalidRecord:
        return LinuxWireGuardRuntimeJournalError::InvalidRecord;
    case LinuxSealedRecordStoreError::StorageFailure:
        return LinuxWireGuardRuntimeJournalError::StorageFailure;
    }
    return LinuxWireGuardRuntimeJournalError::StorageFailure;
}

} // namespace

LinuxSealedWireGuardRuntimeJournal::LinuxSealedWireGuardRuntimeJournal(
    std::shared_ptr<ILinuxSealedRecordStore> store,
    profile::SecretBytes key,
    std::string recordName,
    std::string recordBinding)
    : store_(std::move(store))
    , key_(std::move(key))
    , recordName_(std::move(recordName))
    , recordBinding_(std::move(recordBinding))
{
    if (store_ == nullptr || key_.size() != LinuxJournalKeyBytes ||
        !validJournalLabel(recordName_) ||
        !validJournalLabel(recordBinding_) ||
        recordName_ == recordBinding_) {
        throw std::invalid_argument("invalid sealed Linux runtime journal");
    }
}

LinuxWireGuardRuntimeJournalLoad
LinuxSealedWireGuardRuntimeJournal::load()
{
    std::scoped_lock lock(mutex_);
    return loadUnlocked();
}

LinuxWireGuardRuntimeJournalError
LinuxSealedWireGuardRuntimeJournal::save(
    const LinuxWireGuardRuntimeJournalRecord& record)
{
    std::scoped_lock lock(mutex_);
    if (!isValidLinuxWireGuardRuntimeJournalRecord(record)) {
        return LinuxWireGuardRuntimeJournalError::InvalidRecord;
    }
    auto loaded = loadUnlocked();
    if (!loaded.loaded()) {
        return loaded.error;
    }
    if (std::ranges::any_of(loaded.records, [&](const auto& value) {
            return value.sessionId == record.sessionId &&
                value.plan.interfaceName != record.plan.interfaceName;
        })) {
        return LinuxWireGuardRuntimeJournalError::Conflict;
    }
    const auto existing = std::ranges::find_if(
        loaded.records,
        [&](const auto& value) {
            return value.plan.interfaceName == record.plan.interfaceName ||
                value.sessionId == record.sessionId;
        });
    if (existing == loaded.records.end()) {
        if (record.phase != LinuxWireGuardRuntimePhase::Prepared ||
            loaded.records.size() >= MaximumWireGuardTunnelLegs) {
            return LinuxWireGuardRuntimeJournalError::Conflict;
        }
        loaded.records.push_back(record);
    } else {
        const auto current = static_cast<std::uint8_t>(existing->phase);
        const auto next = static_cast<std::uint8_t>(record.phase);
        const bool replacement = existing->phase == LinuxWireGuardRuntimePhase::ProtectedIdle &&
            record.phase == LinuxWireGuardRuntimePhase::Prepared &&
            existing->plan.interfaceName == record.plan.interfaceName;
        if (!replacement && (existing->sessionId != record.sessionId ||
            existing->plan != record.plan ||
            (record.phase != LinuxWireGuardRuntimePhase::ProtectedIdle &&
             next != current && next != current + 1U))) {
            return LinuxWireGuardRuntimeJournalError::Conflict;
        }
        *existing = record;
    }
    return persistUnlocked(loaded.records);
}

LinuxWireGuardRuntimeJournalError
LinuxSealedWireGuardRuntimeJournal::clear(
    const std::string& interfaceName)
{
    std::scoped_lock lock(mutex_);
    if (!isCanonicalLinuxManagedTunnelInterfaceName(interfaceName)) {
        return LinuxWireGuardRuntimeJournalError::InvalidRecord;
    }
    auto loaded = loadUnlocked();
    if (!loaded.loaded()) {
        return loaded.error;
    }
    const auto previous = loaded.records.size();
    std::erase_if(loaded.records, [&](const auto& record) {
        return record.plan.interfaceName == interfaceName;
    });
    if (loaded.records.size() == previous) {
        return LinuxWireGuardRuntimeJournalError::NotFound;
    }
    if (!loaded.records.empty()) {
        return persistUnlocked(loaded.records);
    }
    const auto removed = store_->remove(recordName_);
    return removed == LinuxSealedRecordStoreError::NotFound
        ? LinuxWireGuardRuntimeJournalError::None
        : storeError(removed);
}

LinuxWireGuardRuntimeJournalLoad
LinuxSealedWireGuardRuntimeJournal::loadUnlocked()
{
    try {
        auto loaded = store_->load(recordName_);
        if (loaded.error == LinuxSealedRecordStoreError::NotFound) {
            return {
                .records = {},
                .error = LinuxWireGuardRuntimeJournalError::None,
            };
        }
        if (!loaded.loaded()) {
            return {
                .records = {},
                .error = storeError(loaded.error),
            };
        }
        auto opened = openLinuxJournalRecord(
            key_, recordBinding_, loaded.record);
        if (!opened.opened()) {
            return {
                .records = {},
                .error = LinuxWireGuardRuntimeJournalError::InvalidRecord,
            };
        }
        auto records = decodeRecords(*opened.plaintext);
        if (!records.has_value()) {
            return {
                .records = {},
                .error = LinuxWireGuardRuntimeJournalError::InvalidRecord,
            };
        }
        return {
            .records = std::move(*records),
            .error = LinuxWireGuardRuntimeJournalError::None,
        };
    } catch (...) {
        return {
            .records = {},
            .error = LinuxWireGuardRuntimeJournalError::StorageFailure,
        };
    }
}

LinuxWireGuardRuntimeJournalError
LinuxSealedWireGuardRuntimeJournal::persistUnlocked(
    const std::vector<LinuxWireGuardRuntimeJournalRecord>& records)
{
    auto plaintext = encodeRecords(records);
    if (!plaintext.has_value()) {
        return LinuxWireGuardRuntimeJournalError::InvalidRecord;
    }
    auto sealed = sealLinuxJournalRecord(
        key_, recordBinding_, *plaintext);
    if (!sealed.sealed()) {
        return LinuxWireGuardRuntimeJournalError::StorageFailure;
    }
    return storeError(store_->save(recordName_, sealed.record));
}

} // namespace devour::agent
