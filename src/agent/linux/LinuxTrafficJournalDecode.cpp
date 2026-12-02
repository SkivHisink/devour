#include "agent/linux/LinuxTrafficJournal.h"

#include <algorithm>
#include <cstring>

namespace devour::agent {
namespace {

using Bytes = std::span<const std::uint8_t>;

template<class T>
T native(const Bytes bytes, const std::size_t offset) noexcept
{
    T result{};
    std::memcpy(&result, bytes.data() + offset, sizeof(result));
    return result;
}

std::uint16_t be16(const Bytes bytes, const std::size_t pos) noexcept
{
    return static_cast<std::uint16_t>((static_cast<unsigned>(bytes[pos]) << 8U) | bytes[pos + 1U]);
}

std::uint32_t be32(const Bytes bytes, const std::size_t pos) noexcept
{
    return (static_cast<std::uint32_t>(be16(bytes, pos)) << 16U) | be16(bytes, pos + 2U);
}

std::size_t aligned(const std::size_t size) noexcept { return (size + 3U) & ~std::size_t{3U}; }

WireGuardIpAddress address(const Bytes bytes)
{
    WireGuardIpAddress result;
    if (bytes.size() == 16U) result.family = WireGuardAddressFamily::Ipv6;
    std::ranges::copy(bytes, result.bytes.begin());
    return result;
}

bool decodeIp(Bytes bytes, const std::uint8_t family, LinuxJournalRecord& record)
{
    if (bytes.empty()) return false;
    const auto version = bytes.front() >> 4U;
    std::size_t offset = 0U;
    std::uint8_t protocol = 0U;
    if (version == 4U && family == 2U && bytes.size() >= 20U) {
        offset = (bytes[0] & 15U) * 4U;
        const auto totalSize = be16(bytes, 2U);
        if (offset < 20U || totalSize < offset || (be16(bytes, 6U) & 0x3fffU) != 0U) return false;
        record.payloadTruncated = totalSize > bytes.size();
        bytes = bytes.first(std::min<std::size_t>(bytes.size(), totalSize));
        protocol = bytes[9];
        record.packet.source = address(bytes.subspan(12U, 4U));
        record.packet.destination = address(bytes.subspan(16U, 4U));
    } else if (version == 6U && family == 10U && bytes.size() >= 40U) {
        const auto totalSize = 40U + std::size_t{be16(bytes, 4U)};
        record.payloadTruncated = totalSize > bytes.size();
        bytes = bytes.first(std::min(bytes.size(), totalSize));
        offset = 40U;
        protocol = bytes[6];
        record.packet.source = address(bytes.subspan(8U, 16U));
        record.packet.destination = address(bytes.subspan(24U, 16U));
        for (unsigned count = 0; protocol != 6U && protocol != 17U; ++count) {
            if (count == 8U || bytes.size() < offset + 8U) return false;
            const auto next = bytes[offset];
            if (protocol == 0U || protocol == 43U || protocol == 60U) {
                offset += (std::size_t{bytes[offset + 1U]} + 1U) * 8U;
            } else if (protocol == 51U) {
                offset += (std::size_t{bytes[offset + 1U]} + 2U) * 4U;
            } else if (protocol == 44U && be16(bytes, offset + 2U) == 0U) {
                offset += 8U; // Atomic fragment.
            } else {
                return false;
            }
            protocol = next;
        }
    } else {
        return false;
    }
    const bool tcp = protocol == 6U;
    if ((!tcp && protocol != 17U) || bytes.size() < offset + (tcp ? 20U : 8U)) return false;
    bytes = bytes.subspan(offset);
    record.packet.tcp = tcp;
    record.packet.sourcePort = be16(bytes, 0U);
    record.packet.destinationPort = be16(bytes, 2U);
    if (record.packet.sourcePort == 0U || record.packet.destinationPort == 0U) return false;
    if (tcp) {
        const auto header = (bytes[12] >> 4U) * 4U;
        if (header < 20U || header > bytes.size()) return false;
        record.packet.tcpSequence = be32(bytes, 4U);
        record.packet.tcpFlags = bytes[13];
        if (!record.dns && (record.packet.tcpFlags & 0x12U) != 0x02U) return false;
        record.payload = bytes.subspan(header);
    } else {
        const auto length = be16(bytes, 4U);
        if (length < 8U || (record.dns && length > bytes.size())) return false;
        record.payload = bytes.first(std::min<std::size_t>(length, bytes.size())).subspan(8U);
    }
    return !record.dns || record.packet.sourcePort == 53U;
}

// Linux UAPI netfilter/nfnetlink_log.h and netlink.h. The message/attribute
// headers use host order. NFLOG group, scalar packet attributes and IP use
// network order. Keep this parser independent of Linux headers for fixtures.
bool decodeRecord(const Bytes message, const LinuxJournalRecordSink& sink)
{
    if (message.size() < 20U || message[17] != 0U) return false;
    const auto group = be16(message, 18U);
    if (group != LinuxJournalDnsGroup && group != LinuxJournalFlowGroup) return true;
    LinuxJournalRecord record{};
    record.dns = group == LinuxJournalDnsGroup;
    Bytes packet;
    std::optional<std::uint8_t> hook;
    auto attributes = message.subspan(20U);
    while (!attributes.empty()) {
        if (attributes.size() < 4U) return false;
        const auto length = native<std::uint16_t>(attributes, 0U);
        const auto type = native<std::uint16_t>(attributes, 2U) & 0x3fffU;
        if (length < 4U || aligned(length) > attributes.size()) return false;
        const auto value = attributes.subspan(4U, length - 4U);
        switch (type) {
        case 1U:
            if (value.size() != 4U) return false;
            hook = value[2];
            break;
        case 2U: case 5U: case 11U: case 12U:
            if (value.size() != 4U) return false;
            if (type == 2U) record.packet.mark = be32(value, 0U);
            if (type == 5U) record.packet.outputIndex = be32(value, 0U);
            if (type == 11U) record.packet.uid = be32(value, 0U);
            if (type == 12U) record.sequence = be32(value, 0U);
            break;
        case 9U:
            packet = value;
            break;
        case 10U:
            if (value.empty() || value.back() != 0U || value.size() > 64U) return false;
            record.prefix = {reinterpret_cast<const char*>(value.data()), value.size() - 1U};
            break;
        default:
            break;
        }
        attributes = attributes.subspan(aligned(length));
    }
    if (!hook || *hook != (record.dns ? 1U : 3U)) return false;
    if (record.dns ? record.prefix != "devour-journal-dns" :
            record.prefix != "devour-journal-flow") return true;
    if (packet.size() > (record.dns ? LinuxJournalDnsSnaplen : LinuxJournalFlowSnaplen)) return false;
    if (!decodeIp(packet, message[16], record)) return false;
    if (!record.dns) record.payload = {}; // Only DNS content reaches the processor.
    sink(record);
    return true;
}

constexpr std::size_t MaxDnsRecords = 64U;
constexpr unsigned MaxDnsJumps = 16U;
constexpr std::uint32_t MaxDnsTtl = 300U;

std::optional<std::string> dnsName(const Bytes bytes, std::size_t& offset)
{
    std::string result;
    auto cursor = offset;
    unsigned jumps = 0U;
    while (cursor < bytes.size()) {
        const auto label = bytes[cursor++];
        if (label == 0U) {
            if (jumps == 0U) offset = cursor;
            return result;
        }
        if ((label & 0xc0U) == 0xc0U) {
            if (cursor == bytes.size() || jumps == MaxDnsJumps) return std::nullopt;
            const auto target = (static_cast<std::size_t>(label & 0x3fU) << 8U) | bytes[cursor++];
            if (target < 12U || target >= cursor - 2U) return std::nullopt;
            if (jumps++ == 0U) offset = cursor;
            cursor = target;
            continue;
        }
        if (label > 63U || cursor + label > bytes.size()) return std::nullopt;
        if (!result.empty()) result.push_back('.');
        if (result.size() + label > 253U) return std::nullopt;
        for (const auto ch : bytes.subspan(cursor, label)) {
            if (ch >= 'A' && ch <= 'Z') result.push_back(static_cast<char>(ch + ('a' - 'A')));
            else if ((ch >= 'a' && ch <= 'z') || (ch >= '0' && ch <= '9') || ch == '-' || ch == '_')
                result.push_back(static_cast<char>(ch));
            else return std::nullopt;
        }
        cursor += label;
    }
    return std::nullopt;
}

struct DnsRecord {
    std::string owner;
    std::string alias;
    std::optional<WireGuardIpAddress> ip;
    std::uint32_t ttl;
};

} // namespace

std::size_t decodeLinuxJournalDatagram(Bytes bytes, const LinuxJournalRecordSink& sink)
{
    std::size_t rejected = 0U;
    if (bytes.size() > LinuxJournalDatagramBytes) return 1U;
    while (!bytes.empty()) {
        if (bytes.size() < 16U) return rejected + 1U;
        const auto length = native<std::uint32_t>(bytes, 0U);
        if (length < 16U || length > bytes.size() || aligned(length) > bytes.size()) return rejected + 1U;
        // NFNL_SUBSYS_ULOG (4), NFULNL_MSG_PACKET (0).
        if (native<std::uint16_t>(bytes, 4U) == 0x400U &&
            !decodeRecord(bytes.first(length), sink)) ++rejected;
        bytes = bytes.subspan(aligned(length));
    }
    return rejected;
}

std::vector<LinuxJournalDnsAnswer> decodeLinuxJournalDns(const Bytes bytes)
{
    if (bytes.size() < 12U || bytes.size() > LinuxJournalDnsSnaplen ||
        (be16(bytes, 2U) & 0xfa0fU) != 0x8000U || be16(bytes, 4U) != 1U) return {};
    const auto count = be16(bytes, 6U);
    if (count == 0U || count > MaxDnsRecords) return {};
    std::size_t offset = 12U;
    const auto question = dnsName(bytes, offset);
    if (!question || question->empty() || bytes.size() < offset + 4U ||
        be16(bytes, offset + 2U) != 1U) return {};
    const auto queryType = be16(bytes, offset);
    if (queryType != 1U && queryType != 28U && queryType != 255U) return {};
    offset += 4U;
    std::vector<DnsRecord> records;
    records.reserve(count);
    for (unsigned ordinal = 0; ordinal < count; ++ordinal) {
        auto owner = dnsName(bytes, offset);
        if (!owner || bytes.size() < offset + 10U) return {};
        const auto type = be16(bytes, offset);
        const auto recordClass = be16(bytes, offset + 2U);
        const auto ttl = std::min(be32(bytes, offset + 4U), MaxDnsTtl);
        const auto size = be16(bytes, offset + 8U);
        offset += 10U;
        const auto end = offset + size;
        if (end > bytes.size()) return {};
        if (recordClass == 1U && type == 5U) {
            const auto target = dnsName(bytes, offset);
            if (!target || target->empty() || offset != end) return {};
            records.push_back({std::move(*owner), std::move(*target), std::nullopt, ttl});
        } else if (recordClass == 1U &&
            ((type == 1U && size == 4U) || (type == 28U && size == 16U))) {
            records.push_back({std::move(*owner), {}, address(bytes.subspan(offset, size)), ttl});
        }
        offset = end;
    }
    auto canonical = *question;
    auto ttl = MaxDnsTtl;
    for (unsigned depth = 0; depth <= MaxDnsJumps; ++depth) {
        const auto found = std::ranges::find_if(records, [&canonical](const DnsRecord& record) {
            return !record.alias.empty() && record.owner == canonical;
        });
        if (found == records.end()) {
            std::vector<LinuxJournalDnsAnswer> answers;
            for (const auto& record : records) {
                if (record.ip && record.owner == canonical && ttl != 0U && record.ttl != 0U)
                    answers.push_back({*record.ip, *question, std::min(ttl, record.ttl)});
            }
            return answers;
        }
        ttl = std::min(ttl, found->ttl);
        canonical = found->alias;
    }
    return {};
}

} // namespace devour::agent
