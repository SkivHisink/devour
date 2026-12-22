#include "agent/windows/WindowsWireGuardRoutingRules.h"
#include "profile/OpenSslCrypto.h"

#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <icu.h>

#include <algorithm>
#include <charconv>
#include <fstream>
#include <iterator>
#include <map>
#include <ranges>
#include <string>
#include <unordered_map>
#include <unordered_set>
#include <utility>

namespace devour::agent {
namespace {

constexpr std::size_t MaximumGeoAssetBytes = 32U * 1024U * 1024U;
constexpr std::size_t MaximumGeoCategories = 4096U;
constexpr std::size_t MaximumKeywordPatterns = MaximumRoutingMatchersTotal;
constexpr int32_t RegexTimeLimit = 10; // ICU matching work, approximately milliseconds.
constexpr int32_t RegexStackLimit = 64 * 1024;
#ifdef DEVOUR_GEOIP_SHA256
constexpr std::string_view PinnedGeoIpHash = DEVOUR_GEOIP_SHA256;
#else
constexpr std::string_view PinnedGeoIpHash;
#endif
#ifdef DEVOUR_GEOSITE_SHA256
constexpr std::string_view PinnedGeositeHash = DEVOUR_GEOSITE_SHA256;
#else
constexpr std::string_view PinnedGeositeHash;
#endif
using Bytes = std::array<std::uint8_t, 16U>;
using Family = WireGuardAddressFamily;
using Action = RoutingRuleAction;
using Network = RoutingRuleNetwork;

[[nodiscard]] unsigned addressBits(const Family family) noexcept
{
    return family == Family::Ipv4 ? 32U : 128U;
}

[[nodiscard]] bool bit(const Bytes& bytes, const unsigned index) noexcept
{
    return (bytes[index / 8U] & (0x80U >> (index % 8U))) != 0U;
}

[[nodiscard]] Bytes subnetEnd(Bytes bytes, const unsigned prefix, const unsigned bits) noexcept
{
    for (unsigned index = prefix; index < bits; ++index)
        bytes[index / 8U] |= static_cast<std::uint8_t>(0x80U >> (index % 8U));
    return bytes;
}

[[nodiscard]] std::optional<Bytes> nextAddress(Bytes value, const unsigned bits) noexcept
{
    for (auto i = bits / 8U; i != 0U; --i)
        if (++value[i - 1U] != 0U) return value;
    return {};
}

[[nodiscard]] Bytes previousAddress(Bytes value, const unsigned bits) noexcept
{
    for (auto i = bits / 8U; i != 0U; --i)
        if (value[i - 1U]-- != 0U) break;
    return value;
}

struct Range {
    Bytes first;
    Bytes last;
};

[[nodiscard]] bool canonicalPrefix(const WireGuardIpPrefix& prefix) noexcept
{
    const auto bits = addressBits(prefix.address.family);
    if (prefix.prefixLength > bits) return false;
    for (unsigned i = prefix.prefixLength; i < 128U; ++i)
        if (bit(prefix.address.bytes, i)) return false;
    return true;
}

[[nodiscard]] Range rangeOf(const WireGuardIpPrefix& prefix) noexcept
{
    return {prefix.address.bytes, subnetEnd(prefix.address.bytes, prefix.prefixLength,
        addressBits(prefix.address.family))};
}

[[nodiscard]] WireGuardIpPrefix normalizeMappedPrefix(WireGuardIpPrefix prefix) noexcept
{
    // A mapped literal is carried as IPv4 on Windows. Preserve that meaning
    // for both literal matchers and any exact mapped prefix from a geo asset.
    if (prefix.prefixLength >= 96U && windowsWireGuardRoutingIsIpv4Mapped(prefix.address)) {
        WireGuardIpAddress mapped{.family = Family::Ipv4};
        std::copy_n(prefix.address.bytes.begin() + 12, 4, mapped.bytes.begin());
        return {mapped, static_cast<std::uint8_t>(prefix.prefixLength - 96U)};
    }
    return prefix;
}

[[nodiscard]] std::optional<WireGuardIpPrefix> parseIpMatcher(const std::string_view matcher)
{
    const auto slash = matcher.find('/');
    const std::string text(matcher.substr(0U, slash));
    const bool v6 = text.find(':') != std::string::npos;
    WireGuardIpPrefix prefix{.address = {.family = v6 ? Family::Ipv6 : Family::Ipv4}};
    auto length = addressBits(prefix.address.family);
    if (slash != std::string_view::npos) {
        const auto* end = matcher.data() + matcher.size();
        const auto parsed = std::from_chars(matcher.data() + slash + 1U, end, length);
        if (parsed.ec != std::errc{} || parsed.ptr != end || length > addressBits(prefix.address.family)) return {};
    }
    if (InetPtonA(v6 ? AF_INET6 : AF_INET, text.c_str(), prefix.address.bytes.data()) != 1) return {};
    prefix.prefixLength = static_cast<std::uint8_t>(length);
    if (!canonicalPrefix(prefix)) return {};
    return normalizeMappedPrefix(prefix);
}

// Never route local infrastructure to the underlay or tunnel through an
// ordinary rule. An explicitly selected Block is still enforced there.
constexpr WireGuardIpPrefix Infrastructure[] = {
    {{Family::Ipv4, {}}, 8U}, {{Family::Ipv4, {127U}}, 8U},
    {{Family::Ipv4, {169U, 254U}}, 16U}, {{Family::Ipv4, {224U}}, 4U},
    {{Family::Ipv4, {240U}}, 4U}, {{Family::Ipv6, {}}, 127U},
    {{Family::Ipv6, {254U, 128U}}, 10U}, {{Family::Ipv6, {255U}}, 8U},
};

constexpr WireGuardIpPrefix LocalDefaults[] = {
    {{Family::Ipv4, {10U}}, 8U}, {{Family::Ipv4, {172U, 16U}}, 12U},
    {{Family::Ipv4, {192U, 168U}}, 16U}, {{Family::Ipv6, {252U}}, 7U},
};

[[nodiscard]] bool isLocalDefault(const WireGuardIpAddress& address) noexcept
{
    return std::ranges::any_of(LocalDefaults, [&](const auto& prefix) {
        return windowsWireGuardRoutingPrefixContains(prefix, address);
    });
}

[[nodiscard]] bool isInfrastructure(const WireGuardIpAddress& address) noexcept
{
    return std::ranges::any_of(Infrastructure, [&](const auto& prefix) {
        return windowsWireGuardRoutingPrefixContains(prefix, address);
    });
}

// The format is the repository's pinned Xray router/config.proto. Read
// only the required primitive wire fields and skip unknown scalar fields.
struct ProtoField {
    std::uint64_t number{0U};
    std::uint64_t wire{0U};
    std::uint64_t integer{0U};
    std::string_view bytes;
};

class ProtoReader final {
public:
    explicit ProtoReader(const std::string_view bytes) noexcept : bytes_(bytes) {}
    [[nodiscard]] bool empty() const noexcept { return bytes_.empty(); }

    [[nodiscard]] bool next(ProtoField& field) noexcept
    {
        field = {};
        std::uint64_t key = 0U;
        if (!integer(key) || key >> 3U == 0U || key >> 3U > 0x1fffffffU) return false;
        field.number = key >> 3U;
        field.wire = key & 7U;
        std::uint64_t length = 0U;
        switch (field.wire) {
        case 0U: return integer(field.integer);
        case 1U: length = 8U; break;
        case 2U: if (!integer(length)) return false; break;
        case 5U: length = 4U; break;
        default: return false;
        }
        if (length > bytes_.size()) return false;
        field.bytes = bytes_.substr(0U, static_cast<std::size_t>(length));
        bytes_.remove_prefix(static_cast<std::size_t>(length));
        return true;
    }

private:
    [[nodiscard]] bool integer(std::uint64_t& value) noexcept
    {
        for (unsigned shift = 0U; shift < 64U && !bytes_.empty(); shift += 7U) {
            const auto byte = static_cast<unsigned char>(bytes_.front());
            bytes_.remove_prefix(1U);
            if (shift == 63U && byte > 1U) return false;
            value |= static_cast<std::uint64_t>(byte & 127U) << shift;
            if (byte < 128U) return true;
        }
        return false;
    }

    std::string_view bytes_;
};

class GeoAsset final {
public:
    explicit GeoAsset(const bool verify, const std::string_view hash) noexcept : verify_(verify), hash_(hash) {}

    [[nodiscard]] std::optional<std::string_view> lookup(const std::filesystem::path& path, std::string code)
    {
        if (data_.empty() && !load(path)) return {};
        for (auto& c : code) if (c >= 'a' && c <= 'z') c = static_cast<char>(c - 'a' + 'A');
        const auto found = entries_.find(code);
        return found == entries_.end() ? std::nullopt : std::optional(found->second);
    }

private:
    [[nodiscard]] bool load(const std::filesystem::path& path)
    {
        std::ifstream input(path, std::ios::binary | std::ios::ate);
        const auto size = input.tellg();
        if (size <= 0 || size > static_cast<std::streamoff>(MaximumGeoAssetBytes)) return false;
        data_.resize(static_cast<std::size_t>(size));
        if (!input.seekg(0) || !input.read(data_.data(), static_cast<std::streamsize>(size))) return false;
        if (verify_) {
            const auto digest = profile::sha256(data_);
            constexpr std::string_view hex = "0123456789abcdef";
            if (!digest || hash_.size() != digest->size() * 2U) return false;
            for (std::size_t i = 0U; i < digest->size(); ++i) {
                const auto byte = (*digest)[i];
                if (hash_[2U * i] != hex[byte >> 4U] || hash_[2U * i + 1U] != hex[byte & 15U]) return false;
            }
        }
        ProtoReader table(data_);
        while (!table.empty()) {
            ProtoField row, key;
            if (!table.next(row) || row.number != 1U || row.wire != 2U) return false;
            ProtoReader entry(row.bytes);
            // The category key must be present, but protobuf field order is
            // not significant. Most assets put the key first.
            while (!entry.empty() && key.number != 1U) if (!entry.next(key)) return false;
            if (key.number != 1U || key.wire != 2U || key.bytes.empty() || key.bytes.size() > 64U ||
                entries_.size() >= MaximumGeoCategories || !entries_.emplace(key.bytes, row.bytes).second) return false;
        }
        return true;
    }

    bool verify_;
    std::string_view hash_;
    std::string data_;
    std::unordered_map<std::string_view, std::string_view> entries_;
};

[[nodiscard]] std::optional<WireGuardIpPrefix> readCidr(const std::string_view data)
{
    ProtoReader reader(data);
    ProtoField field;
    std::string_view address;
    std::uint64_t length = 0U;
    while (!reader.empty()) {
        if (!reader.next(field)) return {};
        if (field.number == 1U && field.wire == 2U) address = field.bytes;
        if (field.number == 2U && field.wire == 0U) length = field.integer;
    }
    if (address.size() != 4U && address.size() != 16U) return {};
    const auto family = address.size() == 4U ? Family::Ipv4 : Family::Ipv6;
    if (length > addressBits(family)) return {};
    WireGuardIpPrefix prefix{.address = {.family = family}, .prefixLength = static_cast<std::uint8_t>(length)};
    std::ranges::copy(address, prefix.address.bytes.begin());
    if (!canonicalPrefix(prefix)) return {};
    return normalizeMappedPrefix(prefix);
}

[[nodiscard]] std::vector<Range> complement(std::vector<Range> ranges, const unsigned bits)
{
    std::ranges::sort(ranges, {}, &Range::first);
    std::vector<Range> gaps;
    gaps.reserve(ranges.size() + 1U);
    std::optional<Bytes> cursor = Bytes{};
    for (const auto& range : ranges) {
        if (!cursor) break;
        if (*cursor < range.first) gaps.push_back({*cursor, previousAddress(range.first, bits)});
        if (*cursor <= range.last) cursor = nextAddress(range.last, bits);
    }
    if (cursor) gaps.push_back({*cursor, subnetEnd({}, 0U, bits)});
    return gaps;
}

struct FamilyRanges {
    std::vector<Range> v4;
    std::vector<Range> v6;
};

[[nodiscard]] bool readIpCategory(const std::string_view row, bool reverse,
    std::size_t& inputCount, FamilyRanges& ranges)
{
    ProtoReader reader(row);
    ProtoField field;
    while (!reader.empty()) {
        if (!reader.next(field)) return false;
        if (field.number == 3U && field.wire == 0U) reverse = reverse != (field.integer != 0U);
        if (field.number != 2U || field.wire != 2U) continue;
        if (++inputCount > MaximumWindowsWireGuardRoutingPrefixes) return false;
        const auto cidr = readCidr(field.bytes);
        if (!cidr) return false;
        auto& family = cidr->address.family == Family::Ipv4 ? ranges.v4 : ranges.v6;
        family.push_back(rangeOf(*cidr));
    }
    if (ranges.v4.empty() && ranges.v6.empty()) return false;
    if (reverse) {
        ranges.v4 = complement(std::move(ranges.v4), 32U);
        ranges.v6 = complement(std::move(ranges.v6), 128U);
    }
    return true;
}

// Windows 10 1809 has the split ICU DLL; newer Windows also has the
// consolidated DLL. Resolve only system modules and avoid a new dependency
// for other routing modes. The DNS wire format permits ASCII names only.
class WindowsRegexApi final {
public:
    explicit WindowsRegexApi(const wchar_t* moduleName) noexcept
        : module_(LoadLibraryExW(moduleName, nullptr, LOAD_LIBRARY_SEARCH_SYSTEM32))
    {
        if (!module_) return;
        open = find<decltype(open)>("uregex_open");
        close = find<decltype(close)>("uregex_close");
        clone = find<decltype(clone)>("uregex_clone");
        setText = find<decltype(setText)>("uregex_setText");
        findMatch = find<decltype(findMatch)>("uregex_find");
        setTimeLimit = find<decltype(setTimeLimit)>("uregex_setTimeLimit");
        setStackLimit = find<decltype(setStackLimit)>("uregex_setStackLimit");
    }

    ~WindowsRegexApi() { if (module_) FreeLibrary(module_); }
    WindowsRegexApi(const WindowsRegexApi&) = delete;
    WindowsRegexApi& operator=(const WindowsRegexApi&) = delete;

    [[nodiscard]] bool available() const noexcept
    {
        return open && close && clone && setText && findMatch && setTimeLimit && setStackLimit;
    }

    decltype(&uregex_open) open{};
    decltype(&uregex_close) close{};
    decltype(&uregex_clone) clone{};
    decltype(&uregex_setText) setText{};
    decltype(&uregex_find) findMatch{};
    decltype(&uregex_setTimeLimit) setTimeLimit{};
    decltype(&uregex_setStackLimit) setStackLimit{};

private:
    template<class T> [[nodiscard]] T find(const char* name) const noexcept
    {
        return reinterpret_cast<T>(GetProcAddress(module_, name));
    }
    HMODULE module_;
};

[[nodiscard]] const WindowsRegexApi& windowsRegexApi() noexcept
{
    static const WindowsRegexApi modern(L"icu.dll");
    if (modern.available()) return modern;
    static const WindowsRegexApi compatible(L"icuin.dll");
    return compatible;
}

using Regex = std::unique_ptr<URegularExpression, decltype(&uregex_close)>;

[[nodiscard]] Regex compileRegex(const std::string_view pattern)
{
    const auto& api = windowsRegexApi();
    if (!api.available()) return {nullptr, nullptr};
    std::wstring wide(pattern.size(), L'\0');
    const auto size = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, pattern.data(),
        static_cast<int>(pattern.size()), wide.data(), static_cast<int>(wide.size()));
    if (size == 0) return {nullptr, api.close};
    const std::basic_string<UChar> utf16(wide.begin(), wide.begin() + size);
    UErrorCode status = U_ZERO_ERROR;
    Regex regex(api.open(utf16.data(), size, UREGEX_ERROR_ON_UNKNOWN_ESCAPES, nullptr, &status), api.close);
    return U_SUCCESS(status) ? std::move(regex) : Regex(nullptr, api.close);
}

[[nodiscard]] std::optional<bool> regexMatches(const Regex& pattern, const std::basic_string<UChar>& name)
{
    const auto& api = windowsRegexApi();
    UErrorCode status = U_ZERO_ERROR;
    Regex regex(api.clone(pattern.get(), &status), api.close);
    if (!regex || U_FAILURE(status)) return {};
    api.setTimeLimit(regex.get(), RegexTimeLimit, &status);
    api.setStackLimit(regex.get(), RegexStackLimit, &status);
    api.setText(regex.get(), name.data(), static_cast<int32_t>(name.size()), &status);
    const auto matched = api.findMatch(regex.get(), 0, &status);
    if (U_FAILURE(status)) return {};
    return matched != 0;
}

struct TransparentHash {
    using is_transparent = void;
    std::size_t operator()(const std::string_view value) const noexcept { return std::hash<std::string_view>{}(value); }
};

using DomainNames = std::unordered_set<std::string, TransparentHash, std::equal_to<>>;
enum class DomainKind : std::uint8_t { Keyword, Regexp, Suffix, Full };

[[nodiscard]] std::string lowercase(const std::string_view value)
{
    std::string result(value);
    for (auto& c : result) if (c >= 'A' && c <= 'Z') c = static_cast<char>(c - 'A' + 'a');
    return result;
}

struct DomainBudget { std::size_t total{0U}, keywords{0U}, regexps{0U}; };

struct DomainRule {
    DomainRule(const std::size_t ruleIndex, const Network selectedNetwork)
        : index(ruleIndex), network(selectedNetwork) {}
    DomainRule(const DomainRule&) = delete;
    DomainRule& operator=(const DomainRule&) = delete;
    DomainRule(DomainRule&&) = default;
    DomainRule& operator=(DomainRule&&) = default;

    std::size_t index;
    Network network;
    DomainNames suffixes, fullNames;
    std::vector<std::string> keywords;
    std::vector<Regex> regexps;

    [[nodiscard]] bool add(const DomainKind kind, const std::string_view value, DomainBudget& budget)
    {
        if (value.empty() || value.size() > MaximumRoutingMatcherBytes ||
            ++budget.total > MaximumWindowsWireGuardRoutingDomains) return false;
        switch (kind) {
        case DomainKind::Keyword:
            if (++budget.keywords > MaximumKeywordPatterns) return false;
            keywords.emplace_back(value);
            return true;
        case DomainKind::Regexp: {
            if (++budget.regexps > MaximumWindowsWireGuardRoutingRegexps) return false;
            auto pattern = compileRegex(value);
            if (!pattern) return false;
            regexps.push_back(std::move(pattern));
            return true;
        }
        case DomainKind::Suffix: suffixes.insert(lowercase(value)); return true;
        case DomainKind::Full: fullNames.insert(lowercase(value)); return true;
        }
        return false;
    }

    [[nodiscard]] std::optional<bool> matches(const std::string_view name,
        const std::basic_string<UChar>& utf16) const
    {
        if (fullNames.contains(name)) return true;
        for (auto suffix = name; !suffix.empty();) {
            if (suffixes.contains(suffix)) return true;
            const auto dot = suffix.find('.');
            if (dot == std::string_view::npos) break;
            suffix.remove_prefix(dot + 1U);
        }
        if (std::ranges::any_of(keywords, [&](const auto& value) { return name.find(value) != name.npos; })) return true;
        for (const auto& regex : regexps) {
            const auto matched = regexMatches(regex, utf16);
            if (!matched || *matched) return matched;
        }
        return false;
    }
};

[[nodiscard]] bool attributeKey(const std::string_view row, const std::string_view wanted, bool& present)
{
    ProtoReader reader(row);
    ProtoField field;
    while (!reader.empty()) {
        if (!reader.next(field)) return false;
        if (field.number == 1U && field.wire == 2U && field.bytes == wanted) present = true;
    }
    return true;
}

[[nodiscard]] bool readSiteCategory(const std::string_view row, const std::string_view attribute,
    DomainRule& domains, DomainBudget& budget)
{
    ProtoReader reader(row);
    ProtoField field;
    while (!reader.empty()) {
        if (!reader.next(field)) return false;
        if (field.number != 2U || field.wire != 2U) continue;
        ProtoReader domain(field.bytes);
        ProtoField detail;
        auto kind = DomainKind::Keyword;
        std::string_view value;
        bool attributePresent = false;
        while (!domain.empty()) {
            if (!domain.next(detail)) return false;
            if (detail.number == 1U && detail.wire == 0U) {
                if (detail.integer > static_cast<unsigned>(DomainKind::Full)) return false;
                kind = static_cast<DomainKind>(detail.integer);
            }
            if (detail.number == 2U && detail.wire == 2U) value = detail.bytes;
            // Xray's boolean attribute matcher compares the literal key,
            // including a leading '!' if supplied by the user.
            if (detail.number == 3U && detail.wire == 2U && !attribute.empty() &&
                !attributeKey(detail.bytes, attribute, attributePresent)) return false;
        }
        if ((attribute.empty() || attributePresent) && !domains.add(kind, value, budget)) return false;
    }
    return true;
}

class OrderedPrefixes final {
public:
    OrderedPrefixes(const Family family, const std::size_t final)
        : family_(family), final_(final), starts_{{Bytes{}, {final, final, final}}}
    {
        for (const auto& prefix : Infrastructure) {
            if (prefix.address.family != family_) continue;
            const auto range = rangeOf(prefix);
            (void)split(range.first);
            if (const auto end = nextAddress(range.last, addressBits(family_))) (void)split(*end);
        }
        for (const auto& prefix : LocalDefaults) {
            if (prefix.address.family != family_) continue;
            const auto range = rangeOf(prefix);
            (void)split(range.first);
            if (const auto end = nextAddress(range.last, addressBits(family_))) (void)split(*end);
        }
    }

    // Insert in rule order. Already claimed intervals cannot be overwritten
    // by more specific later rules.
    void assign(const Range& range, const std::size_t index, const Network network)
    {
        const auto end = nextAddress(range.last, addressBits(family_));
        const auto stop = end ? split(*end) : starts_.end();
        for (auto it = split(range.first); it != stop; ++it) {
            for (std::size_t plane = 0U; plane < it->second.size(); ++plane) {
                if ((network == Network::Any || plane == static_cast<std::size_t>(network)) &&
                    it->second[plane] == final_) it->second[plane] = index;
            }
        }
    }

    [[nodiscard]] const auto& matches(const Bytes& address) const noexcept
    {
        return std::prev(starts_.upper_bound(address))->second;
    }

    [[nodiscard]] bool project(const SplitTunnelPolicy& policy, const Network network,
        std::vector<WireGuardIpPrefix>& direct, std::vector<WireGuardIpPrefix>& proxy,
        std::vector<WindowsRoutingRuleBlock>& block)
    {
        std::optional<Range> current;
        Action previous = Action::Proxy;
        bool previousFallback = false;
        for (auto it = starts_.begin(); it != starts_.end(); ++it) {
            const auto index = it->second[static_cast<std::size_t>(network)];
            std::optional<Action> action;
            if (index < final_ && policy.routingRules[index].network == network)
                action = policy.routingRules[index].action;
            else if (network == Network::Any && index == final_ && policy.routingFinal != Action::Proxy &&
                !isLocalDefault({family_, it->first}))
                action = policy.routingFinal;
            if (action != Action::Block && isInfrastructure({family_, it->first})) action.reset();
            if (action == Action::Direct && family_ == Family::Ipv6) action = Action::Block;
            const bool fallback = action == Action::Block && index == final_;
            if (current && (action != previous || fallback != previousFallback)) {
                if (!emit(*current, previous, network, previousFallback, direct, proxy, block)) return false;
                current.reset();
            }
            if (!action) continue;
            const auto next = std::next(it);
            const auto bits = addressBits(family_);
            const auto last = next != starts_.end() ? previousAddress(next->first, bits) : subnetEnd({}, 0U, bits);
            if (current) current->last = last;
            else current = Range{it->first, last};
            previous = *action;
            previousFallback = fallback;
        }
        return !current || emit(*current, previous, network, previousFallback, direct, proxy, block);
    }

private:
    using Map = std::map<Bytes, std::array<std::size_t, 3U>>;

    [[nodiscard]] Map::iterator split(const Bytes& value)
    {
        const auto right = starts_.lower_bound(value);
        if (right != starts_.end() && right->first == value) return right;
        return starts_.emplace_hint(right, value, std::prev(right)->second);
    }

    [[nodiscard]] bool emit(const Range& range, const Action action, const Network network, const bool fallback,
        std::vector<WireGuardIpPrefix>& direct, std::vector<WireGuardIpPrefix>& proxy,
        std::vector<WindowsRoutingRuleBlock>& block)
    {
        const auto bits = addressBits(family_);
        const auto minimum = action == Action::Direct ? 2U : 1U;
        auto first = range.first;
        for (;;) {
            // The largest aligned CIDR not exceeding the interval minimizes
            // route/filter count. Direct must outrank tunnel default halves.
            unsigned prefix = bits;
            while (prefix > minimum && !bit(first, prefix - 1U)) {
                if (subnetEnd(first, prefix - 1U, bits) > range.last) break;
                --prefix;
            }
            if (++emitted_ > MaximumWindowsWfpRoutingPrefixesPerFamily) return false;
            const WireGuardIpPrefix cidr{{family_, first}, static_cast<std::uint8_t>(prefix)};
            if (action == Action::Block) block.push_back({cidr, network, fallback});
            else (action == Action::Direct ? direct : proxy).push_back(cidr);
            const auto end = subnetEnd(first, prefix, bits);
            if (end == range.last) return true;
            first = *nextAddress(end, bits);
        }
    }

    Family family_;
    std::size_t final_;
    Map starts_;
    std::size_t emitted_{0U};
};

[[nodiscard]] bool addDomainMatcher(const std::string_view matcher, const std::filesystem::path& assets,
    GeoAsset& geosite, DomainRule& domains, DomainBudget& budget)
{
    const auto delimiter = matcher.find(':');
    const auto type = matcher.substr(0U, delimiter);
    const auto value = matcher.substr(delimiter + 1U);
    if (type == "domain") return domains.add(DomainKind::Suffix, value, budget);
    if (type == "full") return domains.add(DomainKind::Full, value, budget);
    if (type == "keyword") return domains.add(DomainKind::Keyword, value, budget);
    if (type == "regexp") return domains.add(DomainKind::Regexp, value, budget);
    const auto at = value.find('@');
    const auto row = geosite.lookup(assets / L"geosite.dat", std::string(value.substr(0U, at)));
    return row && readSiteCategory(*row, at == value.npos ? std::string_view{} : value.substr(at + 1U), domains, budget);
}

[[nodiscard]] bool addIpMatcher(const std::string_view matcher, const std::filesystem::path& assets,
    GeoAsset& geoip, OrderedPrefixes& v4, OrderedPrefixes& v6, const std::size_t index,
    const Network network, std::size_t& inputCount)
{
    if (matcher.starts_with("geoip:")) {
        auto code = matcher.substr(6U);
        const bool reverse = code.starts_with('!');
        if (reverse) code.remove_prefix(1U);
        const auto row = geoip.lookup(assets / L"geoip.dat", std::string(code));
        FamilyRanges ranges;
        if (!row || !readIpCategory(*row, reverse, inputCount, ranges)) return false;
        for (const auto& range : ranges.v4) v4.assign(range, index, network);
        for (const auto& range : ranges.v6) v6.assign(range, index, network);
        return true;
    }
    if (++inputCount > MaximumWindowsWireGuardRoutingPrefixes) return false;
    const auto prefix = parseIpMatcher(matcher);
    if (!prefix) return false;
    (prefix->address.family == Family::Ipv4 ? v4 : v6).assign(rangeOf(*prefix), index, network);
    return true;
}

[[nodiscard]] bool listContains(const auto& prefixes, const WireGuardIpAddress& address) noexcept
{
    const auto key = [](const WireGuardIpAddress& value) { return std::pair(value.family, value.bytes); };
    const auto it = std::ranges::upper_bound(prefixes, key(address), {}, [&](const auto& prefix) { return key(prefix.address); });
    return it != prefixes.begin() && windowsWireGuardRoutingPrefixContains(*std::prev(it), address);
}

} // namespace

struct WindowsWireGuardRoutingRules::Program {
    explicit Program(const SplitTunnelPolicy& policy)
        : final(policy.routingFinal), v4(Family::Ipv4, MaximumRoutingRules), v6(Family::Ipv6, MaximumRoutingRules) {}
    Action final{Action::Proxy};
    OrderedPrefixes v4, v6;
    std::vector<Action> actions;
    std::size_t firstIpForwardRule{MaximumRoutingRules};
    std::vector<DomainRule> domains;
    std::vector<WireGuardIpPrefix> direct, proxy;
    std::vector<WindowsRoutingRuleBlock> blocked;
};

std::optional<ProtocolEngineKind> windowsConnectionRoutingRulesEngine(const ProtocolDescriptor& protocol,
    const bool applicationSplit, const bool hysteriaCapture) noexcept
{
    if (!routingRulesProtocolSupported(protocol.code) ||
        (protocol.engine == ProtocolEngineKind::Hysteria2 && !hysteriaCapture)) return std::nullopt;
    return applicationSplit ? ProtocolEngineKind::XrayReality : protocol.engine;
}

bool windowsWireGuardRoutingRuleNetworksSupported(const SplitTunnelPolicy& policy) noexcept
{
    // A Windows route has no transport selector. Refuse rather than silently
    // changing coverage or allowing an unintended physical bypass.
    return std::ranges::all_of(policy.routingRules, [](const RoutingRule& rule) {
        return rule.network == Network::Any || rule.action == Action::Block;
    });
}

WindowsWireGuardRoutingRules::WindowsWireGuardRoutingRules(std::shared_ptr<const Program> program) noexcept
    : program_(std::move(program))
{
}

std::optional<WindowsWireGuardRoutingRules> WindowsWireGuardRoutingRules::compile(
    const SplitTunnelPolicy& policy, const std::filesystem::path& assets, const bool verifyPinnedAssets) noexcept
{
    try {
        if (!policy.routingRulesEnabled || !isValidSplitTunnelPolicy(policy) ||
            !windowsWireGuardRoutingRuleNetworksSupported(policy)) return {};
        auto program = std::make_shared<Program>(policy);
        GeoAsset geosite(verifyPinnedAssets, PinnedGeositeHash), geoip(verifyPinnedAssets, PinnedGeoIpHash);
        DomainBudget budget;
        std::size_t ipInputs = 0U;
        for (std::size_t index = 0U; index < policy.routingRules.size(); ++index) {
            const auto& rule = policy.routingRules[index];
            program->actions.push_back(rule.action);
            if (!rule.domains.empty()) {
                DomainRule domains(index, rule.network);
                for (const auto& matcher : rule.domains)
                    if (!addDomainMatcher(matcher, assets, geosite, domains, budget)) return {};
                program->domains.push_back(std::move(domains));
            }
            if (!rule.ips.empty() && rule.action != Action::Block)
                program->firstIpForwardRule = (std::min)(program->firstIpForwardRule, index);
            for (const auto& matcher : rule.ips)
                if (!addIpMatcher(matcher, assets, geoip, program->v4, program->v6, index, rule.network, ipInputs)) return {};
        }
        // The Any plane owns routes and all-network blocks. TCP and UDP add
        // only blocks that won against earlier Any rules in their plane.
        for (const auto network : {Network::Any, Network::Tcp, Network::Udp}) {
            if (!program->v4.project(policy, network, program->direct, program->proxy, program->blocked) ||
                !program->v6.project(policy, network, program->direct, program->proxy, program->blocked)) return {};
        }
        return WindowsWireGuardRoutingRules(std::move(program));
    } catch (...) { return {}; }
}

const std::vector<WireGuardIpPrefix>& WindowsWireGuardRoutingRules::direct() const noexcept { return program_->direct; }
const std::vector<WireGuardIpPrefix>& WindowsWireGuardRoutingRules::proxy() const noexcept { return program_->proxy; }
const std::vector<WindowsRoutingRuleBlock>& WindowsWireGuardRoutingRules::blocked() const noexcept { return program_->blocked; }
bool WindowsWireGuardRoutingRules::needsDns() const noexcept { return !program_->domains.empty(); }

bool windowsWireGuardRoutingIsPrivateLan(const WireGuardIpAddress& address) noexcept
{
    return isLocalDefault(address);
}

RoutingRuleAction WindowsWireGuardRoutingRules::addressAction(
    const WireGuardIpAddress& address, const Network network) const noexcept
{
    const auto blocked = [&](const Network scope) {
        const auto rows = std::ranges::equal_range(program_->blocked, scope, {}, &WindowsRoutingRuleBlock::network);
        const auto prefixes = rows | std::views::transform(&WindowsRoutingRuleBlock::prefix);
        return listContains(prefixes, address);
    };
    if (isInfrastructure(address) || blocked(Network::Any) ||
        (network != Network::Any && blocked(network))) return Action::Block;
    if (listContains(program_->direct, address)) return Action::Direct;
    if (listContains(program_->proxy, address)) return Action::Proxy;
    if (isLocalDefault(address)) return Action::Direct;
    return program_->final;
}

WindowsRoutingDomainDecision WindowsWireGuardRoutingRules::domainDecision(std::string_view name) const noexcept
{
    return decision(matchName(name), nullptr);
}

bool WindowsWireGuardRoutingRules::addressExplicitlyBlocked(const WireGuardIpAddress& address,
    const Network network) const noexcept
{
    const auto rows = std::ranges::equal_range(program_->blocked, network, {}, &WindowsRoutingRuleBlock::network);
    const auto key = [](const WireGuardIpAddress& value) { return std::pair(value.family, value.bytes); };
    const auto candidate = std::ranges::upper_bound(rows, key(address), {},
        [&](const auto& row) { return key(row.prefix.address); });
    if (candidate == rows.begin()) return false;
    const auto& row = *std::prev(candidate);
    return !row.fallback && windowsWireGuardRoutingPrefixContains(row.prefix, address);
}

WindowsRoutingNameMatches WindowsWireGuardRoutingRules::matchName(std::string_view name) const noexcept
{
    try {
        if (name.ends_with('.')) name.remove_suffix(1U);
        if (name.empty() || name.size() > MaximumSplitTunnelDomainBytes) return {.failed = true};
        const auto lower = lowercase(name);
        const std::basic_string<UChar> utf16(lower.begin(), lower.end());
        WindowsRoutingNameMatches matches;
        for (const auto& rule : program_->domains) {
            auto& index = matches.indices[static_cast<std::size_t>(rule.network)];
            if (index != MaximumRoutingRules) continue;
            const auto matched = rule.matches(lower, utf16);
            if (!matched) return {.failed = true};
            if (!*matched) continue;
            index = rule.index;
            if (rule.network == Network::Any) break;
        }
        return matches;
    } catch (...) { return {.failed = true}; }
}

bool WindowsWireGuardRoutingRules::blocksNameWithoutAddress(const WindowsRoutingNameMatches& name) const noexcept
{
    if (name.failed) return true;
    // Only a preceding forwarding IP rule can turn a local name denial into
    // an allowed answer. In that case consult the VPN resolver first.
    return std::ranges::any_of(name.indices, [&](const auto index) {
        return index < program_->firstIpForwardRule && program_->actions[index] == Action::Block;
    });
}

WindowsRoutingDomainDecision WindowsWireGuardRoutingRules::resolvedDecision(const WindowsRoutingNameMatches& name,
    const WireGuardIpAddress& address) const noexcept
{
    return decision(name, &address);
}

WindowsRoutingDomainDecision WindowsWireGuardRoutingRules::decision(const WindowsRoutingNameMatches& name,
    const WireGuardIpAddress* address) const noexcept
{
    if (name.failed) return {.action = Action::Block, .matchedName = true, .nameBlocked = true};
    if (address && isInfrastructure(*address)) return {Action::Block};
    if (address && addressExplicitlyBlocked(*address, Network::Any)) return {Action::Block};
    auto indices = name.indices;
    const auto any = static_cast<std::size_t>(Network::Any);
    bool matchedName = indices[any] != MaximumRoutingRules;
    if (address) {
        const auto& ip = (address->family == Family::Ipv4 ? program_->v4 : program_->v6).matches(address->bytes);
        matchedName &= indices[any] < ip[any];
        for (std::size_t i = 0U; i < indices.size(); ++i) indices[i] = (std::min)(indices[i], ip[i]);
    }
    const auto tcp = static_cast<std::size_t>(Network::Tcp);
    const auto udp = static_cast<std::size_t>(Network::Udp);
    const auto qualifiedBlock = [&](const std::size_t plane) {
        // Qualified rules can only block. The Any winner already covers
        // all transports unless a qualified winner precedes it.
        return indices[plane] < indices[any];
    };
    const auto action = indices[any] == MaximumRoutingRules ? std::nullopt : std::optional(program_->actions[indices[any]]);
    const bool blockTcp = qualifiedBlock(tcp) || (address && addressExplicitlyBlocked(*address, Network::Tcp));
    const bool blockUdp = qualifiedBlock(udp) || (address && addressExplicitlyBlocked(*address, Network::Udp));
    const bool nameBlocked = (matchedName && action == Action::Block) ||
        (qualifiedBlock(tcp) && indices[tcp] == name.indices[tcp]) ||
        (qualifiedBlock(udp) && indices[udp] == name.indices[udp]);
    // A name cannot install a transport-specific physical route. Keep its
    // allowed transports on the tunnel when a numeric transport block holds.
    if (address && matchedName && action == Action::Direct && (blockTcp || blockUdp) && !nameBlocked)
        return {Action::Proxy, blockTcp, blockUdp, true, false};
    return {action, blockTcp, blockUdp, matchedName, nameBlocked};
}

bool windowsWireGuardRoutingPrefixContains(const WireGuardIpPrefix& prefix, const WireGuardIpAddress& address) noexcept
{
    if (prefix.address.family != address.family || prefix.prefixLength > addressBits(address.family)) return false;
    for (unsigned index = 0U; index < prefix.prefixLength; ++index)
        if (bit(prefix.address.bytes, index) != bit(address.bytes, index)) return false;
    return true;
}

bool windowsWireGuardRoutingIsIpv4Mapped(const WireGuardIpAddress& address) noexcept
{
    const auto& bytes = address.bytes;
    return address.family == Family::Ipv6 && bytes[10] == 0xffU && bytes[11] == 0xffU &&
        std::ranges::all_of(bytes.begin(), bytes.begin() + 10, [](auto byte) { return byte == 0U; });
}

} // namespace devour::agent
