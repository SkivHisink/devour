#include "agent/windows/WindowsProfileDnsPolicy.h"

#ifdef _WIN32

#define NOMINMAX
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>

#include "agent/windows/WindowsLanDns.h"

#include <algorithm>
#include <array>
#include <cstring>
#include <map>
#include <mutex>

namespace devour::agent {
namespace {

using Stage = WindowsProfileDnsStage;
using Result = WindowsProfileDnsResult;
constexpr wchar_t LocalNrpt[] = L"SYSTEM\\CurrentControlSet\\Services\\Dnscache\\Parameters\\DnsPolicyConfig";
constexpr wchar_t GroupNrpt[] = L"SOFTWARE\\Policies\\Microsoft\\Windows NT\\DNSClient\\DnsPolicyConfig";
constexpr wchar_t OwnerValue[] = L"DevourProfileDnsOwner";
constexpr wchar_t Owner[] = L"DevourProfileDnsV1";
constexpr std::wstring_view RuleKeyPrefix = L"{6465766f-7572-4450-";
constexpr DWORD RuleVersion = 2U;
constexpr DWORD GenericDnsOnly = 8U;
constexpr REGSAM RegistryView = KEY_WOW64_64KEY;

std::mutex publicationMutex;
bool reloadPending = false;

struct Key {
    HKEY value{};
    ~Key() { if (value) RegCloseKey(value); }
};

struct Module {
    HMODULE value{};
    ~Module() { if (value) FreeLibrary(value); }
};

struct Service {
    SC_HANDLE value{};
    ~Service() { if (value) CloseServiceHandle(value); }
};

struct Transaction {
    using Create = HANDLE(WINAPI*)(LPSECURITY_ATTRIBUTES, LPGUID, DWORD, DWORD, DWORD, DWORD, LPWSTR);
    using Commit = BOOL(WINAPI*)(HANDLE);
    Module module;
    HANDLE value{INVALID_HANDLE_VALUE};
    Commit commit{};

    ~Transaction() { if (value != INVALID_HANDLE_VALUE) CloseHandle(value); }

    Result open()
    {
        module.value = LoadLibraryExW(L"KtmW32.dll", nullptr, LOAD_LIBRARY_SEARCH_SYSTEM32);
        if (!module.value) return {Stage::TransactionLibrary, GetLastError()};
        const auto library = module.value;
        const auto create = reinterpret_cast<Create>(GetProcAddress(library, "CreateTransaction"));
        if (!create) return {Stage::TransactionEntryPoint, GetLastError()};
        commit = reinterpret_cast<Commit>(GetProcAddress(library, "CommitTransaction"));
        if (!commit) return {Stage::TransactionEntryPoint, GetLastError()};
        value = create(nullptr, nullptr, 0U, 0U, 0U, 0U, nullptr);
        return value == INVALID_HANDLE_VALUE ? Result{Stage::TransactionCreate, GetLastError()} : Result{};
    }
};

std::optional<std::wstring> serverList(std::span<const WireGuardIpAddress> servers, const std::uint32_t scope = 0U)
{
    std::wstring result;
    for (const auto& server : servers) {
        const auto v4 = server.family == WireGuardAddressFamily::Ipv4;
        if (!v4 && server.family != WireGuardAddressFamily::Ipv6) return std::nullopt;
        std::array<wchar_t, INET6_ADDRSTRLEN> text{};
        IN6_ADDR address{};
        std::memcpy(&address, server.bytes.data(), v4 ? 4U : 16U);
        if (!InetNtopW(v4 ? AF_INET : AF_INET6, &address, text.data(), text.size())) return std::nullopt;
        if (!result.empty()) result += L';';
        result += text.data();
        if (windowsLanDnsLinkLocal(server)) {
            if (!scope) return std::nullopt;
            result += L'%';
            result += std::to_wstring(scope);
        }
    }
    return result.empty() ? std::nullopt : std::optional{std::move(result)};
}

bool validNamespace(const std::string_view name)
{
    if (name.empty() || name.size() > 253U) return false;
    auto domain = name;
    if (domain.starts_with("_msdcs.")) domain.remove_prefix(7U);
    std::size_t labelLength = 0U;
    for (const auto c : domain) {
        if (c == '.') {
            if (!labelLength) return false;
            labelLength = 0U;
        } else if ((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-') {
            if (++labelLength > 63U) return false;
        } else return false;
    }
    return labelLength != 0U;
}

std::wstring ruleKey(const std::wstring_view name)
{
    // Distinct from the former inverse DNS GUID range. A collision with an
    // unowned key is refused by the ownership/readback and creation checks.
    std::uint64_t hash = 14695981039346656037ULL;
    for (const auto c : name) { hash ^= static_cast<std::uint16_t>(c); hash *= 1099511628211ULL; }
    std::array<wchar_t, 39U> output{};
    swprintf_s(output.data(), output.size(), L"%.*ls%04x-%012llx}",
        static_cast<int>(RuleKeyPrefix.size()), RuleKeyPrefix.data(),
        static_cast<unsigned>((hash >> 48U) & 0x3fffU) | 0x8000U,
        static_cast<unsigned long long>(hash & 0xffffffffffffULL));
    return output.data();
}

[[nodiscard]] DWORD readValue(const HKEY key, const wchar_t* name, const DWORD expected,
    std::vector<wchar_t>& value)
{
    DWORD kind{}, bytes{};
    auto status = RegQueryValueExW(key, name, nullptr, &kind, nullptr, &bytes);
    if (status != ERROR_SUCCESS) return status;
    if (kind != expected || !bytes || bytes > 65536U || bytes % sizeof(wchar_t)) return ERROR_INVALID_DATA;
    value.resize(bytes / sizeof(wchar_t));
    status = RegQueryValueExW(key, name, nullptr, &kind, reinterpret_cast<BYTE*>(value.data()), &bytes);
    if (status != ERROR_SUCCESS) return status;
    if (kind != expected || !bytes || bytes % sizeof(wchar_t)) return ERROR_INVALID_DATA;
    value.resize(bytes / sizeof(wchar_t));
    return value.back() == 0 ? ERROR_SUCCESS : ERROR_INVALID_DATA;
}

[[nodiscard]] DWORD readOwner(const HKEY key, bool& owned)
{
    std::vector<wchar_t> value;
    const auto result = readValue(key, OwnerValue, REG_SZ, value);
    if (result == ERROR_FILE_NOT_FOUND || result == ERROR_INVALID_DATA) { owned = false; return ERROR_SUCCESS; }
    if (result != ERROR_SUCCESS) return result;
    owned = windowsOwnsProfileDnsRule({value.data(), value.size() - 1U});
    return ERROR_SUCCESS;
}

bool hasValue(const HKEY key, const wchar_t* name, const DWORD kind, const std::wstring_view expected,
    const std::size_t terminators)
{
    std::vector<wchar_t> actual;
    return readValue(key, name, kind, actual) == ERROR_SUCCESS && actual.size() == expected.size() + terminators &&
        std::equal(expected.begin(), expected.end(), actual.begin()) &&
        std::ranges::all_of(std::span{actual}.last(terminators), [](wchar_t c) { return c == 0; });
}

bool hasNumber(const HKEY key, const wchar_t* name, const DWORD expected)
{
    DWORD kind{}, actual{}, bytes = sizeof(actual);
    return RegQueryValueExW(key, name, nullptr, &kind, reinterpret_cast<BYTE*>(&actual), &bytes) == ERROR_SUCCESS &&
        kind == REG_DWORD && bytes == sizeof(actual) && actual == expected;
}

Result admitGroupPolicy()
{
    Key root;
    const auto opened = RegOpenKeyExW(HKEY_LOCAL_MACHINE, GroupNrpt, 0U, KEY_ENUMERATE_SUB_KEYS | RegistryView, &root.value);
    if (opened == ERROR_FILE_NOT_FOUND || opened == ERROR_PATH_NOT_FOUND) return {};
    if (opened != ERROR_SUCCESS) return {Stage::GroupRead, static_cast<DWORD>(opened)};
    DWORD children{};
    const auto result = RegQueryInfoKeyW(root.value, nullptr, nullptr, nullptr, &children,
        nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr);
    if (result != ERROR_SUCCESS) return {Stage::GroupRead, static_cast<DWORD>(result)};
    return children ? Result{Stage::GroupPolicy, ERROR_ACCESS_DISABLED_BY_POLICY} : Result{};
}

struct LocalRows {
    std::vector<std::wstring> keys;
    bool identical{true};
};

using DesiredRows = std::map<std::wstring, WindowsProfileDnsRule>;

Result readLocal(const DesiredRows& desired, LocalRows& rows, const HANDLE transaction = nullptr)
{
    Key root;
    const auto open = [&](HKEY key, const wchar_t* name, const REGSAM access, Key& result) {
        return transaction
            ? RegOpenKeyTransactedW(key, name, 0U, access | RegistryView, &result.value, transaction, nullptr)
            : RegOpenKeyExW(key, name, 0U, access | RegistryView, &result.value);
    };
    const auto opened = open(HKEY_LOCAL_MACHINE, LocalNrpt, KEY_ENUMERATE_SUB_KEYS, root);
    if (opened == ERROR_FILE_NOT_FOUND || opened == ERROR_PATH_NOT_FOUND) {
        rows.identical = desired.empty();
        return {};
    }
    if (opened != ERROR_SUCCESS) return {Stage::LocalRead, static_cast<DWORD>(opened)};
    for (DWORD index = 0U; index < 4096U; ++index) {
        std::array<wchar_t, 256> name{};
        auto characters = static_cast<DWORD>(name.size());
        const auto enumerated = RegEnumKeyExW(root.value, index, name.data(), &characters, nullptr, nullptr, nullptr, nullptr);
        if (enumerated == ERROR_NO_MORE_ITEMS) {
            rows.identical = rows.identical && rows.keys.size() == desired.size();
            return {};
        }
        if (enumerated != ERROR_SUCCESS) return {Stage::LocalRead, static_cast<DWORD>(enumerated)};
        if (!std::wstring_view(name.data(), characters).starts_with(RuleKeyPrefix)) {
            if (!desired.empty()) return {Stage::ForeignRule, ERROR_ALREADY_EXISTS};
            continue;
        }
        Key child;
        const auto status = open(root.value, name.data(), KEY_QUERY_VALUE, child);
        if (status != ERROR_SUCCESS) return {Stage::LocalRead, static_cast<DWORD>(status)};
        bool owned{};
        if (const auto owner = readOwner(child.value, owned); owner != ERROR_SUCCESS) return {Stage::LocalRead, owner};
        if (!owned) {
            // A more-specific foreign rule could steer queries to a LAN DNS
            // exception. Keep it intact and decline ownership of the root.
            if (!desired.empty()) return {Stage::ForeignRule, ERROR_ALREADY_EXISTS};
            continue;
        }
        rows.keys.emplace_back(name.data(), characters);
        const auto expected = desired.find(rows.keys.back());
        rows.identical = rows.identical && expected != desired.end() &&
            hasValue(child.value, L"Name", REG_MULTI_SZ, expected->second.name, 2U) &&
            hasValue(child.value, L"GenericDNSServers", REG_SZ, expected->second.servers, 1U) &&
            hasNumber(child.value, L"Version", RuleVersion) && hasNumber(child.value, L"ConfigOptions", GenericDnsOnly);
    }
    return {Stage::LocalRead, ERROR_BUFFER_OVERFLOW};
}

DWORD writeString(const HKEY key, const wchar_t* name, const std::wstring& value, const DWORD kind, const DWORD extra)
{
    return RegSetValueExW(key, name, 0U, kind, reinterpret_cast<const BYTE*>(value.c_str()),
        static_cast<DWORD>((value.size() + extra) * sizeof(wchar_t)));
}

DWORD writeNumber(const HKEY key, const wchar_t* name, const DWORD value)
{
    return RegSetValueExW(key, name, 0U, REG_DWORD, reinterpret_cast<const BYTE*>(&value), sizeof(value));
}

Result writeRule(const Transaction& transaction, const HKEY root, const std::wstring& keyName,
    const WindowsProfileDnsRule& row)
{
    Key key;
    DWORD disposition{};
    const auto opened = RegCreateKeyTransactedW(root, keyName.c_str(), 0U, nullptr, REG_OPTION_VOLATILE,
        KEY_SET_VALUE | KEY_QUERY_VALUE | RegistryView, nullptr, &key.value, &disposition, transaction.value, nullptr);
    if (opened != ERROR_SUCCESS) return {Stage::CreateRule, static_cast<DWORD>(opened)};
    if (disposition != REG_CREATED_NEW_KEY) {
        bool owned{};
        if (const auto owner = readOwner(key.value, owned); owner != ERROR_SUCCESS) return {Stage::LocalRead, owner};
        if (!owned) return {Stage::CreateRule, ERROR_ALREADY_EXISTS};
    }
    auto code = writeString(key.value, OwnerValue, Owner, REG_SZ, 1U);
    if (code != ERROR_SUCCESS) return {Stage::WriteOwner, code};
    code = writeString(key.value, L"GenericDNSServers", row.servers, REG_SZ, 1U);
    if (code != ERROR_SUCCESS) return {Stage::WriteServers, code};
    code = writeNumber(key.value, L"Version", RuleVersion);
    if (code != ERROR_SUCCESS) return {Stage::WriteVersion, code};
    code = writeNumber(key.value, L"ConfigOptions", GenericDnsOnly);
    if (code != ERROR_SUCCESS) return {Stage::WriteOptions, code};
    auto names = row.name;
    names.push_back(0);
    code = writeString(key.value, L"Name", names, REG_MULTI_SZ, 1U);
    return code == ERROR_SUCCESS ? Result{} : Result{Stage::WriteNamespace, code};
}

Result reloadDns()
{
    const Service manager{OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT)};
    if (!manager.value) return {Stage::OpenServiceManager, GetLastError()};
    const Service dns{OpenServiceW(manager.value, L"Dnscache", SERVICE_PAUSE_CONTINUE | SERVICE_QUERY_STATUS)};
    if (!dns.value) return {Stage::OpenDnsService, GetLastError()};
    SERVICE_STATUS status{};
    if (!ControlService(dns.value, SERVICE_CONTROL_PARAMCHANGE, &status)) return {Stage::ReloadDns, GetLastError()};
    const Module library{LoadLibraryExW(L"dnsapi.dll", nullptr, LOAD_LIBRARY_SEARCH_SYSTEM32)};
    if (!library.value) return {Stage::LoadDnsApi, GetLastError()};
    using Flush = BOOL(WINAPI*)();
    const auto module = library.value;
    const auto flush = reinterpret_cast<Flush>(GetProcAddress(module, "DnsFlushResolverCache"));
    if (!flush) return {Stage::LoadFlushFunction, GetLastError()};
    if (!flush()) return {Stage::FlushDns, GetLastError()};
    return {};
}

Result update(const std::span<const WindowsProfileDnsRule> rules, const bool forceReload)
{
    const std::scoped_lock lock(publicationMutex);
    DesiredRows desired;
    for (const auto& row : rules) {
        if (!desired.emplace(ruleKey(row.name), row).second) return {Stage::CreateRule, ERROR_DUP_NAME};
    }
    if (!desired.empty()) {
        if (const auto status = admitGroupPolicy(); !status) return status;
    }
    LocalRows rows;
    if (const auto status = readLocal(desired, rows); !status) return status;
    if (!rows.identical) {
        Transaction transaction;
        if (const auto status = transaction.open(); !status) return status;
        // Recheck each target's exact ownership inside the write transaction.
        rows = {};
        if (const auto status = readLocal(desired, rows, transaction.value); !status) return status;
        for (const auto& key : rows.keys) {
            if (desired.contains(key)) continue;
            const auto path = std::wstring(LocalNrpt) + L'\\' + key;
            const auto status = RegDeleteKeyTransactedW(HKEY_LOCAL_MACHINE, path.c_str(), RegistryView, 0U, transaction.value, nullptr);
            if (status != ERROR_SUCCESS) return {Stage::DeleteRule, static_cast<DWORD>(status)};
        }
        // Only the owned child rules have connection lifetime. Create a
        // missing shared parent separately so it remains nonvolatile.
        Key nrptRoot;
        if (!desired.empty()) {
            const auto opened = RegCreateKeyTransactedW(HKEY_LOCAL_MACHINE, LocalNrpt, 0U, nullptr, REG_OPTION_NON_VOLATILE,
                KEY_CREATE_SUB_KEY | RegistryView, nullptr, &nrptRoot.value, nullptr, transaction.value, nullptr);
            if (opened != ERROR_SUCCESS) return {Stage::CreateRule, static_cast<DWORD>(opened)};
        }
        for (const auto& [key, row] : desired) {
            if (const auto status = writeRule(transaction, nrptRoot.value, key, row); !status) return status;
        }
        if (!transaction.commit(transaction.value)) return {Stage::Commit, GetLastError()};
        reloadPending = true;
    }
    if (!reloadPending && !forceReload) return {};
    const auto status = reloadDns();
    reloadPending = !status;
    return status;
}

} // namespace

bool windowsOwnsProfileDnsRule(const std::wstring_view marker) noexcept
{
    return marker == Owner;
}

std::optional<std::vector<WindowsProfileDnsRule>> makeWindowsProfileDnsRules(
    std::span<const WireGuardIpAddress> profileServers, std::span<const WindowsLanDnsBinding> lanBindings, const bool loopback)
{
    if (profileServers.empty() || profileServers.size() > MaximumWireGuardDnsServers) return std::nullopt;
    const auto profile = loopback ? std::optional<std::wstring>{L"127.0.0.1"} : serverList(profileServers);
    if (!profile) return std::nullopt;
    std::map<std::wstring, std::wstring> namespaces{{L".", *profile}};
    for (const auto& lan : lanBindings) {
        if (!lan.interfaceLuid || !lan.interfaceIndex || lan.servers.size() > MaximumWindowsLanDnsServers ||
            lan.namespaces.size() > MaximumWindowsLanDnsNamespaces) return std::nullopt;
        // Keep suffix rows even when the listener owns upstream selection.
        // Windows DNS Client uses suffix rules when expanding short names.
        const auto servers = loopback ? profile : serverList(lan.servers, lan.interfaceIndex);
        if (!servers) return std::nullopt;
        for (const auto& domain : lan.namespaces) {
            if (!validNamespace(domain)) return std::nullopt;
            const std::wstring name(domain.begin(), domain.end());
            namespaces.try_emplace(name, *servers);
            namespaces.try_emplace(L"." + name, *servers);
        }
    }
    std::vector<WindowsProfileDnsRule> result;
    result.reserve(namespaces.size());
    for (auto& [name, servers] : namespaces) result.push_back({name, std::move(servers)});
    return result;
}

WindowsProfileDnsResult WindowsProfileDnsPolicy::publish(std::span<const WireGuardIpAddress> profileServers,
    std::span<const WindowsLanDnsBinding> lanBindings, const bool loopback) noexcept
{
    try {
        const auto rules = makeWindowsProfileDnsRules(profileServers, lanBindings, loopback);
        return rules ? update(*rules, false) : Result{Stage::InvalidBinding, ERROR_INVALID_PARAMETER};
    } catch (...) { return {Stage::Unexpected, ERROR_UNHANDLED_EXCEPTION}; }
}

WindowsProfileDnsResult WindowsProfileDnsPolicy::clear() noexcept
{
    try { return update({}, false); }
    catch (...) { return {Stage::Unexpected, ERROR_UNHANDLED_EXCEPTION}; }
}

WindowsProfileDnsResult WindowsProfileDnsPolicy::cleanup() noexcept
{
    try { return update({}, true); }
    catch (...) { return {Stage::Unexpected, ERROR_UNHANDLED_EXCEPTION}; }
}

} // namespace devour::agent

#endif
