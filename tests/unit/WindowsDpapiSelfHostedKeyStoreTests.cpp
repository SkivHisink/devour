#include "client/WindowsDpapiSelfHostedKeyStore.h"

#ifdef _WIN32

#include "client/SelfHostedKeyCatalogCodec.h"

#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <Windows.h>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <functional>
#include <future>
#include <iostream>
#include <initializer_list>
#include <iterator>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace {

using namespace devour::client;
using Error = SelfHostedKeyStoreError;

constexpr std::string_view CatalogId = "11111111-1111-4111-8111-111111111111";
constexpr std::string_view OtherId = "22222222-2222-4222-8222-222222222222";
constexpr std::string_view KeyId = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa";
constexpr std::string_view Link = "trojan://synthetic-store-test-password@entry.example:443#Synthetic%20key";

void expect(const bool condition, const std::string_view message)
{
    if (!condition) throw std::runtime_error(std::string(message));
}

class TemporaryDirectory final {
public:
    TemporaryDirectory()
    {
        static std::atomic<std::uint64_t> sequence{0U};
        const auto unique = static_cast<std::uint64_t>(
            std::chrono::steady_clock::now().time_since_epoch().count()) +
            sequence.fetch_add(1U, std::memory_order_relaxed);
        // The build harness sets TEMP/TMP inside this checkout. Never let a
        // missing harness redirect these fixtures to real app data.
        const auto temporary = std::filesystem::temp_directory_path();
        auto workspace = std::filesystem::current_path();
        for (std::size_t parent = 0U; parent < 4U &&
             !std::filesystem::is_regular_file(workspace / "src" / "client" / "SelfHostedKeyCatalog.h"); ++parent) {
            workspace = workspace.parent_path();
        }
        expect(std::filesystem::is_regular_file(workspace / "src" / "client" / "SelfHostedKeyCatalog.h"),
            "client test workspace could not be located");
        const auto relative = temporary.lexically_relative(workspace);
        expect(!relative.empty() && !relative.is_absolute() &&
            *relative.begin() != "..", "TEMP/TMP must be inside the client test workspace");
        path_ = temporary / ("devour-self-hosted-key-tests-" + std::to_string(unique));
        std::filesystem::create_directories(path_);
    }
    TemporaryDirectory(const TemporaryDirectory&) = delete;
    TemporaryDirectory& operator=(const TemporaryDirectory&) = delete;
    ~TemporaryDirectory()
    {
        std::error_code ignored;
        std::filesystem::remove_all(path_, ignored);
    }
    [[nodiscard]] const std::filesystem::path& path() const noexcept { return path_; }
private:
    std::filesystem::path path_;
};

SelfHostedKeyCatalog fixture(const std::string_view label = "Synthetic group")
{
    SelfHostedKeyCatalog result;
    expect(result.importKey(CatalogId, KeyId, Link) == SelfHostedKeyError::None,
        "synthetic fixture failed to import");
    expect(result.renameServer(CatalogId, label) == SelfHostedKeyError::None,
        "synthetic fixture group rename failed");
    expect(result.advanceRevision() && result.advanceRevision(),
        "synthetic fixture stage revision could not advance");
    return result;
}

bool exactFixture(const SelfHostedKeyStoreLoad& loaded, const std::string_view group = "Synthetic group")
{
    if (!loaded.loaded() || loaded.catalog->size() != 1U || loaded.catalog->revision() != 2U) return false;
    const auto prepared = loaded.catalog->prepareConnection(KeyId,
        {ConnectionSourceKind::SelfHosted, std::string(CatalogId)});
    return prepared && prepared->metadata.serverLabel == group &&
        prepared->metadata.label == "Synthetic key" && prepared->metadata.protocol == "trojan" &&
        !loaded.catalog->prepareConnection(KeyId,
            {ConnectionSourceKind::Operator, "operator-exit"});
}

Error seed(WindowsDpapiSelfHostedKeyStore& store, const SelfHostedKeyCatalog& catalog)
{
    return store.mutate([&](auto& current) {
        if (current.appendKeys(catalog) != SelfHostedKeyError::None) return false;
        while (current.revision() < catalog.revision())
            if (!current.advanceRevision()) return false;
        return true;
    }).error;
}

void freshRoundTripOverwriteAndEmptyPersist()
{
    TemporaryDirectory temporary;
    WindowsDpapiSelfHostedKeyStore store(temporary.path(), std::string(CatalogId));
    expect(store.load().error == Error::NotFound, "fresh store was not empty");
    auto original = fixture();
    expect(seed(store, original) == Error::None && exactFixture(store.load()),
        "protected key catalog did not round-trip");
    expect(store.mutate([](auto& current) {
        return current.renameKey(KeyId, "Renamed key") == SelfHostedKeyError::None;
    }).loaded(), "renamed key was not saved");
    WindowsDpapiSelfHostedKeyStore reopened(temporary.path(), std::string(CatalogId));
    auto loaded = reopened.load();
    expect(loaded.loaded() && loaded.catalog->keys().front().label == "Renamed key",
        "new store object forgot renamed key");
    expect(store.mutate([](auto& current) { return current.removeKey(KeyId); }).loaded(),
        "key deletion could not be saved");
    loaded = reopened.load();
    expect(loaded.loaded() && loaded.catalog->size() == 0U && loaded.catalog->revision() == 2U,
        "empty saved pool reintroduced a deleted key or reset its revision");
}

std::vector<std::uint8_t> readBytes(const std::filesystem::path& path)
{
    std::ifstream input(path, std::ios::binary);
    return {std::istreambuf_iterator<char>(input), std::istreambuf_iterator<char>()};
}

void opaqueTamperAndIdentityBinding()
{
    TemporaryDirectory temporary;
    WindowsDpapiSelfHostedKeyStore store(temporary.path(), std::string(CatalogId));
    auto catalog = fixture();
    expect(seed(store, catalog) == Error::None, "unable to write opacity fixture");
    const auto path = temporary.path() / "self-hosted-keys.dpapi";
    auto protectedBytes = readBytes(path);
    const std::string text(protectedBytes.begin(), protectedBytes.end());
    for (const std::string_view privateText : std::initializer_list<std::string_view>{
        "synthetic-store-test-password", "entry.example",
        "Synthetic key", "Synthetic group", CatalogId, KeyId, "RBSHKEYS"}) {
        expect(text.find(privateText) == std::string::npos,
            "DPAPI file exposed private catalog plaintext");
    }
    WindowsDpapiSelfHostedKeyStore wrongIdentity(temporary.path(), std::string(OtherId));
    expect(wrongIdentity.load().error == Error::UnprotectFailure,
        "different catalog identity decrypted the file");
    expect(!protectedBytes.empty(), "protected record was empty");
    protectedBytes.back() ^= 0x80U;
    {
        std::ofstream output(path, std::ios::binary | std::ios::trunc);
        output.write(reinterpret_cast<const char*>(protectedBytes.data()),
            static_cast<std::streamsize>(protectedBytes.size()));
    }
    const auto corrupted = store.load();
    expect(!corrupted.loaded() && !corrupted.catalog && corrupted.error == Error::UnprotectFailure,
        "tampered record returned partial keys or fresh authority");
    expect(store.mutate([](auto& current) { current.clear(); return true; }).error == Error::UnprotectFailure &&
        readBytes(path) == protectedBytes, "mutation overwrote a corrupt catalog with fresh authority");
}

void boundedReadAndStorageFailure()
{
    TemporaryDirectory temporary;
    WindowsDpapiSelfHostedKeyStore store(temporary.path(), std::string(CatalogId));
    {
        std::ofstream output(temporary.path() / "self-hosted-keys.dpapi", std::ios::binary);
        output.seekp(static_cast<std::streamoff>(MaximumSelfHostedCatalogBytes + 64U * 1024U));
        output.put('x');
    }
    const auto oversized = store.load();
    expect(!oversized.catalog && oversized.error == Error::ReadFailure,
        "oversize ciphertext was read or treated as an empty catalog");
    const auto fileRoot = temporary.path() / "file-root";
    { std::ofstream marker(fileRoot); marker << "synthetic"; }
    WindowsDpapiSelfHostedKeyStore unavailable(fileRoot, std::string(CatalogId));
    auto catalog = fixture();
    expect(unavailable.load().error != Error::None && seed(unavailable, catalog) != Error::None,
        "unavailable root degraded to in-memory success");
    bool invalid = false;
    try { WindowsDpapiSelfHostedKeyStore rejected(temporary.path(), "not-a-uuid"); }
    catch (const std::invalid_argument&) { invalid = true; }
    expect(invalid, "invalid store identity reached DPAPI");
    invalid = false;
    try { WindowsDpapiSelfHostedKeyStore rejected(std::filesystem::path("relative"), std::string(CatalogId)); }
    catch (const std::invalid_argument&) { invalid = true; }
    expect(invalid, "relative store root was accepted");
}

void concurrentMutationsPreserveKeysAndReserveUniqueRevisions()
{
    TemporaryDirectory temporary;
    WindowsDpapiSelfHostedKeyStore first(temporary.path(), std::string(CatalogId));
    WindowsDpapiSelfHostedKeyStore second(temporary.path(), std::string(CatalogId));
    auto one = std::async(std::launch::async, [&] { return first.mutate([](auto& current) {
        return current.importKey(CatalogId, KeyId, Link) == SelfHostedKeyError::None &&
            current.advanceRevision();
    }); });
    auto two = std::async(std::launch::async, [&] { return second.mutate([](auto& current) {
        return current.importKey(OtherId, OtherId, Link) == SelfHostedKeyError::None &&
            current.advanceRevision();
    }); });
    auto firstResult = one.get();
    auto secondResult = two.get();
    expect(firstResult.loaded() && secondResult.loaded(), "concurrent mutation failed");
    expect(firstResult.catalog->revision() != secondResult.catalog->revision(),
        "concurrent sessions reserved the same admission revision");
    const auto loaded = first.load();
    expect(loaded.loaded() && loaded.catalog->size() == 2U && loaded.catalog->revision() == 2U &&
        loaded.catalog->prepareConnection(KeyId, {ConnectionSourceKind::SelfHosted, std::string(CatalogId)}) &&
        loaded.catalog->prepareConnection(OtherId, {ConnectionSourceKind::SelfHosted, std::string(OtherId)}),
        "concurrent mutation lost another session's keys or revision");
}

void rejectedMutationNeverPersistsPartialKeysOrRevisionRollback()
{
    TemporaryDirectory temporary;
    WindowsDpapiSelfHostedKeyStore store(temporary.path(), std::string(CatalogId));
    auto catalog = fixture();
    expect(seed(store, catalog) == Error::None, "mutation rejection fixture failed");
    const auto path = temporary.path() / "self-hosted-keys.dpapi";
    const auto before = readBytes(path);
    expect(store.mutate([](auto& current) {
        current.clear();
        return false;
    }).error == Error::MutationRejected && readBytes(path) == before && exactFixture(store.load()),
        "rejected mutation published a partial catalog");
    expect(store.mutate([](auto& current) {
        current = SelfHostedKeyCatalog{};
        return true;
    }).error == Error::MutationRejected && readBytes(path) == before && exactFixture(store.load()),
        "catalog replacement rolled the admission revision backwards");
    expect(store.mutate([](auto& current) { current.clear(); return true; }).loaded(),
        "atomic catalog clear failed");
    const auto cleared = store.load();
    expect(cleared.loaded() && cleared.catalog->size() == 0U && cleared.catalog->revision() == 2U,
        "atomic clear reset the admission revision");
}

void separateProcessCanReopen()
{
    TemporaryDirectory temporary;
    WindowsDpapiSelfHostedKeyStore store(temporary.path(), std::string(CatalogId));
    auto catalog = fixture();
    expect(seed(store, catalog) == Error::None, "restart fixture failed to save");
    wchar_t executable[32768]{};
    const auto length = GetModuleFileNameW(nullptr, executable, 32768U);
    expect(length > 0U && length < 32768U, "test executable path unavailable");
    std::wstring command = L"\"" + std::wstring(executable, length) +
        L"\" --read-protected-catalog \"" + temporary.path().native() + L"\"";
    STARTUPINFOW startup{};
    startup.cb = sizeof(startup);
    PROCESS_INFORMATION process{};
    expect(CreateProcessW(executable, command.data(), nullptr, nullptr, FALSE, CREATE_NO_WINDOW,
        nullptr, nullptr, &startup, &process) != FALSE, "synthetic restart process failed to start");
    const auto wait = WaitForSingleObject(process.hProcess, 30000U);
    DWORD exitCode = 1U;
    const bool exited = wait == WAIT_OBJECT_0 && GetExitCodeProcess(process.hProcess, &exitCode);
    if (wait == WAIT_TIMEOUT) {
        TerminateProcess(process.hProcess, 1U);
        WaitForSingleObject(process.hProcess, 5000U);
    }
    CloseHandle(process.hThread);
    CloseHandle(process.hProcess);
    expect(exited && exitCode == 0U, "separate process could not recover exact protected catalog");
}

} // namespace

int wmain(const int argc, wchar_t** argv)
{
    if (argc == 3 && std::wstring_view(argv[1]) == L"--read-protected-catalog") {
        WindowsDpapiSelfHostedKeyStore store{std::filesystem::path(argv[2]), std::string(CatalogId)};
        return exactFixture(store.load()) ? 0 : 1;
    }
    const std::vector<std::pair<std::string, std::function<void()>>> tests{
        {"round trip rename deletion and empty catalog", freshRoundTripOverwriteAndEmptyPersist},
        {"opaque ciphertext tamper and catalog identity", opaqueTamperAndIdentityBinding},
        {"bounded input unavailable paths and constructor", boundedReadAndStorageFailure},
        {"concurrent mutations preserve keys and unique revisions", concurrentMutationsPreserveKeysAndReserveUniqueRevisions},
        {"rejected mutations and clear preserve durable revision", rejectedMutationNeverPersistsPartialKeysOrRevisionRollback},
        {"separate process restart restores keys", separateProcessCanReopen},
    };
    std::size_t passed = 0U;
    for (const auto& [name, test] : tests) {
        try { test(); ++passed; std::cout << "[PASS] " << name << '\n'; }
        catch (const std::exception& error) { std::cerr << "[FAIL] " << name << ": " << error.what() << '\n'; }
    }
    std::cout << passed << '/' << tests.size() << " tests passed\n";
    return passed == tests.size() ? 0 : 1;
}

#endif
