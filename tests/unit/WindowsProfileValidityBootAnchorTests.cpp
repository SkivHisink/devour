#include "agent/windows/WindowsProfileValidityBootAnchor.h"
#include "agent/windows/WindowsProcessIdentity.h"

#ifdef _WIN32

#include <bcrypt.h>
#include <sddl.h>

#include <algorithm>
#include <array>
#include <barrier>
#include <cstddef>
#include <functional>
#include <iostream>
#include <optional>
#include <stdexcept>
#include <string>
#include <string_view>
#include <thread>
#include <utility>
#include <vector>

namespace {

using devour::agent::WindowsProfileValidityBootAnchor;

void expect(const bool condition, const std::string& message)
{
    if (!condition) {
        throw std::runtime_error(message);
    }
}

[[nodiscard]] std::wstring randomSuffix()
{
    std::array<UCHAR, 32U> bytes{};
    expect(BCryptGenRandom(nullptr, bytes.data(), static_cast<ULONG>(bytes.size()),
                          BCRYPT_USE_SYSTEM_PREFERRED_RNG) >= 0,
           "cannot generate isolated registry fixture name");
    constexpr std::wstring_view Hex = L"0123456789abcdef";
    std::wstring suffix;
    for (const UCHAR byte : bytes) {
        suffix.push_back(Hex[byte >> 4U]);
        suffix.push_back(Hex[byte & 15U]);
    }
    return suffix;
}

[[nodiscard]] std::wstring fixtureSecurityDescriptor()
{
    const auto sid = devour::agent::currentProcessUserSid();
    expect(sid.has_value(), "cannot read fixture owner SID");
    return L"D:P(A;;KA;;;" + *sid + L")";
}

class Fixture final {
public:
    Fixture()
        : path_(std::wstring(WindowsProfileValidityBootAnchor::TestKeyPrefix) +
                randomSuffix())
        , descriptor_(fixtureSecurityDescriptor())
    {
    }
    Fixture(const Fixture&) = delete;
    Fixture& operator=(const Fixture&) = delete;
    ~Fixture()
    {
        // One generated HKCU leaf only; production HKLM is never touched.
        RegDeleteKeyExW(HKEY_CURRENT_USER, path_.c_str(), KEY_WOW64_64KEY, 0U);
    }

    [[nodiscard]] WindowsProfileValidityBootAnchor source() const
    {
        return {HKEY_CURRENT_USER, path_, descriptor_};
    }

    [[nodiscard]] const std::wstring& path() const noexcept { return path_; }
    [[nodiscard]] const std::wstring& descriptor() const noexcept { return descriptor_; }

    void seed(std::wstring marker) const
    {
        PSECURITY_DESCRIPTOR descriptor = nullptr;
        expect(ConvertStringSecurityDescriptorToSecurityDescriptorW(
                   descriptor_.c_str(), SDDL_REVISION_1, &descriptor, nullptr) != FALSE,
               "cannot build registry fixture descriptor");
        SECURITY_ATTRIBUTES attributes{};
        attributes.nLength = static_cast<DWORD>(sizeof(attributes));
        attributes.lpSecurityDescriptor = descriptor;
        HKEY key = nullptr;
        DWORD disposition = 0U;
        const auto status = RegCreateKeyExW(
            HKEY_CURRENT_USER, path_.c_str(), 0U, marker.data(), REG_OPTION_VOLATILE,
            KEY_QUERY_VALUE | KEY_WOW64_64KEY, &attributes, &key, &disposition);
        LocalFree(descriptor);
        if (key != nullptr) {
            RegCloseKey(key);
        }
        expect(status == ERROR_SUCCESS && disposition == REG_CREATED_NEW_KEY,
               "cannot seed isolated registry marker");
    }

    [[nodiscard]] std::wstring readClass() const
    {
        HKEY key = nullptr;
        expect(RegOpenKeyExW(HKEY_CURRENT_USER, path_.c_str(), 0U,
                             KEY_QUERY_VALUE | KEY_WOW64_64KEY, &key) == ERROR_SUCCESS,
               "cannot inspect registry fixture");
        std::array<wchar_t, 256U> buffer{};
        DWORD length = static_cast<DWORD>(buffer.size());
        DWORD values = 0U;
        DWORD subkeys = 0U;
        const auto status = RegQueryInfoKeyW(
            key, buffer.data(), &length, nullptr, &subkeys, nullptr, nullptr,
            &values, nullptr, nullptr, nullptr, nullptr);
        RegCloseKey(key);
        expect(status == ERROR_SUCCESS && subkeys == 0U && values == 0U,
               "marker gained separate values/subkeys or cannot be read");
        return std::wstring(buffer.data(), length);
    }

private:
    std::wstring path_;
    std::wstring descriptor_;
};

void detectsProcessAccountWithoutRegistryMutation()
{
    const auto sid = devour::agent::currentProcessUserSid();
    const auto system = devour::agent::isWindowsCurrentProcessLocalSystem();
    expect(sid.has_value() && system.has_value(), "process account query failed");
    expect(*system == (*sid == L"S-1-5-18"),
           "LocalSystem detection confused account identity and group membership");
}

void publishesExactStableMarker()
{
    Fixture fixture;
    const auto first = fixture.source().readOrCreate();
    expect(first.has_value() && first->size() == 64U &&
               std::ranges::all_of(*first, [](const char character) {
                   return (character >= '0' && character <= '9') ||
                       (character >= 'a' && character <= 'f');
               }),
           "new marker is not canonical 256-bit lowercase hex");
    const auto stored = fixture.readClass();
    std::string encoded;
    encoded.reserve(stored.size());
    for (const wchar_t character : stored) {
        encoded.push_back(static_cast<char>(character));
    }
    expect(encoded == *first,
           "returned anchor differs from the atomically published class");
    for (unsigned iteration = 0U; iteration < 32U; ++iteration) {
        expect(fixture.source().readOrCreate() == first,
               "reopening restarted the boot anchor");
    }
    Fixture independent;
    expect(independent.source().readOrCreate() != first,
           "different boot-marker locations reused an anchor");
}

void concurrentCreatorsObserveOneCompleteMarker()
{
    Fixture fixture;
    constexpr std::size_t Count = 16U;
    std::barrier ready(static_cast<std::ptrdiff_t>(Count));
    std::array<std::optional<std::string>, Count> results{};
    std::vector<std::jthread> threads;
    threads.reserve(Count);
    for (std::size_t index = 0U; index < Count; ++index) {
        threads.emplace_back([&, index] {
            ready.arrive_and_wait();
            results[index] = fixture.source().readOrCreate();
        });
    }
    threads.clear();
    expect(results.front().has_value(), "winning creator failed to publish marker");
    for (const auto& result : results) {
        expect(result == results.front(),
               "concurrent creation observed an absent, partial, or replaced marker");
    }
    expect(fixture.source().readOrCreate() == results.front(),
           "concurrent creators did not retain the common winner");
}

void existingCanonicalMarkerIsNeverReplaced()
{
    Fixture fixture;
    const std::wstring seeded(64U, L'a');
    fixture.seed(seeded);
    expect(fixture.source().readOrCreate() ==
               std::optional<std::string>(std::string(64U, 'a')),
           "valid existing marker was replaced by a fresh random candidate");
    expect(fixture.readClass() == seeded, "existing canonical class was modified");
}

void malformedExistingMarkersFailClosedWithoutRepair()
{
    const std::vector<std::wstring> malformed{
        L"", std::wstring(63U, L'a'), std::wstring(65U, L'a'),
        std::wstring(64U, L'A'), std::wstring(64U, L'g'),
        std::wstring(32U, L'a') + L"-" + std::wstring(31U, L'a'),
    };
    for (const auto& marker : malformed) {
        Fixture fixture;
        fixture.seed(marker);
        expect(!fixture.source().readOrCreate().has_value(),
               "malformed registry class was accepted as a boot anchor");
        expect(!fixture.source().readOrCreate().has_value(),
               "reopening repaired a rejected marker");
        expect(fixture.readClass() == marker,
               "rejected marker was overwritten instead of failing closed");
    }
}

void fixtureInjectionCannotSelectMachineOrUnrelatedKeys()
{
    Fixture fixture;
    for (const auto& [root, path] : std::vector<std::pair<HKEY, std::wstring>>{
             {HKEY_LOCAL_MACHINE, fixture.path()},
             {HKEY_CURRENT_USER, L"SOFTWARE\\Devour.ProfileValidityBoot.v1"},
             {HKEY_CURRENT_USER, fixture.path() + L"\\child"},
         }) {
        bool rejected = false;
        try {
            const WindowsProfileValidityBootAnchor source(root, path, fixture.descriptor());
            static_cast<void>(source);
        } catch (const std::invalid_argument&) {
            rejected = true;
        }
        expect(rejected, "test injection selected a production/unrelated registry key");
    }
}

void invalidDescriptorDoesNotCreateMarker()
{
    Fixture fixture;
    const WindowsProfileValidityBootAnchor source(
        HKEY_CURRENT_USER, fixture.path(), L"invalid security descriptor");
    expect(!source.readOrCreate().has_value(), "invalid registry ACL was accepted");
    HKEY key = nullptr;
    const auto status = RegOpenKeyExW(HKEY_CURRENT_USER, fixture.path().c_str(), 0U,
                                      KEY_QUERY_VALUE | KEY_WOW64_64KEY, &key);
    if (key != nullptr) {
        RegCloseKey(key);
    }
    expect(status == ERROR_FILE_NOT_FOUND,
           "failed ACL setup left a partially initialized marker");
}

void createdMarkerUsesProtectedExplicitDacl()
{
    Fixture fixture;
    expect(fixture.source().readOrCreate().has_value(), "cannot create ACL fixture");
    HKEY key = nullptr;
    expect(RegOpenKeyExW(HKEY_CURRENT_USER, fixture.path().c_str(), 0U,
                         READ_CONTROL | KEY_WOW64_64KEY, &key) == ERROR_SUCCESS,
           "cannot inspect marker ACL");
    alignas(SECURITY_DESCRIPTOR) std::array<std::byte, 4096U> security{};
    DWORD size = static_cast<DWORD>(security.size());
    const auto status = RegGetKeySecurity(key, DACL_SECURITY_INFORMATION,
        reinterpret_cast<PSECURITY_DESCRIPTOR>(security.data()), &size);
    RegCloseKey(key);
    expect(status == ERROR_SUCCESS, "cannot read marker security descriptor");
    auto* descriptor = reinterpret_cast<PSECURITY_DESCRIPTOR>(security.data());
    SECURITY_DESCRIPTOR_CONTROL control{};
    DWORD revision = 0U;
    expect(GetSecurityDescriptorControl(descriptor, &control, &revision) != FALSE &&
               (control & SE_DACL_PROTECTED) != 0U,
           "marker inherited an unprotected registry DACL");
    BOOL present = FALSE;
    BOOL defaulted = TRUE;
    PACL dacl = nullptr;
    expect(GetSecurityDescriptorDacl(descriptor, &present, &dacl, &defaulted) != FALSE &&
               present != FALSE && defaulted == FALSE && dacl != nullptr &&
               dacl->AceCount == 1U,
           "marker ignored its explicit fixture ACL");
    void* rawAce = nullptr;
    expect(GetAce(dacl, 0U, &rawAce) != FALSE && rawAce != nullptr,
           "cannot inspect marker allow ACE");
    const auto* ace = static_cast<const ACCESS_ALLOWED_ACE*>(rawAce);
    expect(ace->Header.AceType == ACCESS_ALLOWED_ACE_TYPE &&
               ace->Header.AceFlags == 0U && ace->Mask == KEY_ALL_ACCESS,
           "marker ACL broadened access through inheritance");
}

void markerSurvivesProcessRestart()
{
    Fixture fixture;
    const auto marker = fixture.source().readOrCreate();
    expect(marker.has_value(), "cannot seed restart fixture");
    std::array<wchar_t, 32768U> executable{};
    const auto length = GetModuleFileNameW(nullptr, executable.data(),
                                          static_cast<DWORD>(executable.size()));
    expect(length > 0U && length < executable.size(), "cannot locate restart helper");
    std::wstring command = L"\"" + std::wstring(executable.data(), length) +
        L"\" --read-marker \"" + fixture.path() + L"\" " +
        std::wstring(marker->begin(), marker->end());
    STARTUPINFOW startup{};
    startup.cb = static_cast<DWORD>(sizeof(startup));
    startup.dwFlags = STARTF_USESHOWWINDOW;
    startup.wShowWindow = SW_HIDE;
    PROCESS_INFORMATION child{};
    expect(CreateProcessW(executable.data(), command.data(), nullptr, nullptr, FALSE,
                          CREATE_NO_WINDOW, nullptr, nullptr, &startup, &child) != FALSE,
           "cannot launch read-only HKCU restart helper");
    CloseHandle(child.hThread);
    const auto wait = WaitForSingleObject(child.hProcess, 10000U);
    DWORD exitCode = 1U;
    const bool exited = wait == WAIT_OBJECT_0 &&
        GetExitCodeProcess(child.hProcess, &exitCode) != FALSE;
    if (wait == WAIT_TIMEOUT) {
        TerminateProcess(child.hProcess, 1U);
        WaitForSingleObject(child.hProcess, 1000U);
    }
    CloseHandle(child.hProcess);
    expect(exited && exitCode == 0U,
           "new process failed to reuse the exact boot marker");
    expect(fixture.source().readOrCreate() == marker,
           "restart helper changed the registry marker");
}

} // namespace

int main(int argc, char* argv[])
{
    if (argc == 4 && std::string_view(argv[1]) == "--read-marker") {
        try {
            const std::string narrowPath(argv[2]);
            const WindowsProfileValidityBootAnchor source(HKEY_CURRENT_USER,
                std::wstring(narrowPath.begin(), narrowPath.end()), fixtureSecurityDescriptor());
            const auto marker = source.readOrCreate();
            return marker && *marker == argv[3] ? 0 : 1;
        } catch (...) {
            return 1;
        }
    }
    const std::vector<std::pair<std::string, std::function<void()>>> tests{
        {"process account detection", detectsProcessAccountWithoutRegistryMutation},
        {"exact stable registry marker", publishesExactStableMarker},
        {"concurrent atomic creation", concurrentCreatorsObserveOneCompleteMarker},
        {"existing marker replay", existingCanonicalMarkerIsNeverReplaced},
        {"malformed marker fails closed", malformedExistingMarkersFailClosedWithoutRepair},
        {"fixture root isolation", fixtureInjectionCannotSelectMachineOrUnrelatedKeys},
        {"invalid ACL creates no marker", invalidDescriptorDoesNotCreateMarker},
        {"marker has protected explicit DACL", createdMarkerUsesProtectedExplicitDacl},
        {"marker survives process restart", markerSurvivesProcessRestart},
    };
    std::size_t passed = 0U;
    for (const auto& [name, test] : tests) {
        try {
            test();
            ++passed;
            std::cout << "[PASS] " << name << '\n';
        } catch (const std::exception& error) {
            std::cerr << "[FAIL] " << name << ": " << error.what() << '\n';
        }
    }
    std::cout << passed << '/' << tests.size() << " tests passed\n";
    return passed == tests.size() ? 0 : 1;
}

#endif
