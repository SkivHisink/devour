#include "agent/windows/WindowsProcessIdentity.h"
#include "agent/windows/WindowsManagedAwgDiagnostics.h"

#ifdef _WIN32
#define NOMINMAX
#include <windows.h>

#include <algorithm>
#include <functional>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>

namespace {
using namespace devour::agent;
void expect(const bool condition, const std::string& message)
{ if (!condition) throw std::runtime_error(message); }

WindowsDiagnosticIdentityEvidence evidence()
{
    return {.userSid = L"S-1-5-21-100-200-300-1001", .logonLow = 0x12345678U, .logonHigh = 0x87654321U,
        .processId = 4242U, .creationTime = 123456789012345U, .authorizationEpoch = 7U,
        .verifiedImageSha256 = std::string(64U, 'a')};
}

void exactKernelEvidenceDeterminesOwnerKey()
{
    const auto original = diagnosticActorOwnerKeyFromEvidence(evidence());
    expect(original.has_value() && original == diagnosticActorOwnerKeyFromEvidence(evidence()), "deterministic owner evidence hash unavailable");
    const std::vector<std::function<void(WindowsDiagnosticIdentityEvidence&)>> mutations{
        [](auto& v) { v.userSid = L"S-1-5-21-100-200-300-1002"; },
        [](auto& v) { ++v.logonLow; }, [](auto& v) { ++v.logonHigh; },
        [](auto& v) { ++v.processId; }, [](auto& v) { ++v.creationTime; },
        [](auto& v) { ++v.authorizationEpoch; }, [](auto& v) { v.verifiedImageSha256[0] = 'b'; },
    };
    for (const auto& mutate : mutations) {
        auto modified = evidence();
        mutate(modified);
        const auto key = diagnosticActorOwnerKeyFromEvidence(modified);
        expect(key.has_value() && key != original, "SID/logon/PID/creation/epoch/pin ownership evidence omitted");
    }
    auto caseVariant = evidence();
    std::fill(caseVariant.verifiedImageSha256.begin(), caseVariant.verifiedImageSha256.end(), 'A');
    expect(diagnosticActorOwnerKeyFromEvidence(caseVariant) == original, "pin spelling changed actor ownership");
}

void invalidEvidenceFailsWithoutKernelAccess()
{
    const std::vector<std::function<void(WindowsDiagnosticIdentityEvidence&)>> mutations{
        [](auto& v) { v.userSid.clear(); }, [](auto& v) { v.userSid = std::wstring(185U, L'x'); },
        [](auto& v) { v.userSid = L"caller-sid"; }, [](auto& v) { v.userSid.push_back(L'\n'); },
        [](auto& v) { v.processId = 0U; }, [](auto& v) { v.creationTime = 0U; },
        [](auto& v) { v.authorizationEpoch = 0U; }, [](auto& v) { v.verifiedImageSha256 = "not-a-pin"; },
    };
    for (const auto& mutate : mutations) {
        auto invalid = evidence();
        mutate(invalid);
        expect(!diagnosticActorOwnerKeyFromEvidence(invalid), "invalid service-private kernel evidence admitted");
        expect(!protectionPrincipalScopeFromEvidence(invalid), "invalid evidence gained durable protection ownership");
    }
}

void protectionOwnerSurvivesProcessRestartButNotAnotherPrincipal()
{
    const auto original = protectionPrincipalScopeFromEvidence(evidence());
    expect(original.has_value(), "verified principal scope unavailable");
    auto restarted = evidence();
    ++restarted.processId;
    ++restarted.creationTime;
    ++restarted.authorizationEpoch;
    restarted.verifiedImageSha256[0] = 'b';
    expect(protectionPrincipalScopeFromEvidence(restarted) == original,
        "process, pin or authorization revision changed the durable principal/logon");
    expect(diagnosticActorOwnerKeyFromEvidence(restarted) != diagnosticActorOwnerKeyFromEvidence(evidence()),
        "the current process proof lost its PID/creation/pin/epoch fence");
    auto newLogon = evidence();
    ++newLogon.logonLow;
    const auto reattached = protectionPrincipalScopeFromEvidence(newLogon);
    expect(reattached && reattached->principalDigest == original->principalDigest &&
        reattached->logonDigest != original->logonDigest,
        "same SID/new logon did not require a separate reattachment");
    auto otherUser = evidence();
    otherUser.userSid = L"S-1-5-21-100-200-300-1002";
    const auto foreign = protectionPrincipalScopeFromEvidence(otherUser);
    expect(foreign && foreign->principalDigest != original->principalDigest &&
        foreign->logonDigest != original->logonDigest,
        "another SID shared a durable owner scope");
    expect(!AuthenticatedDiagnosticActor{}.hasProtectionScope(),
        "an unheld/default actor gained protection authority");
}

void captureGuardsRejectBeforeAnyNativeProcessCall()
{
    const auto value = evidence();
    // Each condition returns before OpenProcess. No test opens a native
    // process/token, changes an ACL, connects IPC, or reads machine identity.
    expect(!captureAuthenticatedDiagnosticActor(0U, value.userSid, value.verifiedImageSha256, 1U), "zero PID admitted");
    expect(!captureAuthenticatedDiagnosticActor(value.processId, value.userSid, value.verifiedImageSha256, 0U), "zero authorization epoch admitted");
    expect(!captureAuthenticatedDiagnosticActor(value.processId, {}, value.verifiedImageSha256, 1U), "empty configured SID admitted");
    expect(!captureAuthenticatedDiagnosticActor(value.processId, value.userSid, "invalid", 1U), "invalid configured image pin admitted");
}

void fileHashPreservesNativeOpenFailureAndExactDigest()
{
    const auto base = std::filesystem::canonical(std::filesystem::temp_directory_path());
    const auto drive = base.root_name().native();
    expect(drive.size() == 2 && drive[0] != L'W' && drive[0] != L'w', "unsafe test temp");
    const auto directory = base / ("awg-image-hash-" + std::to_string(GetCurrentProcessId()) + "-" +
        std::to_string(std::chrono::steady_clock::now().time_since_epoch().count()));
    expect(std::filesystem::create_directory(directory), "hash fixture directory not created");
    struct Cleanup { std::filesystem::path path; ~Cleanup() { std::error_code ignored; std::filesystem::remove_all(path, ignored); } } cleanup{directory};
    WindowsManagedAwgDiagnosticScope scope;
    SetLastError(ERROR_ACCESS_DENIED);
    expect(!fileSha256(directory / L"missing.bin"), "missing hash input accepted");
    auto detail = windowsManagedAwgDiagnosticDetail();
    expect(static_cast<unsigned>(detail.step) == 7001 && detail.status == ERROR_FILE_NOT_FOUND,
        "hash open lost its exact native error or copied stale GetLastError");
    windowsManagedAwgDiagnosticReset();
    const auto file = directory / L"synthetic.bin";
    { std::ofstream out(file, std::ios::binary); out << "abc"; expect(bool(out), "hash fixture write failed"); }
    const auto digest = fileSha256(file);
    expect(digest == "BA7816BF8F01CFEA414140DE5DAE2223B00361A396177A9CB410FF61F20015AD",
        "native streaming hash changed known SHA256");
    expect(windowsManagedAwgDiagnosticDetail().step == WindowsManagedAwgDiagnosticStep::None,
        "successful native hash captured stale error");
}

void verifiedEngineImageDeniesWritesAndReplacement()
{
    const auto base = std::filesystem::canonical(std::filesystem::temp_directory_path());
    const auto drive = base.root_name().native();
    expect(drive.size() == 2 && drive[0] != L'W' && drive[0] != L'w', "unsafe test temp");
    const auto file = base / ("devour-held-image-" + std::to_string(GetCurrentProcessId()) + "-" +
        std::to_string(std::chrono::steady_clock::now().time_since_epoch().count()) + ".bin");
    struct Cleanup { std::filesystem::path path; ~Cleanup() { std::error_code ignored; std::filesystem::remove(path, ignored); } } cleanup{file};
    { std::ofstream out(file, std::ios::binary); out << "abc"; expect(bool(out), "fixture write failed"); }
    constexpr auto KnownPin = "BA7816BF8F01CFEA414140DE5DAE2223B00361A396177A9CB410FF61F20015AD";
    expect(!holdWindowsVerifiedImage(file, std::string(64U, '0')), "wrong image pin admitted");
    constexpr DWORD Sharing = FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE;
    const auto existingWriter = CreateFileW(file.c_str(), GENERIC_WRITE, Sharing, nullptr, OPEN_EXISTING, 0, nullptr);
    expect(existingWriter != INVALID_HANDLE_VALUE, "fixture writer could not open");
    const bool refusedWriter = !holdWindowsVerifiedImage(file, KnownPin);
    CloseHandle(existingWriter);
    expect(refusedWriter, "verification accepted an already-open writer");
    const auto competingOpen = [&](DWORD access) {
        const auto opened = CreateFileW(file.c_str(), access, Sharing, nullptr, OPEN_EXISTING, 0, nullptr);
        const auto status = opened == INVALID_HANDLE_VALUE ? GetLastError() : ERROR_SUCCESS;
        if (opened != INVALID_HANDLE_VALUE) CloseHandle(opened);
        return status;
    };
    auto hold = holdWindowsVerifiedImage(file, KnownPin);
    expect(hold && competingOpen(GENERIC_READ) == ERROR_SUCCESS &&
        competingOpen(GENERIC_WRITE) == ERROR_SHARING_VIOLATION &&
        competingOpen(DELETE) == ERROR_SHARING_VIOLATION, "verified image left a write or replace window");
    hold.reset();
    expect(competingOpen(GENERIC_WRITE) == ERROR_SUCCESS && competingOpen(DELETE) == ERROR_SUCCESS,
        "destroying the held image did not release its sharing restrictions");
}
}

int main()
{
    const std::vector<std::pair<std::string, std::function<void()>>> tests{
        {"exact kernel ownership evidence", exactKernelEvidenceDeterminesOwnerKey},
        {"invalid evidence pure rejection", invalidEvidenceFailsWithoutKernelAccess},
        {"durable protection principal and logon scope", protectionOwnerSurvivesProcessRestartButNotAnotherPrincipal},
        {"capture guards precede native process calls", captureGuardsRejectBeforeAnyNativeProcessCall},
        {"native hash error and known digest", fileHashPreservesNativeOpenFailureAndExactDigest},
        {"held engine image denies writes and replacement", verifiedEngineImageDeniesWritesAndReplacement},
    };
    std::size_t passed = 0U;
    for (const auto& [name, test] : tests) {
        try { test(); ++passed; std::cout << "[PASS] " << name << '\n'; }
        catch (const std::exception& error) { std::cerr << "[FAIL] " << name << ": " << error.what() << '\n'; }
    }
    std::cout << passed << '/' << tests.size() << " tests passed\n";
    return passed == tests.size() ? 0 : 1;
}
#else
int main() { return 0; }
#endif
