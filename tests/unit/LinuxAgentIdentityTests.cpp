#include "agent/linux/LinuxAgentIdentity.h"
#include "agent/linux/LinuxAgentIpcContract.h"

#include <functional>
#include <iostream>
#include <optional>
#include <stdexcept>
#include <string>
#include <tuple>
#include <utility>
#include <vector>

namespace {
using namespace devour::agent;
constexpr auto InstalledPath = "/usr/libexec/devour-vpn-agent";
const std::string Digest(64U, 'a');

void expect(const bool condition, const std::string& message)
{
    if (!condition) { throw std::runtime_error(message); }
}

class FakeBackend final : public ILinuxAgentIdentityBackend {
public:
    std::string expectedName{"app.devour.client.Agent1"};
    LinuxAgentOwnerResult firstOwner{
        .owner = LinuxAgentOwner{":1.42", 0U, 4242U},
        .failure = LinuxAgentIdentityFailure::None};
    std::optional<LinuxAgentOwnerResult> secondOwner;
    LinuxAgentSystemdUnitResult systemd{
        .unit = LinuxAgentSystemdUnit{"devour-vpn-agent.service", 4242U, {InstalledPath}},
        .failure = LinuxAgentIdentityFailure::None};
    LinuxAgentExecutableHashResult hash{.sha256 = Digest,
        .failure = LinuxAgentIdentityFailure::None};
    std::function<void()> duringHash;
    std::size_t owners{0U};
    std::size_t units{0U};
    std::size_t hashes{0U};

    LinuxAgentOwnerResult owner(const std::string& name) override
    {
        expect(name == expectedName, "wrong bus name");
        ++owners;
        return owners > 1U && secondOwner ? *secondOwner : firstOwner;
    }
    LinuxAgentSystemdUnitResult unitByPid(const std::uint32_t pid) override
    {
        expect(pid == 4242U, "systemd query was not bound to owner PID");
        ++units;
        return systemd;
    }
    LinuxAgentExecutableHashResult executableHash(const std::string& path) override
    {
        expect(path == InstalledPath, "hashed an owner-supplied path");
        ++hashes;
        if (duringHash) { duringHash(); }
        return hash;
    }
};

LinuxAgentIdentityResult verify(FakeBackend& backend)
{
    return verifyLinuxAgentIdentity("app.devour.client.Agent1", InstalledPath, backend);
}

void acceptedIdentityBindsOwnerUnitAndInstalledBytes()
{
    FakeBackend backend;
    const auto result = verify(backend);
    expect(result.peer && result.failure == LinuxAgentIdentityFailure::None &&
        result.peer->uniqueOwner == ":1.42" && result.peer->uid == 0U &&
        result.peer->pid == 4242U && result.peer->executableSha256 == Digest &&
        backend.owners == 2U && backend.units == 1U && backend.hashes == 1U,
        "trusted identity was not fully bound and rechecked");
}

void ownerFailuresDoNotReachSystemdOrFilesystem()
{
    for (const auto failure : {LinuxAgentIdentityFailure::ServiceAbsent,
            LinuxAgentIdentityFailure::BusUnavailable, LinuxAgentIdentityFailure::OwnerUnavailable}) {
        FakeBackend backend;
        backend.firstOwner = {.failure = failure};
        const auto result = verify(backend);
        expect(!result.peer && result.failure == failure && backend.units == 0U && backend.hashes == 0U,
            "owner failure reached a privileged identity probe");
    }
    for (const auto& [uid, pid, expected] : std::vector<std::tuple<std::uint32_t,
             std::uint32_t, LinuxAgentIdentityFailure>>{
             {1000U, 4242U, LinuxAgentIdentityFailure::NonRootOwner},
             {0U, 0U, LinuxAgentIdentityFailure::InvalidPid}}) {
        FakeBackend backend;
        backend.firstOwner.owner->uid = uid;
        backend.firstOwner.owner->pid = pid;
        const auto result = verify(backend);
        expect(!result.peer && result.failure == expected && backend.units == 0U && backend.hashes == 0U,
            "invalid credentials reached systemd or hashing");
    }
    for (const std::string owner : {"app.devour.client.Agent1", ":1", ":1.", ":.1", ":1..2", ":x.2"}) {
        FakeBackend backend;
        backend.firstOwner.owner->uniqueOwner = owner;
        const auto result = verify(backend);
        expect(!result.peer && result.failure == LinuxAgentIdentityFailure::InvalidOwner && backend.units == 0U,
            "malformed unique owner was accepted");
    }
}

void recoveryNameRequiresItsOwnSystemdUnit()
{
    FakeBackend restore;
    restore.expectedName = LinuxNetworkRestoreService;
    restore.systemd.unit->id = "devour-network-restore.service";
    const auto verified = verifyLinuxAgentIdentity(LinuxNetworkRestoreService, InstalledPath, restore);
    expect(verified.peer && verified.peer->pid == 4242U && verified.peer->executableSha256 == Digest,
        "the packaged helper was not pinned");

    FakeBackend crossUnit;
    crossUnit.expectedName = LinuxNetworkRestoreService;
    const auto swapped = verifyLinuxAgentIdentity(LinuxNetworkRestoreService, InstalledPath, crossUnit);
    expect(!swapped.peer && swapped.failure == LinuxAgentIdentityFailure::WrongUnit && crossUnit.hashes == 0U,
        "the VPN unit was accepted as the restore helper");

    FakeBackend unknown;
    const auto refused = verifyLinuxAgentIdentity("app.devour.client.Unknown", InstalledPath, unknown);
    expect(!refused.peer && refused.failure == LinuxAgentIdentityFailure::WrongUnit && unknown.owners == 0U,
        "an unknown service name reached identity probing");
}

void systemdFailuresAndWrongUnitRefuseBeforeHashing()
{
    for (const auto failure : {LinuxAgentIdentityFailure::SystemdUnavailable,
            LinuxAgentIdentityFailure::UnitPropertiesUnavailable}) {
        FakeBackend backend;
        backend.systemd = {.failure = failure};
        const auto result = verify(backend);
        expect(!result.peer && result.failure == failure && backend.hashes == 0U,
            "unavailable or malformed systemd evidence was accepted");
    }
    FakeBackend wrongUnit;
    wrongUnit.systemd.unit->id = "some-other-agent.service";
    auto result = verify(wrongUnit);
    expect(!result.peer && result.failure == LinuxAgentIdentityFailure::WrongUnit && wrongUnit.hashes == 0U,
        "another systemd unit was accepted");
    FakeBackend wrongPid;
    wrongPid.systemd.unit->mainPid = 4243U;
    result = verify(wrongPid);
    expect(!result.peer && result.failure == LinuxAgentIdentityFailure::MainPidMismatch && wrongPid.hashes == 0U,
        "non-main process in the service cgroup was accepted");
    for (const auto& paths : std::vector<std::vector<std::string>>{
             {}, {"/opt/portable/devour-vpn-agent"}, {"/tmp/devour-vpn-agent"},
             {InstalledPath, InstalledPath}}) {
        FakeBackend backend;
        backend.systemd.unit->execStartPaths = paths;
        const auto refused = verify(backend);
        expect(!refused.peer && refused.failure == LinuxAgentIdentityFailure::ExecStartMismatch && backend.hashes == 0U,
            "wrong, missing or ambiguous ExecStart was accepted");
    }
}

void everyFilesystemFailureStaysAnIdentityRefusal()
{
    for (const auto failure : {LinuxAgentIdentityFailure::UnsafeParent,
            LinuxAgentIdentityFailure::UnsafeFile, LinuxAgentIdentityFailure::Symlink,
            LinuxAgentIdentityFailure::ExecutableReadFailed,
            LinuxAgentIdentityFailure::ExecutableChanged,
            LinuxAgentIdentityFailure::UnsupportedPlatform}) {
        FakeBackend backend;
        backend.hash = {.failure = failure};
        const auto result = verify(backend);
        expect(!result.peer && result.failure == failure && backend.owners == 1U,
            "unsafe executable evidence was accepted");
    }
    FakeBackend malformedHash;
    malformedHash.hash.sha256 = "not-a-digest";
    const auto result = verify(malformedHash);
    expect(!result.peer && result.failure == LinuxAgentIdentityFailure::ExecutableReadFailed,
        "malformed hash evidence was accepted");
}

void ownerReplacementWhileHashingIsRefused()
{
    for (const auto mutation : {0, 1, 2, 3}) {
        FakeBackend backend;
        backend.duringHash = [&backend, mutation] {
            backend.secondOwner = backend.firstOwner;
            if (mutation == 0) { backend.secondOwner->owner->uniqueOwner = ":1.43"; }
            if (mutation == 1) { backend.secondOwner->owner->pid = 4243U; }
            if (mutation == 2) { backend.secondOwner->owner->uid = 1000U; }
            if (mutation == 3) {
                *backend.secondOwner = {.failure = LinuxAgentIdentityFailure::ServiceAbsent};
            }
        };
        const auto result = verify(backend);
        expect(!result.peer && result.failure == LinuxAgentIdentityFailure::OwnerChanged && backend.hashes == 1U,
            "owner changed during hashing without an identity refusal");
    }
}

void installedPathHasNoNormalizationOrFallback()
{
    for (const auto& path : std::vector<std::string>{"", "agent", "/", "/usr//libexec/agent",
             "/usr/./libexec/agent", "/usr/libexec/../agent", "/usr/libexec/agent/",
             std::string("/usr/libexec/agent\0ignored", 26U)}) {
        FakeBackend backend;
        const auto result = verifyLinuxAgentIdentity("app.devour.client.Agent1", path, backend);
        expect(!result.peer && result.failure == LinuxAgentIdentityFailure::UnsafePath && backend.owners == 0U,
            "ambiguous install path was normalized or accepted");
    }
}

void diagnosticsContainOnlyFixedReasonCodes()
{
    for (int value = 0; value <= static_cast<int>(LinuxAgentIdentityFailure::UnsupportedPlatform); ++value) {
        const auto code = linuxAgentIdentityFailureCode(static_cast<LinuxAgentIdentityFailure>(value));
        expect(!code.empty() && code.size() <= 32U, "unbounded diagnostic code");
        for (const char character : code) {
            expect((character >= 'a' && character <= 'z') || character == '_',
                "diagnostic code contains non-allowlisted data");
        }
    }
}

void onlyAnAbsentBusOwnerCanMeanAbsentService()
{
    FakeBackend noUnit;
    noUnit.systemd = {.failure = LinuxAgentIdentityFailure::ServiceAbsent};
    expect(verify(noUnit).failure == LinuxAgentIdentityFailure::UnitPropertiesUnavailable,
        "missing systemd evidence was treated as absent agent");
    FakeBackend noFile;
    noFile.hash = {.failure = LinuxAgentIdentityFailure::ServiceAbsent};
    expect(verify(noFile).failure == LinuxAgentIdentityFailure::ExecutableReadFailed,
        "missing file evidence was treated as absent agent");
#if !defined(__linux__) || defined(__ANDROID__)
    const auto native = trustedLinuxAgentExecutableSha256(InstalledPath);
    expect(!native.sha256 && native.failure == LinuxAgentIdentityFailure::UnsupportedPlatform,
        "non-Linux host attempted a weaker filesystem fallback");
#endif
}
} // namespace

int main()
{
    const std::vector<std::pair<std::string, std::function<void()>>> tests{
        {"owner, unit and installed bytes", acceptedIdentityBindsOwnerUnitAndInstalledBytes},
        {"owner failures", ownerFailuresDoNotReachSystemdOrFilesystem},
        {"systemd and ExecStart refusals", systemdFailuresAndWrongUnitRefuseBeforeHashing},
        {"restore helper requires its own unit", recoveryNameRequiresItsOwnSystemdUnit},
        {"filesystem refusals", everyFilesystemFailureStaysAnIdentityRefusal},
        {"owner changes during hashing", ownerReplacementWhileHashingIsRefused},
        {"no install-path fallback", installedPathHasNoNormalizationOrFallback},
        {"bounded diagnostic codes", diagnosticsContainOnlyFixedReasonCodes},
        {"only bus-owner absence means unavailable", onlyAnAbsentBusOwnerCanMeanAbsentService},
    };
    std::size_t passed = 0U;
    for (const auto& [name, test] : tests) {
        try { test(); ++passed; std::cout << "[PASS] " << name << '\n'; }
        catch (const std::exception& error) { std::cerr << "[FAIL] " << name << ": " << error.what() << '\n'; }
    }
    std::cout << passed << '/' << tests.size() << " tests passed\n";
    return passed == tests.size() ? 0 : 1;
}
