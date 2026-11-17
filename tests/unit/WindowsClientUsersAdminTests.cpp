#include "agent/windows/WindowsClientUsersPolicy.h"

#ifdef _WIN32

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <iostream>
#include <limits>
#include <optional>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace {
using namespace devour::agent;

constexpr std::string_view SidA = "S-1-5-21-1111111111-2222222222-3333333333-1001";
constexpr std::string_view SidB = "S-1-5-21-1111111111-2222222222-3333333333-1002";
constexpr std::string_view SidC = "S-1-5-21-1111111111-2222222222-3333333333-1003";
constexpr std::uint64_t Epoch = 8U;

void expect(const bool condition, const std::string& message)
{
    if (!condition) throw std::runtime_error(message);
}

std::string sidWithRid(const unsigned rid)
{
    return "S-1-5-21-1111111111-2222222222-3333333333-" + std::to_string(rid);
}

WindowsClientUserPolicy basePolicy()
{
    WindowsClientUserPolicy p;
    p.allowedSids = {std::string(SidA)};
    p.knownSids = {std::string(SidA), std::string(SidB)};
    p.legacySid = std::string(SidA);
    p.epoch = Epoch;
    return p;
}

bool samePolicy(const WindowsClientUserPolicy& a, const WindowsClientUserPolicy& b)
{
    return encodeWindowsClientUserPolicy(a) == encodeWindowsClientUserPolicy(b);
}

class FakeBackend final : public IWindowsClientUsersAdminBackend {
public:
    bool elevated{true};
    bool lockOk{true};
    bool localUserOk{true};
    bool removalSafeOk{true};
    bool imageOk{true};
    bool writeMultiOk{true};
    bool commitOk{true};
    bool finalReadbackOk{true};
    bool firstPolicyMatchesResult{true};
    bool useFirstPolicyMatchesResult{false};
    std::optional<WindowsClientUserPolicy> policy{basePolicy()};

    unsigned elevatedCalls{0U};
    unsigned lockCalls{0U};
    unsigned policyCalls{0U};
    unsigned localUserCalls{0U};
    unsigned removalSafeCalls{0U};
    unsigned imageCalls{0U};
    unsigned writeMultiCalls{0U};
    unsigned commitCalls{0U};
    unsigned policyMatchesCalls{0U};
    std::vector<std::string> stages;
    std::vector<std::string> lastImageSids;
    std::vector<std::string> lastMultiSids;
    std::optional<WindowsClientUserPolicy> committed;
    bool legacyCommitOk{true};
    std::string legacyCommitted;
    bool commitLegacySid(std::string_view sid) override
    { stages.push_back("commit-legacy-sid"); legacyCommitted=std::string(sid); return legacyCommitOk; }

    bool elevatedAdministrator() override
    {
        ++elevatedCalls;
        stages.push_back("elevated");
        return elevated;
    }

    bool lock() override
    {
        ++lockCalls;
        stages.push_back("lock");
        return lockOk;
    }

    std::optional<WindowsClientUserPolicy> policyForAdmin() override
    {
        ++policyCalls;
        stages.push_back("policy");
        return policy;
    }

    bool localUser(std::string_view) override
    {
        ++localUserCalls;
        stages.push_back("local-user");
        return localUserOk;
    }

    bool removalSafe(std::string_view) override
    {
        ++removalSafeCalls;
        stages.push_back("removal-safe");
        return removalSafeOk;
    }

    bool imageReadAccess(const std::vector<std::string>& sids) override
    {
        ++imageCalls;
        stages.push_back("image-acl");
        lastImageSids = sids;
        return imageOk;
    }

    bool writeAllowedSids(const std::vector<std::string>& sids) override
    {
        ++writeMultiCalls;
        stages.push_back("multi-sz");
        lastMultiSids = sids;
        return writeMultiOk;
    }

    bool commitPolicy(const WindowsClientUserPolicy& next) override
    {
        ++commitCalls;
        stages.push_back("commit-policy");
        committed = next;
        return commitOk;
    }

    bool policyMatches(const WindowsClientUserPolicy& expected) override
    {
        ++policyMatchesCalls;
        stages.push_back("readback");
        if (useFirstPolicyMatchesResult && policyMatchesCalls == 1U) return firstPolicyMatchesResult;
        return finalReadbackOk && committed.has_value() && samePolicy(*committed, expected);
    }
};

void expectNoWrites(const FakeBackend& backend, const std::string& message)
{
    expect(backend.imageCalls == 0U && backend.writeMultiCalls == 0U && backend.commitCalls == 0U,
           message + ": unexpected write stage");
}

void elevationDenialDoesNotLockOrWrite()
{
    FakeBackend backend;
    backend.elevated = false;
    const auto result = applyWindowsAllowedUserChange(backend, SidB, true);
    expect(result == WindowsUserAdminError::Unauthorized, "non-elevated admin change was not denied");
    expect(backend.elevatedCalls == 1U && backend.lockCalls == 0U && backend.policyCalls == 0U,
           "non-elevated path touched protected state");
    expectNoWrites(backend, "non-elevated path");
}

void malformedAndGroupSidsFailBeforeNativeBackendUse()
{
    for (const auto sid : {std::string("S-1-5-32-544"), std::string("not-a-sid")}) {
        FakeBackend backend;
        const auto result = applyWindowsAllowedUserChange(backend, sid, true);
        expect(result == WindowsUserAdminError::InvalidSid, "malformed/group SID did not fail as InvalidSid");
        expect(backend.lockCalls == 0U && backend.policyCalls == 0U && backend.localUserCalls == 0U,
               "invalid SID reached native proof or state");
        expectNoWrites(backend, "invalid SID path");
    }
}

void addingRequiresNativeLocalUserProof()
{
    FakeBackend backend;
    backend.localUserOk = false;
    const auto result = applyWindowsAllowedUserChange(backend, SidB, true);
    expect(result == WindowsUserAdminError::NotLocalUser, "add without native local-user proof was not denied");
    expect(backend.lockCalls == 1U && backend.policyCalls == 1U && backend.localUserCalls == 1U,
           "local-user proof path did not reach expected gates");
    expectNoWrites(backend, "native local-user denial");
}

void limitsRejectAllowedKnownAndEpochOverflowWithoutWrites()
{
    {
        FakeBackend backend;
        WindowsClientUserPolicy p;
        for (unsigned i = 0U; i < MaximumWindowsClientUserAllowedSids; ++i) {
            p.allowedSids.push_back(sidWithRid(2000U + i));
        }
        p.knownSids = p.allowedSids;
        p.knownSids.push_back(std::string(SidC));
        p.legacySid = p.allowedSids.front();
        p.epoch = Epoch;
        backend.policy = p;
        const auto result = applyWindowsAllowedUserChange(backend, SidC, true);
        expect(result == WindowsUserAdminError::Limit, "33rd allowed SID was not rejected");
        expectNoWrites(backend, "allowed limit path");
    }
    {
        FakeBackend backend;
        auto p = basePolicy();
        p.knownSids.clear();
        for (unsigned i = 0U; i < MaximumWindowsClientUserKnownSids; ++i) {
            p.knownSids.push_back(sidWithRid(3000U + i));
        }
        p.allowedSids = {p.knownSids.front()};
        p.legacySid = p.knownSids.front();
        backend.policy = p;
        const auto result = applyWindowsAllowedUserChange(backend, SidC, true);
        expect(result == WindowsUserAdminError::Limit, "257th known SID was not rejected");
        expectNoWrites(backend, "known catalog limit path");
    }
    {
        FakeBackend backend;
        auto p = basePolicy();
        p.epoch = std::numeric_limits<std::uint64_t>::max();
        backend.policy = p;
        const auto result = applyWindowsAllowedUserChange(backend, SidB, true);
        expect(result == WindowsUserAdminError::Limit, "epoch overflow was not rejected");
        expectNoWrites(backend, "epoch overflow path");
    }
}

void removeActiveOwnerRefusesBeforeAclAndRegistryWrites()
{
    FakeBackend backend;
    auto p = basePolicy();
    p.allowedSids = {std::string(SidA), std::string(SidB)};
    p.knownSids = p.allowedSids;
    p.legacySid = std::string(SidA);
    backend.policy = p;
    backend.removalSafeOk = false;
    const auto result = applyWindowsAllowedUserChange(backend, SidB, false);
    expect(result == WindowsUserAdminError::MachineBusy, "active owner removal did not return MachineBusy");
    expect(backend.removalSafeCalls == 1U, "removal safety proof was not requested");
    expectNoWrites(backend, "active-owner removal path");
}

void removalRetainsRevokedKnownCatalogLegacySidAndIncrementsEpoch()
{
    FakeBackend backend;
    auto p = basePolicy();
    p.allowedSids = {std::string(SidA), std::string(SidB)};
    p.knownSids = {std::string(SidA), std::string(SidB), std::string(SidC)};
    p.legacySid = std::string(SidA);
    p.epoch = 22U;
    backend.policy = p;
    const auto result = applyWindowsAllowedUserChange(backend, SidB, false);
    expect(result == WindowsUserAdminError::None, "safe removal failed");
    expect(backend.committed.has_value(), "safe removal did not commit policy");
    expect(backend.committed->allowedSids == std::vector<std::string>{std::string(SidA)}, "removed SID stayed allowed");
    expect(std::ranges::find(backend.committed->knownSids, std::string(SidB)) != backend.committed->knownSids.end(),
           "revoked SID was erased from known catalog");
    expect(backend.committed->legacySid == std::string(SidA), "legacy SID changed during removal");
    expect(backend.committed->epoch == 23U, "policy epoch did not increment on removal");
    expect(backend.lastImageSids == backend.committed->allowedSids && backend.lastMultiSids == backend.committed->allowedSids,
           "ACL and MULTI_SZ were not written for exact next allowlist");
}

void addSortsAndIncrementsEpoch()
{
    FakeBackend backend;
    auto p = basePolicy();
    p.allowedSids = {std::string(SidB)};
    p.knownSids = {std::string(SidA), std::string(SidB)};
    p.legacySid = std::string(SidA);
    p.epoch = 100U;
    backend.policy = p;
    const auto result = applyWindowsAllowedUserChange(backend, SidA, true);
    expect(result == WindowsUserAdminError::None, "add failed");
    expect(backend.committed.has_value() && backend.committed->epoch == 101U, "add did not increment epoch");
    expect(backend.committed->allowedSids == std::vector<std::string>{std::string(SidA), std::string(SidB)},
           "allowed SID list was not canonical sorted after add");
}

void idempotentPairedPolicyDoesNotRewriteOrIncrementEpoch()
{
    FakeBackend backend;
    backend.committed = *backend.policy;
    backend.useFirstPolicyMatchesResult = true;
    backend.firstPolicyMatchesResult = true;
    const auto result = applyWindowsAllowedUserChange(backend, SidA, true);
    expect(result == WindowsUserAdminError::None, "idempotent paired policy replay failed");
    expect(backend.policyMatchesCalls == 1U, "idempotent path did not verify policy pairing exactly once");
    expectNoWrites(backend, "idempotent paired policy");
}

void interruptedPairRequiresExplicitRetryAndRewritesBothValues()
{
    FakeBackend backend;
    backend.committed = *backend.policy;
    backend.useFirstPolicyMatchesResult = true;
    backend.firstPolicyMatchesResult = false;
    const auto result = applyWindowsAllowedUserChange(backend, SidA, true);
    expect(result == WindowsUserAdminError::None, "explicit retry did not repair interrupted pair");
    expect(backend.policyMatchesCalls == 2U, "interrupted pair did not force final readback");
    expect(backend.imageCalls == 1U && backend.writeMultiCalls == 1U && backend.commitCalls == 1U,
           "interrupted pair did not rewrite ACL, MULTI_SZ and document");
    expect(backend.committed.has_value() && backend.committed->epoch == Epoch + 1U,
           "interrupted pair retry did not move to a new epoch");
}

void stageFailuresStopAtExactBoundary()
{
    {
        FakeBackend backend;
        backend.imageOk = false;
        const auto result = applyWindowsAllowedUserChange(backend, SidB, true);
        expect(result == WindowsUserAdminError::NativeFailure, "image ACL failure did not return NativeFailure");
        expect(backend.imageCalls == 1U && backend.writeMultiCalls == 0U && backend.commitCalls == 0U,
               "image ACL failure did not stop before MULTI_SZ/document writes");
    }
    {
        FakeBackend backend;
        backend.writeMultiOk = false;
        const auto result = applyWindowsAllowedUserChange(backend, SidB, true);
        expect(result == WindowsUserAdminError::NativeFailure, "MULTI_SZ failure did not return NativeFailure");
        expect(backend.imageCalls == 1U && backend.writeMultiCalls == 1U && backend.commitCalls == 0U,
               "MULTI_SZ failure did not stop before document commit");
    }
    {
        FakeBackend backend;
        backend.commitOk = false;
        const auto result = applyWindowsAllowedUserChange(backend, SidB, true);
        expect(result == WindowsUserAdminError::NativeFailure, "document commit failure did not return NativeFailure");
        expect(backend.imageCalls == 1U && backend.writeMultiCalls == 1U && backend.commitCalls == 1U &&
                   backend.policyMatchesCalls == 0U,
               "commit failure performed readback or skipped a prior stage");
    }
    {
        FakeBackend backend;
        backend.finalReadbackOk = false;
        const auto result = applyWindowsAllowedUserChange(backend, SidB, true);
        expect(result == WindowsUserAdminError::CommitMismatch, "readback mismatch did not return CommitMismatch");
        expect(backend.imageCalls == 1U && backend.writeMultiCalls == 1U && backend.commitCalls == 1U &&
                   backend.policyMatchesCalls == 1U,
               "readback mismatch did not happen after all write stages");
    }
}

void legacySelectionRetainsAllScopesAndRequiresCleanExportBeforeCommit()
{
    FakeBackend backend;
    backend.policy->allowedSids={std::string(SidA),std::string(SidB)};
    backend.policy->knownSids=backend.policy->allowedSids;
    const auto original=*backend.policy;
    unsigned exports=0U;
    const auto result=selectWindowsLegacyUser(backend,SidB,[&]{
        ++exports;backend.stages.push_back("scope-export");expectNoWrites(backend,"before export");return true;});
    expect(result==WindowsUserAdminError::None && exports==1U,"explicit legacy selection failed");
    expect(backend.committed && backend.committed->allowedSids==std::vector<std::string>{std::string(SidB)} &&
        backend.committed->knownSids==original.knownSids && backend.committed->legacySid==SidB &&
        backend.committed->epoch==original.epoch+1U && backend.legacyCommitted==SidB,"selection lost scopes or epoch");
    expect(backend.removalSafeCalls==original.knownSids.size(),"not every retained scope checked");
    const auto exported=std::ranges::find(backend.stages,"scope-export");
    const auto committed=std::ranges::find(backend.stages,"commit-legacy-sid");
    expect(exported<committed && committed< std::ranges::find(backend.stages,"readback"),"legacy commit preceded private export");
    for(const int failure:{0,1,2,3}){
        FakeBackend rejected;rejected.policy=original;unsigned rejectedExports=0U;
        if(failure==0)rejected.elevated=false;
        if(failure==1)rejected.removalSafeOk=false;
        if(failure==2)rejected.policy->epoch=std::numeric_limits<std::uint64_t>::max();
        const auto denied=selectWindowsLegacyUser(rejected,SidB,[&]{++rejectedExports;return failure!=3;});
        expect(denied!=WindowsUserAdminError::None,"unsafe legacy selection accepted");
        expectNoWrites(rejected,"rejected legacy selection");
        expect(rejectedExports==(failure==3?1U:0U),"scope export ran before authorization/cleanliness");
    }
    FakeBackend partial;partial.policy=original;partial.legacyCommitOk=false;
    expect(selectWindowsLegacyUser(partial,SidB,[]{return true;})==WindowsUserAdminError::NativeFailure,
        "partial legacy registry commit reported success");
}

} // namespace

int main()
{
    const std::vector<std::pair<std::string, std::function<void()>>> tests{
        {"elevation denial", elevationDenialDoesNotLockOrWrite},
        {"explicit legacy scope selection", legacySelectionRetainsAllScopesAndRequiresCleanExportBeforeCommit},
        {"malformed sid", malformedAndGroupSidsFailBeforeNativeBackendUse},
        {"local user proof", addingRequiresNativeLocalUserProof},
        {"limits", limitsRejectAllowedKnownAndEpochOverflowWithoutWrites},
        {"remove active owner", removeActiveOwnerRefusesBeforeAclAndRegistryWrites},
        {"retain known", removalRetainsRevokedKnownCatalogLegacySidAndIncrementsEpoch},
        {"epoch increment", addSortsAndIncrementsEpoch},
        {"idempotent paired", idempotentPairedPolicyDoesNotRewriteOrIncrementEpoch},
        {"interrupted pair retry", interruptedPairRequiresExplicitRetryAndRewritesBothValues},
        {"stage failures", stageFailuresStopAtExactBoundary},
    };
    std::size_t passed = 0U;
    for (const auto& [name, test] : tests) {
        try {
            test();
            ++passed;
            std::cout << "[PASS] " << name << '\n';
        } catch (const std::exception& ex) {
            std::cerr << "[FAIL] " << name << ": " << ex.what() << '\n';
        }
    }
    return passed == tests.size() ? 0 : 1;
}

#else
int main() { return 0; }
#endif

