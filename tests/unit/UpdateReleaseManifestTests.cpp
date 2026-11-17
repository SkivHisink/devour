#include "client/UpdateReleaseManifest.h"

#include <nlohmann/json.hpp>

#include <functional>
#include <iostream>
#include <stdexcept>
#include <string>
#include <vector>

namespace {
using Json = nlohmann::json;
using devour::client::UpdateReleaseError;
using devour::client::parseUpdateReleaseManifest;

void expect(bool condition, const std::string& message)
{ if (!condition) throw std::runtime_error(message); }

Json manifest()
{
    return Json{{"kind", "devour-update-release"}, {"schema", 2}, {"audience", "devour-windows-update"},
        {"release_seq", 2}, {"version", "0.3.47"}, {"channel", "stable"}, {"platform", "windows"}, {"arch", "x64"},
        {"issued_at", "2026-10-09T00:00:00Z"}, {"expires_at", "2026-10-20T00:00:00Z"},
        {"artifact", Json{{"type", "msi"}, {"filename", "Devour-0.3.47-x64.msi"}, {"size", 1048576},
            {"sha256", std::string(64, 'a')}, {"product_code", "11111111-2222-3333-4444-555555555555"},
            {"upgrade_code", "3293ea6a-a489-504c-b448-46c35eb18fb8"}, {"product_version", "0.3.47"}}},
        {"urls", Json::array({"https://updates.example.com/Devour-0.3.47-x64.msi"})},
        {"rollout", Json{{"namespace", "w1.fixture"}, {"pct", 100}}},
        {"compatibility", Json{{"min_installed_version", "0.3.46"}, {"ipc", 6}, {"protection_store", 2}, {"session_journal", 1},
            {"awg_engine", 4}, {"allowed_sids_store", 1}, {"strict_pause_required", false},
            {"strict_protection_release_required", false}, {"unsafe_cleanup_required", false}}},
        {"notes", Json{{"ru", "Fixture release"}, {"en", "Fixture release"}}},
        {"rollback", Json{{"allowed", false}, {"target_version", nullptr}, {"reason", nullptr}}},
        {"signature", Json{{"alg", "ed25519"}, {"canonicalization", "devour-json-v1"}, {"key_id", "fixture.update"}, {"value", std::string(86, 'A') + "=="}}}};
}

void validManifestParsesAndCanonicalizes()
{
    const auto parsed = parseUpdateReleaseManifest(manifest().dump());
    expect(parsed.parsed(), "valid fixture manifest must parse");
    expect(parsed.manifest->releaseSeq == 2U, "release seq lost");
    expect(parsed.manifest->artifact.upgradeCode == "3293ea6a-a489-504c-b448-46c35eb18fb8", "upgrade code not bound");
    expect(parsed.manifest->canonicalUnsignedPayload.find("signature") == std::string::npos, "signature included in unsigned payload");
}

void rejectsBadShapesAndBounds()
{
    auto wrongAudience = manifest(); wrongAudience["audience"] = "devour";
    expect(parseUpdateReleaseManifest(wrongAudience.dump()).error == UpdateReleaseError::WrongAudience, "wrong audience accepted");
    auto huge = manifest(); huge["artifact"]["size"] = 209715201;
    expect(parseUpdateReleaseManifest(huge.dump()).error == UpdateReleaseError::InvalidArtifact, "oversize artifact accepted");
    auto longValidity = manifest(); longValidity["expires_at"] = "2026-12-01T00:00:00Z";
    expect(parseUpdateReleaseManifest(longValidity.dump()).error == UpdateReleaseError::InvalidValidityWindow, "long validity accepted");
    std::string duplicate = manifest().dump(); duplicate.insert(1U, "\"schema\":2,");
    expect(parseUpdateReleaseManifest(duplicate).error == UpdateReleaseError::DuplicateKey, "duplicate key accepted");
}

} // namespace

int main()
{
    const std::vector<std::pair<std::string, std::function<void()>>> tests{{"valid manifest", validManifestParsesAndCanonicalizes}, {"bad shapes", rejectsBadShapesAndBounds}};
    std::size_t passed = 0;
    for (const auto& [name, test] : tests) { try { test(); ++passed; std::cout << "[PASS] " << name << '\n'; } catch (const std::exception& e) { std::cerr << "[FAIL] " << name << ": " << e.what() << '\n'; } }
    return passed == tests.size() ? 0 : 1;
}