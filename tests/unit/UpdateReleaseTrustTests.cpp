#include "client/UpdateReleaseTrust.h"
#include "client/UpdatePrivilegedVerifierModel.h"

#include <nlohmann/json.hpp>
#include <openssl/evp.h>

#include <array>
#include <functional>
#include <iostream>
#include <memory>
#include <stdexcept>
#include <string>
#include <vector>

namespace {
using Json = nlohmann::json;
using devour::client::UpdateReleaseError;

void expect(bool condition, const std::string& message) { if (!condition) throw std::runtime_error(message); }

class FixedClock final : public devour::profile::IWallClock {
public:
    std::chrono::system_clock::time_point now() const override
    { return std::chrono::sys_days(std::chrono::year{2026}/10/10); }
};
class NegativeClock final : public devour::profile::IWallClock {
public:
    std::chrono::system_clock::time_point now() const override
    { return std::chrono::sys_days(std::chrono::year{1960}/1/1); }
};

std::string b64(const std::array<std::uint8_t, 64>& bytes)
{
    std::string out(88U, '\0');
    const int written = EVP_EncodeBlock(reinterpret_cast<unsigned char*>(out.data()), bytes.data(), static_cast<int>(bytes.size()));
    out.resize(static_cast<std::size_t>(written));
    return out;
}

Json unsignedManifest()
{
    return Json{{"kind", "devour-update-release"}, {"schema", 2}, {"audience", "devour-windows-update"},
        {"release_seq", 2}, {"version", "0.3.47"}, {"channel", "stable"}, {"platform", "windows"}, {"arch", "x64"},
        {"issued_at", "2026-10-09T00:00:00Z"}, {"expires_at", "2026-10-20T00:00:00Z"},
        {"artifact", Json{{"type", "msi"}, {"filename", "Devour-0.3.47-x64.msi"}, {"size", 1048576}, {"sha256", std::string(64, 'b')},
            {"product_code", "11111111-2222-3333-4444-555555555555"}, {"upgrade_code", "3293ea6a-a489-504c-b448-46c35eb18fb8"}, {"product_version", "0.3.47"}}},
        {"urls", Json::array({"https://updates.example.com/Devour-0.3.47-x64.msi"})},
        {"rollout", Json{{"namespace", "w1.fixture"}, {"pct", 100}}},
        {"compatibility", Json{{"min_installed_version", "0.3.46"}, {"ipc", 6}, {"protection_store", 2}, {"session_journal", 1}, {"awg_engine", 5}, {"allowed_sids_store", 1}, {"strict_pause_required", false}, {"strict_protection_release_required", false}, {"unsafe_cleanup_required", false}}},
        {"notes", Json{{"ru", "Fixture release"}, {"en", "Fixture release"}}},
        {"rollback", Json{{"allowed", false}, {"target_version", nullptr}, {"reason", nullptr}}}};
}

struct FixtureKey { std::array<std::uint8_t, 32> publicKey{}; std::array<std::uint8_t, 32> seed{}; };
FixtureKey fixtureKey()
{
    FixtureKey key; for (std::size_t i = 0; i < key.seed.size(); ++i) key.seed[i] = static_cast<std::uint8_t>(i + 1U);
    std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)> pkey(EVP_PKEY_new_raw_private_key(EVP_PKEY_ED25519, nullptr, key.seed.data(), key.seed.size()), EVP_PKEY_free);
    std::size_t size = key.publicKey.size();
    if (!pkey || EVP_PKEY_get_raw_public_key(pkey.get(), key.publicKey.data(), &size) != 1 || size != key.publicKey.size()) throw std::runtime_error("fixture key failed");
    return key;
}

std::string signedDocument(const FixtureKey& key, Json doc)
{
    const std::string canonical = doc.dump();
    std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)> pkey(EVP_PKEY_new_raw_private_key(EVP_PKEY_ED25519, nullptr, key.seed.data(), key.seed.size()), EVP_PKEY_free);
    std::unique_ptr<EVP_MD_CTX, decltype(&EVP_MD_CTX_free)> ctx(EVP_MD_CTX_new(), EVP_MD_CTX_free);
    std::array<std::uint8_t, 64> sig{}; std::size_t sigSize = sig.size();
    if (!pkey || !ctx || EVP_DigestSignInit(ctx.get(), nullptr, nullptr, nullptr, pkey.get()) != 1 ||
        EVP_DigestSign(ctx.get(), sig.data(), &sigSize, reinterpret_cast<const unsigned char*>(canonical.data()), canonical.size()) != 1 || sigSize != sig.size()) throw std::runtime_error("sign failed");
    doc["signature"] = Json{{"alg", "ed25519"}, {"canonicalization", "devour-json-v1"}, {"key_id", "fixture.update"}, {"value", b64(sig)}};
    return doc.dump();
}
std::string signedManifest(const FixtureKey& key)
{
    return signedDocument(key, unsignedManifest());
}

devour::client::UpdateReleaseTrustService service(const FixtureKey& key, bool rollout = true, std::uint64_t lastTrustedUnixSeconds = 0U, std::string installedVersion = "0.3.46")
{
    static FixedClock clock;
    devour::client::UpdateReleaseTrustPolicy policy;
    policy.policyRolloutAllowed = rollout;
    policy.rolloutDeviceId = "11111111-2222-3333-4444-555555555555";
    policy.lastTrustedUnixSeconds = lastTrustedUnixSeconds;
    policy.installedVersion = std::move(installedVersion);
    policy.trustedUpdateKeys.emplace("fixture.update", key.publicKey);
    return devour::client::UpdateReleaseTrustService(std::move(policy), clock);
}

void acceptsFixtureSignedManifest()
{
    const auto key = fixtureKey();
    const auto accepted = service(key).accept(signedManifest(key));
    expect(accepted.accepted(), std::string("fixture manifest rejected: ") + std::string(devour::client::updateReleaseErrorCode(accepted.error)));
}

void rejectsSignedInconsistentProductVersion()
{
    const auto key = fixtureKey();
    auto doc = unsignedManifest();
    doc["version"] = "0.3.48";
    const auto signedBytes = signedDocument(key, doc);
    expect(devour::client::parseUpdateReleaseManifest(signedBytes).error == UpdateReleaseError::InvalidArtifact,
        "signed inconsistent versions passed parser");
    expect(service(key).accept(signedBytes).error == UpdateReleaseError::InvalidArtifact,
        "signed inconsistent versions passed trust admission");
    using namespace devour::client;
    class Backend final : public IUpdateAuthorizationBackend {
    public:
        std::vector<std::uint8_t> record, floor;
        UpdateAuthorizationBackendError lock() override { return UpdateAuthorizationBackendError::None; }
        UpdateAuthorizationBackendLoad readRecord(std::size_t) override { return {.bytes=record, .error=record.empty()?UpdateAuthorizationBackendError::NotFound:UpdateAuthorizationBackendError::None}; }
        UpdateAuthorizationBackendLoad readFloor(std::size_t) override { return {.bytes=floor, .error=floor.empty()?UpdateAuthorizationBackendError::NotFound:UpdateAuthorizationBackendError::None}; }
        UpdateAuthorizationBackendError writeRecordAtomic(std::span<const std::uint8_t> b) override { record.assign(b.begin(),b.end()); return UpdateAuthorizationBackendError::None; }
        UpdateAuthorizationBackendError writeFloorAtomic(std::span<const std::uint8_t> b) override { floor.assign(b.begin(),b.end()); return UpdateAuthorizationBackendError::None; }
    } backend;
    UpdateAuthorizationStore store(backend);
    expect(store.initializeBaselineFromTrustedProvisioning({.machineRolloutId="11111111-2222-3333-4444-555555555555",.lastTrustedUnixSeconds=1800000000ULL},false)==UpdateAuthorizationStoreError::None,"baseline initialization failed");
    const auto beforeRecord=backend.record, beforeFloor=backend.floor;
    unsigned admissions=0, downstreamEffects=0, launches=0;
    auto admissionError=UpdateReleaseError::None;
    UpdateVerifierEffects effects;
    effects.loadPending=[&](std::string_view)->std::optional<UpdatePendingOperation> {
        ++admissions;
        const auto admission=service(key).accept(signedBytes);
        admissionError=admission.error;
        expect(admissionError==UpdateReleaseError::InvalidArtifact,
            "inconsistent signed pending authority did not reject the artifact");
        return std::nullopt;
    };
    effects.machineState=[&] { ++downstreamEffects; return UpdateMachineStateSnapshot{.cleanOpen=true}; };
    effects.stageHeldSource=[&](const auto& pending)->std::optional<UpdateStagedArtifact> {
        ++downstreamEffects;
        return UpdateStagedArtifact{.protectedPath=R"(C:\ProgramData\DevourAgent\staged\fixture.msi)",
            .size=pending.manifest.artifact.size,.sha256=pending.manifest.artifact.sha256};
    };
    effects.reverifyRelease=[&](const auto&,const auto&) { ++downstreamEffects; return true; };
    effects.readMsiIdentity=[&](const auto&)->std::optional<UpdateMsiIdentity> {
        ++downstreamEffects;
        return UpdateMsiIdentity{.productCode="11111111-2222-3333-4444-555555555555",
            .upgradeCode="3293ea6a-a489-504c-b448-46c35eb18fb8",.productVersion="0.3.47",.arch="x64"};
    };
    effects.launchFixedMsiexec=[&](const auto&,const auto&){++launches;return false;};
    const auto result=UpdatePrivilegedVerifierModel(store,effects).verifyAndLaunch("op_12345678");
    expect(admissions==1 && admissionError==UpdateReleaseError::InvalidArtifact &&
        result.error==UpdateVerifierError::PendingNotFound && downstreamEffects==0,
        "verifier did not reach exactly one signed admission and stop at its rejection");
    expect(!result.launched && launches==0 && backend.record==beforeRecord && backend.floor==beforeFloor,
        "signed inconsistent fixture launched or advanced retained authorization/floor");
}

void rejectsWrongKeyAndRollout()
{
    const auto key = fixtureKey();
    auto untrusted = fixtureKey(); untrusted.publicKey[0] ^= 1U;
    expect(service(untrusted).accept(signedManifest(key)).error == UpdateReleaseError::BadSignature, "wrong key accepted");
    expect(service(key, false).accept(signedManifest(key)).error == UpdateReleaseError::RolloutBlocked, "policy rollout gate ignored");
}
void rejectsClockRollbackAgainstRetainedMachineHistory()
{
    const auto key = fixtureKey();
    expect(service(key, true, 1800000000ULL).accept(signedManifest(key)).error == UpdateReleaseError::InvalidTimestamp, "retained trusted clock rollback accepted");
    NegativeClock clock;
    devour::client::UpdateReleaseTrustPolicy policy;
    policy.policyRolloutAllowed = true;
    policy.rolloutDeviceId = "11111111-2222-3333-4444-555555555555";
    policy.lastTrustedUnixSeconds = 1U;
    policy.installedVersion = "0.3.46";
    policy.trustedUpdateKeys.emplace("fixture.update", key.publicKey);
    expect(devour::client::UpdateReleaseTrustService(std::move(policy), clock).accept(signedManifest(key)).error ==
        UpdateReleaseError::InvalidTimestamp, "negative wall clock bypassed trusted clock floor");
}
void acceptParsedUsesCanonicalAuthorityNotMutableTypedFields()
{
    const auto key = fixtureKey();
    auto parsed = devour::client::parseUpdateReleaseManifest(signedManifest(key));
    expect(parsed.parsed(), "fixture parse failed");
    auto forged = *parsed.manifest;
    forged.version = "99.99.99";
    forged.artifact.sha256 = std::string(64, 'a');
    forged.artifact.size = 42U;
    forged.rollout.pct = 100U;
    forged.compatibility.awgEngine = 4U;
    const auto accepted = service(key).acceptParsed(std::move(forged));
    expect(accepted.accepted(), "canonical parsed manifest was rejected");
    expect(accepted.manifest->version == "0.3.47", "mutable forged version became authoritative");
    expect(accepted.manifest->artifact.sha256 == std::string(64, 'b'), "mutable forged artifact hash became authoritative");
    expect(accepted.manifest->artifact.size == 1048576U, "mutable forged artifact size became authoritative");
    expect(accepted.manifest->compatibility.awgEngine == 5U, "mutable forged compatibility became authoritative");
}
void acceptParsedDoesNotAllowForgedRolloutAdmission()
{
    const auto key = fixtureKey();
    auto blockedDoc = unsignedManifest();
    blockedDoc["rollout"]["pct"] = 0;
    auto parsed = devour::client::parseUpdateReleaseManifest(signedDocument(key, blockedDoc));
    expect(parsed.parsed(), "blocked fixture parse failed");
    parsed.manifest->rollout.pct = 100U;
    expect(service(key).acceptParsed(std::move(*parsed.manifest)).error == UpdateReleaseError::RolloutBlocked,
        "mutable forged rollout pct admitted blocked canonical release");
}

void semanticVersionGateUsesNumericComponents()
{
    const auto key = fixtureKey();
    auto lower = unsignedManifest();
    lower["release_seq"] = 3;
    lower["version"] = "0.3.99";
    lower["artifact"]["product_version"] = "0.3.99";
    expect(service(key, true, 0U, "0.3.100").accept(signedDocument(key, lower)).error == UpdateReleaseError::RollbackNotNewer,
        "numeric lower non-rollback version accepted");

    auto higher = unsignedManifest();
    higher["release_seq"] = 3;
    higher["version"] = "0.3.10";
    higher["artifact"]["product_version"] = "0.3.10";
    higher["compatibility"]["min_installed_version"] = "0.3.0";
    expect(service(key, true, 0U, "0.3.9").accept(signedDocument(key, higher)).accepted(),
        "numeric higher non-rollback version rejected");
}
void explicitRollbackRequiresSignedIntentAndHigherSequence()
{
    const auto key = fixtureKey();
    auto rollback = unsignedManifest();
    rollback["release_seq"] = 4;
    rollback["version"] = "0.3.99";
    rollback["artifact"]["product_version"] = "0.3.99";
    rollback["rollback"] = Json{{"allowed", true}, {"target_version", "0.3.99"}, {"reason", "fixture emergency rollback"}};
    expect(service(key, true, 0U, "0.3.100").accept(signedDocument(key, rollback)).accepted(),
        "explicit higher-sequence rollback rejected");
    devour::client::UpdateReleaseTrustPolicy policy;
    static FixedClock clock;
    policy.policyRolloutAllowed = true;
    policy.rolloutDeviceId = "11111111-2222-3333-4444-555555555555";
    policy.installedVersion = "0.3.100";
    policy.currentAuthorizedFloor = 4U;
    policy.trustedUpdateKeys.emplace("fixture.update", key.publicKey);
    expect(devour::client::UpdateReleaseTrustService(std::move(policy), clock).accept(signedDocument(key, rollback)).error ==
        UpdateReleaseError::RollbackNotNewer, "same-sequence rollback bypassed floor");
}


void signedMinimumInstalledVersionIsEnforced()
{
    const auto key = fixtureKey();
    auto minimumRequired = unsignedManifest();
    minimumRequired["version"] = "0.3.101";
    minimumRequired["artifact"]["product_version"] = "0.3.101";
    minimumRequired["compatibility"]["min_installed_version"] = "0.3.100";
    expect(service(key, true, 0U, "0.3.99").accept(signedDocument(key, minimumRequired)).error ==
        UpdateReleaseError::VersionStoreFailure, "installed version below signed minimum accepted");
    expect(service(key, true, 0U, "0.3.100").accept(signedDocument(key, minimumRequired)).accepted(),
        "installed version equal to signed minimum rejected");
    minimumRequired["compatibility"]["min_installed_version"] = "0.3.9";
    expect(service(key, true, 0U, "0.3.10").accept(signedDocument(key, minimumRequired)).accepted(),
        "numeric installed version above signed minimum rejected");
}
void installedVersionMissingOrInvalidFailsClosed()
{
    const auto key = fixtureKey();
    expect(service(key, true, 0U, "").accept(signedManifest(key)).error == UpdateReleaseError::VersionStoreFailure,
        "missing installed version accepted");
    expect(service(key, true, 0U, "not.a.version").accept(signedManifest(key)).error == UpdateReleaseError::VersionStoreFailure,
        "invalid installed version accepted");
}
void explicitRollbackCannotBypassSignedMinimum()
{
    const auto key = fixtureKey();
    auto rollback = unsignedManifest();
    rollback["release_seq"] = 4;
    rollback["version"] = "0.3.99";
    rollback["artifact"]["product_version"] = "0.3.99";
    rollback["compatibility"]["min_installed_version"] = "0.3.100";
    rollback["rollback"] = Json{{"allowed", true}, {"target_version", "0.3.99"}, {"reason", "fixture emergency rollback"}};
    expect(service(key, true, 0U, "0.3.99").accept(signedDocument(key, rollback)).error ==
        UpdateReleaseError::VersionStoreFailure, "explicit rollback bypassed signed minimum installed version");
}

void rolloutBucketRejectsInvalidAuthorityInputs()
{
    expect(!devour::client::updateReleaseRolloutBucket("", "11111111-2222-3333-4444-555555555555"), "empty namespace accepted");
    expect(!devour::client::updateReleaseRolloutBucket("Bad.Namespace", "11111111-2222-3333-4444-555555555555"), "invalid namespace accepted");
    expect(!devour::client::updateReleaseRolloutBucket("w1.fixture", "11111111-2222-3333-4444-55555555555Z"), "invalid machine uuid accepted");
    expect(devour::client::updateReleaseRolloutBucket("w1.fixture", "11111111-2222-3333-4444-555555555555").has_value(), "valid rollout bucket rejected");
}
} // namespace

int main()
{
    const std::vector<std::pair<std::string, std::function<void()>>> tests{{"reject signed inconsistent versions", rejectsSignedInconsistentProductVersion}, {"accept signed", acceptsFixtureSignedManifest}, {"reject wrong key rollout", rejectsWrongKeyAndRollout}, {"reject clock rollback", rejectsClockRollbackAgainstRetainedMachineHistory}, {"canonical authority", acceptParsedUsesCanonicalAuthorityNotMutableTypedFields}, {"canonical rollout", acceptParsedDoesNotAllowForgedRolloutAdmission}, {"semver", semanticVersionGateUsesNumericComponents}, {"explicit rollback", explicitRollbackRequiresSignedIntentAndHigherSequence}, {"min installed", signedMinimumInstalledVersionIsEnforced}, {"installed version required", installedVersionMissingOrInvalidFailsClosed}, {"rollback min gate", explicitRollbackCannotBypassSignedMinimum}, {"rollout bucket inputs", rolloutBucketRejectsInvalidAuthorityInputs}};
    std::size_t passed = 0; for (const auto& [name, test] : tests) { try { test(); ++passed; std::cout << "[PASS] " << name << '\n'; } catch (const std::exception& e) { std::cerr << "[FAIL] " << name << ": " << e.what() << '\n'; } }
    return passed == tests.size() ? 0 : 1;
}
