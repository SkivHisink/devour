#include "agent/android/AndroidKeystoreMobileStageProfileBackend.h"
#include "client/android/AndroidKeystoreLifecycleStores.h"
#include "client/android/AndroidKeystoreRecordStore.h"
#include "client/android/AndroidKeystoreSelfHostedKeyStore.h"
#include "client/SelfHostedKeyCatalogCodec.h"
#include "../helpers/NativeOwnWireGuardFixture.h"

#include <nlohmann/json.hpp>

#include <algorithm>
#include <cstdint>
#include <functional>
#include <iostream>
#include <memory>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>

namespace {

using devour::client::android_secure::AndroidKeystoreRecordError;
using devour::client::android_secure::AndroidKeystoreRecordStore;

void expect(const bool condition, const std::string& message)
{
    if (!condition) {
        throw std::runtime_error(message);
    }
}

void nonAndroidHostAlwaysFailsClosed()
{
    const std::vector<std::uint8_t> record{1U, 2U, 3U};
    const std::vector<std::uint8_t> binding{4U, 5U};
    AndroidKeystoreRecordStore store(
        "com.devour.host-contract", "record-v1", 64U);
    expect(
        store.save(record, binding) ==
                AndroidKeystoreRecordError::AccessDenied &&
            store.addIfAbsent(record, binding) ==
                AndroidKeystoreRecordError::AccessDenied &&
            store.replaceIfBindingMatches(
                record, binding, binding) ==
                AndroidKeystoreRecordError::AccessDenied &&
            store.load().error ==
                AndroidKeystoreRecordError::AccessDenied &&
            store.remove() ==
                AndroidKeystoreRecordError::AccessDenied &&
            store.removeIfBindingMatches(binding) ==
                AndroidKeystoreRecordError::AccessDenied,
        "non-Android host contract reached a native storage path");
}

void invalidInputsAreRejectedBeforeJni()
{
    AndroidKeystoreRecordStore store(
        "com.devour.host-contract", "record-v1", 4U);
    const std::vector<std::uint8_t> empty;
    const std::vector<std::uint8_t> binding{1U};
    const std::vector<std::uint8_t> oversized{1U, 2U, 3U, 4U, 5U};
    expect(
        store.save(empty, binding) ==
                AndroidKeystoreRecordError::InvalidRecord &&
            store.save(oversized, binding) ==
                AndroidKeystoreRecordError::InvalidRecord &&
            store.removeIfBindingMatches(empty) ==
                AndroidKeystoreRecordError::InvalidRecord,
        "invalid Android record reached the JNI boundary");
}

void typedStoresCompileAgainstTheBoundary()
{
    devour::agent::mobile::AndroidKeystoreMobileStageProfileBackend stage(
        "com.devour.host.stage");
    devour::client::AndroidKeystoreDeviceCredentialStore credentials(
        "com.devour.host.credentials");
    devour::client::AndroidKeystorePendingEnrollmentStore enrollment(
        "com.devour.host.enrollment");
    devour::client::AndroidKeystoreCatalogRefreshStateStore catalog(
        "com.devour.host.catalog",
        "0bf705ee-7c2d-5b47-806a-abcff21107ff");
    devour::client::AndroidKeystoreClientControlOperationJournal journal(
        "com.devour.host.control");
    devour::profile::AndroidKeystoreManifestVersionStore versions(
        "com.devour.host.versions");
    devour::failover::AndroidKeystoreFailoverStateStore failover(
        "com.devour.host.failover");
    devour::client::AndroidKeystoreSelfHostedKeyStore keys(
        "com.devour.host.saved-keys");
    static_cast<void>(credentials);
    static_cast<void>(enrollment);
    static_cast<void>(catalog);
    static_cast<void>(journal);
    static_cast<void>(versions);
    static_cast<void>(failover);
    expect(
        stage.load().error == devour::agent::mobile::
                MobileStageProfileBackendError::UnprotectFailure,
        "mobile stage backend did not fail closed on the host");
    expect(keys.load().error == devour::client::AndroidSelfHostedKeyStoreError::UnprotectFailure,
        "saved-key store did not fail closed without Android Keystore");
}

void invalidConfigurationIsRejected()
{
    bool rejected = false;
    try {
        [[maybe_unused]] AndroidKeystoreRecordStore invalid(
            "", "record-v1", 64U);
    } catch (const std::invalid_argument&) {
        rejected = true;
    }
    expect(rejected, "empty Android Keystore namespace was accepted");
}

class FakeProtectedCatalogBackend final : public devour::client::IAndroidSelfHostedCatalogRecordBackend {
public:
    std::vector<std::uint8_t> record;
    std::vector<std::uint8_t> binding;
    AndroidKeystoreRecordError loadFailure{AndroidKeystoreRecordError::None};
    AndroidKeystoreRecordError writeFailure{AndroidKeystoreRecordError::None};
    unsigned writes{0U};

    [[nodiscard]] devour::client::android_secure::AndroidKeystoreRecordLoad load() override
    {
        if (loadFailure != AndroidKeystoreRecordError::None) return {.error = loadFailure};
        if (record.empty()) return {.error = AndroidKeystoreRecordError::NotFound};
        return {.record = devour::profile::SecretBytes(record)};
    }
    [[nodiscard]] AndroidKeystoreRecordError addIfAbsent(const std::span<const std::uint8_t> value,
        const std::span<const std::uint8_t> replacementBinding) override
    {
        if (!record.empty()) return AndroidKeystoreRecordError::Conflict;
        return save(value, replacementBinding);
    }
    [[nodiscard]] AndroidKeystoreRecordError replaceIfBindingMatches(const std::span<const std::uint8_t> value,
        const std::span<const std::uint8_t> expectedBinding,
        const std::span<const std::uint8_t> replacementBinding) override
    {
        if (!std::ranges::equal(binding, expectedBinding)) return AndroidKeystoreRecordError::Conflict;
        return save(value, replacementBinding);
    }
private:
    [[nodiscard]] AndroidKeystoreRecordError save(const std::span<const std::uint8_t> value,
        const std::span<const std::uint8_t> replacementBinding)
    {
        ++writes;
        if (writeFailure != AndroidKeystoreRecordError::None) return writeFailure;
        record.assign(value.begin(), value.end());
        binding.assign(replacementBinding.begin(), replacementBinding.end());
        return AndroidKeystoreRecordError::None;
    }
};

constexpr std::string_view Server = "11111111-1111-4111-8111-111111111111";
constexpr std::string_view WgKey = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa";
constexpr std::string_view AwgKey = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb";

devour::profile::SecretBytes syntheticSavedConfiguration(const bool amnezia)
{
    auto native = devour::client::parseNativeWireGuardImport(devour::tests::ownWireGuardText(),
        devour::tests::ownWireGuardMetadata(Server));
    expect(native.parsed(), "synthetic Android catalog configuration failed");
    const auto encoded = devour::client::encodeNativeWireGuardConfiguration(*native.configuration);
    auto object = nlohmann::json::from_cbor(encoded.bytes());
    object.erase(object.begin() + 3, object.end());
    object[2][3].erase(object[2][3].end() - 1);
    auto wireGuard = nlohmann::json::to_cbor(object);
    if (!amnezia) return devour::profile::SecretBytes(std::move(wireGuard));
    return devour::profile::SecretBytes(nlohmann::json::to_cbor(nlohmann::json::array({2U,
        nlohmann::json::binary(wireGuard), nlohmann::json::array({5U,40U,1000U,128U,128U,16U,32U,
            4136342092U,1554590791U,384387082U,3318813352U})})));
}

void addSavedWireGuard(devour::client::AndroidKeystoreSelfHostedKeyStore& store)
{
    const auto changed = store.mutate([](devour::client::SelfHostedKeyCatalog& catalog) {
        return catalog.importVpnConfiguration(Server, WgKey, "wg_adaptive", syntheticSavedConfiguration(false)) ==
            devour::client::SelfHostedKeyError::None && catalog.advanceRevision();
    });
    expect(changed.loaded() && changed.catalog->size() == 1U, "Android saved-key initial CAS did not publish");
}

void savedCatalogRetainsWireGuardAndAmnezia()
{
    using namespace devour::client;
    auto backend = std::make_unique<FakeProtectedCatalogBackend>();
    auto* record = backend.get();
    AndroidKeystoreSelfHostedKeyStore store(std::move(backend));
    expect(store.load().error == AndroidSelfHostedKeyStoreError::NotFound, "missing Android catalog was not explicit");
    addSavedWireGuard(store);
    const auto changed = store.mutate([](SelfHostedKeyCatalog& catalog) {
        return catalog.importVpnConfiguration(Server, AwgKey, "amneziawg", syntheticSavedConfiguration(true)) ==
            SelfHostedKeyError::None && catalog.advanceRevision();
    });
    const auto restored = store.load();
    expect(changed.loaded() && restored.loaded() && restored.catalog->size() == 2U &&
        restored.catalog->revision() == 2U && record->writes == 2U && record->binding.size() == 32U,
        "Android saved-key codec/revision/CAS binding did not survive reload");
    for (const auto& metadata : restored.catalog->keys()) {
        const auto prepared = restored.catalog->prepareConnection(metadata.keyId,
            {ConnectionSourceKind::SelfHosted,std::string(Server)});
        const auto expected = syntheticSavedConfiguration(metadata.protocol == "amneziawg");
        expect(prepared && !prepared->metadata.localNetwork &&
            std::ranges::equal(prepared->configuration.bytes(), expected.bytes()),
            "Android saved WG/AWG typed bytes were changed or lost");
    }
}

void rejectedCatalogMutationsNeverPublish()
{
    using namespace devour::client;
    auto backend = std::make_unique<FakeProtectedCatalogBackend>();
    auto* record = backend.get();
    AndroidKeystoreSelfHostedKeyStore store(std::move(backend));
    addSavedWireGuard(store);
    const auto original = record->record;
    const auto rejected = store.mutate([](SelfHostedKeyCatalog& catalog) {
        static_cast<void>(catalog.removeKey(WgKey));
        return false;
    });
    expect(rejected.error == AndroidSelfHostedKeyStoreError::MutationRejected && record->record == original &&
        record->writes == 1U && store.load().catalog->size() == 1U,
        "rejected Android mutation published a partial catalog");
    const auto rollback = store.mutate([](SelfHostedKeyCatalog& catalog) {
        catalog = SelfHostedKeyCatalog{};
        return true;
    });
    expect(rollback.error == AndroidSelfHostedKeyStoreError::MutationRejected && record->record == original &&
        record->writes == 1U && store.load().catalog->revision() == 1U,
        "Android mutation rolled back the durable staging revision");
    record->writeFailure = AndroidKeystoreRecordError::StorageFailure;
    const auto failed = store.mutate([](SelfHostedKeyCatalog& catalog) { catalog.clear(); return true; });
    expect(failed.error == AndroidSelfHostedKeyStoreError::WriteFailure && record->record == original,
        "Android storage failure replaced the durable catalog");
}

void catalogConflictDoesNotReplayPrivateMutation()
{
    using namespace devour::client;
    auto backend = std::make_unique<FakeProtectedCatalogBackend>();
    auto* record = backend.get();
    AndroidKeystoreSelfHostedKeyStore store(std::move(backend));
    addSavedWireGuard(store);
    const auto original = record->record;
    record->binding.assign(32U, 0U);
    unsigned calls = 0U;
    const auto changed = store.mutate([&](SelfHostedKeyCatalog& catalog) { ++calls; return catalog.advanceRevision(); });
    expect(changed.error == AndroidSelfHostedKeyStoreError::Conflict && calls == 1U &&
        record->record == original && store.load().catalog->revision() == 1U,
        "conflicting Android writer replayed private input or overwrote a newer binding");
}

void malformedAndUnavailableCatalogsFailClosed()
{
    using namespace devour::client;
    auto backend = std::make_unique<FakeProtectedCatalogBackend>();
    auto* record = backend.get();
    AndroidKeystoreSelfHostedKeyStore store(std::move(backend));
    record->record = {1U,2U,3U};
    unsigned calls = 0U;
    const auto mutate = [&] { return store.mutate([&](SelfHostedKeyCatalog&) { ++calls; return true; }); };
    expect(store.load().error == AndroidSelfHostedKeyStoreError::InvalidCatalog &&
        mutate().error == AndroidSelfHostedKeyStoreError::InvalidCatalog && calls == 0U && record->writes == 0U,
        "malformed Android catalog became a fresh empty catalog");
    record->loadFailure = AndroidKeystoreRecordError::AccessDenied;
    expect(store.load().error == AndroidSelfHostedKeyStoreError::UnprotectFailure &&
        mutate().error == AndroidSelfHostedKeyStoreError::UnprotectFailure && calls == 0U,
        "Android Keystore refusal allowed a catalog mutation");
}

void catalogTransportBoundIsCheckedBeforeMutation()
{
    using namespace devour::client;
    auto backend = std::make_unique<FakeProtectedCatalogBackend>();
    auto* record = backend.get();
    AndroidKeystoreSelfHostedKeyStore store(std::move(backend));
    record->record.assign(MaximumAndroidSelfHostedCatalogBytes + 1U, 1U);
    unsigned calls = 0U;
    const auto changed = store.mutate([&](SelfHostedKeyCatalog&) { ++calls; return true; });
    expect(store.load().error == AndroidSelfHostedKeyStoreError::LimitExceeded &&
        changed.error == AndroidSelfHostedKeyStoreError::LimitExceeded && calls == 0U && record->writes == 0U,
        "oversized Android catalog entered a private mutation");
}

} // namespace

int main()
{
    const std::vector<
        std::pair<std::string, std::function<void()>>>
        tests{
            {"host JNI fail closed", nonAndroidHostAlwaysFailsClosed},
            {"input validation", invalidInputsAreRejectedBeforeJni},
            {"typed store linkage", typedStoresCompileAgainstTheBoundary},
            {"configuration validation", invalidConfigurationIsRejected},
            {"saved WG AWG catalog reload and CAS", savedCatalogRetainsWireGuardAndAmnezia},
            {"rejected saved catalog mutations are atomic", rejectedCatalogMutationsNeverPublish},
            {"saved catalog conflict does not replay private input", catalogConflictDoesNotReplayPrivateMutation},
            {"malformed and unavailable saved catalogs fail closed", malformedAndUnavailableCatalogsFailClosed},
            {"saved catalog transport bound", catalogTransportBoundIsCheckedBeforeMutation},
        };
    std::size_t passed = 0U;
    for (const auto& [name, test] : tests) {
        try {
            test();
            ++passed;
            std::cout << "[PASS] " << name << '\n';
        } catch (const std::exception& error) {
            std::cerr << "[FAIL] " << name << ": "
                      << error.what() << '\n';
        }
    }
    std::cout << passed << '/' << tests.size() << " tests passed\n";
    return passed == tests.size() ? 0 : 1;
}
