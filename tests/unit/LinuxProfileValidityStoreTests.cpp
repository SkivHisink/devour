#include "agent/linux/LinuxProfileValidityStore.h"

#include <algorithm>
#include <array>
#include <functional>
#include <iostream>
#include <limits>
#include <memory>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>

namespace {

using namespace devour::agent;
using devour::profile::SecretBytes;
constexpr std::uint64_t Now = 1700000000U;

void expect(const bool condition, const std::string& message)
{
    if (!condition) {
        throw std::runtime_error(message);
    }
}

[[nodiscard]] SecretBytes key(const std::uint8_t marker = 0x71U)
{
    return SecretBytes(std::vector<std::uint8_t>(LinuxJournalKeyBytes, marker));
}

class FakeStore final : public ILinuxSealedRecordStore {
public:
    std::vector<std::uint8_t> record;
    LinuxSealedRecordStoreError loadError{LinuxSealedRecordStoreError::None};
    LinuxSealedRecordStoreError saveError{LinuxSealedRecordStoreError::None};
    bool throwOnLoad{false};
    bool throwOnSave{false};
    std::size_t writes{0U};
    std::size_t removes{0U};

    [[nodiscard]] LinuxSealedRecordLoad load(const std::string& name) override
    {
        expect(name == LinuxProfileValidityRecordName, "wrong validity slot");
        if (throwOnLoad) {
            throw std::runtime_error("injected backing store load failure");
        }
        if (loadError != LinuxSealedRecordStoreError::None) {
            return {.error = loadError};
        }
        if (record.empty()) {
            return {.error = LinuxSealedRecordStoreError::NotFound};
        }
        return {.record = record};
    }

    [[nodiscard]] LinuxSealedRecordStoreError save(
        const std::string& name, const std::span<const std::uint8_t> value) override
    {
        expect(name == LinuxProfileValidityRecordName, "wrong validity slot");
        ++writes;
        if (throwOnSave) {
            throw std::runtime_error("injected backing store save failure");
        }
        if (saveError != LinuxSealedRecordStoreError::None) {
            return saveError;
        }
        record.assign(value.begin(), value.end());
        return LinuxSealedRecordStoreError::None;
    }

    [[nodiscard]] LinuxSealedRecordStoreError remove(const std::string&) override
    {
        ++removes;
        record.clear();
        return LinuxSealedRecordStoreError::None;
    }
};

[[nodiscard]] LinuxProfileValidityRecord record(const unsigned int identifier = 1U)
{
    LinuxProfileValidityRecord value;
    const auto suffix = std::to_string(identifier);
    value.profileId = "11111111-1111-4111-8111-" +
        std::string(12U - suffix.size(), '0') + suffix;
    value.version = 27U;
    value.epoch = 5U;
    value.digest.fill(0x91U);
    value.validity = AgentProfileValidity{
        .issuedAtUnixSeconds = Now,
        .refreshAfterUnixSeconds = Now + 100U,
        .notBeforeUnixSeconds = Now,
        .offlineUsableUntilUnixSeconds = Now + 1000U,
        .continueExistingUntilUnixSeconds = Now + 2000U,
        .notAfterUnixSeconds = Now + 3000U,
        .epoch = value.epoch,
        .bootSessionId = std::string(64U, 'c'),
        .bootElapsedMilliseconds = 100000U,
    };
    value.anchor = ProfileValidityClockSample{
        .wallUnixSeconds = Now + 10U,
        .elapsedMilliseconds = 100000U,
        .bootId = std::string(64U, 'a'),
    };
    value.lastSample = *value.anchor;
    value.lastSample->wallUnixSeconds += 10U;
    value.lastSample->elapsedMilliseconds += 10000U;
    value.effectiveUnixSeconds = Now + 20U;
    return value;
}

[[nodiscard]] LinuxProfileValidityRecord legacyRecord(const unsigned int identifier = 2U)
{
    auto value = record(identifier);
    value.epoch = 0U;
    value.validity.reset();
    value.anchor.reset();
    value.lastSample.reset();
    value.effectiveUnixSeconds = 0U;
    return value;
}

[[nodiscard]] std::vector<std::uint8_t> plaintext(const FakeStore& backing)
{
    const auto opened = openLinuxJournalRecord(key(),
        LinuxProfileValidityRecordBinding, backing.record);
    expect(opened.opened(), "test record did not authenticate");
    return {opened.plaintext->bytes().begin(), opened.plaintext->bytes().end()};
}

void installPlaintext(
    FakeStore& backing, std::vector<std::uint8_t> bytes,
    const std::string_view binding = LinuxProfileValidityRecordBinding)
{
    const auto sealed = sealLinuxJournalRecord(key(), binding, SecretBytes(std::move(bytes)));
    expect(sealed.sealed(), "test record did not seal");
    backing.record = sealed.record;
}

void writeU64(
    std::vector<std::uint8_t>& bytes, const std::size_t offset, std::uint64_t value)
{
    for (std::size_t index = 0U; index < 8U; ++index) {
        bytes.at(offset + 7U - index) = static_cast<std::uint8_t>(value);
        value >>= 8U;
    }
}

void encryptedRoundTripSurvivesReopen()
{
    auto backing = std::make_shared<FakeStore>();
    auto anchored = record(3U);
    anchored.lastSample.reset();
    const std::vector<LinuxProfileValidityRecord> expected{
        record(), legacyRecord(), anchored};
    expect(expected.front().validity->bootSessionId != expected.front().anchor->bootId,
        "fixture must distinguish the signed boot proof from the raw local boot identity");
    {
        LinuxSealedProfileValidityStore store(backing, key());
        const auto empty = store.load();
        expect(empty && empty->empty(), "missing state was not healthy empty state");
        expect(store.save(expected), "valid state did not persist");
    }
    expect(std::search(backing->record.begin(), backing->record.end(),
        expected.front().profileId.begin(), expected.front().profileId.end()) ==
        backing->record.end(), "profile identifier leaked into ciphertext");
    LinuxSealedProfileValidityStore reopened(backing, key());
    const auto loaded = reopened.load();
    expect(loaded && *loaded == expected, "reopened state lost validity or clock metadata");
    const auto oldCiphertext = backing->record;
    expect(reopened.save(expected), "repeat persistence failed");
    expect(oldCiphertext != backing->record, "repeat persistence reused the nonce");
}

void terminalTombstonesSurviveReopen()
{
    auto backing = std::make_shared<FakeStore>();
    std::vector<LinuxProfileValidityRecord> expected;
    for (const auto failure : {LocalAgentSessionError::ProfileExpired,
             LocalAgentSessionError::ClockUntrusted, LocalAgentSessionError::ProfileNotYetValid}) {
        auto value = record(static_cast<unsigned int>(expected.size()) + 1U);
        value.failure = failure;
        expected.push_back(std::move(value));
    }
    LinuxSealedProfileValidityStore store(backing, key());
    expect(store.save(expected), "terminal tombstones were not persisted");
    LinuxSealedProfileValidityStore reopened(backing, key());
    const auto loaded = reopened.load();
    expect(loaded && *loaded == expected, "terminal state was erased during reopen");
    expect(store.save({}), "empty snapshot did not persist");
    expect(!backing->record.empty() && backing->removes == 0U,
        "empty snapshot deleted authenticated state instead of saving it");
    const auto empty = reopened.load();
    expect(empty && empty->empty(), "authenticated empty snapshot did not reopen");
}

void tamperKeyAndBindingFailClosed()
{
    auto backing = std::make_shared<FakeStore>();
    LinuxSealedProfileValidityStore store(backing, key());
    expect(store.save({record()}), "seed save failed");
    const auto original = backing->record;
    LinuxSealedProfileValidityStore wrongKey(backing, key(0x72U));
    expect(!wrongKey.load(), "wrong root key was accepted");
    for (const std::size_t index : std::array<std::size_t, 5U>{
             0U, 8U, 20U, 24U, original.size() - 1U}) {
        backing->record = original;
        backing->record[index] ^= 1U;
        expect(!store.load(), "tampered sealed state was accepted");
    }
    backing->record = original;
    const auto bytes = plaintext(*backing);
    installPlaintext(*backing, bytes, "devour-linux-wireguard-runtime-v1");
    expect(!store.load(), "cross-journal ciphertext replay was accepted");
    backing->record = original;
    backing->record.pop_back();
    expect(!store.load(), "truncated sealed state was accepted");
}

void malformedAuthenticatedPlaintextsFailClosed()
{
    auto backing = std::make_shared<FakeStore>();
    LinuxSealedProfileValidityStore store(backing, key());
    expect(store.save({record()}), "seed save failed");
    const auto valid = plaintext(*backing);
    expect(valid.size() == 391U, "unexpected fixed state layout");
    const std::vector<std::function<void(std::vector<std::uint8_t>&)>> mutations{
        [](auto& bytes) { bytes[0U] = 'X'; },
        [](auto& bytes) { bytes[8U] = 65U; },
        [](auto& bytes) { bytes[8U] = 0U; },
        [](auto& bytes) { bytes[9U] = 'A'; },
        [](auto& bytes) { writeU64(bytes, 45U, 0U); },
        [](auto& bytes) { writeU64(bytes, 53U, 4U); },
        [](auto& bytes) { bytes[93U] = 15U; },
        [](auto& bytes) { bytes[93U] = 1U; },
        [](auto& bytes) { writeU64(bytes, 118U, Now); },
        [](auto& bytes) { bytes[150U] = 'g'; },
        [](auto& bytes) { writeU64(bytes, 214U, 100001U); },
        [](auto& bytes) { bytes[238U] = 'g'; },
        [](auto& bytes) { bytes[318U] = 'b'; },
        [](auto& bytes) { writeU64(bytes, 310U, 99999U); },
        [](auto& bytes) { writeU64(bytes, 302U, Now + 9U); },
        [](auto& bytes) { writeU64(bytes, 382U, Now + 19U); },
        [](auto& bytes) { writeU64(bytes, 382U, 4102444801ULL); },
        [](auto& bytes) { bytes[390U] = 4U; },
        [](auto& bytes) { bytes.push_back(0U); },
    };
    for (std::size_t index = 0U; index < mutations.size(); ++index) {
        auto bytes = valid;
        mutations[index](bytes);
        installPlaintext(*backing, std::move(bytes));
        expect(!store.load(), "authenticated malformed record accepted at mutation " +
            std::to_string(index));
    }
    for (std::size_t length = 1U; length < valid.size(); ++length) {
        installPlaintext(*backing, {valid.begin(), valid.begin() +
            static_cast<std::ptrdiff_t>(length)});
        expect(!store.load(), "truncated plaintext accepted at byte " + std::to_string(length));
    }
    auto duplicate = valid;
    duplicate[8U] = 2U;
    duplicate.insert(duplicate.end(), valid.begin() + 9, valid.end());
    installPlaintext(*backing, std::move(duplicate));
    expect(!store.load(), "duplicate profile record was accepted");
    installPlaintext(*backing, std::vector<std::uint8_t>(MaximumLinuxJournalPlaintextBytes, 0U));
    expect(!store.load(), "oversized plaintext was accepted");
}

void invalidSavesNeverTouchDurableState()
{
    auto backing = std::make_shared<FakeStore>();
    LinuxSealedProfileValidityStore store(backing, key());
    expect(store.save({record()}), "seed save failed");
    const auto durable = backing->record;
    const auto writes = backing->writes;
    const std::vector<std::function<void(LinuxProfileValidityRecord&)>> mutations{
        [](auto& value) { value.profileId[0] = 'A'; },
        [](auto& value) { value.profileId.clear(); },
        [](auto& value) { value.version = 0U; },
        [](auto& value) { --value.epoch; },
        [](auto& value) { value.validity->epoch = 0U; },
        [](auto& value) { value.validity->bootSessionId[0] = 'g'; },
        [](auto& value) { value.validity->bootSessionId.pop_back(); },
        [](auto& value) { value.validity->bootElapsedMilliseconds = 100001U; },
        [](auto& value) { value.validity->offlineUsableUntilUnixSeconds = Now; },
        [](auto& value) { value.anchor.reset(); },
        [](auto& value) { value.anchor->bootId.pop_back(); },
        [](auto& value) { value.lastSample->bootId[0] = 'b'; },
        [](auto& value) { value.lastSample->elapsedMilliseconds = 99999U; },
        [](auto& value) { value.lastSample->wallUnixSeconds = Now; },
        [](auto& value) { value.effectiveUnixSeconds = Now + 19U; },
        [](auto& value) { value.effectiveUnixSeconds = 4102444801ULL; },
        [](auto& value) { value.lastSample->elapsedMilliseconds =
            (std::numeric_limits<std::uint64_t>::max)(); },
        [](auto& value) { value.failure = LocalAgentSessionError::AdapterFailure; },
        [](auto& value) { value.validity.reset(); },
    };
    for (const auto& mutate : mutations) {
        auto value = record();
        mutate(value);
        expect(!store.save({value}), "invalid state was saved");
    }
    auto legacy = legacyRecord();
    legacy.epoch = 1U;
    expect(!store.save({legacy}), "legacy record accepted nonzero epoch");
    legacy = legacyRecord();
    legacy.effectiveUnixSeconds = Now;
    expect(!store.save({legacy}), "legacy record accepted clock metadata");
    expect(!store.save({record(), record()}), "duplicate snapshot was saved");
    expect(backing->writes == writes && backing->record == durable,
        "invalid input reached durable storage");
}

void boundedCapacityIsExact()
{
    auto backing = std::make_shared<FakeStore>();
    LinuxSealedProfileValidityStore store(backing, key());
    std::vector<LinuxProfileValidityRecord> records;
    for (unsigned int index = 1U; index <= MaximumLinuxProfileValidityRecords; ++index) {
        records.push_back(record(index));
    }
    expect(store.save(records), "maximum snapshot was rejected");
    const auto loaded = store.load();
    expect(loaded && *loaded == records, "maximum snapshot did not round trip");
    expect(plaintext(*backing).size() == 24457U,
        "maximum snapshot layout exceeded its fixed bound");
    const auto durable = backing->record;
    records.push_back(record(65U));
    expect(!store.save(records), "snapshot beyond capacity was accepted");
    expect(backing->record == durable, "oversized snapshot modified durable state");
}

void storageFailuresRemainFailures()
{
    auto backing = std::make_shared<FakeStore>();
    LinuxSealedProfileValidityStore store(backing, key());
    expect(store.save({record()}), "seed save failed");
    const auto durable = backing->record;
    for (const auto error : {LinuxSealedRecordStoreError::StorageFailure,
             LinuxSealedRecordStoreError::InvalidRecord}) {
        backing->loadError = error;
        expect(!store.load(), "storage load error became healthy state");
        backing->saveError = error;
        expect(!store.save({record(2U)}), "storage save error was ignored");
    }
    backing->loadError = LinuxSealedRecordStoreError::None;
    backing->saveError = LinuxSealedRecordStoreError::None;
    backing->throwOnLoad = true;
    backing->throwOnSave = true;
    expect(!store.load() && !store.save({record()}), "backing exceptions escaped fail-closed methods");
    expect(backing->record == durable, "failed persistence replaced previous state");
}

void configurationMustProvideRootStoreAndKey()
{
    bool rejected = false;
    try {
        LinuxSealedProfileValidityStore store(nullptr, key());
    } catch (const std::invalid_argument&) {
        rejected = true;
    }
    expect(rejected, "missing root backing store was accepted");
    rejected = false;
    try {
        LinuxSealedProfileValidityStore store(std::make_shared<FakeStore>(),
            SecretBytes(std::vector<std::uint8_t>(31U, 0x71U)));
    } catch (const std::invalid_argument&) {
        rejected = true;
    }
    expect(rejected, "invalid root encryption key was accepted");
}

} // namespace

int main()
{
    const std::vector<std::pair<std::string, std::function<void()>>> tests{
        {"encrypted round trip survives reopen", encryptedRoundTripSurvivesReopen},
        {"terminal tombstones survive reopen", terminalTombstonesSurviveReopen},
        {"tamper key and binding fail closed", tamperKeyAndBindingFailClosed},
        {"malformed authenticated plaintexts fail closed", malformedAuthenticatedPlaintextsFailClosed},
        {"invalid saves never touch durable state", invalidSavesNeverTouchDurableState},
        {"bounded capacity is exact", boundedCapacityIsExact},
        {"storage failures remain failures", storageFailuresRemainFailures},
        {"root store and key required", configurationMustProvideRootStoreAndKey},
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
