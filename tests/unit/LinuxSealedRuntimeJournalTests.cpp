#include "agent/linux/LinuxSealedRuntimeJournal.h"

#include <cstdint>
#include <functional>
#include <iostream>
#include <memory>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>

namespace {

using namespace devour::agent;
using devour::profile::SecretBytes;

void expect(const bool condition, const std::string& message)
{
    if (!condition) {
        throw std::runtime_error(message);
    }
}

[[nodiscard]] SecretBytes key(const std::uint8_t value = 0x51U)
{
    return SecretBytes(std::vector<std::uint8_t>(LinuxJournalKeyBytes, value));
}

[[nodiscard]] WireGuardIpAddress ipv4(
    const std::uint8_t a,
    const std::uint8_t b,
    const std::uint8_t c,
    const std::uint8_t d)
{
    WireGuardIpAddress value;
    value.bytes[0] = a;
    value.bytes[1] = b;
    value.bytes[2] = c;
    value.bytes[3] = d;
    return value;
}

[[nodiscard]] WireGuardConfiguration configuration()
{
    WireGuardConfiguration value;
    value.version = WireGuardConfigurationVersionV1;
    value.interfaceConfiguration.privateKey = SecretBytes(
        std::vector<std::uint8_t>(WireGuardKeyBytes, 0x11U));
    value.interfaceConfiguration.listenPort = 51821U;
    value.interfaceConfiguration.addresses = {
        {.address = ipv4(10U, 66U, 0U, 2U), .prefixLength = 32U},
    };
    value.interfaceConfiguration.dnsServers = {ipv4(1U, 1U, 1U, 1U)};
    value.interfaceConfiguration.mtu = 1280U;
    value.peer.publicKey.fill(0x22U);
    value.peer.endpoint = {
        .address = ipv4(198U, 51U, 100U, 9U),
        .port = 51820U,
    };
    value.peer.allowedNetworks = {
        {.address = ipv4(0U, 0U, 0U, 0U), .prefixLength = 0U},
    };
    return value;
}

[[nodiscard]] LinuxWireGuardRuntimeJournalRecord record(
    std::string sessionId = "11111111-1111-4111-8111-111111111111",
    std::string interfaceName = "rbwg0")
{
    auto value = configuration();
    auto plan = makeLinuxWireGuardNetworkPlan(
        value, std::move(interfaceName), 51820U, 51820U);
    if (!plan.has_value()) {
        throw std::runtime_error("test plan invalid");
    }
    return {
        .sessionId = std::move(sessionId),
        .phase = LinuxWireGuardRuntimePhase::Prepared,
        .plan = std::move(*plan),
    };
}

class FakeStore final : public ILinuxSealedRecordStore {
public:
    std::vector<std::uint8_t> record;
    LinuxSealedRecordStoreError loadError{
        LinuxSealedRecordStoreError::None};
    LinuxSealedRecordStoreError saveError{
        LinuxSealedRecordStoreError::None};
    LinuxSealedRecordStoreError removeError{
        LinuxSealedRecordStoreError::None};

    [[nodiscard]] LinuxSealedRecordLoad load(const std::string& name) override
    {
        expect(name == "wireguard-runtime-v1", "record name changed");
        if (loadError != LinuxSealedRecordStoreError::None) {
            return {.error = loadError};
        }
        if (record.empty()) {
            return {.error = LinuxSealedRecordStoreError::NotFound};
        }
        return {.record = record, .error = LinuxSealedRecordStoreError::None};
    }

    [[nodiscard]] LinuxSealedRecordStoreError save(
        const std::string& name,
        const std::span<const std::uint8_t> sealedRecord) override
    {
        expect(name == "wireguard-runtime-v1", "record name changed");
        if (saveError != LinuxSealedRecordStoreError::None) {
            return saveError;
        }
        record.assign(sealedRecord.begin(), sealedRecord.end());
        return LinuxSealedRecordStoreError::None;
    }

    [[nodiscard]] LinuxSealedRecordStoreError remove(
        const std::string& name) override
    {
        expect(name == "wireguard-runtime-v1", "record name changed");
        if (removeError != LinuxSealedRecordStoreError::None) {
            return removeError;
        }
        record.clear();
        return LinuxSealedRecordStoreError::None;
    }
};

void encryptedRoundTripReopensExactly()
{
    auto store = std::make_shared<FakeStore>();
    const auto expected = record();
    {
        LinuxSealedWireGuardRuntimeJournal journal(store, key());
        expect(journal.load().loaded(), "empty journal was unhealthy");
        expect(
            journal.save(expected) == LinuxWireGuardRuntimeJournalError::None,
            "prepared record was not persisted");
    }
    expect(
        store->record.size() > 8U &&
            std::string(store->record.begin(), store->record.begin() + 8) ==
                "RBLJ0001",
        "runtime record was not sealed");
    LinuxSealedWireGuardRuntimeJournal reopened(store, key());
    const auto loaded = reopened.load();
    expect(
        loaded.loaded() && loaded.records ==
            std::vector<LinuxWireGuardRuntimeJournalRecord>{expected},
        "reopened runtime record changed");
}

class ScopedStore final : public ILinuxSealedRecordStore {
public:
    explicit ScopedStore(std::string name)
        : expectedName_(std::move(name))
    {
    }

    [[nodiscard]] LinuxSealedRecordLoad load(const std::string& name) override
    {
        expect(name == expectedName_, "semantic journal used another record name");
        return backing.load("wireguard-runtime-v1");
    }

    [[nodiscard]] LinuxSealedRecordStoreError save(
        const std::string& name,
        const std::span<const std::uint8_t> sealedRecord) override
    {
        expect(name == expectedName_, "semantic journal saved another record name");
        return backing.save("wireguard-runtime-v1", sealedRecord);
    }

    [[nodiscard]] LinuxSealedRecordStoreError remove(
        const std::string& name) override
    {
        expect(name == expectedName_, "semantic journal removed another record name");
        return backing.remove("wireguard-runtime-v1");
    }

    FakeStore backing;

private:
    std::string expectedName_;
};

void semanticUuidV5ReopensExactlyForWireGuardAndAmneziaWg()
{
    constexpr char SemanticSessionId[] =
        "7b2cb3f0-2d8c-5d2a-9c63-111111111111";
    const std::vector<std::pair<std::string, std::string>> scopes{
        {"wireguard-runtime-v1", "devour-linux-wireguard-runtime-v1"},
        {"amneziawg-runtime-v1", "devour-linux-amneziawg-runtime-v1"},
    };
    for (const auto& [name, binding] : scopes) {
        auto store = std::make_shared<ScopedStore>(name);
        auto expected = record(SemanticSessionId,
            name == "wireguard-runtime-v1" ? "rbwg0" : "rbaw0");
        {
            LinuxSealedWireGuardRuntimeJournal journal(store, key(), name, binding);
            expect(journal.save(expected) == LinuxWireGuardRuntimeJournalError::None,
                "canonical semantic UUIDv5 session was rejected by journal save");
        }
        const std::string sealedText(
            store->backing.record.begin(), store->backing.record.end());
        expect(sealedText.find(SemanticSessionId) == std::string::npos,
            "semantic session identity escaped its sealed envelope");
        expect(openLinuxJournalRecord(key(), binding, store->backing.record).opened(),
            "semantic UUIDv5 record did not authenticate with its own binding");
        expect(!openLinuxJournalRecord(key(), binding + "-foreign",
                   store->backing.record).opened(),
            "semantic UUIDv5 record authenticated with a foreign binding");

        LinuxSealedWireGuardRuntimeJournal reopened(store, key(), name, binding);
        const auto loaded = reopened.load();
        expect(loaded.loaded() && loaded.records ==
                   std::vector<LinuxWireGuardRuntimeJournalRecord>{expected},
            "reopened semantic UUIDv5 session or network plan changed");
        expect(loaded.records.front().sessionId == SemanticSessionId,
            "journal normalized or replaced the semantic UUIDv5 session identity");
        expected.phase = LinuxWireGuardRuntimePhase::GuardInstalled;
        expect(reopened.save(expected) == LinuxWireGuardRuntimeJournalError::None,
            "semantic UUIDv5 session did not advance to its exact next phase");
        LinuxSealedWireGuardRuntimeJournal afterPhase(store, key(), name, binding);
        const auto advanced = afterPhase.load();
        expect(advanced.loaded() && advanced.records ==
                   std::vector<LinuxWireGuardRuntimeJournalRecord>{expected},
            "semantic UUIDv5 identity was not retained after phase persistence");
        store->backing.record.back() ^= 0x01U;
        LinuxSealedWireGuardRuntimeJournal tampered(store, key(), name, binding);
        expect(tampered.load().error == LinuxWireGuardRuntimeJournalError::InvalidRecord,
            "tampered semantic UUIDv5 record was accepted");
    }
}

void phaseTransitionAndConflictAreExact()
{
    auto store = std::make_shared<FakeStore>();
    LinuxSealedWireGuardRuntimeJournal journal(store, key());
    auto prepared = record();
    expect(
        journal.save(prepared) == LinuxWireGuardRuntimeJournalError::None,
        "prepare failed");
    auto guarded = prepared;
    guarded.phase = LinuxWireGuardRuntimePhase::GuardInstalled;
    expect(
        journal.save(guarded) == LinuxWireGuardRuntimeJournalError::None,
        "next phase failed");
    expect(
        journal.save(prepared) == LinuxWireGuardRuntimeJournalError::Conflict,
        "phase rollback was accepted");
    auto conflicting = guarded;
    ++conflicting.plan.routingTable;
    expect(
        journal.save(conflicting) ==
            LinuxWireGuardRuntimeJournalError::Conflict,
        "plan mutation was accepted");
}

void protectedIdleReopensAndAllowsExactSuccessorSlot()
{
    for (std::uint8_t stoppedAt = 1U; stoppedAt <= 7U; ++stoppedAt) {
        auto store = std::make_shared<FakeStore>();
        LinuxSealedWireGuardRuntimeJournal journal(store, key());
        auto current = record();
        for (std::uint8_t phase = 1U; phase <= stoppedAt; ++phase) {
            current.phase = static_cast<LinuxWireGuardRuntimePhase>(phase);
            expect(journal.save(current) == LinuxWireGuardRuntimeJournalError::None,
                "failed to reach source phase for protected cleanup");
        }
        current.phase = LinuxWireGuardRuntimePhase::ProtectedIdle;
        expect(journal.save(current) == LinuxWireGuardRuntimeJournalError::None,
            "matching cleanup could not retain a protected idle guard");
        LinuxSealedWireGuardRuntimeJournal reopened(store, key());
        const auto loaded = reopened.load();
        expect(loaded.loaded() && loaded.records ==
            std::vector<LinuxWireGuardRuntimeJournalRecord>{current},
            "protected idle guard was not restored after reopen");
        expect(reopened.save(current) == LinuxWireGuardRuntimeJournalError::None,
            "protected idle persistence was not idempotent");

        auto successor = record("22222222-2222-4222-8222-222222222222");
        successor.plan.endpoint.port = 51822U;
        successor.plan.peerPublicKey.fill(0x33U);
        expect(reopened.save(successor) == LinuxWireGuardRuntimeJournalError::None,
            "new prepared session could not replace the retained guard slot");
        LinuxSealedWireGuardRuntimeJournal afterSuccessor(store, key());
        const auto restored = afterSuccessor.load();
        expect(restored.loaded() && restored.records ==
            std::vector<LinuxWireGuardRuntimeJournalRecord>{successor},
            "successor did not replace the idle slot durably");
    }
}

void idleAndActivePlanRetargetingFailClosed()
{
    auto store = std::make_shared<FakeStore>();
    LinuxSealedWireGuardRuntimeJournal journal(store, key());
    auto current = record();
    auto idle = current;
    idle.phase = LinuxWireGuardRuntimePhase::ProtectedIdle;
    expect(journal.save(idle) == LinuxWireGuardRuntimeJournalError::Conflict,
        "unprepared protected idle guard was created");
    expect(journal.save(current) == LinuxWireGuardRuntimeJournalError::None,
        "prepare failed");
    auto replacement = record("22222222-2222-4222-8222-222222222222");
    replacement.plan.endpoint.port = 51822U;
    const auto preparedCiphertext = store->record;
    expect(journal.save(replacement) == LinuxWireGuardRuntimeJournalError::Conflict &&
        store->record == preparedCiphertext,
        "active slot accepted a different session or plan");
    auto changedIdle = idle;
    changedIdle.plan.endpoint.port = 51822U;
    expect(journal.save(changedIdle) == LinuxWireGuardRuntimeJournalError::Conflict,
        "cleanup changed the protected plan");
    expect(journal.save(idle) == LinuxWireGuardRuntimeJournalError::None,
        "matching idle save failed");
    const auto idleCiphertext = store->record;
    expect(journal.save(changedIdle) == LinuxWireGuardRuntimeJournalError::Conflict,
        "idle guard accepted a different endpoint");
    auto retargeted = current;
    retargeted.plan.interfaceName = "rbwg1";
    expect(journal.save(retargeted) == LinuxWireGuardRuntimeJournalError::Conflict,
        "idle session was retargeted to another interface");
    auto skipped = replacement;
    skipped.phase = LinuxWireGuardRuntimePhase::GuardInstalled;
    expect(journal.save(skipped) == LinuxWireGuardRuntimeJournalError::Conflict &&
        store->record == idleCiphertext,
        "idle replacement skipped the prepared phase or modified durable state");
}

void unknownPhaseRemainsInvalidAfterIdleAddition()
{
    auto store = std::make_shared<FakeStore>();
    LinuxSealedWireGuardRuntimeJournal journal(store, key());
    auto value = record();
    expect(journal.save(value) == LinuxWireGuardRuntimeJournalError::None,
        "unknown phase seed save failed");
    value.phase = static_cast<LinuxWireGuardRuntimePhase>(9U);
    expect(journal.save(value) == LinuxWireGuardRuntimeJournalError::InvalidRecord,
        "unknown runtime phase was accepted by save");
    const auto opened = openLinuxJournalRecord(key(),
        "devour-linux-wireguard-runtime-v1", store->record);
    expect(opened.opened(), "test fixture did not open");
    std::vector<std::uint8_t> bytes(
        opened.plaintext->bytes().begin(), opened.plaintext->bytes().end());
    const auto phaseOffset = 9U + 2U + value.sessionId.size() +
        2U + value.plan.interfaceName.size();
    bytes.at(phaseOffset) = 9U;
    auto sealed = sealLinuxJournalRecord(key(),
        "devour-linux-wireguard-runtime-v1", SecretBytes(std::move(bytes)));
    expect(sealed.sealed(), "unknown phase fixture did not seal");
    store->record = std::move(sealed.record);
    expect(journal.load().error == LinuxWireGuardRuntimeJournalError::InvalidRecord,
        "authenticated unknown phase was accepted by load");
}

void idleSuccessorCannotStealAnotherSessionIdentity()
{
    auto store = std::make_shared<FakeStore>();
    LinuxSealedWireGuardRuntimeJournal journal(store, key());
    auto first = record();
    const auto second = record("22222222-2222-4222-8222-222222222222", "rbwg1");
    expect(journal.save(first) == LinuxWireGuardRuntimeJournalError::None &&
        journal.save(second) == LinuxWireGuardRuntimeJournalError::None,
        "two-slot seed save failed");
    first.phase = LinuxWireGuardRuntimePhase::ProtectedIdle;
    expect(journal.save(first) == LinuxWireGuardRuntimeJournalError::None,
        "first slot did not become protected idle");
    auto conflictingSuccessor = first;
    conflictingSuccessor.phase = LinuxWireGuardRuntimePhase::Prepared;
    conflictingSuccessor.sessionId = second.sessionId;
    const auto durable = store->record;
    expect(journal.save(conflictingSuccessor) == LinuxWireGuardRuntimeJournalError::Conflict &&
        store->record == durable,
        "idle successor stole another slot's session identity");
    LinuxSealedWireGuardRuntimeJournal reopened(store, key());
    const auto loaded = reopened.load();
    expect(loaded.loaded() && loaded.records ==
        std::vector<LinuxWireGuardRuntimeJournalRecord>{first, second},
        "conflicting successor corrupted the multi-slot journal");
}

void tamperAndWrongKeyFailClosed()
{
    auto store = std::make_shared<FakeStore>();
    LinuxSealedWireGuardRuntimeJournal journal(store, key());
    expect(
        journal.save(record()) == LinuxWireGuardRuntimeJournalError::None,
        "seed save failed");
    const auto sealed = store->record;
    store->record.back() ^= 0x01U;
    LinuxSealedWireGuardRuntimeJournal tampered(store, key());
    expect(
        tampered.load().error ==
            LinuxWireGuardRuntimeJournalError::InvalidRecord,
        "tampered journal was opened");
    store->record = sealed;
    LinuxSealedWireGuardRuntimeJournal wrongKey(store, key(0x52U));
    expect(
        wrongKey.load().error ==
            LinuxWireGuardRuntimeJournalError::InvalidRecord,
        "wrong journal key was accepted");
}

void clearPreservesOtherRecordsThenRemovesFile()
{
    auto store = std::make_shared<FakeStore>();
    LinuxSealedWireGuardRuntimeJournal journal(store, key());
    const auto first = record();
    const auto second = record(
        "22222222-2222-4222-8222-222222222222", "rbwg1");
    expect(
        journal.save(first) == LinuxWireGuardRuntimeJournalError::None &&
            journal.save(second) == LinuxWireGuardRuntimeJournalError::None,
        "multi-record save failed");
    expect(
        journal.clear("rbwg0") == LinuxWireGuardRuntimeJournalError::None,
        "first clear failed");
    const auto remaining = journal.load();
    expect(
        remaining.loaded() && remaining.records ==
            std::vector<LinuxWireGuardRuntimeJournalRecord>{second},
        "clear removed foreign record");
    expect(
        journal.clear("rbwg1") == LinuxWireGuardRuntimeJournalError::None &&
            store->record.empty() && journal.load().loaded(),
        "final clear did not remove durable file");
}

void storageFailuresStayUnavailable()
{
    auto store = std::make_shared<FakeStore>();
    LinuxSealedWireGuardRuntimeJournal journal(store, key());
    store->loadError = LinuxSealedRecordStoreError::StorageFailure;
    expect(
        journal.load().error ==
            LinuxWireGuardRuntimeJournalError::StorageFailure,
        "load failure was hidden");
    store->loadError = LinuxSealedRecordStoreError::None;
    store->saveError = LinuxSealedRecordStoreError::StorageFailure;
    expect(
        journal.save(record()) ==
            LinuxWireGuardRuntimeJournalError::StorageFailure,
        "save failure was hidden");
    store->saveError = LinuxSealedRecordStoreError::None;
    expect(
        journal.save(record()) == LinuxWireGuardRuntimeJournalError::None,
        "seed after save recovery failed");
    store->removeError = LinuxSealedRecordStoreError::StorageFailure;
    expect(
        journal.clear("rbwg0") ==
            LinuxWireGuardRuntimeJournalError::StorageFailure,
        "remove failure was hidden");
}

} // namespace

int main()
{
    const std::vector<std::pair<std::string, std::function<void()>>> tests{
        {"encrypted round trip reopens exact", encryptedRoundTripReopensExactly},
        {"semantic UUIDv5 WG AWG sealed round trip", semanticUuidV5ReopensExactlyForWireGuardAndAmneziaWg},
        {"phase transition conflict exact", phaseTransitionAndConflictAreExact},
        {"protected idle reopen and successor", protectedIdleReopensAndAllowsExactSuccessorSlot},
        {"idle and active retarget fail closed", idleAndActivePlanRetargetingFailClosed},
        {"unknown phase remains invalid", unknownPhaseRemainsInvalidAfterIdleAddition},
        {"idle successor preserves other session identity", idleSuccessorCannotStealAnotherSessionIdentity},
        {"tamper wrong key fail closed", tamperAndWrongKeyFailClosed},
        {"clear preserves records removes file", clearPreservesOtherRecordsThenRemovesFile},
        {"storage failures unavailable", storageFailuresStayUnavailable},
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
