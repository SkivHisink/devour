#include "agent/linux/LinuxSealedUserspaceRuntimeJournal.h"

#include <algorithm>
#include <cstdint>
#include <iostream>
#include <map>
#include <memory>
#include <span>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>

namespace {

using namespace devour::agent;
using devour::profile::SecretBytes;

constexpr char CandidateId[] =
    "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa";

void expect(const bool condition, const std::string& message)
{
    if (!condition) {
        throw std::runtime_error(message);
    }
}

[[nodiscard]] SecretBytes key(const std::uint8_t fill = 0x42U)
{
    return SecretBytes(std::vector<std::uint8_t>(LinuxJournalKeyBytes, fill));
}

[[nodiscard]] LinuxUserspaceRuntimeJournalRecord record(
    const LinuxUserspaceRuntimePhase phase =
        LinuxUserspaceRuntimePhase::Prepared)
{
    LinuxUserspaceRuntimeJournalRecord result{
        .candidateId = CandidateId,
        .phase = phase,
        .plan = {
            .guardId = "hy2",
            .interfaceName = "DevourHy2",
            .transport = LinuxUserspaceEndpointTransport::Udp,
            .mtu = 1500U,
        },
    };
    result.plan.endpoint.address.family = WireGuardAddressFamily::Ipv4;
    result.plan.endpoint.address.bytes[0] = 198U;
    result.plan.endpoint.address.bytes[1] = 51U;
    result.plan.endpoint.address.bytes[2] = 100U;
    result.plan.endpoint.address.bytes[3] = 27U;
    result.plan.endpoint.port = 443U;
    return result;
}

class MemoryStore final : public ILinuxSealedRecordStore {
public:
    LinuxSealedRecordLoad load(const std::string& name) override
    {
        const auto found = values.find(name);
        if (found == values.end()) {
            return {.error = LinuxSealedRecordStoreError::NotFound};
        }
        return {.record = found->second};
    }

    LinuxSealedRecordStoreError save(
        const std::string& name,
        const std::span<const std::uint8_t> sealedRecord) override
    {
        values[name] = std::vector<std::uint8_t>(
            sealedRecord.begin(), sealedRecord.end());
        return LinuxSealedRecordStoreError::None;
    }

    LinuxSealedRecordStoreError remove(const std::string& name) override
    {
        return values.erase(name) == 0U
            ? LinuxSealedRecordStoreError::NotFound
            : LinuxSealedRecordStoreError::None;
    }

    std::map<std::string, std::vector<std::uint8_t>> values;
};

void testRoundTripAndPhaseMonotonicity()
{
    auto store = std::make_shared<MemoryStore>();
    LinuxSealedUserspaceRuntimeJournal journal(store, key(), "hy2");
    expect(journal.load().loaded(), "empty journal did not load");

    auto current = record();
    expect(
        journal.save(current) == LinuxUserspaceRuntimeJournalError::None,
        "prepared record was not saved");
    expect(
        store->values.contains("userspace-runtime-v2-hy2"),
        "journal used the wrong durable record name");
    const auto& sealed = store->values.at("userspace-runtime-v2-hy2");
    const std::string sealedText(sealed.begin(), sealed.end());
    expect(
        sealedText.find(CandidateId) == std::string::npos &&
            sealedText.find("DevourHy2") == std::string::npos,
        "journal metadata escaped the sealed envelope");

    LinuxSealedUserspaceRuntimeJournal reopened(store, key(), "hy2");
    const auto loaded = reopened.load();
    expect(
        loaded.loaded() && loaded.records.size() == 1U &&
            loaded.records.front() == current,
        "sealed userspace record did not round-trip");

    auto skipped = current;
    skipped.phase = LinuxUserspaceRuntimePhase::ProcessStarted;
    expect(
        reopened.save(skipped) ==
            LinuxUserspaceRuntimeJournalError::Conflict,
        "journal accepted a skipped runtime phase");
    current.phase = LinuxUserspaceRuntimePhase::GuardInstalled;
    expect(
        reopened.save(current) == LinuxUserspaceRuntimeJournalError::None,
        "journal rejected the next runtime phase");
    current.phase = LinuxUserspaceRuntimePhase::ProcessStarted;
    expect(
        reopened.save(current) == LinuxUserspaceRuntimeJournalError::None,
        "journal rejected the process phase");
    current.phase = LinuxUserspaceRuntimePhase::NetworkConfigured;
    expect(
        reopened.save(current) == LinuxUserspaceRuntimeJournalError::None,
        "journal rejected the network phase");
    current.phase = LinuxUserspaceRuntimePhase::Verified;
    expect(
        reopened.save(current) == LinuxUserspaceRuntimeJournalError::None,
        "journal rejected the verified phase");

    expect(
        reopened.clear("hy2") == LinuxUserspaceRuntimeJournalError::None &&
            reopened.load().records.empty(),
        "journal clear was not idempotent and complete");
    expect(
        reopened.clear("hy2") == LinuxUserspaceRuntimeJournalError::None,
        "missing journal clear was not idempotent");
}

void testSemanticUuidV5ReopensExactlyForEachUserspaceGuard()
{
    constexpr char SemanticCandidateId[] =
        "7b2cb3f0-2d8c-5d2a-9c63-111111111111";
    const std::vector<std::pair<std::string, std::string>> guards{
        {"hy2", "DevourHy2"},
        {"xray", "DevourXray"},
        {"openvpn", "DevourOvpn"},
    };
    for (const auto& [guard, interfaceName] : guards) {
        auto store = std::make_shared<MemoryStore>();
        auto expected = record();
        expected.candidateId = SemanticCandidateId;
        expected.plan.guardId = guard;
        expected.plan.interfaceName = interfaceName;
        expected.plan.transport = guard == "xray"
            ? LinuxUserspaceEndpointTransport::Tcp
            : LinuxUserspaceEndpointTransport::Udp;
        {
            LinuxSealedUserspaceRuntimeJournal journal(store, key(), guard);
            expect(journal.save(expected) == LinuxUserspaceRuntimeJournalError::None,
                "canonical semantic UUIDv5 candidate was rejected by journal save");
        }
        const auto name = "userspace-runtime-v2-" + guard;
        const auto binding = "devour-linux-userspace-runtime-v2-" + guard;
        expect(store->values.size() == 1U && store->values.contains(name),
            "semantic candidate was persisted under another engine record name");
        const auto& sealed = store->values.at(name);
        const std::string sealedText(sealed.begin(), sealed.end());
        expect(sealedText.find(SemanticCandidateId) == std::string::npos,
            "semantic candidate identity escaped its sealed envelope");
        expect(openLinuxJournalRecord(key(), binding, sealed).opened(),
            "semantic UUIDv5 record did not authenticate with its own binding");
        expect(!openLinuxJournalRecord(key(), binding + "-foreign", sealed).opened(),
            "semantic UUIDv5 record authenticated with a foreign binding");

        LinuxSealedUserspaceRuntimeJournal reopened(store, key(), guard);
        const auto loaded = reopened.load();
        expect(loaded.loaded() && loaded.records ==
                   std::vector<LinuxUserspaceRuntimeJournalRecord>{expected},
            "reopened semantic UUIDv5 candidate or tunnel plan changed");
        expect(loaded.records.front().candidateId == SemanticCandidateId,
            "journal normalized or replaced the semantic UUIDv5 candidate identity");
        expected.phase = LinuxUserspaceRuntimePhase::GuardInstalled;
        expect(reopened.save(expected) == LinuxUserspaceRuntimeJournalError::None,
            "semantic UUIDv5 candidate did not advance to its exact next phase");
        LinuxSealedUserspaceRuntimeJournal afterPhase(store, key(), guard);
        const auto advanced = afterPhase.load();
        expect(advanced.loaded() && advanced.records ==
                   std::vector<LinuxUserspaceRuntimeJournalRecord>{expected},
            "semantic UUIDv5 identity was not retained after phase persistence");
        store->values.at(name).back() ^= 0x01U;
        LinuxSealedUserspaceRuntimeJournal tampered(store, key(), guard);
        expect(tampered.load().error == LinuxUserspaceRuntimeJournalError::InvalidRecord,
            "tampered semantic UUIDv5 userspace record was accepted");
    }
}

void testBindingAndTamperFailClosed()
{
    auto store = std::make_shared<MemoryStore>();
    LinuxSealedUserspaceRuntimeJournal journal(store, key(), "hy2");
    expect(
        journal.save(record()) == LinuxUserspaceRuntimeJournalError::None,
        "unable to prepare tamper fixture");

    LinuxSealedUserspaceRuntimeJournal wrongKey(store, key(0x24U), "hy2");
    expect(
        wrongKey.load().error ==
            LinuxUserspaceRuntimeJournalError::InvalidRecord,
        "wrong journal key was accepted");

    auto& sealed = store->values.at("userspace-runtime-v2-hy2");
    sealed.back() ^= 0x01U;
    LinuxSealedUserspaceRuntimeJournal tampered(store, key(), "hy2");
    expect(
        tampered.load().error ==
            LinuxUserspaceRuntimeJournalError::InvalidRecord,
        "tampered userspace journal was accepted");

    auto mismatched = record();
    mismatched.plan.guardId = "xray";
    expect(
        journal.save(mismatched) ==
            LinuxUserspaceRuntimeJournalError::InvalidRecord,
        "journal accepted another engine guard id");
    expect(
        journal.clear("xray") ==
            LinuxUserspaceRuntimeJournalError::InvalidRecord,
        "journal cleared another engine guard id");
}

void testProtectedIdleReopensAndAllowsSuccessor()
{
    for (std::uint8_t stoppedAt = 1U; stoppedAt <= 5U; ++stoppedAt) {
        auto store = std::make_shared<MemoryStore>();
        LinuxSealedUserspaceRuntimeJournal journal(store, key(), "hy2");
        auto current = record();
        for (std::uint8_t phase = 1U; phase <= stoppedAt; ++phase) {
            current.phase = static_cast<LinuxUserspaceRuntimePhase>(phase);
            expect(journal.save(current) == LinuxUserspaceRuntimeJournalError::None,
                "failed to reach source phase for protected cleanup");
        }
        current.phase = LinuxUserspaceRuntimePhase::ProtectedIdle;
        expect(journal.save(current) == LinuxUserspaceRuntimeJournalError::None,
            "matching cleanup did not persist protected idle");
        LinuxSealedUserspaceRuntimeJournal reopened(store, key(), "hy2");
        const auto loaded = reopened.load();
        expect(loaded.loaded() && loaded.records ==
            std::vector<LinuxUserspaceRuntimeJournalRecord>{current},
            "protected idle guard was not restored after reopen");
        expect(reopened.save(current) == LinuxUserspaceRuntimeJournalError::None,
            "protected idle save was not idempotent");

        auto successor = record();
        successor.candidateId = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb";
        successor.plan.endpoint.port = 8443U;
        successor.plan.mtu = 1400U;
        expect(reopened.save(successor) == LinuxUserspaceRuntimeJournalError::None,
            "new prepared candidate could not replace the idle slot");
        LinuxSealedUserspaceRuntimeJournal afterSuccessor(store, key(), "hy2");
        const auto restored = afterSuccessor.load();
        expect(restored.loaded() && restored.records ==
            std::vector<LinuxUserspaceRuntimeJournalRecord>{successor},
            "successor did not durably replace the idle slot");
    }
}

void testActiveReplacementAndIdleRetargetingFailClosed()
{
    auto store = std::make_shared<MemoryStore>();
    LinuxSealedUserspaceRuntimeJournal journal(store, key(), "hy2");
    const auto current = record();
    auto idle = record(LinuxUserspaceRuntimePhase::ProtectedIdle);
    expect(journal.save(idle) == LinuxUserspaceRuntimeJournalError::Conflict,
        "unprepared protected idle guard was created");
    expect(journal.save(current) == LinuxUserspaceRuntimeJournalError::None,
        "prepare failed");
    auto replacement = record();
    replacement.candidateId = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb";
    replacement.plan.endpoint.port = 8443U;
    const auto preparedCiphertext = store->values;
    expect(journal.save(replacement) == LinuxUserspaceRuntimeJournalError::Conflict &&
        store->values == preparedCiphertext,
        "active slot accepted a different candidate or plan");
    auto changedIdle = idle;
    changedIdle.plan.endpoint.port = 8443U;
    expect(journal.save(changedIdle) == LinuxUserspaceRuntimeJournalError::Conflict,
        "cleanup changed the protected plan");
    expect(journal.save(idle) == LinuxUserspaceRuntimeJournalError::None,
        "matching idle save failed");
    const auto idleCiphertext = store->values;
    expect(journal.save(changedIdle) == LinuxUserspaceRuntimeJournalError::Conflict,
        "idle guard accepted a different endpoint");
    auto retargeted = replacement;
    retargeted.plan.interfaceName = "DevourOther";
    expect(journal.save(retargeted) == LinuxUserspaceRuntimeJournalError::Conflict,
        "idle replacement retargeted another interface");
    retargeted = replacement;
    retargeted.plan.guardId = "xray";
    expect(journal.save(retargeted) == LinuxUserspaceRuntimeJournalError::InvalidRecord,
        "idle replacement retargeted another guard");
    auto skipped = replacement;
    skipped.phase = LinuxUserspaceRuntimePhase::GuardInstalled;
    expect(journal.save(skipped) == LinuxUserspaceRuntimeJournalError::Conflict &&
        store->values == idleCiphertext,
        "idle replacement skipped prepared phase or modified durable state");
}

void testUnknownPhaseRemainsInvalid()
{
    auto store = std::make_shared<MemoryStore>();
    LinuxSealedUserspaceRuntimeJournal journal(store, key(), "hy2");
    auto value = record();
    expect(journal.save(value) == LinuxUserspaceRuntimeJournalError::None,
        "unknown phase seed save failed");
    value.phase = static_cast<LinuxUserspaceRuntimePhase>(7U);
    expect(journal.save(value) == LinuxUserspaceRuntimeJournalError::InvalidRecord,
        "unknown userspace phase was accepted by save");
    const auto opened = openLinuxJournalRecord(key(),
        "devour-linux-userspace-runtime-v2-hy2",
        store->values.at("userspace-runtime-v2-hy2"));
    expect(opened.opened(), "test fixture did not open");
    std::vector<std::uint8_t> bytes(
        opened.plaintext->bytes().begin(), opened.plaintext->bytes().end());
    const auto phaseOffset = 8U + 1U + value.candidateId.size() +
        1U + value.plan.guardId.size() + 1U + value.plan.interfaceName.size();
    bytes.at(phaseOffset) = 7U;
    auto sealed = sealLinuxJournalRecord(key(),
        "devour-linux-userspace-runtime-v2-hy2", SecretBytes(std::move(bytes)));
    expect(sealed.sealed(), "unknown phase fixture did not seal");
    store->values["userspace-runtime-v2-hy2"] = std::move(sealed.record);
    expect(journal.load().error == LinuxUserspaceRuntimeJournalError::InvalidRecord,
        "authenticated unknown phase was accepted by load");
}

} // namespace

void testDirectMarkTrailerKeepsOlderRecordsExact()
{
    // Device routing rules add an optional trailer; a plan without a direct
    // permit must keep the exact older record so its recovery is unchanged.
    auto plain = std::make_shared<MemoryStore>();
    LinuxSealedUserspaceRuntimeJournal plainJournal(plain, key(), "hy2");
    expect(plainJournal.save(record()) == LinuxUserspaceRuntimeJournalError::None,
        "plain record was not saved");
    auto marked = std::make_shared<MemoryStore>();
    LinuxSealedUserspaceRuntimeJournal markedJournal(marked, key(), "hy2");
    auto withMark = record();
    withMark.plan.directMark = 0x525801U;
    expect(markedJournal.save(withMark) == LinuxUserspaceRuntimeJournalError::None,
        "direct-permit record was not saved");
    expect(marked->values.at("userspace-runtime-v2-hy2").size() ==
            plain->values.at("userspace-runtime-v2-hy2").size() + 4U,
        "direct-permit trailer changed the older record layout");
    LinuxSealedUserspaceRuntimeJournal reopened(marked, key(), "hy2");
    const auto loaded = reopened.load();
    expect(loaded.loaded() && loaded.records.size() == 1U && loaded.records.front() == withMark &&
            loaded.records.front().plan.directMark == 0x525801U,
        "direct-permit mark did not round-trip");
    LinuxSealedUserspaceRuntimeJournal plainReopened(plain, key(), "hy2");
    const auto plainLoaded = plainReopened.load();
    expect(plainLoaded.loaded() && plainLoaded.records.size() == 1U &&
            plainLoaded.records.front().plan.directMark == 0U,
        "older record gained a direct permit");
}

int main()
{
    try {
        testRoundTripAndPhaseMonotonicity();
        testSemanticUuidV5ReopensExactlyForEachUserspaceGuard();
        testBindingAndTamperFailClosed();
        testProtectedIdleReopensAndAllowsSuccessor();
        testActiveReplacementAndIdleRetargetingFailClosed();
        testUnknownPhaseRemainsInvalid();
        testDirectMarkTrailerKeepsOlderRecordsExact();
    } catch (const std::exception& error) {
        std::cerr << "Linux sealed userspace journal test failed: "
                  << error.what() << '\n';
        return 1;
    }
    std::cout << "Linux sealed userspace journal tests passed\n";
    return 0;
}
