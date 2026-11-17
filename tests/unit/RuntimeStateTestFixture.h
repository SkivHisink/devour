#pragma once
#include "RuntimeOwnerLeaseTestFixture.h"
#include "client_runtime/OperationAdmission.h"
#include <algorithm>
#include <filesystem>

namespace runtime_state_test {
using namespace runtime_test;

// Test-owned atomic protected-I/O contract. The bytes are an injected durable
// image, not a DPAPI or OS-identity proof. No production path is ever opened.
class MemoryRuntimeStorage final : public IRuntimeStateStorage {
public:
    RuntimeStateBytes read() override {
        ++reads;
        if (unavailable) return {RuntimeStateError::Unavailable,{}};
        if (bytes.empty() && everCommitted) return {RuntimeStateError::Unavailable,{}};
        return {bytes.empty()?RuntimeStateError::NotFound:RuntimeStateError::None,bytes};
    }
    RuntimeStateError compareExchange(std::span<const std::uint8_t> expected,std::span<const std::uint8_t> replacement) override {
        ++writeAttempts;
        if (unavailable || failWrite) return RuntimeStateError::Unavailable;
        if (bytes.empty() && everCommitted) return RuntimeStateError::Unavailable;
        if (!std::equal(expected.begin(),expected.end(),bytes.begin(),bytes.end())) return RuntimeStateError::Conflict;
        bytes.assign(replacement.begin(),replacement.end()); ++writes; everCommitted=true;
        return loseWriteReply?RuntimeStateError::OutcomeUnknown:RuntimeStateError::None;
    }
    std::vector<std::uint8_t> bytes;
    bool unavailable{},failWrite{},loseWriteReply{},everCommitted{};
    std::size_t reads{},writes{},writeAttempts{};
};
inline RuntimeConnectionBinding binding() {
    return {"test-account","test-profile","test-device",7U,"test-route","wireguard"};
}
inline RuntimeConnectionReceipt receipt(const std::string& id) {
    return {id,binding(),11U,12U,13U,"test-principal","test-machine","test-selection","test-session"};
}
inline RuntimeOperationRequest request(const std::string& id,std::uint64_t revision=0U) {
    return {id,revision,binding(),receipt(id)};
}
inline RuntimeOperationRequest stopRequest(const std::string& id,std::uint64_t revision) {
    return {id,revision,{},{}};
}
struct StateFixture {
    std::shared_ptr<Slot> slot=std::make_shared<Slot>();
    Provider provider{slot};
    RuntimeHostResult owner;
    std::shared_ptr<MemoryRuntimeStorage> storage=std::make_shared<MemoryRuntimeStorage>();
    std::shared_ptr<RuntimeStateTransaction> transaction;
    std::shared_ptr<OperationAdmission> admission;
    explicit StateFixture(RuntimeCrashHook hook={}) {
        owner=RuntimeFactoryHost::create(provider,[](const auto&) { return std::make_unique<RuntimeComposition>(); });
        expect(owner.host!=nullptr,"fixture principal admission refused");
        transaction=std::make_shared<RuntimeStateTransaction>(storage,std::move(hook));
        admission=std::make_shared<OperationAdmission>(transaction);
    }
    RuntimeMutationTicket ticket() const { return owner.host->ticket(); }
    void reconstruct() {
        admission.reset(); transaction.reset(); owner.host.reset();
        owner=RuntimeFactoryHost::create(provider,[](const auto&) { return std::make_unique<RuntimeComposition>(); });
        expect(owner.host!=nullptr,"fixture reconstruction owner refused");
        transaction=std::make_shared<RuntimeStateTransaction>(storage);
        admission=std::make_shared<OperationAdmission>(transaction);
    }
    RuntimeOperationToken start(const std::string& id="start-1") {
        const auto before=admission->snapshot(ticket());
        expect(before.loaded(),"fresh runtime state unavailable");
        auto result=admission->explicitStart(ticket(),request(id,before.state.revision));
        expect(result.accepted(),"explicit Start did not atomically commit intent and operation");
        return result.operation->token;
    }
};
} // namespace runtime_state_test
