#pragma once
#include "client_runtime/RuntimeAdmission.h"
#include <atomic>
#include <iostream>
#include <map>
#include <mutex>
#include <stdexcept>
#include <string>

namespace runtime_test {
using namespace devour::client_runtime;
inline void expect(bool value,const char* message) { if (!value) throw std::runtime_error(message); }
struct Slot { std::mutex mutex; std::uint64_t owner{},next{}; bool available{true}; };
class Lease final : public RuntimeOwnerLease {
public:
    Lease(std::shared_ptr<Slot> slot,std::uint64_t id): slot_(std::move(slot)),id_(id) {}
    ~Lease() override { const std::lock_guard lock(slot_->mutex); if(slot_->owner==id_) slot_->owner=0U; }
    bool held() const noexcept override { const std::lock_guard lock(slot_->mutex); return slot_->owner==id_; }
private: std::shared_ptr<Slot> slot_; std::uint64_t id_;
};
class Provider final : public RuntimeOwnerLeaseProvider {
public:
    explicit Provider(std::shared_ptr<Slot> slot): slot_(std::move(slot)) {}
    RuntimeOwnerAcquisition acquire() override {
        const std::lock_guard lock(slot_->mutex);
        if (!slot_->available) return {};
        if(slot_->owner) return {RuntimeOwnerStatus::OwnerConflict,{}};
        const auto id=++slot_->next; slot_->owner=id;
        return {RuntimeOwnerStatus::Acquired,std::make_unique<Lease>(slot_,id)};
    }
private: std::shared_ptr<Slot> slot_;
};
struct Effects {
    std::atomic<int> accounts{},factories{},dpapi{},timers{},renewal{},compositions{},writers{},lateWrites{};
    void construct() { ++accounts; ++factories; ++dpapi; ++timers; ++renewal; ++compositions; ++writers; }
    void unchangedAtOne() const {
        expect(accounts==1 && factories==1 && dpapi==1 && timers==1 && renewal==1 && compositions==1 && writers==1,
               "losing admission constructed dependencies/writers");
    }
};
class Composition final : public RuntimeComposition {
public:
    explicit Composition(Effects& effects): effects_(effects) { effects_.construct(); }
    ~Composition() override { --effects_.writers; }
private: Effects& effects_;
};
inline RuntimeFactoryHost::Factory factory(Effects& e) {
    return [&e](const RuntimeMutationTicket&) { return std::make_unique<Composition>(e); };
}
inline void beforeComposition() {
    auto slot=std::make_shared<Slot>(); Provider first(slot),second(slot); Effects e;
    auto a=RuntimeFactoryHost::create(first,factory(e));
    expect(a.host && a.status==RuntimeOwnerStatus::Acquired,"first principal owner refused");
    auto b=RuntimeFactoryHost::create(second,factory(e));
    e.unchangedAtOne();
    expect(!b.host && std::string(b.error())=="owner_conflict","conflict leaked owner metadata or admitted host");
    slot->available=false;
    auto unavailable=RuntimeFactoryHost::create(second,factory(e));
    expect(!unavailable.host && std::string(unavailable.error())=="owner_unavailable","failed lease opened composition");
    e.unchangedAtOne();
}
inline void lateAfterRevoke() {
    auto slot=std::make_shared<Slot>(); Provider p(slot); Effects e;
    auto result=RuntimeFactoryHost::create(p,factory(e)); auto old=result.host->ticket();
    expect(old.run([&]{++e.lateWrites;}),"current callback refused");
    result.host->revoke();
    const bool wrote=old.run([&]{++e.lateWrites;});
    expect(!wrote && e.lateWrites==1,"revoked epoch allowed late store write");
    auto fresh=result.host->ticket();
    expect(fresh.epoch()>old.epoch() && fresh.run([&]{++e.lateWrites;}),"explicit new epoch refused");
    result.host.reset();
    expect(!fresh.run([&]{++e.lateWrites;}) && e.writers==0,"destroyed host retained mutation authority");
}
} // namespace runtime_test
