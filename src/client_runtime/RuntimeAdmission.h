#pragma once

#include "client_runtime/RuntimeOwnerLease.h"

#include <cstdint>
#include <functional>
#include <memory>

namespace devour::client_runtime {

struct RuntimeAdmissionState;

// A process-local fence, NOT durable intent or native protection authority.
// All delayed mutations in the new host must retain this ticket and recheck at
// the mutation boundary. No cached bool and no caller-supplied epoch is accepted.
class RuntimeMutationTicket final {
public:
    RuntimeMutationTicket() = default;
    // Synchronous and serialized with revoke. Nested calls are supported. False
    // also reports authority revoked/lost during the callback; completed effects
    // are not rolled back. These callbacks are no native fast-Stop timing proof.
    [[nodiscard]] bool run(const std::function<void()>& mutation) const;
    [[nodiscard]] std::uint64_t epoch() const noexcept { return epoch_; }
private:
    friend class RuntimeAdmission;
    std::weak_ptr<RuntimeAdmissionState> state_;
    std::uint64_t epoch_{};
};

class RuntimeAdmission final {
public:
    ~RuntimeAdmission();
    RuntimeAdmission(const RuntimeAdmission&) = delete;
    RuntimeAdmission& operator=(const RuntimeAdmission&) = delete;
    [[nodiscard]] RuntimeMutationTicket ticket() const;
    // Stop/cancel invalidates every issued ticket, while retaining the lease.
    // A future explicit operation needs a new ticket (and A4 intent admission).
    void revoke() noexcept;
private:
    friend class RuntimeFactoryHost;
    explicit RuntimeAdmission(std::unique_ptr<RuntimeOwnerLease> lease);
    void close() noexcept;
    std::shared_ptr<RuntimeAdmissionState> state_;
};

class RuntimeComposition {
public:
    virtual ~RuntimeComposition() = default;
};

struct RuntimeHostResult;

// New, deliberately unwired factory boundary. The legacy GUI is not cut over.
// The callback itself is lazy: accounts, stores, timers and renewal dependencies
// must be constructed inside it, with delayed effects using the supplied ticket.
class RuntimeFactoryHost final {
public:
    using Factory = std::function<std::unique_ptr<RuntimeComposition>(const RuntimeMutationTicket&)>;
    [[nodiscard]] static RuntimeHostResult create(RuntimeOwnerLeaseProvider& provider, const Factory& factory);
    ~RuntimeFactoryHost();
    RuntimeFactoryHost(const RuntimeFactoryHost&) = delete;
    RuntimeFactoryHost& operator=(const RuntimeFactoryHost&) = delete;
    [[nodiscard]] RuntimeMutationTicket ticket() const { return admission_->ticket(); }
    void revoke() noexcept { admission_->revoke(); }
private:
    explicit RuntimeFactoryHost(std::unique_ptr<RuntimeAdmission> admission);
    std::unique_ptr<RuntimeAdmission> admission_;
    std::unique_ptr<RuntimeComposition> composition_;
};

struct RuntimeHostResult {
    RuntimeOwnerStatus status{RuntimeOwnerStatus::Unavailable};
    std::unique_ptr<RuntimeFactoryHost> host;
    [[nodiscard]] const char* error() const noexcept { return runtimeOwnerError(status); }
};

} // namespace devour::client_runtime
