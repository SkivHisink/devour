#pragma once

#include "client_runtime/OperationLedger.h"
#include "client_runtime/RuntimeAdmission.h"
#include <functional>
#include <memory>
#include <mutex>
#include <span>
#include <vector>

namespace devour::client_runtime {

enum class RuntimeStateError {
    None, NotFound, Unavailable, Corrupt, Conflict, AdmissionDenied,
    InvalidRequest, ParameterMismatch, StaleRevision, Revoked, LedgerFull,
    OutcomeUnknown, ReceiptMismatch, InvalidTransition
};
struct RuntimeStateBytes {
    RuntimeStateError error{RuntimeStateError::Unavailable};
    std::vector<std::uint8_t> bytes;
};
// One protected, atomic CAS blob. A provider must never report a partial write
// as success, never promote an abandoned temporary and never use plaintext.
// An empty expected span denotes a proven absent committed record.
class IRuntimeStateStorage {
public:
    virtual ~IRuntimeStateStorage()=default;
    [[nodiscard]] virtual RuntimeStateBytes read()=0;
    [[nodiscard]] virtual RuntimeStateError compareExchange(
        std::span<const std::uint8_t> expected,
        std::span<const std::uint8_t> replacement)=0;
};

enum class RuntimeCrashBoundary { BeforeCommit, AfterCommit, BeforeNative, AfterNative };
using RuntimeCrashHook=std::function<void(RuntimeCrashBoundary)>;
struct RuntimeStateLoad {
    RuntimeStateError error{RuntimeStateError::Unavailable};
    RuntimeStateSnapshot state;
    [[nodiscard]] bool loaded() const noexcept { return error==RuntimeStateError::None; }
};

class RuntimeStateTransaction final {
public:
    explicit RuntimeStateTransaction(std::shared_ptr<IRuntimeStateStorage>,RuntimeCrashHook={});
    [[nodiscard]] RuntimeStateLoad load(const RuntimeMutationTicket&);
    // Callback is invoked under admission and serialization. It may refuse the
    // transaction. revision advances exactly once for every successful commit.
    [[nodiscard]] RuntimeStateLoad update(const RuntimeMutationTicket&,
        std::uint64_t expectedRevision,
        const std::function<RuntimeStateError(RuntimeStateSnapshot&)>&);
    void boundary(RuntimeCrashBoundary) const;
private:
    [[nodiscard]] bool admitted(const RuntimeMutationTicket&,
        const std::function<void()>&) const;
    std::shared_ptr<IRuntimeStateStorage> storage_;
    RuntimeCrashHook hook_;
    std::recursive_mutex mutex_;
};

[[nodiscard]] std::vector<std::uint8_t> encodeRuntimeState(const RuntimeStateSnapshot&);
[[nodiscard]] RuntimeStateLoad decodeRuntimeState(std::span<const std::uint8_t>);

} // namespace devour::client_runtime
