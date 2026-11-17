#pragma once

#include "client_runtime/RuntimeStateTransaction.h"
#include <string_view>

namespace devour::client_runtime {

struct RuntimeOperationRequest {
    std::string operationId;
    std::uint64_t expectedRevision{};
    RuntimeConnectionBinding binding;
    std::optional<RuntimeConnectionReceipt> expectedReceipt;
    // Optional exact current Start ID for a public Cancel. Internal untargeted
    // revocations keep their existing behavior.
    std::string targetOperationId;
    // Internal dispatch scope only; never supplied by the public wire. It may
    // preserve exactly its live queued workflow across its own intent change.
    // The origin is admission policy, not part of the child effect parameters.
    std::optional<RuntimeOperationToken> workflowOrigin;
};
struct RuntimeOperationResult {
    RuntimeStateError error{RuntimeStateError::Unavailable};
    RuntimeStateSnapshot state;
    std::optional<RuntimeOperationRecord> operation;
    bool replayed{};
    [[nodiscard]] bool accepted() const noexcept { return error==RuntimeStateError::None && operation.has_value(); }
};

// Admission commits intent and operation together. A restored record is only
// discovery authority; only explicitStart can grant a new native Start.
class OperationAdmission final {
public:
    // Optional synchronization-only seam for deterministic contention tests.
    // It runs before trying admission and grants no read/write authority.
    using AdmissionAttemptHook=std::function<void()>;
    explicit OperationAdmission(std::shared_ptr<RuntimeStateTransaction>,AdmissionAttemptHook={});
    [[nodiscard]] RuntimeStateLoad snapshot(const RuntimeMutationTicket&);
    // Process-local upgrade fence: retains durable restore intent and ledger,
    // but grants no further native Start/retry authority. Stop/Cancel survive.
    [[nodiscard]] bool freezeForMaintenance(const RuntimeMutationTicket&);
    [[nodiscard]] RuntimeOperationResult explicitStart(const RuntimeMutationTicket&,
        const RuntimeOperationRequest&);
    [[nodiscard]] RuntimeOperationResult revoke(const RuntimeMutationTicket&,
        const RuntimeOperationRequest&,RuntimeOperationKind reason=RuntimeOperationKind::Stop);
    // Persist a service workflow before its effect. Only accepted && !replayed
    // permits a fresh dispatch; a replay never authorizes repeating the effect.
    // The digest binds the exact service parameters, target and revision.
    [[nodiscard]] RuntimeOperationResult beginWorkflow(const RuntimeMutationTicket&,
        const std::string& operationId,std::uint64_t expectedRevision,
        const std::string& parameterDigest64);
    // Publishes the exact admitted workflow's terminal result. Stop can revoke
    // the queued row and a later service callback cannot replace that result.
    [[nodiscard]] RuntimeOperationResult finishWorkflow(const RuntimeMutationTicket&,
        const RuntimeOperationToken&,RuntimeOperationPhase);
    // Observes a fresh process-local workflow dispatch scope; grants no native boundary authority.
    [[nodiscard]] bool workflowCurrent(const RuntimeMutationTicket&,const RuntimeOperationToken&);
    [[nodiscard]] RuntimeOperationResult nativeBefore(const RuntimeMutationTicket&,
        const RuntimeOperationToken&,std::string_view boundary="native",std::string_view selectionId={});
    [[nodiscard]] RuntimeOperationResult nativeAfter(const RuntimeMutationTicket&,
        const RuntimeOperationToken&,const std::optional<RuntimeConnectionReceipt>&,
        RuntimeOperationPhase outcome,std::uint64_t expectedNativeSequence,
        std::optional<RuntimeNativeOutcome> nativeOutcome={});
    // Internal replacement retains the explicit operation and cancel epoch;
    // it advances the desired revision, fencing every callback of the old core.
    [[nodiscard]] RuntimeOperationResult replaceBinding(const RuntimeMutationTicket&,
        const RuntimeOperationToken&,const RuntimeConnectionBinding&,
        const RuntimeConnectionReceipt&);
    [[nodiscard]] RuntimeOperationResult settlePromotion(const RuntimeMutationTicket&,
        const RuntimeOperationToken&,const RuntimeConnectionReceipt&,std::uint64_t expectedNativeSequence);
    [[nodiscard]] bool canContinue(const RuntimeMutationTicket&,const RuntimeOperationToken&);
    [[nodiscard]] bool runRevokedMutation(const RuntimeMutationTicket&,
        const RuntimeOperationToken&,const std::function<void()>&);
    // Normalize nonterminal work after reconstruction. It NEVER returns a new
    // native Start token. Unknown is retained until exact discovery or revoke.
    [[nodiscard]] RuntimeStateLoad recover(const RuntimeMutationTicket&);
    [[nodiscard]] RuntimeOperationResult recoverExact(const RuntimeMutationTicket&,
        const RuntimeConnectionReceipt&);
private:
    [[nodiscard]] RuntimeOperationResult admit(const RuntimeMutationTicket&,
        const RuntimeOperationRequest&,RuntimeOperationKind);
    [[nodiscard]] bool authorized(const RuntimeStateSnapshot&,const RuntimeOperationToken&) const;
    void latchUnknown(const RuntimeOperationToken&);
    std::shared_ptr<RuntimeStateTransaction> transaction_;
    AdmissionAttemptHook admissionAttempt_;
    std::recursive_mutex mutex_;
    // Start authority belongs to this live admission, never reconstructed bytes.
    std::vector<RuntimeOperationToken> liveStarts_;
    // Workflow origins are process-local dispatch proofs, never restored from
    // durable bytes or minted by a replay of an existing workflow ID.
    std::vector<RuntimeOperationToken> liveWorkflows_;
    std::vector<RuntimeOperationToken> unpublishedOutcomes_;
    bool failedRevocation_{};
    bool maintenanceFrozen_{};
};

} // namespace devour::client_runtime
