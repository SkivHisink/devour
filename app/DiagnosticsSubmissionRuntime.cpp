#include "app/DiagnosticsSubmissionRuntime.h"

#include <algorithm>
#include <limits>
#include <ranges>
#include <stdexcept>
#include <utility>

namespace devour::app {
namespace {

using State = diagnostics::ConnectionDiagnosticState;
using Reason = diagnostics::LocalDiagnosticReason;
using PackageError = client::DiagnosticsPackageError;

[[nodiscard]] std::chrono::steady_clock::time_point processDeadline(
    const std::chrono::system_clock::time_point end,
    const std::chrono::system_clock::time_point wallNow,
    const std::chrono::steady_clock::time_point steadyNow)
{
    if (end <= wallNow) return steadyNow;
    using WallDuration = std::chrono::system_clock::duration;
    static_assert(WallDuration::period::num == 1);
    // An ordered unsigned native-count difference is defined across min/max.
    // Flooring a negative extreme to seconds and converting it back would
    // overflow before a fractional subtraction could be checked.
    const auto ticks = static_cast<std::uint64_t>(end.time_since_epoch().count()) -
        static_cast<std::uint64_t>(wallNow.time_since_epoch().count());
    constexpr auto ticksPerSecond = static_cast<std::uint64_t>(WallDuration::period::den);
    const auto available = steadyNow > std::chrono::steady_clock::time_point{}
        ? std::chrono::steady_clock::time_point::max() - steadyNow
        : std::chrono::steady_clock::duration::max();
    const auto availableSeconds = std::chrono::duration_cast<std::chrono::seconds>(available).count();
    const auto seconds = ticks / ticksPerSecond;
    if (seconds > static_cast<std::uint64_t>(availableSeconds)) return steadyNow + available;
    const auto whole = std::chrono::duration_cast<std::chrono::steady_clock::duration>(
        std::chrono::seconds(static_cast<std::int64_t>(seconds)));
    const auto fraction = std::chrono::duration_cast<std::chrono::steady_clock::duration>(
        WallDuration(static_cast<WallDuration::rep>(ticks % ticksPerSecond)));
    if (fraction > std::chrono::steady_clock::duration::zero() && fraction > available - whole) return steadyNow + available;
    return steadyNow + whole + fraction;
}

[[nodiscard]] bool validTicket(const std::string_view value)
{
    return value.size() >= 15U && value.size() <= 35U && value.starts_with("RB-") &&
        std::ranges::all_of(value.substr(3U), [](const char c) {
            return (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9');
        });
}

[[nodiscard]] diagnostics::DiagnosticSessionContext contextFrom(
    const DiagnosticUiFence& fence, const DiagnosticsRuntimeIdentity& identity,
    const diagnostics::LocalDiagnosticProtocol protocol)
{
    return {.accountGeneration = fence.accountGeneration,
        .routeGeneration = fence.routeGeneration,
        .enrolledAccountAvailable = identity.enrolled,
        .protocol = protocol};
}

[[nodiscard]] DiagnosticUiError packageError(const PackageError error)
{
    switch (error) {
    case PackageError::None: return DiagnosticUiError::None;
    case PackageError::UnsupportedProtocol: return DiagnosticUiError::UnsupportedUploadProtocol;
    case PackageError::PendingOperation: return DiagnosticUiError::PendingConflict;
    case PackageError::MissingConsent: return DiagnosticUiError::InvalidState;
    default: return DiagnosticUiError::InvalidPackage;
    }
}

[[nodiscard]] DiagnosticUiError storeError(const DiagnosticsPendingStoreError error)
{
    switch (error) {
    case DiagnosticsPendingStoreError::None:
    case DiagnosticsPendingStoreError::NotFound: return DiagnosticUiError::None;
    case DiagnosticsPendingStoreError::PendingConflict: return DiagnosticUiError::PendingConflict;
    case DiagnosticsPendingStoreError::Busy: return DiagnosticUiError::RequestInProgress;
    case DiagnosticsPendingStoreError::ScopeMismatch:
    case DiagnosticsPendingStoreError::InvalidRecord: return DiagnosticUiError::InvalidPackage;
    case DiagnosticsPendingStoreError::Unavailable:
    case DiagnosticsPendingStoreError::StorageFailure: return DiagnosticUiError::StorageFailure;
    }
    return DiagnosticUiError::StorageFailure;
}

[[nodiscard]] DiagnosticUiError transportError(const client::ClientApiError error)
{
    switch (error) {
    case client::ClientApiError::None: return DiagnosticUiError::None;
    case client::ClientApiError::RateLimited: return DiagnosticUiError::DailyLimit;
    case client::ClientApiError::InvalidResponse: return DiagnosticUiError::InvalidResponse;
    case client::ClientApiError::RequestInProgress: return DiagnosticUiError::RequestInProgress;
    case client::ClientApiError::Conflict:
    case client::ClientApiError::ReplayRejected: return DiagnosticUiError::IdempotencyConflict;
    case client::ClientApiError::Cancelled: return DiagnosticUiError::Cancelled;
    case client::ClientApiError::Unauthorized:
    case client::ClientApiError::EnrollmentExpired:
    case client::ClientApiError::Revoked: return DiagnosticUiError::AuthenticationRequired;
    case client::ClientApiError::InvalidRequest:
    case client::ClientApiError::AccessKeyBound: return DiagnosticUiError::InvalidPackage;
    case client::ClientApiError::TransportFailure: return DiagnosticUiError::TransportFailure;
    }
    return DiagnosticUiError::TransportFailure;
}

[[nodiscard]] DiagnosticUiError receiptError(const client::DiagnosticsReceiptAcceptance& receipt)
{
    if (receipt.accepted()) return DiagnosticUiError::None;
    switch (receipt.error) {
    case client::DiagnosticsReceiptError::ReceiptExpired: return DiagnosticUiError::ReceiptExpired;
    case client::DiagnosticsReceiptError::InvalidTransportStatus:
    case client::DiagnosticsReceiptError::InvalidRequestBinding:
    case client::DiagnosticsReceiptError::BindingMismatch:
    case client::DiagnosticsReceiptError::TrustFailure: return DiagnosticUiError::VerificationFailed;
    case client::DiagnosticsReceiptError::None: return DiagnosticUiError::None;
    }
    return DiagnosticUiError::VerificationFailed;
}

[[nodiscard]] bool sameIdentity(const DiagnosticsRuntimeIdentity& left,
    const DiagnosticsRuntimeIdentity& right)
{
    return left.scope == right.scope && left.enrolled == right.enrolled &&
        left.authenticatedSubmissionAvailable == right.authenticatedSubmissionAvailable &&
        left.checkAvailable == right.checkAvailable;
}

[[nodiscard]] bool stopRequested(const client::ClientApiRequestControl& control,
    const std::chrono::steady_clock::time_point monotonicNow)
{
    return control.stopToken.stop_requested() ||
        (control.deadline && monotonicNow >= *control.deadline);
}

} // namespace

std::string_view diagnosticUiErrorCode(const DiagnosticUiError value) noexcept
{
    switch (value) {
    case DiagnosticUiError::None: return "none";
    case DiagnosticUiError::CapabilityUnavailable: return "capability_unavailable";
    case DiagnosticUiError::AuthenticationRequired: return "authentication_required";
    case DiagnosticUiError::SessionChanged: return "session_changed";
    case DiagnosticUiError::UnsupportedUploadProtocol: return "unsupported_upload_protocol";
    case DiagnosticUiError::InvalidPackage: return "invalid_package";
    case DiagnosticUiError::PendingConflict: return "pending_conflict";
    case DiagnosticUiError::StorageFailure: return "storage_failure";
    case DiagnosticUiError::DailyLimit: return "daily_limit";
    case DiagnosticUiError::TransportFailure: return "transport_failure";
    case DiagnosticUiError::RequestInProgress: return "request_in_progress";
    case DiagnosticUiError::InvalidResponse: return "invalid_response";
    case DiagnosticUiError::VerificationFailed: return "verification_failed";
    case DiagnosticUiError::ReceiptExpired: return "receipt_expired";
    case DiagnosticUiError::IdempotencyConflict: return "idempotency_conflict";
    case DiagnosticUiError::ClipboardUnavailable: return "clipboard_unavailable";
    case DiagnosticUiError::Cancelled: return "cancelled";
    case DiagnosticUiError::InvalidState: return "invalid_state";
    }
    return "invalid_state";
}

std::optional<ImmutableDiagnosticsPreview> ImmutableDiagnosticsPreview::fromSerialization(
    const client::DiagnosticsPackageSerialization& serialized, const std::uint64_t revision,
    const DiagnosticUiFence fence, const bool includeCounters)
{
    if (!serialized.accepted() || revision == 0U || !serialized.canonicalBody ||
        serialized.canonicalBody->empty() || serialized.canonicalBody->size() > 32768U) return std::nullopt;
    const auto parsed = client::parseDiagnosticsPackage(*serialized.canonicalBody);
    if (!parsed.accepted()) return std::nullopt;
    const auto canonical = client::serializeDiagnosticsPackage(*parsed.package);
    if (!canonical.accepted() || *canonical.canonicalBody != *serialized.canonicalBody) return std::nullopt;
    return ImmutableDiagnosticsPreview(*serialized.canonicalBody, revision, fence, includeCounters);
}

std::optional<ImmutableDiagnosticsPreview> ImmutableDiagnosticsPreview::fromPrepared(
    const client::PreparedDiagnosticsRequest& request, const std::uint64_t revision,
    const DiagnosticUiFence fence, const bool includeCounters)
{
    const client::DiagnosticsPackageSerialization serialized{std::string(request.canonicalBody()), client::DiagnosticsPackageError::None};
    const auto preview = fromSerialization(serialized, revision, fence, includeCounters);
    if (!preview) return std::nullopt;
    const auto rebuilt = client::prepareDiagnosticsRequest(request.package(), request.idempotencyKey());
    if (!rebuilt.accepted() || rebuilt.request->canonicalBody() != request.canonicalBody() ||
        rebuilt.request->requestDigest() != request.requestDigest()) return std::nullopt;
    return preview;
}

std::optional<PreviouslyAcceptedDiagnosticsReceipt> PreviouslyAcceptedDiagnosticsReceipt::fromAcceptance(
    const client::DiagnosticsReceiptAcceptance& acceptance, const DiagnosticUiFence fence,
    const std::chrono::steady_clock::time_point retentionDeadline, const bool historical)
{
    if (!acceptance.accepted() || !acceptance.ticket || !validTicket(acceptance.ticket->ticket) ||
        acceptance.ticket->version == 0U || acceptance.ticket->retentionExpiresAt <= acceptance.ticket->asOf)
        return std::nullopt;
    return PreviouslyAcceptedDiagnosticsReceipt(acceptance.ticket->ticket,
        acceptance.ticket->retentionExpiresAt, retentionDeadline, fence, historical);
}

DiagnosticsReceiptLeaseRegistry::DiagnosticsReceiptLeaseRegistry(const std::size_t maximumEntries)
    : maximumEntries_(maximumEntries)
{
    if (maximumEntries_ == 0U || maximumEntries_ > 256U)
        throw std::invalid_argument("invalid diagnostics receipt lease bound");
}
std::optional<std::chrono::steady_clock::time_point> DiagnosticsReceiptLeaseRegistry::retain(
    const DiagnosticsPendingScope& scope, const std::string_view operationId,
    const client::PreparedDiagnosticsRequest& request, const std::chrono::steady_clock::time_point proposed) noexcept
{
    try {
        const Key key{scope.accountScope, scope.audience, std::string(operationId), request.requestDigest()};
        const std::scoped_lock lock(mutex_);
        if (const auto found = deadlines_.find(key); found != deadlines_.end()) {
            found->second = (std::min)(found->second, proposed);
            return found->second;
        }
        if (deadlines_.size() >= maximumEntries_) return std::nullopt;
        deadlines_.emplace(key, proposed);
        return proposed;
    } catch (...) { return std::nullopt; }
}

class DiagnosticsSubmissionRuntime::Impl final {
public:
    Impl(DiagnosticsSubmissionConfiguration configuration,
        std::shared_ptr<IDiagnosticsPendingStore> store,
        std::shared_ptr<profile::IManifestVersionStore> versionStore,
        DiagnosticsSubmissionRuntimeOptions options)
        : configuration_(std::move(configuration)), store_(std::move(store)),
          versionStore_(std::move(versionStore)), options_(std::move(options))
    {
        if (!configuration_.wallClock || configuration_.retryDelay < std::chrono::milliseconds::zero() ||
            configuration_.retryDelay > std::chrono::seconds(300))
            throw std::invalid_argument("invalid diagnostics runtime configuration");
        if (!options_.receiptLeases) {
            static const auto processLeases = std::make_shared<DiagnosticsReceiptLeaseRegistry>();
            options_.receiptLeases = processLeases;
        }
    }

    void setContext(const DiagnosticUiFence fence, const diagnostics::LocalDiagnosticProtocol protocol)
    {
        const bool scopeChanged = fence.accountGeneration != fence_.accountGeneration ||
            fence.deviceGeneration != fence_.deviceGeneration;
        const bool routeChanged = fence.routeGeneration != fence_.routeGeneration || protocol != contextProtocol_;
        if (scopeChanged) {
            // The original operation remains in its protected account store.
            // Never expose that account's in-memory copy in a successor scope.
            pending_.reset();
            preview_.reset();
            currentReceipt_.reset();
            retryNotBefore_.reset();
            if (fence.accountGeneration == fence_.accountGeneration)
                model_ = diagnostics::ConnectionDiagnosticModel{};
        } else if (routeChanged) {
            preview_.reset();
        }
        fence_ = fence;
        contextProtocol_ = protocol;
        model_.contextChanged(context(identity(), protocol), now());
        syncFence();
        if (currentReceipt_ && currentReceipt_->fence() != fence_) currentReceipt_.reset();
    }

    DiagnosticUiSnapshot loadSaved(const std::optional<DiagnosticUiFence> fence = std::nullopt)
    {
        if (fence) setContext(*fence, protocol());
        error_ = DiagnosticUiError::None;
        retryNotBefore_.reset();
        currentReceipt_.reset();
        preview_.reset();
        const auto id = identity();
        const auto selectedProtocol = protocol();
        model_.contextChanged(context(id, selectedProtocol), now());
        syncFence();
        if (!id.enrolled || !id.authenticatedSubmissionAvailable || !store_) {
            error_ = id.enrolled ? DiagnosticUiError::CapabilityUnavailable : DiagnosticUiError::AuthenticationRequired;
            return snapshot(id);
        }
        const auto loaded = store_->load(id.scope);
        if (loaded.error == DiagnosticsPendingStoreError::NotFound) return snapshot(id);
        if (!loaded.loaded()) {
            error_ = storeError(loaded.error);
            return snapshot(id);
        }
        const auto ctx = context(id, selectedProtocol);
        if (!model_.restorePending(loaded.operation->request, ctx)) {
            error_ = DiagnosticUiError::InvalidPackage;
            return snapshot(id);
        }
        syncFence();
        pending_ = *loaded.operation;
        preview_ = ImmutableDiagnosticsPreview::fromPrepared(pending_->request,
            model_.snapshot().previewRevision, fence_, pending_->request.package().counters.has_value());
        if (loaded.operation->acceptedReceipt) {
            if (wallNow() < loaded.operation->acceptedReceipt->acceptedAt) {
                error_ = DiagnosticUiError::ReceiptExpired;
                return snapshot(id);
            }
            const client::DiagnosticsReceiptAcceptance accepted{.ticket = loaded.operation->acceptedReceipt->ticket};
            const auto deadline = options_.receiptLeases->retain(id.scope, loaded.operation->operationId,
                loaded.operation->request, processDeadline(loaded.operation->acceptedReceipt->ticket.retentionExpiresAt,
                    wallNow(), now()));
            if (deadline && *deadline > now() && model_.restorePreviouslyAccepted(loaded.operation->acceptedReceipt->ticket, ctx)) {
                syncFence();
                currentReceipt_ = PreviouslyAcceptedDiagnosticsReceipt::fromAcceptance(accepted, fence_, *deadline, true);
                preview_.reset();
                pending_.reset();
                if (!currentReceipt_) error_ = DiagnosticUiError::VerificationFailed;
            } else {
                error_ = DiagnosticUiError::VerificationFailed;
            }
        }
        return snapshot(id);
    }

    DiagnosticUiSnapshot execute(const DiagnosticUiCommand& command, const client::ClientApiRequestControl& control)
    {
        error_ = DiagnosticUiError::None;
        return std::visit([&](const auto& value) { return executeCommand(value, control); }, command);
    }

    DiagnosticUiSnapshot snapshot() const { return snapshot(identity()); }

private:
    [[nodiscard]] std::chrono::steady_clock::time_point now() const
    {
        try { return options_.steadyNow ? options_.steadyNow() : std::chrono::steady_clock::now(); }
        catch (...) { return std::chrono::steady_clock::time_point::max(); }
    }

    [[nodiscard]] std::chrono::system_clock::time_point wallNow() const
    {
        try { return configuration_.wallClock->now(); }
        catch (...) { return std::chrono::system_clock::time_point::max(); }
    }

    [[nodiscard]] diagnostics::LocalDiagnosticProtocol protocol() const
    {
        try { return options_.currentProtocol ? options_.currentProtocol() : contextProtocol_; }
        catch (...) { return diagnostics::LocalDiagnosticProtocol::Unknown; }
    }

    [[nodiscard]] DiagnosticsRuntimeIdentity identity() const
    {
        try { return options_.identity ? options_.identity() : DiagnosticsRuntimeIdentity{}; }
        catch (...) { return {}; }
    }

    [[nodiscard]] diagnostics::DiagnosticSessionContext context(const DiagnosticsRuntimeIdentity& id,
        const diagnostics::LocalDiagnosticProtocol selectedProtocol) const
    {
        return contextFrom(fence_, id, selectedProtocol);
    }

    [[nodiscard]] bool currentAttempt(const DiagnosticsRuntimeIdentity& before) const
    {
        try {
            return options_.currentAttempt && options_.currentAttempt(fence_) && sameIdentity(before, identity());
        } catch (...) { return false; }
    }

    [[nodiscard]] DiagnosticUiSnapshot snapshot(const DiagnosticsRuntimeIdentity& id) const
    {
        DiagnosticUiSnapshot result;
        result.fence = fence_;
        result.model = model_.snapshot();
        result.checkAvailable = id.checkAvailable && static_cast<bool>(options_.nativeStart);
        result.previewPreparationAvailable = id.enrolled;
        result.authenticatedSubmissionAvailable = id.authenticatedSubmissionAvailable && static_cast<bool>(options_.submit);
        result.unresolvedPending = result.model.pendingOperation || (pending_ && !currentReceipt_);
        result.preview = preview_;
        if (pending_ && result.model.pendingOperation &&
            (!result.preview || result.preview->fence() != fence_ ||
                result.preview->revision() != result.model.previewRevision)) {
            // Cancellation advances the operation fence but preserves the
            // immutable body/key. Rebind only that current pending preview.
            result.preview = ImmutableDiagnosticsPreview::fromPrepared(pending_->request,
                result.model.previewRevision, fence_, pending_->request.package().counters.has_value());
        }
        result.receipt = currentReceipt_;
        result.error = error_;
        result.retryNotBefore = retryNotBefore_;
        return result;
    }

    [[nodiscard]] bool expectFence(const DiagnosticUiFence& expected)
    {
        if (expected != fence_) {
            error_ = DiagnosticUiError::SessionChanged;
            return false;
        }
        return true;
    }

    [[nodiscard]] DiagnosticUiSnapshot executeCommand(const StartDiagnosticCheck& command,
        const client::ClientApiRequestControl& control)
    {
        if (!expectFence(command.expected)) return snapshot(identity());
        const auto id = identity();
        const auto selectedProtocol = protocol();
        const auto ctx = context(id, selectedProtocol);
        if (stopRequested(control, now())) {
            error_ = DiagnosticUiError::Cancelled;
            return snapshot(id);
        }
        if (!id.checkAvailable || !options_.nativeStart || !currentAttempt(id) ||
            !model_.beginCheck(ctx, now())) {
            error_ = DiagnosticUiError::CapabilityUnavailable;
            return snapshot(id);
        }
        syncFence();
        preview_.reset();
        const auto generation = model_.snapshot().generation;
        DiagnosticsNativeUpdate update;
        const auto deadline = control.deadline ? (std::min)(*model_.runDeadline(), *control.deadline) : *model_.runDeadline();
        try { update = options_.nativeStart(generation, deadline, control); }
        catch (...) { update.error = DiagnosticUiError::TransportFailure; }
        const auto after = identity();
        if (stopRequested(control, now()) || !sameIdentity(id, after) || !currentAttempt(id)) {
            static_cast<void>(model_.cancelCheck(Reason::Cancelled, now()));
            syncFence();
            error_ = DiagnosticUiError::SessionChanged;
            return snapshot(after);
        }
        publishNative(update, ctx);
        return snapshot(after);
    }

    [[nodiscard]] DiagnosticUiSnapshot executeCommand(const PollDiagnosticCheck& command,
        const client::ClientApiRequestControl& control)
    {
        if (!expectFence(command.expected)) return snapshot(identity());
        const auto id = identity();
        if (!options_.nativePoll || !currentAttempt(id) || !model_.runDeadline()) {
            error_ = DiagnosticUiError::CapabilityUnavailable;
            return snapshot(id);
        }
        DiagnosticsNativeUpdate update;
        const auto deadline = control.deadline ? (std::min)(*model_.runDeadline(), *control.deadline) : *model_.runDeadline();
        try { update = options_.nativePoll(model_.snapshot().generation, deadline, control); }
        catch (...) { update.error = DiagnosticUiError::TransportFailure; }
        const auto after = identity();
        if (stopRequested(control, now()) || !sameIdentity(id, after) || !currentAttempt(id)) {
            static_cast<void>(model_.cancelCheck(Reason::Cancelled, now()));
            syncFence();
            error_ = DiagnosticUiError::SessionChanged;
            return snapshot(after);
        }
        publishNative(update, context(id, protocol()));
        return snapshot(after);
    }

    [[nodiscard]] DiagnosticUiSnapshot executeCommand(const PrepareDiagnosticPreview& command,
        const client::ClientApiRequestControl&)
    {
        if (!expectFence(command.expected)) return snapshot(identity());
        const auto id = identity();
        const auto ctx = context(id, protocol());
        model_.contextChanged(ctx, now());
        syncFence();
        const auto selectedCounters = command.includeCounters && options_.counters ? options_.counters() : std::nullopt;
        const auto serialized = model_.preparePreview(configuration_.platform, configuration_.appVersion, selectedCounters);
        if (!serialized.accepted()) {
            error_ = packageError(serialized.error);
            return snapshot(id);
        }
        preview_ = ImmutableDiagnosticsPreview::fromSerialization(serialized,
            model_.snapshot().previewRevision, fence_, command.includeCounters && selectedCounters.has_value());
        if (!preview_) error_ = DiagnosticUiError::InvalidPackage;
        return snapshot(id);
    }

    [[nodiscard]] DiagnosticUiSnapshot executeCommand(const ConfirmDiagnosticSubmission& command,
        const client::ClientApiRequestControl& control)
    {
        if (!expectFence(command.expected)) return snapshot(identity());
        if (!command.userConsented || command.previewRevision == 0U || !options_.newKey) {
            error_ = DiagnosticUiError::InvalidState;
            return snapshot(identity());
        }
        const auto key = options_.newKey();
        if (!key) {
            error_ = DiagnosticUiError::InvalidState;
            return snapshot(identity());
        }
        return submit(command.previewRevision, *key, false, control);
    }

    [[nodiscard]] DiagnosticUiSnapshot executeCommand(const RetryDiagnosticSubmission& command,
        const client::ClientApiRequestControl& control)
    {
        if (!expectFence(command.expected)) return snapshot(identity());
        if (!pending_ || !command.userConsented || command.previewRevision == 0U) {
            error_ = DiagnosticUiError::InvalidState;
            return snapshot(identity());
        }
        const auto id = identity();
        if (!model_.resumePendingPreview(context(id, protocol()), command.previewRevision)) {
            error_ = DiagnosticUiError::InvalidState;
            return snapshot(id);
        }
        return submit(command.previewRevision, pending_->request.idempotencyKey(), true, control);
    }

    [[nodiscard]] DiagnosticUiSnapshot executeCommand(const CancelDiagnosticUiOperation& command,
        const client::ClientApiRequestControl& control)
    {
        if (!expectFence(command.expected)) return snapshot(identity());
        if (model_.snapshot().state == State::Checking) {
            const auto old = model_.cancelCheck(Reason::Cancelled, now());
            syncFence();
            if (old && options_.nativeCancel) {
                try { options_.nativeCancel(*old, control); } catch (...) {}
            }
            error_ = DiagnosticUiError::Cancelled;
        } else if (model_.snapshot().state == State::Sending) {
            static_cast<void>(model_.cancelSubmission(true, now()));
            syncFence();
            error_ = DiagnosticUiError::Cancelled;
        }
        return snapshot(identity());
    }

    [[nodiscard]] DiagnosticUiSnapshot executeCommand(const DiscardPendingDiagnostics& command,
        const client::ClientApiRequestControl&)
    {
        if (!expectFence(command.expected)) return snapshot(identity());
        const auto id = identity();
        if (!command.acknowledgedPossibleDelivery || !pending_ ||
            command.previewRevision == 0U || command.previewRevision != model_.snapshot().previewRevision ||
            !store_) {
            error_ = DiagnosticUiError::InvalidState;
            return snapshot(id);
        }
        const auto discarded = store_->discard(id.scope, pending_->operationId);
        if (discarded != DiagnosticsPendingStoreError::None) {
            error_ = storeError(discarded);
            return snapshot(id);
        }
        if (!model_.discardPending(context(id, protocol()))) {
            error_ = DiagnosticUiError::InvalidState;
            return snapshot(id);
        }
        syncFence();
        pending_.reset();
        preview_.reset();
        currentReceipt_.reset();
        return snapshot(id);
    }

    void publishNative(const DiagnosticsNativeUpdate& update, const diagnostics::DiagnosticSessionContext& ctx)
    {
        if (!update.available) error_ = update.error == DiagnosticUiError::None
            ? DiagnosticUiError::CapabilityUnavailable : update.error;
        for (const auto& observation : update.observations) {
            if (!model_.observeRetrospective(observation, ctx, now())) error_ = DiagnosticUiError::InvalidResponse;
        }
        if (update.complete && model_.snapshot().state == State::Checking)
            static_cast<void>(model_.budgetExpired(now()));
    }

    [[nodiscard]] DiagnosticUiSnapshot submit(const std::uint64_t revision,
        const client::DiagnosticsIdempotencyKey& key, const bool retry,
        const client::ClientApiRequestControl& control)
    {
        const auto id = identity();
        const auto selectedProtocol = protocol();
        const auto ctx = context(id, selectedProtocol);
        if (stopRequested(control, now())) {
            error_ = DiagnosticUiError::Cancelled;
            return snapshot(id);
        }
        if (!id.enrolled || !id.authenticatedSubmissionAvailable || !store_ || !versionStore_ || !options_.submit ||
            !currentAttempt(id)) {
            error_ = id.enrolled ? DiagnosticUiError::CapabilityUnavailable : DiagnosticUiError::AuthenticationRequired;
            return snapshot(id);
        }
        if (!model_.setConsent(true, revision)) {
            error_ = DiagnosticUiError::InvalidState;
            return snapshot(id);
        }
        const auto prepared = model_.beginSubmission(key, ctx);
        if (!prepared.accepted()) {
            error_ = packageError(prepared.error);
            return snapshot(id);
        }
        syncFence();
        auto operationId = retry && pending_ ? pending_->operationId : std::string{};
        auto createdAt = retry && pending_ ? pending_->createdAt : wallNow();
        if (operationId.empty()) {
            if (!options_.newOperationId) {
                error_ = DiagnosticUiError::InvalidState;
                static_cast<void>(model_.pendingPersisted(model_.snapshot().generation, false));
                return snapshot(id);
            }
            const auto generated = options_.newOperationId();
            if (!generated) {
                error_ = DiagnosticUiError::InvalidState;
                static_cast<void>(model_.pendingPersisted(model_.snapshot().generation, false));
                return snapshot(id);
            }
            operationId = *generated;
        }
        DiagnosticsSavedOperation record{*prepared.request, operationId, revision, createdAt, {}};
        const auto saved = store_->savePending(id.scope, record);
        if (saved != DiagnosticsPendingStoreError::None) {
            static_cast<void>(model_.pendingPersisted(model_.snapshot().generation, false));
            syncFence();
            error_ = storeError(saved);
            return snapshot(id);
        }
        pending_ = record;
        preview_ = ImmutableDiagnosticsPreview::fromPrepared(record.request, revision, fence_, record.request.package().counters.has_value());
        const auto generation = model_.snapshot().generation;
        if (!model_.pendingPersisted(generation, true)) {
            error_ = DiagnosticUiError::InvalidState;
            return snapshot(id);
        }
        const auto outbound = model_.beginPostAttempt(generation, ctx);
        if (!outbound) {
            error_ = DiagnosticUiError::InvalidState;
            return snapshot(id);
        }
        client::ClientApiResult<client::DiagnosticsSubmitResponse> response;
        try { response = options_.submit(*outbound, control); }
        catch (...) { response.error = client::ClientApiError::TransportFailure; }
        const auto after = identity();
        if (stopRequested(control, now()) || !sameIdentity(id, after) || !currentAttempt(id)) {
            static_cast<void>(model_.cancelSubmission(true, now()));
            syncFence();
            error_ = stopRequested(control, now()) ? DiagnosticUiError::Cancelled : DiagnosticUiError::SessionChanged;
            retryNotBefore_ = delayFromNow();
            return snapshot(after);
        }
        if (!response.succeeded() || !response.value->available) {
            client::DiagnosticsReceiptAcceptance failed{.error = client::DiagnosticsReceiptError::TrustFailure};
            static_cast<void>(model_.finishSubmission(generation, failed, true));
            syncFence();
            error_ = response.succeeded() ? DiagnosticUiError::CapabilityUnavailable : transportError(response.error);
            retryNotBefore_ = delayFromNow();
            return snapshot(after);
        }
        client::SignedPolicyTrustService trust(
            client::SignedPolicyTrustPolicy{.maxDocumentBytes = 32768U,
                .currentClientVersion = configuration_.appVersion, .deviceId = after.scope.audience},
            configuration_.signingKeys, *versionStore_, *configuration_.wallClock);
        client::ClientDiagnosticsReceiptTrustService receiptTrust(trust, {.expectedDeviceId = after.scope.audience});
        const auto accepted = receiptTrust.acceptCreatedReceipt(201U, response.value->signedReceipt, *outbound);
        if (!accepted.accepted()) {
            static_cast<void>(model_.finishSubmission(generation, accepted, true));
            syncFence();
            error_ = receiptError(accepted);
            retryNotBefore_ = delayFromNow();
            return snapshot(after);
        }
        const auto committed = store_->commitAccepted(after.scope, operationId, *outbound, *accepted.ticket, wallNow());
        if (committed != DiagnosticsPendingStoreError::None) {
            client::DiagnosticsReceiptAcceptance failed{.error = client::DiagnosticsReceiptError::TrustFailure};
            static_cast<void>(model_.finishSubmission(generation, failed, true));
            syncFence();
            error_ = storeError(committed);
            retryNotBefore_ = delayFromNow();
            return snapshot(after);
        }
        const auto retention = options_.receiptLeases->retain(after.scope, operationId, *outbound,
            processDeadline(accepted.ticket->retentionExpiresAt, wallNow(), now()));
        if (!retention || *retention <= now()) {
            client::DiagnosticsReceiptAcceptance failed{.error = client::DiagnosticsReceiptError::ReceiptExpired};
            static_cast<void>(model_.finishSubmission(generation, failed, true));
            syncFence();
            error_ = DiagnosticUiError::ReceiptExpired;
            return snapshot(after);
        }
        if (!model_.finishSubmission(generation, accepted, true)) {
            error_ = DiagnosticUiError::InvalidState;
            return snapshot(after);
        }
        syncFence();
        pending_.reset();
        preview_.reset();
        retryNotBefore_.reset();
        currentReceipt_ = PreviouslyAcceptedDiagnosticsReceipt::fromAcceptance(accepted, fence_,
            *retention);
        if (!currentReceipt_) error_ = DiagnosticUiError::VerificationFailed;
        return snapshot(after);
    }

    [[nodiscard]] std::optional<std::chrono::steady_clock::time_point> delayFromNow() const
    {
        if (configuration_.retryDelay <= std::chrono::milliseconds::zero()) return std::nullopt;
        const auto current = now();
        const auto duration = std::chrono::duration_cast<std::chrono::steady_clock::duration>(configuration_.retryDelay);
        if (duration <= std::chrono::steady_clock::duration::zero() ||
            current > std::chrono::steady_clock::time_point::max() - duration)
            return std::chrono::steady_clock::time_point::max();
        return current + duration;
    }

    void syncFence() noexcept
    {
        const auto generation = model_.snapshot().generation;
        fence_.accountGeneration = generation.account;
        fence_.routeGeneration = generation.route;
        fence_.operationGeneration = generation.operation;
    }

    DiagnosticsSubmissionConfiguration configuration_;
    std::shared_ptr<IDiagnosticsPendingStore> store_;
    std::shared_ptr<profile::IManifestVersionStore> versionStore_;
    DiagnosticsSubmissionRuntimeOptions options_;
    diagnostics::ConnectionDiagnosticModel model_;
    DiagnosticUiFence fence_;
    diagnostics::LocalDiagnosticProtocol contextProtocol_{diagnostics::LocalDiagnosticProtocol::None};
    std::optional<DiagnosticsSavedOperation> pending_;
    std::optional<ImmutableDiagnosticsPreview> preview_;
    std::optional<PreviouslyAcceptedDiagnosticsReceipt> currentReceipt_;
    DiagnosticUiError error_{DiagnosticUiError::None};
    std::optional<std::chrono::steady_clock::time_point> retryNotBefore_;
};

DiagnosticsSubmissionRuntime::DiagnosticsSubmissionRuntime(DiagnosticsSubmissionConfiguration configuration,
    std::shared_ptr<IDiagnosticsPendingStore> store, std::shared_ptr<profile::IManifestVersionStore> versionStore,
    DiagnosticsSubmissionRuntimeOptions options)
    : impl_(std::make_unique<Impl>(std::move(configuration), std::move(store), std::move(versionStore), std::move(options))) {}

DiagnosticsSubmissionRuntime::~DiagnosticsSubmissionRuntime() = default;

void DiagnosticsSubmissionRuntime::setContext(const DiagnosticUiFence fence,
    const diagnostics::LocalDiagnosticProtocol protocol)
{ impl_->setContext(fence, protocol); }

DiagnosticUiSnapshot DiagnosticsSubmissionRuntime::loadSaved()
{ return impl_->loadSaved(); }

DiagnosticUiSnapshot DiagnosticsSubmissionRuntime::loadSaved(const DiagnosticUiFence fence)
{ return impl_->loadSaved(fence); }

DiagnosticUiSnapshot DiagnosticsSubmissionRuntime::execute(const DiagnosticUiCommand& command,
    const client::ClientApiRequestControl& control)
{ return impl_->execute(command, control); }

DiagnosticUiSnapshot DiagnosticsSubmissionRuntime::snapshot() const
{ return impl_->snapshot(); }

} // namespace devour::app
