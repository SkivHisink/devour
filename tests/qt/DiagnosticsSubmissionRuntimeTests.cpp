#include "app/DiagnosticsSubmissionRuntime.h"

#include <nlohmann/json.hpp>
#include <openssl/evp.h>

#include <algorithm>
#include <array>
#include <chrono>
#include <functional>
#include <iostream>
#include <map>
#include <memory>
#include <optional>
#include <ranges>
#include <span>
#include <stdexcept>
#include <stop_token>
#include <string>
#include <utility>
#include <vector>

namespace {
using Json = nlohmann::json;
using namespace devour::app;
using namespace devour::client;
using namespace devour::diagnostics;
using namespace devour::profile;
using namespace std::chrono_literals;
using State = devour::diagnostics::ConnectionDiagnosticState;

constexpr std::string_view Device = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa";
constexpr std::string_view OtherDevice = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb";
constexpr std::string_view Account = "11111111-1111-4111-8111-111111111111";
constexpr std::string_view KeyId = "rfc8032-c5-runtime-test";
constexpr std::array<std::uint8_t, 32> Seed{
    0x9d,0x61,0xb1,0x9d,0xef,0xfd,0x5a,0x60,0xba,0x84,0x4a,0xf4,0x92,0xec,0x2c,0xc4,
    0x44,0x49,0xc5,0x69,0x7b,0x32,0x69,0x19,0x70,0x3b,0xac,0x03,0x1c,0xae,0x7f,0x60};
constexpr Ed25519PublicKey PublicKey{
    0xd7,0x5a,0x98,0x01,0x82,0xb1,0x0a,0xb7,0xd5,0x4b,0xfe,0xd3,0xc9,0x64,0x07,0x3a,
    0x0e,0xe1,0x72,0xf3,0xda,0xa6,0x23,0x25,0xaf,0x02,0x1a,0x68,0xf7,0x07,0x51,0x1a};

void expect(const bool condition, const std::string& message)
{ if (!condition) throw std::runtime_error(message); }

std::chrono::system_clock::time_point epoch(const std::int64_t value)
{ return std::chrono::system_clock::time_point(std::chrono::duration_cast<std::chrono::system_clock::duration>(std::chrono::seconds(value))); }

class Clock final : public IWallClock {
public:
    std::chrono::system_clock::time_point value = epoch(1791460830);
    std::chrono::system_clock::time_point now() const override { return value; }
};

struct Record { std::uint64_t version; DiagnosticsRequestDigest digest; };
class VersionStore final : public IManifestVersionStore {
public:
    VersionDecision checkAndAdvance(const std::string_view id, const std::uint64_t version,
        const std::span<const std::uint8_t, 32> digest) override
    {
        ++calls;
        const auto found = records.find(std::string(id));
        if (found != records.end()) {
            if (version < found->second.version) return VersionDecision::Rollback;
            if (version == found->second.version)
                return std::ranges::equal(digest, found->second.digest) ? VersionDecision::Idempotent : VersionDecision::Conflict;
        }
        Record record{version, {}};
        std::ranges::copy(digest, record.digest.begin());
        records.insert_or_assign(std::string(id), record);
        return VersionDecision::Advanced;
    }
    std::size_t calls{0};
    std::map<std::string, Record> records;
};

bool sameRequest(const PreparedDiagnosticsRequest& left, const PreparedDiagnosticsRequest& right)
{
    return left.canonicalBody() == right.canonicalBody() &&
        left.idempotencyKey().value() == right.idempotencyKey().value() &&
        left.requestDigest() == right.requestDigest();
}

class PendingStore final : public IDiagnosticsPendingStore {
public:
    DiagnosticsPendingLoad load(const DiagnosticsPendingScope& scope) override
    {
        ++loads;
        if (loadError != DiagnosticsPendingStoreError::None) return {.error = loadError};
        if (!operation) return {.error = DiagnosticsPendingStoreError::NotFound};
        if (!(scope == savedScope)) return {.error = DiagnosticsPendingStoreError::ScopeMismatch};
        return {.operation = operation};
    }
    DiagnosticsPendingStoreError savePending(const DiagnosticsPendingScope& scope, const DiagnosticsSavedOperation& value) override
    {
        ++saves;
        if (saveError != DiagnosticsPendingStoreError::None) return saveError;
        if (operation && (!(scope == savedScope) || operation->operationId != value.operationId ||
            !sameRequest(operation->request, value.request) || operation->createdAt != value.createdAt))
            return DiagnosticsPendingStoreError::PendingConflict;
        savedScope = scope;
        operation = value;
        return DiagnosticsPendingStoreError::None;
    }
    DiagnosticsPendingStoreError commitAccepted(const DiagnosticsPendingScope& scope, const std::string_view operationId,
        const PreparedDiagnosticsRequest& request, const DiagnosticsTicket& ticket, const std::chrono::system_clock::time_point acceptedAt) override
    {
        ++commits;
        if (commitError != DiagnosticsPendingStoreError::None) return commitError;
        if (!operation || !(scope == savedScope) || operation->operationId != operationId ||
            !sameRequest(operation->request, request)) return DiagnosticsPendingStoreError::PendingConflict;
        operation->acceptedReceipt = StoredDiagnosticsReceipt{ticket, acceptedAt};
        return DiagnosticsPendingStoreError::None;
    }
    DiagnosticsPendingStoreError discard(const DiagnosticsPendingScope& scope, const std::string_view operationId) override
    {
        ++discards;
        if (discardError != DiagnosticsPendingStoreError::None) return discardError;
        if (!operation || !(scope == savedScope) || operation->operationId != operationId)
            return DiagnosticsPendingStoreError::PendingConflict;
        operation.reset();
        return DiagnosticsPendingStoreError::None;
    }
    DiagnosticsPendingScope savedScope;
    std::optional<DiagnosticsSavedOperation> operation;
    DiagnosticsPendingStoreError loadError{DiagnosticsPendingStoreError::None};
    DiagnosticsPendingStoreError saveError{DiagnosticsPendingStoreError::None};
    DiagnosticsPendingStoreError commitError{DiagnosticsPendingStoreError::None};
    DiagnosticsPendingStoreError discardError{DiagnosticsPendingStoreError::None};
    std::size_t loads{0}, saves{0}, commits{0}, discards{0};
};

std::string base64(const std::string_view bytes)
{
    std::string out(((bytes.size() + 2U) / 3U) * 4U, '\0');
    const auto count = EVP_EncodeBlock(reinterpret_cast<unsigned char*>(out.data()),
        reinterpret_cast<const unsigned char*>(bytes.data()), static_cast<int>(bytes.size()));
    expect(count >= 0 && static_cast<std::size_t>(count) == out.size(), "base64 failed");
    return out;
}

Json sign(Json value)
{
    value.erase("signature");
    const auto payload = value.dump();
    using Key = std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)>;
    using Md = std::unique_ptr<EVP_MD_CTX, decltype(&EVP_MD_CTX_free)>;
    Key key(EVP_PKEY_new_raw_private_key(EVP_PKEY_ED25519, nullptr, Seed.data(), Seed.size()), EVP_PKEY_free);
    Md context(EVP_MD_CTX_new(), EVP_MD_CTX_free);
    expect(key && context && EVP_DigestSignInit(context.get(), nullptr, nullptr, nullptr, key.get()) == 1, "sign init failed");
    std::array<std::uint8_t, 64> signature{};
    std::size_t size = signature.size();
    expect(EVP_DigestSign(context.get(), signature.data(), &size,
        reinterpret_cast<const unsigned char*>(payload.data()), payload.size()) == 1 && size == signature.size(), "sign failed");
    value["signature"] = {{"alg","ed25519"},{"canonicalization","devour-json-v1"},
        {"key_id",KeyId},{"value",base64(std::string_view(reinterpret_cast<const char*>(signature.data()), signature.size()))}};
    return value;
}

std::string ticketFor(const PreparedDiagnosticsRequest& request, const std::uint64_t version, const bool expired = false)
{
    Json value{{"kind","devour-diagnostics-ticket"},{"schema",1U},{"audience",std::string(Device)},
        {"version",version},{"source_revision",0U},{"source_publication_version",0U},
        {"issued_at","2026-10-08T12:00:00Z"},{"expires_at",expired ? "2026-10-08T12:00:10Z" : "2026-10-08T12:01:00Z"},
        {"diagnostics",{{"ticket","RB-RUNTIME000001"},{"expires_at","2026-10-08T12:05:00Z"},
            {"as_of","2026-10-08T12:00:00Z"},{"request_sha256",request.requestDigestHex()}}}};
    return sign(value).dump();
}

struct SubmitRecord { std::string body, key; };

struct Harness {
    Clock clock;
    std::shared_ptr<PendingStore> store = std::make_shared<PendingStore>();
    std::shared_ptr<VersionStore> floor = std::make_shared<VersionStore>();
    DiagnosticsRuntimeIdentity id{{std::string(Account), std::string(Device)}, true, true, true};
    DiagnosticUiFence current{1, 2, 3, 0};
    std::chrono::steady_clock::time_point steady{100s};
    std::shared_ptr<DiagnosticsReceiptLeaseRegistry> receiptLeases = std::make_shared<DiagnosticsReceiptLeaseRegistry>();
    std::vector<SubmitRecord> submits;
    std::function<ClientApiResult<DiagnosticsSubmitResponse>(const PreparedDiagnosticsRequest&)> onSubmit;
    std::vector<DiagnosticGeneration> nativeCalls;
    std::function<DiagnosticsNativeUpdate(DiagnosticGeneration, std::chrono::steady_clock::time_point)> onNativeStart;
    std::function<DiagnosticsNativeUpdate(DiagnosticGeneration, std::chrono::steady_clock::time_point)> onNativePoll;
    std::unique_ptr<DiagnosticsSubmissionRuntime> runtime;

    explicit Harness(const bool withCurrentAttempt = true,
        std::shared_ptr<DiagnosticsReceiptLeaseRegistry> sharedLeases = {})
    {
        if (sharedLeases) receiptLeases = std::move(sharedLeases);
        DiagnosticsSubmissionRuntimeOptions options;
        options.receiptLeases = receiptLeases;
        options.identity = [this] { return id; };
        options.currentProtocol = [] { return LocalDiagnosticProtocol::WireGuard; };
        if (withCurrentAttempt) {
            options.currentAttempt = [this](const DiagnosticUiFence& fence) { return fence.accountGeneration == current.accountGeneration &&
                fence.deviceGeneration == current.deviceGeneration && fence.routeGeneration == current.routeGeneration; };
        }
        options.submit = [this](const PreparedDiagnosticsRequest& request, const ClientApiRequestControl&) {
            submits.push_back({std::string(request.canonicalBody()), std::string(request.idempotencyKey().value())});
            return onSubmit ? onSubmit(request) : ClientApiResult<DiagnosticsSubmitResponse>{.error = ClientApiError::TransportFailure};
        };
        options.nativeStart = [this](const DiagnosticGeneration generation, const std::chrono::steady_clock::time_point deadline,
            const ClientApiRequestControl&) {
            nativeCalls.push_back(generation);
            return onNativeStart ? onNativeStart(generation, deadline) : DiagnosticsNativeUpdate{.available = true};
        };
        options.newKey = [] { return DiagnosticsIdempotencyKey::parse("diagnostic-runtime-key-0001"); };
        options.nativePoll = [this](const DiagnosticGeneration generation, const std::chrono::steady_clock::time_point deadline,
            const ClientApiRequestControl&) {
            nativeCalls.push_back(generation);
            return onNativePoll ? onNativePoll(generation, deadline) : DiagnosticsNativeUpdate{.available = true};
        };
        options.newOperationId = [] { return std::optional<std::string>("33333333-3333-4333-8333-333333333333"); };
        options.steadyNow = [this] { return steady; };
        runtime = std::make_unique<DiagnosticsSubmissionRuntime>(
            DiagnosticsSubmissionConfiguration{.platform = DiagnosticPlatform::Windows, .appVersion = {0,3,47},
                .signingKeys = {{std::string(KeyId), PublicKey}}, .wallClock = std::shared_ptr<IWallClock>(&clock, [](IWallClock*) {})},
            store, floor, std::move(options));
        runtime->setContext(current, LocalDiagnosticProtocol::WireGuard);
        current = runtime->snapshot().fence;
    }

    DiagnosticUiSnapshot prepare()
    {
        auto snapshot = runtime->execute(PrepareDiagnosticPreview{current, false});
        current = snapshot.fence;
        expect(snapshot.preview && snapshot.model.state == State::Preview, "preview failed");
        return snapshot;
    }
};

void constructorLoadAndPreviewDoNotSubmit()
{
    Harness h;
    expect(h.submits.empty() && h.store->saves == 0 && h.floor->calls == 0, "constructor did work");
    auto loaded = h.runtime->loadSaved(h.current);
    h.current = loaded.fence;
    expect(h.submits.empty() && h.store->loads == 1 && loaded.model.state == State::Idle, "load sent or changed state");
    const auto preview = h.prepare();
    expect(h.submits.empty() && preview.preview->canonicalBody().find(std::string(Device)) == std::string::npos &&
        preview.preview->canonicalBody().find("diagnostic-runtime-key") == std::string::npos, "preview leaked binding/key or posted");
}

void validCurrentMatchingReceiptCommitsAndPublishesTicket()
{
    Harness h;
    const auto preview = h.prepare();
    h.onSubmit = [](const PreparedDiagnosticsRequest& request) {
        return ClientApiResult<DiagnosticsSubmitResponse>{.value = DiagnosticsSubmitResponse{.available = true,
            .signedReceipt = ticketFor(request, 1U, false)}};
    };
    const auto snapshot = h.runtime->execute(ConfirmDiagnosticSubmission{h.current, preview.preview->revision(), true});
    expect(snapshot.model.state == State::Ticket && snapshot.receipt && !snapshot.receipt->historical() &&
        snapshot.receipt->ticket() == "RB-RUNTIME000001" && h.submits.size() == 1 && h.store->saves == 1 &&
        h.store->commits == 1 && h.floor->calls == 1 && h.store->operation && h.store->operation->acceptedReceipt,
        "valid current receipt did not commit durable acceptance before Ticket");
}

void durableStoreFailurePreventsPost()
{
    Harness h;
    const auto preview = h.prepare();
    h.store->saveError = DiagnosticsPendingStoreError::StorageFailure;
    auto snapshot = h.runtime->execute(ConfirmDiagnosticSubmission{h.current, preview.preview->revision(), true});
    h.current = snapshot.fence;
    expect(h.submits.empty() && h.store->saves == 1 && snapshot.model.state == State::SendFailed &&
        snapshot.error == DiagnosticUiError::StorageFailure && h.floor->calls == 0, "POST escaped failed durable pending store");
}

void missingAttemptGuardAndBadConsentDenyBeforeIo()
{
    Harness noAttempt(false);
    const auto preview = noAttempt.prepare();
    auto snapshot = noAttempt.runtime->execute(ConfirmDiagnosticSubmission{noAttempt.current, preview.preview->revision(), true});
    expect(snapshot.model.state == State::Preview && snapshot.error == DiagnosticUiError::CapabilityUnavailable &&
        noAttempt.submits.empty() && noAttempt.store->saves == 0 && noAttempt.floor->calls == 0, "missing currentAttempt reached persistence or POST");

    Harness h;
    const auto valid = h.prepare();
    snapshot = h.runtime->execute(ConfirmDiagnosticSubmission{h.current, 0U, true});
    expect(snapshot.error == DiagnosticUiError::InvalidState && h.submits.empty() && h.store->saves == 0, "zero revision reached POST");
    snapshot = h.runtime->execute(ConfirmDiagnosticSubmission{h.current, valid.preview->revision(), false});
    expect(snapshot.error == DiagnosticUiError::InvalidState && h.submits.empty() && h.store->saves == 0, "false consent reached POST");
    auto stale = h.current;
    ++stale.operationGeneration;
    snapshot = h.runtime->execute(ConfirmDiagnosticSubmission{stale, valid.preview->revision(), true});
    expect(snapshot.error == DiagnosticUiError::SessionChanged && h.submits.empty() && h.store->saves == 0, "stale operation fence reached POST");
}

void expiredFirstReceiptRetainsSameBodyKeyForExplicitRetry()
{
    Harness h;
    const auto preview = h.prepare();
    h.onSubmit = [](const PreparedDiagnosticsRequest& request) {
        return ClientApiResult<DiagnosticsSubmitResponse>{.value = DiagnosticsSubmitResponse{.available = true,
            .signedReceipt = ticketFor(request, 1U, true)}};
    };
    auto expired = h.runtime->execute(ConfirmDiagnosticSubmission{h.current, preview.preview->revision(), true});
    h.current = expired.fence;
    expect(expired.model.state == State::ReceiptUnconfirmed && expired.unresolvedPending &&
        expired.error == DiagnosticUiError::ReceiptExpired && h.floor->calls == 0, "expired first receipt confirmed or advanced floor");
    h.onSubmit = [](const PreparedDiagnosticsRequest& request) {
        return ClientApiResult<DiagnosticsSubmitResponse>{.value = DiagnosticsSubmitResponse{.available = true,
            .signedReceipt = ticketFor(request, 2U, false)}};
    };
    auto retryPreview = h.runtime->execute(RetryDiagnosticSubmission{h.current, expired.preview->revision(), true});
    h.current = retryPreview.fence;
    expect(retryPreview.model.state == State::Ticket && retryPreview.receipt &&
        h.submits.size() == 2 && h.submits[0].body == h.submits[1].body && h.submits[0].key == h.submits[1].key &&
        h.store->commits == 1, "retry changed body/key or failed to commit accepted receipt");
}

void stopRequestedDuringSubmitRetainsPendingWithoutFloor()
{
    Harness h;
    const auto preview = h.prepare();
    std::stop_source source;
    h.onSubmit = [&](const PreparedDiagnosticsRequest& request) {
        source.request_stop();
        return ClientApiResult<DiagnosticsSubmitResponse>{.value = DiagnosticsSubmitResponse{.available = true,
            .signedReceipt = ticketFor(request, 1U, false)}};
    };
    const ClientApiRequestControl control{.stopToken = source.get_token()};
    const auto snapshot = h.runtime->execute(ConfirmDiagnosticSubmission{h.current, preview.preview->revision(), true}, control);
    expect(snapshot.model.state == State::ReceiptUnconfirmed && snapshot.error == DiagnosticUiError::Cancelled &&
        snapshot.unresolvedPending && !snapshot.receipt && h.store->saves == 1 && h.store->commits == 0 &&
        h.floor->calls == 0 && h.store->operation, "stop requested during submit advanced floor or dropped pending");
}

void productionContextHandoffsPreservePreviewAndCancelledPending()
{
    Harness h;
    const auto preview = h.prepare();
    h.runtime->setContext(h.current, LocalDiagnosticProtocol::WireGuard);
    expect(h.runtime->snapshot().preview && h.runtime->snapshot().preview->canonicalBody() == preview.preview->canonicalBody(),
        "identical production context handoff discarded the consent preview");
    std::stop_source source;
    h.onSubmit = [&](const PreparedDiagnosticsRequest&) {
        source.request_stop();
        return ClientApiResult<DiagnosticsSubmitResponse>{.error = ClientApiError::Cancelled};
    };
    const auto cancelled = h.runtime->execute(ConfirmDiagnosticSubmission{h.current, preview.preview->revision(), true},
        {.stopToken = source.get_token()});
    expect(cancelled.unresolvedPending && cancelled.preview && cancelled.preview->fence() == cancelled.fence &&
        cancelled.preview->revision() == cancelled.model.previewRevision &&
        cancelled.preview->canonicalBody() == preview.preview->canonicalBody(),
        "cancelled pending preview retained stale operation authority");
    // The queued cancellation carries the pre-POST GUI fence. The context
    // adapter must return the successor pending fence without clearing it.
    h.runtime->setContext(h.current, LocalDiagnosticProtocol::WireGuard);
    const auto queued = h.runtime->execute(CancelDiagnosticUiOperation{h.current});
    expect(queued.preview && queued.preview->fence() == queued.fence && queued.unresolvedPending &&
        queued.model.state == State::ReceiptUnconfirmed && h.submits.size() == 1,
        "queued cancellation lost the explicit retry/discard preview");
    h.current = queued.fence;
    h.runtime->setContext(h.current, LocalDiagnosticProtocol::WireGuard);
    const auto discarded = h.runtime->execute(DiscardPendingDiagnostics{h.current, queued.preview->revision(), true});
    expect(!discarded.unresolvedPending && !h.store->operation && h.submits.size() == 1,
        "production context handoff prevented acknowledged pending discard");
}

void accountContextChangeDoesNotExposePreviousPendingCopy()
{
    Harness h;
    const auto preview = h.prepare();
    const auto failed = h.runtime->execute(ConfirmDiagnosticSubmission{h.current, preview.preview->revision(), true});
    expect(failed.unresolvedPending && h.store->operation, "missing durable pending fixture");
    ++h.current.accountGeneration;
    ++h.current.deviceGeneration;
    h.current.operationGeneration = 0;
    h.runtime->setContext(h.current, LocalDiagnosticProtocol::WireGuard);
    const auto switched = h.runtime->snapshot();
    expect(!switched.unresolvedPending && !switched.preview && !switched.receipt && h.store->operation,
        "successor scope exposed or deleted the original account's pending copy");
    h.current = switched.fence;
    const auto restored = h.runtime->loadSaved(h.current);
    expect(restored.unresolvedPending && restored.preview && restored.preview->fence() == restored.fence && h.submits.size() == 1,
        "same protected identity could not explicitly restore pending after policy scope reset");
}

void sameAccountAudienceReplacementDuringIoDoesNotTrustReceipt()
{
    Harness h;
    const auto preview = h.prepare();
    h.onSubmit = [&](const PreparedDiagnosticsRequest& request) {
        h.id.scope.audience = std::string(OtherDevice);
        return ClientApiResult<DiagnosticsSubmitResponse>{.value = DiagnosticsSubmitResponse{.available = true,
            .signedReceipt = ticketFor(request, 1U, false)}};
    };
    const auto snapshot = h.runtime->execute(ConfirmDiagnosticSubmission{h.current, preview.preview->revision(), true});
    expect(snapshot.model.state == State::ReceiptUnconfirmed && snapshot.error == DiagnosticUiError::SessionChanged &&
        !snapshot.receipt && h.floor->calls == 0 && h.store->commits == 0, "stale receipt reached trust/floor or ticket");
}

void routeStalenessAfterIoDoesNotTrustReceipt()
{
    Harness h;
    const auto preview = h.prepare();
    h.onSubmit = [&](const PreparedDiagnosticsRequest& request) {
        ++h.current.routeGeneration;
        return ClientApiResult<DiagnosticsSubmitResponse>{.value = DiagnosticsSubmitResponse{.available = true,
            .signedReceipt = ticketFor(request, 1U, false)}};
    };
    const auto snapshot = h.runtime->execute(ConfirmDiagnosticSubmission{h.current, preview.preview->revision(), true});
    expect(snapshot.model.state == State::ReceiptUnconfirmed && snapshot.error == DiagnosticUiError::SessionChanged &&
        !snapshot.receipt && h.floor->calls == 0 && h.store->commits == 0, "route-stale receipt reached trust/floor or ticket");
}

void acceptedReceiptNeedsDurableCommitBeforeTicket()
{
    Harness h;
    const auto preview = h.prepare();
    h.store->commitError = DiagnosticsPendingStoreError::StorageFailure;
    h.onSubmit = [](const PreparedDiagnosticsRequest& request) {
        return ClientApiResult<DiagnosticsSubmitResponse>{.value = DiagnosticsSubmitResponse{.available = true,
            .signedReceipt = ticketFor(request, 1U, false)}};
    };
    const auto snapshot = h.runtime->execute(ConfirmDiagnosticSubmission{h.current, preview.preview->revision(), true});
    expect(snapshot.model.state == State::ReceiptUnconfirmed && !snapshot.receipt &&
        snapshot.error == DiagnosticUiError::StorageFailure && h.store->commits == 1, "ticket published before accepted receipt commit");
}

void discardStorageFailureRetainsPending()
{
    Harness h;
    const auto preview = h.prepare();
    auto failed = h.runtime->execute(ConfirmDiagnosticSubmission{h.current, preview.preview->revision(), true});
    h.current = failed.fence;
    expect(failed.model.state == State::ReceiptUnconfirmed && failed.unresolvedPending && h.store->operation, "fixture did not retain pending after transport failure");
    h.store->discardError = DiagnosticsPendingStoreError::StorageFailure;
    const auto discarded = h.runtime->execute(DiscardPendingDiagnostics{h.current, failed.preview->revision(), true});
    expect(discarded.model.state == State::ReceiptUnconfirmed && discarded.unresolvedPending &&
        discarded.error == DiagnosticUiError::StorageFailure && h.store->operation && h.store->discards == 1,
        "discard storage failure removed pending operation");
}

void protectedHistoricalRestoreDoesNotAutosend()
{
    Harness seed;
    const auto preview = seed.prepare();
    seed.onSubmit = [](const PreparedDiagnosticsRequest& request) {
        return ClientApiResult<DiagnosticsSubmitResponse>{.value = DiagnosticsSubmitResponse{.available = true,
            .signedReceipt = ticketFor(request, 1U, false)}};
    };
    const auto accepted = seed.runtime->execute(ConfirmDiagnosticSubmission{seed.current, preview.preview->revision(), true});
    expect(accepted.receipt && seed.store->operation && seed.store->operation->acceptedReceipt, "seed did not persist accepted receipt");

    Harness restored;
    restored.store->savedScope = seed.store->savedScope;
    restored.store->operation = seed.store->operation;
    const auto snapshot = restored.runtime->loadSaved(restored.current);
    expect(snapshot.model.state == State::Ticket && snapshot.receipt && snapshot.receipt->historical() &&
        restored.submits.empty() && restored.floor->calls == 0 && snapshot.preview == std::nullopt,
        "historical restore auto-sent or re-trusted a raw receipt");
    Harness extreme;
    extreme.store->savedScope = seed.store->savedScope;
    extreme.store->operation = seed.store->operation;
    extreme.steady = std::chrono::steady_clock::time_point::max() - 1s;
    const auto bounded = extreme.runtime->loadSaved(extreme.current);
    expect(bounded.receipt && bounded.receipt->retentionDeadline() == std::chrono::steady_clock::time_point::max() &&
        extreme.floor->calls == 0, "extreme wall/steady clocks overflowed a protected historical retention lease");
    Harness rollback;
    rollback.store->savedScope = seed.store->savedScope;
    rollback.store->operation = seed.store->operation;
    rollback.clock.value = std::chrono::system_clock::time_point::min();
    const auto denied = rollback.runtime->loadSaved(rollback.current);
    expect(!denied.receipt && denied.error == DiagnosticUiError::ReceiptExpired && rollback.floor->calls == 0,
        "wall rollback before protected acceptance restored ticket authority");
    Harness recomposed(true, seed.receiptLeases);
    recomposed.store->savedScope = seed.store->savedScope;
    recomposed.store->operation = seed.store->operation;
    recomposed.steady = seed.steady + 120s;
    recomposed.clock.value = seed.clock.value + 30s; // rollback relative to elapsed 120s, still after acceptedAt
    ++recomposed.current.routeGeneration;
    const auto retained = recomposed.runtime->loadSaved(recomposed.current);
    expect(retained.receipt && retained.receipt->retentionDeadline() == accepted.receipt->retentionDeadline() &&
        recomposed.floor->calls == 0 && recomposed.submits.empty(), "runtime recomposition extended an accepted receipt lease");
    recomposed.steady = accepted.receipt->retentionDeadline();
    const auto expired = recomposed.runtime->loadSaved(recomposed.current);
    expect(!expired.receipt, "expired same-process receipt tombstone was reanchored");
}

DiagnosticEvidence evidenceFor(const DiagnosticStage stage)
{
    switch (stage) {
    case DiagnosticStage::Dns: return DiagnosticEvidence::BoundDns;
    case DiagnosticStage::Entry: return DiagnosticEvidence::AuthenticatedEngineHandshakePeerRx;
    case DiagnosticStage::Exit: return DiagnosticEvidence::BoundEgress;
    case DiagnosticStage::Connectivity: return DiagnosticEvidence::BoundHttps204;
    case DiagnosticStage::Api: return DiagnosticEvidence::FreshAuthenticatedApi;
    }
    throw std::runtime_error("invalid stage");
}

void nativeServiceRetrospectiveObservationsKeepOriginalDeadlineAndOrder()
{
    Harness h;
    const auto originalDeadline = h.steady + 15s;
    std::chrono::steady_clock::time_point capturedDeadline{};
    h.onNativeStart = [&](const DiagnosticGeneration generation, const std::chrono::steady_clock::time_point deadline) {
        capturedDeadline = deadline;
        std::vector<DiagnosticProbeObservation> observations;
        constexpr std::array stages{DiagnosticStage::Dns, DiagnosticStage::Entry, DiagnosticStage::Exit, DiagnosticStage::Connectivity};
        auto started = h.steady;
        for (std::size_t i = 0; i < stages.size(); ++i) {
            const auto completed = started + std::chrono::milliseconds(10 + static_cast<int>(i));
            observations.push_back({generation, stages[i], DiagnosticResult::Ok, DiagnosticError::None,
                evidenceFor(stages[i]), LocalDiagnosticReason::None, started, completed, true});
            started = completed;
        }
        h.steady = started; // A completed native result is observed after its recorded producer completions.
        return DiagnosticsNativeUpdate{.available = true, .complete = true, .observations = std::move(observations)};
    };
    const auto snapshot = h.runtime->execute(StartDiagnosticCheck{h.current});
    expect(snapshot.model.state == State::Results && h.nativeCalls.size() == 1 &&
        capturedDeadline == originalDeadline && snapshot.model.stages[0].check->durationMs == 10U &&
        snapshot.model.stages[1].check->durationMs == 11U && snapshot.model.stages[2].check->durationMs == 12U &&
        snapshot.model.stages[3].check->durationMs == 13U && h.submits.empty() && h.store->saves == 0,
        "native service observations reanchored deadline, changed order, or auto-submitted");
}

} // namespace

int main()
{
    const std::vector<std::pair<const char*, std::function<void()>>> tests{
        {"receipt lease registry binds scope and retains bounded expired tombstones", [] {
            Harness h;
            const auto preview = h.prepare();
            (void)h.runtime->execute(ConfirmDiagnosticSubmission{h.current, preview.preview->revision(), true});
            expect(h.store->operation.has_value(), "lease test has no protected pending request");
            const auto& operation = *h.store->operation;
            DiagnosticsReceiptLeaseRegistry leases(1U);
            const auto original = h.steady + 7 * 24h;
            expect(leases.retain(h.id.scope, operation.operationId, operation.request, original) == original &&
                leases.retain(h.id.scope, operation.operationId, operation.request, original + 24h) == original,
                "receipt lease enlarged on repeated observation");
            auto otherScope = h.id.scope; otherScope.audience = std::string(OtherDevice);
            expect(!leases.retain(otherScope, operation.operationId, operation.request, original),
                "full receipt registry evicted a tombstone or crossed protected audiences");
            expect(leases.retain(h.id.scope, operation.operationId, operation.request, h.steady) == h.steady &&
                leases.retain(h.id.scope, operation.operationId, operation.request, original) == h.steady,
                "expired informational receipt authority was reanchored");
        }},
        {"native start and poll retain shorter original request deadline", [] {
            Harness h;
            const auto original = h.steady + 8s;
            std::vector<std::chrono::steady_clock::time_point> deadlines;
            h.onNativeStart = h.onNativePoll = [&](DiagnosticGeneration, const std::chrono::steady_clock::time_point deadline) {
                deadlines.push_back(deadline);
                return DiagnosticsNativeUpdate{.available = true};
            };
            auto started = h.runtime->execute(StartDiagnosticCheck{h.current}, {.deadline = original});
            expect(started.model.state == State::Checking, "shorter-budget native job was not admitted");
            h.current = started.fence;
            h.steady += 1s;
            (void)h.runtime->execute(PollDiagnosticCheck{h.current}, {.deadline = original});
            expect(deadlines.size() == 2U && deadlines[0] == original && deadlines[1] == original &&
                h.submits.empty() && h.floor->calls == 0, "native callback reanchored or enlarged the original request deadline");
        }},
        {"constructor load and preview are side-effect free", constructorLoadAndPreviewDoNotSubmit},
        {"valid matching receipt commits and publishes Ticket", validCurrentMatchingReceiptCommitsAndPublishesTicket},
        {"durable pending store failure prevents POST", durableStoreFailurePreventsPost},
        {"missing attempt guard and bad consent deny before I/O", missingAttemptGuardAndBadConsentDenyBeforeIo},
        {"expired first receipt keeps same body key retry", expiredFirstReceiptRetainsSameBodyKeyForExplicitRetry},
        {"stop requested during submit keeps pending unconfirmed", stopRequestedDuringSubmitRetainsPendingWithoutFloor},
        {"production context handoffs preserve cancelled pending preview", productionContextHandoffsPreservePreviewAndCancelledPending},
        {"account context reset keeps durable pending private", accountContextChangeDoesNotExposePreviousPendingCopy},
        {"same-account audience replacement cannot advance floor", sameAccountAudienceReplacementDuringIoDoesNotTrustReceipt},
        {"route-stale post result cannot advance floor", routeStalenessAfterIoDoesNotTrustReceipt},
        {"accepted receipt requires durable commit before ticket", acceptedReceiptNeedsDurableCommitBeforeTicket},
        {"discard storage failure retains pending", discardStorageFailureRetainsPending},
        {"protected historical restore does not autosend", protectedHistoricalRestoreDoesNotAutosend},
        {"native retrospective observations use original deadline", nativeServiceRetrospectiveObservationsKeepOriginalDeadlineAndOrder},
    };
    std::size_t passed = 0;
    for (const auto& [name, test] : tests) {
        try { test(); ++passed; std::cout << "[PASS] " << name << '\n'; }
        catch (const std::exception& error) { std::cerr << "[FAIL] " << name << ": " << error.what() << '\n'; }
    }
    std::cout << passed << '/' << tests.size() << " tests passed\n";
    return passed == tests.size() ? 0 : 1;
}
