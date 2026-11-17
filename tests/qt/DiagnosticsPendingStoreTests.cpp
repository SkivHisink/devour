#include "app/DiagnosticsPendingStore.h"

#include <algorithm>
#include <chrono>
#include <functional>
#include <iostream>
#include <memory>
#include <optional>
#include <ranges>
#include <span>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace {
using namespace devour::app;
using namespace devour::client;
using namespace devour::profile;
using namespace std::chrono_literals;

constexpr std::string_view Account = "11111111-1111-4111-8111-111111111111";
constexpr std::string_view Device = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa";
constexpr std::string_view OtherDevice = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb";
constexpr std::string_view Operation = "33333333-3333-4333-8333-333333333333";

void expect(const bool condition, const std::string& message)
{ if (!condition) throw std::runtime_error(message); }

bool sameRequest(const PreparedDiagnosticsRequest& left, const PreparedDiagnosticsRequest& right)
{
    return left.canonicalBody() == right.canonicalBody() &&
        left.idempotencyKey().value() == right.idempotencyKey().value() &&
        left.requestDigest() == right.requestDigest();
}

bool containsText(const std::vector<std::uint8_t>& bytes, const std::string_view text)
{
    return std::search(bytes.begin(), bytes.end(), text.begin(), text.end()) != bytes.end();
}

PreparedDiagnosticsRequest request(const std::string_view keyText = "diagnostic-pending-key-0001",
    const bool counters = false)
{
    DiagnosticsPackage package;
    package.platform = DiagnosticPlatform::Windows;
    package.appVersion = {0, 3, 47};
    package.protocol = DiagnosticUploadProtocol::WireGuard;
    package.checks = {{DiagnosticStage::Dns, DiagnosticResult::Ok, DiagnosticError::None, 5U}};
    if (counters) package.counters = DiagnosticCounters{1024U, 512U, 3U};
    const auto key = DiagnosticsIdempotencyKey::parse(keyText);
    expect(key.has_value(), "fixture key invalid");
    const auto prepared = prepareDiagnosticsRequest(package, *key);
    expect(prepared.accepted(), "fixture request invalid");
    return *prepared.request;
}

class MemoryStorage final : public IDiagnosticsPendingStorage {
public:
    DiagnosticsPendingStoreError lock() override
    {
        ++locks;
        if (lockError != DiagnosticsPendingStoreError::None) return lockError;
        if (locked) return DiagnosticsPendingStoreError::Busy;
        locked = true;
        return DiagnosticsPendingStoreError::None;
    }
    void unlock() noexcept override { locked = false; ++unlocks; }
    DiagnosticsProtectedRead read(const std::size_t maximumBytes) override
    {
        ++reads;
        if (readError != DiagnosticsPendingStoreError::None) return {.error = readError};
        if (!bytes) return {.error = DiagnosticsPendingStoreError::NotFound};
        if (bytes->size() > maximumBytes) return {.error = DiagnosticsPendingStoreError::InvalidRecord};
        return {.bytes = *bytes};
    }
    bool storeAtomically(const std::span<const std::uint8_t> value) override
    {
        ++writes;
        if (writeFails) return false;
        bytes = std::vector<std::uint8_t>(value.begin(), value.end());
        return true;
    }
    bool remove() override
    {
        ++removes;
        if (removeFails) return false;
        bytes.reset();
        return true;
    }
    std::optional<std::vector<std::uint8_t>> bytes;
    DiagnosticsPendingStoreError lockError{DiagnosticsPendingStoreError::None};
    DiagnosticsPendingStoreError readError{DiagnosticsPendingStoreError::None};
    bool writeFails{false};
    bool removeFails{false};
    bool locked{false};
    std::size_t locks{0}, unlocks{0}, reads{0}, writes{0}, removes{0};
};

class XorProtector final : public IDiagnosticsPendingProtector {
public:
    std::optional<SecretBytes> protect(const std::span<const std::uint8_t> plaintext,
        const std::string_view entropy) override
    {
        ++protects;
        if (failProtect || entropy.empty()) return std::nullopt;
        return SecretBytes(transform(plaintext, entropy));
    }
    std::optional<SecretBytes> unprotect(const std::span<const std::uint8_t> protectedBytes,
        const std::string_view entropy) override
    {
        ++unprotects;
        if (failUnprotect || entropy.empty()) return std::nullopt;
        return SecretBytes(transform(protectedBytes, entropy));
    }
    static std::vector<std::uint8_t> transform(const std::span<const std::uint8_t> input,
        const std::string_view entropy)
    {
        std::vector<std::uint8_t> result(input.begin(), input.end());
        for (std::size_t i = 0; i < result.size(); ++i)
            result[i] = static_cast<std::uint8_t>(result[i] ^ static_cast<std::uint8_t>(entropy[i % entropy.size()]) ^ 0xa5U);
        return result;
    }
    bool failProtect{false};
    bool failUnprotect{false};
    std::size_t protects{0}, unprotects{0};
};

struct Harness {
    std::shared_ptr<MemoryStorage> storage = std::make_shared<MemoryStorage>();
    std::shared_ptr<XorProtector> protector = std::make_shared<XorProtector>();
    DiagnosticsPendingStore store{DiagnosticsPendingStoreOptions{.storage = storage, .protector = protector}};
    DiagnosticsPendingScope scope{std::string(Account), std::string(Device)};
    std::chrono::system_clock::time_point created{std::chrono::seconds{1791460800}};
};

DiagnosticsSavedOperation operation(const PreparedDiagnosticsRequest& prepared,
    const std::uint64_t revision = 1U)
{
    return {prepared, std::string(Operation), revision, std::chrono::system_clock::time_point(std::chrono::seconds{1791460800}), {}};
}

DiagnosticsTicket ticketFor(const PreparedDiagnosticsRequest& prepared)
{
    const auto issued = std::chrono::system_clock::time_point(std::chrono::seconds{1791460800});
    return {.ticket = "RB-PENDING000001", .version = 1U, .audience = std::string(Device),
        .issuedAt = issued, .metadataExpiresAt = issued + 60s, .asOf = issued,
        .retentionExpiresAt = issued + 1h, .requestDigest = prepared.requestDigest()};
}

void roundTripIsProtectedAndBoundToScope()
{
    Harness h;
    const auto prepared = request();
    expect(h.store.savePending(h.scope, operation(prepared)) == DiagnosticsPendingStoreError::None, "save failed");
    expect(h.storage->bytes && !containsText(*h.storage->bytes, "schema") &&
        !containsText(*h.storage->bytes, "diagnostic-pending-key"),
        "protected bytes contain plaintext request or key");
    const auto loaded = h.store.load(h.scope);
    expect(loaded.loaded() && sameRequest(loaded.operation->request, prepared) &&
        loaded.operation->operationId == Operation, "round trip changed pending operation");
    auto other = h.scope;
    other.audience = std::string(OtherDevice);
    expect(h.store.load(other).error == DiagnosticsPendingStoreError::InvalidRecord,
        "different credential audience unprotected the same pending body");
}

void exactRetryCanUpdateConsentButDifferentBodyOrKeyConflicts()
{
    Harness h;
    const auto first = request();
    auto saved = operation(first, 1U);
    expect(h.store.savePending(h.scope, saved) == DiagnosticsPendingStoreError::None, "initial save failed");
    saved.consentRevision = 2U;
    expect(h.store.savePending(h.scope, saved) == DiagnosticsPendingStoreError::None, "exact retry consent update rejected");
    const auto changed = operation(request("diagnostic-pending-key-0002"), 3U);
    expect(h.store.savePending(h.scope, changed) == DiagnosticsPendingStoreError::PendingConflict,
        "different key/body replaced unresolved pending operation");
    const auto loaded = h.store.load(h.scope);
    expect(loaded.loaded() && loaded.operation->consentRevision == 2U &&
        loaded.operation->request.idempotencyKey().value() == first.idempotencyKey().value(), "retry update changed immutable key/body");
}

void acceptedCommitRequiresExactOperationAndLoadsHistoricalReceipt()
{
    Harness h;
    const auto prepared = request();
    expect(h.store.savePending(h.scope, operation(prepared)) == DiagnosticsPendingStoreError::None, "save failed");
    const auto ticket = ticketFor(prepared);
    expect(h.store.commitAccepted(h.scope, "44444444-4444-4444-8444-444444444444",
        prepared, ticket, ticket.issuedAt + 1s) == DiagnosticsPendingStoreError::PendingConflict, "wrong operation committed");
    expect(h.store.commitAccepted(h.scope, Operation, request("diagnostic-pending-key-0002"),
        ticket, ticket.issuedAt + 1s) == DiagnosticsPendingStoreError::PendingConflict, "wrong request committed");
    expect(h.store.commitAccepted(h.scope, Operation, prepared, ticket, ticket.issuedAt + 1s) ==
        DiagnosticsPendingStoreError::None, "matching accepted receipt failed");
    const auto loaded = h.store.load(h.scope);
    expect(loaded.loaded() && loaded.operation->acceptedReceipt &&
        loaded.operation->acceptedReceipt->ticket.ticket == "RB-PENDING000001", "accepted receipt did not persist");
}

void discardIsExactAndRemovesOnlyLocalPending()
{
    Harness h;
    const auto prepared = request();
    expect(h.store.savePending(h.scope, operation(prepared)) == DiagnosticsPendingStoreError::None, "save failed");
    expect(h.store.discard(h.scope, "44444444-4444-4444-8444-444444444444") ==
        DiagnosticsPendingStoreError::PendingConflict, "wrong operation discarded pending");
    expect(h.store.load(h.scope).loaded(), "wrong discard removed pending");
    expect(h.store.discard(h.scope, Operation) == DiagnosticsPendingStoreError::None, "exact discard failed");
    expect(h.store.load(h.scope).error == DiagnosticsPendingStoreError::NotFound, "discard did not remove local record");
}

void storageAndCorruptionFailuresFailClosed()
{
    Harness busy;
    busy.storage->lockError = DiagnosticsPendingStoreError::Busy;
    expect(busy.store.load(busy.scope).error == DiagnosticsPendingStoreError::Busy, "busy lock ignored");

    Harness corrupt;
    corrupt.storage->bytes = std::vector<std::uint8_t>{1, 2, 3, 4, 5};
    expect(corrupt.store.load(corrupt.scope).error == DiagnosticsPendingStoreError::InvalidRecord, "corrupt protected bytes loaded");

    Harness protectionFailure;
    protectionFailure.protector->failProtect = true;
    expect(protectionFailure.store.savePending(protectionFailure.scope, operation(request())) ==
        DiagnosticsPendingStoreError::StorageFailure, "protector failure saved pending operation");

    Harness writeFailure;
    writeFailure.storage->writeFails = true;
    expect(writeFailure.store.savePending(writeFailure.scope, operation(request())) ==
        DiagnosticsPendingStoreError::StorageFailure, "atomic write failure saved pending operation");
}

} // namespace

int main()
{
    const std::vector<std::pair<const char*, std::function<void()>>> tests{
        {"pending round trip protected and scope-bound", roundTripIsProtectedAndBoundToScope},
        {"exact retry updates consent only", exactRetryCanUpdateConsentButDifferentBodyOrKeyConflicts},
        {"accepted commit exact operation and request", acceptedCommitRequiresExactOperationAndLoadsHistoricalReceipt},
        {"discard exact local pending", discardIsExactAndRemovesOnlyLocalPending},
        {"storage and corruption failures fail closed", storageAndCorruptionFailuresFailClosed},
    };
    std::size_t passed = 0;
    for (const auto& [name, test] : tests) {
        try { test(); ++passed; std::cout << "[PASS] " << name << '\n'; }
        catch (const std::exception& error) { std::cerr << "[FAIL] " << name << ": " << error.what() << '\n'; }
    }
    std::cout << passed << '/' << tests.size() << " tests passed\n";
    return passed == tests.size() ? 0 : 1;
}
