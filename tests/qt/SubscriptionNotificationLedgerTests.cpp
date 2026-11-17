#include "app/SubscriptionNotificationLedger.h"

#include <QCoreApplication>
#include <QFile>
#include <QLockFile>
#include <QTemporaryDir>

#include <atomic>
#include <chrono>
#include <functional>
#include <iostream>
#include <memory>
#include <stdexcept>
#include <string>
#include <thread>
#include <utility>
#include <vector>

namespace {
using namespace std::chrono_literals;
using namespace devour::app;
using Claim = SubscriptionNotificationClaim;
using Stage = devour::client::SubscriptionReminderStage;
constexpr auto Audience = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa";
constexpr auto OtherAudience = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb";
constexpr auto Account = "cccccccc-cccc-4ccc-8ccc-cccccccccccc";

void expect(const bool value, const std::string& message)
{ if (!value) throw std::runtime_error(message); }

std::filesystem::path filePath(const QString& path)
{
#ifdef _WIN32
    return std::filesystem::path(path.toStdWString());
#else
    return std::filesystem::path(path.toStdString());
#endif
}

SubscriptionNotificationKey key(const Stage stage = Stage::T3, const std::int64_t expiry = 1800000000)
{ return {"", Audience, expiry, stage}; }

class Storage final : public ISubscriptionNotificationLedgerStorage {
public:
    QByteArray bytes;
    bool exists{false}, locked{false}, failStore{false}, throwRead{false}, throwStore{false};
    Claim lockResult{Claim::Claimed};
    SubscriptionLedgerReadError readError{SubscriptionLedgerReadError::None};
    int locks{0}, reads{0}, writes{0}, unlocks{0};
    Claim lock(std::chrono::milliseconds) override {
        ++locks;
        if (lockResult == Claim::Claimed) locked = true;
        return lockResult;
    }
    SubscriptionLedgerRead read(std::size_t) override {
        expect(locked, "read under exclusive lock");
        ++reads;
        if (throwRead) throw std::runtime_error("synthetic read fault");
        if (readError != SubscriptionLedgerReadError::None) return {{}, readError};
        return exists ? SubscriptionLedgerRead{bytes, SubscriptionLedgerReadError::None}
                      : SubscriptionLedgerRead{{}, SubscriptionLedgerReadError::NotFound};
    }
    bool storeAtomically(const QByteArray& value) override {
        expect(locked, "store under exclusive lock");
        ++writes;
        if (throwStore) throw std::runtime_error("synthetic atomic store fault");
        if (failStore) return false;
        bytes = value;
        exists = true;
        return true;
    }
    void unlock() noexcept override { locked = false; ++unlocks; }
};

void monotonicStagesAndCycleScopes()
{
    auto storage = std::make_shared<Storage>();
    SubscriptionNotificationLedger ledger({.storage = storage});
    expect(ledger.claim(key()) == Claim::Claimed, "original empty account slot valid");
    const auto initial = storage->bytes;
    expect(ledger.claim(key()) == Claim::AlreadyClaimed && storage->writes == 1 && storage->bytes == initial, "equal stage no new write");
    expect(ledger.claim(key(Stage::T1)) == Claim::Claimed, "higher stage advances atomically");
    expect(ledger.claim(key(Stage::T3)) == Claim::AlreadyClaimed, "wall rollback cannot replay skipped earlier stage");
    expect(ledger.claim(key(Stage::T0)) == Claim::Claimed && ledger.claim(key(Stage::T1)) == Claim::AlreadyClaimed, "T0 dominates earlier stages");
    auto other = key(Stage::T0);
    other.audience = OtherAudience;
    expect(ledger.claim(other) == Claim::Claimed, "device audience separates cycles");
    other = key(Stage::T0);
    other.accountScope = Account;
    expect(ledger.claim(other) == Claim::Claimed, "account separates cycles");
    expect(ledger.claim(key(Stage::T0, 1800000001)) == Claim::Claimed, "renewed paid expiry creates cycle");
    expect(storage->locks == storage->unlocks && !storage->locked, "all claims release lock");
}

void persistentRestartAndPrivacy()
{
    QTemporaryDir directory;
    expect(directory.isValid(), "temporary ledger");
    const auto path = filePath(directory.filePath("ledger.json"));
    {
        SubscriptionNotificationLedger ledger({.filePath = path});
        expect(ledger.claim(key(Stage::T1)) == Claim::Claimed, "real local atomic claim");
    }
    SubscriptionNotificationLedger reopened({.filePath = path});
    expect(reopened.claim(key(Stage::T1)) == Claim::AlreadyClaimed && reopened.claim(key(Stage::T3)) == Claim::AlreadyClaimed,
        "restart retains highest-stage barrier");
    QFile file(directory.filePath("ledger.json"));
    expect(file.open(QIODevice::ReadOnly), "read own synthetic ledger");
    const auto bytes = file.readAll();
    expect(bytes.size() < 65536 && bytes.contains("highest_stage") && !bytes.contains("http") &&
        !bytes.contains("title") && !bytes.contains("body") && !bytes.contains("password"), "only bounded logical identifiers persisted");
}

void lockReadAndAtomicWriteFaultsDoNotClaim()
{
    auto storage = std::make_shared<Storage>();
    SubscriptionNotificationLedger ledger({.storage = storage});
    storage->lockResult = Claim::Busy;
    expect(ledger.claim(key()) == Claim::Busy && storage->reads == 0 && storage->writes == 0 && storage->unlocks == 0,
        "failed lock never reads/writes/unlocks foreign owner");
    storage->lockResult = Claim::Claimed;
    storage->readError = SubscriptionLedgerReadError::Failure;
    expect(ledger.claim(key()) == Claim::StorageFailure && storage->writes == 0 && !storage->locked, "read fault cannot claim");
    storage->readError = SubscriptionLedgerReadError::None;
    storage->throwRead = true;
    expect(ledger.claim(key()) == Claim::StorageFailure && !storage->locked, "read exception releases lock");
    storage->throwRead = false;
    storage->failStore = true;
    expect(ledger.claim(key()) == Claim::StorageFailure && !storage->exists && !storage->locked, "atomic failure does not commit key");
    storage->failStore = false;
    expect(ledger.claim(key()) == Claim::Claimed, "same claim can recover after actual durable success");
    const auto committed = storage->bytes;
    storage->throwStore = true;
    expect(ledger.claim(key(Stage::T1)) == Claim::StorageFailure && storage->bytes == committed && !storage->locked,
        "failed stage upgrade retains prior durable stage");
    storage->throwStore = false;
    expect(ledger.claim(key(Stage::T1)) == Claim::Claimed, "higher-stage recovery commits once");
}

void boundedStrictRecordsRejectMalformedData()
{
    auto storage = std::make_shared<Storage>();
    storage->exists = true;
    SubscriptionNotificationLedger ledger({.storage = storage});
    const std::vector<QByteArray> malformed{
        "", "not JSON", "{\"schema\":1,\"schema\":1,\"cycles\":[]}",
        "{\"schema\":true,\"cycles\":[]}", "{\"schema\":1.0,\"cycles\":[]}",
        "{\"schema\":1,\"cycles\":[],\"url\":\"https://example.com\"}",
        "{\"schema\":1,\"cycles\":[{\"account_scope\":\"\",\"audience\":\"bad\",\"paid_expiry\":1,\"highest_stage\":\"T0\"}]}",
        "{\"schema\":1,\"cycles\":[{\"account_scope\":\"\",\"audience\":\"aaaaaaaa-aaaa-0aaa-8aaa-aaaaaaaaaaaa\",\"paid_expiry\":1,\"highest_stage\":\"T0\"}]}",
        "{\"schema\":1,\"cycles\":[{\"account_scope\":\"\",\"audience\":\"aaaaaaaa-aaaa-4aaa-7aaa-aaaaaaaaaaaa\",\"paid_expiry\":1,\"highest_stage\":\"T0\"}]}",
        "{\"schema\":1,\"cycles\":[{\"account_scope\":\"\",\"audience\":\"aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa\",\"paid_expiry\":true,\"highest_stage\":\"T0\"}]}",
        "{\"schema\":1,\"cycles\":[{\"account_scope\":\"\",\"audience\":\"aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa\",\"paid_expiry\":18446744073709551615,\"highest_stage\":\"T0\"}]}",
        "{\"schema\":1,\"cycles\":[{\"account_scope\":\"\",\"audience\":\"aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa\",\"paid_expiry\":1,\"highest_stage\":\"unknown\"}]}",
        QByteArray(65537, 'x'),
    };
    for (const auto& bytes : malformed) {
        storage->bytes = bytes;
        const auto writes = storage->writes;
        expect(ledger.claim(key()) == Claim::InvalidRecord && storage->writes == writes && storage->bytes == bytes && !storage->locked,
            "invalid record never rewrites or forgets dedup");
    }
    storage->bytes = "{\"schema\":1,\"cycles\":[]}";
    auto invalidKey = key();
    invalidKey.accountScope = "../foreign";
    expect(ledger.claim(invalidKey) == Claim::InvalidRecord, "path-like account scope rejected");
    invalidKey = key();
    invalidKey.stage = static_cast<Stage>(999);
    expect(ledger.claim(invalidKey) == Claim::InvalidRecord, "invalid stage rejected");
}

void capacityFailsClosedWithoutEviction()
{
    auto storage = std::make_shared<Storage>();
    SubscriptionNotificationLedger ledger({.maximumCycles = 2, .storage = storage});
    expect(ledger.claim(key(Stage::T3, 1)) == Claim::Claimed && ledger.claim(key(Stage::T3, 2)) == Claim::Claimed, "fill bounded cycles");
    const auto bytes = storage->bytes;
    expect(ledger.claim(key(Stage::T3, 3)) == Claim::Full && storage->bytes == bytes, "full never evicts existing cycle");
    expect(ledger.claim(key(Stage::T3, 1)) == Claim::AlreadyClaimed && ledger.claim(key(Stage::T0, 1)) == Claim::Claimed,
        "existing cycle remains deduped and can advance at capacity");
    auto smallStorage = std::make_shared<Storage>();
    SubscriptionNotificationLedger tooSmall({.maximumBytes = 16, .storage = smallStorage});
    expect(tooSmall.claim(key()) == Claim::Full && smallStorage->writes == 0, "byte cap applies before commit");
}

void realLockAndConcurrentClaimsAreExclusive()
{
    QTemporaryDir directory;
    expect(directory.isValid(), "temporary lock test");
    const auto text = directory.filePath("ledger.json");
    const auto path = filePath(text);
    QLockFile held(text + ".lock");
    held.setStaleLockTime(0);
    expect(held.tryLock(0), "synthetic foreign lock held");
    SubscriptionNotificationLedger blocked({.filePath = path});
    expect(blocked.claim(key()) == Claim::Busy && !QFile::exists(text), "foreign lock is not bypassed");
    held.unlock();
    std::atomic<int> claims{0}, failures{0};
    std::vector<std::thread> threads;
    for (int index = 0; index < 8; ++index) {
        threads.emplace_back([&] {
            SubscriptionNotificationLedger ledger({.filePath = path, .lockTimeout = 50ms});
            const auto result = ledger.claim(key());
            if (result == Claim::Claimed) ++claims;
            else if (result != Claim::AlreadyClaimed && result != Claim::Busy) ++failures;
        });
    }
    for (auto& thread : threads) thread.join();
    expect(claims == 1 && failures == 0, "concurrent independent ledgers have one durable claim");
    SubscriptionNotificationLedger restart({.filePath = path});
    expect(restart.claim(key()) == Claim::AlreadyClaimed, "a later retry cannot duplicate winning claim");
}

void missingExplicitPathNeverUsesDefaultState()
{
    SubscriptionNotificationLedger missing({});
    expect(missing.claim(key()) == Claim::Unavailable, "no path/default backend gives no persisted authority");
    SubscriptionNotificationLedger relative({.filePath = "relative-ledger.json"});
    expect(relative.claim(key()) == Claim::Unavailable, "relative implicit path rejected without writes");
    QTemporaryDir directory;
    SubscriptionNotificationLedger inaccessible({.filePath = filePath(directory.filePath("missing/ledger.json"))});
    expect(inaccessible.claim(key()) == Claim::StorageFailure, "missing account parent does not trigger broad directory creation");
}

} // namespace

int main(int argc, char* argv[])
{
    QCoreApplication application(argc, argv);
    const std::vector<std::pair<const char*, std::function<void()>>> tests{
        {"highest stages and scope cycle identity", monotonicStagesAndCycleScopes},
        {"persistent restart and privacy", persistentRestartAndPrivacy},
        {"lock read and atomic write fault recovery", lockReadAndAtomicWriteFaultsDoNotClaim},
        {"strict bounded malformed ledger records", boundedStrictRecordsRejectMalformedData},
        {"capacity does not evict dedup", capacityFailsClosedWithoutEviction},
        {"real lock and concurrent claims", realLockAndConcurrentClaimsAreExclusive},
        {"no implicit state path", missingExplicitPathNeverUsesDefaultState},
    };
    std::size_t passed = 0;
    for (const auto& [name, test] : tests) {
        try { test(); ++passed; std::cout << "[PASS] " << name << '\n'; }
        catch (const std::exception& error) { std::cerr << "[FAIL] " << name << ": " << error.what() << '\n'; }
    }
    std::cout << passed << '/' << tests.size() << " tests passed\n";
    return passed == tests.size() ? 0 : 1;
}
