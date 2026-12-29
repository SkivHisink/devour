#include "failover/linux/LinuxPlatformRuntime.h"

#if defined(__linux__) && !defined(__ANDROID__)

#include <unistd.h>

#include <algorithm>
#include <filesystem>
#include <functional>
#include <iostream>
#include <stdexcept>
#include <string>
#include <thread>
#include <utility>
#include <vector>

namespace {

namespace linux_runtime = devour::failover::linux_runtime;
using devour::failover::FailoverControllerLeaseStatus;
using devour::failover::NetworkScopeResult;
using devour::failover::NetworkScopeStatus;

void expect(const bool condition, const std::string& message)
{
    if (!condition) {
        throw std::runtime_error(message);
    }
}

[[nodiscard]] bool isLowerHexDigest(const std::string& value)
{
    return value.size() == 64U &&
        std::ranges::all_of(value, [](const char item) {
            return (item >= '0' && item <= '9') ||
                (item >= 'a' && item <= 'f');
        });
}

class TemporaryDirectory final {
public:
    TemporaryDirectory()
        : path_(std::filesystem::temp_directory_path() /
              ("devour-linux-runtime-" +
               std::to_string(static_cast<unsigned long long>(getpid()))))
    {
        std::error_code error;
        std::filesystem::remove_all(path_, error);
    }

    ~TemporaryDirectory()
    {
        std::error_code error;
        std::filesystem::remove_all(path_, error);
    }

    [[nodiscard]] const std::filesystem::path& path() const noexcept
    {
        return path_;
    }

private:
    std::filesystem::path path_;
};

void leaseIsExclusiveAndReleased()
{
    TemporaryDirectory temporary;
    const auto root = temporary.path() / "lease";
    {
        linux_runtime::LinuxFailoverControllerLease first(root);
        expect(
            first.status() == FailoverControllerLeaseStatus::Acquired,
            "first Linux controller lease was not acquired");
        linux_runtime::LinuxFailoverControllerLease second(root);
        expect(
            second.status() == FailoverControllerLeaseStatus::Contended &&
                second.tryAcquire() ==
                    FailoverControllerLeaseStatus::Contended,
            "overlapping Linux controller lease was not contended");
    }
    linux_runtime::LinuxFailoverControllerLease afterRelease(root);
    expect(
        afterRelease.status() == FailoverControllerLeaseStatus::Acquired,
        "Linux controller lease was not released with its owner");
}

void networkScopeExposesOnlyADigest()
{
    auto runtime = std::make_shared<linux_runtime::LinuxNetworkRuntime>();
    linux_runtime::LinuxNetworkScopeProvider scope(runtime);
    linux_runtime::LinuxNetworkChangeMonitor monitor(runtime);

    const auto result = scope.currentScope();
    expect(runtime->healthy() && monitor.healthy(),
        "Linux proc route observation is not healthy");
    expect(
        result.status == NetworkScopeStatus::Unavailable ||
            (result.status == NetworkScopeStatus::Available &&
             isLowerHexDigest(result.scopeId)),
        "Linux network scope exposed raw identity or an invalid digest");
    if (result.status == NetworkScopeStatus::Unavailable) {
        expect(result.scopeId.empty(),
            "unavailable Linux network scope exposed identity");
    }
}

void unhealthyMonitorRecoversWithoutConsumingEvents()
{
    using namespace std::chrono_literals;
    int samples = 0;
    auto suspendTime = 0ms;
    auto runtime = std::make_shared<linux_runtime::LinuxNetworkRuntime>([&] { return suspendTime; }, [&] {
        if (++samples < 3) return NetworkScopeResult{.status = NetworkScopeStatus::Failure};
        return NetworkScopeResult{.status = NetworkScopeStatus::Available, .scopeId = std::string(64U, 'a')};
    });
    linux_runtime::LinuxNetworkChangeMonitor monitor(runtime);
    expect(!monitor.healthy() && samples == 1, "initial failure was treated as healthy or read again immediately");
    suspendTime += 1h;
    std::this_thread::sleep_for(1050ms);
    expect(!monitor.healthy() && !monitor.healthy() && samples == 2, "failing route resample was not bounded");
    std::this_thread::sleep_for(1050ms);
    expect(monitor.healthy() && samples == 3, "health polling did not recover the initially failed route monitor");
    const auto events = monitor.consumeEvents();
    expect(events.networkChanged && events.resumed, "health resample consumed a pending network or resume event");
}

void sessionTimeUsesStableBootAnchor()
{
    linux_runtime::LinuxFailoverSessionTimeSource source;
    const auto first = source.sample();
    const auto second = source.sample();
    expect(first.has_value() && second.has_value(),
        "Linux boot session clock is unavailable");
    expect(
        isLowerHexDigest(first->sessionAnchorId) &&
            first->sessionAnchorId == second->sessionAnchorId &&
            second->monotonicMilliseconds >=
                first->monotonicMilliseconds,
        "Linux boot session clock is unstable or non-monotonic");
}

void sameScopeResumeIsReportedOnce()
{
    using namespace std::chrono_literals;
    auto suspendTime = 0ms;
    linux_runtime::LinuxNetworkRuntime runtime([&] { return suspendTime; });
    expect(!runtime.consumeEvents().resumed, "initial route sampling reported a wake");
    suspendTime += 1ms;
    expect(!runtime.consumeEvents().resumed, "small clock sampling skew reported a wake");
    suspendTime += 1h;
    (void)runtime.currentScope();
    expect(runtime.consumeEvents().resumed, "suspend without topology change did not report a wake");
    expect(!runtime.consumeEvents().resumed, "unchanged suspend time reported a second wake");
}

} // namespace

int main()
{
    const std::vector<
        std::pair<std::string, std::function<void()>>>
        tests{
            {"exclusive controller lease", leaseIsExclusiveAndReleased},
            {"hashed network scope", networkScopeExposesOnlyADigest},
            {"failed route monitor resamples", unhealthyMonitorRecoversWithoutConsumingEvents},
            {"stable boot session time", sessionTimeUsesStableBootAnchor},
            {"same scope suspend produces one resume", sameScopeResumeIsReportedOnce},
        };
    std::size_t passed = 0U;
    for (const auto& [name, test] : tests) {
        try {
            test();
            ++passed;
            std::cout << "[PASS] " << name << '\n';
        } catch (const std::exception& error) {
            std::cerr << "[FAIL] " << name << ": "
                      << error.what() << '\n';
        }
    }
    std::cout << passed << '/' << tests.size() << " tests passed\n";
    return passed == tests.size() ? 0 : 1;
}

#else

int main()
{
    return 0;
}

#endif
