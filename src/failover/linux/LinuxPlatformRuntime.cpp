#include "failover/linux/LinuxPlatformRuntime.h"

#if defined(__linux__) && !defined(__ANDROID__)

#include "profile/OpenSslCrypto.h"
#include "profile/StorageSupport.h"

#include <fcntl.h>
#include <linux/magic.h>
#include <net/if.h>
#include <net/route.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <sys/statfs.h>
#include <time.h>
#include <unistd.h>

#include <algorithm>
#include <array>
#include <cerrno>
#include <charconv>
#include <compare>
#include <cstdint>
#include <cstring>
#include <limits>
#include <mutex>
#include <ranges>
#include <sstream>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace devour::failover::linux_runtime {
namespace {

constexpr char LeaseFileName[] = "controller.lock";
constexpr std::string_view ScopeDomain =
    "Devour.LinuxUnderlayNetworkScope.v1";
constexpr std::string_view SessionDomain =
    "Devour.LinuxBootSession.v1";
constexpr std::size_t MaximumProcRouteBytes = 256U * 1024U;

std::optional<std::chrono::milliseconds> elapsedSuspendTime() noexcept
{
    using namespace std::chrono;
    timespec before{}, boot{}, after{};
    if (clock_gettime(CLOCK_MONOTONIC, &before) != 0 ||
        clock_gettime(CLOCK_BOOTTIME, &boot) != 0 ||
        clock_gettime(CLOCK_MONOTONIC, &after) != 0) return std::nullopt;
    const auto asDuration = [](const timespec& value) {
        return seconds(value.tv_sec) + nanoseconds(value.tv_nsec);
    };
    // Reject scheduling delays between reads. Monotonic time excludes
    // suspend, so an actual sleep still produces a valid observation.
    if (asDuration(after) - asDuration(before) > milliseconds(50)) return std::nullopt;
    return duration_cast<milliseconds>(asDuration(boot) - asDuration(after));
}

struct DefaultRoute {
    std::uint8_t family{0U};
    std::string interfaceName;
    std::string gatewayHex;
    std::uint64_t metric{0U};

    [[nodiscard]] auto operator<=>(const DefaultRoute&) const = default;
};

constexpr auto UnhealthyRouteRetryInterval = std::chrono::seconds(1);

[[nodiscard]] std::string hexDigest(
    const std::array<std::uint8_t, 32U>& digest)
{
    constexpr std::array<char, 16U> Hex{
        '0', '1', '2', '3', '4', '5', '6', '7',
        '8', '9', 'a', 'b', 'c', 'd', 'e', 'f',
    };
    std::string result;
    result.reserve(digest.size() * 2U);
    for (const std::uint8_t byte : digest) {
        result.push_back(Hex[(byte >> 4U) & 0x0fU]);
        result.push_back(Hex[byte & 0x0fU]);
    }
    return result;
}

[[nodiscard]] std::string sha256Hex(const std::string_view value)
{
    const auto digest = profile::sha256(value);
    return digest.has_value() ? hexDigest(*digest) : std::string{};
}

[[nodiscard]] bool validLeaseDirectory(const struct stat& value) noexcept
{
    return S_ISDIR(value.st_mode) && value.st_uid == geteuid() &&
        (value.st_mode & 0022U) == 0U;
}

[[nodiscard]] std::optional<std::string> readProcFile(
    const char* path) noexcept
{
    const int descriptor = open(path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    if (descriptor < 0) {
        return std::nullopt;
    }
    struct statfs filesystemStatus {};
    if (fstatfs(descriptor, &filesystemStatus) != 0 ||
        filesystemStatus.f_type != PROC_SUPER_MAGIC) {
        static_cast<void>(close(descriptor));
        return std::nullopt;
    }
    std::string result;
    std::array<char, 4096U> buffer{};
    while (result.size() <= MaximumProcRouteBytes) {
        const ssize_t count = read(
            descriptor, buffer.data(), buffer.size());
        if (count == 0) {
            static_cast<void>(close(descriptor));
            return result;
        }
        if (count < 0) {
            if (errno == EINTR) {
                continue;
            }
            static_cast<void>(close(descriptor));
            return std::nullopt;
        }
        result.append(buffer.data(), static_cast<std::size_t>(count));
    }
    static_cast<void>(close(descriptor));
    return std::nullopt;
}

[[nodiscard]] bool isHex(
    const std::string_view value,
    const std::size_t exactSize) noexcept
{
    return value.size() == exactSize &&
        std::ranges::all_of(value, [](const char item) {
            return (item >= '0' && item <= '9') ||
                (item >= 'a' && item <= 'f') ||
                (item >= 'A' && item <= 'F');
        });
}

[[nodiscard]] bool isOwnedTunnelInterface(
    const std::string_view value) noexcept
{
    return value.starts_with("rbwg") || value == "rbaw0" ||
        value == "rbxr0" || value == "rbov0" ||
        value == "DevourHy2";
}

[[nodiscard]] bool validUnderlayInterface(
    const std::string_view value) noexcept
{
    if (value.empty() || value.size() >= IFNAMSIZ ||
        isOwnedTunnelInterface(value) ||
        !std::ranges::all_of(value, [](const char item) {
            const auto byte = static_cast<unsigned char>(item);
            return (byte >= 'A' && byte <= 'Z') ||
                (byte >= 'a' && byte <= 'z') ||
                (byte >= '0' && byte <= '9') ||
                item == '_' || item == '-' || item == '.';
        })) {
        return false;
    }
    const std::string name(value);
    return if_nametoindex(name.c_str()) != 0U;
}

[[nodiscard]] std::optional<std::uint64_t> parseUnsigned(
    const std::string_view value,
    const int base = 10) noexcept
{
    std::uint64_t parsed = 0U;
    const auto result = std::from_chars(
        value.data(), value.data() + value.size(), parsed, base);
    return result.ec == std::errc{} &&
            result.ptr == value.data() + value.size()
        ? std::optional<std::uint64_t>{parsed}
        : std::nullopt;
}

void appendIpv4Routes(
    const std::string& contents,
    std::vector<DefaultRoute>& routes)
{
    std::istringstream input(contents);
    std::string line;
    bool header = true;
    while (std::getline(input, line)) {
        if (header) {
            header = false;
            continue;
        }
        std::istringstream row(line);
        std::string interfaceName;
        std::string destination;
        std::string gateway;
        std::string flags;
        std::string refCount;
        std::string use;
        std::string metric;
        if (!(row >> interfaceName >> destination >> gateway >> flags >>
              refCount >> use >> metric)) {
            continue;
        }
        const auto parsedFlags = parseUnsigned(flags, 16);
        const auto parsedMetric = parseUnsigned(metric);
        if (destination != "00000000" || !isHex(gateway, 8U) ||
            !parsedFlags.has_value() || ((*parsedFlags & 0x1U) == 0U) ||
            !parsedMetric.has_value() ||
            !validUnderlayInterface(interfaceName)) {
            continue;
        }
        routes.push_back({
            .family = 4U,
            .interfaceName = std::move(interfaceName),
            .gatewayHex = std::move(gateway),
            .metric = *parsedMetric,
        });
    }
}

void appendIpv6Routes(
    const std::string& contents,
    std::vector<DefaultRoute>& routes)
{
    std::istringstream input(contents);
    std::string line;
    while (std::getline(input, line)) {
        std::istringstream row(line);
        std::array<std::string, 10U> fields;
        bool complete = true;
        for (std::string& field : fields) {
            if (!(row >> field)) {
                complete = false;
                break;
            }
        }
        const auto metric = complete
            ? parseUnsigned(fields[5], 16)
            : std::nullopt;
        const auto flags = complete
            ? parseUnsigned(fields[8], 16)
            : std::nullopt;
        if (!complete || fields[0] != std::string(32U, '0') ||
            fields[1] != "00" || !isHex(fields[4], 32U) ||
            !metric.has_value() || !flags.has_value() ||
            ((*flags & RTF_UP) == 0U) ||
            !validUnderlayInterface(fields[9])) {
            continue;
        }
        routes.push_back({
            .family = 6U,
            .interfaceName = std::move(fields[9]),
            .gatewayHex = std::move(fields[4]),
            .metric = *metric,
        });
    }
}

[[nodiscard]] NetworkScopeResult observeRoutes() noexcept
{
    try {
        const auto ipv4 = readProcFile("/proc/net/route");
        const auto ipv6 = readProcFile("/proc/net/ipv6_route");
        if (!ipv4.has_value() || !ipv6.has_value()) {
            return {};
        }
        std::vector<DefaultRoute> routes;
        appendIpv4Routes(*ipv4, routes);
        appendIpv6Routes(*ipv6, routes);
        if (routes.empty()) {
            return {
                .status = NetworkScopeStatus::Unavailable,
                .scopeId = {},
            };
        }
        std::ranges::sort(routes);
        routes.erase(std::unique(routes.begin(), routes.end()), routes.end());
        if (routes.size() > MaximumObservedNetworks) {
            return {};
        }
        std::string canonical(ScopeDomain);
        canonical.push_back('\0');
        for (const DefaultRoute& route : routes) {
            canonical.append(std::to_string(route.family));
            canonical.push_back('|');
            canonical.append(route.interfaceName);
            canonical.push_back('|');
            canonical.append(route.gatewayHex);
            canonical.push_back('|');
            canonical.append(std::to_string(route.metric));
            canonical.push_back('\n');
        }
        std::string digest = sha256Hex(canonical);
        return digest.size() == NetworkScopeIdSize
            ? NetworkScopeResult{
                  .status = NetworkScopeStatus::Available,
                  .scopeId = std::move(digest),
              }
            : NetworkScopeResult{};
    } catch (...) {
        return {};
    }
}

[[nodiscard]] std::optional<std::string> bootId() noexcept
{
    const auto value = readProcFile("/proc/sys/kernel/random/boot_id");
    if (!value.has_value()) {
        return std::nullopt;
    }
    std::string normalized = *value;
    while (!normalized.empty() &&
           (normalized.back() == '\n' || normalized.back() == '\r')) {
        normalized.pop_back();
    }
    if (normalized.size() != 36U || normalized[8] != '-' ||
        normalized[13] != '-' || normalized[18] != '-' ||
        normalized[23] != '-') {
        return std::nullopt;
    }
    for (std::size_t index = 0U; index < normalized.size(); ++index) {
        if (normalized[index] == '-') {
            continue;
        }
        if (!isHex(std::string_view(normalized).substr(index, 1U), 1U)) {
            return std::nullopt;
        }
    }
    return normalized;
}

} // namespace

LinuxFailoverControllerLease::LinuxFailoverControllerLease(
    std::filesystem::path rootDirectory)
    : rootDirectory_(std::move(rootDirectory))
{
    if (rootDirectory_.empty() || !rootDirectory_.is_absolute()) {
        throw std::invalid_argument("invalid Linux lease root");
    }
    if (profile::storage::ensurePrivateDirectory(rootDirectory_) !=
        profile::storage::PrivateDirectoryError::None) {
        throw std::runtime_error("unsafe Linux lease root");
    }
    static_cast<void>(tryAcquire());
}

LinuxFailoverControllerLease::~LinuxFailoverControllerLease()
{
    if (descriptor_ >= 0) {
        static_cast<void>(flock(descriptor_, LOCK_UN));
        static_cast<void>(close(descriptor_));
    }
}

FailoverControllerLeaseStatus
LinuxFailoverControllerLease::tryAcquire() noexcept
{
    if (descriptor_ >= 0 &&
        status_ == FailoverControllerLeaseStatus::Acquired) {
        return status_;
    }
    const int directory = open(
        rootDirectory_.c_str(),
        O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
    if (directory < 0) {
        status_ = FailoverControllerLeaseStatus::Failure;
        return status_;
    }
    struct stat directoryStatus {};
    if (fstat(directory, &directoryStatus) != 0 ||
        !validLeaseDirectory(directoryStatus)) {
        static_cast<void>(close(directory));
        status_ = FailoverControllerLeaseStatus::Failure;
        return status_;
    }
    const int candidate = openat(
        directory, LeaseFileName,
        O_RDWR | O_CREAT | O_CLOEXEC | O_NOFOLLOW, 0600);
    static_cast<void>(close(directory));
    struct stat fileStatus {};
    if (candidate < 0 || fchmod(candidate, 0600) != 0 ||
        fstat(candidate, &fileStatus) != 0 ||
        !S_ISREG(fileStatus.st_mode) ||
        fileStatus.st_uid != geteuid() || fileStatus.st_nlink != 1 ||
        (fileStatus.st_mode & 0777U) != 0600U) {
        if (candidate >= 0) {
            static_cast<void>(close(candidate));
        }
        status_ = FailoverControllerLeaseStatus::Failure;
        return status_;
    }
    if (flock(candidate, LOCK_EX | LOCK_NB) != 0) {
        const int error = errno;
        static_cast<void>(close(candidate));
        status_ = error == EWOULDBLOCK || error == EAGAIN
            ? FailoverControllerLeaseStatus::Contended
            : FailoverControllerLeaseStatus::Failure;
        return status_;
    }
    descriptor_ = candidate;
    status_ = FailoverControllerLeaseStatus::Acquired;
    return status_;
}

FailoverControllerLeaseStatus
LinuxFailoverControllerLease::status() const noexcept
{
    return status_;
}

class LinuxNetworkRuntime::Impl final {
public:
    Impl(SuspendTimeSource suspendTime, RouteScopeSource routeScope)
        : suspendTime_(std::move(suspendTime)), routeScope_(std::move(routeScope))
    {
        const auto initial = routeScope_();
        healthy_ = initial.status != NetworkScopeStatus::Failure;
        observed_ = healthy_;
        available_ = initial.status == NetworkScopeStatus::Available;
        scopeId_ = initial.scopeId;
        if (!healthy_) nextUnhealthyProbe_ = std::chrono::steady_clock::now() + UnhealthyRouteRetryInterval;
        observeSuspendTime();
    }

    [[nodiscard]] bool healthy() noexcept
    {
        std::scoped_lock lock(mutex_);
        // The controller checks this before reading scope or consuming events.
        if (!healthy_ && std::chrono::steady_clock::now() >= nextUnhealthyProbe_) observeLocked();
        return healthy_;
    }

    [[nodiscard]] NetworkScopeResult currentScope() noexcept
    {
        std::scoped_lock lock(mutex_);
        observeLocked();
        if (!healthy_) {
            return {
                .status = NetworkScopeStatus::Failure,
                .scopeId = {},
            };
        }
        return available_
            ? NetworkScopeResult{
                  .status = NetworkScopeStatus::Available,
                  .scopeId = scopeId_,
              }
            : NetworkScopeResult{
                  .status = NetworkScopeStatus::Unavailable,
                  .scopeId = {},
              };
    }

    [[nodiscard]] NetworkChangeEvents consumeEvents() noexcept
    {
        std::scoped_lock lock(mutex_);
        observeLocked();
        const NetworkChangeEvents result = pending_;
        pending_ = {};
        return result;
    }

private:
    void observeSuspendTime() noexcept
    {
        try {
            const auto sample = suspendTime_();
            if (!sample) return;
            if (lastSuspendTime_ && *sample - *lastSuspendTime_ >= std::chrono::milliseconds(100))
                pending_.resumed = true;
            if (!lastSuspendTime_ || *sample > *lastSuspendTime_) lastSuspendTime_ = sample;
        } catch (...) { }
    }

    void observeLocked() noexcept
    {
        observeSuspendTime();
        const auto next = routeScope_();
        if (next.status == NetworkScopeStatus::Failure) {
            pending_.networkChanged = pending_.networkChanged || observed_;
            pending_.suspended = pending_.suspended || available_;
            nextUnhealthyProbe_ = std::chrono::steady_clock::now() + UnhealthyRouteRetryInterval;
            healthy_ = false;
            available_ = false;
            scopeId_.clear();
            observed_ = true;
            return;
        }
        const bool nextAvailable =
            next.status == NetworkScopeStatus::Available;
        if (!observed_ || nextAvailable != available_ ||
            next.scopeId != scopeId_) {
            pending_.networkChanged = true;
            pending_.suspended = pending_.suspended ||
                (observed_ && available_ && !nextAvailable);
            pending_.resumed = pending_.resumed ||
                (observed_ && !available_ && nextAvailable);
        }
        observed_ = true;
        healthy_ = true;
        available_ = nextAvailable;
        scopeId_ = next.scopeId;
    }

    mutable std::mutex mutex_;
    bool healthy_{false};
    bool observed_{false};
    bool available_{false};
    std::string scopeId_;
    NetworkChangeEvents pending_;
    const SuspendTimeSource suspendTime_;
    const RouteScopeSource routeScope_;
    std::optional<std::chrono::milliseconds> lastSuspendTime_;
    std::chrono::steady_clock::time_point nextUnhealthyProbe_{};
};

LinuxNetworkRuntime::LinuxNetworkRuntime(SuspendTimeSource suspendTime, RouteScopeSource routeScope)
    : impl_(std::make_shared<Impl>(suspendTime ? std::move(suspendTime) : elapsedSuspendTime,
          routeScope ? std::move(routeScope) : observeRoutes))
{
}

LinuxNetworkRuntime::~LinuxNetworkRuntime() = default;

bool LinuxNetworkRuntime::healthy() const noexcept
{
    return impl_ && impl_->healthy();
}

NetworkScopeResult LinuxNetworkRuntime::currentScope() noexcept
{
    return impl_ ? impl_->currentScope() : NetworkScopeResult{};
}

NetworkChangeEvents LinuxNetworkRuntime::consumeEvents() noexcept
{
    return impl_ ? impl_->consumeEvents() : NetworkChangeEvents{};
}

LinuxNetworkScopeProvider::LinuxNetworkScopeProvider(
    std::shared_ptr<LinuxNetworkRuntime> runtime)
    : runtime_(std::move(runtime))
{
    if (!runtime_) {
        throw std::invalid_argument("Linux network runtime is required");
    }
}

NetworkScopeResult LinuxNetworkScopeProvider::currentScope()
{
    return runtime_->currentScope();
}

LinuxNetworkChangeMonitor::LinuxNetworkChangeMonitor(
    std::shared_ptr<LinuxNetworkRuntime> runtime)
    : runtime_(std::move(runtime))
{
    if (!runtime_) {
        throw std::invalid_argument("Linux network runtime is required");
    }
}

bool LinuxNetworkChangeMonitor::healthy() const noexcept
{
    return runtime_->healthy();
}

NetworkChangeEvents LinuxNetworkChangeMonitor::consumeEvents() noexcept
{
    return runtime_->consumeEvents();
}

LinuxFailoverSessionTimeSource::LinuxFailoverSessionTimeSource() noexcept
{
    try {
        const auto identifier = bootId();
        if (!identifier.has_value()) {
            return;
        }
        sessionAnchorId_ = sha256Hex(
            std::string(SessionDomain) + ":" + *identifier + ":" +
            std::to_string(geteuid()));
    } catch (...) {
        sessionAnchorId_.clear();
    }
}

std::optional<FailoverSessionTimePoint>
LinuxFailoverSessionTimeSource::sample() const noexcept
{
    if (sessionAnchorId_.size() != FailoverSessionAnchorIdSize) {
        return std::nullopt;
    }
    struct timespec value {};
    if (clock_gettime(CLOCK_BOOTTIME, &value) != 0 ||
        value.tv_sec < 0 || value.tv_nsec < 0 ||
        value.tv_nsec >= 1000000000L) {
        return std::nullopt;
    }
    const auto seconds = static_cast<std::uint64_t>(value.tv_sec);
    const auto nanos = static_cast<std::uint64_t>(value.tv_nsec);
    if (seconds >
        ((std::numeric_limits<std::uint64_t>::max)() -
         (nanos / 1000000U)) /
            1000U) {
        return std::nullopt;
    }
    return FailoverSessionTimePoint{
        .sessionAnchorId = sessionAnchorId_,
        .monotonicMilliseconds =
            seconds * 1000U + nanos / 1000000U,
    };
}

} // namespace devour::failover::linux_runtime

#endif
