#include "failover/apple/ApplePlatformRuntime.h"

#if defined(__APPLE__)

#include "profile/StorageSupport.h"

#import <Network/Network.h>

#include <dispatch/dispatch.h>
#include <fcntl.h>
#include <mach/mach_time.h>
#include <openssl/evp.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <sys/sysctl.h>
#include <unistd.h>

#include <array>
#include <cerrno>
#include <chrono>
#include <cstdint>
#include <cstring>
#include <limits>
#include <mutex>
#include <ranges>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>

namespace devour::failover::apple_runtime {
namespace {

constexpr char LeaseFileName[] = "controller.lock";
constexpr std::string_view ScopeDomain =
    "Devour.AppleUnderlayNetworkScope.v1";
constexpr std::string_view SessionDomain =
    "Devour.AppleBootSession.v1";
const void* AppleNetworkQueueKey = &AppleNetworkQueueKey;

[[nodiscard]] std::string sha256Hex(const std::string_view value) noexcept
{
    try {
        std::array<std::uint8_t, 32U> digest{};
        unsigned int digestSize = 0U;
        EVP_MD_CTX* raw = EVP_MD_CTX_new();
        if (raw == nullptr) {
            return {};
        }
        const std::unique_ptr<EVP_MD_CTX, decltype(&EVP_MD_CTX_free)>
            context(raw, &EVP_MD_CTX_free);
        if (EVP_DigestInit_ex(context.get(), EVP_sha256(), nullptr) != 1 ||
            EVP_DigestUpdate(context.get(), value.data(), value.size()) != 1 ||
            EVP_DigestFinal_ex(
                context.get(), digest.data(), &digestSize) != 1 ||
            digestSize != digest.size()) {
            return {};
        }
        constexpr std::array<char, 16U> Hex{
            '0', '1', '2', '3', '4', '5', '6', '7',
            '8', '9', 'a', 'b', 'c', 'd', 'e', 'f',
        };
        std::string encoded;
        encoded.reserve(digest.size() * 2U);
        for (const std::uint8_t byte : digest) {
            encoded.push_back(Hex[(byte >> 4U) & 0x0fU]);
            encoded.push_back(Hex[byte & 0x0fU]);
        }
        return encoded;
    } catch (...) {
        return {};
    }
}

[[nodiscard]] bool validLeaseDirectory(const struct stat& value) noexcept
{
    return S_ISDIR(value.st_mode) && value.st_uid == geteuid() &&
        (value.st_mode & 0022U) == 0U;
}

[[nodiscard]] std::string pathFingerprint(nw_path_t path)
{
    const bool satisfied =
        nw_path_get_status(path) == nw_path_status_satisfied;
    std::string value(ScopeDomain);
    const auto append = [&value](const bool item) {
        value.push_back(item ? '1' : '0');
    };
    append(satisfied);
    append(nw_path_uses_interface_type(path, nw_interface_type_wifi));
    append(nw_path_uses_interface_type(path, nw_interface_type_cellular));
    append(nw_path_uses_interface_type(path, nw_interface_type_wired));
    append(nw_path_uses_interface_type(path, nw_interface_type_loopback));
    append(nw_path_uses_interface_type(path, nw_interface_type_other));
    append(nw_path_has_ipv4(path));
    append(nw_path_has_ipv6(path));
    append(nw_path_has_dns(path));
    append(nw_path_is_expensive(path));
    append(nw_path_is_constrained(path));
    return value;
}

} // namespace

AppleFailoverControllerLease::AppleFailoverControllerLease(
    std::filesystem::path rootDirectory)
    : rootDirectory_(std::move(rootDirectory))
{
    if (rootDirectory_.empty() || !rootDirectory_.is_absolute()) {
        throw std::invalid_argument("invalid Apple lease root");
    }
    if (profile::storage::ensurePrivateDirectory(rootDirectory_) !=
        profile::storage::PrivateDirectoryError::None) {
        throw std::runtime_error("unsafe Apple lease root");
    }
    static_cast<void>(tryAcquire());
}

AppleFailoverControllerLease::~AppleFailoverControllerLease()
{
    if (descriptor_ >= 0) {
        static_cast<void>(flock(descriptor_, LOCK_UN));
        static_cast<void>(close(descriptor_));
        descriptor_ = -1;
    }
}

FailoverControllerLeaseStatus
AppleFailoverControllerLease::tryAcquire() noexcept
{
    if (descriptor_ >= 0 &&
        status_ == FailoverControllerLeaseStatus::Acquired) {
        return status_;
    }
    const int directory = open(
        rootDirectory_.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC |
            O_NOFOLLOW);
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
    struct stat lockStatus {};
    if (candidate < 0 || fchmod(candidate, 0600) != 0 ||
        fstat(candidate, &lockStatus) != 0 ||
        !S_ISREG(lockStatus.st_mode) ||
        lockStatus.st_uid != geteuid() || lockStatus.st_nlink != 1 ||
        (lockStatus.st_mode & 0777U) != 0600U) {
        if (candidate >= 0) {
            static_cast<void>(close(candidate));
        }
        status_ = FailoverControllerLeaseStatus::Failure;
        return status_;
    }
    if (flock(candidate, LOCK_EX | LOCK_NB) != 0) {
        const int lockError = errno;
        static_cast<void>(close(candidate));
        status_ = lockError == EWOULDBLOCK || lockError == EAGAIN
            ? FailoverControllerLeaseStatus::Contended
            : FailoverControllerLeaseStatus::Failure;
        return status_;
    }
    descriptor_ = candidate;
    status_ = FailoverControllerLeaseStatus::Acquired;
    return status_;
}

FailoverControllerLeaseStatus
AppleFailoverControllerLease::status() const noexcept
{
    return status_;
}

class AppleNetworkRuntime::Impl final {
public:
    Impl()
    {
        monitor_ = nw_path_monitor_create();
        queue_ = dispatch_queue_create(
            "app.devour.client.apple-network-runtime",
            DISPATCH_QUEUE_SERIAL);
        if (monitor_ == nullptr || queue_ == nullptr) {
            throw std::runtime_error("Apple network monitor unavailable");
        }
        dispatch_queue_set_specific(
            queue_, AppleNetworkQueueKey,
            const_cast<void*>(AppleNetworkQueueKey), nullptr);
        nw_path_monitor_set_update_handler(monitor_, ^(nw_path_t path) {
            std::scoped_lock lock(mutex_);
            const bool available =
                nw_path_get_status(path) == nw_path_status_satisfied;
            const std::string fingerprint = pathFingerprint(path);
            const std::string digest = available
                ? sha256Hex(fingerprint)
                : std::string{};
            if (!observed_ || digest != scopeId_ ||
                available != available_) {
                pending_.networkChanged = true;
                pending_.suspended = pending_.suspended ||
                    (observed_ && available_ && !available);
                pending_.resumed = pending_.resumed ||
                    (observed_ && !available_ && available);
            }
            observed_ = true;
            available_ = available;
            scopeId_ = std::move(digest);
        });
        nw_path_monitor_set_queue(monitor_, queue_);
        nw_path_monitor_start(monitor_);
        healthy_ = true;
    }

    ~Impl()
    {
        {
            std::scoped_lock lock(mutex_);
            healthy_ = false;
        }
        if (monitor_ != nullptr) {
            nw_path_monitor_cancel(monitor_);
        }
        if (queue_ != nullptr &&
            dispatch_get_specific(AppleNetworkQueueKey) == nullptr) {
            dispatch_sync(queue_, ^{});
        }
    }

    [[nodiscard]] bool healthy() const noexcept
    {
        std::scoped_lock lock(mutex_);
        return healthy_;
    }

    [[nodiscard]] NetworkScopeResult currentScope() noexcept
    {
        std::scoped_lock lock(mutex_);
        if (!healthy_) {
            return {.status = NetworkScopeStatus::Failure};
        }
        if (!observed_ || !available_) {
            return {.status = NetworkScopeStatus::Unavailable};
        }
        if (!isValidNetworkScopeId(scopeId_)) {
            return {.status = NetworkScopeStatus::Failure};
        }
        return {
            .status = NetworkScopeStatus::Available,
            .scopeId = scopeId_,
        };
    }

    [[nodiscard]] NetworkChangeEvents consumeEvents() noexcept
    {
        std::scoped_lock lock(mutex_);
        const NetworkChangeEvents result = pending_;
        pending_ = {};
        return result;
    }

private:
    mutable std::mutex mutex_;
    nw_path_monitor_t monitor_{nullptr};
    dispatch_queue_t queue_{nullptr};
    bool healthy_{false};
    bool observed_{false};
    bool available_{false};
    std::string scopeId_;
    NetworkChangeEvents pending_;
};

AppleNetworkRuntime::AppleNetworkRuntime()
    : impl_(std::make_shared<Impl>())
{
}

AppleNetworkRuntime::~AppleNetworkRuntime() = default;

bool AppleNetworkRuntime::healthy() const noexcept
{
    return impl_ && impl_->healthy();
}

NetworkScopeResult AppleNetworkRuntime::currentScope() noexcept
{
    return impl_ ? impl_->currentScope() : NetworkScopeResult{};
}

NetworkChangeEvents AppleNetworkRuntime::consumeEvents() noexcept
{
    return impl_ ? impl_->consumeEvents() : NetworkChangeEvents{};
}

AppleNetworkScopeProvider::AppleNetworkScopeProvider(
    std::shared_ptr<AppleNetworkRuntime> runtime)
    : runtime_(std::move(runtime))
{
    if (!runtime_) {
        throw std::invalid_argument("Apple network runtime is required");
    }
}

NetworkScopeResult AppleNetworkScopeProvider::currentScope()
{
    return runtime_->currentScope();
}

AppleNetworkChangeMonitor::AppleNetworkChangeMonitor(
    std::shared_ptr<AppleNetworkRuntime> runtime)
    : runtime_(std::move(runtime))
{
    if (!runtime_) {
        throw std::invalid_argument("Apple network runtime is required");
    }
}

bool AppleNetworkChangeMonitor::healthy() const noexcept
{
    return runtime_->healthy();
}

NetworkChangeEvents AppleNetworkChangeMonitor::consumeEvents() noexcept
{
    return runtime_->consumeEvents();
}

AppleFailoverSessionTimeSource::AppleFailoverSessionTimeSource() noexcept
{
    struct timeval bootTime {};
    std::size_t size = sizeof(bootTime);
    if (sysctlbyname("kern.boottime", &bootTime, &size, nullptr, 0) != 0 ||
        size != sizeof(bootTime) || bootTime.tv_sec <= 0) {
        return;
    }
    const std::string material = std::string(SessionDomain) + ":" +
        std::to_string(bootTime.tv_sec) + ":" +
        std::to_string(bootTime.tv_usec) + ":" +
        std::to_string(geteuid());
    sessionAnchorId_ = sha256Hex(material);
}

std::optional<FailoverSessionTimePoint>
AppleFailoverSessionTimeSource::sample() const noexcept
{
    if (sessionAnchorId_.size() != FailoverSessionAnchorIdSize) {
        return std::nullopt;
    }
    mach_timebase_info_data_t timebase{};
    if (mach_timebase_info(&timebase) != KERN_SUCCESS ||
        timebase.denom == 0U) {
        return std::nullopt;
    }
    const std::uint64_t ticks = mach_continuous_time();
    const long double nanos = static_cast<long double>(ticks) *
        static_cast<long double>(timebase.numer) /
        static_cast<long double>(timebase.denom);
    if (nanos < 0.0L ||
        nanos / 1000000.0L >
            static_cast<long double>((std::numeric_limits<std::uint64_t>::max)())) {
        return std::nullopt;
    }
    return FailoverSessionTimePoint{
        .sessionAnchorId = sessionAnchorId_,
        .monotonicMilliseconds =
            static_cast<std::uint64_t>(nanos / 1000000.0L),
    };
}

} // namespace devour::failover::apple_runtime

#endif
