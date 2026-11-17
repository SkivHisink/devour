#include "failover/windows/WindowsFailoverControllerLease.h"

#ifdef _WIN32

#include "agent/windows/WindowsPrivateReceipt.h"

#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>

#include <filesystem>
#include <stdexcept>
#include <system_error>
#include <utility>

namespace devour::failover {
namespace {

constexpr wchar_t LeaseFilename[] =
    L".failover-controller.lease";

class UniqueHandle final {
public:
    UniqueHandle() noexcept = default;

    explicit UniqueHandle(const HANDLE handle) noexcept
        : handle_(handle)
    {
    }

    UniqueHandle(const UniqueHandle&) = delete;
    UniqueHandle& operator=(const UniqueHandle&) = delete;

    UniqueHandle(UniqueHandle&& other) noexcept
        : handle_(std::exchange(
              other.handle_, INVALID_HANDLE_VALUE))
    {
    }

    UniqueHandle& operator=(UniqueHandle&& other) noexcept
    {
        if (this != &other) {
            reset();
            handle_ = std::exchange(
                other.handle_, INVALID_HANDLE_VALUE);
        }
        return *this;
    }

    ~UniqueHandle()
    {
        reset();
    }

    void reset(
        const HANDLE replacement =
            INVALID_HANDLE_VALUE) noexcept
    {
        if (handle_ != INVALID_HANDLE_VALUE) {
            CloseHandle(handle_);
        }
        handle_ = replacement;
    }

    [[nodiscard]] HANDLE get() const noexcept
    {
        return handle_;
    }

    [[nodiscard]] bool valid() const noexcept
    {
        return handle_ != INVALID_HANDLE_VALUE;
    }

private:
    HANDLE handle_{INVALID_HANDLE_VALUE};
};

[[nodiscard]] bool isSafeDirectory(
    const std::filesystem::path& path) noexcept
{
    const DWORD attributes =
        GetFileAttributesW(path.c_str());
    if (attributes == INVALID_FILE_ATTRIBUTES ||
        (attributes & FILE_ATTRIBUTE_DIRECTORY) == 0U ||
        (attributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0U) {
        return false;
    }

    std::wstring volumeRoot(32'768U, L'\0');
    if (!GetVolumePathNameW(
            path.c_str(),
            volumeRoot.data(),
            static_cast<DWORD>(volumeRoot.size()))) {
        return false;
    }
    return GetDriveTypeW(volumeRoot.c_str()) == DRIVE_FIXED;
}

[[nodiscard]] bool isSafeLeaseHandle(
    const HANDLE handle) noexcept
{
    if (GetFileType(handle) != FILE_TYPE_DISK) {
        return false;
    }
    FILE_ATTRIBUTE_TAG_INFO attributes{};
    return GetFileInformationByHandleEx(
               handle,
               FileAttributeTagInfo,
               &attributes,
               sizeof(attributes)) &&
        (attributes.FileAttributes &
         (FILE_ATTRIBUTE_DIRECTORY |
          FILE_ATTRIBUTE_REPARSE_POINT)) == 0U;
}

} // namespace

class WindowsFailoverControllerLease::Impl final {
public:
    explicit Impl(std::filesystem::path rootDirectory)
        : rootDirectory_(std::move(rootDirectory))
    {
        (void)tryAcquire();
    }

    ~Impl()
    {
        if (status_ ==
                FailoverControllerLeaseStatus::Acquired &&
            handle_.valid()) {
            (void)UnlockFileEx(
                handle_.get(), 0U, 1U, 0U, &overlapped_);
        }
    }

    [[nodiscard]] FailoverControllerLeaseStatus
    tryAcquire() noexcept
    {
        if (status_ ==
            FailoverControllerLeaseStatus::Acquired) {
            return status_;
        }

        try {
            if (!handle_.valid()) {
                rootProof_ = devour::agent::holdWindowsCurrentUserStoragePath(rootDirectory_);
                if (!rootProof_) {
                    status_ = FailoverControllerLeaseStatus::Failure;
                    return status_;
                }
                std::error_code error;
                std::filesystem::create_directories(
                    rootDirectory_, error);
                if (error || !isSafeDirectory(rootDirectory_)) {
                    status_ =
                        FailoverControllerLeaseStatus::Failure;
                    return status_;
                }

                UniqueHandle opened(CreateFileW(
                    (rootDirectory_ / LeaseFilename).c_str(),
                    GENERIC_READ | GENERIC_WRITE,
                    FILE_SHARE_READ | FILE_SHARE_WRITE,
                    nullptr,
                    OPEN_ALWAYS,
                    FILE_ATTRIBUTE_HIDDEN |
                        FILE_FLAG_OPEN_REPARSE_POINT,
                    nullptr));
                if (!opened.valid() ||
                    !isSafeLeaseHandle(opened.get())) {
                    status_ =
                        FailoverControllerLeaseStatus::Failure;
                    return status_;
                }
                handle_ = std::move(opened);
            }

            SetLastError(ERROR_SUCCESS);
            if (LockFileEx(
                    handle_.get(),
                    LOCKFILE_EXCLUSIVE_LOCK |
                        LOCKFILE_FAIL_IMMEDIATELY,
                    0U,
                    1U,
                    0U,
                    &overlapped_)) {
                status_ =
                    FailoverControllerLeaseStatus::Acquired;
                return status_;
            }

            const DWORD error = GetLastError();
            if (error == ERROR_LOCK_VIOLATION ||
                error == ERROR_IO_PENDING) {
                status_ =
                    FailoverControllerLeaseStatus::Contended;
                return status_;
            }

            handle_.reset();
            status_ =
                FailoverControllerLeaseStatus::Failure;
            return status_;
        } catch (...) {
            handle_.reset();
            status_ =
                FailoverControllerLeaseStatus::Failure;
            return status_;
        }
    }

    [[nodiscard]] FailoverControllerLeaseStatus
    status() const noexcept
    {
        return status_;
    }

private:
    std::filesystem::path rootDirectory_;
    std::shared_ptr<void> rootProof_;
    UniqueHandle handle_;
    OVERLAPPED overlapped_{};
    FailoverControllerLeaseStatus status_{
        FailoverControllerLeaseStatus::Failure};
};

WindowsFailoverControllerLease::
    WindowsFailoverControllerLease(
        std::filesystem::path rootDirectory)
{
    if (rootDirectory.empty() ||
        !rootDirectory.is_absolute()) {
        throw std::invalid_argument(
            "invalid failover-controller lease configuration");
    }
    impl_ = std::make_unique<Impl>(
        std::move(rootDirectory));
}

WindowsFailoverControllerLease::
    ~WindowsFailoverControllerLease() = default;

FailoverControllerLeaseStatus
WindowsFailoverControllerLease::tryAcquire() noexcept
{
    return impl_->tryAcquire();
}

FailoverControllerLeaseStatus
WindowsFailoverControllerLease::status() const noexcept
{
    return impl_->status();
}

} // namespace devour::failover

#endif
