#include "failover/windows/WindowsFailoverControllerLease.h"

#ifdef _WIN32

#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <winioctl.h>

#include <atomic>
#include <chrono>
#include <cstdint>
#include <cstring>
#include <cwchar>
#include <filesystem>
#include <fstream>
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
using devour::failover::FailoverControllerLeaseStatus;
using devour::failover::WindowsFailoverControllerLease;

void expect(const bool condition, const std::string& message)
{
    if (!condition) {
        throw std::runtime_error(message);
    }
}

class TemporaryDirectory final {
public:
    TemporaryDirectory()
    {
        static std::atomic<std::uint64_t> sequence{0U};
        const auto unique = static_cast<std::uint64_t>(
            std::chrono::steady_clock::now()
                .time_since_epoch()
                .count()) +
            sequence.fetch_add(1U, std::memory_order_relaxed);
        path_ = std::filesystem::temp_directory_path() /
            ("devour-controller-lease-tests-" +
             std::to_string(unique));
        std::filesystem::create_directories(path_);
    }

    TemporaryDirectory(const TemporaryDirectory&) = delete;
    TemporaryDirectory& operator=(
        const TemporaryDirectory&) = delete;

    ~TemporaryDirectory()
    {
        std::error_code ignored;
        std::filesystem::remove_all(path_, ignored);
    }

    [[nodiscard]] const std::filesystem::path&
    path() const noexcept
    {
        return path_;
    }

private:
    std::filesystem::path path_;
};

[[nodiscard]] std::filesystem::path executablePath()
{
    std::wstring buffer(32'768U, L'\0');
    const DWORD length = GetModuleFileNameW(
        nullptr,
        buffer.data(),
        static_cast<DWORD>(buffer.size()));
    if (length == 0U || length >= buffer.size()) {
        throw std::runtime_error(
            "unable to resolve lease test executable");
    }
    buffer.resize(length);
    return std::filesystem::path(buffer);
}

[[nodiscard]] std::wstring quoteArgument(
    const std::wstring& argument)
{
    std::wstring quoted{L'"'};
    std::size_t backslashes = 0U;
    for (const wchar_t character : argument) {
        if (character == L'\\') {
            ++backslashes;
            continue;
        }
        if (character == L'"') {
            quoted.append((backslashes * 2U) + 1U, L'\\');
            quoted.push_back(L'"');
            backslashes = 0U;
            continue;
        }
        quoted.append(backslashes, L'\\');
        backslashes = 0U;
        quoted.push_back(character);
    }
    quoted.append(backslashes * 2U, L'\\');
    quoted.push_back(L'"');
    return quoted;
}

class ChildProcess final {
public:
    ChildProcess(
        const std::filesystem::path& root,
        std::filesystem::path releasePath)
        : releasePath_(std::move(releasePath))
    {
        const auto readyPath = root / "child.ready";
        std::wstring command =
            quoteArgument(executablePath().wstring()) +
            L" --hold-lease " +
            quoteArgument(root.wstring()) + L" " +
            quoteArgument(readyPath.wstring()) + L" " +
            quoteArgument(releasePath_.wstring());
        STARTUPINFOW startup{};
        startup.cb = sizeof(startup);
        if (!CreateProcessW(
                nullptr,
                command.data(),
                nullptr,
                nullptr,
                FALSE,
                CREATE_NO_WINDOW,
                nullptr,
                nullptr,
                &startup,
                &process_)) {
            throw std::runtime_error(
                "unable to create lease holder process");
        }

        const auto deadline =
            std::chrono::steady_clock::now() + 5s;
        while (!std::filesystem::exists(readyPath) &&
               std::chrono::steady_clock::now() < deadline) {
            if (WaitForSingleObject(process_.hProcess, 0U) ==
                WAIT_OBJECT_0) {
                break;
            }
            std::this_thread::sleep_for(10ms);
        }
        if (!std::filesystem::exists(readyPath)) {
            throw std::runtime_error(
                "lease holder did not become ready");
        }
    }

    ChildProcess(const ChildProcess&) = delete;
    ChildProcess& operator=(const ChildProcess&) = delete;

    ~ChildProcess()
    {
        if (process_.hProcess != nullptr) {
            release();
            if (WaitForSingleObject(
                    process_.hProcess, 2'000U) ==
                WAIT_TIMEOUT) {
                (void)TerminateProcess(process_.hProcess, 99U);
                (void)WaitForSingleObject(
                    process_.hProcess, 2'000U);
            }
            CloseHandle(process_.hThread);
            CloseHandle(process_.hProcess);
        }
    }

    void release()
    {
        std::ofstream signal(releasePath_);
        signal << "release";
    }

    [[nodiscard]] DWORD wait()
    {
        release();
        expect(
            WaitForSingleObject(process_.hProcess, 5'000U) ==
                WAIT_OBJECT_0,
            "lease holder did not exit");
        DWORD exitCode = STILL_ACTIVE;
        expect(
            GetExitCodeProcess(
                process_.hProcess, &exitCode),
            "unable to read lease holder exit code");
        return exitCode;
    }

    [[nodiscard]] DWORD terminate(
        const DWORD exitCode)
    {
        expect(
            TerminateProcess(process_.hProcess, exitCode),
            "unable to terminate lease holder");
        expect(
            WaitForSingleObject(process_.hProcess, 5'000U) ==
                WAIT_OBJECT_0,
            "terminated lease holder did not exit");
        DWORD observed = STILL_ACTIVE;
        expect(
            GetExitCodeProcess(process_.hProcess, &observed),
            "unable to read terminated holder exit code");
        return observed;
    }

private:
    std::filesystem::path releasePath_;
    PROCESS_INFORMATION process_{};
};

[[nodiscard]] bool createDirectoryJunction(
    const std::filesystem::path& junction,
    const std::filesystem::path& target)
{
    std::filesystem::create_directories(target);
    std::filesystem::create_directories(junction);

    HANDLE handle = CreateFileW(
        junction.c_str(),
        GENERIC_WRITE,
        0U,
        nullptr,
        OPEN_EXISTING,
        FILE_FLAG_OPEN_REPARSE_POINT |
            FILE_FLAG_BACKUP_SEMANTICS,
        nullptr);
    if (handle == INVALID_HANDLE_VALUE) {
        return false;
    }

    struct MountPointData {
        DWORD tag;
        WORD dataLength;
        WORD reserved;
        WORD substituteOffset;
        WORD substituteLength;
        WORD printOffset;
        WORD printLength;
        wchar_t pathBuffer[1];
    };

    const std::wstring printName =
        std::filesystem::absolute(target).wstring();
    const std::wstring substituteName =
        L"\\??\\" + printName;
    const std::size_t substituteBytes =
        substituteName.size() * sizeof(wchar_t);
    const std::size_t printBytes =
        printName.size() * sizeof(wchar_t);
    const std::size_t pathBytes =
        substituteBytes + sizeof(wchar_t) +
        printBytes + sizeof(wchar_t);
    const std::size_t totalBytes =
        offsetof(MountPointData, pathBuffer) + pathBytes;
    std::vector<std::uint8_t> buffer(totalBytes, 0U);
    auto* data =
        reinterpret_cast<MountPointData*>(buffer.data());
    data->tag = IO_REPARSE_TAG_MOUNT_POINT;
    constexpr std::size_t ReparseHeaderSize =
        sizeof(DWORD) + (2U * sizeof(WORD));
    data->dataLength = static_cast<WORD>(
        totalBytes - ReparseHeaderSize);
    data->substituteOffset = 0U;
    data->substituteLength =
        static_cast<WORD>(substituteBytes);
    data->printOffset = static_cast<WORD>(
        substituteBytes + sizeof(wchar_t));
    data->printLength = static_cast<WORD>(printBytes);
    std::memcpy(
        data->pathBuffer,
        substituteName.data(),
        substituteBytes);
    std::memcpy(
        reinterpret_cast<std::uint8_t*>(
            data->pathBuffer) +
            data->printOffset,
        printName.data(),
        printBytes);

    DWORD returned = 0U;
    const BOOL created = DeviceIoControl(
        handle,
        FSCTL_SET_REPARSE_POINT,
        data,
        static_cast<DWORD>(totalBytes),
        nullptr,
        0U,
        &returned,
        nullptr);
    CloseHandle(handle);
    return created != FALSE;
}

void sameProcessLeaseIsExclusiveAndRetryable()
{
    TemporaryDirectory temporary;
    auto owner =
        std::make_unique<WindowsFailoverControllerLease>(
            temporary.path());
    expect(
        owner->status() ==
            FailoverControllerLeaseStatus::Acquired,
        "first same-process lease was not acquired");

    WindowsFailoverControllerLease contender(
        temporary.path());
    expect(
        contender.status() ==
            FailoverControllerLeaseStatus::Contended,
        "overlapping same-process handle acquired lease");
    owner.reset();
    expect(
        contender.tryAcquire() ==
            FailoverControllerLeaseStatus::Acquired,
        "contended same-process lease was not retryable");

    const auto leaseFile =
        temporary.path() / ".failover-controller.lease";
    expect(
        std::filesystem::file_size(leaseFile) == 0U,
        "lease record stored runtime data");
}

void crossProcessLeaseIsExclusiveAndReleased()
{
    TemporaryDirectory temporary;
    const auto releasePath =
        temporary.path() / "child.release";
    ChildProcess child(temporary.path(), releasePath);

    WindowsFailoverControllerLease contender(
        temporary.path());
    expect(
        contender.status() ==
            FailoverControllerLeaseStatus::Contended,
        "second process bypassed controller lease");
    expect(
        child.wait() == 0U,
        "lease holder process failed");
    expect(
        contender.tryAcquire() ==
            FailoverControllerLeaseStatus::Acquired,
        "lease was not released after owner process exit");
}

void terminatedOwnerReleasesLease()
{
    TemporaryDirectory temporary;
    ChildProcess child(
        temporary.path(),
        temporary.path() / "child.release");
    WindowsFailoverControllerLease contender(
        temporary.path());
    expect(
        contender.status() ==
            FailoverControllerLeaseStatus::Contended,
        "contender bypassed holder before termination");
    expect(
        child.terminate(77U) == 77U,
        "holder termination status changed");
    expect(
        contender.tryAcquire() ==
            FailoverControllerLeaseStatus::Acquired,
        "terminated owner left a stale controller lease");
}

void independentRootsDoNotContend()
{
    TemporaryDirectory temporary;
    WindowsFailoverControllerLease first(
        temporary.path() / "first");
    WindowsFailoverControllerLease second(
        temporary.path() / "second");
    expect(
        first.status() ==
                FailoverControllerLeaseStatus::Acquired &&
            second.status() ==
                FailoverControllerLeaseStatus::Acquired,
        "independent controller roots contended");
}

void invalidConfigurationsFailClosed()
{
    bool relativeRejected = false;
    try {
        WindowsFailoverControllerLease relative(
            std::filesystem::path{"relative"});
    } catch (const std::invalid_argument&) {
        relativeRejected = true;
    }
    expect(
        relativeRejected,
        "relative lease root was accepted");

    TemporaryDirectory temporary;
    const auto rootThatIsFile =
        temporary.path() / "not-a-directory";
    {
        std::ofstream file(rootThatIsFile);
        file << "file";
    }
    WindowsFailoverControllerLease invalid(rootThatIsFile);
    expect(
        invalid.status() ==
                FailoverControllerLeaseStatus::Failure &&
            invalid.tryAcquire() ==
                FailoverControllerLeaseStatus::Failure,
        "file-as-root lease configuration was accepted");

    const auto junction = temporary.path() / "junction-root";
    const auto target = temporary.path() / "junction-target";
    expect(
        createDirectoryJunction(junction, target),
        "unable to create reparse-point fixture");
    WindowsFailoverControllerLease reparse(junction);
    expect(
        reparse.status() ==
            FailoverControllerLeaseStatus::Failure,
        "reparse-point lease root was accepted");
    expect(
        RemoveDirectoryW(junction.c_str()),
        "unable to remove reparse-point fixture");
}

[[nodiscard]] int holdLease(
    const std::filesystem::path& root,
    const std::filesystem::path& ready,
    const std::filesystem::path& release)
{
    WindowsFailoverControllerLease lease(root);
    if (lease.status() !=
        FailoverControllerLeaseStatus::Acquired) {
        return 2;
    }
    {
        std::ofstream signal(ready);
        if (!(signal << "ready")) {
            return 3;
        }
    }

    const auto deadline =
        std::chrono::steady_clock::now() + 10s;
    while (!std::filesystem::exists(release) &&
           std::chrono::steady_clock::now() < deadline) {
        std::this_thread::sleep_for(10ms);
    }
    return std::filesystem::exists(release) ? 0 : 4;
}

} // namespace

int wmain(int argc, wchar_t* argv[])
{
    if (argc == 5 &&
        std::wcscmp(argv[1], L"--hold-lease") == 0) {
        return holdLease(argv[2], argv[3], argv[4]);
    }

    const std::vector<std::pair<
        std::string,
        std::function<void()>>>
        tests{
            {
                "same-process lease is exclusive",
                sameProcessLeaseIsExclusiveAndRetryable,
            },
            {
                "cross-process lease is exclusive",
                crossProcessLeaseIsExclusiveAndReleased,
            },
            {
                "terminated owner releases lease",
                terminatedOwnerReleasesLease,
            },
            {
                "independent roots do not contend",
                independentRootsDoNotContend,
            },
            {
                "invalid configurations fail closed",
                invalidConfigurationsFailClosed,
            },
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
    std::cout << passed << '/' << tests.size()
              << " tests passed\n";
    return passed == tests.size() ? 0 : 1;
}

#endif
