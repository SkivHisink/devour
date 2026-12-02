#pragma once

#ifdef _WIN32

#include "agent/windows/WindowsPipeIoRetention.h"
#include "profile/SecretBytes.h"

#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <winsock2.h>
#include <windows.h>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <span>
#include <vector>

namespace devour::agent::detail {

inline constexpr std::size_t MaximumUserspaceConfigPipeBytes = 128U * 1024U;

// Declared before native leases so the final destructor restores the outcome
// after CloseHandle/cancellation/retention cleanup has changed thread state.
struct WindowsUserspacePipeLastError final {
    DWORD value{ERROR_SUCCESS};
    ~WindowsUserspacePipeLastError() { SetLastError(value); }
    [[nodiscard]] bool fail(const DWORD error) noexcept
    { value = error == ERROR_SUCCESS ? ERROR_GEN_FAILURE : error; return false; }
};

struct WindowsUserspaceConfigPipeOperation final {
    HANDLE pipe{INVALID_HANDLE_VALUE};
    HANDLE event{nullptr};
    DWORD nativeError{ERROR_SUCCESS};
    OVERLAPPED overlapped{};
    std::vector<std::uint8_t> bytes;

    explicit WindowsUserspaceConfigPipeOperation(HANDLE source) noexcept
    {
        if (!DuplicateHandle(GetCurrentProcess(), source, GetCurrentProcess(),
                &pipe, 0U, FALSE, DUPLICATE_SAME_ACCESS)) {
            nativeError = GetLastError(); pipe = INVALID_HANDLE_VALUE; return;
        }
        event = CreateEventW(nullptr, TRUE, FALSE, nullptr);
        if (!event) nativeError = GetLastError();
        overlapped.hEvent = event;
    }
    ~WindowsUserspaceConfigPipeOperation()
    {
        profile::secureWipe(bytes);
        if (pipe != INVALID_HANDLE_VALUE) CloseHandle(pipe);
        if (event) CloseHandle(event);
    }
    [[nodiscard]] bool valid() const noexcept
    { return pipe != INVALID_HANDLE_VALUE && event != nullptr; }
};

// Four fixed engine slots; a stalled driver cannot grow a queue of abandoned
// secret buffers. An incomplete cancellation never frees kernel-owned memory.
inline WindowsPipeIoRetention<WindowsUserspaceConfigPipeOperation, 4U>
    RetainedUserspaceConfigIo;

[[nodiscard]] inline DWORD userspaceConfigRemaining(
    const std::chrono::steady_clock::time_point deadline) noexcept
{
    const auto delta = deadline - std::chrono::steady_clock::now();
    if (delta <= std::chrono::steady_clock::duration::zero()) return 0U;
    return static_cast<DWORD>((std::min<std::int64_t>)(60000,
        (std::max<std::int64_t>)(1,
            std::chrono::duration_cast<std::chrono::milliseconds>(delta).count())));
}

[[nodiscard]] inline bool userspaceConfigPipeIo(
    const HANDLE pipe, const std::span<const std::uint8_t> bytes,
    const bool connect,
    const std::chrono::steady_clock::time_point deadline,
    const std::atomic<bool>* const cancellation = nullptr,
    const std::size_t maximumBytes = MaximumUserspaceConfigPipeBytes) noexcept
{
    WindowsUserspacePipeLastError outcome;
    try {
        if ((!connect && bytes.empty()) || bytes.size() > maximumBytes)
            return outcome.fail(ERROR_INVALID_DATA);
        if (cancellation && cancellation->load()) return outcome.fail(ERROR_CANCELLED);
        if (userspaceConfigRemaining(deadline) == 0U) return outcome.fail(ERROR_TIMEOUT);
        auto retention = RetainedUserspaceConfigIo.acquire([](auto& pending) {
            return WaitForSingleObject(pending.event, 0U) == WAIT_OBJECT_0;
        });
        if (!retention) return outcome.fail(ERROR_BUSY);
        auto pending = std::make_unique<WindowsUserspaceConfigPipeOperation>(pipe);
        if (!pending->valid()) return outcome.fail(pending->nativeError);
        pending->bytes.assign(bytes.begin(), bytes.end());
        DWORD transferred = 0U;
        const BOOL immediate = connect ? ConnectNamedPipe(pending->pipe, &pending->overlapped)
            : WriteFile(pending->pipe, pending->bytes.data(),
                static_cast<DWORD>(pending->bytes.size()), &transferred, &pending->overlapped);
        if (immediate) return connect || transferred == bytes.size() ? true : outcome.fail(ERROR_WRITE_FAULT);
        const auto error = GetLastError();
        if (connect && error == ERROR_PIPE_CONNECTED) return true;
        if (error != ERROR_IO_PENDING) return outcome.fail(error);
        DWORD failedWait = ERROR_SUCCESS;
        while (userspaceConfigRemaining(deadline) > 0U && !(cancellation && cancellation->load())) {
            const auto wait = WaitForSingleObject(pending->event,
                (std::min)(DWORD{50U}, userspaceConfigRemaining(deadline)));
            if (wait == WAIT_OBJECT_0) {
                if (!GetOverlappedResult(pending->pipe, &pending->overlapped,
                        &transferred, FALSE)) return outcome.fail(GetLastError());
                return connect || transferred == bytes.size() ? true : outcome.fail(ERROR_WRITE_FAULT);
            }
            if (wait != WAIT_TIMEOUT) { failedWait = wait == WAIT_FAILED ? GetLastError() : ERROR_GEN_FAILURE; break; }
        }
        const DWORD terminalError = failedWait != ERROR_SUCCESS ? failedWait :
            cancellation && cancellation->load() ? ERROR_CANCELLED : ERROR_TIMEOUT;
        CancelIoEx(pending->pipe, &pending->overlapped);
        if (WaitForSingleObject(pending->event, 100U) != WAIT_OBJECT_0) {
            retention.retain(pending);
        }
        return outcome.fail(terminalError);
    } catch (...) { return outcome.fail(ERROR_UNHANDLED_EXCEPTION); }
}

struct WindowsUserspaceConfigPipeFlush final {
    HANDLE pipe{INVALID_HANDLE_VALUE};
    HANDLE thread{nullptr};
    std::atomic<bool> cancelled{false};
    std::atomic<bool> flushed{false};
    std::atomic<DWORD> nativeError{ERROR_SUCCESS};
    explicit WindowsUserspaceConfigPipeFlush(HANDLE source) noexcept
    {
        if (!DuplicateHandle(GetCurrentProcess(), source, GetCurrentProcess(),
                &pipe, 0U, FALSE, DUPLICATE_SAME_ACCESS)) {
            nativeError.store(GetLastError()); pipe = INVALID_HANDLE_VALUE;
        }
    }
    ~WindowsUserspaceConfigPipeFlush()
    {
        if (thread) CloseHandle(thread);
        if (pipe != INVALID_HANDLE_VALUE) CloseHandle(pipe);
    }
    static DWORD WINAPI run(void* context) noexcept
    {
        auto& state = *static_cast<WindowsUserspaceConfigPipeFlush*>(context);
        if (state.cancelled.load()) state.nativeError.store(ERROR_CANCELLED);
        else {
            const bool flushed = FlushFileBuffers(state.pipe) != FALSE;
            state.nativeError.store(flushed ? ERROR_SUCCESS : GetLastError());
            state.flushed.store(flushed);
        }
        return 0U;
    }
};

inline WindowsPipeIoRetention<WindowsUserspaceConfigPipeFlush, 4U>
    RetainedUserspaceConfigFlush;

// Pipe flush is synchronous even on an overlapped handle. Keep it off the
// control thread, cancel it at the same startup deadline and never join an
// unresponsive native call. Only four exact handles/worker contexts can exist.
[[nodiscard]] inline bool flushWindowsUserspaceConfigPipe(
    const HANDLE pipe, const std::chrono::steady_clock::time_point deadline,
    const std::atomic<bool>* const cancellation = nullptr) noexcept
{
    WindowsUserspacePipeLastError outcome;
    try {
        if (cancellation && cancellation->load()) return outcome.fail(ERROR_CANCELLED);
        if (userspaceConfigRemaining(deadline) == 0U) return outcome.fail(ERROR_TIMEOUT);
        auto retention = RetainedUserspaceConfigFlush.acquire([](auto& pending) {
            return WaitForSingleObject(pending.thread, 0U) == WAIT_OBJECT_0;
        });
        if (!retention) return outcome.fail(ERROR_BUSY);
        auto pending = std::make_unique<WindowsUserspaceConfigPipeFlush>(pipe);
        if (pending->pipe == INVALID_HANDLE_VALUE) return outcome.fail(pending->nativeError.load());
        pending->thread = CreateThread(nullptr, 0U,
            &WindowsUserspaceConfigPipeFlush::run, pending.get(), 0U, nullptr);
        if (!pending->thread) return outcome.fail(GetLastError());
        DWORD failedWait = ERROR_SUCCESS;
        while (userspaceConfigRemaining(deadline) > 0U && !(cancellation && cancellation->load())) {
            const auto wait = WaitForSingleObject(pending->thread,
                (std::min)(DWORD{50U}, userspaceConfigRemaining(deadline)));
            if (wait == WAIT_OBJECT_0) return pending->flushed.load() ? true : outcome.fail(pending->nativeError.load());
            if (wait != WAIT_TIMEOUT) { failedWait = wait == WAIT_FAILED ? GetLastError() : ERROR_GEN_FAILURE; break; }
        }
        const DWORD terminalError = failedWait != ERROR_SUCCESS ? failedWait :
            cancellation && cancellation->load() ? ERROR_CANCELLED : ERROR_TIMEOUT;
        pending->cancelled.store(true);
        CancelSynchronousIo(pending->thread);
        if (WaitForSingleObject(pending->thread, 100U) != WAIT_OBJECT_0) {
            retention.retain(pending);
        }
        return outcome.fail(terminalError);
    } catch (...) { return outcome.fail(ERROR_UNHANDLED_EXCEPTION); }
}

} // namespace devour::agent::detail

#endif
