#pragma once

#ifdef _WIN32

#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <winsock2.h>
#include <windows.h>
#include <winhttp.h>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstdint>
#include <memory>
#include <stop_token>

namespace devour::agent::detail {

// Used only with WINHTTP_FLAG_ASYNC. The I/O owner closes its request on
// timeout/cancellation. WinHTTP retains callback state through HANDLE_CLOSING;
// neither a detached thread nor a concurrent close of synchronous I/O is used.
class WindowsBoundedWinHttp final {
public:
    WindowsBoundedWinHttp() : state_(std::make_shared<State>()) {}
    WindowsBoundedWinHttp(const WindowsBoundedWinHttp&) = delete;
    WindowsBoundedWinHttp& operator=(const WindowsBoundedWinHttp&) = delete;

    [[nodiscard]] bool attach(HINTERNET request)
    {
        if (!state_->event) return false;
        auto holder = std::make_unique<std::shared_ptr<State>>(state_);
        if (WinHttpSetStatusCallback(request, callback,
                WINHTTP_CALLBACK_FLAG_SENDREQUEST_COMPLETE | WINHTTP_CALLBACK_FLAG_HEADERS_AVAILABLE |
                WINHTTP_CALLBACK_FLAG_REQUEST_ERROR | WINHTTP_CALLBACK_FLAG_SECURE_FAILURE |
                WINHTTP_CALLBACK_FLAG_HANDLES, 0U) ==
            WINHTTP_INVALID_STATUS_CALLBACK) return false;
        context_ = reinterpret_cast<DWORD_PTR>(holder.get());
        if (!WinHttpSetOption(request, WINHTTP_OPTION_CONTEXT_VALUE, &context_, sizeof(context_))) {
            WinHttpSetStatusCallback(request, nullptr, 0U, 0U);
            context_ = 0U;
            return false;
        }
        static_cast<void>(holder.release());
        return true;
    }

    [[nodiscard]] DWORD_PTR context() const noexcept { return context_; }
    // Diagnostics only: WINHTTP_CALLBACK_STATUS_FLAG_* reported before an
    // ERROR_WINHTTP_SECURE_FAILURE, accumulated over the request's lifetime.
    [[nodiscard]] DWORD secureFailureFlags() const noexcept
    {
        return state_->secureFailure.load(std::memory_order_acquire);
    }
    void beginPhase() noexcept
    {
        ResetEvent(state_->event);
        state_->status.store(0U, std::memory_order_release);
        state_->error.store(0U, std::memory_order_release);
    }
    [[nodiscard]] bool wait(const DWORD expected,
        const std::chrono::steady_clock::time_point deadline,
        const std::stop_token stop = {}) noexcept
    {
        while (!stop.stop_requested()) {
            const auto now = std::chrono::steady_clock::now();
            if (now >= deadline) { SetLastError(ERROR_WINHTTP_TIMEOUT); return false; }
            const auto remaining = std::chrono::ceil<std::chrono::milliseconds>(deadline - now).count();
            const auto milliseconds = static_cast<DWORD>((std::min)(remaining, std::int64_t{50}));
            const auto waited = WaitForSingleObject(state_->event, milliseconds);
            if (waited == WAIT_TIMEOUT) continue;
            if (waited != WAIT_OBJECT_0) return false;
            const auto error = state_->error.load(std::memory_order_acquire);
            if (error != 0U) { SetLastError(error); return false; }
            return state_->status.load(std::memory_order_acquire) == expected;
        }
        SetLastError(ERROR_CANCELLED);
        return false;
    }

private:
    struct State {
        HANDLE event{CreateEventW(nullptr, TRUE, FALSE, nullptr)};
        std::atomic<DWORD> status{0U};
        std::atomic<DWORD> error{0U};
        std::atomic<DWORD> secureFailure{0U};
        ~State() { if (event) CloseHandle(event); }
    };

    static void CALLBACK callback(HINTERNET, const DWORD_PTR context, const DWORD status,
        LPVOID information, const DWORD bytes) noexcept
    {
        auto* holder = reinterpret_cast<std::shared_ptr<State>*>(context);
        if (!holder) return;
        if (status == WINHTTP_CALLBACK_STATUS_HANDLE_CLOSING) { delete holder; return; }
        const auto state = *holder;
        if (status == WINHTTP_CALLBACK_STATUS_SECURE_FAILURE) {
            // Always followed by REQUEST_ERROR; record why, do not signal.
            if (information && bytes >= sizeof(DWORD))
                state->secureFailure.fetch_or(*static_cast<const DWORD*>(information), std::memory_order_acq_rel);
            return;
        }
        if (status == WINHTTP_CALLBACK_STATUS_REQUEST_ERROR) {
            const auto* error = static_cast<const WINHTTP_ASYNC_RESULT*>(information);
            state->error.store(error && bytes >= sizeof(*error) ? error->dwError : ERROR_INVALID_DATA,
                std::memory_order_release);
        } else if (status != WINHTTP_CALLBACK_STATUS_SENDREQUEST_COMPLETE &&
            status != WINHTTP_CALLBACK_STATUS_HEADERS_AVAILABLE) return;
        state->status.store(status, std::memory_order_release);
        SetEvent(state->event);
    }

    std::shared_ptr<State> state_;
    DWORD_PTR context_{0U};
};

} // namespace devour::agent::detail

#endif
