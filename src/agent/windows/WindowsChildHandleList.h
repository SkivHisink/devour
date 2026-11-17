#pragma once

#ifdef _WIN32

#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <winsock2.h>
#include <windows.h>

#include <array>
#include <cstddef>
#include <cstdint>
#include <vector>

namespace devour::agent {

// UpdateProcThreadAttribute retains lpValue until the attribute list is
// deleted. Own that array here instead of pointing at a helper's stack frame.
// The caller retains the actual handles until CreateProcess has returned.
class WindowsChildHandleList final {
public:
    WindowsChildHandleList() = default;
    WindowsChildHandleList(const WindowsChildHandleList&) = delete;
    WindowsChildHandleList& operator=(const WindowsChildHandleList&) = delete;
    WindowsChildHandleList(WindowsChildHandleList&&) = delete;
    WindowsChildHandleList& operator=(WindowsChildHandleList&&) = delete;
    ~WindowsChildHandleList()
    {
        if (value_ != nullptr) DeleteProcThreadAttributeList(value_);
    }

    [[nodiscard]] bool initialize(const std::array<HANDLE, 2U> handles) noexcept
    {
        try {
            if (value_ != nullptr || !storage_.empty()) {
                return fail(0U, ERROR_ALREADY_INITIALIZED);
            }
            for (const auto handle : handles) {
                if (handle == nullptr || handle == INVALID_HANDLE_VALUE) {
                    return fail(0U, ERROR_INVALID_HANDLE);
                }
            }
            handles_ = handles;
            SIZE_T bytes = 0U;
            InitializeProcThreadAttributeList(nullptr, 1U, 0U, &bytes);
            if (bytes == 0U) return fail(1U, GetLastError());
            if (bytes > 64U * 1024U) return fail(1U, ERROR_INVALID_DATA);
            storage_.resize(bytes);
            auto* const attributes = reinterpret_cast<LPPROC_THREAD_ATTRIBUTE_LIST>(storage_.data());
            if (!InitializeProcThreadAttributeList(attributes, 1U, 0U, &bytes)) {
                return fail(2U, GetLastError());
            }
            value_ = attributes;
            if (!UpdateProcThreadAttribute(value_, 0U,
                    PROC_THREAD_ATTRIBUTE_HANDLE_LIST, handles_.data(),
                    sizeof(handles_), nullptr, nullptr)) {
                return fail(3U, GetLastError());
            }
            error_ = ERROR_SUCCESS;
            failureStep_ = 0U;
            return true;
        } catch (...) {
            return fail(1U, ERROR_NOT_ENOUGH_MEMORY);
        }
    }

    [[nodiscard]] LPPROC_THREAD_ATTRIBUTE_LIST get() const noexcept { return value_; }
    [[nodiscard]] DWORD nativeError() const noexcept { return error_; }
    [[nodiscard]] std::uint64_t failureStep() const noexcept { return failureStep_; }

private:
    [[nodiscard]] bool fail(const std::uint64_t step, const DWORD error) noexcept
    {
        failureStep_ = step;
        error_ = error;
        return false;
    }

    std::array<HANDLE, 2U> handles_{};
    std::vector<std::byte> storage_;
    LPPROC_THREAD_ATTRIBUTE_LIST value_{nullptr};
    DWORD error_{ERROR_SUCCESS};
    std::uint64_t failureStep_{0U};
};

} // namespace devour::agent

#endif
