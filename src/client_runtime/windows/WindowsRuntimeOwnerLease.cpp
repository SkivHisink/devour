#include "client_runtime/windows/WindowsRuntimeOwnerLease.h"

#ifdef _WIN32

#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <aclapi.h>
#include <sddl.h>

#include <array>
#include <atomic>
#include <condition_variable>
#include <cstddef>
#include <cstdint>
#include <exception>
#include <memory>
#include <mutex>
#include <string>
#include <thread>
#include <utility>

namespace devour::client_runtime {
namespace {

constexpr DWORD OwnerMutexAccess = SYNCHRONIZE | MUTEX_MODIFY_STATE | READ_CONTROL;

class Handle final {
public:
    explicit Handle(const HANDLE value = nullptr) noexcept : value_(value) {}
    ~Handle() { if (value_ != nullptr) CloseHandle(value_); }
    Handle(const Handle&) = delete;
    Handle& operator=(const Handle&) = delete;
    [[nodiscard]] HANDLE get() const noexcept { return value_; }
    void reset(const HANDLE value) noexcept
    {
        if (value_ != nullptr) CloseHandle(value_);
        value_ = value;
    }
private:
    HANDLE value_;
};

struct LocalDeleter {
    void operator()(void* memory) const noexcept
    {
        if (memory != nullptr) LocalFree(memory);
    }
};
using LocalMemory = std::unique_ptr<void, LocalDeleter>;

// Only this worker can release its mutex. Cleanup never detaches a still-live
// owner, which would let its authority outlive the admitted host.
class MutexOwnership final {
public:
    MutexOwnership(const HANDLE mutex, std::atomic<bool>& held) noexcept
        : mutex_(mutex), held_(held) {}
    ~MutexOwnership()
    {
        if (!owned_) return;
        // Publish loss before release, including exception unwinding: an old
        // lease must never remain observably held after another owner can win.
        held_.store(false, std::memory_order_release);
        if (!ReleaseMutex(mutex_)) {
            // A failed release on the owning thread violates our internal
            // ownership invariant. Continuing with untracked authority is unsafe.
            std::terminate();
        }
    }
    void acquired() noexcept { owned_ = true; }
private:
    HANDLE mutex_;
    std::atomic<bool>& held_;
    bool owned_{false};
};

struct ProcessPrincipal {
    alignas(TOKEN_USER)
        std::array<std::byte, sizeof(TOKEN_USER) + SECURITY_MAX_SID_SIZE> bytes{};
    PSID sid{nullptr};
    std::string canonicalSid;
};

bool readProcessPrincipal(ProcessPrincipal& principal)
{
    HANDLE rawToken = nullptr;
    // OpenProcessToken deliberately ignores any caller thread impersonation.
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &rawToken)) return false;
    const Handle token(rawToken);
    DWORD returned = 0U;
    if (!GetTokenInformation(token.get(), TokenUser, principal.bytes.data(),
            static_cast<DWORD>(principal.bytes.size()), &returned) ||
        returned < sizeof(TOKEN_USER) || returned > principal.bytes.size()) return false;

    const auto* user = reinterpret_cast<const TOKEN_USER*>(principal.bytes.data());
    const auto begin = reinterpret_cast<std::uintptr_t>(principal.bytes.data());
    const auto end = begin + returned;
    const auto sidAddress = reinterpret_cast<std::uintptr_t>(user->User.Sid);
    if (sidAddress < begin || sidAddress > end || end - sidAddress < 8U) return false;
    const auto* sid = static_cast<const SID*>(user->User.Sid);
    if (sid->SubAuthorityCount > SID_MAX_SUB_AUTHORITIES ||
        end - sidAddress < GetSidLengthRequired(sid->SubAuthorityCount) ||
        !IsValidSid(user->User.Sid)) return false;

    LPSTR text = nullptr;
    if (!ConvertSidToStringSidA(user->User.Sid, &text)) return false;
    const LocalMemory textMemory(text);
    principal.sid = user->User.Sid;
    principal.canonicalSid = text;
    return true;
}

bool hasExactPrivateSecurity(const HANDLE mutex, const PSID principal) noexcept
{
    PSID owner = nullptr;
    PACL dacl = nullptr;
    PSECURITY_DESCRIPTOR rawDescriptor = nullptr;
    if (GetSecurityInfo(mutex, SE_KERNEL_OBJECT,
            OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
            &owner, nullptr, &dacl, nullptr, &rawDescriptor) != ERROR_SUCCESS) return false;
    const LocalMemory descriptor(rawDescriptor);
    SECURITY_DESCRIPTOR_CONTROL control = 0U;
    DWORD revision = 0U;
    if (rawDescriptor == nullptr || !IsValidSecurityDescriptor(rawDescriptor) ||
        !GetSecurityDescriptorControl(rawDescriptor, &control, &revision) ||
        (control & SE_DACL_PROTECTED) == 0U || owner == nullptr ||
        !IsValidSid(owner) || !EqualSid(owner, principal) ||
        dacl == nullptr || !IsValidAcl(dacl) || dacl->AceCount != 2U) return false;

    alignas(SID) std::array<std::byte, SECURITY_MAX_SID_SIZE> systemBytes{};
    DWORD systemSize = static_cast<DWORD>(systemBytes.size());
    const PSID system = systemBytes.data();
    if (!CreateWellKnownSid(WinLocalSystemSid, nullptr, system, &systemSize)) return false;
    bool sawPrincipal = false;
    bool sawSystem = false;
    for (DWORD index = 0U; index < dacl->AceCount; ++index) {
        void* rawAce = nullptr;
        if (!GetAce(dacl, index, &rawAce)) return false;
        const auto* ace = static_cast<const ACCESS_ALLOWED_ACE*>(rawAce);
        constexpr auto sidOffset = static_cast<DWORD>(offsetof(ACCESS_ALLOWED_ACE, SidStart));
        const auto aceBytes = static_cast<DWORD>(ace->Header.AceSize);
        if (ace->Header.AceType != ACCESS_ALLOWED_ACE_TYPE || ace->Header.AceFlags != 0U ||
            aceBytes < sidOffset + 8U || ace->Mask != OwnerMutexAccess) return false;
        const PSID sid = const_cast<DWORD*>(&ace->SidStart);
        const auto* nativeSid = static_cast<const SID*>(sid);
        if (nativeSid->SubAuthorityCount > SID_MAX_SUB_AUTHORITIES ||
            aceBytes != sidOffset + GetSidLengthRequired(nativeSid->SubAuthorityCount) ||
            !IsValidSid(sid)) return false;
        if (EqualSid(sid, principal) && !sawPrincipal) sawPrincipal = true;
        else if (EqualSid(sid, system) && !sawSystem) sawSystem = true;
        else return false;
    }
    // For LocalSystem itself, the two explicit entries have the same SID.
    return sawPrincipal && sawSystem;
}

class WindowsRuntimeOwnerLease final : public RuntimeOwnerLease {
public:
    ~WindowsRuntimeOwnerLease() override
    {
        {
            const std::lock_guard lock(stateMutex_);
            stopRequested_ = true;
        }
        condition_.notify_all();
        // No detach or caller-thread ReleaseMutex: destruction from any caller
        // waits until the dedicated owner has relinquished authority.
        if (worker_.joinable()) worker_.join();
    }

    RuntimeOwnerStatus start()
    {
        worker_ = std::thread([this] { run(); });
        std::unique_lock lock(stateMutex_);
        condition_.wait(lock, [this] { return ready_; });
        return status_;
    }

    [[nodiscard]] bool held() const noexcept override
    {
        // A dead ownership thread abandons the mutex even if its last stored
        // flag was true. No probing wait on the mutex itself may acquire it on
        // an unrelated caller thread.
        return held_.load(std::memory_order_acquire) && liveThread_.get() != nullptr &&
            WaitForSingleObject(liveThread_.get(), 0U) == WAIT_TIMEOUT;
    }

private:
    void publish(const RuntimeOwnerStatus status)
    {
        {
            const std::lock_guard lock(stateMutex_);
            status_ = status;
            ready_ = true;
        }
        condition_.notify_all();
    }

    void run() noexcept
    {
        try {
            ProcessPrincipal principal;
            if (!readProcessPrincipal(principal)) {
                publish(RuntimeOwnerStatus::Unavailable);
                return;
            }
            const auto name = runtimeOwnerNamespace(principal.canonicalSid);
            const std::wstring wideName(name.begin(), name.end());
            const std::wstring sid(principal.canonicalSid.begin(), principal.canonicalSid.end());
            const auto sddl = L"O:" + sid + L"D:P(A;;0x00120001;;;" + sid +
                L")(A;;0x00120001;;;SY)";
            PSECURITY_DESCRIPTOR rawDescriptor = nullptr;
            if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(
                    sddl.c_str(), SDDL_REVISION_1, &rawDescriptor, nullptr)) {
                publish(RuntimeOwnerStatus::Unavailable);
                return;
            }
            const LocalMemory descriptor(rawDescriptor);
            SECURITY_ATTRIBUTES security{sizeof(SECURITY_ATTRIBUTES), rawDescriptor, FALSE};
            const Handle mutex(CreateMutexExW(&security, wideName.c_str(), 0U, OwnerMutexAccess));
            if (mutex.get() == nullptr || !hasExactPrivateSecurity(mutex.get(), principal.sid)) {
                // Existing objects are verified, never repaired or replaced.
                publish(RuntimeOwnerStatus::Unavailable);
                return;
            }
            MutexOwnership ownership(mutex.get(), held_);
            const auto wait = WaitForSingleObject(mutex.get(), 0U);
            if (wait == WAIT_TIMEOUT) {
                publish(RuntimeOwnerStatus::OwnerConflict);
                return;
            }
            if (wait != WAIT_OBJECT_0 && wait != WAIT_ABANDONED) {
                publish(RuntimeOwnerStatus::Unavailable);
                return;
            }
            ownership.acquired();
            // WAIT_ABANDONED grants a fresh ownership only. It neither proves
            // durable state nor authorizes replay of any previous native intent.
            if (!hasExactPrivateSecurity(mutex.get(), principal.sid)) {
                publish(RuntimeOwnerStatus::Unavailable);
                return;
            }
            HANDLE threadHandle = nullptr;
            if (!DuplicateHandle(GetCurrentProcess(), GetCurrentThread(), GetCurrentProcess(),
                    &threadHandle, SYNCHRONIZE, FALSE, 0U)) {
                publish(RuntimeOwnerStatus::Unavailable);
                return;
            }
            liveThread_.reset(threadHandle);
            held_.store(true, std::memory_order_release);
            publish(RuntimeOwnerStatus::Acquired);
            std::unique_lock lock(stateMutex_);
            condition_.wait(lock, [this] { return stopRequested_; });
            held_.store(false, std::memory_order_release);
        } catch (const std::exception&) {
            // Allocation/standard synchronization failures unwind the owned
            // mutex on this same thread before making admission unavailable.
            held_.store(false, std::memory_order_release);
            publish(RuntimeOwnerStatus::Unavailable);
        }
    }

    std::mutex stateMutex_;
    std::condition_variable condition_;
    bool stopRequested_{false};
    bool ready_{false};
    RuntimeOwnerStatus status_{RuntimeOwnerStatus::Unavailable};
    std::atomic<bool> held_{false};
    Handle liveThread_;
    std::thread worker_;
};

} // namespace

RuntimeOwnerAcquisition WindowsRuntimeOwnerLeaseProvider::acquire()
{
    try {
        auto lease = std::make_unique<WindowsRuntimeOwnerLease>();
        const auto status = lease->start();
        if (status != RuntimeOwnerStatus::Acquired) return {status, nullptr};
        if (!lease->held()) return {RuntimeOwnerStatus::Unavailable, nullptr};
        return {RuntimeOwnerStatus::Acquired, std::move(lease)};
    } catch (const std::exception&) {
        // No candidate survives a failed startup: its destructor requests stop
        // and joins, including a failure while waiting for readiness.
        return {RuntimeOwnerStatus::Unavailable, nullptr};
    }
}

} // namespace devour::client_runtime

#endif // _WIN32
