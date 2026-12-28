#pragma once

#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <winsock2.h>
#include <windows.h>

#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <deque>
#include <functional>
#include <memory>
#include <mutex>
#include <optional>
#include <string_view>
#include <thread>
#include <vector>

namespace devour::agent {

// Explorer throttles its Run entries: on a busy PC the application appeared
// half a minute after the desktop. The service hears about the sign-in at once
// and starts the same entry. Explorer's later start finds a running instance
// and exits, and remains the way in whenever this one declines.
enum class SignInLaunchState { Launched, NotRequested, Retry };

struct SignInLaunchAttempt {
    SignInLaunchState state{SignInLaunchState::Retry};
    std::uint32_t error{0U};
};

struct SignInLaunchApi {
    // Sessions whose sign-in preceded the service by a moment.
    std::function<std::vector<DWORD>()> recentSessions;
    std::function<SignInLaunchAttempt(DWORD session)> launch;
    // The final answer for one sign-in, for the diagnostic log.
    std::function<void(const SignInLaunchAttempt&, unsigned attempts)> finished;
};

// True only for the exact entry this application writes for itself, while
// neither the user nor Task Manager has switched it off.
[[nodiscard]] bool signInEntryRequestsLaunch(std::wstring_view runCommand,
    const std::vector<unsigned char>& startupApproved, std::wstring_view executable) noexcept;

[[nodiscard]] SignInLaunchApi nativeSignInLaunchApi();

// What the service control handler sees. It owns no thread, so holding it for a
// moment can never make the handler wait for a launch.
class SignInQueue final {
public:
    void signedIn(DWORD session) noexcept;

private:
    friend class SignInLauncher;
    struct Request {
        DWORD session{0U};
        std::chrono::steady_clock::time_point due{};
        unsigned attempts{0U};
        SignInLaunchAttempt last;
    };
    std::mutex mutex_;
    std::condition_variable_any wake_;
    std::deque<Request> requests_;
    // Being started right now, so in no other place of the queue.
    std::optional<DWORD> launching_;
};

class SignInLauncher final {
public:
    static constexpr unsigned MaximumAttempts = 60U;

    explicit SignInLauncher(SignInLaunchApi api,
        std::chrono::milliseconds retryDelay = std::chrono::milliseconds(500));

    // Starts the worker, which first looks for sign-ins older than the service.
    // Give the queue to the control handler before this, so that none falls
    // between that look and the first notification.
    void start();

    [[nodiscard]] const std::shared_ptr<SignInQueue>& queue() const noexcept { return queue_; }

private:
    void run(std::stop_token stop);

    SignInLaunchApi api_;
    std::chrono::milliseconds retryDelay_;
    std::shared_ptr<SignInQueue> queue_{std::make_shared<SignInQueue>()};
    std::jthread worker_;
};

} // namespace devour::agent
