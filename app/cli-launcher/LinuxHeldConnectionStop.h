#pragma once

#include <atomic>
#include <csignal>
#include <cstdlib>
#include <poll.h>
#include <string_view>
#include <sys/stat.h>
#include <unistd.h>

namespace devour::cli_launcher {

inline constexpr int LinuxHeldStopSignals[] = {SIGINT, SIGTERM, SIGHUP};
inline constexpr char LinuxHeldInputEnvironment[] = "DEVOUR_INTERNAL_CLI_HELD_INPUT";

// Devour receives terminal signals directly. The launcher also closes this
// pipe when it receives a signal, and the kernel closes it if the launcher dies.
class LinuxHeldConnectionStop {
public:
    [[nodiscard]] bool arm() noexcept
    {
        struct sigaction stop {};
        stop.sa_handler = onSignal;
        sigemptyset(&stop.sa_mask);
        sigset_t stopSignals;
        sigemptyset(&stopSignals);
        for (const int signal : LinuxHeldStopSignals) {
            sigaddset(&stopSignals, signal);
            if (sigaction(signal, &stop, nullptr) != 0) return false;
        }
        // A terminal or output reader can disappear before cleanup is printed.
        struct sigaction ignore {};
        ignore.sa_handler = SIG_IGN;
        sigemptyset(&ignore.sa_mask);
        if (sigaction(SIGPIPE, &ignore, nullptr) != 0 ||
            sigprocmask(SIG_UNBLOCK, &stopSignals, nullptr) != 0) return false;
        const char* inputKind = std::getenv(LinuxHeldInputEnvironment);
        watchStdin_ = inputKind != nullptr && std::string_view(inputKind) == "1";
        if (!watchStdin_) return true;
        struct stat input {};
        return fstat(STDIN_FILENO, &input) == 0 && S_ISFIFO(input.st_mode);
    }

    [[nodiscard]] bool requested() const noexcept
    {
        if (signaled_.load(std::memory_order_relaxed)) return true;
        if (!watchStdin_) return false;
        struct pollfd input {STDIN_FILENO, 0, 0};
        return poll(&input, 1, 0) > 0 && (input.revents & (POLLHUP | POLLERR | POLLNVAL)) != 0;
    }

private:
    static void onSignal(int) noexcept { signaled_.store(true, std::memory_order_relaxed); }

    static_assert(std::atomic_bool::is_always_lock_free);
    static inline std::atomic_bool signaled_{false};
    bool watchStdin_{false};
};

} // namespace devour::cli_launcher
