#include "agent/linux/LinuxUserspaceProcessApi.h"

#if defined(__linux__)

#include "agent/linux/LinuxOpenVpnLogReadiness.h"
#include "agent/linux/LinuxTunnelInterfaceApi.h"

#include <openssl/evp.h>

#include <fcntl.h>
#include <linux/capability.h>
#include <poll.h>
#include <signal.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <unistd.h>

#include <algorithm>
#include <array>
#include <cerrno>
#include <chrono>
#include <climits>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <limits>
#include <memory>
#include <mutex>
#include <optional>
#include <ranges>
#include <span>
#include <string>
#include <string_view>
#include <thread>
#include <utility>
#include <vector>

namespace devour::agent {
namespace {

constexpr int ConfigurationDescriptor = 3;
constexpr std::size_t MaximumCapturedLogBytes = 64U * 1024U;
constexpr std::size_t MaximumLogDrainReadAttempts = 16U;
constexpr std::chrono::milliseconds StopGrace{3000};
constexpr std::chrono::milliseconds QuiesceGrace{500};
constexpr unsigned int MaximumInterruptedAttempts = 16U;

class FileDescriptor final {
public:
    FileDescriptor() noexcept = default;
    explicit FileDescriptor(const int descriptor) noexcept
        : descriptor_(descriptor)
    {
    }
    FileDescriptor(const FileDescriptor&) = delete;
    FileDescriptor& operator=(const FileDescriptor&) = delete;
    FileDescriptor(FileDescriptor&& other) noexcept
        : descriptor_(std::exchange(other.descriptor_, -1))
    {
    }
    FileDescriptor& operator=(FileDescriptor&& other) noexcept
    {
        if (this != &other) {
            reset(std::exchange(other.descriptor_, -1));
        }
        return *this;
    }
    ~FileDescriptor() { reset(); }

    [[nodiscard]] int get() const noexcept { return descriptor_; }
    [[nodiscard]] explicit operator bool() const noexcept
    {
        return descriptor_ >= 0;
    }
    [[nodiscard]] int release() noexcept
    {
        return std::exchange(descriptor_, -1);
    }
    void reset(const int descriptor = -1) noexcept
    {
        if (descriptor_ >= 0) {
            (void)close(descriptor_);
        }
        descriptor_ = descriptor;
    }

private:
    int descriptor_{-1};
};

[[nodiscard]] bool xrayReadinessResponse(const std::string& path, const pid_t process) noexcept
{
    sockaddr_un address{};
    if (path.size() >= sizeof(address.sun_path)) return false;
    address.sun_family = AF_UNIX;
    std::ranges::copy(path, address.sun_path);
    const FileDescriptor socketFd(socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0));
    if (!socketFd || connect(socketFd.get(), reinterpret_cast<const sockaddr*>(&address), sizeof(address)) != 0) {
        return false;
    }
    ucred peer{};
    socklen_t peerSize = sizeof(peer);
    if (getsockopt(socketFd.get(), SOL_SOCKET, SO_PEERCRED, &peer, &peerSize) != 0 ||
        peerSize != sizeof(peer) || peer.pid != process || peer.uid != geteuid()) {
        return false;
    }
    // The pinned Xray child sends this fixed request through its TLS-verified
    // outbound chain. The local socket cannot resolve or reach the public host.
    constexpr std::string_view request =
        "GET http://cp.cloudflare.com/generate_204 HTTP/1.1\r\n"
        "Host: cp.cloudflare.com\r\nConnection: close\r\n\r\n";
    if (send(socketFd.get(), request.data(), request.size(), MSG_NOSIGNAL) !=
        static_cast<ssize_t>(request.size())) {
        return false;
    }
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(2);
    std::array<char, 256U> line{};
    std::size_t length = 0;
    while (length < line.size()) {
        const auto remaining = std::chrono::duration_cast<std::chrono::milliseconds>(
            deadline - std::chrono::steady_clock::now());
        pollfd event{.fd = socketFd.get(), .events = POLLIN, .revents = 0};
        if (remaining.count() <= 0 || poll(&event, 1, static_cast<int>(remaining.count())) <= 0) break;
        const auto count = recv(socketFd.get(), line.data() + length, line.size() - length, 0);
        if (count <= 0) break;
        length += static_cast<std::size_t>(count);
        const std::string_view response(line.data(), length);
        if (const auto end = response.find("\r\n"); end != std::string_view::npos) {
            const auto status = response.substr(0, end);
            return status.starts_with("HTTP/1.1 204 ") || status.starts_with("HTTP/1.0 204 ");
        }
    }
    return false;
}

class ConfigurationAlias final {
public:
    ConfigurationAlias() noexcept = default;
    ConfigurationAlias(std::string directory, std::string path) noexcept
        : directory_(std::move(directory)), path_(std::move(path))
    {
    }
    ConfigurationAlias(const ConfigurationAlias&) = delete;
    ConfigurationAlias& operator=(const ConfigurationAlias&) = delete;
    ConfigurationAlias(ConfigurationAlias&& other) noexcept
        : directory_(std::exchange(other.directory_, {}))
        , path_(std::exchange(other.path_, {}))
    {
    }
    ConfigurationAlias& operator=(ConfigurationAlias&& other) noexcept
    {
        if (this != &other) {
            reset();
            directory_ = std::exchange(other.directory_, {});
            path_ = std::exchange(other.path_, {});
        }
        return *this;
    }
    ~ConfigurationAlias() { reset(); }

    [[nodiscard]] const std::string& path() const noexcept { return path_; }
    [[nodiscard]] explicit operator bool() const noexcept
    {
        return !directory_.empty() && !path_.empty();
    }

private:
    void reset() noexcept
    {
        if (!path_.empty()) {
            (void)unlink(path_.c_str());
            path_.clear();
        }
        if (!directory_.empty()) {
            (void)rmdir(directory_.c_str());
            directory_.clear();
        }
    }

    std::string directory_;
    std::string path_;
};

[[nodiscard]] std::optional<ConfigurationAlias> makeConfigurationAlias(
    const std::string_view extension) noexcept
{
    if (extension.empty()) {
        return ConfigurationAlias{};
    }
    if (extension != ".yaml") {
        return std::nullopt;
    }
    std::array<char, 32U> pattern{};
    constexpr std::string_view Template = "/tmp/devour-engine-XXXXXX";
    std::copy(Template.begin(), Template.end(), pattern.begin());
    char* created = mkdtemp(pattern.data());
    if (created == nullptr || chmod(created, S_IRWXU) != 0) {
        if (created != nullptr) {
            (void)rmdir(created);
        }
        return std::nullopt;
    }
    std::string directory(created);
    std::string path = directory + "/configuration" +
        std::string(extension);
    if (symlink("/proc/self/fd/3", path.c_str()) != 0) {
        (void)rmdir(directory.c_str());
        return std::nullopt;
    }
    return ConfigurationAlias(std::move(directory), std::move(path));
}

[[nodiscard]] bool exactWrite(
    const int descriptor,
    const std::span<const std::uint8_t> value) noexcept
{
    std::size_t offset = 0U;
    while (offset < value.size()) {
        const ssize_t written = write(
            descriptor, value.data() + offset, value.size() - offset);
        if (written > 0) {
            offset += static_cast<std::size_t>(written);
            continue;
        }
        if (written < 0 && errno == EINTR) {
            continue;
        }
        return false;
    }
    return true;
}

[[nodiscard]] std::optional<FileDescriptor> makeSealedConfiguration(
    const profile::SecretBytes& configuration) noexcept
{
#if defined(SYS_memfd_create)
    const int descriptor = static_cast<int>(syscall(
        SYS_memfd_create, "devour-engine-config",
        static_cast<unsigned int>(MFD_CLOEXEC | MFD_ALLOW_SEALING)));
    FileDescriptor file(descriptor);
    if (!file || configuration.size() == 0U ||
        !exactWrite(file.get(), configuration.bytes()) ||
        lseek(file.get(), 0, SEEK_SET) != 0 ||
        fcntl(
            file.get(), F_ADD_SEALS,
            F_SEAL_WRITE | F_SEAL_GROW | F_SEAL_SHRINK | F_SEAL_SEAL) != 0) {
        return std::nullopt;
    }
    return std::optional<FileDescriptor>(std::move(file));
#else
    static_cast<void>(configuration);
    return std::nullopt;
#endif
}

[[nodiscard]] std::optional<std::array<std::uint8_t, 32U>> fileSha256(
    const int descriptor) noexcept
{
    std::unique_ptr<EVP_MD_CTX, decltype(&EVP_MD_CTX_free)> context(
        EVP_MD_CTX_new(), &EVP_MD_CTX_free);
    if (!context || EVP_DigestInit_ex(context.get(), EVP_sha256(), nullptr) !=
            1) {
        return std::nullopt;
    }
    std::array<std::uint8_t, 32U * 1024U> buffer{};
    off_t offset = 0;
    for (;;) {
        const ssize_t count = pread(
            descriptor, buffer.data(), buffer.size(), offset);
        if (count > 0) {
            if (EVP_DigestUpdate(
                    context.get(), buffer.data(),
                    static_cast<std::size_t>(count)) != 1) {
                return std::nullopt;
            }
            offset += count;
            continue;
        }
        if (count < 0 && errno == EINTR) {
            continue;
        }
        if (count < 0) {
            return std::nullopt;
        }
        break;
    }
    std::array<std::uint8_t, 32U> digest{};
    unsigned int digestBytes = 0U;
    if (EVP_DigestFinal_ex(
            context.get(), digest.data(), &digestBytes) != 1 ||
        digestBytes != digest.size()) {
        return std::nullopt;
    }
    return digest;
}

[[nodiscard]] std::optional<std::array<std::uint8_t, 32U>> parseSha256(
    const std::string_view encoded) noexcept
{
    if (encoded.size() != 64U) {
        return std::nullopt;
    }
    const auto nibble = [](const char character) -> std::optional<std::uint8_t> {
        if (character >= '0' && character <= '9') {
            return static_cast<std::uint8_t>(character - '0');
        }
        if (character >= 'a' && character <= 'f') {
            return static_cast<std::uint8_t>(character - 'a' + 10);
        }
        return std::nullopt;
    };
    std::array<std::uint8_t, 32U> digest{};
    for (std::size_t index = 0U; index < digest.size(); ++index) {
        const auto high = nibble(encoded[index * 2U]);
        const auto low = nibble(encoded[(index * 2U) + 1U]);
        if (!high || !low) {
            return std::nullopt;
        }
        digest[index] = static_cast<std::uint8_t>((*high << 4U) | *low);
    }
    return digest;
}

[[nodiscard]] std::optional<FileDescriptor> openVerifiedExecutable(
    const LinuxUserspaceProcessConfiguration& configuration) noexcept
{
    if (!isValidLinuxUserspaceProcessConfiguration(configuration)) {
        return std::nullopt;
    }
    const std::string path = configuration.executablePath.string();
    FileDescriptor executable(open(
        path.c_str(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW));
    struct stat status {};
    if (!executable || fstat(executable.get(), &status) != 0 ||
        !S_ISREG(status.st_mode) || status.st_uid != 0U ||
        (status.st_mode & (S_IWGRP | S_IWOTH)) != 0 ||
        (status.st_mode & S_IXUSR) == 0 || status.st_size <= 0) {
        return std::nullopt;
    }
    const auto expected = parseSha256(configuration.expectedSha256);
    const auto actual = fileSha256(executable.get());
    if (!expected || !actual || *expected != *actual) {
        return std::nullopt;
    }
    return std::optional<FileDescriptor>(std::move(executable));
}

[[nodiscard]] int openPidDescriptor(const pid_t process) noexcept
{
#if defined(SYS_pidfd_open)
    return static_cast<int>(syscall(SYS_pidfd_open, process, 0U));
#else
    static_cast<void>(process);
    return -1;
#endif
}

[[nodiscard]] bool dropResolverStateReadCapability() noexcept
{
    // Resolve1's private per-link state is read by the agent only. Keep
    // uid 0 exec from reacquiring this capability through the bounding set.
    if (prctl(PR_SET_NO_NEW_PRIVS, 1L, 0L, 0L, 0L) != 0) return false;
    __user_cap_header_struct header{_LINUX_CAPABILITY_VERSION_3, 0};
    __user_cap_data_struct caps[_LINUX_CAPABILITY_U32S_3]{};
    if (syscall(SYS_capget, &header, caps) != 0) return false;

    constexpr auto bit = 1U << CAP_DAC_READ_SEARCH;
    caps[0].effective &= ~bit;
    caps[0].permitted &= ~bit;
    caps[0].inheritable &= ~bit;
    return syscall(SYS_capset, &header, caps) == 0;
}

void markDescriptorsCloseOnExec(const int first) noexcept
{
#if defined(SYS_close_range) && defined(CLOSE_RANGE_CLOEXEC)
    if (syscall(
            SYS_close_range, static_cast<unsigned int>(first), UINT_MAX,
            static_cast<unsigned int>(CLOSE_RANGE_CLOEXEC)) == 0) {
        return;
    }
#endif
    struct rlimit limit {};
    const rlim_t fallback = 4096U;
    const rlim_t maximum = getrlimit(RLIMIT_NOFILE, &limit) == 0
        ? std::min<rlim_t>(limit.rlim_cur, 65536U)
        : fallback;
    for (int descriptor = first;
         static_cast<rlim_t>(descriptor) < maximum; ++descriptor) {
        const int flags = fcntl(descriptor, F_GETFD);
        if (flags >= 0) {
            (void)fcntl(descriptor, F_SETFD, flags | FD_CLOEXEC);
        }
    }
}

[[nodiscard]] bool processExited(
    const pid_t process, const int pidDescriptor) noexcept
{
    if (pidDescriptor >= 0) {
        pollfd descriptor{
            .fd = pidDescriptor,
            .events = POLLIN,
            .revents = 0,
        };
        return poll(&descriptor, 1U, 0) > 0 &&
            (descriptor.revents & POLLIN) != 0;
    }
    siginfo_t information{};
    for (;;) {
        if (waitid(
                P_PID, static_cast<id_t>(process), &information,
                WEXITED | WNOHANG | WNOWAIT) == 0) {
            return information.si_pid == process;
        }
        if (errno != EINTR) {
            return errno == ECHILD;
        }
    }
}

struct ProcessState {
    std::uint64_t token{0U};
    pid_t process{-1};
    FileDescriptor pidDescriptor;
    FileDescriptor logDescriptor;
    ConfigurationAlias configurationAlias;
    LinuxUserspaceReadyLogFormat readyLogFormat{LinuxUserspaceReadyLogFormat::Marker};
    LinuxOpenVpnLogReadiness openVpnReadiness;
    std::vector<std::string> markers;
    std::vector<bool> observedMarkers;
    std::string logBuffer;
    bool ready{false};
    bool readyImpliesAuthenticated{false};
    bool quiesceRequested{false};
    bool exitObserved{false};
    bool reaped{false};
    // Initial authentication and current probe evidence belong to this child.
    std::string authenticationMessage;
    std::string failedProbeMessage;
    std::string authenticationLine;
    bool authenticationLineOverflow{false};
    bool authenticationObserved{false};
    unsigned int consecutiveProbeFailures{0U};
    bool privateProbeFailed{false};
    std::optional<std::chrono::steady_clock::time_point> lastProbeSuccess;
    std::string xrayReadinessSocket;
    std::chrono::steady_clock::time_point nextReadinessCheck{};
};

constexpr std::size_t MaximumAuthenticationLineBytes = 4096U;
// Xray's serial observatory probes are at least 30 seconds apart.
constexpr unsigned int ConfirmedProbeFailures = 3U;
constexpr auto ProbeSuccessLifetime = std::chrono::seconds(40);
constexpr auto ProbeConfirmationInterval = std::chrono::seconds(30);

void recordProbeSuccess(ProcessState& state) noexcept
{
    state.authenticationObserved = true;
    state.consecutiveProbeFailures = 0U;
    state.privateProbeFailed = false;
    state.lastProbeSuccess = std::chrono::steady_clock::now();
}

// Complete lines only: a partial read can never satisfy the exact-line
// classifier, and an overlong line is discarded through its newline.
void observeAuthentication(ProcessState& state, std::string_view chunk) noexcept try
{
    if (state.authenticationMessage.empty() ||
        (state.authenticationObserved && state.failedProbeMessage.empty())) {
        return;
    }
    while (!chunk.empty()) {
        const auto newline = chunk.find('\n');
        const auto part = chunk.substr(0U, newline);
        if (state.authenticationLineOverflow ||
            state.authenticationLine.size() + part.size() > MaximumAuthenticationLineBytes) {
            state.authenticationLine.clear();
            state.authenticationLineOverflow = true;
        } else {
            state.authenticationLine.append(part);
        }
        if (newline == std::string_view::npos) {
            return;
        }
        if (!state.authenticationLineOverflow &&
            isLinuxUserspaceAuthenticationLogLine(
                state.authenticationLine, state.authenticationMessage)) {
            recordProbeSuccess(state);
        } else if (!state.authenticationLineOverflow && state.authenticationObserved) {
            const auto failure = linuxUserspaceProbeFailureDetail(state.authenticationLine, state.failedProbeMessage);
            if (!failure.empty()) {
                state.lastProbeSuccess.reset();
                // Without the independent private probe, only Xray's entry dial failure
                // can distinguish an unavailable entry from a slow or failed probe host.
                constexpr std::string_view entryDialFailure =
                    "with outbound handler report underlying connection failed > "
                    "app/observatory: underlying connection error > "
                    "app/proxyman/outbound: failed to process outbound traffic > "
                    "proxy/vless/outbound: failed to find an available destination";
                if (!state.xrayReadinessSocket.empty() || failure.find(entryDialFailure) != std::string_view::npos) {
                    state.consecutiveProbeFailures = std::min(state.consecutiveProbeFailures + 1U, ConfirmedProbeFailures);
                } else if (state.consecutiveProbeFailures < ConfirmedProbeFailures) {
                    state.consecutiveProbeFailures = 0U;
                }
            }
        }
        state.authenticationLine.clear();
        state.authenticationLineOverflow = false;
        chunk.remove_prefix(newline + 1U);
    }
}
catch (...) {
    state.authenticationLine.clear();
    state.authenticationLineOverflow = true;
}

enum class ProcessObservation {
    Running,
    Stopped,
    Exited,
    Failed,
};

// Never consume a stop or exit notification here: the owning token and child
// identity remain available for subsequent emergency retries and normal stop.
[[nodiscard]] ProcessObservation observeForQuiesce(ProcessState& state) noexcept
{
    if (state.exitObserved || state.reaped) {
        return ProcessObservation::Exited;
    }
    for (unsigned int attempt = 0U; attempt < MaximumInterruptedAttempts; ++attempt) {
        siginfo_t information{};
        if (waitid(P_PID, static_cast<id_t>(state.process), &information,
                WEXITED | WSTOPPED | WNOHANG | WNOWAIT) == 0) {
            if (information.si_pid == 0) {
                return ProcessObservation::Running;
            }
            if (information.si_pid != state.process) {
                return ProcessObservation::Failed;
            }
            if (information.si_code == CLD_EXITED ||
                information.si_code == CLD_KILLED ||
                information.si_code == CLD_DUMPED) {
                state.exitObserved = true;
                return ProcessObservation::Exited;
            }
            return information.si_code == CLD_STOPPED
                ? ProcessObservation::Stopped : ProcessObservation::Failed;
        }
        if (errno == EINTR) {
            continue;
        }
        // ECHILD alone is not proof of exit: a reused numeric PID must never
        // become a signal target. An existing pidfd still identifies the child.
        if (errno == ECHILD && state.pidDescriptor) {
            pollfd descriptor{state.pidDescriptor.get(), POLLIN, 0};
            for (unsigned int pollAttempt = 0U;
                 pollAttempt < MaximumInterruptedAttempts; ++pollAttempt) {
                const int result = poll(&descriptor, 1U, 0);
                if (result > 0 && (descriptor.revents & POLLIN) != 0) {
                    state.exitObserved = true;
                    return ProcessObservation::Exited;
                }
                if (result < 0 && errno == EINTR) {
                    continue;
                }
                break;
            }
        }
        return ProcessObservation::Failed;
    }
    return ProcessObservation::Failed;
}

[[nodiscard]] bool quiesceProcess(ProcessState& state) noexcept try
{
    state.quiesceRequested = true;
    state.ready = false;
    if (state.process <= 1) {
        return false;
    }
    const auto observed = observeForQuiesce(state);
    if (observed == ProcessObservation::Exited) {
        return true;
    }
    if (observed == ProcessObservation::Failed) {
        return false;
    }
    pid_t group = -1;
    for (unsigned int attempt = 0U; attempt < MaximumInterruptedAttempts; ++attempt) {
        group = getpgid(state.process);
        if (group >= 0 || errno != EINTR) {
            break;
        }
    }
    if (group != state.process) {
        return observeForQuiesce(state) == ProcessObservation::Exited;
    }
    bool signaled = false;
    for (unsigned int attempt = 0U; attempt < MaximumInterruptedAttempts; ++attempt) {
        if (kill(-state.process, SIGSTOP) == 0) {
            signaled = true;
            break;
        }
        if (errno != EINTR) {
            break;
        }
    }
    if (!signaled) {
        return observeForQuiesce(state) == ProcessObservation::Exited;
    }
    const auto deadline = std::chrono::steady_clock::now() + QuiesceGrace;
    for (;;) {
        const auto current = observeForQuiesce(state);
        if (current == ProcessObservation::Stopped || current == ProcessObservation::Exited) {
            return true;
        }
        if (current == ProcessObservation::Failed ||
            std::chrono::steady_clock::now() >= deadline) {
            return false;
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(10));
    }
}
catch (...) {
    return false;
}

void observeMarkers(ProcessState& state) noexcept
{
    for (std::size_t index = 0U; index < state.markers.size(); ++index) {
        if (!state.observedMarkers[index] &&
            state.logBuffer.find(state.markers[index]) != std::string::npos) {
            state.observedMarkers[index] = true;
        }
    }
    state.ready = std::ranges::all_of(
        state.observedMarkers, [](const bool value) { return value; });
}

void drainLogs(ProcessState& state) noexcept
{
    std::array<char, 4096U> buffer{};
    // This runs under the process-state mutex. Limit both successful reads
    // and EINTR retries so a continuously logging child cannot starve stop
    // or emergency quiesce. Any remaining output is drained next time.
    for (std::size_t attempt = 0U; attempt < MaximumLogDrainReadAttempts; ++attempt) {
        const ssize_t count = read(
            state.logDescriptor.get(), buffer.data(), buffer.size());
        if (count > 0) {
            const std::string_view chunk(buffer.data(), static_cast<std::size_t>(count));
            if (state.readyLogFormat == LinuxUserspaceReadyLogFormat::OpenVpnMachineReadable) {
                state.openVpnReadiness.consumeChunk(chunk);
                state.ready = state.openVpnReadiness.ready();
                continue;
            }
            try {
                observeAuthentication(state, chunk);
                state.logBuffer.append(chunk);
                if (state.logBuffer.size() > MaximumCapturedLogBytes) {
                    state.logBuffer.erase(
                        0U,
                        state.logBuffer.size() - MaximumCapturedLogBytes);
                }
                observeMarkers(state);
            } catch (...) {
                state.ready = false;
                return;
            }
            continue;
        }
        if (count < 0 && errno == EINTR) {
            continue;
        }
        return;
    }
}

[[nodiscard]] bool reapProcess(
    const pid_t process,
    const int pidDescriptor,
    const std::chrono::milliseconds timeout) noexcept
{
    const auto reapIfExited = [&]() noexcept {
        if (!processExited(process, pidDescriptor)) {
            return false;
        }
        int status = 0;
        pid_t result = -1;
        do {
            result = waitpid(process, &status, 0);
        } while (result < 0 && errno == EINTR);
        return result == process || (result < 0 && errno == ECHILD);
    };
    if (reapIfExited()) {
        return true;
    }
    const auto deadline = std::chrono::steady_clock::now() + timeout;
    while (std::chrono::steady_clock::now() < deadline) {
        if (reapIfExited()) {
            return true;
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(20));
    }
    return false;
}

[[nodiscard]] bool terminate(ProcessState& state) noexcept
{
    // stopAll can retain this entry when another child failed cleanup. Never
    // address the numeric PID again after this exact child has been reaped.
    if (state.reaped) {
        return true;
    }
    bool signaled = true;
    if (!state.exitObserved && !processExited(state.process, state.pidDescriptor.get())) {
        // A stopped child cannot run a SIGTERM handler. SIGKILL terminates it
        // without ever resuming forwarding or closing TUN before guard setup.
        const int result = state.quiesceRequested
            ? kill(-state.process, SIGKILL) : kill(-state.process, SIGTERM);
        if (result != 0 && errno != ESRCH) {
            signaled = false;
        }
    }
    bool reaped = reapProcess(
        state.process, state.pidDescriptor.get(), StopGrace);
    if (!reaped && !state.exitObserved) {
        if (kill(-state.process, SIGKILL) != 0 && errno != ESRCH) {
            signaled = false;
        }
        reaped = reapProcess(
            state.process, state.pidDescriptor.get(),
            std::chrono::milliseconds(1000));
    }
    if (reaped) {
        state.exitObserved = true;
        state.reaped = true;
        state.pidDescriptor.reset();
        state.logDescriptor.reset();
    }
    return signaled && reaped;
}

class LinuxUserspaceProcessApi final : public ILinuxUserspaceProcessApi {
public:
    ~LinuxUserspaceProcessApi() override { (void)stopAll(); }

    std::optional<LinuxUserspaceProcessStart> start(
        const LinuxUserspaceProcessConfiguration& configuration,
        profile::SecretBytes secretConfiguration) override
    {
        std::scoped_lock lock(mutex_);
        if (!states_.empty() ||
            secretConfiguration.size() == 0U ||
            secretConfiguration.size() > configuration.maximumConfigurationBytes) {
            return std::nullopt;
        }
        if (!configuration.xrayReadinessSocket.empty()) {
            // An exited child may leave its socket name after a crash. This
            // path belongs to the runtime's private directory, and there is no
            // live child when the process API opens a new binding.
            (void)unlink(configuration.xrayReadinessSocket.c_str());
        }
        auto executable = openVerifiedExecutable(configuration);
        if (executable && executable->get() <= ConfigurationDescriptor) {
            // Child setup reserves descriptor 3 for the sealed configuration.
            // Keep the exact verified open file above it: dup2(config, 3)
            // must never replace the descriptor later passed to fexecve.
            const int relocated = fcntl(
                executable->get(), F_DUPFD_CLOEXEC,
                ConfigurationDescriptor + 1);
            if (relocated < 0) {
                return std::nullopt;
            }
            executable->reset(relocated);
        }
        auto config = makeSealedConfiguration(secretConfiguration);
        auto configurationAlias = makeConfigurationAlias(
            configuration.configurationFileExtension);
        FileDescriptor nullInput(open(
            "/dev/null", O_RDONLY | O_CLOEXEC | O_NOFOLLOW));
        std::array<int, 2U> pipeDescriptors{-1, -1};
        if (!executable || !config || !configurationAlias || !nullInput ||
            pipe2(pipeDescriptors.data(), O_CLOEXEC) != 0) {
            return std::nullopt;
        }
        FileDescriptor logRead(pipeDescriptors[0]);
        FileDescriptor logWrite(pipeDescriptors[1]);
        const int readFlags = fcntl(logRead.get(), F_GETFL);
        if (readFlags < 0 ||
            fcntl(logRead.get(), F_SETFL, readFlags | O_NONBLOCK) != 0) {
            return std::nullopt;
        }

        std::vector<std::string> argumentStorage;
        argumentStorage.reserve(configuration.arguments.size() + 1U);
        argumentStorage.emplace_back("devour-vpn-engine");
        bool usedConfigurationAlias = false;
        for (const std::string& argument : configuration.arguments) {
            if (*configurationAlias && argument == "/proc/self/fd/3") {
                argumentStorage.push_back(configurationAlias->path());
                usedConfigurationAlias = true;
            } else {
                argumentStorage.push_back(argument);
            }
        }
        if (*configurationAlias && !usedConfigurationAlias) {
            return std::nullopt;
        }
        std::vector<char*> arguments;
        arguments.reserve(argumentStorage.size() + 1U);
        for (std::string& argument : argumentStorage) {
            arguments.push_back(argument.data());
        }
        arguments.push_back(nullptr);
        std::array<char*, 7U> environment{
            const_cast<char*>("PATH=/usr/sbin:/usr/bin"),
            const_cast<char*>("LANG=C.UTF-8"),
            const_cast<char*>("LC_ALL=C.UTF-8"),
            const_cast<char*>("HYSTERIA_DISABLE_UPDATE_CHECK=1"),
            const_cast<char*>("LOG_LEVEL=verbose"),
            configuration.ownedTunnelInterface == "DevourHy2"
                ? const_cast<char*>("DEVOUR_AGENT_OWNS_ROUTING=1") : nullptr,
            nullptr,
        };

        const auto tunnel = configuration.ownedTunnelInterface.empty() ? std::nullopt
            : createLinuxOwnedTun(configuration.ownedTunnelInterface);
        if (!configuration.ownedTunnelInterface.empty() && !tunnel) return std::nullopt;

        const pid_t parent = getpid();
        const pid_t child = fork();
        if (child < 0) {
            return std::nullopt;
        }
        if (child == 0) {
            if (prctl(PR_SET_PDEATHSIG, SIGKILL) != 0 ||
                getppid() != parent || setpgid(0, 0) != 0 ||
                !dropResolverStateReadCapability() ||
                dup2(nullInput.get(), STDIN_FILENO) < 0 ||
                dup2(logWrite.get(), STDOUT_FILENO) < 0 ||
                dup2(logWrite.get(), STDERR_FILENO) < 0 ||
                dup2(config->get(), ConfigurationDescriptor) < 0 ||
                fcntl(ConfigurationDescriptor, F_SETFD, 0) != 0) {
                _exit(126);
            }
            markDescriptorsCloseOnExec(ConfigurationDescriptor + 1);
            fexecve(executable->get(), arguments.data(), environment.data());
            _exit(errno == ENOENT ? 127 : 126);
        }

        (void)setpgid(child, child);
        logWrite.reset();
        executable->reset();
        config->reset();
        nullInput.reset();
        ProcessState state{
            .token = nextToken_++,
            .process = child,
            .pidDescriptor = FileDescriptor(openPidDescriptor(child)),
            .logDescriptor = std::move(logRead),
            .configurationAlias = std::move(*configurationAlias),
            .readyLogFormat = configuration.readyLogFormat,
            .openVpnReadiness = {},
            .markers = configuration.readyLogMarkers,
            .observedMarkers =
                std::vector<bool>(configuration.readyLogMarkers.size()),
            .logBuffer = {},
            .ready = false,
            .readyImpliesAuthenticated =
                configuration.readyImpliesAuthenticated,
            .authenticationMessage = configuration.authenticatedLogMessage,
            .failedProbeMessage = configuration.failedProbeLogMessage,
            .xrayReadinessSocket = configuration.xrayReadinessSocket,
            .nextReadinessCheck = std::chrono::steady_clock::now() + std::chrono::seconds(1),
        };

        const auto deadline = std::chrono::steady_clock::now() +
            configuration.startupTimeout;
        while (std::chrono::steady_clock::now() < deadline) {
            drainLogs(state);
            if (state.ready &&
                !processExited(state.process, state.pidDescriptor.get())) {
                if (tunnel && findLinuxOwnedTunnelLink(tunnel->name, deadline) != tunnel) {
                    if (!terminate(state)) states_.push_back(std::move(state));
                    return std::nullopt;
                }
                const std::uint64_t token = state.token;
                state.logBuffer.clear();
                states_.push_back(std::move(state));
                return LinuxUserspaceProcessStart{.token = token};
            }
            if (processExited(state.process, state.pidDescriptor.get())) {
                (void)reapProcess(
                    state.process, state.pidDescriptor.get(),
                    std::chrono::milliseconds::zero());
                // Engine output may echo configuration: report only the last
                // JSON "msg" (a fixed message in the engine's code).
                drainLogs(state);
                std::string message;
                const auto at = state.logBuffer.rfind("\"msg\":\"");
                if (at != std::string::npos) {
                    for (std::size_t index = at + 7U; index < state.logBuffer.size() &&
                         state.logBuffer[index] != '"' && message.size() < 96U; ++index) {
                        const char character = state.logBuffer[index];
                        message.push_back(character >= 0x20 && character < 0x7f ? character : '?');
                    }
                }
                std::fprintf(stderr, "Devour Linux engine exited before ready: msg=%s\n", message.c_str());
                return std::nullopt;
            }
            pollfd descriptor{
                .fd = state.logDescriptor.get(),
                .events = POLLIN,
                .revents = 0,
            };
            (void)poll(&descriptor, 1U, 50);
        }
        std::fputs("Devour Linux engine readiness timed out\n", stderr);
        if (!terminate(state)) states_.push_back(std::move(state));
        return std::nullopt;
    }

    bool stop(const std::uint64_t token) noexcept override
    {
        std::scoped_lock lock(mutex_);
        const auto state = std::ranges::find(states_, token, &ProcessState::token);
        if (state == states_.end()) {
            return true;
        }
        const bool stopped = terminate(*state);
        if (stopped) {
            states_.erase(state);
        }
        return stopped;
    }

    bool stopAll() noexcept override
    {
        std::scoped_lock lock(mutex_);
        bool stopped = true;
        for (ProcessState& state : states_) {
            stopped = terminate(state) && stopped;
        }
        if (stopped) {
            states_.clear();
        }
        return stopped;
    }

    bool quiesce(const std::uint64_t token) noexcept override
    {
        try {
            std::scoped_lock lock(mutex_);
            const auto state = std::ranges::find(states_, token, &ProcessState::token);
            return state != states_.end() && quiesceProcess(*state);
        } catch (...) {
            return false;
        }
    }

    bool quiesceAll() noexcept override
    {
        try {
            std::scoped_lock lock(mutex_);
            bool quiesced = true;
            for (ProcessState& state : states_) {
                quiesced = quiesceProcess(state) && quiesced;
            }
            return quiesced;
        } catch (...) {
            return false;
        }
    }

    LinuxUserspaceProcessHealth health(
        const std::uint64_t token) noexcept override try
    {
        std::unique_lock lock(mutex_);
        auto state = std::ranges::find(states_, token, &ProcessState::token);
        if (state == states_.end()) {
            return {};
        }
        if (!state->quiesceRequested) {
            drainLogs(*state);
        }
        const auto now = std::chrono::steady_clock::now();
        const bool confirmingFailure = state->consecutiveProbeFailures == ConfirmedProbeFailures;
        if (state->ready && !state->quiesceRequested &&
            (!state->authenticationObserved || confirmingFailure) &&
            !state->xrayReadinessSocket.empty() && now >= state->nextReadinessCheck) {
            const auto pid = state->process;
            const auto path = state->xrayReadinessSocket;
            state->nextReadinessCheck = now +
                (confirmingFailure ? ProbeConfirmationInterval : std::chrono::seconds(5));
            lock.unlock();
            const bool authenticated = xrayReadinessResponse(path, pid);
            lock.lock();
            state = std::ranges::find(states_, token, &ProcessState::token);
            if (state == states_.end()) return {};
            if (!state->quiesceRequested) {
                if (authenticated) {
                    recordProbeSuccess(*state);
                } else if (confirmingFailure && state->consecutiveProbeFailures == ConfirmedProbeFailures) {
                    state->privateProbeFailed = true;
                }
            }
        }
        const bool alive =
            !state->exitObserved && !state->reaped &&
            !processExited(state->process, state->pidDescriptor.get());
        const bool ready = alive && !state->quiesceRequested && state->ready;
        return {
            .alive = alive,
            .ready = ready,
            .authenticated = ready && (state->readyImpliesAuthenticated || state->authenticationObserved),
            .recentProbeSuccess = ready && state->lastProbeSuccess &&
                std::chrono::steady_clock::now() - *state->lastProbeSuccess < ProbeSuccessLifetime,
            .confirmedProbeFailure = ready && state->consecutiveProbeFailures == ConfirmedProbeFailures &&
                (state->xrayReadinessSocket.empty() || state->privateProbeFailed),
        };
    }
    catch (...) {
        return {};
    }

    std::uint32_t trafficJournalProcess() noexcept override
    {
        std::scoped_lock lock(mutex_);
        if (states_.size() != 1U) return 0U;
        const auto& state = states_.front();
        if (state.quiesceRequested || state.exitObserved || state.reaped ||
            processExited(state.process, state.pidDescriptor.get())) return 0U;
        return static_cast<std::uint32_t>(state.process);
    }

private:
    std::mutex mutex_;
    std::vector<ProcessState> states_;
    std::uint64_t nextToken_{1U};
};

} // namespace

std::shared_ptr<ILinuxUserspaceProcessApi> makeLinuxUserspaceProcessApi()
{
    return std::make_shared<LinuxUserspaceProcessApi>();
}

bool verifyLinuxUserspaceExecutableIdentity(
    const std::filesystem::path& executablePath,
    const std::string_view expectedSha256) noexcept
{
    try {
        LinuxUserspaceProcessConfiguration configuration{
            .executablePath = executablePath,
            .expectedSha256 = std::string(expectedSha256),
            .arguments = {"identity-check"},
            .configurationFileExtension = {},
            .readyLogMarkers = {"identity-check"},
            .startupTimeout = std::chrono::seconds(1),
        };
        return openVerifiedExecutable(configuration).has_value();
    } catch (...) {
        return false;
    }
}

} // namespace devour::agent

#endif
