#include "agent/OpenVpnLanSession.h"

#include "agent/OpenVpnLanProfile.h"
#include "diagnostics/DiagnosticLog.h"

#include <openssl/evp.h>

#include <algorithm>
#include <array>
#include <atomic>
#include <condition_variable>
#include <cstdint>
#include <deque>
#include <mutex>
#include <optional>
#include <stdexcept>
#include <thread>
#include <utility>

namespace devour::agent {
namespace {

using Digest = std::array<std::uint8_t, 32U>;
constexpr std::string_view CandidateId = "openvpn-lan";
constexpr std::size_t MaximumRoutesTextBytes = 4096U;

enum class Command { Connect, Disconnect, Release };

std::string_view commandPrefix(const Command command) noexcept
{
    switch (command) {
    case Command::Connect: return "openvpn-lan-connect:";
    case Command::Disconnect: return "openvpn-lan-disconnect:";
    case Command::Release: return "openvpn-lan-release-protection:";
    }
    return {};
}

bool validKey(const Command command, const std::string_view key) noexcept
{
    return isValidOpenVpnLanIdempotencyKey(command == Command::Connect ? OpenVpnLanOperation::Connect :
        command == Command::Disconnect ? OpenVpnLanOperation::Disconnect : OpenVpnLanOperation::ReleaseProtection, key);
}

std::optional<Digest> requestDigest(
    const Command command, const OpenVpnLanConnectRequest* request) noexcept
{
    const std::unique_ptr<EVP_MD_CTX, decltype(&EVP_MD_CTX_free)> context(
        EVP_MD_CTX_new(), EVP_MD_CTX_free);
    if (!context || EVP_DigestInit_ex(context.get(), EVP_sha256(), nullptr) != 1) {
        return std::nullopt;
    }
    const auto append = [&](const std::span<const std::uint8_t> bytes) {
        std::array<std::uint8_t, 8U> length{};
        auto size = static_cast<std::uint64_t>(bytes.size());
        for (std::size_t index = length.size(); index != 0U; --index) {
            length[index - 1U] = static_cast<std::uint8_t>(size & 0xffU);
            size >>= 8U;
        }
        return EVP_DigestUpdate(context.get(), length.data(), length.size()) == 1 &&
            (bytes.empty() || EVP_DigestUpdate(context.get(), bytes.data(), bytes.size()) == 1);
    };
    const auto textBytes = [](const std::string_view value) {
        return std::span(reinterpret_cast<const std::uint8_t*>(value.data()), value.size());
    };
    if (!append(textBytes("Devour.OpenVpnLan.Session.Request.v1")) ||
        !append(textBytes(commandPrefix(command))) ||
        (request && (!append(request->profile.bytes()) ||
                     !append(textBytes(request->routesText)) ||
                     !append(textBytes(request->serverNameOverride))))) {
        return std::nullopt;
    }
    Digest digest{};
    unsigned int size = 0U;
    if (EVP_DigestFinal_ex(context.get(), digest.data(), &size) != 1 ||
        size != digest.size()) return std::nullopt;
    return digest;
}

// Revalidate journal/runtime observations before exposing them over IPC. The
// profile parser performs the authoritative input check before any start.
std::optional<std::vector<std::string>> routeNames(
    const std::span<const WireGuardIpPrefix> routes)
{
    if (!routes.empty() && !isValidOpenVpnLanRoutes(routes)) return std::nullopt;
    std::vector<std::string> names;
    for (const auto& route : routes) {
        const auto& bytes = route.address.bytes;
        names.push_back(std::to_string(bytes[0]) + "." + std::to_string(bytes[1]) + "." +
            std::to_string(bytes[2]) + "." + std::to_string(bytes[3]) + "/" +
            std::to_string(route.prefixLength));
    }
    return names;
}

bool sameRoutes(std::vector<std::string> left, std::vector<std::string> right)
{
    std::sort(left.begin(), left.end());
    std::sort(right.begin(), right.end());
    return left == right;
}

std::string_view startError(const VpnAdapterError error) noexcept
{
    switch (error) {
    case VpnAdapterError::BackendUnavailable: return "lan_unavailable";
    case VpnAdapterError::EndpointResolutionFailure: return "lan_endpoint_unavailable";
    case VpnAdapterError::NetworkGuardFailure: return "lan_protection_failed";
    case VpnAdapterError::NetworkCommitFailure: return "lan_routes_unavailable";
    default: return "lan_start_failed";
    }
}

} // namespace

struct OpenVpnLanSession::State {
    struct ReplayEntry {
        std::string key;
        Digest digest{};
        LocalAgentError error{LocalAgentError::None};
        std::string errorCode;
    };

    explicit State(std::shared_ptr<IOpenVpnLanRuntime> runtimeValue,
                   const OpenVpnLanSessionConfiguration configurationValue)
        : runtime(std::move(runtimeValue)), configuration(configurationValue)
    {
        if (!runtime || !runtime->lanOnly() || runtime->capacity() != 1U ||
            configuration.maximumIdempotencyEntries < 2U ||
            configuration.maximumIdempotencyEntries > 64U ||
            configuration.watchdogInterval < std::chrono::milliseconds(10) ||
            configuration.watchdogInterval > std::chrono::seconds(60)) {
            throw std::invalid_argument("invalid dedicated OpenVPN LAN runtime");
        }
        current.available = true;
        current.error = LocalAgentError::None;
        try {
            const auto recovered = runtime->recover();
            const bool empty = runtime->instances().empty();
            const bool retained = observeRetained();
            if (!recovered.succeeded() || !empty || !retained) {
                current.cleanupRequired = true;
                setError("lan_recovery_failed");
            }
        } catch (...) {
            current.cleanupRequired = true;
            current.protectionRetained = runtime->lanProtectionRetained();
            setError("lan_recovery_failed");
        }
        logState();
    }

    ~State()
    {
        (void)shutdown();
    }

    bool shutdown() noexcept
    {
        try {
            std::scoped_lock stoppingLock(shutdownMutex);
            {
                std::scoped_lock lock(mutex);
                stopped = true;
            }
            stopWatchdog.store(true);
            wake.notify_all();
            if (watchdog.joinable()) watchdog.join();
            std::scoped_lock lock(mutex);
            if (handle != InvalidVpnInstanceHandle || current.cleanupRequired) {
                return cleanup("", current.cleanupRequired);
            }
            // Protection is deliberately not released by service teardown.
            logState();
            return true;
        } catch (...) { return false; }
    }

    void runWatchdog()
    {
        if (!configuration.watchdogEnabled) return;
        watchdog = std::thread([this] {
            std::unique_lock lock(mutex);
            while (!stopWatchdog.load()) {
                wake.wait_for(lock, configuration.watchdogInterval,
                    [this] { return stopWatchdog.load(); });
                if (stopWatchdog.load()) break;
                try { poll(); }
                catch (...) {
                    (void)cleanup("lan_native_unhealthy", false);
                }
            }
        });
    }

    void setError(const std::string_view code,
                  const LocalAgentError error = LocalAgentError::Rejected)
    {
        current.error = code.empty() ? LocalAgentError::None : error;
        current.errorCode = code;
        logState();
    }

    void logState() noexcept
    {
        // Operation 100 is the dedicated LAN session namespace. No request
        // key, route/IP, profile, native message or path enters diagnostics.
        const std::uint64_t connection = current.cleanupRequired ? 2U :
            current.connected ? 1U : stopped ? 3U : 0U;
        const std::array<std::uint64_t, 5U> fields{
            connection, current.protectionRetained ? 1U : 0U,
            current.nativeAuthenticated ? 1U : 0U,
            static_cast<std::uint64_t>(current.error), current.routes.size()};
        if (lastLogged && *lastLogged == fields) return;
        lastLogged = fields;
        using diagnostics::Field;
        diagnostics::record(diagnostics::Event::SessionStateChanged, {
            {Field::Operation, 100U}, {Field::ConnectionState, fields[0]},
            {Field::ProtectionState, fields[1]}, {Field::Ready, fields[2]},
            {Field::AgentError, fields[3]}, {Field::Count, fields[4]},
        });
    }

    OpenVpnLanStatus response(const std::string_view code,
                             const LocalAgentError error = LocalAgentError::Rejected) const
    {
        auto result = current;
        result.error = error;
        result.errorCode = code;
        return result;
    }

    bool observeRetained()
    {
        current.protectionRetained = runtime->lanProtectionRetained();
        const auto names = routeNames(runtime->lanRoutes());
        if (!names || (current.protectionRetained && names->empty())) return false;
        current.routes = *names;
        return true;
    }

    bool cleanup(const std::string_view reason, const bool recover) noexcept
    {
        current.connected = false;
        current.nativeAuthenticated = false;
        acknowledgementPending = false;
        try {
            const auto result = recover ? runtime->recover() : runtime->stopAll();
            const bool empty = runtime->instances().empty();
            const bool retained = observeRetained();
            current.cleanupRequired = !result.succeeded() || !empty || !retained;
            if (current.cleanupRequired) {
                setError("lan_cleanup_required");
                return false;
            }
            handle = InvalidVpnInstanceHandle;
            activeKey.clear();
            current.interfaceLuid = 0U;
            setError(reason);
            return true;
        } catch (...) {
            current.cleanupRequired = true;
            current.protectionRetained = runtime->lanProtectionRetained();
            setError("lan_cleanup_required");
            return false;
        }
    }

    void poll() noexcept
    {
        try { pollObserved(); }
        catch (...) { (void)cleanup("lan_native_unhealthy", false); }
    }

    void pollObserved()
    {
        if (current.cleanupRequired) return;
        if (handle == InvalidVpnInstanceHandle) {
            if (!runtime->instances().empty() || !observeRetained()) {
                (void)cleanup("lan_native_unhealthy", false);
            }
            logState();
            return;
        }
        const auto instances = runtime->instances();
        const auto luid = runtime->interfaceLuid(handle);
        const auto candidate = runtime->candidateId(handle);
        const auto health = runtime->health(handle);
        const auto names = routeNames(runtime->lanRoutes());
        const bool protection = runtime->lanProtectionRetained();
        const bool routes = names && !names->empty() &&
            sameRoutes(*names, current.routes) && runtime->lanRoutesCommitted(handle);
        const bool retainedReadiness = current.connected && !health.peerStatisticsAvailable;
        const bool native = instances.size() == 1U && instances.front().handle == handle &&
            instances.front().candidateId == CandidateId && luid && *luid != 0U &&
            instances.front().interfaceLuid == *luid && *luid == current.interfaceLuid &&
            candidate && *candidate == CandidateId && health.engineHealthy &&
            (health.nativeAuthenticated || retainedReadiness) && !health.hardFailure;
        if (!native || !routes || !protection) {
            (void)cleanup(!protection ? "lan_protection_failed" :
                !routes ? "lan_routes_unavailable" : "lan_native_unhealthy", false);
            return;
        }
        current.connected = true;
        current.nativeAuthenticated = health.nativeAuthenticated;
        current.protectionRetained = true;
        logState();
    }

    auto find(const std::string_view key)
    {
        return std::find_if(replay.begin(), replay.end(),
            [&](const ReplayEntry& entry) { return entry.key == key; });
    }

    bool reserve(std::string key, const Digest& digest)
    {
        if (replay.size() == configuration.maximumIdempotencyEntries) {
            const auto removable = std::find_if(replay.begin(), replay.end(),
                [&](const ReplayEntry& entry) { return entry.key != activeKey; });
            if (removable == replay.end()) return false;
            replay.erase(removable);
        }
        // Reserve before touching the runtime: allocation failure cannot leave
        // an untracked successful start whose retry creates another session.
        replay.push_back({std::move(key), digest, LocalAgentError::None, {}});
        return true;
    }

    OpenVpnLanStatus finish(const std::string_view key, OpenVpnLanStatus result)
    {
        const auto entry = find(key);
        if (entry != replay.end()) {
            entry->error = result.error;
            entry->errorCode = result.errorCode;
        }
        return result;
    }

    std::optional<OpenVpnLanStatus> replayResult(
        const std::string_view key, const Digest& digest)
    {
        const auto entry = find(key);
        if (entry == replay.end()) return std::nullopt;
        if (entry->digest != digest) {
            return response("lan_idempotency_conflict", LocalAgentError::InvalidRequest);
        }
        if (entry->error != LocalAgentError::None) {
            return response(entry->errorCode, entry->error);
        }
        // Never replay a historical 'connected' bit or repeat a mutation.
        poll();
        return current;
    }

    std::shared_ptr<IOpenVpnLanRuntime> runtime;
    OpenVpnLanSessionConfiguration configuration;
    std::mutex mutex;
    std::mutex shutdownMutex;
    std::condition_variable wake;
    OpenVpnLanStatus current;
    VpnInstanceHandle handle{InvalidVpnInstanceHandle};
    std::string activeKey;
    bool acknowledgementPending{false};
    bool stopped{false};
    std::deque<ReplayEntry> replay;
    std::optional<std::array<std::uint64_t, 5U>> lastLogged;
    std::atomic_bool stopWatchdog{false};
    std::thread watchdog;
};

OpenVpnLanSession::OpenVpnLanSession(
    std::shared_ptr<IOpenVpnLanRuntime> runtime,
    const OpenVpnLanSessionConfiguration configuration)
    : state_(std::make_unique<State>(std::move(runtime), configuration))
{
    state_->runWatchdog();
}

OpenVpnLanSession::~OpenVpnLanSession() = default;

OpenVpnLanStatus OpenVpnLanSession::connect(
    OpenVpnLanConnectRequest request, std::string idempotencyKey)
{
    std::scoped_lock lock(state_->mutex);
    if (state_->stopped) return state_->response("lan_unavailable", LocalAgentError::Unavailable);
    if (!validKey(Command::Connect, idempotencyKey) || request.profile.size() == 0U ||
        request.profile.size() > MaximumOpenVpnLanProfileBytes ||
        request.routesText.size() > MaximumRoutesTextBytes ||
        request.serverNameOverride.size() > 253U) {
        return state_->response("lan_invalid_request", LocalAgentError::InvalidRequest);
    }
    try {
        const auto digest = requestDigest(Command::Connect, &request);
        if (!digest) return state_->response("lan_unavailable", LocalAgentError::Unavailable);
        if (auto replay = state_->replayResult(idempotencyKey, *digest)) return *replay;
        // Complete validation before recovery, cleanup, route policy or native
        // startup. Parsing never reads external files or executes directives.
        auto parsed = parseOpenVpnLanProfile(request.profile, request.routesText, request.serverNameOverride);
        if (!state_->reserve(idempotencyKey, *digest)) return state_->response("lan_busy");
        if (!parsed.parsed()) {
            return state_->finish(idempotencyKey,
                state_->response(!parsed.errorCode.empty() && isSafeOpenVpnLanErrorCode(parsed.errorCode)
                    ? std::string_view(parsed.errorCode) : std::string_view("lan_invalid_profile"),
                    LocalAgentError::InvalidRequest));
        }
        const auto names = routeNames(parsed.profile->routes);
        if (!names || names->empty()) {
            return state_->finish(idempotencyKey,
                state_->response("lan_invalid_profile", LocalAgentError::InvalidRequest));
        }
        if (state_->current.cleanupRequired) {
            return state_->finish(idempotencyKey, state_->response("lan_cleanup_required"));
        }
        // A new route set must never silently remove a previously retained
        // destination block. Only the explicit clean release command can do
        // that; even health/cleanup polling is avoided on this rejected start.
        if (state_->current.protectionRetained && !sameRoutes(*names, state_->current.routes)) {
            return state_->finish(idempotencyKey, state_->response("lan_routes_unavailable"));
        }
        state_->poll();
        if (state_->current.cleanupRequired) {
            return state_->finish(idempotencyKey, state_->response("lan_cleanup_required"));
        }
        if (state_->current.protectionRetained && !sameRoutes(*names, state_->current.routes)) {
            return state_->finish(idempotencyKey, state_->response("lan_routes_unavailable"));
        }
        if (state_->handle != InvalidVpnInstanceHandle) {
            return state_->finish(idempotencyKey, state_->response("lan_busy"));
        }
        state_->activeKey = idempotencyKey;
        state_->current.routes = *names;
        // Retain only the typed configuration for this synchronous start.
        // Both the original and parsed credential buffers are zeroing owners.
        const auto started = state_->runtime->startLan(CandidateId,
            std::move(parsed.profile->configuration), parsed.profile->routes);
        if (!started.created()) {
            (void)state_->cleanup(startError(started.error), false);
            return state_->finish(idempotencyKey, state_->current);
        }
        state_->handle = started.handle;
        state_->current.interfaceLuid = state_->runtime->interfaceLuid(started.handle).value_or(0U);
        state_->acknowledgementPending = true;
        state_->setError("");
        state_->poll();
        return state_->finish(idempotencyKey, state_->current);
    } catch (...) {
        // No exception text, source directive, credential or key enters status.
        if (state_->activeKey == idempotencyKey) {
            (void)state_->cleanup("lan_start_failed", false);
            return state_->finish(idempotencyKey, state_->current);
        }
        return state_->finish(idempotencyKey,
            state_->response("lan_unavailable", LocalAgentError::Unavailable));
    }
}

OpenVpnLanStatus OpenVpnLanSession::disconnect(std::string idempotencyKey)
{
    std::scoped_lock lock(state_->mutex);
    if (state_->stopped) return state_->response("lan_unavailable", LocalAgentError::Unavailable);
    if (!validKey(Command::Disconnect, idempotencyKey)) {
        return state_->response("lan_invalid_request", LocalAgentError::InvalidRequest);
    }
    try {
        const auto digest = requestDigest(Command::Disconnect, nullptr);
        if (!digest) return state_->response("lan_unavailable", LocalAgentError::Unavailable);
        if (auto replay = state_->replayResult(idempotencyKey, *digest)) return *replay;
        if (!state_->reserve(idempotencyKey, *digest)) return state_->response("lan_busy");
        (void)state_->cleanup("", state_->current.cleanupRequired);
        return state_->finish(idempotencyKey, state_->current);
    } catch (...) {
        return state_->response("lan_cleanup_required");
    }
}

OpenVpnLanStatus OpenVpnLanSession::status()
{
    std::scoped_lock lock(state_->mutex);
    try { if (!state_->stopped) state_->poll(); }
    catch (...) { (void)state_->cleanup("lan_native_unhealthy", false); }
    return state_->current;
}

OpenVpnLanStatus OpenVpnLanSession::releaseProtection(std::string idempotencyKey)
{
    std::scoped_lock lock(state_->mutex);
    if (state_->stopped) return state_->response("lan_unavailable", LocalAgentError::Unavailable);
    if (!validKey(Command::Release, idempotencyKey)) {
        return state_->response("lan_invalid_request", LocalAgentError::InvalidRequest);
    }
    try {
        const auto digest = requestDigest(Command::Release, nullptr);
        if (!digest) return state_->response("lan_unavailable", LocalAgentError::Unavailable);
        if (auto replay = state_->replayResult(idempotencyKey, *digest)) return *replay;
        if (!state_->reserve(idempotencyKey, *digest)) return state_->response("lan_busy");
        state_->poll();
        if (state_->current.cleanupRequired) {
            return state_->finish(idempotencyKey, state_->response("lan_cleanup_required"));
        }
        if (state_->handle != InvalidVpnInstanceHandle) {
            return state_->finish(idempotencyKey, state_->response("lan_busy"));
        }
        if (!state_->runtime->releaseProtection().succeeded() || !state_->observeRetained() ||
            state_->current.protectionRetained || !state_->current.routes.empty()) {
            state_->setError("lan_release_failed");
        } else {
            state_->setError("");
        }
        return state_->finish(idempotencyKey, state_->current);
    } catch (...) {
        state_->current.protectionRetained = state_->runtime->lanProtectionRetained();
        state_->setError("lan_release_failed");
        return state_->finish(idempotencyKey, state_->current);
    }
}

bool OpenVpnLanSession::acknowledge(const std::string_view idempotencyKey) noexcept
{
    try {
        std::scoped_lock lock(state_->mutex);
        if (state_->find(idempotencyKey) == state_->replay.end()) return false;
        if (state_->activeKey == idempotencyKey) state_->acknowledgementPending = false;
        return true;
    } catch (...) { return false; }
}

void OpenVpnLanSession::abandon(const std::string_view idempotencyKey) noexcept
{
    try {
        std::scoped_lock lock(state_->mutex);
        if (state_->acknowledgementPending && state_->activeKey == idempotencyKey) {
            (void)state_->cleanup("lan_ack_failed", false);
        }
    } catch (...) {
        // Runtime cleanup results are retained by its own durable journal.
    }
}

bool OpenVpnLanSession::shutdown() noexcept
{
    return state_->shutdown();
}

} // namespace devour::agent
