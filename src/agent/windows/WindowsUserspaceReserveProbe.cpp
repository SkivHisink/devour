#include "agent/windows/WindowsUserspaceReserveProbe.h"

#ifdef _WIN32

#include "diagnostics/DiagnosticLog.h"

#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <winsock2.h>
#include <windows.h>
#include <winhttp.h>

#include "agent/windows/WindowsBoundedWinHttp.h"

#include <algorithm>
#include <array>
#include <condition_variable>
#include <limits>
#include <mutex>
#include <optional>
#include <stdexcept>
#include <string>
#include <thread>
#include <utility>

namespace devour::agent {
namespace {

using Clock = std::chrono::steady_clock;

class InternetHandle final {
public:
    explicit InternetHandle(HINTERNET value = nullptr) noexcept : value_(value) {}
    // The owning I/O thread closes async handles at its deadline. The callback
    // holder retains its own state through WinHTTP's HANDLE_CLOSING event.
    ~InternetHandle() { if (value_) WinHttpCloseHandle(value_); }
    InternetHandle(const InternetHandle&) = delete;
    InternetHandle& operator=(const InternetHandle&) = delete;
    HINTERNET get() const noexcept { return value_; }
private:
    HINTERNET value_;
};

bool sameRequest(const WindowsUserspaceReserveProbeRequest& left,
                 const WindowsUserspaceReserveProbeRequest& right) noexcept {
    return left.context == right.context && left.slotEpoch == right.slotEpoch &&
        left.engine == right.engine && left.slot == right.slot &&
        left.process == right.process && left.proxy == right.proxy;
}

bool validIdentity(const WindowsUserspaceProcessIdentity identity) noexcept {
    return identity.processToken != 0U && identity.processId != 0U &&
        identity.creationTime100ns != 0U;
}

bool owned(const WindowsUserspaceReserveProbeRequest& request,
           const WindowsUserspaceProcessIdentity identity) noexcept {
    return request.process && request.proxy && request.process->identity() == identity &&
        request.process->aliveInOwnedJob() && request.process->ownsExactIpv4LoopbackListener(request.proxy->port);
}

WindowsUserspaceReserveProbeSnapshot terminal(const WindowsUserspaceReserveProbeRequest& request) noexcept {
    return {.ready = true, .hardFailure = true, .observedAt = Clock::now(),
        .processIdentity = request.process ? request.process->identity() : WindowsUserspaceProcessIdentity{},
        .slotEpoch = request.slotEpoch};
}

bool exactProxyPeer(HINTERNET request, const std::uint16_t port, DWORD& nativeError) noexcept {
    WINHTTP_CONNECTION_INFO info{.cbSize = sizeof(WINHTTP_CONNECTION_INFO)};
    DWORD size = sizeof(info);
    if (!WinHttpQueryOption(request, WINHTTP_OPTION_CONNECTION_INFO, &info, &size)) {
        nativeError = GetLastError(); return false;
    }
    if (size != sizeof(info) || info.RemoteAddress.ss_family != AF_INET) {
        nativeError = ERROR_INVALID_DATA; return false;
    }
    const auto* address = reinterpret_cast<const sockaddr_in*>(&info.RemoteAddress);
    const bool matches = address->sin_addr.s_addr == htonl(INADDR_LOOPBACK) && ntohs(address->sin_port) == port;
    nativeError = matches ? ERROR_SUCCESS : ERROR_INVALID_DATA;
    return matches;
}

bool matchingExitHeader(HINTERNET request, const std::string& region, DWORD& nativeError, bool& known) noexcept {
    known = false;
    std::array<wchar_t, MaximumExitRegionBytes + 2U> value{};
    DWORD bytes = static_cast<DWORD>(value.size() * sizeof(wchar_t));
    DWORD index = 0U;
    wchar_t name[] = L"X-Devour-Exit-Region";
    if (!WinHttpQueryHeaders(request, WINHTTP_QUERY_CUSTOM, name, value.data(), &bytes, &index)) {
        const auto error = GetLastError();
        nativeError = error == ERROR_WINHTTP_HEADER_NOT_FOUND ? ERROR_SUCCESS : error;
        return error == ERROR_WINHTTP_HEADER_NOT_FOUND;
    }
    known = true;
    if (bytes < sizeof(wchar_t) || bytes > (MaximumExitRegionBytes + 1U) * sizeof(wchar_t) ||
        bytes % sizeof(wchar_t) != 0U) { nativeError = ERROR_INVALID_DATA; return false; }
    auto length = static_cast<std::size_t>(bytes / sizeof(wchar_t));
    if (length > 0U && value[length - 1U] == L'\0') --length;
    if (length != 2U || value[0] < L'a' || value[0] > L'z' || value[1] < L'a' || value[1] > L'z') {
        nativeError = ERROR_INVALID_DATA; return false;
    }
    const bool matches = region.size() == length && value[0] == static_cast<wchar_t>(region[0]) &&
        value[1] == static_cast<wchar_t>(region[1]);
    std::array<wchar_t, MaximumExitRegionBytes + 2U> duplicate{};
    bytes = static_cast<DWORD>(duplicate.size() * sizeof(wchar_t));
    if (WinHttpQueryHeaders(request, WINHTTP_QUERY_CUSTOM, name, duplicate.data(), &bytes, &index)) {
        nativeError = ERROR_INVALID_DATA; return false;
    }
    const auto error = GetLastError();
    nativeError = error == ERROR_WINHTTP_HEADER_NOT_FOUND ? ERROR_SUCCESS : error;
    return matches && error == ERROR_WINHTTP_HEADER_NOT_FOUND;
}

class SecretWide final {
public:
    explicit SecretWide(std::span<const std::uint8_t> bytes) {
        value_.reserve(bytes.size());
        for (const auto value : bytes) value_.push_back(static_cast<wchar_t>(value));
    }
    ~SecretWide() {
        if (!value_.empty()) SecureZeroMemory(value_.data(), value_.size() * sizeof(wchar_t));
    }
    const wchar_t* c_str() const noexcept { return value_.c_str(); }
private:
    std::wstring value_;
};

} // namespace

bool isValidWindowsUserspaceReserveProbeRequest(const WindowsUserspaceReserveProbeRequest& request) noexcept {
    if (!request.process || !request.proxy || request.slotEpoch == 0U ||
        (request.engine != ProtocolEngineKind::Hysteria2 && request.engine != ProtocolEngineKind::XrayReality) ||
        (request.slot != WindowsUserspaceSlot::Primary && request.slot != WindowsUserspaceSlot::Reserve) ||
        !validIdentity(request.process->identity()) ||
        !isValidWindowsUserspaceProxyRenderView(request.proxy->renderView())) return false;
    // The existing validator checks the exact selection/region/policy context.
    // The dummy nonzero LUID is used only for pure value validation, never I/O.
    return isValidWindowsTunnelHealthProbeRequest({request.context.selection, 1U,
        request.context.expectedExitRegion, request.context.policy});
}

bool isFreshWindowsUserspaceReserveProbeSnapshot(
    const WindowsUserspaceReserveProbeSnapshot& snapshot,
    const WindowsUserspaceReserveProbeRequest& request,
    const Clock::time_point now, const std::chrono::seconds staleAfter) noexcept {
    return isValidWindowsUserspaceReserveProbeRequest(request) && snapshot.ready &&
        snapshot.slotEpoch == request.slotEpoch && snapshot.processIdentity == request.process->identity() &&
        snapshot.observedAt != Clock::time_point{} && snapshot.observedAt <= now &&
        staleAfter > std::chrono::seconds::zero() && now - snapshot.observedAt <= staleAfter;
}

WindowsUserspaceProxyHttpsObservation WindowsSystemUserspaceReserveProbeNativeApi::requestHttps204(
    const WindowsUserspaceReserveProbeRequest& request,
    const WindowsTunnelProbeEndpoint& endpoint, const Clock::time_point deadline,
    const std::stop_token stop) noexcept {
    using Stage = WindowsUserspaceProxyProbeStage;
    unsigned attemptNumber = 0U;
    const auto report = [&](const Stage stage, const DWORD error,
                            WindowsUserspaceProxyHttpsObservation result = {}) noexcept {
        result.lastStage = static_cast<std::uint8_t>(stage);
        result.systemError = error;
        result.unanswered = (stage == Stage::Send || stage == Stage::Receive) &&
            (error == ERROR_WINHTTP_TIMEOUT || error == WAIT_TIMEOUT ||
             error == ERROR_WINHTTP_CONNECTION_ERROR);
        diagnostics::record(diagnostics::Event::RuntimeFailure, {
            {diagnostics::Field::Operation, 120U},
            {diagnostics::Field::Protocol,
                request.engine == ProtocolEngineKind::Hysteria2 || request.engine == ProtocolEngineKind::XrayReality
                    ? static_cast<std::uint64_t>(*request.engine) + 1U : 0U},
            {diagnostics::Field::RuntimeSlot,
                request.slot == WindowsUserspaceSlot::Primary ? 1U :
                    request.slot == WindowsUserspaceSlot::Reserve ? 2U : 0U},
            {diagnostics::Field::Epoch, request.slotEpoch},
            {diagnostics::Field::ProbeStage, static_cast<std::uint64_t>(stage)},
            {diagnostics::Field::SystemError, error},
            {diagnostics::Field::RetryAttempt, attemptNumber},
            {diagnostics::Field::HttpStatus, result.httpStatus},
            {diagnostics::Field::Count, windowsUserspaceProxyObservationFlags(result)},
        });
        return result;
    };
    const auto inactive = [&] {
        return report(Stage::Deadline, stop.stop_requested() ? ERROR_CANCELLED : WAIT_TIMEOUT);
    };
    try {
        if (!isValidWindowsUserspaceReserveProbeRequest(request) ||
            !isValidWindowsTunnelProbeEndpoint(endpoint))
            return report(Stage::InvalidRequest, ERROR_INVALID_PARAMETER, {.hardFailure = true});
        if (stop.stop_requested() || Clock::now() >= deadline) return inactive();
        if (deadline - Clock::now() > WindowsUserspaceProbeEndpointTimeout)
            return report(Stage::InvalidRequest, ERROR_INVALID_PARAMETER, {.hardFailure = true});
        const auto identity = request.process->identity();
        if (!owned(request, identity)) return report(Stage::Ownership, ERROR_INVALID_STATE, {.hardFailure = true});

        const std::wstring proxy = L"127.0.0.1:" + std::to_wstring(request.proxy->port);
        InternetHandle session(WinHttpOpen(L"DevourVpnAgent/0.3.54",
            WINHTTP_ACCESS_TYPE_NAMED_PROXY, proxy.c_str(), L"", WINHTTP_FLAG_ASYNC));
        if (!session.get()) return report(Stage::Session, GetLastError(), {.hardFailure = true});
        const auto active = [&] { return !stop.stop_requested() && Clock::now() < deadline; };
        const auto setPhaseTimeouts = [&](HINTERNET handle) {
            if (!active()) return false;
            const auto remaining = std::chrono::duration_cast<std::chrono::milliseconds>(deadline - Clock::now());
            const int timeout = static_cast<int>(windowsUserspaceProbePhaseTimeout(remaining).count());
            return WinHttpSetTimeouts(handle, timeout, timeout, timeout, timeout) != FALSE;
        };
        if (!setPhaseTimeouts(session.get())) {
            const auto error = GetLastError();
            return active() ? report(Stage::Timeouts, error, {.hardFailure = true}) : inactive();
        }
        DWORD tls = WINHTTP_FLAG_SECURE_PROTOCOL_TLS1_2;
        DWORD autologon = WINHTTP_AUTOLOGON_SECURITY_LEVEL_HIGH;
        BOOL enabled = TRUE;
        if (!WinHttpSetOption(session.get(), WINHTTP_OPTION_SECURE_PROTOCOLS, &tls, sizeof(tls)) ||
            !WinHttpSetOption(session.get(), WINHTTP_OPTION_AUTOLOGON_POLICY, &autologon, sizeof(autologon)))
            return report(Stage::TlsOptions, GetLastError(), {.hardFailure = true});
        if (!WinHttpSetOption(session.get(), WINHTTP_OPTION_DISABLE_GLOBAL_POOLING, &enabled, sizeof(enabled))) {
            const auto error = GetLastError();
            if (error != ERROR_WINHTTP_INVALID_OPTION)
                return report(Stage::PoolOption, error, {.hardFailure = true});
        }

        // With a single explicit named proxy WinHTTP sends CONNECT with this
        // hostname. There is no local-DNS call or direct address fallback here.
        const std::wstring host(endpoint.host.begin(), endpoint.host.end());
        const std::wstring path(endpoint.path.begin(), endpoint.path.end());
        if (!active()) return inactive();
        InternetHandle connection(WinHttpConnect(session.get(), host.c_str(), 443U, 0U));
        if (!connection.get()) return report(Stage::Connect, GetLastError());
        if (!active()) return inactive();
        InternetHandle http(WinHttpOpenRequest(connection.get(), L"GET", path.c_str(), nullptr,
            WINHTTP_NO_REFERER, WINHTTP_DEFAULT_ACCEPT_TYPES, WINHTTP_FLAG_SECURE | WINHTTP_FLAG_REFRESH));
        if (!http.get()) return report(Stage::OpenRequest, GetLastError(), {.hardFailure = true});

        // The owner waits for async completion under the same absolute point
        // deadline and closes its own request on timeout/cancellation. Callback
        // state remains valid until the final native close notification.
        if (!active()) return inactive();
        detail::WindowsBoundedWinHttp bounded;
        if (!bounded.attach(http.get())) return report(Stage::RequestOptions, GetLastError(), {.hardFailure = true});
        DWORD redirects = WINHTTP_OPTION_REDIRECT_POLICY_NEVER;
        DWORD disabled = WINHTTP_DISABLE_COOKIES | WINHTTP_DISABLE_REDIRECTS |
            WINHTTP_DISABLE_KEEP_ALIVE;
        DWORD securityFlags = 0U; // Normal hostname/chain validation, no ignore bits.
        WINHTTP_PROXY_INFO exactProxy{WINHTTP_ACCESS_TYPE_NAMED_PROXY,
            const_cast<wchar_t*>(proxy.c_str()), const_cast<wchar_t*>(L"")};
        if (!WinHttpSetOption(http.get(), WINHTTP_OPTION_PROXY, &exactProxy, sizeof(exactProxy)) ||
            !WinHttpSetOption(http.get(), WINHTTP_OPTION_REDIRECT_POLICY, &redirects, sizeof(redirects)) ||
            !WinHttpSetOption(http.get(), WINHTTP_OPTION_DISABLE_FEATURE, &disabled, sizeof(disabled)) ||
            !WinHttpSetOption(http.get(), WINHTTP_OPTION_SECURITY_FLAGS, &securityFlags, sizeof(securityFlags))) {
            const auto error = GetLastError();
            return active() ? report(Stage::RequestOptions, error, {.hardFailure = true}) : inactive();
        }

        SecretWide password(request.proxy->password.bytes());
        SecretWide username(std::span<const std::uint8_t>(
            reinterpret_cast<const std::uint8_t*>(request.proxy->username.data()), request.proxy->username.size()));
        if (!owned(request, identity)) return report(Stage::Ownership, ERROR_INVALID_STATE, {.hardFailure = true});
        if (!active()) return inactive();
        if (!WinHttpSetCredentials(http.get(), WINHTTP_AUTH_TARGET_PROXY, WINHTTP_AUTH_SCHEME_BASIC,
                username.c_str(), password.c_str(), nullptr))
            return report(Stage::Credentials, GetLastError(), {.hardFailure = true});
        bool received = false;
        for (unsigned attempt = 0U; attempt < 2U && active(); ++attempt) {
            attemptNumber = attempt + 1U;
            if (!setPhaseTimeouts(http.get())) {
                const auto error = GetLastError();
                return active() ? report(Stage::Timeouts, error, {.hardFailure = true}) : inactive();
            }
            bounded.beginPhase();
            const auto sent = WinHttpSendRequest(http.get(), L"Cache-Control: no-store\r\nPragma: no-cache\r\n",
                static_cast<DWORD>(-1L), WINHTTP_NO_REQUEST_DATA, 0U, 0U, bounded.context());
            const auto sendError = sent ? ERROR_SUCCESS : GetLastError();
            if ((!sent && sendError != ERROR_IO_PENDING) ||
                !bounded.wait(WINHTTP_CALLBACK_STATUS_SENDREQUEST_COMPLETE, deadline, stop)) {
                const auto error = !sent && sendError != ERROR_IO_PENDING ? sendError : GetLastError();
                const auto result = report(Stage::Send, error);
                if (!active()) return result;
                if (error == ERROR_WINHTTP_RESEND_REQUEST) continue;
                return result;
            }
            if (!active()) return inactive();
            if (!setPhaseTimeouts(http.get())) {
                const auto error = GetLastError();
                return active() ? report(Stage::Timeouts, error, {.hardFailure = true}) : inactive();
            }
            bounded.beginPhase();
            const auto receiving = WinHttpReceiveResponse(http.get(), nullptr);
            const auto receiveError = receiving ? ERROR_SUCCESS : GetLastError();
            if ((!receiving && receiveError != ERROR_IO_PENDING) ||
                !bounded.wait(WINHTTP_CALLBACK_STATUS_HEADERS_AVAILABLE, deadline, stop))
                return report(Stage::Receive,
                    !receiving && receiveError != ERROR_IO_PENDING ? receiveError : GetLastError());
            if (!active()) return inactive();
            received = true;
            break;
        }
        // Two RESEND_REQUEST failures have already been recorded with their
        // actual attempt numbers. Do not mislabel exhaustion as a timeout.
        if (!received) return active() ? WindowsUserspaceProxyHttpsObservation{} : inactive();
        if (!active()) return inactive();
        DWORD status = 0U;
        DWORD bytes = sizeof(status);
        if (!WinHttpQueryHeaders(http.get(), WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
                WINHTTP_HEADER_NAME_BY_INDEX, &status, &bytes, WINHTTP_NO_HEADER_INDEX))
            return report(Stage::Status, GetLastError());
        if (!active()) return inactive();
        DWORD peerError = ERROR_SUCCESS;
        const bool exactPeer = exactProxyPeer(http.get(), request.proxy->port, peerError);
        if (!exactPeer || !owned(request, identity))
            return report(exactPeer ? Stage::Ownership : Stage::ProxyPeer,
                exactPeer ? ERROR_INVALID_STATE : peerError,
                {.completed = true, .hardFailure = true, .httpStatus = status});
        DWORD regionError = ERROR_SUCCESS;
        bool known = false;
        const bool region = matchingExitHeader(http.get(), request.context.expectedExitRegion, regionError, known);
        if (!active()) return inactive();
        return report(regionError == ERROR_SUCCESS ? Stage::Completed : Stage::ExitHeader, regionError,
            {.completed = true, .strictTls = true, .exactProxyPeer = true,
             .exitRegionMatches = known && region, .exitRegionKnown = known, .httpStatus = status,
             .exitRegionValid = regionError == ERROR_SUCCESS});
    } catch (...) { return report(Stage::Exception, ERROR_UNHANDLED_EXCEPTION, {.hardFailure = true}); }
}

WindowsOperatorEgressObservation WindowsSystemUserspaceReserveProbeNativeApi::probeOperatorEgress(
    const WindowsUserspaceReserveProbeRequest& request, const Clock::time_point deadline,
    const std::stop_token stop) noexcept
{
    return request.context.operatorEgressProbe
        ? probeWindowsOperatorEgressProxy(*request.context.operatorEgressProbe, request.process,
            request.proxy, deadline, stop) : WindowsOperatorEgressObservation{};
}

namespace {
WindowsUserspaceReserveProbeSnapshot observeCycle(
    const WindowsUserspaceReserveProbeRequest& request,
    const WindowsTunnelHealthProbeConfiguration& configuration,
    const std::shared_ptr<IWindowsUserspaceReserveProbeNativeApi>& nativeApi,
    const std::stop_token stop, const bool joinOwners,
    const std::chrono::milliseconds cycleBudget = WindowsUserspaceProbeCycleTimeout) noexcept {
    struct Cycle {
        std::mutex mutex;
        std::condition_variable condition;
        std::stop_source cancellation;
        std::size_t completed{0U};
        std::size_t unanswered{0U};
        bool healthy{false};
        bool hardFailure{false};
        std::uint8_t lastStage{0U};
        std::uint32_t lastProofError{0U};
        Clock::time_point observedAt{};
    };
    const auto cycle = std::make_shared<Cycle>();
    std::vector<std::thread> owners;
    try {
        if (!nativeApi || !isValidWindowsUserspaceReserveProbeRequest(request) ||
            !isValidWindowsTunnelHealthProbeConfiguration(configuration)) return terminal(request);
        if (stop.stop_requested()) return {};
        const auto identity = request.process->identity();
        if (!request.process->aliveInOwnedJob()) return terminal(request);
        const auto listener = request.process->listenerState(request.proxy->port);
        if (listener == WindowsUserspaceListenerState::Missing) return {};
        if (listener != WindowsUserspaceListenerState::Owned) return terminal(request);
        const auto cycleStarted = nativeApi->monotonicNow();
        const auto cycleDeadline = cycleStarted + cycleBudget;
        std::stop_callback cancelled(stop, [cycle] {
            cycle->cancellation.request_stop();
            cycle->condition.notify_all();
        });
        owners.reserve(configuration.endpoints.size() + 1U);
        for (const auto& endpoint : configuration.endpoints) {
            owners.emplace_back([cycle, nativeApi, request, endpoint, cycleDeadline] {
                const auto deadline = (std::min)(cycleDeadline,
                    nativeApi->monotonicNow() + WindowsUserspaceProbeEndpointTimeout);
                const auto response = nativeApi->requestHttps204(request, endpoint, deadline,
                    cycle->cancellation.get_token());
                const auto observedAt = nativeApi->monotonicNow();
                const bool healthy = observedAt < deadline && response.completed && response.strictTls &&
                    response.exactProxyPeer && !response.hardFailure && response.httpStatus == 204U &&
                    response.exitRegionValid;
                std::scoped_lock lock(cycle->mutex);
                if (!cycle->healthy || healthy) {
                    cycle->lastStage = response.lastStage;
                    cycle->lastProofError = healthy ? 0U :
                        response.systemError ? response.systemError : ERROR_INVALID_DATA;
                }
                if (healthy && !cycle->healthy) cycle->observedAt = observedAt;
                cycle->healthy = cycle->healthy || healthy;
                cycle->hardFailure = cycle->hardFailure || response.hardFailure ||
                    (response.completed && !response.exactProxyPeer);
                if (response.unanswered) ++cycle->unanswered;
                ++cycle->completed;
                cycle->condition.notify_all();
            });
        }
        const auto waitStarted = Clock::now();
        auto lateWakes = Clock::duration::zero();
        std::unique_lock lock(cycle->mutex);
        while (!stop.stop_requested() && !cycle->healthy &&
               cycle->completed != configuration.endpoints.size() && nativeApi->monotonicNow() < cycleDeadline) {
            const auto due = Clock::now() + std::chrono::milliseconds(25);
            if (cycle->condition.wait_until(lock, due) == std::cv_status::timeout)
                lateWakes += windowsTunnelProbeLateWake(due, Clock::now());
        }
        cycle->cancellation.request_stop();
        WindowsUserspaceReserveProbeSnapshot observed{.ready = true,
            .egressHealthy = cycle->healthy, .domainPathHealthy = cycle->healthy,
            .hardFailure = !cycle->healthy && cycle->hardFailure,
            .observedAt = cycle->healthy ? cycle->observedAt : nativeApi->monotonicNow(),
            .processIdentity = identity, .slotEpoch = request.slotEpoch, .lastStage = cycle->lastStage,
            .unanswered = cycle->unanswered == configuration.endpoints.size() && !cycle->hardFailure,
            .lastProofError = cycle->healthy ? 0U :
                cycle->lastProofError ? cycle->lastProofError : ERROR_TIMEOUT,
            .starved = !cycle->healthy && windowsTunnelProbeStarved(lateWakes, Clock::now() - waitStarted)};
        lock.unlock();
        // Production returns immediately; cancelled owners retain the exact
        // process witness, proxy access, native API and WinHTTP buffers.
        for (auto& owner : owners) { if (joinOwners) owner.join(); else owner.detach(); }
        if (stop.stop_requested()) return {};
        if (!owned(request, identity)) return terminal(request);
        return observed;
    } catch (...) {
        cycle->cancellation.request_stop();
        for (auto& owner : owners) if (owner.joinable()) { if (joinOwners) owner.join(); else owner.detach(); }
        return terminal(request);
    }
}
} // namespace

WindowsUserspaceReserveProbeSnapshot observeWindowsUserspaceReserveProbeCycle(
    const WindowsUserspaceReserveProbeRequest& request,
    const WindowsTunnelHealthProbeConfiguration& configuration,
    IWindowsUserspaceReserveProbeNativeApi& nativeApi, const std::stop_token stop) noexcept {
    // A borrowed test seam must join before returning to its stack-owned API.
    return observeCycle(request, configuration,
        std::shared_ptr<IWindowsUserspaceReserveProbeNativeApi>(&nativeApi, [](auto*) {}), stop, true);
}

WindowsUserspaceReserveProbeSnapshot observeWindowsUserspaceReserveProbeCycle(
    const WindowsUserspaceReserveProbeRequest& request,
    const WindowsTunnelHealthProbeConfiguration& configuration,
    std::shared_ptr<IWindowsUserspaceReserveProbeNativeApi> nativeApi, const std::stop_token stop) noexcept {
    return observeCycle(request, configuration, nativeApi, stop, false);
}

struct WindowsUserspaceReserveProbe::State {
    struct CountryState {
        std::mutex mutex;
        WindowsOperatorEgressObservation observation;
        std::chrono::steady_clock::time_point started{};
        bool completed{false};
    };
    State(WindowsTunnelHealthProbeConfiguration config,
          std::shared_ptr<IWindowsUserspaceReserveProbeNativeApi> native)
        : configuration(std::move(config)), nativeApi(std::move(native)),
          worker([this](const std::stop_token stop) { run(stop); }) {}
    ~State() {
        {
            std::scoped_lock lock(mutex);
            worker.request_stop();
        }
        cancellation.request_stop();
        condition.notify_all();
    }
    void run(const std::stop_token stop) {
        matchWindowsTunnelProbeThreadToEngines();
        std::unique_lock lock(mutex);
        while (!stop.stop_requested()) {
            condition.wait(lock, [&] { return stop.stop_requested() || request.has_value(); });
            if (stop.stop_requested()) return;
            const auto current = *request;
            cycleRunning = true;
            refreshRequested = false;
            const auto currentGeneration = generation;
            const auto operationStop = cancellation.get_token();
            if (currentGeneration != healthyGeneration) {
                healthySinceArmed = false;
                healthyGeneration = currentGeneration;
                firstUnansweredAt.reset();
                unansweredCycles = 0U;
                failureStreak.reset();
            }
            const auto cycleStarted = Clock::now();
            try {
                if (current.context.operatorEgressProbe && !current.standby &&
                    (!countryState || cycleStarted - countryState->started >= WindowsOperatorProbeRefreshInterval)) {
                    auto next = std::make_shared<CountryState>();
                    next->started = cycleStarted;
                    previousCountryState = countryState;
                    countryState = next;
                    std::thread([next, api = nativeApi, current, operationStop] {
                        auto observed = api->probeOperatorEgress(current,
                            next->started + WindowsTunnelProbeCycleTimeout, operationStop);
                        std::scoped_lock countryLock(next->mutex);
                        next->observation = std::move(observed);
                        next->completed = true;
                    }).detach();
                }
            } catch (...) {
                // Optional telemetry cannot terminate the VPN worker or delay
                // an independent connectivity proof under resource pressure.
                countryState.reset();
                previousCountryState.reset();
            }
            lock.unlock();
            const auto budget = current.standby ? WindowsStandbyProbeBudget :
                healthySinceArmed ? WindowsTunnelProbeActiveBudget : WindowsUserspaceProbeCycleTimeout;
            auto result = observeCycle(current, configuration, nativeApi, operationStop, false, budget);
            lock.lock();
            cycleRunning = false;
            if (stop.stop_requested()) return;
            if (request && generation == currentGeneration && sameRequest(*request, current)) {
                if (healthySinceArmed && !result.ready && !operationStop.stop_requested()) {
                    result.ready = true;
                    result.observedAt = Clock::now();
                    result.processIdentity = current.process->identity();
                    result.slotEpoch = current.slotEpoch;
                }
                result.sequence = snapshot.sequence + 1U;
                result.consecutiveFailures = result.healthy() ? 0U
                    : (std::min)(snapshot.consecutiveFailures + 1U, std::size_t{2U});
                if (result.consecutiveFailures == 0U) failureStreak.reset();
                else failureStreak.failed(result.observedAt, result.starved);
                result.sustainedFailure = failureStreak.sustained();
                if (!result.unanswered) {
                    firstUnansweredAt.reset();
                    unansweredCycles = 0U;
                } else {
                    if (!firstUnansweredAt || result.observedAt < snapshot.observedAt) {
                        firstUnansweredAt = result.observedAt;
                        unansweredCycles = 0U;
                    }
                    unansweredCycles = (std::min)(unansweredCycles + 1U, std::size_t{5U});
                    result.confirmedUnanswered = unansweredCycles >= 5U &&
                        result.observedAt - *firstUnansweredAt >= std::chrono::seconds(30);
                }
                result.lastProofAt = result.healthy() ? result.observedAt : snapshot.lastProofAt;
                snapshot = result;
            }
            healthySinceArmed = healthySinceArmed || result.healthy();
            const auto activeInterval = result.healthy() ? windowsTunnelProbeHealthyInterval(configuration.staleAfter)
                                                        : WindowsTunnelProbeActiveInterval;
            const auto next = current.standby ? cycleStarted + WindowsStandbyProbeInterval :
                healthySinceArmed ? cycleStarted + activeInterval :
                windowsTunnelProbeNextStart(cycleStarted, false, configuration.refreshInterval);
            condition.wait_until(lock, next, [&] {
                return stop.stop_requested() || generation != currentGeneration || !request || refreshRequested;
            });
        }
    }
    std::shared_ptr<CountryState> countryState;
    std::shared_ptr<CountryState> previousCountryState;
    WindowsTunnelHealthProbeConfiguration configuration;
    std::shared_ptr<IWindowsUserspaceReserveProbeNativeApi> nativeApi;
    std::mutex mutex;
    std::condition_variable condition;
    std::optional<WindowsUserspaceReserveProbeRequest> request;
    WindowsUserspaceReserveProbeSnapshot snapshot;
    std::stop_source cancellation;
    std::uint64_t generation{0U};
    std::uint64_t healthyGeneration{0U};
    std::optional<Clock::time_point> firstUnansweredAt;
    WindowsTunnelProbeFailureStreak failureStreak;
    std::size_t unansweredCycles{0U};
    bool healthySinceArmed{false};
    bool cycleRunning{false};
    bool refreshRequested{false};
    std::jthread worker;
};

WindowsUserspaceReserveProbe::WindowsUserspaceReserveProbe(
    WindowsTunnelHealthProbeConfiguration configuration,
    std::shared_ptr<IWindowsUserspaceReserveProbeNativeApi> nativeApi) {
    if (!isValidWindowsTunnelHealthProbeConfiguration(configuration))
        throw std::invalid_argument("invalid userspace reserve probe configuration");
    if (!nativeApi) nativeApi = std::make_shared<WindowsSystemUserspaceReserveProbeNativeApi>();
    state_ = std::make_unique<State>(std::move(configuration), std::move(nativeApi));
}

WindowsUserspaceReserveProbe::~WindowsUserspaceReserveProbe() = default;

void WindowsUserspaceReserveProbe::refresh() noexcept {
    const std::scoped_lock lock(state_->mutex);
    if (!state_->request || (state_->request->standby && state_->cycleRunning)) return;
    // An active cycle can be finishing a request on the QUIC connection that
    // just closed. Keep one wake pending to force a new proxy request afterward.
    state_->refreshRequested = true;
    state_->condition.notify_all();
}

void WindowsUserspaceReserveProbe::setActive() noexcept {
    const std::scoped_lock lock(state_->mutex);
    if (!state_->request || !state_->request->standby) return;
    state_->request->standby = false;
    state_->refreshRequested = true;
    state_->condition.notify_all();
}

bool WindowsUserspaceReserveProbe::arm(const WindowsUserspaceReserveProbeRequest& request) {
    try {
        if (!isValidWindowsUserspaceReserveProbeRequest(request)) { stop(); return false; }
        std::scoped_lock lock(state_->mutex);
        if (state_->request && sameRequest(*state_->request, request)) return true;
        if (state_->generation == (std::numeric_limits<std::uint64_t>::max)()) {
            state_->cancellation.request_stop();
            state_->request.reset();
            state_->snapshot = {};
            state_->countryState.reset();
            state_->previousCountryState.reset();
            state_->condition.notify_all();
            return false;
        }
        state_->cancellation.request_stop();
        state_->cancellation = std::stop_source{};
        state_->snapshot = {};
        state_->countryState.reset();
        state_->previousCountryState.reset();
        state_->request = request;
        ++state_->generation;
        state_->condition.notify_all();
        return true;
    } catch (...) { return false; }
}

void WindowsUserspaceReserveProbe::stop() noexcept {
    try {
        std::scoped_lock lock(state_->mutex);
        state_->cancellation.request_stop();
        state_->request.reset();
        state_->snapshot = {};
        state_->countryState.reset();
        state_->previousCountryState.reset();
        if (state_->generation != (std::numeric_limits<std::uint64_t>::max)()) ++state_->generation;
        state_->condition.notify_all();
    } catch (...) {}
}

WindowsUserspaceReserveProbeSnapshot WindowsUserspaceReserveProbe::sample(
    const WindowsUserspaceReserveProbeRequest& request) noexcept {
    try {
        if (!isValidWindowsUserspaceReserveProbeRequest(request)) return terminal(request);
        std::scoped_lock lock(state_->mutex);
        if (!state_->request || !sameRequest(*state_->request, request)) return terminal(request);
        if (!request.process->aliveInOwnedJob()) return terminal(request);
        if (!state_->snapshot.ready) return {};
        if (request.process->identity() != state_->snapshot.processIdentity) return terminal(request);
        const auto listener = request.process->listenerState(request.proxy->port);
        if (listener == WindowsUserspaceListenerState::ForeignOrAmbiguous) return terminal(request);
        if (listener == WindowsUserspaceListenerState::Missing && state_->snapshot.healthy()) return {};
        if (!isFreshWindowsUserspaceReserveProbeSnapshot(state_->snapshot, request,
                Clock::now(), state_->configuration.staleAfter))
            return {.lastProofAt = state_->snapshot.lastProofAt,
                .lastProofError = state_->snapshot.lastProofError};
        auto result = state_->snapshot;
        // Metadata never delays independent connectivity readiness. Only a
        // completed, same-request operator response can annotate a fresh proof.
        if (result.domainPathHealthy && result.egressHealthy && !result.hardFailure) {
            const auto now = Clock::now();
            for (const auto& country : {state_->countryState, state_->previousCountryState}) {
                if (!country) continue;
                std::scoped_lock countryLock(country->mutex);
                if (!country->completed) continue;
                const auto& value = country->observation;
                if (value.observedAt >= country->started && value.observedAt <= now &&
                    now - value.observedAt <= WindowsOperatorProbeFreshness &&
                    value.actualExitRegion.size() == 2U && std::ranges::all_of(value.actualExitRegion,
                        [](const char c) { return c >= 'a' && c <= 'z'; }))
                    result.actualExitRegion = value.actualExitRegion;
                break; // A completed unknown response clears older country evidence.
            }
        }
        return result;
    } catch (...) { return terminal(request); }
}

} // namespace devour::agent

#endif
