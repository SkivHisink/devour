#include "agent/OpenVpnLanSession.h"

#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/x509v3.h>

#include <array>
#include <atomic>
#include <chrono>
#include <cstdlib>
#include <iomanip>
#include <iostream>
#include <memory>
#include <sstream>
#include <stdexcept>
#include <string>
#include <thread>
#include <utility>
#include <vector>

namespace {
using namespace devour::agent;
using devour::profile::SecretBytes;

void expect(const bool condition, const std::string_view message)
{
    if (!condition) {
        std::cerr << "FAIL: " << message << '\n';
        std::exit(EXIT_FAILURE);
    }
}

SecretBytes secret(const std::string_view text)
{
    return SecretBytes(std::vector<std::uint8_t>(text.begin(), text.end()));
}

std::string key(const std::string_view operation, const unsigned number = 1U)
{
    std::ostringstream output;
    output << "openvpn-lan-" << operation << ":00000000-0000-4000-8000-"
           << std::hex << std::setw(12) << std::setfill('0') << number;
    return output.str();
}

// Synthetic in-memory fixture only. No private key/configuration files, OS
// credentials, native engine, network or certificate trust store are used.
const std::string& profileText()
{
    static const std::string value = [] {
        std::array<unsigned char, 32U> seed{};
        seed.fill(0x59U);
        const std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)> privateKey(
            EVP_PKEY_new_raw_private_key(EVP_PKEY_ED25519, nullptr, seed.data(), seed.size()), EVP_PKEY_free);
        const std::unique_ptr<X509, decltype(&X509_free)> certificate(X509_new(), X509_free);
        expect(privateKey && certificate, "fixture allocation failed");
        expect(X509_set_version(certificate.get(), 2) == 1 &&
            ASN1_INTEGER_set(X509_get_serialNumber(certificate.get()), 1) == 1 &&
            X509_gmtime_adj(X509_getm_notBefore(certificate.get()), -60) &&
            X509_gmtime_adj(X509_getm_notAfter(certificate.get()), 3600) &&
            X509_set_pubkey(certificate.get(), privateKey.get()) == 1,
            "fixture certificate construction failed");
        auto* name = X509_get_subject_name(certificate.get());
        constexpr auto CommonName = "Synthetic LAN session fixture";
        expect(X509_NAME_add_entry_by_txt(name, "CN", MBSTRING_ASC,
            reinterpret_cast<const unsigned char*>(CommonName), -1, -1, 0) == 1 &&
            X509_set_issuer_name(certificate.get(), name) == 1,
            "fixture certificate name failed");
        const std::unique_ptr<X509_EXTENSION, decltype(&X509_EXTENSION_free)> extension(
            X509V3_EXT_conf_nid(nullptr, nullptr, NID_basic_constraints, "critical,CA:TRUE"), X509_EXTENSION_free);
        expect(extension && X509_add_ext(certificate.get(), extension.get(), -1) == 1 &&
            X509_sign(certificate.get(), privateKey.get(), nullptr) > 0,
            "fixture certificate signing failed");
        const std::unique_ptr<BIO, decltype(&BIO_free)> certBio(BIO_new(BIO_s_mem()), BIO_free);
        const std::unique_ptr<BIO, decltype(&BIO_free)> keyBio(BIO_new(BIO_s_mem()), BIO_free);
        expect(certBio && keyBio && PEM_write_bio_X509(certBio.get(), certificate.get()) == 1 &&
            PEM_write_bio_PrivateKey(keyBio.get(), privateKey.get(), nullptr, nullptr, 0, nullptr, nullptr) == 1,
            "fixture PEM construction failed");
        const auto contents = [](BIO* bio) {
            char* bytes = nullptr;
            const auto size = BIO_get_mem_data(bio, &bytes);
            return std::string(bytes, static_cast<std::size_t>(size));
        };
        const auto cert = contents(certBio.get());
        return "client\ndev tun\nproto udp\nremote 203.0.113.8 1194\n"
            "remote-cert-tls server\nverify-x509-name lan.example.net name\n"
            "<ca>\n" + cert + "</ca>\n<cert>\n" + cert + "</cert>\n<key>\n" +
            contents(keyBio.get()) + "</key>\n";
    }();
    return value;
}

OpenVpnLanConnectRequest request(std::string routes = "10.42.0.0/16\n192.168.50.0/24")
{
    return {.profile = secret(profileText()), .routesText = std::move(routes)};
}

class FakeRuntime final : public IOpenVpnLanRuntime {
public:
    bool lanOnly() const noexcept override { return dedicated; }
    std::size_t capacity() const noexcept override { return 1U; }
    VpnInstanceResult start(std::string_view, OpenVpnConfiguration) override
    {
        ++managedStarts;
        return {.error = VpnAdapterError::BackendUnavailable};
    }
    VpnInstanceResult startLan(std::string_view candidate, OpenVpnConfiguration config,
                              std::span<const WireGuardIpPrefix> routes) override
    {
        ++starts;
        receivedCandidate = candidate;
        receivedRoutes.assign(routes.begin(), routes.end());
        if (wrongRoutes && !receivedRoutes.empty()) receivedRoutes.front().address.bytes[1] ^= 1U;
        receivedPrivateKeyBytes = config.clientPrivateKeyPem.size();
        receivedEndpoint = config.endpoint.address;
        retained = !guardFails;
        active = true;
        if (throwStart) throw std::runtime_error("synthetic confidential request payload");
        if (startFailure != VpnAdapterError::None) return {.error = startFailure};
        return {.handle = 51U};
    }
    VpnAdapterResult stop(VpnInstanceHandle) noexcept override
    {
        ++singleStops;
        return stopAll();
    }
    VpnAdapterResult stopAll() noexcept override
    {
        ++stops;
        if (stopFails) return {.error = VpnAdapterError::CleanupFailure};
        if (!stopLies) active = false;
        return {};
    }
    VpnAdapterResult recover() noexcept override
    {
        ++recovers;
        if (recoveryFails) return {.error = VpnAdapterError::CleanupFailure};
        active = false;
        return {};
    }
    VpnAdapterResult releaseProtection() noexcept override
    {
        ++releases;
        if (releaseFails) return {.error = VpnAdapterError::CleanupFailure};
        if (!releaseLies) {
            retained = false;
            receivedRoutes.clear();
        }
        return {};
    }
    bool lanProtectionRetained() const noexcept override { return retained; }
    std::vector<WireGuardIpPrefix> lanRoutes() const override { return receivedRoutes; }
    bool lanRoutesCommitted(VpnInstanceHandle) noexcept override { return routesCommitted; }
    std::vector<VpnInstanceDescriptor> instances() const override
    {
        if (throwObservation) throw std::runtime_error("synthetic confidential observation payload");
        return active ? std::vector<VpnInstanceDescriptor>{{51U, receivedCandidate, 73U}} :
            std::vector<VpnInstanceDescriptor>{};
    }
    std::optional<std::string> candidateId(VpnInstanceHandle) const noexcept override
    {
        return active ? std::optional<std::string>(receivedCandidate) : std::nullopt;
    }
    std::optional<std::uint64_t> interfaceLuid(VpnInstanceHandle) const noexcept override
    {
        return active && !missingLuid ? std::optional<std::uint64_t>(73U) : std::nullopt;
    }
    VpnAdapterHealth health(VpnInstanceHandle) noexcept override
    {
        return {.engineHealthy = active && nativeHealthy,
                .nativeAuthenticated = active && nativeAuthenticated,
                .rxObserved = false,
                .hardFailure = !active || !nativeHealthy};
    }

    bool dedicated{true};
    std::atomic_bool active{false}, retained{false}, nativeHealthy{true}, nativeAuthenticated{true};
    std::atomic_bool routesCommitted{true}, stopFails{false}, recoveryFails{false};
    std::atomic_bool releaseFails{false}, releaseLies{false}, stopLies{false}, guardFails{false};
    std::atomic_bool throwStart{false}, throwObservation{false}, missingLuid{false};
    std::atomic_bool wrongRoutes{false};
    std::atomic<unsigned> starts{0U}, stops{0U}, recovers{0U}, releases{0U}, managedStarts{0U}, singleStops{0U};
    VpnAdapterError startFailure{VpnAdapterError::None};
    std::string receivedCandidate;
    std::vector<WireGuardIpPrefix> receivedRoutes;
    std::size_t receivedPrivateKeyBytes{0U};
    WireGuardEndpoint receivedEndpoint;
};

OpenVpnLanSessionConfiguration manual(const std::size_t entries = 64U)
{
    return {.watchdogEnabled = false, .maximumIdempotencyEntries = entries};
}

void expectSafe(const OpenVpnLanStatus& status)
{
    expect(isValidOpenVpnLanStatus(status), "session emitted invalid or unsafe wire status");
    expect(status.errorCode.find("confidential") == std::string::npos &&
        status.errorCode.find("PRIVATE KEY") == std::string::npos,
        "session leaked exception or credential text");
}

void constructorRejectsPrimaryBeforeRecovery()
{
    auto runtime = std::make_shared<FakeRuntime>();
    runtime->dedicated = false;
    bool rejected = false;
    try { OpenVpnLanSession session(runtime, manual()); }
    catch (const std::invalid_argument&) { rejected = true; }
    expect(rejected && runtime->recovers == 0U && runtime->stops == 0U,
        "primary runtime was recovered by LAN composition");
}

void invalidProfilesNeverMutateRuntime()
{
    auto runtime = std::make_shared<FakeRuntime>();
    OpenVpnLanSession session(runtime, manual());
    const auto initial = runtime->recovers.load();
    auto forbidden = request();
    forbidden.profile = secret(profileText() + "up invoke-confidential-script\n");
    const auto result = session.connect(std::move(forbidden), key("connect"));
    expect(result.error == LocalAgentError::InvalidRequest, "unsafe profile was accepted");
    expectSafe(result);
    const auto route = session.connect(request("0.0.0.0/0"), key("connect", 2U));
    expect(route.error == LocalAgentError::InvalidRequest, "default route was accepted");
    expect(runtime->starts == 0U && runtime->stops == 0U && runtime->recovers == initial && runtime->releases == 0U,
        "invalid profile touched the dedicated runtime");
    auto changed = session.connect(request(), key("connect"));
    expect(changed.errorCode == "lan_idempotency_conflict", "invalid request key was not payload-bound");
    expect(session.connect(request(), key("disconnect")).errorCode == "lan_invalid_request" &&
        session.disconnect("openvpn-lan-disconnect:00000000-0000-1000-8000-000000000001").errorCode == "lan_invalid_request" &&
        runtime->starts == 0U && runtime->stops == 0U,
        "non-command-scoped/non-v4 keys reached the runtime");
}

void nativeAndRoutesNotInternetDefineConnected()
{
    auto runtime = std::make_shared<FakeRuntime>();
    OpenVpnLanSession session(runtime, manual());
    const auto result = session.connect(request(), key("connect"));
    expect(result.connected && result.nativeAuthenticated && result.interfaceLuid == 73U &&
        result.protectionRetained && result.routes == std::vector<std::string>{"10.42.0.0/16", "192.168.50.0/24"},
        "native LAN session did not become connected without Internet traffic");
    expect(runtime->managedStarts == 0U && runtime->starts == 1U && runtime->receivedPrivateKeyBytes > 0U &&
        runtime->receivedEndpoint.port == 1194U && runtime->receivedRoutes.size() == 2U,
        "LAN start did not use independent typed dynamic-routes interface");
    expectSafe(result);
    expect(session.acknowledge(key("connect")), "matching successful connect could not be acknowledged");
}

void repeatsAreBoundAndNeverReconnect()
{
    auto runtime = std::make_shared<FakeRuntime>();
    OpenVpnLanSession session(runtime, manual());
    expect(session.connect(request(), key("connect")).connected, "initial connect failed");
    expect(session.connect(request(), key("connect")).connected && runtime->starts == 1U,
        "same request was executed twice");
    expect(session.connect(request("10.43.0.0/16"), key("connect")).errorCode == "lan_idempotency_conflict",
        "changed routes reused the original key");
    auto overrideRequest = request();
    overrideRequest.serverNameOverride = "different.example.net";
    expect(session.connect(std::move(overrideRequest), key("connect")).errorCode == "lan_idempotency_conflict",
        "changed TLS name reused the original key");
    auto changedProfile = request();
    changedProfile.profile = secret(profileText() + "# different bytes\n");
    expect(session.connect(std::move(changedProfile), key("connect")).errorCode == "lan_idempotency_conflict",
        "changed profile reused the original key");
    expect(session.connect(request(), key("connect", 2U)).errorCode == "lan_busy" && runtime->starts == 1U,
        "new connect replaced active LAN session");
    expect(!session.disconnect(key("disconnect")).connected, "disconnect failed");
    const auto repeated = session.connect(request(), key("connect"));
    expect(!repeated.connected && runtime->starts == 1U, "historical connect resurrected a disconnected session");
    expectSafe(repeated);
}

void disconnectPreservesBlockAndReleaseRequiresCleanup()
{
    auto runtime = std::make_shared<FakeRuntime>();
    OpenVpnLanSession session(runtime, manual());
    expect(session.connect(request(), key("connect")).connected, "initial connect failed");
    expect(session.releaseProtection(key("release-protection")).errorCode == "lan_busy" && runtime->releases == 0U,
        "active LAN protection was released");
    const auto disconnected = session.disconnect(key("disconnect"));
    expect(!disconnected.connected && !disconnected.cleanupRequired && disconnected.protectionRetained &&
        disconnected.routes.size() == 2U && runtime->releases == 0U, "disconnect dropped LAN protection");
    expectSafe(disconnected);
    const auto changed = session.connect(request("10.43.0.0/16"), key("connect", 2U));
    expect(changed.errorCode == "lan_routes_unavailable" && changed.routes == disconnected.routes &&
        changed.protectionRetained && runtime->starts == 1U && runtime->stops == 1U && runtime->releases == 0U,
        "changed LAN destinations implicitly replaced retained protection");
    const auto released = session.releaseProtection(key("release-protection", 2U));
    expect(released.error == LocalAgentError::None && !released.protectionRetained && released.routes.empty() &&
        runtime->releases == 1U, "explicit clean release failed");
    expectSafe(released);
    expect(session.connect(request("10.43.0.0/16"), key("connect", 3U)).connected && runtime->starts == 2U,
        "explicit release did not allow a new LAN route set");
}

void startupExceptionsCleanOnlyOwnedRuntime()
{
    auto runtime = std::make_shared<FakeRuntime>();
    OpenVpnLanSession session(runtime, manual());
    runtime->throwStart = true;
    const auto failed = session.connect(request(), key("connect"));
    expect(!failed.connected && !failed.cleanupRequired && failed.protectionRetained &&
        failed.errorCode == "lan_start_failed" && runtime->stops == 1U && runtime->releases == 0U,
        "partial exception start was not cleaned with retained protection");
    expectSafe(failed);
    runtime->throwStart = false;
    runtime->startFailure = VpnAdapterError::EndpointResolutionFailure;
    const auto endpoint = session.connect(request(), key("connect", 2U));
    expect(endpoint.errorCode == "lan_endpoint_unavailable" && runtime->stops == 2U,
        "endpoint failure was not cleaned and safely classified");
    expectSafe(endpoint);
}

void nativeRouteAndGuardFailuresNeverClaimConnected()
{
    for (unsigned mode = 0U; mode < 5U; ++mode) {
        auto runtime = std::make_shared<FakeRuntime>();
        OpenVpnLanSession session(runtime, manual());
        if (mode == 0U) runtime->nativeAuthenticated = false;
        if (mode == 1U) runtime->routesCommitted = false;
        if (mode == 2U) runtime->missingLuid = true;
        if (mode == 3U) runtime->guardFails = true;
        if (mode == 4U) runtime->wrongRoutes = true;
        const auto failed = session.connect(request(), key("connect"));
        expect(!failed.connected && !failed.nativeAuthenticated && runtime->stops == 1U,
            "native/route/guard failure was reported as connected");
        expectSafe(failed);
    }
}

void uncertainCleanupBlocksReconnectAndRelease()
{
    auto runtime = std::make_shared<FakeRuntime>();
    OpenVpnLanSession session(runtime, manual());
    expect(session.connect(request(), key("connect")).connected, "initial connect failed");
    runtime->stopFails = true;
    runtime->recoveryFails = true;
    const auto failed = session.disconnect(key("disconnect"));
    expect(failed.cleanupRequired && failed.protectionRetained && !failed.connected &&
        failed.interfaceLuid == 73U, "failed cleanup was hidden");
    expectSafe(failed);
    expect(session.connect(request(), key("connect", 2U)).errorCode == "lan_cleanup_required" &&
        session.releaseProtection(key("release-protection")).errorCode == "lan_cleanup_required" &&
        runtime->starts == 1U && runtime->releases == 0U, "uncertain cleanup allowed a new start or release");
    runtime->stopFails = false;
    runtime->recoveryFails = false;
    const auto retried = session.disconnect(key("disconnect", 2U));
    expect(!retried.cleanupRequired && retried.protectionRetained && runtime->recovers == 2U,
        "explicit cleanup retry did not recover only owned journal");
}

void falseCleanupAndReleaseSuccessAreRejected()
{
    auto runtime = std::make_shared<FakeRuntime>();
    OpenVpnLanSession session(runtime, manual());
    expect(session.connect(request(), key("connect")).connected, "initial connect failed");
    runtime->stopLies = true;
    expect(session.disconnect(key("disconnect")).cleanupRequired,
        "stop success with surviving instance was trusted");
    runtime->stopLies = false;
    expect(!session.disconnect(key("disconnect", 2U)).cleanupRequired, "recovery failed");
    runtime->releaseLies = true;
    const auto release = session.releaseProtection(key("release-protection"));
    expect(release.errorCode == "lan_release_failed" && release.protectionRetained,
        "release success with retained filter was trusted");
    expectSafe(release);
}

void recoveryRestoresOnlyOwnRetainedPolicy()
{
    auto runtime = std::make_shared<FakeRuntime>();
    const auto parsed = parseOpenVpnLanProfile(secret(profileText()), "10.42.0.0/16");
    expect(parsed.parsed(), "recovery fixture parse failed");
    runtime->receivedRoutes = parsed.profile->routes;
    runtime->retained = true;
    runtime->active = true;
    {
        OpenVpnLanSession session(runtime, manual());
        const auto recovered = session.status();
        expect(!recovered.connected && !recovered.cleanupRequired && recovered.protectionRetained &&
            recovered.routes == std::vector<std::string>{"10.42.0.0/16"} && runtime->recovers == 1U,
            "restart did not recover its own retained LAN policy");
        expectSafe(recovered);
    }
    expect(runtime->retained && runtime->releases == 0U, "destructor released retained restart protection");
    runtime->recoveryFails = true;
    OpenVpnLanSession failed(runtime, manual());
    expect(failed.status().cleanupRequired && failed.status().errorCode == "lan_recovery_failed",
        "failed recovery was not surfaced");
}

void unexpectedDownAndObservationFailureRemainProtected()
{
    auto runtime = std::make_shared<FakeRuntime>();
    OpenVpnLanSession session(runtime, manual());
    expect(session.connect(request(), key("connect")).connected, "initial connect failed");
    runtime->nativeHealthy = false;
    const auto down = session.status();
    expect(!down.connected && down.protectionRetained && !down.cleanupRequired && runtime->stops == 1U,
        "native down did not stop its own session with retained block");
    expectSafe(down);
    runtime->nativeHealthy = true;
    expect(session.connect(request(), key("connect", 2U)).connected, "new explicit connect failed");
    runtime->throwObservation = true;
    const auto uncertain = session.status();
    expect(uncertain.cleanupRequired && uncertain.protectionRetained && !uncertain.connected,
        "unobservable cleanup was presented as clean");
    expectSafe(uncertain);
    runtime->throwObservation = false;
}

void acknowledgementFailureCannotTouchOtherOrAcknowledgedSession()
{
    auto runtime = std::make_shared<FakeRuntime>();
    OpenVpnLanSession session(runtime, manual());
    expect(session.connect(request(), key("connect")).connected, "initial connect failed");
    session.abandon(key("connect", 2U));
    expect(session.status().connected && runtime->stops == 0U, "foreign abandon stopped LAN session");
    session.abandon(key("connect"));
    const auto abandoned = session.status();
    expect(!abandoned.connected && abandoned.protectionRetained && abandoned.errorCode == "lan_ack_failed",
        "unacknowledged start was not safely abandoned");
    expect(!session.connect(request(), key("connect")).connected && runtime->starts == 1U,
        "abandoned request retry restarted the tunnel");
    expect(session.connect(request(), key("connect", 2U)).connected && session.acknowledge(key("connect", 2U)),
        "new explicit connect acknowledgement failed");
    session.abandon(key("connect", 2U));
    expect(session.status().connected && runtime->stops == 1U, "receipt failure abandoned acknowledged session");
}

void boundedCachePinsActiveConnect()
{
    auto runtime = std::make_shared<FakeRuntime>();
    OpenVpnLanSession session(runtime, manual(3U));
    expect(session.connect(request(), key("connect")).connected, "initial connect failed");
    for (unsigned index = 2U; index < 80U; ++index) {
        expect(session.connect(request(), key("connect", index)).errorCode == "lan_busy",
            "bounded replay churn replaced active session");
    }
    expect(session.connect(request("10.43.0.0/16"), key("connect")).errorCode == "lan_idempotency_conflict" &&
        runtime->starts == 1U, "bounded cache evicted active request binding");
    expect(!session.disconnect(key("disconnect")).connected, "bounded cache prevented disconnect");
    expect(!session.acknowledge(key("connect", 2U)), "completed replay cache grew without bound");
}

void watchdogAndShutdownOwnTheirLifecycle()
{
    auto runtime = std::make_shared<FakeRuntime>();
    {
        OpenVpnLanSession session(runtime, {.watchdogInterval = std::chrono::milliseconds(10)});
        expect(session.connect(request(), key("connect")).connected, "watchdog fixture connect failed");
        runtime->nativeHealthy = false;
        const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(2);
        while (runtime->active && std::chrono::steady_clock::now() < deadline) {
            std::this_thread::sleep_for(std::chrono::milliseconds(5));
        }
        expect(!runtime->active && runtime->retained && runtime->stops == 1U,
            "watchdog required GUI status polling to stop dead native session");
        runtime->nativeHealthy = true;
        expect(session.connect(request(), key("connect", 2U)).connected, "watchdog reconnect failed");
        expect(session.shutdown() && !runtime->active && runtime->retained,
            "shutdown returned before owned native cleanup");
        expect(session.shutdown() && runtime->stops == 2U, "shutdown was not idempotent");
        expect(session.connect(request(), key("connect", 3U)).error == LocalAgentError::Unavailable &&
            session.releaseProtection(key("release-protection")).error == LocalAgentError::Unavailable,
            "stopped session accepted mutations");
    }
    expect(runtime->stops == 2U && runtime->releases == 0U,
        "destructor repeated cleanup or released LAN blocks");
}

void concurrentDuplicateCommandsExecuteOnce()
{
    auto runtime = std::make_shared<FakeRuntime>();
    OpenVpnLanSession session(runtime, manual());
    std::array<OpenVpnLanStatus, 2U> results;
    std::thread first([&] { results[0] = session.connect(request(), key("connect")); });
    std::thread second([&] { results[1] = session.connect(request(), key("connect")); });
    first.join();
    second.join();
    expect(results[0].connected && results[1].connected && runtime->starts == 1U,
        "concurrent duplicate connects did not serialize to one native start");
    std::thread stopFirst([&] { results[0] = session.disconnect(key("disconnect")); });
    std::thread stopSecond([&] { results[1] = session.disconnect(key("disconnect")); });
    stopFirst.join();
    stopSecond.join();
    expect(!results[0].connected && !results[1].connected && runtime->stops == 1U && runtime->retained,
        "concurrent duplicate disconnects repeated teardown or dropped protection");
}

} // namespace

int main()
{
    constructorRejectsPrimaryBeforeRecovery();
    invalidProfilesNeverMutateRuntime();
    nativeAndRoutesNotInternetDefineConnected();
    repeatsAreBoundAndNeverReconnect();
    disconnectPreservesBlockAndReleaseRequiresCleanup();
    startupExceptionsCleanOnlyOwnedRuntime();
    nativeRouteAndGuardFailuresNeverClaimConnected();
    uncertainCleanupBlocksReconnectAndRelease();
    falseCleanupAndReleaseSuccessAreRejected();
    recoveryRestoresOnlyOwnRetainedPolicy();
    unexpectedDownAndObservationFailureRemainProtected();
    acknowledgementFailureCannotTouchOtherOrAcknowledgedSession();
    boundedCachePinsActiveConnect();
    watchdogAndShutdownOwnTheirLifecycle();
    concurrentDuplicateCommandsExecuteOnce();
    std::cout << "OpenVPN LAN session tests passed (15 groups)\n";
    return EXIT_SUCCESS;
}
