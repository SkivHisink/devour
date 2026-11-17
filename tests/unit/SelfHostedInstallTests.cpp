#include "client/SelfHostedInstall.h"
#include "client/SelfHostedKeyCatalogCodec.h"
#include "client/XrayShareLink.h"

#include <nlohmann/json.hpp>

#include <algorithm>
#include <functional>
#include <iostream>
#include <stdexcept>
#include <string>
#include <type_traits>
#include <utility>

namespace {

using namespace devour::client;
using devour::profile::SecretBytes;
using Protocol = SelfHostedInstallProtocol;
using Error = SelfHostedInstallError;
using Stage = SelfHostedInstallStage;

constexpr std::string_view Server = "11111111-1111-4111-8111-111111111111";
constexpr std::string_view OtherServer = "22222222-2222-4222-8222-222222222222";
constexpr std::string_view KeyA = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa";
constexpr std::string_view KeyB = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb";
constexpr std::string_view KeyC = "cccccccc-cccc-4ccc-8ccc-cccccccccccc";
constexpr std::string_view KeyD = "dddddddd-dddd-4ddd-8ddd-dddddddddddd";
constexpr std::string_view KeyE = "eeeeeeee-eeee-4eee-8eee-eeeeeeeeeeee";
constexpr std::string_view Password = "synthetic-install-password";

static_assert(!std::is_copy_constructible_v<SelfHostedInstallRequest>);
static_assert(!std::is_copy_constructible_v<SelfHostedInstalledKey>);

void expect(const bool condition, const std::string_view message)
{
    if (!condition) throw std::runtime_error(std::string(message));
}

SecretBytes secret(const std::string_view value)
{
    return SecretBytes(std::vector<std::uint8_t>(value.begin(), value.end()));
}

std::string base64(const std::string_view text)
{
    constexpr std::string_view alphabet =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    std::string output;
    std::uint32_t bits = 0U;
    unsigned int count = 0U;
    for (const unsigned char byte : text) {
        bits = (bits << 8U) | byte;
        count += 8U;
        while (count >= 6U) {
            count -= 6U;
            output.push_back(alphabet[(bits >> count) & 63U]);
        }
        bits &= (1U << count) - 1U;
    }
    if (count != 0U) output.push_back(alphabet[bits << (6U - count)]);
    while (output.size() % 4U != 0U) output.push_back('=');
    return output;
}

std::string vmess(const std::string_view host = "203.0.113.10",
    const int port = 443, const bool tls = true, const bool websocket = false,
    const std::string_view domain = "tls.example")
{
    const nlohmann::json object{
        {"v", "2"}, {"ps", "Test VMess"}, {"add", host}, {"port", port},
        {"id", "7b7dfcf4-3874-4efe-9af5-776a9abef622"}, {"aid", "0"},
        {"scy", "auto"}, {"net", websocket ? "ws" : "tcp"}, {"type", "none"},
        {"host", ""}, {"path", websocket ? "/test" : ""},
        {"tls", tls ? "tls" : ""}, {"sni", tls ? domain : ""}};
    return "vmess://" + base64(object.dump());
}

std::string trojan(const std::string_view host = "203.0.113.10", const int port = 8443,
    const std::string_view domain = "tls.example")
{
    return "trojan://synthetic-vpn-password@" + std::string(host) + ":" +
        std::to_string(port) + "?sni=" + std::string(domain) + "#Test%20Trojan";
}

std::string reality(const std::string_view host = "203.0.113.10", const int port = 9443)
{
    auto publicKey = base64(std::string(32U, '\x41'));
    std::replace(publicKey.begin(), publicKey.end(), '+', '-');
    std::replace(publicKey.begin(), publicKey.end(), '/', '_');
    while (publicKey.ends_with('=')) publicKey.pop_back();
    return "vless://7b7dfcf4-3874-4efe-9af5-776a9abef622@" + std::string(host) + ":" +
        std::to_string(port) + "?security=reality&encryption=none&fp=chrome&pbk=" +
        publicKey + "&sid=1234abcd&flow=xtls-rprx-vision&sni=tls.example";
}

std::string shadowsocks(const std::string_view host = "203.0.113.10", const int port = 8388,
    const std::string_view method = "2022-blake3-aes-256-gcm")
{
    auto password = base64(std::string(32U, '\x41'));
    // This synthetic fixture needs only padding escaped in plain SIP002 userinfo.
    while (password.ends_with('=')) password.replace(password.size() - 1U, 1U, "%3D");
    return "ss://" + std::string(method) + ":" + password + "@" + std::string(host) + ":" +
        std::to_string(port);
}

SelfHostedInstallRequest request()
{
    SelfHostedInstallRequest value;
    value.plan = {std::string(Server), "203.0.113.10", 22U, "root", {
        {Protocol::Vmess, std::string(KeyA), 443U},
        {Protocol::Trojan, std::string(KeyB), 8443U}}, "tls.example"};
    value.trustedHostKey = SelfHostedSshFingerprint{};
    value.trustedHostKey->fill(0x42U);
    value.password = secret(Password);
    return value;
}

SelfHostedInstallRequest fourProtocolRequest()
{
    auto value = request();
    value.plan.selections.push_back({Protocol::VlessReality, std::string(KeyD), 9443U});
    value.plan.selections.push_back({Protocol::Shadowsocks2022, std::string(KeyE), 8388U});
    return value;
}

class FakeRemote final : public ISelfHostedInstallRemote {
public:
    SelfHostedInstallHost host{true, *request().trustedHostKey};
    SelfHostedInstallPreflight checks{true, true, true, true, true};
    bool authenticated{true};
    bool completed{true};
    bool passwordSeen{false};
    const SecretBytes* authenticationPassword{nullptr};
    int closes{0};
    std::vector<std::string> calls;
    std::function<void(std::string_view)> hook;
    std::function<void(SelfHostedInstallReply&)> alter;

    void called(const std::string_view name, const std::stop_token stop,
        const std::chrono::seconds budget)
    {
        calls.emplace_back(name);
        expect(!stop.stop_requested(), "operation called after cancellation");
        expect(budget == (name == "install" ? SelfHostedInstallWriteBudget :
            SelfHostedInstallReadBudget), "wrong operation budget");
        if (hook) hook(name);
    }

    SelfHostedInstallHost connect(const std::string_view address,
        const std::uint16_t port, const std::stop_token stop,
        const std::chrono::seconds budget) override
    {
        expect(address == "203.0.113.10" && port == 22U, "target not preserved");
        called("connect", stop, budget);
        return host;
    }

    bool authenticate(const std::string_view login, const SecretBytes& password,
        const std::stop_token stop, const std::chrono::seconds budget) override
    {
        expect(login == "root", "login not preserved");
        passwordSeen = std::ranges::equal(password.bytes(), secret(Password).bytes());
        authenticationPassword = &password;
        called("authenticate", stop, budget);
        return authenticated;
    }

    SelfHostedInstallPreflight preflight(const SelfHostedInstallPlan& plan,
        const std::stop_token stop, const std::chrono::seconds budget) override
    {
        expect(plan.serverId == Server, "preflight lost server identity");
        expect(authenticationPassword != nullptr && authenticationPassword->size() == 0U,
            "SSH password retained after authentication");
        called("preflight", stop, budget);
        return checks;
    }

    SelfHostedInstallReply install(const SelfHostedInstallPlan& plan,
        const std::stop_token stop, const std::chrono::seconds budget) override
    {
        called("install", stop, budget);
        SelfHostedInstallReply reply;
        reply.completed = completed;
        // Deliberately reverse results: correspondence is by protocol, not order.
        for (auto it = plan.selections.rbegin(); it != plan.selections.rend(); ++it) {
            std::string link;
            switch (it->protocol) {
            case Protocol::Vmess: link = vmess(plan.ipv4, it->port, true, false, plan.domain); break;
            case Protocol::Trojan: link = trojan(plan.ipv4, it->port, plan.domain); break;
            case Protocol::VlessReality: link = reality(plan.ipv4, it->port); break;
            case Protocol::Shadowsocks2022: link = shadowsocks(plan.ipv4, it->port); break;
            }
            reply.keys.push_back({it->protocol, secret(link)});
        }
        if (alter) alter(reply);
        return reply;
    }

    void close() noexcept override { ++closes; }
};

std::vector<std::uint8_t> snapshot(const SelfHostedKeyCatalog& catalog)
{
    const auto result = SelfHostedKeyCatalogCodec::encode(catalog);
    expect(result.encoded(), "snapshot failed");
    return {result.bytes.bytes().begin(), result.bytes.bytes().end()};
}

void seed(SelfHostedKeyCatalog& catalog)
{
    expect(catalog.importKey(OtherServer, KeyC, trojan()) == SelfHostedKeyError::None,
        "seed failed");
}

void successAndIsolation()
{
    SelfHostedKeyCatalog catalog;
    seed(catalog);
    const auto existing = catalog.prepareConnection(KeyC,
        {ConnectionSourceKind::SelfHosted, std::string(OtherServer)});
    expect(existing.has_value(), "existing preparation failed");
    FakeRemote remote;
    const auto result = runSelfHostedInstall(request(), catalog, remote);
    expect(result.succeeded() && result.importedKeys == 2U &&
        result.remoteMayHaveChanged && result.stage == Stage::Complete, "success lost");
    expect(catalog.size() == 3U && remote.closes == 1 && remote.passwordSeen,
        "catalog/auth/close incomplete");
    const auto preserved = catalog.prepareConnection(KeyC,
        {ConnectionSourceKind::SelfHosted, std::string(OtherServer)});
    expect(preserved && preserved->metadata.serverId == existing->metadata.serverId &&
        preserved->metadata.keyId == existing->metadata.keyId &&
        preserved->metadata.label == existing->metadata.label &&
        preserved->metadata.protocol == existing->metadata.protocol &&
        preserved->metadata.transport == existing->metadata.transport &&
        std::ranges::equal(preserved->configuration.bytes(), existing->configuration.bytes()),
        "successful install changed an existing credential");
    expect(remote.calls == std::vector<std::string>{"connect", "authenticate", "preflight", "install"},
        "transaction ordering changed");
    for (const auto key : {KeyA, KeyB}) {
        expect(catalog.prepareConnection(key, {ConnectionSourceKind::SelfHosted,
            std::string(Server)}).has_value(), "own key unusable in catalog");
        expect(!catalog.prepareConnection(key, {ConnectionSourceKind::SelfHosted,
            std::string(OtherServer)}), "key crossed self-hosted server");
        expect(!catalog.prepareConnection(key, {ConnectionSourceKind::Operator,
            "operator-exit"}), "key crossed into operator pool");
    }
}

void eachProtocolAlone()
{
    for (const auto protocol : {Protocol::Vmess, Protocol::Trojan,
        Protocol::VlessReality, Protocol::Shadowsocks2022}) {
        auto value = fourProtocolRequest();
        std::erase_if(value.plan.selections, [protocol](const auto& selected) {
            return selected.protocol != protocol;
        });
        SelfHostedKeyCatalog catalog;
        FakeRemote remote;
        const auto result = runSelfHostedInstall(std::move(value), catalog, remote);
        expect(result.succeeded() && result.importedKeys == 1U && catalog.size() == 1U,
            "single protocol selection failed");
    }
}

void allFourProtocolsAndBareIpDefaults()
{
    for (const bool withTls : {false, true}) {
        auto value = fourProtocolRequest();
        if (!withTls) {
            std::erase_if(value.plan.selections, [](const auto& selected) {
                return selected.protocol == Protocol::Vmess || selected.protocol == Protocol::Trojan;
            });
            value.plan.domain.clear();
        }
        SelfHostedKeyCatalog catalog;
        seed(catalog);
        FakeRemote remote;
        const auto result = runSelfHostedInstall(std::move(value), catalog, remote);
        const auto count = withTls ? 4U : 2U;
        expect(result.succeeded() && result.importedKeys == count && catalog.size() == count + 1U &&
            remote.calls.size() == 4U && remote.closes == 1, "modern protocol selection failed");
        for (const auto key : {KeyD, KeyE}) {
            expect(catalog.prepareConnection(key, {ConnectionSourceKind::SelfHosted,
                std::string(Server)}).has_value(), "modern installed key is unusable");
        }
    }
}

void planValidationAndTlsDomains()
{
    auto value = request();
    expect(validSelfHostedInstallPlan(value.plan), "valid plan rejected");
    value.password = {};
    value.trustedHostKey.reset();
    expect(validSelfHostedInstallPlan(value.plan) &&
        validateSelfHostedInstallRequest(value) == Error::InvalidRequest,
        "plan validation depends on credentials or trust");
    for (const std::string_view domain : {"tls.example", "TLS.EXAMPLE", "vpn.sub.example", "xn--e1afmkfd.example"}) {
        auto accepted = request();
        accepted.plan.domain = domain;
        expect(validSelfHostedInstallPlan(accepted.plan), "valid DNS domain rejected");
        SelfHostedKeyCatalog catalog;
        FakeRemote remote;
        expect(runSelfHostedInstall(std::move(accepted), catalog, remote).succeeded(),
            "TLS domain canonicalization failed");
    }
    for (const std::string_view domain : {"", "localhost", "203.0.113.10", "*.example.com", "-bad.example",
        "bad-.example", "bad..example", ".example.com", "example.com.", "https://example.com", "example.com;id",
        "example.com\n", "bad_name.example", "bad example.com", "example.com:443"}) {
        for (const auto protocol : {Protocol::Vmess, Protocol::Trojan}) {
            auto rejected = request();
            std::erase_if(rejected.plan.selections, [protocol](const auto& selected) {
                return selected.protocol != protocol;
            });
            rejected.plan.domain = domain;
            expect(!validSelfHostedInstallPlan(rejected.plan), "invalid TLS domain validated");
            SelfHostedKeyCatalog catalog;
            FakeRemote remote;
            const auto result = runSelfHostedInstall(std::move(rejected), catalog, remote);
            expect(result.error == Error::InvalidRequest && remote.calls.empty(),
                "invalid TLS domain contacted remote");
        }
    }
    for (const auto domain : {std::string(64U, 'a') + ".example", std::string(254U, 'a')}) {
        auto rejected = request();
        rejected.plan.domain = domain;
        expect(!validSelfHostedInstallPlan(rejected.plan), "oversize DNS domain validated");
    }
    // HTTP-01 also needs port 80 when a different, modern protocol selected it.
    for (std::size_t collision = 0U; collision <= 4U; ++collision) {
        auto rejected = fourProtocolRequest();
        if (collision == 4U) rejected.plan.sshPort = 80U;
        else rejected.plan.selections[collision].port = 80U;
        expect(!validSelfHostedInstallPlan(rejected.plan), "TLS plan consumed HTTP-01 port 80");
        SelfHostedKeyCatalog catalog;
        FakeRemote remote;
        const auto result = runSelfHostedInstall(std::move(rejected), catalog, remote);
        expect(result.error == Error::InvalidRequest && remote.calls.empty(),
            "TLS HTTP-01 port collision contacted remote");
    }
    for (const bool sshOnHttpPort : {false, true}) {
        auto accepted = fourProtocolRequest();
        std::erase_if(accepted.plan.selections, [](const auto& selected) {
            return selected.protocol == Protocol::Vmess || selected.protocol == Protocol::Trojan;
        });
        accepted.plan.domain.clear();
        if (sshOnHttpPort) accepted.plan.sshPort = 80U;
        else accepted.plan.selections[0U].port = 80U;
        expect(validSelfHostedInstallPlan(accepted.plan), "modern-only plan unnecessarily reserved port 80");
    }
}

void invalidRequestsNeverConnect()
{
    using Edit = std::function<void(SelfHostedInstallRequest&)>;
    std::vector<Edit> edits{
        [](auto& r) { r.plan.serverId = "invalid"; },
        [](auto& r) { r.plan.sshPort = 0U; },
        [](auto& r) { r.plan.login = "root;id"; },
        [](auto& r) { r.plan.login = "-option"; },
        [](auto& r) { r.plan.login = std::string(33U, 'a'); },
        [](auto& r) { r.plan.login.clear(); },
        [](auto& r) { r.password = {}; },
        [](auto& r) { r.password = secret(std::string(1025U, 'p')); },
        [](auto& r) { r.password = secret(std::string("p\0q", 3U)); },
        [](auto& r) { r.plan.selections.clear(); },
        [](auto& r) { r.plan.domain.clear(); },
        [](auto& r) { r.plan.selections.push_back({Protocol::Trojan, std::string(KeyC), 9443U}); },
        [](auto& r) {
            auto expanded = fourProtocolRequest();
            r.plan.selections = expanded.plan.selections;
            r.plan.selections.push_back({Protocol::Trojan, std::string(KeyC), 10443U});
        },
        [](auto& r) { r.plan.selections[0].keyId = "bad"; },
        [](auto& r) { r.plan.selections[0].port = 0U; },
        [](auto& r) { r.plan.selections[0].port = r.plan.sshPort; },
        [](auto& r) { r.plan.selections[1].port = r.plan.selections[0].port; },
        [](auto& r) { r.plan.selections[1].keyId = r.plan.selections[0].keyId; },
        [](auto& r) { r.plan.selections[1].protocol = r.plan.selections[0].protocol; },
        [](auto& r) { r.plan.selections[0].protocol = static_cast<Protocol>(255U); },
        [](auto& r) { r.trustedHostKey.reset(); },
        [](auto& r) { r.trustedHostKey->fill(0U); },
    };
    for (const auto address : {"", "203.0.113.010", "203.0.113.256", "203.0.113", "203.0.113.10;id",
        "203.0.113.10\n", "example.org", "::1", "2001:db8::1", "127.0.0.1", "0.1.2.3",
        "10.0.0.1", "172.16.0.1", "192.168.0.1", "169.254.1.2", "100.64.0.1",
        "198.18.0.1", "224.0.0.1", "255.255.255.255"}) {
        edits.emplace_back([address](auto& r) { r.plan.ipv4 = address; });
    }
    for (const auto& edit : edits) {
        SelfHostedKeyCatalog catalog;
        seed(catalog);
        const auto before = snapshot(catalog);
        auto value = request();
        edit(value);
        const auto expected = validateSelfHostedInstallRequest(value);
        expect(expected != Error::None, "invalid request validated");
        FakeRemote remote;
        const auto result = runSelfHostedInstall(std::move(value), catalog, remote);
        expect(result.error == expected && result.stage == Stage::Validation &&
            !result.remoteMayHaveChanged && result.importedKeys == 0U,
            "invalid request reached transaction");
        expect(remote.calls.empty() && remote.closes == 0 && snapshot(catalog) == before,
            "invalid request caused side effects");
    }
}

void hostTrustBeforePassword()
{
    for (std::size_t byte = 0U; byte < 32U; ++byte) {
        SelfHostedKeyCatalog catalog;
        FakeRemote remote;
        remote.host.fingerprint[byte] ^= 1U;
        const auto result = runSelfHostedInstall(request(), catalog, remote);
        expect(result.error == Error::HostKeyMismatch && result.stage == Stage::HostVerification &&
            !remote.passwordSeen && remote.calls.size() == 1U && remote.closes == 1 &&
            !result.remoteMayHaveChanged && catalog.size() == 0U, "untrusted host got credentials");
    }
}

void firstConnectionConfirmationBeforePassword()
{
    for (const bool accept : {false, true}) {
        auto value = request();
        value.trustedHostKey.reset();
        expect(validateSelfHostedInstallRequest(value) == Error::HostKeyRequired,
            "missing trust passed legacy validator");
        SelfHostedKeyCatalog catalog;
        FakeRemote remote;
        int prompts = 0;
        const auto result = runSelfHostedInstall(std::move(value), catalog, remote, {},
            [&](const SelfHostedInstallHost& host, const std::stop_token stop) {
                ++prompts;
                expect(host.connected && host.fingerprint == remote.host.fingerprint &&
                    !stop.stop_requested() && !remote.passwordSeen &&
                    remote.calls == std::vector<std::string>{"connect"},
                    "host confirmation did not precede credentials on the connected session");
                return accept;
            });
        expect(prompts == 1 && remote.closes == 1 &&
            std::ranges::count(remote.calls, "connect") == 1, "first trust reconnected or reprompted");
        expect(accept ? result.succeeded() && remote.passwordSeen :
            result.error == Error::HostKeyMismatch && !remote.passwordSeen && catalog.size() == 0U &&
            !result.remoteMayHaveChanged && remote.calls.size() == 1U,
            "first trust rejection authenticated or modified state");
    }
    // A supplied prior trust value always wins; callbacks cannot override a mismatch.
    for (const bool matching : {false, true}) {
        SelfHostedKeyCatalog catalog;
        FakeRemote remote;
        if (!matching) remote.host.fingerprint[0U] ^= 1U;
        int prompts = 0;
        const auto result = runSelfHostedInstall(request(), catalog, remote, {},
            [&](const auto&, auto) { ++prompts; return true; });
        expect(prompts == 0 && (matching ? result.succeeded() :
            result.error == Error::HostKeyMismatch && !remote.passwordSeen),
            "prior fingerprint silently replaced through confirmation");
    }
    for (const bool connected : {false, true}) {
        auto value = request();
        value.trustedHostKey.reset();
        SelfHostedKeyCatalog catalog;
        FakeRemote remote;
        remote.host.connected = connected;
        remote.host.fingerprint.fill(0U);
        int prompts = 0;
        const auto result = runSelfHostedInstall(std::move(value), catalog, remote, {},
            [&](const auto&, auto) { ++prompts; return true; });
        expect(prompts == 0 && result.error == (connected ? Error::HostKeyMismatch :
            Error::ConnectionFailed) && !remote.passwordSeen && remote.closes == 1,
            "disconnected or zero fingerprint prompted or authenticated");
    }
    {
        auto value = request();
        value.trustedHostKey->fill(0U);
        SelfHostedKeyCatalog catalog;
        FakeRemote remote;
        int prompts = 0;
        const auto result = runSelfHostedInstall(std::move(value), catalog, remote, {},
            [&](const auto&, auto) { ++prompts; return true; });
        expect(result.error == Error::HostKeyRequired && prompts == 0 && remote.calls.empty(),
            "zero explicit trust was converted into a first-connection prompt");
    }
    for (const bool cancel : {false, true}) {
        auto value = request();
        value.trustedHostKey.reset();
        std::stop_source stop;
        SelfHostedKeyCatalog catalog;
        FakeRemote remote;
        const auto result = runSelfHostedInstall(std::move(value), catalog, remote, stop.get_token(),
            [&](const auto&, auto) -> bool {
                if (cancel) { stop.request_stop(); return true; }
                throw std::runtime_error("synthetic callback exception");
            });
        expect(result.error == (cancel ? Error::Cancelled : Error::InternalFailure) &&
            !remote.passwordSeen && !result.remoteMayHaveChanged && catalog.size() == 0U &&
            remote.closes == 1, "confirmation cancellation/exception leaked into authentication");
    }
}

void earlyFailuresStopBeforeInstall()
{
    for (int failure = 0; failure < 7; ++failure) {
        SelfHostedKeyCatalog catalog;
        seed(catalog);
        const auto before = snapshot(catalog);
        FakeRemote remote;
        Error expected = Error::PreflightRejected;
        if (failure == 0) { remote.host.connected = false; expected = Error::ConnectionFailed; }
        if (failure == 1) { remote.authenticated = false; expected = Error::AuthenticationFailed; }
        if (failure == 2) remote.checks.supportedPlatform = false;
        if (failure == 3) remote.checks.administrativeAccess = false;
        if (failure == 4) remote.checks.cleanTarget = false;
        if (failure == 5) remote.checks.portsAvailable = false;
        if (failure == 6) remote.checks.approvedBundleAvailable = false;
        const auto result = runSelfHostedInstall(request(), catalog, remote);
        expect(result.error == expected && !result.remoteMayHaveChanged && remote.closes == 1 &&
            std::ranges::find(remote.calls, "install") == remote.calls.end() &&
            snapshot(catalog) == before, "preflight failure mutated state");
    }
}

void cancellationAtEveryBoundary()
{
    for (const std::string point : {"before", "connect", "authenticate", "preflight", "install"}) {
        std::stop_source stop;
        FakeRemote remote;
        remote.hook = [&](const auto called) { if (called == point) stop.request_stop(); };
        if (point == "before") stop.request_stop();
        SelfHostedKeyCatalog catalog;
        seed(catalog);
        const auto before = snapshot(catalog);
        const auto result = runSelfHostedInstall(request(), catalog, remote, stop.get_token());
        expect(result.error == Error::Cancelled && !result.succeeded() &&
            result.remoteMayHaveChanged == (point == "install") && result.importedKeys == 0U &&
            snapshot(catalog) == before && remote.closes == (point == "before" ? 0 : 1),
            "cancellation lost atomicity or remote uncertainty");
    }
}

void exceptionsAreSanitizedAndClosed()
{
    for (const std::string point : {"connect", "authenticate", "preflight", "install"}) {
        FakeRemote remote;
        remote.hook = [&](const auto called) {
            if (called == point) throw std::runtime_error(std::string(Password));
        };
        SelfHostedKeyCatalog catalog;
        seed(catalog);
        const auto before = snapshot(catalog);
        const auto result = runSelfHostedInstall(request(), catalog, remote);
        expect(result.error == Error::InternalFailure && remote.closes == 1 &&
            result.remoteMayHaveChanged == (point == "install") &&
            snapshot(catalog) == before && selfHostedInstallErrorCode(result.error) == "internal_failure",
            "exception escaped or lost cleanup");
    }
}

void failedInstallIsUncertain()
{
    FakeRemote remote;
    remote.completed = false;
    SelfHostedKeyCatalog catalog;
    const auto result = runSelfHostedInstall(request(), catalog, remote);
    expect(result.error == Error::InstallationFailed && result.stage == Stage::Installation &&
        result.remoteMayHaveChanged && result.importedKeys == 0U && catalog.size() == 0U &&
        remote.calls.size() == 4U && remote.closes == 1, "install failure retried or accepted");
}

void untrustedArtifactsAreAtomic()
{
    using Edit = std::function<void(SelfHostedInstallReply&)>;
    const std::vector<Edit> edits{
        [](auto& r) { r.keys.clear(); },
        [](auto& r) { r.keys.pop_back(); },
        [](auto& r) { r.keys.push_back({Protocol::Vmess, secret(vmess())}); },
        [](auto& r) { r.keys[1].protocol = r.keys[0].protocol; },
        [](auto& r) { r.keys[1].protocol = static_cast<Protocol>(255U); },
        [](auto& r) { r.keys[1].shareLink = secret("invalid"); },
        [](auto& r) { r.keys[1].shareLink = {}; },
        [](auto& r) { r.keys[1].shareLink = secret(std::string(MaximumXrayShareLinkBytes + 1U, 'x')); },
        [](auto& r) { r.keys[1].shareLink = secret(trojan()); },
        [](auto& r) { r.keys[1].shareLink = secret(vmess("203.0.113.11")); },
        [](auto& r) { r.keys[1].shareLink = secret(vmess("tls.example")); },
        [](auto& r) { r.keys[1].shareLink = secret(vmess("203.0.113.10", 9443)); },
        [](auto& r) { r.keys[1].shareLink = secret(vmess("203.0.113.10", 443, false)); },
        [](auto& r) { r.keys[1].shareLink = secret(vmess("203.0.113.10", 443, true, true)); },
        [](auto& r) { r.keys[1].shareLink = secret(vmess("203.0.113.10", 443, true, false, "other.example")); },
        [](auto& r) { r.keys[0].shareLink = secret(trojan("203.0.113.10", 8443, "other.example")); },
    };
    for (const auto& edit : edits) {
        SelfHostedKeyCatalog catalog;
        seed(catalog);
        const auto before = snapshot(catalog);
        FakeRemote remote;
        remote.alter = edit;
        const auto result = runSelfHostedInstall(request(), catalog, remote);
        expect(result.error == Error::InvalidArtifacts && result.stage == Stage::Import &&
            result.remoteMayHaveChanged && result.importedKeys == 0U && remote.closes == 1 &&
            snapshot(catalog) == before, "untrusted output partially published");
    }
}

void tamperedModernArtifactsAreAtomic()
{
    using Edit = std::function<void(SelfHostedInstallReply&)>;
    const std::vector<Edit> edits{
        [](auto& r) { r.keys.pop_back(); },
        [](auto& r) { r.keys[0U].protocol = Protocol::VlessReality; },
        [](auto& r) { r.keys[0U].shareLink = secret(shadowsocks("203.0.113.11")); },
        [](auto& r) { r.keys[0U].shareLink = secret(shadowsocks("entry.example")); },
        [](auto& r) { r.keys[0U].shareLink = secret(shadowsocks("203.0.113.10", 8389)); },
        [](auto& r) { r.keys[0U].shareLink = secret(shadowsocks("203.0.113.10", 8388, "aes-256-gcm")); },
        [](auto& r) { r.keys[0U].shareLink = secret(shadowsocks() + "?plugin=obfs-local"); },
        [](auto& r) { r.keys[0U].shareLink = secret(reality("203.0.113.10", 8388)); },
        [](auto& r) { r.keys[1U].shareLink = secret(reality("203.0.113.11")); },
        [](auto& r) { r.keys[1U].shareLink = secret(reality("entry.example")); },
        [](auto& r) { r.keys[1U].shareLink = secret(reality("203.0.113.10", 9444)); },
        [](auto& r) { r.keys[1U].shareLink = secret(trojan("203.0.113.10", 9443)); },
        [](auto& r) {
            r.keys[1U].shareLink = secret("vless://7b7dfcf4-3874-4efe-9af5-776a9abef622@"
                "203.0.113.10:9443?security=tls&sni=tls.example");
        },
        [](auto& r) { r.keys[1U].shareLink = secret(reality() + "&allowInsecure=1"); },
    };
    for (const auto& edit : edits) {
        SelfHostedKeyCatalog catalog;
        seed(catalog);
        const auto before = snapshot(catalog);
        FakeRemote remote;
        remote.alter = edit;
        const auto result = runSelfHostedInstall(fourProtocolRequest(), catalog, remote);
        expect(result.error == Error::InvalidArtifacts && result.stage == Stage::Import &&
            result.remoteMayHaveChanged && result.importedKeys == 0U && remote.closes == 1 &&
            snapshot(catalog) == before, "modern artifact tampering partially published keys");
    }
}

void catalogConflictsNeverConnect()
{
    for (const bool sameServer : {false, true}) {
        SelfHostedKeyCatalog catalog;
        expect(catalog.importKey(sameServer ? Server : OtherServer,
            sameServer ? KeyC : KeyA, trojan()) == SelfHostedKeyError::None, "conflict seed failed");
        const auto before = snapshot(catalog);
        FakeRemote remote;
        const auto result = runSelfHostedInstall(request(), catalog, remote);
        expect(result.error == Error::CatalogConflict && remote.calls.empty() &&
            !result.remoteMayHaveChanged && snapshot(catalog) == before, "catalog conflict touched server");
    }
    SelfHostedKeyCatalog full;
    for (std::size_t index = 1U; index <= MaximumSelfHostedKeys; ++index) {
        auto key = std::string(KeyC);
        const std::string digits = std::to_string(index);
        key.replace(key.size() - digits.size(), digits.size(), digits);
        expect(full.importKey(OtherServer, key, trojan()) == SelfHostedKeyError::None,
            "full catalog seed failed");
    }
    const auto before = snapshot(full);
    FakeRemote remote;
    const auto result = runSelfHostedInstall(request(), full, remote);
    expect(result.error == Error::CatalogConflict && remote.calls.empty() &&
        snapshot(full) == before, "full catalog caused remote install");
}

void fixedDiagnostics()
{
    expect(selfHostedInstallErrorCode(Error::HostKeyMismatch) == "host_key_mismatch" &&
        selfHostedInstallErrorCode(Error::InvalidArtifacts) == "invalid_artifacts" &&
        selfHostedInstallErrorCode(static_cast<Error>(255U)) == "unknown",
        "diagnostic codes contain untrusted text or drifted");
}

void preparedWireGuardIsSeparateAndPublic()
{
    const auto preparedRequest = [] {
        auto value = request();
        value.plan.mode = SelfHostedInstallMode::PreparedWireGuardLan;
        value.plan.domain.clear();
        value.plan.selections.clear();
        return value;
    };
    const auto server = [] {
        SelfHostedPreparedServer value{std::string(Server), "own", "10.22.0.1", 8462U,
            {}, "203.0.113.10", 51820U, false};
        value.serverPublicKey.fill(0x41U);
        return value;
    }();
    for (const auto& entry : {std::string("own-entry"), std::string("own_entry"), std::string(32U, 'a')}) {
        auto value = preparedRequest();
        value.plan.entryCode = entry;
        expect(validSelfHostedInstallPlan(value.plan), "canonical prepared entry code rejected");
    }
    for (const auto& entry : {std::string("_entry"), std::string("-entry"), std::string(33U, 'a')}) {
        auto value = preparedRequest();
        value.plan.entryCode = entry;
        expect(!validSelfHostedInstallPlan(value.plan), "noncanonical prepared entry code accepted");
    }
    for (const bool isolation : {false, true}) {
        SelfHostedKeyCatalog catalog;
        seed(catalog);
        const auto before = snapshot(catalog);
        auto value = preparedRequest();
        value.plan.enableDefaultIsolation = isolation;
        auto observed = server;
        observed.isolationEnabled = isolation;
        FakeRemote remote;
        remote.checks.preparedWireGuardReady = true;
        remote.checks.preparedServer = observed;
        remote.alter = [&](auto& reply) { reply.preparedServer = observed; };
        const auto result = runSelfHostedInstall(std::move(value), catalog, remote);
        expect(result.succeeded() && result.preparedServer == observed && result.importedKeys == 0U &&
            snapshot(catalog) == before && remote.passwordSeen,
            "prepared WG mode imported/generated a key or lost its public binding");
    }
    for (const bool mutationAfterWrite : {false, true}) {
        SelfHostedKeyCatalog catalog;
        FakeRemote remote;
        remote.checks.preparedWireGuardReady = true;
        remote.checks.preparedServer = server;
        if (mutationAfterWrite) remote.alter = [&](auto& reply) {
            reply.preparedServer = server;
            reply.preparedServer->serverPublicKey[0] ^= 1U;
        };
        else remote.checks.preparedServer->controlIpv4 = "127.0.0.1";
        const auto result = runSelfHostedInstall(preparedRequest(), catalog, remote);
        expect(result.error == (mutationAfterWrite ? Error::InvalidArtifacts : Error::PreflightRejected) &&
            result.remoteMayHaveChanged == mutationAfterWrite && catalog.size() == 0U &&
            (mutationAfterWrite || std::ranges::find(remote.calls, "install") == remote.calls.end()),
            "invalid prepared identity crossed preflight or imported artifacts");
    }
    auto invalid = preparedRequest();
    invalid.plan.selections.push_back({Protocol::VlessReality, std::string(KeyA), 443U});
    expect(!validSelfHostedInstallPlan(invalid.plan), "prepared server accepted fresh Xray selection");
    invalid = request();
    invalid.plan.enableDefaultIsolation = true;
    expect(!validSelfHostedInstallPlan(invalid.plan), "fresh Xray mode enabled WG isolation");
}

} // namespace

int main()
{
    const std::vector<std::pair<std::string, std::function<void()>>> tests{
        {"successful multi-protocol atomic import and isolation", successAndIsolation},
        {"each protocol alone", eachProtocolAlone},
        {"all four protocols and bare IP defaults", allFourProtocolsAndBareIpDefaults},
        {"public plan validation and TLS DNS domains", planValidationAndTlsDomains},
        {"invalid requests never connect", invalidRequestsNeverConnect},
        {"all fingerprint bytes verified before password", hostTrustBeforePassword},
        {"first connection confirmation gates authentication", firstConnectionConfirmationBeforePassword},
        {"connection authentication and all preflight failures", earlyFailuresStopBeforeInstall},
        {"cancellation at every remote boundary", cancellationAtEveryBoundary},
        {"exceptions sanitized and connection closed", exceptionsAreSanitizedAndClosed},
        {"failed install reports uncertainty without retry", failedInstallIsUncertain},
        {"untrusted artifact set is atomic", untrustedArtifactsAreAtomic},
        {"modern artifact tampering is atomic", tamperedModernArtifactsAreAtomic},
        {"catalog conflicts and capacity checked before connection", catalogConflictsNeverConnect},
        {"fixed diagnostic codes", fixedDiagnostics},
        {"prepared WG mode validates public identity without generating keys", preparedWireGuardIsSeparateAndPublic},
    };
    std::size_t passed = 0U;
    for (const auto& [name, test] : tests) {
        try { test(); ++passed; std::cout << "[PASS] " << name << '\n'; }
        catch (const std::exception& error) {
            std::cerr << "[FAIL] " << name << ": " << error.what() << '\n';
        }
    }
    std::cout << passed << '/' << tests.size() << " tests passed\n";
    return passed == tests.size() ? 0 : 1;
}
