#include "agent/windows/WindowsOperatorEgressProbe.h"

#ifdef _WIN32

#include <windows.h>
#include <wincrypt.h>

#include <algorithm>
#include <chrono>
#include <cstring>
#include <functional>
#include <iostream>
#include <stdexcept>
#include <utility>

namespace {
using namespace devour::agent;
using namespace std::chrono_literals;
using Clock = std::chrono::steady_clock;
using Io = WindowsDiagnosticIoStatus;
using Tls = WindowsDiagnosticTlsStatus;

void expect(const bool value, const char* message) { if (!value) throw std::runtime_error(message); }

class Witness final : public IWindowsUserspaceProcessWitness {
public:
    WindowsUserspaceProcessIdentity identity() const noexcept override { return processIdentity; }
    bool aliveInOwnedJob() const noexcept override { return alive; }
    WindowsUserspaceListenerState listenerState(const std::uint16_t port) const noexcept override {
        return owned && port == 45678U ? WindowsUserspaceListenerState::Owned : WindowsUserspaceListenerState::ForeignOrAmbiguous;
    }
    WindowsUserspaceProcessIdentity processIdentity{19U,71U,12345U};
    bool alive{true}, owned{true};
};

struct Script {
    Clock::time_point now{10s};
    bool sourceOkay{true}, interfaceOkay{true}, peerOkay{true}, routeOkay{true}, tlsOkay{true};
    bool connectOkay{true}, bindOkay{true}, networkOkay{true}, partialSend{false}, blockOnce{false};
    bool dnsOkay{true}, pinSeen{false};
    unsigned opens{0U}, resolves{0U}, routes{0U}, tlsOpens{0U}, sends{0U};
    std::string target, source, request, host;
    std::vector<std::string> localAddresses{"10.77.0.2"};
    std::uint16_t port{0U};
    std::uint32_t index{0U};
    std::string response{"HTTP/1.1 204 No Content\r\nX-Devour-Exit-Region: dk\r\nContent-Length: 0\r\n\r\n"};
    std::string connectResponse{"HTTP/1.1 200 Connection Established\r\n\r\n"};
    std::optional<std::array<std::uint8_t,32>> leaf, spki;
    std::function<void()> onTlsValidate, onDecrypt;
};

class Socket final : public IWindowsDiagnosticSocket {
public:
    explicit Socket(std::shared_ptr<Script> script) : script_(std::move(script)) {}
    bool setInterface(const std::uint32_t index) noexcept override { script_->index=index; return script_->interfaceOkay; }
    bool bindSource(const std::string& source) noexcept override { script_->source=source; return script_->bindOkay; }
    bool boundInterfaceIs(const std::uint32_t index) noexcept override { return script_->interfaceOkay && index == script_->index; }
    bool localAddressIs(const std::string& source) noexcept override { return script_->sourceOkay && source == script_->source; }
    Io connectNumeric(const std::string& target, const std::uint16_t port) noexcept override {
        script_->target=target; script_->port=port; return script_->connectOkay ? Io::Complete : Io::Failed;
    }
    bool peerIs(const std::string& target, const std::uint16_t port) noexcept override {
        return script_->peerOkay && script_->target == target && script_->port == port;
    }
    WindowsDiagnosticIoTransfer send(const std::span<const std::uint8_t> bytes) noexcept override {
        ++script_->sends;
        const auto count = script_->partialSend ? (std::min)(std::size_t{3U},bytes.size()) : bytes.size();
        script_->request.append(reinterpret_cast<const char*>(bytes.data()),count);
        return {Io::Complete,count};
    }
    WindowsDiagnosticIoTransfer receive(const std::span<std::uint8_t> bytes) noexcept override {
        if (script_->blockOnce && !blocked_) { blocked_=true; return {Io::WouldBlock}; }
        const bool connect = script_->target == "127.0.0.1" && connectOffset_ < script_->connectResponse.size();
        auto& offset = connect ? connectOffset_ : responseOffset_;
        const auto& response = connect ? script_->connectResponse : script_->response;
        if (offset >= response.size()) return {Io::Closed};
        const auto count = (std::min)(bytes.size(),response.size()-offset);
        std::memcpy(bytes.data(),response.data()+offset,count); offset+=count;
        return {Io::Complete,count};
    }
    Io wait(bool, const WindowsDiagnosticBudget&) noexcept override { return Io::Complete; }
    bool connectionComplete() noexcept override { return script_->connectOkay; }
    void close() noexcept override {}
private:
    std::shared_ptr<Script> script_;
    std::size_t connectOffset_{0U}, responseOffset_{0U};
    bool blocked_{false};
};

class TlsContext final : public IWindowsDiagnosticTlsContext {
public:
    explicit TlsContext(std::shared_ptr<Script> script) : script_(std::move(script)) {}
    WindowsDiagnosticTlsTransfer handshake(std::span<const std::uint8_t>, std::vector<std::uint8_t>& output) noexcept override {
        output.clear(); return {Tls::Complete,0U};
    }
    bool validatePeer(const WindowsDiagnosticApprovedEndpoint& endpoint) noexcept override {
        script_->spki=endpoint.publicSpkiSha256;
        if (script_->onTlsValidate) script_->onTlsValidate();
        return script_->tlsOkay;
    }
    bool encrypt(const std::span<const std::uint8_t> bytes, std::vector<std::uint8_t>& output) noexcept override {
        output.assign(bytes.begin(),bytes.end()); return true;
    }
    WindowsDiagnosticTlsTransfer decrypt(const std::span<const std::uint8_t> bytes, std::vector<std::uint8_t>& output) noexcept override {
        output.assign(bytes.begin(),bytes.end());
        if (script_->onDecrypt) script_->onDecrypt();
        return {Tls::Complete,bytes.size()};
    }
private:
    std::shared_ptr<Script> script_;
};

class Native final : public IWindowsOperatorEgressProbeNativeApi {
public:
    explicit Native(std::shared_ptr<Script> script) : script(std::move(script)) {}
    Clock::time_point monotonicNow() const noexcept override { return script->now; }
    std::optional<WindowsDiagnosticBoundNetwork> boundNetwork(const std::uint64_t luid,
        const std::span<const WireGuardIpAddress>) noexcept override {
        if (!script->networkOkay) return {};
        return WindowsDiagnosticBoundNetwork{.interfaceLuid=luid,.interfaceIndex=17U,
            .preferredLocalAddresses=script->localAddresses,.approvedTunnelDns={"192.0.2.53"},.bindingEpoch=1U,.observedAt=script->now};
    }
    std::vector<std::string> resolveBound(const WindowsDiagnosticBoundNetwork& network,
        const std::string&, const WindowsDiagnosticBudget&) noexcept override {
        ++script->resolves;
        expect(network.interfaceLuid == 88U && network.interfaceIndex == 17U,"DNS lost exact adapter");
        return script->dnsOkay ? std::vector<std::string>{"198.51.100.9"} : std::vector<std::string>{};
    }
    std::unique_ptr<IWindowsDiagnosticSocket> openSocket(bool) noexcept override { ++script->opens; return std::make_unique<Socket>(script); }
    bool routeMatches(const WindowsDiagnosticBoundNetwork&, const std::string&, const std::string&) noexcept override {
        ++script->routes; return script->routeOkay;
    }
    std::unique_ptr<IWindowsDiagnosticTlsContext> openTls(const std::string& host,
        const std::optional<std::array<std::uint8_t,32>>& leaf) noexcept override {
        ++script->tlsOpens; script->host=host; script->leaf=leaf;
        return std::make_unique<TlsContext>(script);
    }
    std::shared_ptr<Script> script;
};

WindowsOperatorEgressProbeRequest boundRequest() {
    return {.endpoint={"https://198.51.100.9:8443",std::string(64U,'a'),std::string(64U,'b')},.interfaceLuid=88U};
}

WindowsOperatorEgressProbeRequest proxyRequest(const std::shared_ptr<Witness>& witness) {
    auto proxy = std::make_shared<WindowsUserspaceProxyAccess>();
    proxy->port=45678U; proxy->username.assign(32U,'a');
    proxy->password=devour::profile::SecretBytes(std::vector<std::uint8_t>(64U,'b'));
    expect(isValidWindowsUserspaceProxyRenderView(proxy->renderView()),"proxy fixture must match generated lower-hex credentials");
    return {.endpoint={"https://operator.example.invalid:8443",std::string(64U,'a'),{}},.process=witness,.proxy=proxy};
}

void numericOriginUsesExactInterfaceAndPortAndPins() {
    const auto script=std::make_shared<Script>(); Native native(script);
    const auto result=observeWindowsOperatorEgressProbe(boundRequest(),native,script->now+5s);
    expect(result.actualExitRegion == "dk" && result.observedAt == script->now,"country observation missing");
    expect(script->resolves == 0U && script->target == "198.51.100.9" && script->port == 8443U,"numeric origin used DNS or wrong port");
    expect(script->source == "10.77.0.2" && script->index == 17U && script->routes == 2U,"interface/source route proof lost");
    expect(script->leaf && (*script->leaf)[0] == 0xaa && script->spki && (*script->spki)[0] == 0xbb,"authority pins lost");
    expect(script->request.starts_with("GET /v1/egress-probe HTTP/1.1\r\nHost: 198.51.100.9:8443\r\n"),"operator request authority/path changed");
}

void hostnameDnsHasNoFallback() {
    const auto script=std::make_shared<Script>(); Native native(script); auto request=boundRequest();
    request.endpoint.origin="https://operator.example.invalid";
    expect(observeWindowsOperatorEgressProbe(request,native,script->now+5s).actualExitRegion == "dk" && script->resolves == 1U,"hostname did not use bound DNS");
    const auto failure=std::make_shared<Script>(); failure->dnsOkay=false; Native failed(failure);
    expect(observeWindowsOperatorEgressProbe(request,failed,failure->now+5s).actualExitRegion.empty() && failure->opens == 0U,"bound DNS failure fell back to default route");
}

void inverseOriginRoutesAreAdmittedAfterBoundDnsAndBeforeSockets() {
    for (const bool admit : {false, true}) {
        const auto script=std::make_shared<Script>(); Native native(script); auto request=boundRequest();
        request.endpoint.origin="https://operator.example.invalid";
        script->routeOkay=false;
        unsigned admissions=0U;
        request.routeAdmission=[&](const std::uint64_t luid, const std::string_view host,
                                  const std::span<const std::string> targets) {
            ++admissions;
            expect(luid == 88U && host == "operator.example.invalid" && targets.size() == 1U &&
                targets[0] == "198.51.100.9" && script->resolves == 1U && script->routes == 0U && script->opens == 0U,
                "inverse infrastructure was admitted before bound DNS or after opening an origin socket");
            script->routeOkay=admit;
            return admit;
        };
        const auto result=observeWindowsOperatorEgressProbe(request,native,script->now+5s);
        expect(admissions == 1U && (admit ? result.actualExitRegion == "dk" :
            result.actualExitRegion.empty() && script->routes == 0U && script->opens == 0U),
            "inverse origin refusal fell back to another route or admitted origin lost binding proof");
    }
}

void numericIpv6KeepsBracketedAuthorityAndExactPort() {
    const auto script=std::make_shared<Script>(); Native native(script);
    script->localAddresses={"fd00:77::2"};
    auto request=boundRequest(); request.endpoint.origin="https://[2001:db8::9]:9443";
    expect(observeWindowsOperatorEgressProbe(request,native,script->now+5s).actualExitRegion == "dk",
        "numeric IPv6 operator observation missing");
    expect(script->target == "2001:db8::9" && script->port == 9443U && script->source == "fd00:77::2" && script->resolves == 0U,
        "numeric IPv6 binding/port changed or performed DNS");
    expect(script->request.starts_with("GET /v1/egress-probe HTTP/1.1\r\nHost: [2001:db8::9]:9443\r\n"),
        "IPv6 HTTP authority lost its brackets");
}

void boundFailuresNeverPublish() {
    for (unsigned kind=0; kind<8U; ++kind) {
        const auto script=std::make_shared<Script>(); Native native(script);
        switch (kind) {
        case 0: script->networkOkay=false; break;
        case 1: script->bindOkay=false; break;
        case 2: script->interfaceOkay=false; break;
        case 3: script->sourceOkay=false; break;
        case 4: script->peerOkay=false; break;
        case 5: script->routeOkay=false; break;
        case 6: script->tlsOkay=false; break;
        default: script->connectOkay=false; break;
        }
        expect(observeWindowsOperatorEgressProbe(boundRequest(),native,script->now+5s).actualExitRegion.empty(),"unproven bound path published country");
    }
}

void onlyOneStrict204RegionIsAccepted() {
    const std::vector<std::string> rejected{
        "HTTP/1.1 204 No Content\r\n\r\n",
        "HTTP/1.1 200 OK\r\nX-Devour-Exit-Region: dk\r\n\r\n",
        "HTTP/1.1 302 Found\r\nLocation: https://elsewhere.invalid\r\nX-Devour-Exit-Region: dk\r\n\r\n",
        "HTTP/1.1 204 No Content\r\nX-Devour-Exit-Region: DK\r\n\r\n",
        "HTTP/1.1 204 No Content\r\nX-Devour-Exit-Region: dkk\r\n\r\n",
        "HTTP/1.1 204 No Content\r\nX-Devour-Exit-Region: dk\r\nx-devour-exit-region: dk\r\n\r\n",
        "HTTP/1.1 204 No Content\r\nX-Devour-Exit-Region: dk\r\nTransfer-Encoding: chunked\r\n\r\n",
        "HTTP/1.1 204 No Content\r\nX-Devour-Exit-Region: dk\r\nContent-Length: 1\r\n\r\nx",
        "HTTP/1.1 204 No Content\r\nX-Devour-Exit-Region: dk\r\nContent-Length: 0\r\nContent-Length: 0\r\n\r\n",
        "HTTP/1.1 204 No Content\r\nX-Devour-Exit-Region: dk\r\n Folded: bad\r\n\r\n"};
    for (const auto& response : rejected) {
        const auto script=std::make_shared<Script>(); script->response=response; Native native(script);
        expect(observeWindowsOperatorEgressProbe(boundRequest(),native,script->now+5s).actualExitRegion.empty(),"invalid HTTP country accepted");
    }
}

void expiredCancelledAndChangedBindingAreDiscarded() {
    for (unsigned kind=0; kind<4U; ++kind) {
        const auto script=std::make_shared<Script>(); Native native(script); std::stop_source stop;
        if (kind == 0U) script->onTlsValidate=[script] { script->now+=5s; };
        if (kind == 1U) script->onDecrypt=[script] { script->now+=5s; };
        if (kind == 2U) script->onDecrypt=[script] { script->routeOkay=false; };
        if (kind == 3U) script->onDecrypt=[&stop] { stop.request_stop(); };
        const auto deadline=script->now+5s;
        expect(observeWindowsOperatorEgressProbe(boundRequest(),native,deadline,stop.get_token()).actualExitRegion.empty(),"late or unowned response published country");
        script->onDecrypt={}; script->onTlsValidate={};
    }
    const auto script=std::make_shared<Script>(); Native native(script);
    expect(observeWindowsOperatorEgressProbe(boundRequest(),native,script->now+6s).actualExitRegion.empty() && script->opens == 0U,"unbounded deadline admitted");
}

void proxyUsesExactOwnedConnectWithNoLocalOriginDns() {
    const auto witness=std::make_shared<Witness>();
    const auto script=std::make_shared<Script>(); script->partialSend=true; script->blockOnce=true; Native native(script);
    const auto result=observeWindowsOperatorEgressProbe(proxyRequest(witness),native,script->now+5s);
    expect(result.actualExitRegion == "dk","owned proxy country missing");
    expect(script->target == "127.0.0.1" && script->port == 45678U && script->source == "127.0.0.1","proxy connection escaped exact loopback listener");
    expect(script->resolves == 0U && script->routes == 0U && script->index == 0U,"proxy path performed local DNS/default-route selection");
    expect(script->request.starts_with("CONNECT operator.example.invalid:8443 HTTP/1.1\r\n"),"CONNECT target mismatch");
    expect(script->request.find("GET /v1/egress-probe HTTP/1.1\r\nHost: operator.example.invalid:8443\r\n") != std::string::npos,"TLS origin request absent");
}

void proxyOwnershipAndConnectFailureNeverFallback() {
    for (unsigned kind=0; kind<6U; ++kind) {
        const auto witness=std::make_shared<Witness>();
        const auto script=std::make_shared<Script>(); Native native(script);
        if (kind == 0U) witness->owned=false;
        if (kind == 1U) witness->alive=false;
        if (kind == 2U) script->connectResponse="HTTP/1.1 407 Proxy Authentication Required\r\n\r\n";
        if (kind == 3U) script->onTlsValidate=[witness] { witness->processIdentity.creationTime100ns++; };
        if (kind == 4U) script->onDecrypt=[witness] { witness->owned=false; };
        if (kind == 5U) script->peerOkay=false;
        expect(observeWindowsOperatorEgressProbe(proxyRequest(witness),native,script->now+5s).actualExitRegion.empty(),"unowned/failed proxy published");
        expect(script->resolves == 0U && script->opens <= 1U,"proxy failure fell back to another route");
        if (kind == 3U || kind == 4U)
            expect(script->tlsOpens == 1U && script->sends != 0U,"post-TLS ownership mutation was not exercised");
    }
}

void proxyDefaultPortIsExplicitInConnectAuthority() {
    const auto script=std::make_shared<Script>(); Native native(script);
    auto request=proxyRequest(std::make_shared<Witness>());
    request.endpoint.origin="https://operator.example.invalid";
    expect(observeWindowsOperatorEgressProbe(request,native,script->now+5s).actualExitRegion == "dk",
        "default-port proxy request failed");
    expect(script->request.starts_with("CONNECT operator.example.invalid:443 HTTP/1.1\r\nHost: operator.example.invalid:443\r\n"),
        "CONNECT omitted required default authority port");
}

class Certificate final : public IWindowsDiagnosticCertificateValidationApi {
public:
    bool leafTimeValid() noexcept override { return validTime; }
    bool buildChain(std::uint32_t, std::string_view) noexcept override { ++chains; return chain; }
    std::uint32_t chainTrustErrors() noexcept override { return trustErrors; }
    bool verifySsl(std::string_view, std::uint32_t, std::uint32_t, std::uint32_t, std::uint32_t& error) noexcept override { error=0U; return chain; }
    std::optional<std::array<std::uint8_t,32>> spkiSha256() noexcept override { return spki; }
    std::optional<std::array<std::uint8_t,32>> leafSha256() noexcept override { return leaf; }
    bool serverAuthUsageValid() noexcept override { return serverAuth; }
    bool validTime{true}, serverAuth{true}, chain{true};
    std::uint32_t trustErrors{0U};
    unsigned chains{0U};
    std::optional<std::array<std::uint8_t,32>> leaf{std::array<std::uint8_t,32>{}};
    std::optional<std::array<std::uint8_t,32>> spki{std::array<std::uint8_t,32>{}};
};

void pinnedLeafIsExplicitTrustAndCannotFallBackToCa() {
    WindowsDiagnosticApprovedEndpoint endpoint{.asciiHost="198.51.100.9",.originFormPath="/v1/egress-probe",.policyEpoch=1U};
    const std::optional<std::array<std::uint8_t,32>> pin{std::array<std::uint8_t,32>{}};
    Certificate good; good.trustErrors=CERT_TRUST_IS_UNTRUSTED_ROOT;
    expect(windowsOperatorEgressProbeValidateServerCertificate(good,endpoint,pin) && good.chains == 1U,"numeric self-signed pinned leaf did not authenticate");
    for (unsigned kind=0; kind<5U; ++kind) {
        Certificate cert; cert.chain=true;
        if (kind == 0U) (*cert.leaf)[31]=1U;
        if (kind == 1U) cert.leaf.reset();
        if (kind == 2U) cert.validTime=false;
        if (kind == 3U) cert.serverAuth=false;
        if (kind == 4U) { endpoint.publicSpkiSha256=std::array<std::uint8_t,32>{}; (*cert.spki)[0]=1U; }
        expect(!windowsOperatorEgressProbeValidateServerCertificate(cert,endpoint,pin) && cert.chains == 0U,"pin failure fell back to CA or skipped validity/EKU/SPKI");
    }
    endpoint.asciiHost="operator.example.invalid"; endpoint.publicSpkiSha256.reset();
    Certificate ca; ca.chain=true;
    expect(windowsOperatorEgressProbeValidateServerCertificate(ca,endpoint,{}) && ca.chains == 1U,"CA mode changed policy");
    ca.chain=false;
    expect(!windowsOperatorEgressProbeValidateServerCertificate(ca,endpoint,{}),"CA failure ignored in unpinned mode");
}

void spkiIsNumericAuthorityWithoutIgnoringOtherCertificateFailures() {
    WindowsDiagnosticApprovedEndpoint endpoint{.asciiHost="198.51.100.9",.originFormPath="/v1/egress-probe",
        .publicSpkiSha256=std::array<std::uint8_t,32>{},.policyEpoch=1U};
    for (const DWORD allowed : std::array<DWORD,4>{0U,CERT_TRUST_IS_UNTRUSTED_ROOT,CERT_TRUST_IS_PARTIAL_CHAIN,
            CERT_TRUST_REVOCATION_STATUS_UNKNOWN|CERT_TRUST_IS_OFFLINE_REVOCATION}) {
        Certificate cert; cert.trustErrors=allowed;
        expect(windowsOperatorEgressProbeValidateServerCertificate(cert,endpoint,{}),"signed SPKI could not authenticate numeric/selfsigned API");
    }
    for (const DWORD rejected : std::array<DWORD,5>{CERT_TRUST_IS_REVOKED,CERT_TRUST_IS_NOT_SIGNATURE_VALID,CERT_TRUST_IS_NOT_TIME_VALID,
            CERT_TRUST_IS_NOT_VALID_FOR_USAGE,CERT_TRUST_INVALID_BASIC_CONSTRAINTS}) {
        Certificate cert; cert.trustErrors=CERT_TRUST_IS_UNTRUSTED_ROOT|rejected;
        expect(!windowsOperatorEgressProbeValidateServerCertificate(cert,endpoint,{}),"signed SPKI ignored non-CA certificate failure");
    }
    Certificate mismatch; (*mismatch.spki)[0]=1U;
    expect(!windowsOperatorEgressProbeValidateServerCertificate(mismatch,endpoint,{}) && mismatch.chains == 0U,
        "SPKI mismatch fell back to CA");
    Certificate absent; absent.spki.reset();
    expect(!windowsOperatorEgressProbeValidateServerCertificate(absent,endpoint,{}),"missing SPKI proof accepted");
}

void malformedAuthorityIsRejectedBeforeIo() {
    for (const auto& origin : {"http://operator.example.invalid","https://operator.example.invalid/path",
            "https://user@operator.example.invalid","https://operator.example.invalid:0","https://operator.example.invalid:65536"}) {
        const auto script=std::make_shared<Script>(); Native native(script); auto request=boundRequest(); request.endpoint.origin=origin;
        expect(observeWindowsOperatorEgressProbe(request,native,script->now+5s).actualExitRegion.empty() && script->opens == 0U,"unapproved authority admitted");
    }
}
} // namespace

int main() {
    const std::vector<std::pair<const char*,std::function<void()>>> cases{
        {"numeric origin exact interface port pins",numericOriginUsesExactInterfaceAndPortAndPins},
        {"hostname DNS no fallback",hostnameDnsHasNoFallback},
        {"inverse origin routes follow bound DNS and precede sockets",inverseOriginRoutesAreAdmittedAfterBoundDnsAndBeforeSockets},
        {"numeric IPv6 exact authority port",numericIpv6KeepsBracketedAuthorityAndExactPort},
        {"bound proof failures",boundFailuresNeverPublish},
        {"strict optional operator HTTP country",onlyOneStrict204RegionIsAccepted},
        {"deadline cancellation binding changes",expiredCancelledAndChangedBindingAreDiscarded},
        {"owned proxy exact CONNECT",proxyUsesExactOwnedConnectWithNoLocalOriginDns},
        {"proxy ownership failure no fallback",proxyOwnershipAndConnectFailureNeverFallback},
        {"proxy CONNECT default authority port",proxyDefaultPortIsExplicitInConnectAuthority},
        {"leaf trust no CA fallback",pinnedLeafIsExplicitTrustAndCannotFallBackToCa},
        {"SPKI numeric authority retains certificate checks",spkiIsNumericAuthorityWithoutIgnoringOtherCertificateFailures},
        {"malformed authority no IO",malformedAuthorityIsRejectedBeforeIo}};
    unsigned passed=0U;
    for (const auto& [name,test] : cases) {
        try { test(); ++passed; std::cout << "PASS " << name << '\n'; }
        catch (const std::exception& error) { std::cerr << "FAIL " << name << ": " << error.what() << '\n'; }
    }
    std::cout << passed << '/' << cases.size() << " passed\n";
    return passed == cases.size() ? 0 : 1;
}

#else
int main() { return 0; }
#endif
