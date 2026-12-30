#include "agent/windows/WindowsDiagnosticNativeOperations.h"

#ifdef _WIN32

#include <windows.h>
#include <wincrypt.h>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstring>
#include <functional>
#include <iostream>
#include <mutex>
#include <stdexcept>
#include <thread>

namespace {
using namespace devour::agent;
using namespace std::chrono_literals;
using Outcome=WindowsDiagnosticNativeOutcome;
using Reason=WindowsDiagnosticNativeReason;
using Evidence=WindowsDiagnosticNativeEvidence;
using Io=WindowsDiagnosticIoStatus;
using Tls=WindowsDiagnosticTlsStatus;

void expect(bool value, const std::string& message) { if (!value) throw std::runtime_error(message); }

class FakeClock final : public IWindowsDiagnosticSteadyClock {
public:
    WindowsDiagnosticSteadyTime now() const noexcept override { return WindowsDiagnosticSteadyTime(std::chrono::steady_clock::duration(ticks.load())); }
    void advance(std::chrono::milliseconds value) { ticks.fetch_add(std::chrono::duration_cast<std::chrono::steady_clock::duration>(value).count()); }
    std::atomic<std::chrono::steady_clock::duration::rep> ticks{std::chrono::duration_cast<std::chrono::steady_clock::duration>(10s).count()};
};

void append16(std::vector<std::uint8_t>& bytes, unsigned value) { bytes.push_back(static_cast<std::uint8_t>(value>>8)); bytes.push_back(static_cast<std::uint8_t>(value)); }
std::vector<std::uint8_t> encodedName(const std::string& text) {
    std::vector<std::uint8_t> value; std::size_t start=0;
    while (start<text.size()) { const auto next=text.find('.',start), end=next==std::string::npos ? text.size() : next; value.push_back(static_cast<std::uint8_t>(end-start)); value.insert(value.end(),text.begin()+start,text.begin()+end); start=end+1; }
    value.push_back(0); return value;
}

enum class DnsMode { Normal, Aaaa, Cname, Unrelated, Cycle, WrongId, WrongQuestion, Truncated, Malformed, WrongInterface, WrongSender, NoAnswer, AaaaThenA, AThenAaaa, StandbyCanary };

std::vector<std::uint8_t> answerFor(const std::vector<std::uint8_t>& question, DnsMode mode) {
    auto bytes=question; if (bytes.size()<17) return {};
    bytes[2]=0x81; bytes[3]=0x80; bytes[7]=mode==DnsMode::Cname ? 2 : 1;
    const auto type=(static_cast<unsigned>(question[question.size()-4])<<8)|question[question.size()-3];
    if (mode==DnsMode::WrongId) bytes[0]^=0x80;
    if (mode==DnsMode::WrongQuestion) bytes[13]^=1;
    if (mode==DnsMode::Truncated) bytes[2]|=2;
    if (mode==DnsMode::NoAnswer) { bytes[7]=0; return bytes; }
    if (mode==DnsMode::Cname || mode==DnsMode::Cycle) {
        bytes.insert(bytes.end(),{0xc0,0x0c}); append16(bytes,5); append16(bytes,1); bytes.insert(bytes.end(),4,0);
        const auto alias=encodedName(mode==DnsMode::Cycle ? "diag.example.invalid" : "edge.example.invalid");
        append16(bytes,static_cast<unsigned>(alias.size())); bytes.insert(bytes.end(),alias.begin(),alias.end());
        if (mode==DnsMode::Cycle) return bytes;
        const auto owner=encodedName("edge.example.invalid"); bytes.insert(bytes.end(),owner.begin(),owner.end());
    } else if (mode==DnsMode::Unrelated) { const auto owner=encodedName("other.example.invalid"); bytes.insert(bytes.end(),owner.begin(),owner.end()); }
    else bytes.insert(bytes.end(),{0xc0,0x0c});
    append16(bytes,type); append16(bytes,1); bytes.insert(bytes.end(),4,0);
    if (type==28) { append16(bytes,16); bytes.insert(bytes.end(),{0x20,0x01,0x0d,0xb8,0,0,0,0,0,0,0,0,0,0,0,3}); }
    else {
        append16(bytes,4);
        if (mode == DnsMode::StandbyCanary && std::ranges::equal(
                std::span(question).subspan(12U, question.size() - 16U), encodedName("dns.google")))
            bytes.insert(bytes.end(), {8,8,4,4});
        else bytes.insert(bytes.end(),{11,20,30,40});
    }
    if (mode==DnsMode::Malformed) bytes.pop_back();
    return bytes;
}

struct Script {
    std::shared_ptr<FakeClock> clock=std::make_shared<FakeClock>();
    std::vector<std::string> events;
    std::atomic<unsigned> opened{0}, closed{0}, packets{0}, httpRequests{0}, tlsOpened{0}, validationCalls{0};
    unsigned receivedDns{0};
    DnsMode dnsMode{DnsMode::Normal};
    bool bindOkay{true}, interfaceOkay{true}, sourceOkay{true}, peerOkay{true}, routeOkay{true}, socketOkay{true}, tlsOkay{true}, validationOkay{true};
    bool nonblockingConnect{false}, connectCompleted{true}, partialSends{false}, expireOnWait{false}, handshakeOversize{false}, decryptUnsupported{false};
    bool receiveWouldBlockOnce{false};
    // Datagrams sent before the first answer arrives; the earlier ones are lost.
    unsigned lostDatagrams{0};
    std::string http="HTTP/1.1 204 No Content\r\n\r\n";
    std::size_t httpChunk{32768};
    std::chrono::milliseconds openDelay{0};
    std::function<void()> onOpen, onValidate;
    WindowsDiagnosticNativeCapabilities capabilities{true,true,true};
};

class FakeSocket final : public IWindowsDiagnosticSocket {
public:
    FakeSocket(std::shared_ptr<Script> script, bool ipv6, bool datagram) : script_(std::move(script)), ipv6_(ipv6), datagram_(datagram) {}
    ~FakeSocket() override { close(); }
    bool setInterface(std::uint32_t index) noexcept override { script_->events.push_back("interface"); index_=index; return script_->interfaceOkay; }
    bool bindSource(const std::string& source) noexcept override { script_->events.push_back("bind"); source_=source; return script_->bindOkay; }
    bool boundInterfaceIs(std::uint32_t index) noexcept override { script_->events.push_back("interface-readback"); return script_->interfaceOkay && index==index_; }
    bool localAddressIs(const std::string& source) noexcept override { script_->events.push_back("source-readback"); return script_->sourceOkay && source==source_; }
    Io connectNumeric(const std::string& target, std::uint16_t port) noexcept override {
        script_->events.push_back("connect"); target_=target; port_=port;
        if (!index_ || source_.empty()) return Io::Failed;
        return script_->nonblockingConnect ? Io::WouldBlock : Io::Complete;
    }
    bool peerIs(const std::string& target, std::uint16_t port) noexcept override { script_->events.push_back("peer-readback"); return script_->peerOkay && target==target_ && port==port_; }
    WindowsDiagnosticIoTransfer send(std::span<const std::uint8_t> bytes) noexcept override {
        script_->events.push_back("send"); script_->packets.fetch_add(1);
        if (datagram_) { questions_.emplace_back(bytes.begin(),bytes.end()); return {Io::Complete,bytes.size()}; }
        if (bytes.size()>=4 && std::memcmp(bytes.data(),"GET ",4)==0) { script_->httpRequests.fetch_add(1); applicationStarted_=true; }
        return {Io::Complete,script_->partialSends ? (std::min)(bytes.size(),std::size_t{3}) : bytes.size()};
    }
    WindowsDiagnosticIoTransfer receive(std::span<std::uint8_t> buffer) noexcept override {
        script_->events.push_back("receive");
        if (script_->receiveWouldBlockOnce && !blockedOnce_) { blockedOnce_=true; return {Io::WouldBlock}; }
        std::vector<std::uint8_t> bytes;
        if (datagram_) {
            if (questions_.empty() || questions_.size()<=script_->lostDatagrams) return {Io::WouldBlock};
            unsigned which=script_->dnsMode==DnsMode::Aaaa && questions_.size()>1 ? 1U : 0U;
            if (questions_.size()>1 && script_->dnsMode==DnsMode::AaaaThenA) which=script_->receivedDns==0 ? 1U : 0U;
            if (questions_.size()>1 && script_->dnsMode==DnsMode::AThenAaaa) which=script_->receivedDns==0 ? 0U : 1U;
            ++script_->receivedDns;
            bytes=answerFor(questions_[which],script_->dnsMode);
        } else if (!applicationStarted_) { bytes={0x16,0x02}; }
        else {
            if (httpOffset_==script_->http.size()) return {Io::Closed};
            const auto count=(std::min)({script_->http.size()-httpOffset_,script_->httpChunk,buffer.size()});
            bytes.assign(script_->http.begin()+httpOffset_,script_->http.begin()+httpOffset_+count); httpOffset_+=count;
        }
        if (bytes.size()>buffer.size()) return {Io::Failed};
        std::copy(bytes.begin(),bytes.end(),buffer.begin());
        WindowsDiagnosticIoTransfer result{Io::Complete,bytes.size(),index_,source_,target_,port_,false};
        if (script_->dnsMode==DnsMode::WrongInterface && datagram_) ++result.receivedInterfaceIndex;
        if (script_->dnsMode==DnsMode::WrongSender && datagram_) result.senderAddress="9.9.9.10";
        return result;
    }
    Io wait(bool, const WindowsDiagnosticBudget& budget) noexcept override {
        script_->events.push_back("wait");
        if (budget.stop.stop_requested()) return Io::Closed;
        if (datagram_ && questions_.size()<=script_->lostDatagrams) {
            const auto until=(std::min)(budget.jobDeadline,budget.stageDeadline);
            if (until>script_->clock->now()) script_->clock->advance(std::chrono::ceil<std::chrono::milliseconds>(until-script_->clock->now()));
            return Io::Closed;
        }
        if (script_->expireOnWait) { script_->clock->advance(3000ms); return Io::Closed; }
        script_->clock->advance(1ms); return Io::Complete;
    }
    bool connectionComplete() noexcept override { return script_->connectCompleted; }
    void close() noexcept override { if (!closed_) { closed_=true; script_->closed.fetch_add(1); script_->events.push_back("close"); } }
private:
    std::shared_ptr<Script> script_; bool ipv6_, datagram_, closed_{false}, blockedOnce_{false}, applicationStarted_{false};
    std::uint32_t index_{0}; std::uint16_t port_{0}; std::string source_,target_; std::size_t httpOffset_{0};
    std::vector<std::vector<std::uint8_t>> questions_;
};

class FakeTls final : public IWindowsDiagnosticTlsContext {
public:
    explicit FakeTls(std::shared_ptr<Script> value) : script_(std::move(value)) {}
    WindowsDiagnosticTlsTransfer handshake(std::span<const std::uint8_t> input,std::vector<std::uint8_t>& output) noexcept override {
        script_->events.push_back("handshake");
        if (script_->handshakeOversize) { output.assign(32769,0); return {Tls::Continue,0}; }
        if (!legs_++) { output={0x16,0x01}; return {Tls::Continue,0}; }
        output.clear(); return {Tls::Complete,input.size()};
    }
    bool validatePeer(const WindowsDiagnosticApprovedEndpoint&) noexcept override {
        script_->events.push_back("validate"); script_->validationCalls.fetch_add(1); if (script_->onValidate) script_->onValidate(); validated_=script_->validationOkay; return validated_;
    }
    bool encrypt(std::span<const std::uint8_t> bytes,std::vector<std::uint8_t>& out) noexcept override {
        script_->events.push_back("encrypt"); if (!validated_) return false; out.assign(bytes.begin(),bytes.end()); return true;
    }
    WindowsDiagnosticTlsTransfer decrypt(std::span<const std::uint8_t> bytes,std::vector<std::uint8_t>& out) noexcept override {
        script_->events.push_back("decrypt"); if (script_->decryptUnsupported) return {Tls::Unsupported,0}; out.assign(bytes.begin(),bytes.end()); return {Tls::Complete,bytes.size()};
    }
private:
    std::shared_ptr<Script> script_; unsigned legs_{0}; bool validated_{false};
};

class FakePlatform final : public IWindowsDiagnosticNativePlatform {
public:
    explicit FakePlatform(std::shared_ptr<Script> value) : script(std::move(value)) {}
    WindowsDiagnosticNativeCapabilities capabilities() const noexcept override { return script->capabilities; }
    std::unique_ptr<IWindowsDiagnosticSocket> openSocket(bool ipv6,bool datagram) noexcept override {
        script->opened.fetch_add(1); if (script->onOpen) script->onOpen(); script->clock->advance(script->openDelay);
        if (!script->socketOkay) return {}; script->events.push_back(ipv6 ? "open-ipv6" : "open-ipv4"); return std::make_unique<FakeSocket>(script,ipv6,datagram);
    }
    bool routeMatches(std::uint64_t luid,std::uint32_t index,const std::string&,const std::string&) noexcept override {
        script->events.push_back("route"); return luid==42 && index==7 && script->routeOkay;
    }
    bool randomTransactionId(std::uint16_t& value) noexcept override { value=++id_; return true; }
    std::unique_ptr<IWindowsDiagnosticTlsContext> openTls(const std::string&) noexcept override {
        script->tlsOpened.fetch_add(1); if (!script->tlsOkay) return {}; return std::make_unique<FakeTls>(script);
    }
    std::shared_ptr<Script> script;
private:
    std::uint16_t id_{100};
};

struct Fixture {
    std::shared_ptr<Script> script=std::make_shared<Script>();
    std::shared_ptr<FakePlatform> platform=std::make_shared<FakePlatform>(script);
    std::shared_ptr<WindowsDiagnosticNativeOperations> operations=std::make_shared<WindowsDiagnosticNativeOperations>(platform,script->clock);
    WindowsDiagnosticBoundNetwork network{42,7,{"10.77.0.2"},{"9.9.9.9"},{"10.77.0.0/24"},22,script->clock->now()};
    WindowsDiagnosticApprovedEndpoint endpoint{"diag.example.invalid","/204",std::nullopt,7,false,{}};
    WindowsDiagnosticBudget budget() const { return {script->clock->now()+15s,script->clock->now()+3s,{}}; }
    WindowsDiagnosticResolvedAddresses resolved() const {
        WindowsDiagnosticResolvedAddresses result; result.verdict.outcome=Outcome::Passed; result.verdict.reason=Reason::None; result.verdict.evidence=Evidence::BoundDns;
        result.addresses={"11.20.30.40"}; result.endpointEpoch=endpoint.policyEpoch; result.bindingEpoch=network.bindingEpoch; result.observedAt=script->clock->now(); return result;
    }
};

class FakeCertificate final : public IWindowsDiagnosticCertificateValidationApi {
public:
    bool leafTimeValid() noexcept override { calls.push_back("time"); return timeOkay; }
    bool buildChain(std::uint32_t value,std::string_view oid) noexcept override { calls.push_back("chain"); flags=value; usage=oid; return chainOkay; }
    std::uint32_t chainTrustErrors() noexcept override { calls.push_back("trust"); return trustErrors; }
    bool verifySsl(std::string_view name,std::uint32_t type,std::uint32_t policy,std::uint32_t ignore,std::uint32_t& error) noexcept override {
        calls.push_back("ssl"); hostname=name; authType=type; policyFlags=policy; ignoreFlags=ignore; error=policyError; return sslOkay;
    }
    std::optional<std::array<std::uint8_t,32>> spkiSha256() noexcept override { calls.push_back("pin"); return hash; }
    std::optional<bool> chainsToPublicRoot() noexcept override { return publicRoot; }
    bool timeOkay{true},chainOkay{true},sslOkay{true};
    std::uint32_t flags{0},trustErrors{0},authType{0},policyFlags{UINT32_MAX},ignoreFlags{UINT32_MAX},policyError{0};
    std::string usage,hostname; std::optional<std::array<std::uint8_t,32>> hash{std::array<std::uint8_t,32>{}};
    std::vector<std::string> calls;
    std::optional<bool> publicRoot;
};

void interceptedStandbyRequiresAnIndependentBoundUdpProof() {
    Fixture fixture;
    FakeCertificate proxy;
    proxy.publicRoot = false;
    expect(classifyWindowsStandbyTlsPeer(proxy, fixture.endpoint) == WindowsStandbyTlsPeer::Intercepted,
        "a locally trusted TLS chain outside the public roots passed origin validation");
    proxy.policyError = static_cast<std::uint32_t>(CERT_E_CN_NO_MATCH);
    expect(classifyWindowsStandbyTlsPeer(proxy, fixture.endpoint) == WindowsStandbyTlsPeer::Intercepted,
        "a private interception CA with a different name was not classified");
    FakeCertificate publicPeer;
    publicPeer.publicRoot = true;
    expect(classifyWindowsStandbyTlsPeer(publicPeer, fixture.endpoint) == WindowsStandbyTlsPeer::Public,
        "a valid public chain failed the standby policy");
    publicPeer.policyError = static_cast<std::uint32_t>(CERT_E_CN_NO_MATCH);
    expect(classifyWindowsStandbyTlsPeer(publicPeer, fixture.endpoint) == WindowsStandbyTlsPeer::Rejected,
        "a public hostname failure was misclassified as interception");

    fixture.script->dnsMode = DnsMode::StandbyCanary;
    const auto proof = fixture.operations->proveStandbyUdpEgress(fixture.network, fixture.budget());
    expect(proof.outcome == Outcome::Passed && proof.evidence == Evidence::BoundEgress &&
        fixture.script->packets == 1U && fixture.script->tlsOpened == 0U,
        "a corroborated bound public DNS reply did not prove UDP egress");
    for (const auto mode : {DnsMode::Normal, DnsMode::WrongSender, DnsMode::WrongInterface}) {
        Fixture bad;
        bad.script->dnsMode = mode;
        expect(bad.operations->proveStandbyUdpEgress(bad.network, bad.budget()).outcome != Outcome::Passed,
            "an unrelated answer or unbound reply was accepted for standby");
    }
    for (const auto* resolver : {"10.77.0.1", "9.9.9.9"}) {
        Fixture onLink;
        onLink.network.approvedTunnelDns = {resolver};
        onLink.network.tunnelPrefixes.push_back("9.9.9.0/24");
        onLink.script->dnsMode = DnsMode::StandbyCanary;
        expect(onLink.operations->proveStandbyUdpEgress(onLink.network, onLink.budget()).outcome != Outcome::Passed &&
            onLink.script->packets == 0U, "a private or on-link resolver could stand in for internet egress");
    }
}

void bindingPrecedesPackets() {
    Fixture f; const auto result=f.operations->resolve(f.network,f.endpoint,f.budget());
    expect(result.verdict.outcome==Outcome::Passed && result.verdict.evidence==Evidence::BoundDns && result.addresses==std::vector<std::string>{"11.20.30.40"},"bound DNS positive evidence lost");
    const auto where=[&](const std::string& name){ return std::find(f.script->events.begin(),f.script->events.end(),name)-f.script->events.begin(); };
    expect(where("interface")<where("bind") && where("bind")<where("interface-readback") && where("source-readback")<where("connect") && where("peer-readback")<where("send"),"socket sent before explicit bind/readback");
    expect(f.script->packets==2 && f.script->opened==1 && f.script->closed==1,"A/AAAA did not share one owned socket or cleanup");
    expect(f.operations->drainState()==WindowsDiagnosticNativeDrainState::Quiescent,"completed DNS retained active slot");
}

void unavailableAndPreconditionsMakeNoPackets() {
    for (unsigned mode=0;mode<8;++mode) {
        Fixture f;
        switch(mode) { case 0:f.network.interfaceLuid=0;break; case 1:f.network.preferredLocalAddresses={"0.0.0.0"};break; case 2:f.endpoint.asciiHost="127.0.0.1";break;
            case 3:f.network.bindingEpoch=0;break; case 4:f.network.approvedTunnelDns.resize(5,"9.9.9.9");break; case 5:f.endpoint.originFormPath="/204\r\nInjected: yes";break;
            case 6:f.network.observedAt=f.script->clock->now()+1ms;break; case 7:f.network.observedAt=f.script->clock->now()-3001ms;break; }
        const auto result=f.operations->resolve(f.network,f.endpoint,f.budget());
        expect(result.verdict.outcome==Outcome::Skipped && !result.verdict.actuallyStarted && f.script->opened==0 && f.script->packets==0,"untrusted/stale prerequisite began native I/O");
    }
    Fixture disabled; disabled.script->capabilities={};
    expect(disabled.operations->resolve(disabled.network,disabled.endpoint,disabled.budget()).verdict.outcome==Outcome::Skipped && disabled.script->opened==0,"unavailable provider began I/O");
}

void bindingFailuresDoNotFallbackOrSend() {
    for (unsigned mode=0;mode<7;++mode) {
        Fixture f;
        switch(mode) { case 0:f.script->routeOkay=false;break; case 1:f.script->interfaceOkay=false;break; case 2:f.script->bindOkay=false;break; case 3:f.script->sourceOkay=false;break;
            case 4:f.script->peerOkay=false;break; case 5:f.script->socketOkay=false;break; case 6:f.script->nonblockingConnect=true;f.script->connectCompleted=false;break; }
        const auto result=f.operations->resolve(f.network,f.endpoint,f.budget());
        expect(result.verdict.outcome!=Outcome::Passed && f.script->packets==0 && f.script->opened<=1,"unproven binding sent or used fallback socket");
    }
}

void dnsUsesVerifiedOwnerAndAncillaryEvidence() {
    for (const auto mode : {DnsMode::Cname,DnsMode::Aaaa}) {
        Fixture f; f.script->dnsMode=mode;
        if (mode==DnsMode::Aaaa) f.network.preferredLocalAddresses.push_back("fd42::2");
        const auto result=f.operations->resolve(f.network,f.endpoint,f.budget());
        expect(result.verdict.outcome==Outcome::Passed && result.addresses.size()==1,"valid CNAME/AAAA answer rejected");
    }
    for (const auto mode : {DnsMode::Unrelated,DnsMode::Cycle,DnsMode::WrongId,DnsMode::WrongQuestion,DnsMode::Truncated,DnsMode::Malformed,DnsMode::WrongInterface,DnsMode::WrongSender,DnsMode::NoAnswer}) {
        Fixture f; f.script->dnsMode=mode;
        const auto result=f.operations->resolve(f.network,f.endpoint,f.budget());
        expect(result.verdict.outcome!=Outcome::Passed && result.addresses.empty() && result.verdict.evidence==Evidence::None,"unrelated/malformed/unattributed DNS became address authority");
    }
}

void unavailableDnsFamilyKeepsSiblingQuestionPending() {
    Fixture ipv4; ipv4.script->dnsMode=DnsMode::AaaaThenA;
    const auto a=ipv4.operations->resolve(ipv4.network,ipv4.endpoint,ipv4.budget());
    expect(a.verdict.outcome==Outcome::Passed && a.addresses==std::vector<std::string>{"11.20.30.40"} &&
        ipv4.script->receivedDns==2 && ipv4.script->packets==2,"AAAA-first discarded pending usable A on IPv4-only tunnel");
    Fixture ipv6; ipv6.script->dnsMode=DnsMode::AThenAaaa;
    ipv6.network.preferredLocalAddresses={"fd42::2"}; ipv6.network.approvedTunnelDns={"2001:db8::1"};
    ipv6.network.tunnelPrefixes={"fd42::/64"};
    const auto aaaa=ipv6.operations->resolve(ipv6.network,ipv6.endpoint,ipv6.budget());
    expect(aaaa.verdict.outcome==Outcome::Passed && aaaa.addresses==std::vector<std::string>{"2001:0db8:0000:0000:0000:0000:0000:0003"} &&
        ipv6.script->receivedDns==2 && ipv6.script->packets==2,"A-first discarded pending usable AAAA on IPv6-only tunnel");
}

void lostDatagramIsRepeatedInsideTheSameDeadline() {
    Fixture lost; lost.script->lostDatagrams=2;
    const auto started=lost.script->clock->now();
    const auto result=lost.operations->resolve(lost.network,lost.endpoint,lost.budget());
    expect(result.verdict.outcome==Outcome::Passed && result.addresses==std::vector<std::string>{"11.20.30.40"} &&
        lost.script->packets==4 && lost.script->opened==1 && lost.script->clock->now()-started<1s,
        "one lost DNS exchange decided the whole check");
    Fixture canary; canary.script->lostDatagrams=1; canary.script->dnsMode=DnsMode::StandbyCanary;
    expect(canary.operations->proveStandbyUdpEgress(canary.network,canary.budget()).outcome==Outcome::Passed && canary.script->packets==2,
        "one lost datagram refused the reserve proof");
    Fixture silent; silent.script->lostDatagrams=1000; const auto begun=silent.script->clock->now();
    expect(silent.operations->resolve(silent.network,silent.endpoint,silent.budget()).verdict.outcome==Outcome::TimedOut &&
        silent.script->clock->now()-begun<=3001ms && silent.script->packets<=16 && silent.script->closed==1,
        "an unanswered resolver outlived its deadline or was flooded");
}

void egressUsesOnlyEligibleConfiguredResolver() {
    Fixture privateDns; privateDns.network.approvedTunnelDns={"10.77.0.1"};
    expect(privateDns.operations->resolve(privateDns.network,privateDns.endpoint,privateDns.budget()).verdict.outcome==Outcome::Passed,"private profile DNS could not resolve");
    const auto opens=privateDns.script->opened.load(); const auto result=privateDns.operations->proveUdpEgress(privateDns.network,privateDns.endpoint,privateDns.budget());
    expect(result.outcome==Outcome::Skipped && result.reason==Reason::PrerequisiteUnavailable && privateDns.script->opened==opens,"private DNS invented public egress/fallback");
    for (const std::string resolver : {"100.64.0.1","192.0.2.1","198.51.100.2","203.0.113.2","198.18.0.1"}) {
        Fixture f; f.network.approvedTunnelDns={resolver}; expect(f.operations->proveUdpEgress(f.network,f.endpoint,f.budget()).outcome==Outcome::Skipped && f.script->opened==0,"nonpublic resolver used for egress");
    }
    Fixture publicDns; const auto proof=publicDns.operations->proveUdpEgress(publicDns.network,publicDns.endpoint,publicDns.budget());
    expect(proof.outcome==Outcome::Passed && proof.evidence==Evidence::BoundEgress && publicDns.script->packets==1 && publicDns.script->tlsOpened==0,"UDP egress reused TLS/old proof or did not measure");
}

void ipv6IsFamilyBoundWithoutMappedFallback() {
    Fixture f; f.network.preferredLocalAddresses={"fd42::2"}; f.network.approvedTunnelDns={"2001:db8::1"}; f.network.tunnelPrefixes={"fd42::/64"};
    f.script->dnsMode=DnsMode::Aaaa;
    const auto result=f.operations->resolve(f.network,f.endpoint,f.budget());
    expect(result.verdict.outcome==Outcome::Passed && std::find(f.script->events.begin(),f.script->events.end(),"open-ipv6")!=f.script->events.end(),"IPv6 family binding failed");
    Fixture mapped; mapped.network.preferredLocalAddresses={"::ffff:7f00:1"};
    expect(mapped.operations->resolve(mapped.network,mapped.endpoint,mapped.budget()).verdict.outcome==Outcome::Skipped && mapped.script->packets==0,"mapped local fallback admitted");
}

void deadlineAndCancellationNeverReanchor() {
    Fixture before; std::stop_source stop; stop.request_stop(); auto budget=before.budget(); budget.stop=stop.get_token();
    expect(before.operations->resolve(before.network,before.endpoint,budget).verdict.outcome==Outcome::Cancelled && before.script->opened==0,"pre-cancel began native work");
    Fixture expired; budget=expired.budget(); budget.stageDeadline=expired.script->clock->now();
    expect(expired.operations->resolve(expired.network,expired.endpoint,budget).verdict.outcome==Outcome::TimedOut && expired.script->packets==0,"pre-expired began work");
    Fixture delayed; delayed.script->openDelay=3001ms; const auto result=delayed.operations->resolve(delayed.network,delayed.endpoint,delayed.budget());
    expect(result.verdict.outcome==Outcome::TimedOut && delayed.script->packets==0 && delayed.script->opened==1 && delayed.script->closed==1,"socket setup reanchored deadline or retained resource");
    Fixture waiting; waiting.script->nonblockingConnect=true; waiting.script->expireOnWait=true;
    expect(waiting.operations->resolve(waiting.network,waiting.endpoint,waiting.budget()).verdict.outcome==Outcome::TimedOut && waiting.script->packets==0,"connect wait received a fresh stage budget");
    Fixture tooLong; budget=tooLong.budget(); budget.stageDeadline+=1ms;
    expect(tooLong.operations->resolve(tooLong.network,tooLong.endpoint,budget).verdict.outcome==Outcome::Skipped && tooLong.script->opened==0,"overlong internal stage budget admitted");
}

void actualHttps204RequiresTrustBeforeApplicationBytes() {
    Fixture f; f.script->partialSends=true; f.script->httpChunk=3; f.script->receiveWouldBlockOnce=true;
    const auto result=f.operations->requestHttps204(f.network,f.endpoint,f.resolved(),f.budget());
    expect(result.outcome==Outcome::Passed && result.evidence==Evidence::BoundHttps204 && f.script->validationCalls==1 && f.script->httpRequests==1,"partial TLS/socket/HTTP positive204 failed");
    const auto validation=std::find(f.script->events.begin(),f.script->events.end(),"validate"), encryption=std::find(f.script->events.begin(),f.script->events.end(),"encrypt");
    expect(validation<encryption && f.script->closed==1,"application encrypted before trust or socket double-closed");
    Fixture invalid; invalid.script->validationOkay=false;
    const auto rejected=invalid.operations->requestHttps204(invalid.network,invalid.endpoint,invalid.resolved(),invalid.budget());
    expect(rejected.outcome!=Outcome::Passed && rejected.reason==Reason::TlsUnconfirmed && invalid.script->httpRequests==0 &&
        std::find(invalid.script->events.begin(),invalid.script->events.end(),"encrypt")==invalid.script->events.end(),"untrusted peer got application bytes");
}

void exactCertificateArgumentsAndStatusAreFailClosed() {
    Fixture f; FakeCertificate api;
    expect(windowsDiagnosticValidateServerCertificate(api,f.endpoint),"complete inert certificate evidence rejected");
    constexpr DWORD flags=CERT_CHAIN_CACHE_ONLY_URL_RETRIEVAL|CERT_CHAIN_REVOCATION_CHECK_CACHE_ONLY|CERT_CHAIN_REVOCATION_CHECK_CHAIN_EXCLUDE_ROOT|CERT_CHAIN_DISABLE_AUTH_ROOT_AUTO_UPDATE;
    expect(api.flags==flags && api.usage==szOID_PKIX_KP_SERVER_AUTH && api.authType==AUTHTYPE_SERVER && api.hostname==f.endpoint.asciiHost && api.policyFlags==0 && api.ignoreFlags==0,"production validator changed cache/usage/hostname/no-ignore arguments");
    expect(api.calls==std::vector<std::string>{"time","chain","trust","ssl"},"validator order/default unnecessary pin check changed");
    for (unsigned mode=0;mode<6;++mode) {
        FakeCertificate invalid;
        switch(mode) { case 0:invalid.timeOkay=false;break;case 1:invalid.chainOkay=false;break;case 2:invalid.trustErrors=CERT_TRUST_REVOCATION_STATUS_UNKNOWN;break;
            case 3:invalid.trustErrors=CERT_TRUST_IS_UNTRUSTED_ROOT;break;case 4:invalid.sslOkay=false;break;case 5:invalid.policyError=CERT_E_CN_NO_MATCH;break; }
        expect(!windowsDiagnosticValidateServerCertificate(invalid,f.endpoint),"time/cache/CA/BOOL/TRUE-with-error certificate failure ignored");
    }
    for (const DWORD trust : {CERT_TRUST_IS_NOT_TIME_VALID,CERT_TRUST_IS_NOT_VALID_FOR_USAGE,CERT_TRUST_IS_REVOKED,CERT_TRUST_IS_PARTIAL_CHAIN,CERT_TRUST_IS_OFFLINE_REVOCATION}) {
        FakeCertificate invalid; invalid.trustErrors=trust; expect(!windowsDiagnosticValidateServerCertificate(invalid,f.endpoint),"additional certificate trust error ignored");
    }
}

void genuineOptionalPinAddsToFullValidation() {
    Fixture f; f.endpoint.publicSpkiSha256=std::array<std::uint8_t,32>{};
    FakeCertificate good; expect(windowsDiagnosticValidateServerCertificate(good,f.endpoint) && good.calls.back()=="pin","matching pin not checked after full trust");
    FakeCertificate mismatch; (*mismatch.hash)[31]=1; expect(!windowsDiagnosticValidateServerCertificate(mismatch,f.endpoint),"pin mismatch ignored");
    FakeCertificate unavailable; unavailable.hash.reset(); expect(!windowsDiagnosticValidateServerCertificate(unavailable,f.endpoint),"missing pin evidence accepted");
    FakeCertificate wrongCa; wrongCa.trustErrors=CERT_TRUST_IS_UNTRUSTED_ROOT;
    expect(!windowsDiagnosticValidateServerCertificate(wrongCa,f.endpoint) && std::find(wrongCa.calls.begin(),wrongCa.calls.end(),"pin")==wrongCa.calls.end(),"pin overrode CA trust");
}

void probeCertificatePolicyOnlyToleratesUnavailableCachedRevocation() {
    Fixture f;
    constexpr DWORD chainFlags=CERT_CHAIN_CACHE_ONLY_URL_RETRIEVAL|CERT_CHAIN_REVOCATION_CHECK_CACHE_ONLY|
        CERT_CHAIN_REVOCATION_CHECK_CHAIN_EXCLUDE_ROOT|CERT_CHAIN_DISABLE_AUTH_ROOT_AUTO_UPDATE;
    for (const DWORD uncertainty : {DWORD{0U},DWORD{CERT_TRUST_REVOCATION_STATUS_UNKNOWN},
            DWORD{CERT_TRUST_IS_OFFLINE_REVOCATION},
            DWORD{CERT_TRUST_REVOCATION_STATUS_UNKNOWN|CERT_TRUST_IS_OFFLINE_REVOCATION}}) {
        FakeCertificate probe;
        probe.trustErrors=uncertainty;
        expect(windowsTunnelProbeValidateServerCertificate(probe,f.endpoint),
            "otherwise trusted public/AV origin was refused solely for unavailable cached CRL/OCSP");
        expect(probe.flags==chainFlags && probe.usage==szOID_PKIX_KP_SERVER_AUTH &&
            probe.authType==AUTHTYPE_SERVER && probe.hostname==f.endpoint.asciiHost &&
            probe.policyFlags==CERT_CHAIN_POLICY_IGNORE_ALL_REV_UNKNOWN_FLAGS && probe.ignoreFlags==0U &&
            probe.calls==std::vector<std::string>{"time","chain","trust","ssl"},
            "probe relaxed hostname/ServerAuth/SSL checks or enabled network revocation retrieval");
        FakeCertificate diagnostic;
        diagnostic.trustErrors=uncertainty;
        expect(windowsDiagnosticValidateServerCertificate(diagnostic,f.endpoint)==(uncertainty==0U),
            "probe-only cached revocation policy changed the strict diagnostic validator");
        if (uncertainty==0U) expect(diagnostic.policyFlags==0U && diagnostic.ignoreFlags==0U,
            "strict diagnostic SSL ignore policy changed");
    }
    for (const DWORD trust : {CERT_TRUST_IS_REVOKED,CERT_TRUST_IS_UNTRUSTED_ROOT,
            CERT_TRUST_IS_NOT_TIME_VALID,CERT_TRUST_IS_NOT_VALID_FOR_USAGE,CERT_TRUST_IS_NOT_SIGNATURE_VALID,
            CERT_TRUST_IS_PARTIAL_CHAIN}) {
        FakeCertificate rejected;
        rejected.trustErrors=trust|CERT_TRUST_REVOCATION_STATUS_UNKNOWN|CERT_TRUST_IS_OFFLINE_REVOCATION;
        expect(!windowsTunnelProbeValidateServerCertificate(rejected,f.endpoint) &&
            std::find(rejected.calls.begin(),rejected.calls.end(),"ssl")==rejected.calls.end(),
            "cached revocation uncertainty hid revoked/CA/time/EKU/signature/incomplete-chain failure");
    }
    for (const DWORD policyError : {static_cast<DWORD>(CERT_E_CN_NO_MATCH),static_cast<DWORD>(CERT_E_EXPIRED),
            static_cast<DWORD>(CERT_E_WRONG_USAGE),static_cast<DWORD>(CERT_E_UNTRUSTEDROOT),static_cast<DWORD>(CRYPT_E_REVOKED)}) {
        FakeCertificate rejected;
        rejected.trustErrors=CERT_TRUST_REVOCATION_STATUS_UNKNOWN;
        rejected.policyError=policyError;
        expect(!windowsTunnelProbeValidateServerCertificate(rejected,f.endpoint),
            "TRUE SSL validation with a hostname/time/EKU/CA/revocation policy error was accepted");
    }
    for (unsigned failure=0U;failure<3U;++failure) {
        FakeCertificate rejected;
        if (failure==0U) rejected.timeOkay=false;
        if (failure==1U) rejected.chainOkay=false;
        if (failure==2U) rejected.sslOkay=false;
        expect(!windowsTunnelProbeValidateServerCertificate(rejected,f.endpoint),
            "probe certificate validation ignored a native BOOL/time/chain failure");
    }
    f.endpoint.publicSpkiSha256=std::array<std::uint8_t,32>{};
    FakeCertificate matchingPin; matchingPin.trustErrors=CERT_TRUST_REVOCATION_STATUS_UNKNOWN;
    expect(windowsTunnelProbeValidateServerCertificate(matchingPin,f.endpoint) && matchingPin.calls.back()=="pin",
        "probe pin was not applied after otherwise complete certificate validation");
    FakeCertificate wrongPin; wrongPin.trustErrors=CERT_TRUST_REVOCATION_STATUS_UNKNOWN; (*wrongPin.hash)[0]=1U;
    expect(!windowsTunnelProbeValidateServerCertificate(wrongPin,f.endpoint),
        "cached revocation uncertainty overrode a mismatched optional pin");
}

void dnsProofNeverSubstitutesForHttp204() {
    for (const std::string response : {"HTTP/1.1 200 OK\r\n\r\n","HTTP/1.1 302 Found\r\nLocation: https://else.invalid\r\n\r\n",
        "HTTP/1.1 100 Continue\r\n\r\n","HTTP/1.1 204 No Content\r\n\r\nbody","HTTP/1.1 204 No Content\r\nContent-Length: 1\r\n\r\n",
        "HTTP/1.1 204 No Content\r\nTransfer-Encoding: chunked\r\n\r\n","HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nContent-Length: 0\r\n\r\n"}) {
        Fixture f; f.script->http=response; const auto result=f.operations->requestHttps204(f.network,f.endpoint,f.resolved(),f.budget());
        expect(result.outcome!=Outcome::Passed && result.evidence==Evidence::None,"DNS/HTTP malformed/redirect/body substituted for actual204");
    }
    Fixture unsupported; unsupported.script->decryptUnsupported=true;
    expect(unsupported.operations->requestHttps204(unsupported.network,unsupported.endpoint,unsupported.resolved(),unsupported.budget()).reason==Reason::TlsUnconfirmed,"renegotiation/unsupported TLS became204");
}

void httpRegionAndResourceBoundsAreExplicit() {
    Fixture own; own.endpoint.requireExitRegion=true; own.endpoint.expectedExitRegion="de"; own.script->http="HTTP/1.1 204 No Content\r\nX-Devour-Exit-Region: de\r\n\r\n";
    expect(own.operations->requestHttps204(own.network,own.endpoint,own.resolved(),own.budget()).outcome==Outcome::Passed,"single authenticated region token rejected");
    for (const std::string response : {"HTTP/1.1 204 No Content\r\n\r\n","HTTP/1.1 204 No Content\r\nX-Devour-Exit-Region: nl\r\n\r\n",
        "HTTP/1.1 204 No Content\r\nX-Devour-Exit-Region: de\r\nX-Devour-Exit-Region: de\r\n\r\n"}) {
        Fixture f; f.endpoint.requireExitRegion=true; f.endpoint.expectedExitRegion="de"; f.script->http=response;
        expect(f.operations->requestHttps204(f.network,f.endpoint,f.resolved(),f.budget()).reason==Reason::ExitIdentityUnconfirmed,"region absence/mismatch/duplicate claimed known exit");
    }
    Fixture large; large.script->http="HTTP/1.1 204 No Content\r\nX: "+std::string(8192,'x')+"\r\n\r\n";
    expect(large.operations->requestHttps204(large.network,large.endpoint,large.resolved(),large.budget()).outcome!=Outcome::Passed,"oversized HTTP accepted");
    Fixture tls; tls.script->handshakeOversize=true;
    expect(tls.operations->requestHttps204(tls.network,tls.endpoint,tls.resolved(),tls.budget()).outcome!=Outcome::Passed && tls.script->packets==0,"oversized TLS token sent");
}

void staleDnsAndPostValidationCancelCannotSend() {
    for (unsigned mode=0;mode<4;++mode) {
        Fixture f; auto dns=f.resolved(); switch(mode) { case 0:++dns.endpointEpoch;break;case 1:++dns.bindingEpoch;break;case 2:dns.observedAt-=3001ms;break;case 3:dns.verdict.evidence=Evidence::BoundEgress;break; }
        expect(f.operations->requestHttps204(f.network,f.endpoint,dns,f.budget()).outcome==Outcome::Skipped && f.script->opened==0,"stale/mismatched/nonDNS prerequisite began HTTPS");
    }
    Fixture cancelled; cancelled.script->onValidate=[&]{cancelled.operations->requestStop();};
    const auto result=cancelled.operations->requestHttps204(cancelled.network,cancelled.endpoint,cancelled.resolved(),cancelled.budget());
    expect(result.outcome==Outcome::Cancelled && cancelled.script->httpRequests==0 && cancelled.script->closed==1,"cancel during trust validation sent or published late HTTP");
}

void delayedNativeCallRetainsOneSlotUntilSafeReturn() {
    Fixture f; std::mutex mutex; std::condition_variable condition; bool entered=false,release=false;
    f.script->onOpen=[&]{std::unique_lock lock(mutex); entered=true; condition.notify_all(); condition.wait(lock,[&]{return release;});};
    WindowsDiagnosticResolvedAddresses result;
    std::thread worker([&]{result=f.operations->resolve(f.network,f.endpoint,f.budget());});
    struct JoinOwner { std::thread& worker; std::mutex& mutex; std::condition_variable& condition; bool& release; ~JoinOwner(){ {std::lock_guard lock(mutex);release=true;} condition.notify_all(); if(worker.joinable())worker.join(); } } owner{worker,mutex,condition,release};
    { std::unique_lock lock(mutex); expect(condition.wait_for(lock,2s,[&]{return entered;}),"inert native call did not enter"); }
    f.operations->requestStop(); expect(f.operations->drainState()==WindowsDiagnosticNativeDrainState::Quarantined,"blocked native owner was freed at cancellation");
    for (unsigned repeat=0;repeat<8;++repeat) {
        const auto busy=f.operations->resolve(f.network,f.endpoint,f.budget());
        expect(busy.verdict.reason==Reason::Busy && !busy.verdict.actuallyStarted && f.script->opened==1 && f.script->closed==0,"quarantine accumulated a new native operation/resource");
    }
    { std::lock_guard lock(mutex);release=true; } condition.notify_all(); worker.join();
    expect(result.verdict.outcome==Outcome::Cancelled && result.addresses.empty() && f.script->packets==0 && f.script->closed==1 &&
        f.operations->drainState()==WindowsDiagnosticNativeDrainState::Quiescent,"late blocked call published/released wrong resource");
}

void capabilityAndExtremeClockChecksAreInert() {
    Fixture f; expect(f.operations->capabilities().boundDns && f.operations->capabilities().boundUdpEgress && f.operations->capabilities().boundHttps204 && f.script->opened==0,"capability query caused I/O");
    auto network=f.network; network.observedAt=(WindowsDiagnosticSteadyTime::min)();
    expect(f.operations->resolve(network,f.endpoint,f.budget()).verdict.outcome==Outcome::Skipped && f.script->opened==0,"extreme past snapshot overflowed into fresh authority");
    WindowsDiagnosticNativeOperations absent(nullptr,f.script->clock);
    expect(!absent.capabilities().boundDns && absent.resolve(f.network,f.endpoint,f.budget()).verdict.outcome==Outcome::Skipped,"absent platform became capability");
}

} // namespace

int main() {
    const std::pair<const char*,void(*)()> groups[]{
        {"binding before packets",bindingPrecedesPackets},{"unavailable and untrusted prerequisites",unavailableAndPreconditionsMakeNoPackets},
        {"binding failures without fallback",bindingFailuresDoNotFallbackOrSend},{"DNS owner and ancillary evidence",dnsUsesVerifiedOwnerAndAncillaryEvidence},
        {"unavailable DNS family retains sibling",unavailableDnsFamilyKeepsSiblingQuestionPending},
        {"lost datagram is repeated inside the same deadline",lostDatagramIsRepeatedInsideTheSameDeadline},
        {"configured eligible egress only",egressUsesOnlyEligibleConfiguredResolver},{"IPv6 family and mapped rejection",ipv6IsFamilyBoundWithoutMappedFallback},
        {"absolute deadline and cancellation",deadlineAndCancellationNeverReanchor},{"actual HTTPS204 trust and partial IO",actualHttps204RequiresTrustBeforeApplicationBytes},
        {"production certificate arguments and status",exactCertificateArgumentsAndStatusAreFailClosed},{"pin adds to complete CA validation",genuineOptionalPinAddsToFullValidation},
        {"probe-only unavailable cached revocation policy",probeCertificatePolicyOnlyToleratesUnavailableCachedRevocation},
        {"intercepted standby and corroborated bound UDP",interceptedStandbyRequiresAnIndependentBoundUdpProof},
        {"DNS cannot substitute for HTTP204",dnsProofNeverSubstitutesForHttp204},{"HTTP region and resource limits",httpRegionAndResourceBoundsAreExplicit},
        {"stale DNS and post-validation cancellation",staleDnsAndPostValidationCancelCannotSend},{"blocked native ownership and bounded quarantine",delayedNativeCallRetainsOneSlotUntilSafeReturn},
        {"inert capability and extreme clock",capabilityAndExtremeClockChecksAreInert},
    };
    unsigned passed=0;
    for (const auto& [name,run] : groups) {
        try { run(); ++passed; std::cout<<"PASS "<<name<<'\n'; }
        catch (const std::exception& error) { std::cerr<<"FAIL "<<name<<": "<<error.what()<<'\n'; return 1; }
    }
    std::cout<<passed<<" Windows diagnostic native operation groups passed (injected only)\n"; return 0;
}

#endif
