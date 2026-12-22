#include "agent/windows/WindowsOpenVpnLogReadiness.h"

#ifdef _WIN32

#include <array>
#include <cstdint>
#include <functional>
#include <iostream>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace {

using devour::agent::WindowsOpenVpnDriver;
using devour::agent::WindowsOpenVpnLogReadiness;

constexpr std::string_view Alias = "DevourOpenVPNLAN";
constexpr std::array<std::uint8_t, 16U> Guid{
    0x78U, 0x56U, 0x34U, 0x12U, 0xbcU, 0x9aU, 0xf0U, 0xdeU,
    0x12U, 0x34U, 0x56U, 0x78U, 0x9aU, 0xbcU, 0xdeU, 0xf0U};
constexpr std::string_view GuidText = "{12345678-9abc-def0-1234-56789abcdef0}";
constexpr std::string_view ReadyBody = "Initialization Sequence Completed";

void expect(const bool condition, const std::string_view message)
{
    if (!condition) throw std::runtime_error(std::string(message));
}

[[nodiscard]] std::string frame(const std::string_view body, const std::string_view flags = "1")
{
    return "1780000000.123456 " + std::string(flags) + " " + std::string(body);
}

[[nodiscard]] std::string tapBody(const std::string_view local = "10.66.0.2",
    const std::string_view peer = "10.66.0.1", const std::string_view guid = GuidText,
    const std::string_view mask = "255.255.255.252", const std::string_view lease = "31536000")
{
    return "Notified TAP-Windows driver to set a DHCP IP/netmask of " + std::string(local) +
        "/" + std::string(mask) + " on interface " + std::string(guid) +
        " [DHCP-serv: " + std::string(peer) + ", lease-time: " + std::string(lease) + "]";
}

void makeTapReady(WindowsOpenVpnLogReadiness& parser)
{
    parser.consumeLine(frame(tapBody()));
    parser.consumeLine(frame(ReadyBody));
    expect(parser.opened() && parser.ready() && parser.tapNegotiation().has_value(), "TAP fixture failed");
}

void dcoRequiresExactOwnedAliasAndOrderedInitialization()
{
    WindowsOpenVpnLogReadiness parser(WindowsOpenVpnDriver::Dco, Alias, Guid);
    parser.consumeLine(frame(ReadyBody));
    expect(!parser.opened() && !parser.ready(), "initialization preceded owned open");
    parser.consumeLine(frame("ovpn-dco device [DevourOpenVPNLAN] opened"));
    expect(parser.opened() && !parser.ready() && !parser.tapNegotiation(), "DCO open was not isolated");
    parser.consumeLine(frame(ReadyBody));
    expect(parser.ready(), "ordered DCO initialization failed");
    parser.consumeLine(frame("ovpn-dco device [DevourOpenVPNLAN] opened"));
    expect(parser.opened() && !parser.ready(), "reopened DCO retained prior readiness");
    for (const auto body : {"ovpn-dco device [Other] opened", "ovpn-dco device [DevourOpenVPNLANx] opened",
             "NOTE: ovpn-dco device [DevourOpenVPNLAN] opened", "ovpn-dco device [DevourOpenVPNLAN] opened extra"}) {
        parser.reset();
        parser.consumeLine(frame(body));
        parser.consumeLine(frame(ReadyBody));
        expect(!parser.opened() && !parser.ready(), "nonexact DCO open was accepted");
    }
}

void tapBindsExactGuidAndNet30BeforeInitialization()
{
    WindowsOpenVpnLogReadiness parser(WindowsOpenVpnDriver::TapWindows6, Alias, Guid);
    parser.consumeLine(frame(tapBody()));
    const auto tuple = parser.tapNegotiation();
    expect(parser.opened() && !parser.ready() && tuple && tuple->address.prefixLength == 30U &&
            tuple->address.address.bytes[0U] == 10U && tuple->address.address.bytes[1U] == 66U &&
            tuple->address.address.bytes[3U] == 2U && tuple->gateway.bytes[3U] == 1U,
        "exact TAP GUID/net30 negotiation was not captured");
    parser.consumeLine(frame(ReadyBody));
    expect(parser.ready(), "TAP initialization failed");
    parser.consumeLine(frame(tapBody("10.66.0.6", "10.66.0.5")));
    expect(parser.opened() && !parser.ready() && parser.tapNegotiation()->address.address.bytes[3U] == 6U,
        "renegotiated TAP tuple inherited stale readiness");
    parser.consumeLine(frame(ReadyBody));
    expect(parser.ready(), "new TAP generation did not initialize");
    parser.reset();
    parser.consumeLine(frame(tapBody("10.66.0.2", "10.66.0.1", "{12345678-9ABC-DEF0-1234-56789ABCDEF0}")));
    expect(parser.opened(), "uppercase GUID hexadecimal failed native-byte comparison");
    parser.consumeLine(frame(ReadyBody));
    parser.consumeLine(frame(tapBody("10.66.0.2", "10.66.0.1", "{12345678-9abc-def0-1234-56789abcdef1}")));
    expect(!parser.opened() && !parser.ready() && !parser.tapNegotiation(),
        "foreign reconfiguration retained a previous owned tuple");
}

void malformedFramesCannotAssertReadiness()
{
    const std::string opened = "ovpn-dco device [DevourOpenVPNLAN] opened";
    const std::vector<std::string> invalid{
        opened, "prefix " + frame(opened), "1.12345 1 " + opened, "1.1234567 1 " + opened,
        "1.12345x 1 " + opened, "-1.123456 1 " + opened, "+1.123456 1 " + opened,
        "01.123456 1 " + opened, "9223372036854775808.123456 1 " + opened,
        "1.123456 01 " + opened, "1.123456 0x1 " + opened, "1.123456 +1 " + opened,
        "1.123456 100000000 " + opened, "1.123456 z " + opened, "1.123456  1 " + opened,
        frame(opened) + "\n" + frame(ReadyBody), frame(opened) + "\r",
        frame(opened) + std::string(1U, '\0'), std::string(1025U, 'x'),
    };
    for (const auto& line : invalid) {
        WindowsOpenVpnLogReadiness parser(WindowsOpenVpnDriver::Dco, Alias, Guid);
        parser.consumeLine(line);
        parser.consumeLine(frame(ReadyBody));
        expect(!parser.opened() && !parser.ready(), "malformed frame asserted readiness");
    }
}

void onlyInfoAndExactSuccessBodiesArePositive()
{
    for (const auto flags : {"0", "2", "10", "20", "40", "41", "2000", "ffffffff"}) {
        WindowsOpenVpnLogReadiness parser(WindowsOpenVpnDriver::TapWindows6, Alias, Guid);
        parser.consumeLine(frame(tapBody(), flags));
        parser.consumeLine(frame(ReadyBody));
        expect(!parser.opened() && !parser.ready(), "non-M_INFO configured TAP");
        parser.consumeLine(frame(tapBody()));
        parser.consumeLine(frame(ReadyBody, flags));
        expect(!parser.ready(), "non-M_INFO initialization asserted readiness");
    }
    for (const auto body : {"Initialization Sequence Completed With Errors (test)",
             "Initialization Sequence Completed ", "Initialization Sequence Completed extra",
             "NOTE: Initialization Sequence Completed"}) {
        WindowsOpenVpnLogReadiness parser(WindowsOpenVpnDriver::TapWindows6, Alias, Guid);
        parser.consumeLine(frame(tapBody()));
        parser.consumeLine(frame(body));
        expect(!parser.ready(), "nonexact initialization was accepted");
    }
}

void tapRejectsMalformedAndForeignNegotiation()
{
    const std::vector<std::string> invalid{
        tapBody("10.66.0.2", "10.66.0.1", "{78563412-bc9a-f0de-1234-56789abcdef0}"),
        tapBody("10.66.0.2", "10.66.0.1", "{12345678-9abc-def0-1234-56789abcdef1}"),
        tapBody("10.66.0.2", "10.66.0.1", "12345678-9abc-def0-1234-56789abcdef0"),
        tapBody("10.66.0.2", "10.66.0.1", GuidText, "255.255.255.0"),
        tapBody("10.66.0.2", "10.66.0.2"), tapBody("10.66.0.2", "10.66.0.5"),
        tapBody("10.66.0.0", "10.66.0.1"), tapBody("10.66.0.3", "10.66.0.1"),
        tapBody("10.66.0.2", "10.66.0.0"), tapBody("10.66.0.2", "10.66.0.3"),
        tapBody("010.66.0.2"), tapBody("10.66.0.256"), tapBody("10.66.0.-2"), tapBody("10.66.0.2x"),
        tapBody("::1"), tapBody("10.66.0.2", "010.66.0.1"),
        tapBody("10.66.0.2", "10.66.0.1", GuidText, "255.255.255.252", "0"),
        tapBody("10.66.0.2", "10.66.0.1", GuidText, "255.255.255.252", "-1"),
        tapBody("10.66.0.2", "10.66.0.1", GuidText, "255.255.255.252", "01"),
        tapBody("10.66.0.2", "10.66.0.1", GuidText, "255.255.255.252", "4294967296"),
        tapBody() + " trailing", "NOTE: " + tapBody(), "tap-windows6 device [DevourOpenVPNLAN] opened",
    };
    for (const auto& body : invalid) {
        WindowsOpenVpnLogReadiness parser(WindowsOpenVpnDriver::TapWindows6, Alias, Guid);
        parser.consumeLine(frame(body));
        parser.consumeLine(frame(ReadyBody));
        expect(!parser.opened() && !parser.ready() && !parser.tapNegotiation(),
            "malformed/foreign TAP negotiation was accepted");
    }
}

void restartFatalAndPipeResetRequireNewBinding()
{
    for (const auto body : {"SIGUSR1[soft,tls-error] received, process restarting", "SIGTERM received",
             "SIGINT received", "SIGHUP received", "AUTH_FAILED",
             "Connection reset, restarting", "RECONNECTING", "Exiting due to fatal error",
             "Restart pause, 1 second(s)", "Closing TUN/TAP interface", "Closing DCO interface"}) {
        WindowsOpenVpnLogReadiness parser(WindowsOpenVpnDriver::TapWindows6, Alias, Guid);
        makeTapReady(parser);
        parser.consumeLine(frame(body));
        expect(!parser.opened() && !parser.ready() && !parser.tapNegotiation(), "restart retained TAP state");
        parser.consumeLine(frame(ReadyBody));
        expect(!parser.ready(), "old initialization reused a revoked tuple");
        makeTapReady(parser);
    }
    for (const auto flags : {"10", "11", "2000"}) {
        WindowsOpenVpnLogReadiness parser(WindowsOpenVpnDriver::TapWindows6, Alias, Guid);
        makeTapReady(parser);
        parser.consumeLine(frame("operation failed", flags));
        expect(!parser.opened() && !parser.ready() && !parser.tapNegotiation(), "error flags retained readiness");
    }
    WindowsOpenVpnLogReadiness parser(WindowsOpenVpnDriver::TapWindows6, Alias, Guid);
    makeTapReady(parser);
    parser.reset();
    parser.consumeLine(frame(ReadyBody));
    expect(!parser.opened() && !parser.ready() && !parser.tapNegotiation(), "pipe reset retained old generation");
    makeTapReady(parser);
    parser.consumeLine("malformed output");
    expect(parser.ready() && parser.tapNegotiation(), "invalid framing revoked already-owned readiness");
}

void driverAndAliasConfigurationAreBounded()
{
    for (const auto& alias : {std::string{}, std::string(64U, 'a'), std::string("bad]alias"), std::string("bad alias")}) {
        WindowsOpenVpnLogReadiness parser(WindowsOpenVpnDriver::TapWindows6, alias, Guid);
        parser.consumeLine(frame(tapBody()));
        parser.consumeLine(frame(ReadyBody));
        expect(!parser.opened() && !parser.ready(), "invalid alias enabled readiness");
    }
    WindowsOpenVpnLogReadiness invalid(static_cast<WindowsOpenVpnDriver>(99U), Alias, Guid);
    invalid.consumeLine(frame(tapBody()));
    invalid.consumeLine(frame(ReadyBody));
    expect(!invalid.ready(), "unknown driver enabled readiness");
    WindowsOpenVpnLogReadiness dco(WindowsOpenVpnDriver::Dco, Alias, Guid);
    dco.consumeLine(frame(tapBody()));
    dco.consumeLine(frame(ReadyBody));
    expect(!dco.opened() && !dco.ready() && !dco.tapNegotiation(), "DCO accepted TAP evidence");
    WindowsOpenVpnLogReadiness tap(WindowsOpenVpnDriver::TapWindows6, Alias, Guid);
    tap.consumeLine(frame("ovpn-dco device [DevourOpenVPNLAN] opened"));
    tap.consumeLine(frame(ReadyBody));
    expect(!tap.opened() && !tap.ready(), "TAP accepted DCO evidence");
}

void ordinaryMessagesDoNotChangeReadyGeneration()
{
    WindowsOpenVpnLogReadiness parser(WindowsOpenVpnDriver::TapWindows6, Alias, Guid);
    makeTapReady(parser);
    const auto tuple = parser.tapNegotiation();
    parser.consumeLine(frame("ordinary diagnostic message"));
    parser.consumeLine(frame("ordinary warning", "40"));
    expect(parser.opened() && parser.ready() && parser.tapNegotiation() == tuple,
        "unrelated machine-readable output changed the ready generation");
}

void harmlessEngineOutputPreservesOwnedOpenAndReadiness()
{
    for (const auto driver : {WindowsOpenVpnDriver::Dco, WindowsOpenVpnDriver::TapWindows6}) {
        WindowsOpenVpnLogReadiness parser(driver, Alias, Guid);
        const auto opened = driver == WindowsOpenVpnDriver::Dco
            ? "ovpn-dco device [DevourOpenVPNLAN] opened" : tapBody();
        parser.consumeLine(frame(opened));
        parser.consumeLine(frame("VERIFY OK: depth=1, O=\xd0\x9e\xd0\x9e\xd0\x9e"));
        parser.consumeChunk(frame("PUSH: Received control message " + std::string(1100U, 'x')) + "\n");
        parser.consumeLine(frame(ReadyBody));
        expect(parser.ready(), "non-ASCII verification or a long PUSH line erased initial owned readiness");
        const auto tuple = parser.tapNegotiation();
        parser.consumeLine(frame("AEAD Decrypt error: bad packet ID (may be a replay)", "20"));
        parser.consumeLine(frame("TLS Error: local/remote TLS keys are out of sync", "20"));
        parser.consumeLine(frame("VERIFY OK: depth=1, O=\xd0\x9e\xd0\x9e\xd0\x9e"));
        parser.consumeChunk(frame("PUSH: Received control message " + std::string(1100U, 'x')) + "\n");
        expect(parser.ready() && parser.tapNegotiation() == tuple,
            "unrelated or nonfatal engine output revoked live tunnel readiness");
        parser.consumeLine(frame("SIGUSR1[soft,ping-restart] received, process restarting"));
        expect(!parser.ready(), "explicit owned restart failed to revoke readiness");
    }
}

void pipeChunksRespectCrlfBoundariesAndOverflowDiscard()
{
    WindowsOpenVpnLogReadiness parser(WindowsOpenVpnDriver::TapWindows6, Alias, Guid);
    const auto configured = frame(tapBody());
    const auto middle = configured.size() / 2U;
    parser.consumeChunk(std::string_view(configured).substr(0U, middle));
    parser.consumeChunk(std::string_view(configured).substr(middle));
    parser.consumeChunk("\r");
    expect(!parser.opened() && !parser.ready() && !parser.tapNegotiation(),
        "partial DHCP frame asserted state before LF");
    parser.consumeChunk("\n");
    expect(parser.opened() && !parser.ready() && parser.tapNegotiation(),
        "CRLF split across chunks lost the DHCP frame");
    const auto completed = frame(ReadyBody);
    parser.consumeChunk(completed);
    parser.consumeChunk("\r");
    expect(!parser.ready(), "partial initialization asserted readiness before LF");
    parser.consumeChunk("\n");
    expect(parser.ready(), "split CRLF initialization failed");

    auto malformed = configured;
    malformed.insert(malformed.size() / 2U, 1U, '\r');
    parser.consumeChunk(malformed + "\r\n");
    parser.consumeChunk(completed + "\r\n");
    expect(parser.opened() && parser.ready() && parser.tapNegotiation(),
        "embedded CR in unrelated output changed the prior owned tuple");
    parser.consumeChunk(configured + "\r\n" + completed + "\r\n");
    expect(parser.ready(), "fresh frames did not recover after malformed input");

    auto maximum = frame("ordinary message ");
    maximum.append(1024U - maximum.size(), 'x');
    parser.consumeChunk(maximum + "\r");
    parser.consumeChunk("\n");
    expect(parser.ready(), "1024-byte content plus terminal CR exceeded the bound");
    parser.consumeChunk(std::string(1025U, 'x'));
    expect(parser.opened() && parser.ready() && parser.tapNegotiation(),
        "overflow revoked previously proved readiness");
    parser.reset();
    parser.consumeChunk(configured + "\r");
    parser.consumeChunk("\n" + completed + "\n");
    expect(!parser.opened() && !parser.ready(),
        "suffix of an overlong frame became a separate positive event");
    parser.consumeChunk(configured + "\r\n" + completed + "\r\n");
    expect(parser.ready(), "fresh DHCP/init did not recover after overflow LF");
    parser.consumeChunk("\r\n");
    expect(parser.ready() && parser.tapNegotiation(), "empty stream line revoked readiness");
}

} // namespace

int main()
{
    const std::vector<std::pair<std::string, std::function<void()>>> tests{
        {"DCO binding", dcoRequiresExactOwnedAliasAndOrderedInitialization},
        {"TAP binding", tapBindsExactGuidAndNet30BeforeInitialization},
        {"frame grammar", malformedFramesCannotAssertReadiness},
        {"positive flags and exact success", onlyInfoAndExactSuccessBodiesArePositive},
        {"TAP grammar and net30", tapRejectsMalformedAndForeignNegotiation},
        {"restart and pipe generation", restartFatalAndPipeResetRequireNewBinding},
        {"bounded configuration", driverAndAliasConfigurationAreBounded},
        {"ordinary output", ordinaryMessagesDoNotChangeReadyGeneration},
        {"harmless output preserves owned readiness", harmlessEngineOutputPreservesOwnedOpenAndReadiness},
        {"pipe CRLF and overflow framing", pipeChunksRespectCrlfBoundariesAndOverflowDiscard},
    };
    std::size_t passed = 0U;
    for (const auto& [name, test] : tests) {
        try {
            test();
            ++passed;
            std::cout << "[PASS] " << name << '\n';
        } catch (const std::exception& error) {
            std::cerr << "[FAIL] " << name << ": " << error.what() << '\n';
        }
    }
    std::cout << passed << '/' << tests.size() << " tests passed\n";
    return passed == tests.size() ? 0 : 1;
}

#endif
