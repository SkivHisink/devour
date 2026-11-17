#include "agent/linux/LinuxAmneziaWireGuardDeviceApi.h"

#include <functional>
#include <iostream>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>

namespace {

using namespace devour::agent;
using devour::profile::SecretBytes;

void expect(const bool condition, const std::string& message)
{
    if (!condition) {
        throw std::runtime_error(message);
    }
}

[[nodiscard]] SecretBytes response(const std::string& value)
{
    return SecretBytes(
        std::vector<std::uint8_t>(value.begin(), value.end()));
}

[[nodiscard]] std::string validResponse()
{
    return
        "private_key=1111111111111111111111111111111111111111111111111111111111111111\n"
        "listen_port=18443\n"
        "fwmark=51802\n"
        "jc=5\n"
        "jmin=40\n"
        "jmax=1000\n"
        "s1=128\n"
        "s2=128\n"
        "s3=16\n"
        "s4=8\n"
        "h1=11\n"
        "h2=22\n"
        "h3=33\n"
        "h4=44\n"
        "public_key=2222222222222222222222222222222222222222222222222222222222222222\n"
        "preshared_key=3333333333333333333333333333333333333333333333333333333333333333\n"
        "protocol_version=1\n"
        "endpoint=198.51.100.77:51820\n"
        "last_handshake_time_sec=1000\n"
        "last_handshake_time_nsec=0\n"
        "tx_bytes=70\n"
        "rx_bytes=50\n"
        "persistent_keepalive_interval=25\n"
        "allowed_ip=0.0.0.0/0\n"
        "allowed_ip=10.0.0.0/8\n"
        "errno=0\n\n";
}

void publicSnapshotIsParsedWithoutSecretFields()
{
    auto encoded = response(validResponse());
    const auto parsed = parseLinuxAmneziaWireGuardUapiSnapshot(
        std::string(LinuxAmneziaWireGuardInterfaceName), encoded);
    expect(parsed.has_value() && parsed->interfaceName == "rbaw0" &&
               parsed->firewallMark == 51802U &&
               parsed->listenPort == 18443U &&
               parsed->peerPublicKey.front() == 0x22U &&
               parsed->endpoint.port == 51820U &&
               parsed->allowedNetworks.size() == 2U &&
               parsed->latestHandshakeUnixSeconds == 1000 &&
               parsed->receiveBytes == 50U &&
               parsed->transmitBytes == 70U,
           "AmneziaWG UAPI public snapshot was not parsed exactly");
}

void duplicatesErrorsAndSecretSyntaxAreRejected()
{
    std::string duplicate = validResponse();
    duplicate.insert(duplicate.find("errno=0"), "rx_bytes=51\n");
    auto duplicateBytes = response(duplicate);
    expect(!parseLinuxAmneziaWireGuardUapiSnapshot(
                std::string(LinuxAmneziaWireGuardInterfaceName),
                duplicateBytes),
           "AmneziaWG UAPI duplicate singleton was accepted");

    std::string badSecret = validResponse();
    badSecret[badSecret.find("111111")] = 'G';
    auto badSecretBytes = response(badSecret);
    expect(!parseLinuxAmneziaWireGuardUapiSnapshot(
                std::string(LinuxAmneziaWireGuardInterfaceName),
                badSecretBytes),
           "AmneziaWG UAPI malformed secret syntax was accepted");

    std::string failed = validResponse();
    failed.replace(failed.rfind("errno=0"), 7U, "errno=5");
    auto failedBytes = response(failed);
    expect(!parseLinuxAmneziaWireGuardUapiSnapshot(
                std::string(LinuxAmneziaWireGuardInterfaceName),
                failedBytes),
           "AmneziaWG UAPI errno failure was accepted");
}

} // namespace

int main()
{
    const std::vector<std::pair<std::string, std::function<void()>>> tests{
        {"public snapshot", publicSnapshotIsParsedWithoutSecretFields},
        {"negative parser", duplicatesErrorsAndSecretSyntaxAreRejected},
    };
    std::size_t failures = 0U;
    for (const auto& [name, test] : tests) {
        try {
            test();
            std::cout << "PASS " << name << '\n';
        } catch (const std::exception& error) {
            ++failures;
            std::cerr << "FAIL " << name << ": " << error.what() << '\n';
        }
    }
    return failures == 0U ? 0 : 1;
}
