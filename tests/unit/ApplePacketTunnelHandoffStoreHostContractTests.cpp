#include "agent/apple/ApplePacketTunnelHandoffStore.h"

#include <cstdint>
#include <functional>
#include <iostream>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>

namespace {

namespace apple_tunnel = devour::agent::apple_tunnel;

void expect(const bool condition, const std::string& message)
{
    if (!condition) {
        throw std::runtime_error(message);
    }
}

void hostStoreFailsClosed()
{
    apple_tunnel::ApplePacketTunnelHandoffStore store(
        "app.devour.client.tunnel-handoff.v1",
        "TEAMID.app.devour.client");
    auto result = store.stageOwned(devour::profile::SecretBytes(
        std::vector<std::uint8_t>(138U, 0x31U)));
    expect(
        !result.staged() &&
            result.error ==
                apple_tunnel::ApplePacketTunnelHandoffError::Unavailable,
        "non-Apple handoff store exposed a staged activation");
    expect(
        store.remove("0123456789abcdef0123456789abcdef") ==
            apple_tunnel::ApplePacketTunnelHandoffError::Unavailable,
        "non-Apple handoff store reported removal");
}

} // namespace

int main()
{
    const std::vector<
        std::pair<std::string, std::function<void()>>>
        tests{{"host Keychain handoff fail closed", hostStoreFailsClosed}};
    std::size_t passed = 0U;
    for (const auto& [name, test] : tests) {
        try {
            test();
            ++passed;
            std::cout << "[PASS] " << name << '\n';
        } catch (const std::exception& error) {
            std::cerr << "[FAIL] " << name << ": "
                      << error.what() << '\n';
        }
    }
    std::cout << passed << '/' << tests.size() << " tests passed\n";
    return passed == tests.size() ? 0 : 1;
}
