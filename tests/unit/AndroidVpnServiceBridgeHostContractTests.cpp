#include "agent/android/AndroidVpnServiceBridge.h"

#include <cstdint>
#include <functional>
#include <iostream>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>

namespace {

namespace android_vpn = devour::agent::android_vpn;

void expect(const bool condition, const std::string& message)
{
    if (!condition) {
        throw std::runtime_error(message);
    }
}

void nonAndroidBridgeAlwaysFailsClosed()
{
    android_vpn::AndroidVpnServiceBridge bridge;
    auto preparedHandoff = devour::profile::SecretBytes(
        std::vector<std::uint8_t>(138U, 0x31U));
    auto preparedToken = devour::profile::SecretBytes(
        std::vector<std::uint8_t>(16U, 0x42U));
    const std::vector<android_vpn::protocol::Snapshot> results{
        bridge.query(),
        bridge.requestConsent(),
        bridge.requestPreparedStart(
            std::move(preparedHandoff), std::move(preparedToken)),
        bridge.requestStart(),
        bridge.requestStop(),
    };
    for (const auto& result : results) {
        expect(
            result.status ==
                    android_vpn::protocol::Status::ServiceUnavailable &&
                result.state ==
                    android_vpn::protocol::State::Unavailable &&
                !result.consentPrepared &&
                !result.foregroundService && !result.tunOwned &&
                !result.packetEngineRunning &&
                android_vpn::protocol::isValidSnapshot(result),
            "non-Android service bridge exposed a runtime state");
    }
}

} // namespace

int main()
{
    const std::vector<
        std::pair<std::string, std::function<void()>>>
        tests{{"host JNI fail closed", nonAndroidBridgeAlwaysFailsClosed}};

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
