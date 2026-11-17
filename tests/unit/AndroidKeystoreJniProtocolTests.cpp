#include "client/android/AndroidKeystoreJniProtocol.h"

#include <cstdint>
#include <functional>
#include <iostream>
#include <span>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>

namespace {

namespace protocol =
    devour::client::android_secure::jni_protocol;

void expect(const bool condition, const std::string& message)
{
    if (!condition) {
        throw std::runtime_error(message);
    }
}

void successRoundTripPreservesPayload()
{
    const std::vector<std::uint8_t> payload{0U, 1U, 0xfeU, 0xffU};
    const auto encoded = protocol::encodeResult(
        protocol::Status::None, payload);
    const auto decoded = protocol::decodeResult(encoded, payload.size());
    expect(
        decoded && decoded->status == protocol::Status::None &&
            decoded->payload == payload,
        "successful JNI response did not round-trip exactly");
}

void errorStatusesRequireEmptyPayload()
{
    const auto encoded = protocol::encodeResult(
        protocol::Status::Conflict,
        std::span<const std::uint8_t>{});
    const auto decoded = protocol::decodeResult(encoded, 0U);
    expect(
        decoded && decoded->status == protocol::Status::Conflict &&
            decoded->payload.empty() &&
            protocol::encodeResult(
                protocol::Status::AccessDenied,
                std::vector<std::uint8_t>{1U}).empty(),
        "JNI error response accepted an ambiguous payload");
}

void malformedResponsesFailClosed()
{
    auto valid = protocol::encodeResult(
        protocol::Status::None,
        std::vector<std::uint8_t>{1U, 2U});
    auto badMagic = valid;
    badMagic.front() ^= 0xffU;
    auto unknownStatus = valid;
    unknownStatus[8] = 0xffU;
    auto trailing = valid;
    trailing.push_back(0U);
    auto truncated = valid;
    truncated.pop_back();

    expect(
        !protocol::decodeResult(
            std::span<const std::uint8_t>{}, 2U) &&
            !protocol::decodeResult(badMagic, 2U) &&
            !protocol::decodeResult(unknownStatus, 2U) &&
            !protocol::decodeResult(trailing, 2U) &&
            !protocol::decodeResult(truncated, 2U) &&
            !protocol::decodeResult(valid, 1U),
        "malformed or oversized JNI response was accepted");
}

} // namespace

int main()
{
    const std::vector<
        std::pair<std::string, std::function<void()>>>
        tests{
            {"success round trip", successRoundTripPreservesPayload},
            {"error payload contract", errorStatusesRequireEmptyPayload},
            {"malformed responses", malformedResponsesFailClosed},
        };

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
