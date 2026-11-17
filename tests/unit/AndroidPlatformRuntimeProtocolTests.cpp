#include "failover/android/AndroidPlatformRuntimeProtocol.h"

#include <array>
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
    devour::failover::android_runtime::protocol;

void expect(const bool condition, const std::string& message)
{
    if (!condition) {
        throw std::runtime_error(message);
    }
}

[[nodiscard]] std::array<std::uint8_t, protocol::DigestSize>
sampleDigest()
{
    std::array<std::uint8_t, protocol::DigestSize> digest{};
    for (std::size_t index = 0U; index < digest.size(); ++index) {
        digest[index] = static_cast<std::uint8_t>(index + 1U);
    }
    return digest;
}

void operationBoundResponsesRoundTrip()
{
    using enum protocol::Operation;
    using enum protocol::Status;
    const std::vector<protocol::Response> responses{
        {.operation = LeaseAcquire,
         .status = Success,
         .token = 11U},
        {.operation = LeaseAcquire,
         .status = Contended},
        {.operation = LeaseStatus,
         .status = Success,
         .token = 11U},
        {.operation = LeaseRelease,
         .status = Success},
        {.operation = NetworkScope,
         .status = Success,
         .token = 22U,
         .generation = 3U,
         .digest = sampleDigest()},
        {.operation = NetworkScope,
         .status = Unavailable,
         .token = 22U,
         .generation = 3U},
        {.operation = MonitorStart,
         .status = Success,
         .token = 22U,
         .generation = 1U},
        {.operation = MonitorPoll,
         .status = Success,
         .flags = protocol::NetworkChangedFlag,
         .token = 22U,
         .generation = 2U},
        {.operation = MonitorStop,
         .status = Success},
        {.operation = SessionTime,
         .status = Success,
         .monotonicMilliseconds = 987'654U,
         .digest = sampleDigest()},
    };

    for (const auto& response : responses) {
        const auto encoded = protocol::encodeResponse(response);
        const auto decoded = protocol::decodeResponse(
            encoded, response.operation);
        expect(
            encoded.size() == protocol::ResponseSize && decoded &&
                decoded->operation == response.operation &&
                decoded->status == response.status &&
                decoded->flags == response.flags &&
                decoded->token == response.token &&
                decoded->generation == response.generation &&
                decoded->monotonicMilliseconds ==
                    response.monotonicMilliseconds &&
                decoded->digest == response.digest,
            "valid RBRT0001 response did not round-trip exactly");
    }
}

void failuresAreExactAndOperationBound()
{
    using enum protocol::Operation;
    const std::array operations{
        LeaseAcquire,
        LeaseStatus,
        LeaseRelease,
        NetworkScope,
        MonitorStart,
        MonitorPoll,
        MonitorStop,
        SessionTime,
    };
    for (const auto operation : operations) {
        const auto encoded = protocol::encodeResponse(
            protocol::failureResponse(operation));
        expect(
            protocol::decodeResponse(encoded, operation).has_value(),
            "operation failure was not decodable");
        const auto other = operation == LeaseAcquire
            ? SessionTime
            : LeaseAcquire;
        expect(
            !protocol::decodeResponse(encoded, other),
            "response was accepted for the wrong operation");
    }
}

void impossibleFieldCombinationsAreRejected()
{
    using enum protocol::Operation;
    using enum protocol::Status;
    expect(
        protocol::encodeResponse({
            .operation = LeaseAcquire,
            .status = Success,
        }).empty() &&
            protocol::encodeResponse({
                .operation = LeaseRelease,
                .status = Success,
                .token = 1U,
            }).empty() &&
            protocol::encodeResponse({
                .operation = NetworkScope,
                .status = Success,
                .token = 1U,
            }).empty() &&
            protocol::encodeResponse({
                .operation = MonitorPoll,
                .status = Unavailable,
            }).empty() &&
            protocol::encodeResponse({
                .operation = SessionTime,
                .status = Success,
                .token = 1U,
                .digest = sampleDigest(),
            }).empty(),
        "semantically impossible RBRT0001 response was encoded");
}

void malformedResponsesFailClosed()
{
    auto valid = protocol::encodeResponse({
        .operation = protocol::Operation::MonitorPoll,
        .status = protocol::Status::Success,
        .flags = protocol::NetworkChangedFlag,
        .token = 42U,
        .generation = 9U,
    });
    auto badMagic = valid;
    badMagic[0] ^= 0xffU;
    auto unknownOperation = valid;
    unknownOperation[8] = 0xffU;
    auto unknownStatus = valid;
    unknownStatus[9] = 0xffU;
    auto reservedFlags = valid;
    reservedFlags[10] |= 0x80U;
    auto truncated = valid;
    truncated.pop_back();
    auto trailing = valid;
    trailing.push_back(0U);
    auto impossible = valid;
    impossible[9] = static_cast<std::uint8_t>(
        protocol::Status::Failure);

    expect(
        !protocol::decodeResponse(
            std::span<const std::uint8_t>{},
            protocol::Operation::MonitorPoll) &&
            !protocol::decodeResponse(
                badMagic, protocol::Operation::MonitorPoll) &&
            !protocol::decodeResponse(
                unknownOperation,
                protocol::Operation::MonitorPoll) &&
            !protocol::decodeResponse(
                unknownStatus,
                protocol::Operation::MonitorPoll) &&
            !protocol::decodeResponse(
                reservedFlags,
                protocol::Operation::MonitorPoll) &&
            !protocol::decodeResponse(
                truncated, protocol::Operation::MonitorPoll) &&
            !protocol::decodeResponse(
                trailing, protocol::Operation::MonitorPoll) &&
            !protocol::decodeResponse(
                impossible, protocol::Operation::MonitorPoll),
        "malformed RBRT0001 response was accepted");
}

} // namespace

int main()
{
    const std::vector<
        std::pair<std::string, std::function<void()>>>
        tests{
            {"operation-bound round trips", operationBoundResponsesRoundTrip},
            {"exact failures", failuresAreExactAndOperationBound},
            {"impossible field combinations", impossibleFieldCombinationsAreRejected},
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
