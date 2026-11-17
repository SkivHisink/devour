#include "app/BackgroundMemoryGuard.h"
#include <QCoreApplication>
#include <cstdlib>
#include <iostream>
#include <optional>

int main(int argc, char** argv)
{
    QCoreApplication application(argc, argv);
    using Guard = devour::app::BackgroundMemoryGuard;
    unsigned stops = 0U;
    unsigned probes = 0U;
    std::optional<std::uint64_t> bytes;
    Guard guard([&] { ++stops; }, nullptr, [&] { ++probes; return bytes; }, 100U, false);
    guard.sampleNow(); // A failed query must not trip or disable future sampling.
    bytes = 100U;
    guard.sampleNow();
    if (guard.tripped() || stops != 0U) return EXIT_FAILURE;
    bytes = 101U;
    guard.sampleNow();
    if (!guard.tripped() || stops != 1U) return EXIT_FAILURE;
    bytes = 200U;
    guard.sampleNow();
    if (stops != 1U || probes != 3U) return EXIT_FAILURE;
    unsigned inactiveProbes = 0U;
    unsigned inactiveStops = 0U;
    std::optional<std::uint64_t> inactiveBytes;
    Guard inactive([&] { ++inactiveStops; }, nullptr,
        [&] { ++inactiveProbes; return inactiveBytes; }, 100U);
    if (inactiveProbes != 1U) return EXIT_FAILURE;
    inactive.setApplicationActive(false);
    inactiveBytes = 101U;
    inactive.sampleNow();
    if (inactiveProbes != 1U || inactiveStops != 0U || inactive.tripped()) return EXIT_FAILURE;
    inactive.setApplicationActive(true);
    if (inactiveProbes != 2U || inactiveStops != 1U || !inactive.tripped()) return EXIT_FAILURE;
    unsigned manualProbes = 0U;
    Guard manual([] {}, nullptr,
        [&]() -> std::optional<std::uint64_t> { ++manualProbes; return 0U; }, 100U, false);
    manual.setApplicationActive(false);
    manual.setApplicationActive(true);
    if (manualProbes != 0U) return EXIT_FAILURE;
#ifdef _WIN32
    const auto actual = Guard::privateBytes();
    if (!actual || *actual == 0U) return EXIT_FAILURE;
#endif
    std::cout << "PASS failed query, threshold, one-shot stop, native private-byte query\n";
    return EXIT_SUCCESS;
}
