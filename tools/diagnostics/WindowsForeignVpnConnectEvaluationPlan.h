#pragma once

#include <array>
#include <span>
#include <string_view>

namespace devour::agent {

// Measured quiet production coordinator + WFP wrapper order through Connect
// and the first explicit Online observation. The production regression checks
// every site and payload-presence bit against this same read-only probe plan.
// Native callbacks can repeat canonical observations asynchronously; those use
// the same configuration helper and are replayed as supplementary rechecks.
struct WindowsForeignVpnConnectEvaluation {
    std::string_view site;
    std::wstring_view label;
    bool payloadPresent;
};

inline constexpr std::array<WindowsForeignVpnConnectEvaluation, 10U> WindowsForeignVpnNoBlockingEvaluations{{
    {"reconcile", L"native-reconcile-1", false}, {"readback", L"native-readback-1", false},
    {"reconcile", L"native-reconcile-2", false}, {"readback", L"native-readback-2", false},
    {"reconcile", L"native-reconcile-3", true}, {"reconcile", L"native-reconcile-4", true},
    {"readback", L"native-readback-3", true}, {"readback", L"native-readback-4", true},
    {"readback", L"native-readback-5", true}, {"readback", L"native-readback-6", true},
}};

inline constexpr std::array<WindowsForeignVpnConnectEvaluation, 14U> WindowsForeignVpnBlockingEvaluations{{
    {"reconcile", L"native-reconcile-1", false}, {"readback", L"native-readback-1", false},
    {"reconcile", L"native-reconcile-2", false}, {"readback", L"native-readback-2", false},
    {"reconcile", L"native-reconcile-3", false}, {"readback", L"native-readback-3", false},
    {"reconcile", L"native-reconcile-4", false}, {"readback", L"native-readback-4", false},
    {"reconcile", L"native-reconcile-5", true}, {"reconcile", L"native-reconcile-6", true},
    {"readback", L"native-readback-5", true}, {"readback", L"native-readback-6", true},
    {"readback", L"native-readback-7", true}, {"readback", L"native-readback-8", true},
}};

[[nodiscard]] inline std::span<const WindowsForeignVpnConnectEvaluation> windowsForeignVpnConnectEvaluationPlan(
    const bool blockingProtection) noexcept {
    return blockingProtection ? std::span<const WindowsForeignVpnConnectEvaluation>(WindowsForeignVpnBlockingEvaluations)
        : std::span<const WindowsForeignVpnConnectEvaluation>(WindowsForeignVpnNoBlockingEvaluations);
}

} // namespace devour::agent
