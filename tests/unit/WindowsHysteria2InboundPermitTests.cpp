#include "agent/windows/WindowsHysteria2InboundPermit.h"

#ifdef _WIN32

#include <algorithm>
#include <array>
#include <cstdlib>
#include <iostream>
#include <limits>
#include <string_view>

namespace {

void expect(const bool condition, const std::string_view message)
{
    if (!condition) {
        std::cerr << "FAIL: " << message << '\n';
        std::exit(EXIT_FAILURE);
    }
}

void filtersPermitOnlyExactAppTcpOnTheExactTunInBothFamilies()
{
    using namespace devour::agent;
    std::array<std::uint8_t, 8U> appId{1U, 2U, 3U, 4U, 5U, 6U, 0U, 0U};
    const auto expectedApp = appId;
    constexpr std::uint64_t luid = 0x0006000001000012ULL;
    GUID primarySublayer{};
    GUID reserveSublayer{};
    for (const auto slot : {WindowsUserspaceSlot::Primary, WindowsUserspaceSlot::Reserve}) {
        for (const auto family : {WindowsHysteria2InboundFamily::Ipv4, WindowsHysteria2InboundFamily::Ipv6}) {
            appId = expectedApp;
            const auto owned = WindowsHysteria2InboundFilter::create(slot, family, luid, appId);
            expect(owned != nullptr, "valid inbound permit shape was refused");
            appId.fill(0xffU);
            const auto& filter = owned->get();
            const auto& layer = family == WindowsHysteria2InboundFamily::Ipv4
                ? FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4 : FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6;
            expect(IsEqualGUID(filter.layerKey, layer) && filter.action.type == FWP_ACTION_PERMIT &&
                filter.flags == FWPM_FILTER_FLAG_CLEAR_ACTION_RIGHT && filter.providerKey == nullptr &&
                filter.numFilterConditions == 3U && filter.filterCondition != nullptr,
                "inbound permit changed layer/action, persisted, or broadened its exact condition count");
            expect(filter.displayData.name != nullptr &&
                std::wstring_view(filter.displayData.name).starts_with(L"Devour Hysteria2 TUN inbound TCP"),
                "inbound permit has no fixed product ownership name");
            const auto& app = filter.filterCondition[0U];
            const auto& protocol = filter.filterCondition[1U];
            const auto& local = filter.filterCondition[2U];
            expect(IsEqualGUID(app.fieldKey, FWPM_CONDITION_ALE_APP_ID) && app.matchType == FWP_MATCH_EQUAL &&
                app.conditionValue.type == FWP_BYTE_BLOB_TYPE && app.conditionValue.byteBlob &&
                app.conditionValue.byteBlob->size == expectedApp.size() &&
                std::equal(expectedApp.begin(), expectedApp.end(), app.conditionValue.byteBlob->data),
                "app-ID was broadened or retained a borrowed caller buffer");
            expect(IsEqualGUID(protocol.fieldKey, FWPM_CONDITION_IP_PROTOCOL) &&
                protocol.matchType == FWP_MATCH_EQUAL && protocol.conditionValue.type == FWP_UINT8 &&
                protocol.conditionValue.uint8 == IPPROTO_TCP,
                "inbound permit admitted a non-TCP protocol");
            expect(IsEqualGUID(local.fieldKey, FWPM_CONDITION_IP_LOCAL_INTERFACE) &&
                local.matchType == FWP_MATCH_EQUAL && local.conditionValue.type == FWP_UINT64 &&
                local.conditionValue.uint64 && *local.conditionValue.uint64 == luid,
                "inbound permit lost or truncated the exact TUN LUID");
            if (slot == WindowsUserspaceSlot::Primary) primarySublayer = filter.subLayerKey;
            else reserveSublayer = filter.subLayerKey;
        }
    }
    expect(!IsEqualGUID(primarySublayer, reserveSublayer),
        "primary and reserve permits shared a dynamic sublayer lifetime");
}

void invalidIdentityCannotProduceAnInstallableFilter()
{
    using namespace devour::agent;
    constexpr std::array<std::uint8_t, 4U> appId{1U, 2U, 0U, 0U};
    for (const auto luid : {std::uint64_t{0U}, (std::numeric_limits<std::uint64_t>::max)()}) {
        expect(!WindowsHysteria2InboundFilter::create(WindowsUserspaceSlot::Primary,
            WindowsHysteria2InboundFamily::Ipv4, luid, appId), "invalid/synthetic LUID produced a permit");
    }
    expect(!WindowsHysteria2InboundFilter::create(static_cast<WindowsUserspaceSlot>(2U),
        WindowsHysteria2InboundFamily::Ipv4, 7U, appId), "unknown slot produced a permit");
    expect(!WindowsHysteria2InboundFilter::create(WindowsUserspaceSlot::Primary,
        static_cast<WindowsHysteria2InboundFamily>(17U), 7U, appId), "unknown family produced a permit");
    expect(!WindowsHysteria2InboundFilter::create(WindowsUserspaceSlot::Primary,
        WindowsHysteria2InboundFamily::Ipv4, 7U, {}), "missing app-ID produced a permit");
    const std::array<std::uint8_t, 3U> malformed{1U, 2U, 3U};
    expect(!WindowsHysteria2InboundFilter::create(WindowsUserspaceSlot::Primary,
        WindowsHysteria2InboundFamily::Ipv4, 7U, malformed), "malformed UTF-16 app-ID produced a permit");
    const std::array<std::uint8_t, 4098U> oversized{};
    expect(!WindowsHysteria2InboundFilter::create(WindowsUserspaceSlot::Primary,
        WindowsHysteria2InboundFamily::Ipv4, 7U, oversized), "oversized app-ID produced a permit");

    // This fails at pure admission, before path/adapter observations or WFP.
    WindowsHysteria2InboundPermitFailure failure;
    expect(!WindowsHysteria2InboundPermit::create({}, {}, WindowsUserspaceSlot::Primary, 0U, failure) &&
        failure.stage == 1U && failure.nativeError == ERROR_INVALID_PARAMETER,
        "invalid permit request reached native mutation admission");
}

} // namespace

int main()
{
    // Pure shape/admission tests only: no WFP session or native filter changes.
    filtersPermitOnlyExactAppTcpOnTheExactTunInBothFamilies();
    invalidIdentityCannotProduceAnInstallableFilter();
    std::cout << "PASS: exact dynamic Hysteria2 inbound permit shape\n";
    return EXIT_SUCCESS;
}

#endif
