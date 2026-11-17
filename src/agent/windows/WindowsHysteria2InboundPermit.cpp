#include "agent/windows/WindowsHysteria2InboundPermit.h"

#ifdef _WIN32

#include "agent/windows/WindowsProcessIdentity.h"
#include "agent/windows/WindowsUserspaceAdapterCleanup.h"

#include <shlobj.h>
#include <knownfolders.h>

#include <limits>
#include <utility>

namespace devour::agent {
namespace {

constexpr GUID PrimarySublayer{
    0xe518c1b9, 0xa95e, 0x48f1, {0x8a, 0xc8, 0x29, 0x5a, 0xb1, 0xd9, 0x6d, 0x12}};
constexpr GUID ReserveSublayer{
    0xe518c1b9, 0xa95e, 0x48f1, {0x8a, 0xc8, 0x29, 0x5a, 0xb1, 0xd9, 0x6d, 0x13}};

[[nodiscard]] bool validSlot(const WindowsUserspaceSlot slot) noexcept
{
    return slot == WindowsUserspaceSlot::Primary || slot == WindowsUserspaceSlot::Reserve;
}

[[nodiscard]] bool validLuid(const std::uint64_t luid) noexcept
{
    return luid != 0U && luid != (std::numeric_limits<std::uint64_t>::max)();
}

[[nodiscard]] GUID sublayerKey(const WindowsUserspaceSlot slot) noexcept
{
    return slot == WindowsUserspaceSlot::Primary ? PrimarySublayer : ReserveSublayer;
}

[[nodiscard]] bool exactInstalledPath(const std::filesystem::path& executable)
{
    PWSTR raw = nullptr;
    const auto result = SHGetKnownFolderPath(FOLDERID_ProgramData, KF_FLAG_DEFAULT, nullptr, &raw);
    struct FolderOwner { PWSTR value; ~FolderOwner() { CoTaskMemFree(value); } } owner{raw};
    if (FAILED(result) || !raw) return false;
    const auto expected = std::filesystem::path(raw) /
        L"DevourAgent\\engines\\hysteria2\\hysteria.exe";
    const auto& left = executable.native();
    const auto& right = expected.native();
    return !left.empty() && left.size() == right.size() && left.size() <= 32767U &&
        executable.is_absolute() && executable == executable.lexically_normal() &&
        left.find(L'\0') == std::wstring::npos &&
        CompareStringOrdinal(left.data(), static_cast<int>(left.size()),
            right.data(), static_cast<int>(right.size()), TRUE) == CSTR_EQUAL;
}

struct AppIdOwner {
    FWP_BYTE_BLOB* value{nullptr};
    ~AppIdOwner() { if (value) FwpmFreeMemory0(reinterpret_cast<void**>(&value)); }
};

} // namespace

std::unique_ptr<WindowsHysteria2InboundFilter> WindowsHysteria2InboundFilter::create(
    const WindowsUserspaceSlot slot, const WindowsHysteria2InboundFamily family,
    const std::uint64_t interfaceLuid, const std::span<const std::uint8_t> applicationId) noexcept
{
    if (!validSlot(slot) || !validLuid(interfaceLuid) || applicationId.size() < sizeof(wchar_t) ||
        applicationId.size() > 4096U || applicationId.size() % sizeof(wchar_t) != 0U ||
        (family != WindowsHysteria2InboundFamily::Ipv4 && family != WindowsHysteria2InboundFamily::Ipv6)) return {};
    try {
        auto owned = std::unique_ptr<WindowsHysteria2InboundFilter>(new WindowsHysteria2InboundFilter);
        owned->applicationBytes_.assign(applicationId.begin(), applicationId.end());
        owned->applicationId_.size = static_cast<UINT32>(owned->applicationBytes_.size());
        owned->applicationId_.data = owned->applicationBytes_.data();
        owned->interfaceLuid_ = interfaceLuid;
        auto& filter = owned->filter_;
        filter.displayData.name = const_cast<wchar_t*>(family == WindowsHysteria2InboundFamily::Ipv4
            ? L"Devour Hysteria2 TUN inbound TCP IPv4" : L"Devour Hysteria2 TUN inbound TCP IPv6");
        filter.displayData.description = const_cast<wchar_t*>(L"Dynamic exact-engine TCP receive permit on the owned TUN only");
        // A soft permit can lose to the host firewall's default inbound block.
        // This hard permit affects only the three exact conditions below.
        filter.flags = FWPM_FILTER_FLAG_CLEAR_ACTION_RIGHT;
        filter.layerKey = family == WindowsHysteria2InboundFamily::Ipv4
            ? FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4 : FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6;
        filter.subLayerKey = sublayerKey(slot);
        filter.weight.type = FWP_UINT8;
        filter.weight.uint8 = 15U;
        filter.action.type = FWP_ACTION_PERMIT;
        auto& app = owned->conditions_[0U];
        app.fieldKey = FWPM_CONDITION_ALE_APP_ID;
        app.matchType = FWP_MATCH_EQUAL;
        app.conditionValue.type = FWP_BYTE_BLOB_TYPE;
        app.conditionValue.byteBlob = &owned->applicationId_;
        auto& protocol = owned->conditions_[1U];
        protocol.fieldKey = FWPM_CONDITION_IP_PROTOCOL;
        protocol.matchType = FWP_MATCH_EQUAL;
        protocol.conditionValue.type = FWP_UINT8;
        protocol.conditionValue.uint8 = IPPROTO_TCP;
        auto& local = owned->conditions_[2U];
        local.fieldKey = FWPM_CONDITION_IP_LOCAL_INTERFACE;
        local.matchType = FWP_MATCH_EQUAL;
        local.conditionValue.type = FWP_UINT64;
        local.conditionValue.uint64 = &owned->interfaceLuid_;
        filter.numFilterConditions = static_cast<UINT32>(owned->conditions_.size());
        filter.filterCondition = owned->conditions_.data();
        return owned;
    } catch (...) { return {}; }
}

struct WindowsHysteria2InboundPermit::State {
    HANDLE engine{nullptr};
    HANDLE executable{INVALID_HANDLE_VALUE};
    ~State()
    {
        if (engine) static_cast<void>(FwpmEngineClose0(engine));
        if (executable != INVALID_HANDLE_VALUE) CloseHandle(executable);
    }
};

WindowsHysteria2InboundPermit::WindowsHysteria2InboundPermit(std::unique_ptr<State> state) noexcept
    : state_(std::move(state)) {}
WindowsHysteria2InboundPermit::~WindowsHysteria2InboundPermit() = default;

std::unique_ptr<WindowsHysteria2InboundPermit> WindowsHysteria2InboundPermit::create(
    const std::filesystem::path& executable, const std::string_view expectedSha256,
    const WindowsUserspaceSlot slot, const std::uint64_t interfaceLuid,
    WindowsHysteria2InboundPermitFailure& failure) noexcept
{
    failure = {};
    const auto fail = [&](const std::uint32_t stage, const DWORD error) {
        failure = {.stage = stage, .nativeError = error};
        return std::unique_ptr<WindowsHysteria2InboundPermit>{};
    };
    if (!validSlot(slot) || !validLuid(interfaceLuid) || executable.empty() ||
        !isCanonicalSha256(expectedSha256)) return fail(1U, ERROR_INVALID_PARAMETER);
    try {
        const auto& identity = windowsUserspaceSlotIdentity(ProtocolEngineKind::Hysteria2, slot);
        if (!windowsUserspaceAdapterLiveReady(identity, interfaceLuid)) return fail(2U, ERROR_INVALID_STATE);
        if (!exactInstalledPath(executable)) return fail(3U, ERROR_ACCESS_DENIED);
        for (auto parent = executable; !parent.empty(); parent = parent.parent_path()) {
            const auto attributes = GetFileAttributesW(parent.c_str());
            if (attributes == INVALID_FILE_ATTRIBUTES) return fail(3U, GetLastError());
            if (attributes & FILE_ATTRIBUTE_REPARSE_POINT) return fail(3U, ERROR_ACCESS_DENIED);
            if (parent == parent.root_path()) break;
        }
        auto state = std::make_unique<State>();
        state->executable = CreateFileW(executable.c_str(), GENERIC_READ, FILE_SHARE_READ,
            nullptr, OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
        if (state->executable == INVALID_HANDLE_VALUE) return fail(4U, GetLastError());
        const auto digest = fileSha256(executable);
        if (!digest || !sha256Equals(*digest, expectedSha256)) return fail(5U, ERROR_INVALID_IMAGE_HASH);
        AppIdOwner appId;
        DWORD result = FwpmGetAppIdFromFileName0(executable.c_str(), &appId.value);
        if (result != ERROR_SUCCESS || !appId.value || !appId.value->data ||
            appId.value->size == 0U || appId.value->size > 4096U) return fail(6U,
                result != ERROR_SUCCESS ? result : ERROR_INVALID_DATA);
        const std::span<const std::uint8_t> bytes(appId.value->data, appId.value->size);
        auto ipv4 = WindowsHysteria2InboundFilter::create(slot, WindowsHysteria2InboundFamily::Ipv4, interfaceLuid, bytes);
        auto ipv6 = WindowsHysteria2InboundFilter::create(slot, WindowsHysteria2InboundFamily::Ipv6, interfaceLuid, bytes);
        if (!ipv4 || !ipv6) return fail(6U, ERROR_INVALID_DATA);
        FWPM_SESSION0 session{};
        session.flags = FWPM_SESSION_FLAG_DYNAMIC;
        session.txnWaitTimeoutInMSec = 1000U;
        session.displayData.name = const_cast<wchar_t*>(L"Devour Hysteria2 owned TUN inbound permit");
        result = FwpmEngineOpen0(nullptr, RPC_C_AUTHN_DEFAULT, nullptr, &session, &state->engine);
        if (result != ERROR_SUCCESS) return fail(7U, result);
        result = FwpmTransactionBegin0(state->engine, 0U);
        if (result != ERROR_SUCCESS) return fail(8U, result);
        FWPM_SUBLAYER0 sublayer{};
        sublayer.subLayerKey = sublayerKey(slot);
        sublayer.displayData.name = const_cast<wchar_t*>(slot == WindowsUserspaceSlot::Primary
            ? L"Devour Hysteria2 primary dynamic inbound TCP" : L"Devour Hysteria2 reserve dynamic inbound TCP");
        sublayer.weight = 0xffffU;
        result = FwpmSubLayerAdd0(state->engine, &sublayer, nullptr);
        std::uint32_t stage = 9U;
        if (result == ERROR_SUCCESS) {
            stage = 10U;
            result = FwpmFilterAdd0(state->engine, &ipv4->get(), nullptr, nullptr);
        }
        if (result == ERROR_SUCCESS) {
            stage = 11U;
            result = FwpmFilterAdd0(state->engine, &ipv6->get(), nullptr, nullptr);
        }
        if (result == ERROR_SUCCESS) {
            stage = 12U;
            result = FwpmTransactionCommit0(state->engine);
        }
        if (result != ERROR_SUCCESS) {
            static_cast<void>(FwpmTransactionAbort0(state->engine));
            return fail(stage, result);
        }
        return std::unique_ptr<WindowsHysteria2InboundPermit>(new WindowsHysteria2InboundPermit(std::move(state)));
    } catch (...) { return fail(13U, ERROR_UNHANDLED_EXCEPTION); }
}

} // namespace devour::agent

#endif
