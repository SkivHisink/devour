#include "agent/windows/WindowsWireGuardNtAdapter.h"
#include "diagnostics/DiagnosticLog.h"
#include "diagnostics/DiagnosticSpan.h"

#ifdef _WIN32

#include "agent/ProtocolConfiguration.h"
#include "agent/windows/WindowsProcessIdentity.h"
#include "agent/windows/WindowsUpdateLaunch.h"
#include "agent/windows/WindowsUserspaceAdapterCleanup.h"
#include "agent/windows/WindowsBoundedNativeOperation.h"
#include "agent/windows/WindowsNamedPipeBudget.h"
#include "agent/windows/WindowsInterfaceTable.h"
#include "agent/windows/WindowsWireGuardNetworkPolicy.h"
#include "agent/windows/WindowsRouteDiagnostics.h"

#define NOMINMAX
#include <winsock2.h>
#include <windows.h>
#include <netioapi.h>
#include <ws2ipdef.h>
#include <setupapi.h>
#include <devguid.h>

#include <openssl/crypto.h>
#include <openssl/evp.h>

#include <algorithm>
#include <array>
#include <atomic>
#include <cstring>
#include <cwctype>
#include <initializer_list>
#include <limits>
#include <new>
#include <ranges>
#include <stdexcept>
#include <string_view>
#include <unordered_map>
#include <utility>

namespace devour::agent {
namespace {

void recordAdapterRouteWithdrawal(const std::uint64_t luid,
    const WindowsWireGuardNetworkPlan* plan, const std::uint64_t operation,
    const bool busy, const bool confirmed) noexcept
{
    const auto record = [&](const std::uint64_t family, const std::uint64_t length) {
        diagnostics::record(diagnostics::Event::RouteWithdrawal, {
            {diagnostics::Field::Operation, operation},
            {diagnostics::Field::RouteReason, static_cast<std::uint64_t>(windowsRouteDiagnosticContext.reason)},
            {diagnostics::Field::InterfaceLuid, luid},
            {diagnostics::Field::Epoch, windowsRouteDiagnosticContext.generation},
            {diagnostics::Field::RoleGeneration, windowsRouteDiagnosticContext.roleGeneration},
            {diagnostics::Field::AddressFamily, family},
            {diagnostics::Field::PrefixLength, length},
            {diagnostics::Field::RouteRequired, plan != nullptr},
            {diagnostics::Field::Busy, busy},
            {diagnostics::Field::Success, confirmed},
        });
    };
    if (!plan) { record(0U, 0U); return; } // unknown recovered/partial plan
    for (const auto& route : plan->routes)
        if (route.prefixLength <= 1U)
            record(route.address.family == WireGuardAddressFamily::Ipv4 ? 4U : 6U, route.prefixLength);
}

// WireGuardNT public API failures, captured immediately before a subsequent
// cleanup call can replace GetLastError. No configuration enters this event.
void recordNativeFailure(const std::uint64_t operation) noexcept
{
    const auto error = GetLastError();
    diagnostics::record(diagnostics::Event::RuntimeFailure, {
        {diagnostics::Field::Operation, operation},
        {diagnostics::Field::Error, error},
        {diagnostics::Field::Protocol, static_cast<std::uint64_t>(ProtocolEngineKind::WireGuard) + 1U},
    });
}

[[nodiscard]] traffic::TrafficCounterEpoch trafficEpochDigest(
    const std::string_view domain,
    const std::initializer_list<std::uint64_t> values) noexcept
{
    traffic::TrafficCounterEpoch epoch{};
    EVP_MD_CTX* context = EVP_MD_CTX_new();
    if (context == nullptr) return epoch;
    const auto cleanup = [&]() noexcept { EVP_MD_CTX_free(context); };
    if (EVP_DigestInit_ex(context, EVP_sha256(), nullptr) != 1 ||
        EVP_DigestUpdate(context, domain.data(), domain.size()) != 1) {
        cleanup();
        return {};
    }
    for (const std::uint64_t value : values) {
        std::array<unsigned char, sizeof(value)> encoded{};
        for (std::size_t index = 0U; index < encoded.size(); ++index) {
            encoded[index] = static_cast<unsigned char>(
                value >> (index * 8U));
        }
        if (EVP_DigestUpdate(
                context, encoded.data(), encoded.size()) != 1) {
            cleanup();
            return {};
        }
    }
    unsigned int size = 0U;
    if (EVP_DigestFinal_ex(context, epoch.data(), &size) != 1 ||
        size != epoch.size()) {
        cleanup();
        return {};
    }
    cleanup();
    return epoch;
}

constexpr std::uint32_t InterfaceHasPrivateKey = 1U << 1U;
constexpr std::uint32_t InterfaceHasListenPort = 1U << 2U;
constexpr std::uint32_t InterfaceReplacePeers = 1U << 3U;
constexpr std::uint32_t PeerHasPublicKey = 1U << 0U;
constexpr std::uint32_t PeerHasPresharedKey = 1U << 1U;
constexpr std::uint32_t PeerHasPersistentKeepalive = 1U << 2U;
constexpr std::uint32_t PeerHasEndpoint = 1U << 3U;
constexpr std::uint32_t PeerReplaceAllowedIps = 1U << 5U;
constexpr std::uint32_t AdapterStateDown = 0U;
constexpr std::uint32_t AdapterStateUp = 1U;
constexpr std::size_t NativeAlignment = 8U;
constexpr std::size_t MaximumNativeConfigurationReadBytes = 1024U * 1024U;
constexpr std::size_t MaximumNativeConfigurationReadAttempts = 4U;
constexpr std::uint64_t WindowsFileTimeTicksPerSecond = 10'000'000U;
constexpr std::uint16_t StandbyPersistentKeepaliveSeconds = 25U;
constexpr std::chrono::seconds StandbyMaximumHandshakeAge{150};

#pragma warning(push)
#pragma warning(disable : 4324)

struct alignas(
    NativeAlignment) NativeAllowedIp {
    union {
        IN_ADDR ipv4;
        IN6_ADDR ipv6;
    } address;
    ADDRESS_FAMILY addressFamily;
    std::uint8_t cidr;
    std::uint32_t flags;
};

struct alignas(
    NativeAlignment) NativePeer {
    std::uint32_t flags;
    std::uint32_t reserved;
    std::uint8_t publicKey[WireGuardKeyBytes];
    std::uint8_t presharedKey[WireGuardKeyBytes];
    std::uint16_t persistentKeepalive;
    SOCKADDR_INET endpoint;
    std::uint64_t txBytes;
    std::uint64_t rxBytes;
    std::uint64_t lastHandshake;
    std::uint32_t allowedIpsCount;
};

struct alignas(
    NativeAlignment) NativeInterface {
    std::uint32_t flags;
    std::uint16_t listenPort;
    std::uint8_t privateKey[WireGuardKeyBytes];
    std::uint8_t publicKey[WireGuardKeyBytes];
    std::uint32_t peersCount;
};

#pragma warning(pop)

static_assert(alignof(NativeAllowedIp) == NativeAlignment);
static_assert(alignof(NativePeer) == NativeAlignment);
static_assert(alignof(NativeInterface) == NativeAlignment);
static_assert(sizeof(ADDRESS_FAMILY) == 2U);
static_assert(sizeof(SOCKADDR_INET) == 28U);
static_assert(alignof(SOCKADDR_INET) == 4U);
static_assert(sizeof(NativeAllowedIp) == 24U);
static_assert(offsetof(NativeAllowedIp, address) == 0U);
static_assert(offsetof(NativeAllowedIp, addressFamily) == 16U);
static_assert(offsetof(NativeAllowedIp, cidr) == 18U);
static_assert(offsetof(NativeAllowedIp, flags) == 20U);
static_assert(sizeof(NativePeer) == 136U);
static_assert(offsetof(NativePeer, flags) == 0U);
static_assert(offsetof(NativePeer, reserved) == 4U);
static_assert(offsetof(NativePeer, publicKey) == 8U);
static_assert(offsetof(NativePeer, presharedKey) == 40U);
static_assert(offsetof(NativePeer, persistentKeepalive) == 72U);
static_assert(offsetof(NativePeer, endpoint) == 76U);
static_assert(offsetof(NativePeer, txBytes) == 104U);
static_assert(offsetof(NativePeer, rxBytes) == 112U);
static_assert(offsetof(NativePeer, lastHandshake) == 120U);
static_assert(offsetof(NativePeer, allowedIpsCount) == 128U);
static_assert(sizeof(NativeInterface) == 80U);
static_assert(offsetof(NativeInterface, flags) == 0U);
static_assert(offsetof(NativeInterface, listenPort) == 4U);
static_assert(offsetof(NativeInterface, privateKey) == 6U);
static_assert(offsetof(NativeInterface, publicKey) == 38U);
static_assert(offsetof(NativeInterface, peersCount) == 72U);

[[nodiscard]] bool checkedNativePeerEnd(
    const std::size_t start,
    const std::uint32_t allowedIpsCount,
    const std::size_t size,
    std::size_t& end) noexcept
{
    if (start > size || size - start < sizeof(NativePeer) ||
        allowedIpsCount > (std::numeric_limits<std::size_t>::max)() /
                              sizeof(NativeAllowedIp)) {
        return false;
    }
    const std::size_t allowedBytes =
        static_cast<std::size_t>(allowedIpsCount) * sizeof(NativeAllowedIp);
    const std::size_t peerEnd = start + sizeof(NativePeer);
    if (peerEnd > size || allowedBytes > size - peerEnd) {
        return false;
    }
    end = peerEnd + allowedBytes;
    return true;
}

[[nodiscard]] std::uint64_t currentWindowsFileTime() noexcept
{
    FILETIME value{};
    GetSystemTimeAsFileTime(&value);
    return (static_cast<std::uint64_t>(value.dwHighDateTime) << 32U) |
           static_cast<std::uint64_t>(value.dwLowDateTime);
}

[[nodiscard]] bool equalInsensitive(
    const std::wstring_view first, const std::wstring_view second) noexcept
{
    if (first.size() != second.size()) {
        return false;
    }
    return std::ranges::equal(
        first, second, [](const wchar_t left, const wchar_t right) {
            return towlower(left) == towlower(right);
        });
}

[[nodiscard]] bool noReparsePoint(
    const std::filesystem::path& path) noexcept
{
    const DWORD attributes = GetFileAttributesW(path.c_str());
    return attributes != INVALID_FILE_ATTRIBUTES &&
           (attributes & FILE_ATTRIBUTE_REPARSE_POINT) == 0U;
}

[[nodiscard]] bool validLibraryPath(
    const std::filesystem::path& path) noexcept
{
    try {
        return path.is_absolute() && path == path.lexically_normal() &&
               equalInsensitive(path.filename().wstring(), L"wireguard.dll") &&
               path.native().size() < 32768U && noReparsePoint(path) &&
               noReparsePoint(path.parent_path());
    } catch (...) {
        return false;
    }
}

[[nodiscard]] bool validAdapterToken(
    const std::wstring_view value) noexcept
{
    if (value.empty() || value.size() > 127U || value.front() == L' ' ||
        value.back() == L' ') {
        return false;
    }
    return std::ranges::all_of(value, [](const wchar_t character) {
        return (character >= L'a' && character <= L'z') ||
               (character >= L'A' && character <= L'Z') ||
               (character >= L'0' && character <= L'9') || character == L' ' ||
               character == L'-';
    });
}

[[nodiscard]] bool nonzeroGuid(
    const std::array<std::uint8_t, WireGuardNtGuidBytes>& guid) noexcept
{
    return std::ranges::any_of(
        guid, [](const std::uint8_t byte) { return byte != 0U; });
}


[[nodiscard]] bool uniqueNonzeroGuids(
    const std::vector<std::array<std::uint8_t, WireGuardNtGuidBytes>>& guids) noexcept
{
    return guids.size() <= MaximumWireGuardTunnelLegs &&
        std::ranges::all_of(guids, nonzeroGuid) &&
        std::ranges::all_of(guids, [&guids](const auto& guid) {
            return std::ranges::count(guids, guid) == 1;
        });
}
[[nodiscard]] std::size_t nativeConfigurationSize(
    const WireGuardConfiguration& configuration) noexcept
{
    const std::size_t allowed = configuration.peer.allowedNetworks.size();
    if (allowed > ((std::numeric_limits<std::size_t>::max)() -
                   sizeof(NativeInterface) - sizeof(NativePeer)) /
                      sizeof(NativeAllowedIp)) {
        return 0U;
    }
    return sizeof(NativeInterface) + sizeof(NativePeer) +
           allowed * sizeof(NativeAllowedIp);
}

void copyAddress(
    const WireGuardIpAddress& source, SOCKADDR_INET& destination) noexcept
{
    if (source.family == WireGuardAddressFamily::Ipv4) {
        destination.si_family = AF_INET;
        std::memcpy(
            &destination.Ipv4.sin_addr, source.bytes.data(), sizeof(IN_ADDR));
        return;
    }
    destination.si_family = AF_INET6;
    std::memcpy(
        &destination.Ipv6.sin6_addr, source.bytes.data(), sizeof(IN6_ADDR));
}

void copyAllowedNetwork(
    const WireGuardIpPrefix& source, NativeAllowedIp& destination) noexcept
{
    if (source.address.family == WireGuardAddressFamily::Ipv4) {
        destination.addressFamily = AF_INET;
        std::memcpy(&destination.address.ipv4,
                    source.address.bytes.data(),
                    sizeof(IN_ADDR));
    } else {
        destination.addressFamily = AF_INET6;
        std::memcpy(&destination.address.ipv6,
                    source.address.bytes.data(),
                    sizeof(IN6_ADDR));
    }
    destination.cidr = source.prefixLength;
}

template <typename Function>
[[nodiscard]] Function resolve(
    const HMODULE module, const char* name) noexcept
{
    return reinterpret_cast<Function>(GetProcAddress(module, name));
}

} // namespace

std::optional<WireGuardNtPeerStatistics> parseWireGuardNtPeerStatistics(
    const std::span<const std::uint8_t> configuration) noexcept
{
    if (configuration.size() < sizeof(NativeInterface) + sizeof(NativePeer)) {
        return std::nullopt;
    }
    NativeInterface nativeInterface{};
    std::memcpy(
        &nativeInterface, configuration.data(), sizeof(nativeInterface));
    if (nativeInterface.peersCount != 1U) {
        return std::nullopt;
    }
    NativePeer peer{};
    std::memcpy(
        &peer, configuration.data() + sizeof(NativeInterface), sizeof(peer));
    std::size_t end = 0U;
    if (!checkedNativePeerEnd(sizeof(NativeInterface),
                              peer.allowedIpsCount,
                              configuration.size(),
                              end) ||
        end != configuration.size()) {
        return std::nullopt;
    }
    return WireGuardNtPeerStatistics{
        .txBytes = peer.txBytes,
        .rxBytes = peer.rxBytes,
        .lastHandshakeWindowsFileTime = peer.lastHandshake,
    };
}

bool isValidWindowsWireGuardNtLibraryConfiguration(
    const WindowsWireGuardNtLibraryConfiguration& configuration) noexcept
{
    if (!validLibraryPath(configuration.dllPath) ||
        !isCanonicalSha256(configuration.expectedSha256)) {
        return false;
    }
    const auto digest = fileSha256(configuration.dllPath);
    return digest.has_value() &&
        sha256Equals(*digest, configuration.expectedSha256);
}

WireGuardNtConfigurationBuffer::WireGuardNtConfigurationBuffer(
    std::byte* data, const std::size_t size) noexcept
    : data_(data), size_(size)
{
}

WireGuardNtConfigurationBuffer::WireGuardNtConfigurationBuffer(
    WireGuardNtConfigurationBuffer&& other) noexcept
    : data_(std::exchange(other.data_, nullptr)),
      size_(std::exchange(other.size_, 0U))
{
}

WireGuardNtConfigurationBuffer& WireGuardNtConfigurationBuffer::operator=(
    WireGuardNtConfigurationBuffer&& other) noexcept
{
    if (this != &other) {
        reset();
        data_ = std::exchange(other.data_, nullptr);
        size_ = std::exchange(other.size_, 0U);
    }
    return *this;
}

WireGuardNtConfigurationBuffer::~WireGuardNtConfigurationBuffer()
{
    reset();
}

std::span<const std::uint8_t> WireGuardNtConfigurationBuffer::bytes()
    const noexcept
{
    return {
        reinterpret_cast<const std::uint8_t*>(data_),
        size_,
    };
}

bool WireGuardNtConfigurationBuffer::empty() const noexcept
{
    return data_ == nullptr || size_ == 0U;
}

void WireGuardNtConfigurationBuffer::reset() noexcept
{
    if (data_ != nullptr) {
        OPENSSL_cleanse(data_, size_);
        ::operator delete(data_, std::align_val_t{NativeAlignment});
    }
    data_ = nullptr;
    size_ = 0U;
}

std::optional<WireGuardNtConfigurationBuffer> packWireGuardNtConfiguration(
    const WireGuardConfiguration& configuration) noexcept
{
    try {
        if (configuration.interfaceConfiguration.privateKey.size() !=
                WireGuardKeyBytes ||
            configuration.peer.allowedNetworks.empty() ||
            configuration.peer.allowedNetworks.size() >
                MaximumWireGuardAllowedNetworks ||
            (configuration.peer.presharedKey.has_value() &&
             configuration.peer.presharedKey->size() != WireGuardKeyBytes) ||
            configuration.peer.endpointHostname.has_value() ||
            configuration.peer.endpoint.port == 0U ||
            !isValidWireGuardEndpointAddress(
                configuration.peer.endpoint.address)) {
            return std::nullopt;
        }
        const std::size_t size = nativeConfigurationSize(configuration);
        if (size == 0U || size > static_cast<std::size_t>(
                                     (std::numeric_limits<DWORD>::max)())) {
            return std::nullopt;
        }

        auto* data = static_cast<std::byte*>(::operator new(
            size, std::align_val_t{NativeAlignment}, std::nothrow));
        if (data == nullptr) {
            return std::nullopt;
        }
        std::memset(data, 0, size);
        WireGuardNtConfigurationBuffer buffer(data, size);

        auto* nativeInterface = new (data) NativeInterface{};
        nativeInterface->flags = InterfaceHasPrivateKey | InterfaceReplacePeers;
        if (configuration.interfaceConfiguration.listenPort != 0U) {
            nativeInterface->flags |= InterfaceHasListenPort;
            nativeInterface->listenPort =
                configuration.interfaceConfiguration.listenPort;
        }
        std::ranges::copy(
            configuration.interfaceConfiguration.privateKey.bytes(),
            nativeInterface->privateKey);
        nativeInterface->peersCount = 1U;

        auto* peer = new (data + sizeof(NativeInterface)) NativePeer{};
        peer->flags = PeerHasPublicKey | PeerHasEndpoint |
                      PeerHasPersistentKeepalive | PeerReplaceAllowedIps;
        std::ranges::copy(configuration.peer.publicKey, peer->publicKey);
        if (configuration.peer.presharedKey.has_value()) {
            peer->flags |= PeerHasPresharedKey;
            std::ranges::copy(configuration.peer.presharedKey->bytes(),
                              peer->presharedKey);
        }
        peer->persistentKeepalive =
            configuration.peer.persistentKeepaliveSeconds;
        copyAddress(configuration.peer.endpoint.address, peer->endpoint);
        if (configuration.peer.endpoint.address.family ==
            WireGuardAddressFamily::Ipv4) {
            peer->endpoint.Ipv4.sin_port =
                htons(configuration.peer.endpoint.port);
        } else {
            peer->endpoint.Ipv6.sin6_port =
                htons(configuration.peer.endpoint.port);
        }
        peer->allowedIpsCount =
            static_cast<DWORD>(configuration.peer.allowedNetworks.size());

        auto* allowed = reinterpret_cast<NativeAllowedIp*>(
            data + sizeof(NativeInterface) + sizeof(NativePeer));
        for (std::size_t index = 0U;
             index < configuration.peer.allowedNetworks.size();
             ++index) {
            new (&allowed[index]) NativeAllowedIp{};
            copyAllowedNetwork(configuration.peer.allowedNetworks[index],
                               allowed[index]);
        }
        return buffer;
    } catch (...) {
        return std::nullopt;
    }
}

struct WindowsWireGuardNtLibrary::Functions {
    HMODULE module{nullptr};
    ~Functions() { if (module) FreeLibrary(module); }
    std::atomic<unsigned> pendingNativeCalls{0U};
    std::atomic<DWORD> lastCreateError{ERROR_SUCCESS};
    mutable std::mutex stateOperationsMutex;
    std::unordered_map<WireGuardNtAdapterHandle,
        std::weak_ptr<detail::WindowsNativeOperationCompletion>> stateOperations;
    [[nodiscard]] std::shared_ptr<detail::WindowsNativeOperationCompletion>
    pendingStateOperation(const WireGuardNtAdapterHandle adapter) const
    {
        const std::lock_guard lock(stateOperationsMutex);
        const auto found = stateOperations.find(adapter);
        return found == stateOperations.end() ? nullptr : found->second.lock();
    }
    struct NativeCall {
        explicit NativeCall(std::shared_ptr<Functions> value) : owner(std::move(value)) {
            owner->pendingNativeCalls.fetch_add(1U);
        }
        ~NativeCall() { finish(); }
        void finish() noexcept {
            // Invoked on the worker before its result is published, or after
            // late cleanup. The caller never destroys an owned native mutex.
            mutation.reset();
            if (std::exchange(registered, false)) owner->pendingNativeCalls.fetch_sub(1U);
        }
        std::shared_ptr<Functions> owner;
        std::unique_ptr<WindowsNetworkAdapterMutationGuard> mutation;
        bool registered{true};
    };
    using CreateAdapter = WireGuardNtAdapterHandle(WINAPI*)(LPCWSTR,
                                                            LPCWSTR,
                                                            const GUID*);
    using OpenAdapter = WireGuardNtAdapterHandle(WINAPI*)(LPCWSTR);
    using CloseAdapter = void(WINAPI*)(WireGuardNtAdapterHandle);
    using GetAdapterLuid = void(WINAPI*)(WireGuardNtAdapterHandle, NET_LUID*);
    using SetConfiguration = BOOL(WINAPI*)(WireGuardNtAdapterHandle,
                                           const NativeInterface*,
                                           DWORD);
    using SetAdapterState = BOOL(WINAPI*)(WireGuardNtAdapterHandle,
                                          std::uint32_t);
    using GetAdapterState = BOOL(WINAPI*)(WireGuardNtAdapterHandle,
                                          std::uint32_t*);
    using GetConfiguration = BOOL(WINAPI*)(WireGuardNtAdapterHandle,
                                           NativeInterface*,
                                           DWORD*);
    using GetRunningDriverVersion = DWORD(WINAPI*)();

    CreateAdapter createAdapter{nullptr};
    OpenAdapter openAdapter{nullptr};
    CloseAdapter closeAdapter{nullptr};
    GetAdapterLuid getAdapterLuid{nullptr};
    SetConfiguration setConfiguration{nullptr};
    SetAdapterState setAdapterState{nullptr};
    GetAdapterState getAdapterState{nullptr};
    GetConfiguration getConfiguration{nullptr};
    GetRunningDriverVersion getRunningDriverVersion{nullptr};
};

WindowsWireGuardNtLibrary::WindowsWireGuardNtLibrary(
    WindowsWireGuardNtLibraryConfiguration configuration)
{
    if (!isValidWindowsWireGuardNtLibraryConfiguration(configuration)) {
        throw std::invalid_argument(
            "invalid WireGuardNT library configuration");
    }
    const auto trustedPath = holdWindowsProtectedPath(configuration.dllPath, false);
    const auto image = trustedPath ? holdWindowsVerifiedImage(configuration.dllPath,
        configuration.expectedSha256) : nullptr;
    if (!image) throw std::invalid_argument("untrusted WireGuardNT library image");
    const HMODULE module = LoadLibraryExW(configuration.dllPath.c_str(),
                                          nullptr,
                                          LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR |
                                              LOAD_LIBRARY_SEARCH_SYSTEM32);
    if (module == nullptr) {
        throw std::runtime_error("unable to load WireGuardNT library");
    }
    auto functions = std::make_shared<Functions>();
    functions->module = module;
    functions->createAdapter =
        resolve<Functions::CreateAdapter>(module, "WireGuardCreateAdapter");
    functions->openAdapter =
        resolve<Functions::OpenAdapter>(module, "WireGuardOpenAdapter");
    functions->closeAdapter =
        resolve<Functions::CloseAdapter>(module, "WireGuardCloseAdapter");
    functions->getAdapterLuid =
        resolve<Functions::GetAdapterLuid>(module, "WireGuardGetAdapterLUID");
    functions->setConfiguration = resolve<Functions::SetConfiguration>(
        module, "WireGuardSetConfiguration");
    functions->setAdapterState =
        resolve<Functions::SetAdapterState>(module, "WireGuardSetAdapterState");
    functions->getAdapterState =
        resolve<Functions::GetAdapterState>(module, "WireGuardGetAdapterState");
    functions->getConfiguration = resolve<Functions::GetConfiguration>(
        module, "WireGuardGetConfiguration");
    functions->getRunningDriverVersion = resolve<Functions::GetRunningDriverVersion>(
        module, "WireGuardGetRunningDriverVersion");
    if (functions->createAdapter == nullptr ||
        functions->openAdapter == nullptr ||
        functions->closeAdapter == nullptr ||
        functions->getAdapterLuid == nullptr ||
        functions->setConfiguration == nullptr ||
        functions->setAdapterState == nullptr ||
        functions->getAdapterState == nullptr ||
        functions->getConfiguration == nullptr ||
        functions->getRunningDriverVersion == nullptr) {
        throw std::runtime_error("incomplete WireGuardNT API");
    }
    module_ = module;
    functions_ = std::move(functions);
}

WindowsWireGuardNtLibrary::~WindowsWireGuardNtLibrary()
{
    functions_.reset();
    // Timed-out native workers retain Functions and its module until their
    // natural completion; unloading the DLL under PnP is never allowed.
    module_ = nullptr;
}

bool WindowsWireGuardNtLibrary::available() const noexcept
{
    return module_ != nullptr && functions_ != nullptr;
}

std::optional<bool> WindowsWireGuardNtLibrary::adapterExists(const std::wstring_view name)
{
    if (!validAdapterToken(name)) return std::nullopt;
    PMIB_IF_TABLE2 raw = nullptr;
    if (readWindowsInterfaceTable(&raw) != NO_ERROR || !raw) return std::nullopt;
    const std::unique_ptr<MIB_IF_TABLE2, decltype(&FreeMibTable)> table(raw, &FreeMibTable);
    if (table->NumEntries > 65536U) return std::nullopt;
    for (ULONG index = 0U; index < table->NumEntries; ++index) {
        const auto& alias = table->Table[index].Alias;
        const auto end = std::find(std::begin(alias), std::end(alias), L'\0');
        const std::wstring_view existing(alias, static_cast<std::size_t>(end - std::begin(alias)));
        if (existing.size() == name.size() && std::equal(existing.begin(), existing.end(), name.begin(),
                [](const wchar_t a, const wchar_t b) { return std::towlower(a) == std::towlower(b); })) return true;
    }
    return false;
}

bool windowsWireGuardNtDriverIdentity(const std::wstring_view service,
    const std::wstring_view hardwareId) noexcept
{
    return equalInsensitive(service, L"WireGuard") &&
        (equalInsensitive(hardwareId, L"WireGuard") || equalInsensitive(hardwareId, L"ROOT\\WireGuard"));
}

namespace {
std::optional<bool> presentWireGuardNtAdapter()
{
    const auto set = SetupDiGetClassDevsW(&GUID_DEVCLASS_NET, nullptr, nullptr, DIGCF_PRESENT);
    if (set == INVALID_HANDLE_VALUE) return std::nullopt;
    struct Free { HDEVINFO value; ~Free() { SetupDiDestroyDeviceInfoList(value); } } free{set};
    for (DWORD index = 0U; index < 65536U; ++index) {
        SP_DEVINFO_DATA device{};
        device.cbSize = sizeof(device);
        if (!SetupDiEnumDeviceInfo(set, index, &device))
            return GetLastError() == ERROR_NO_MORE_ITEMS ? std::optional<bool>{false} : std::nullopt;
        std::array<wchar_t, 1024U> service{};
        DWORD type = 0U, bytes = 0U;
        if (!SetupDiGetDeviceRegistryPropertyW(set, &device, SPDRP_SERVICE, &type,
                reinterpret_cast<BYTE*>(service.data()), static_cast<DWORD>(sizeof(service)), &bytes)) {
            if (GetLastError() == ERROR_INVALID_DATA || GetLastError() == ERROR_FILE_NOT_FOUND) continue;
            return std::nullopt;
        }
        if (type != REG_SZ || bytes < sizeof(wchar_t) || bytes > sizeof(service) ||
            bytes % sizeof(wchar_t) || service[bytes / sizeof(wchar_t) - 1U] != L'\0') return std::nullopt;
        if (!equalInsensitive(service.data(), L"WireGuard")) continue;
        std::array<wchar_t, 4096U> hardware{};
        if (!SetupDiGetDeviceRegistryPropertyW(set, &device, SPDRP_HARDWAREID, &type,
                reinterpret_cast<BYTE*>(hardware.data()), static_cast<DWORD>(sizeof(hardware)), &bytes) ||
            type != REG_MULTI_SZ || bytes < 2U * sizeof(wchar_t) || bytes > sizeof(hardware) ||
            bytes % sizeof(wchar_t) || hardware[bytes / sizeof(wchar_t) - 1U] != L'\0' ||
            hardware[bytes / sizeof(wchar_t) - 2U] != L'\0') return std::nullopt;
        const auto end = hardware.begin() + bytes / sizeof(wchar_t);
        for (auto current = hardware.begin(); current != end && *current;) {
            const auto nul = std::find(current, end, L'\0');
            if (nul == end) return std::nullopt;
            if (windowsWireGuardNtDriverIdentity(service.data(),
                    std::wstring_view(&*current, static_cast<std::size_t>(nul - current)))) return true;
            current = nul + 1;
        }
        // A WireGuard service with unknown binding cannot authorize a global
        // driver replacement, even if its display name looks unrelated.
        return std::nullopt;
    }
    return std::nullopt;
}
} // namespace

WindowsWireGuardAdapterError WindowsWireGuardNtLibrary::creationPreflight()
{
    if (!available()) return WindowsWireGuardAdapterError::BackendUnavailable;
    if (functions_->pendingNativeCalls.load() != 0U) return WindowsWireGuardAdapterError::AdapterOperationTimedOut;
    // The public version export only reads the running driver. It must run
    // before WireGuardCreateAdapter, which can upgrade the shared driver.
    SetLastError(ERROR_SUCCESS);
    const DWORD version = functions_->getRunningDriverVersion();
    const DWORD versionError = GetLastError();
    constexpr DWORD PinnedDriverVersion = (1U << 16U) | 1U; // ProtocolEnginePins.cmake: WireGuardNT 1.1.
    if (version >= PinnedDriverVersion) return WindowsWireGuardAdapterError::None;
    // Driver replacement is global even when every foreign tunnel is down.
    // A known older loaded driver must never be silently upgraded here.
    if (version != 0U) return WindowsWireGuardAdapterError::SharedDriverUpgradeRequired;
    const auto present = presentWireGuardNtAdapter();
    if (!present) return WindowsWireGuardAdapterError::BackendUnavailable;
    if (*present) return WindowsWireGuardAdapterError::SharedDriverUpgradeRequired;
    // Only a positive absent-driver result plus no present WireGuard adapters
    // permits a first create. Access denied and other unknown reads refuse.
    return versionError == ERROR_FILE_NOT_FOUND || versionError == ERROR_PATH_NOT_FOUND ||
            versionError == ERROR_NOT_FOUND
        ? WindowsWireGuardAdapterError::None : WindowsWireGuardAdapterError::BackendUnavailable;
}

WindowsWireGuardAdapterError WindowsWireGuardNtLibrary::lastCreationError()
{
    return available() && functions_->lastCreateError.load() == WAIT_TIMEOUT ?
        WindowsWireGuardAdapterError::AdapterOperationTimedOut : creationPreflight();
}

bool WindowsWireGuardNtLibrary::adapterOperationsPending() const noexcept
{ return functions_ && functions_->pendingNativeCalls.load() != 0U; }

bool WindowsWireGuardNtLibrary::adapterStateOperationPending(
    const WireGuardNtAdapterHandle adapter) const noexcept
{
    try {
        const auto operation = functions_ ? functions_->pendingStateOperation(adapter) : nullptr;
        return operation && !operation->completed();
    } catch (...) { return false; }
}

WireGuardNtAdapterHandle WindowsWireGuardNtLibrary::createAdapter(
    const std::wstring_view name,
    const std::wstring_view tunnelType,
    const std::array<std::uint8_t, WireGuardNtGuidBytes>& requestedGuid)
{
    if (!available() || !validAdapterToken(name) ||
        !validAdapterToken(tunnelType) || !nonzeroGuid(requestedGuid)) {
        return nullptr;
    }
    diagnostics::DiagnosticSpan readinessSpan(diagnostics::SpanPhase::NativeReadiness);
    const auto ready = windowsNetworkAdapterCreationReady();
    const DWORD readinessError = GetLastError();
    readinessSpan.finish();
    SetLastError(readinessError);
    if (!ready) {
        recordNativeFailure(201U);
        return nullptr;
    }
    {
        diagnostics::DiagnosticSpan preflightSpan(diagnostics::SpanPhase::NativeInnerPreflight);
        if (creationPreflight() != WindowsWireGuardAdapterError::None) return nullptr;
    }
    GUID guid{};
    std::memcpy(&guid, requestedGuid.data(), requestedGuid.size());
    const std::wstring terminatedName(name);
    const std::wstring terminatedType(tunnelType);
    const auto functions = functions_;
    functions->lastCreateError.store(ERROR_SUCCESS);
    struct Created {
        WireGuardNtAdapterHandle adapter{nullptr};
        DWORD error{ERROR_SUCCESS};
    };
    try {
        // The global mutation lease serializes native work. A timed-out create
        // keeps this count until its late result has been closed naturally.
        const auto call = std::make_shared<Functions::NativeCall>(functions);
        const auto trace = diagnostics::currentRequestTrace;
        const auto queuedAt = diagnostics::SpanClock::now();
        const auto created = detail::runWindowsBoundedNativeOperation<Created>(
            [functions, call, terminatedName, terminatedType, guid, trace, queuedAt] {
                const diagnostics::RequestTraceScope traceScope(trace);
                diagnostics::recordSpan(diagnostics::Event::ConnectPhase,
                    diagnostics::SpanPhase::NativeWorkerQueue, trace, queuedAt, diagnostics::SpanClock::now());
                diagnostics::DiagnosticSpan mutationWait(diagnostics::SpanPhase::NativeMutationWait);
                call->mutation = std::make_unique<WindowsNetworkAdapterMutationGuard>(std::chrono::seconds(2));
                mutationWait.finish();
                if (!call->mutation->acquired()) return Created{nullptr, call->mutation->error()};
                diagnostics::DiagnosticSpan mutationHold(diagnostics::SpanPhase::NativeMutationHold);
                {
                    diagnostics::DiagnosticSpan workerReadiness(diagnostics::SpanPhase::NativeReadiness);
                    if (!windowsNetworkAdapterCreationReady()) return Created{nullptr, GetLastError()};
                }
                SetLastError(ERROR_SUCCESS);
                diagnostics::DiagnosticSpan createSpan(diagnostics::SpanPhase::NativeCreateApi);
                const auto adapter = functions->createAdapter(terminatedName.c_str(), terminatedType.c_str(), &guid);
                return Created{adapter, adapter ? ERROR_SUCCESS : GetLastError()};
            },
            [functions, call, trace](const Created& late) {
                const diagnostics::RequestTraceScope traceScope(trace);
                // Still under the same global mutation lease. A late adapter
                // never escapes to a later session or gets killed in PnP.
                if (late.adapter) functions->closeAdapter(late.adapter);
            }, std::chrono::seconds(6), [call] { call->finish(); });
        if (!created) {
            functions->lastCreateError.store(WAIT_TIMEOUT);
            SetLastError(WAIT_TIMEOUT);
            recordNativeFailure(201U);
            return nullptr;
        }
        functions->lastCreateError.store(created->error);
        SetLastError(created->error);
        if (!created->adapter) recordNativeFailure(201U);
        return created->adapter;
    } catch (...) {
        functions->lastCreateError.store(ERROR_NOT_ENOUGH_MEMORY);
        SetLastError(ERROR_NOT_ENOUGH_MEMORY);
        recordNativeFailure(201U);
        return nullptr;
    }
}

WindowsWireGuardAdapterOpenResult WindowsWireGuardNtLibrary::openAdapter(
    const std::wstring_view name)
{
    if (!available() || !validAdapterToken(name)) {
        return {};
    }
    const auto exists = adapterExists(name);
    if (!exists) return {};
    if (!*exists) return {.status = WindowsWireGuardAdapterOpenStatus::NotFound};
    const std::wstring terminatedName(name);
    WireGuardNtAdapterHandle adapter =
        functions_->openAdapter(terminatedName.c_str());
    if (adapter != nullptr) {
        return {
            .adapter = adapter,
            .status = WindowsWireGuardAdapterOpenStatus::Opened,
        };
    }
    // Both codes mean the same thing: there is no adapter by that name.
    //
    // Measured against wireguard-nt 0.10.1 on Windows 10 22H2: opening an
    // adapter that has never existed sets ERROR_NOT_FOUND (1168), not
    // ERROR_FILE_NOT_FOUND (2). Accepting only the latter made the startup
    // sweep read a clean machine as an adapter it could not clean up, and the
    // service refused to start -- on every fresh installation, which is all of
    // them. Treating an unknown failure as "absent" would be worse than this
    // was, so anything else is still a failure.
    const DWORD status = GetLastError();
    return {
        .status = (status == ERROR_FILE_NOT_FOUND ||
                   status == ERROR_NOT_FOUND)
                      ? WindowsWireGuardAdapterOpenStatus::NotFound
                      : WindowsWireGuardAdapterOpenStatus::Failure,
    };
}

void WindowsWireGuardNtLibrary::closeAdapter(
    const WireGuardNtAdapterHandle adapter) noexcept
{
    if (available() && adapter != nullptr) {
        try {
            const auto functions = functions_;
            const auto pendingState = functions->pendingStateOperation(adapter);
            const auto call = std::make_shared<Functions::NativeCall>(functions);
            const auto closed = detail::runWindowsBoundedNativeOperationAfter<bool>(pendingState, [functions, call, adapter] {
                // Closing is already owed by this exact handle. If another
                // native operation outlives its caller, queue behind its lease
                // without losing the handle or racing Windows PnP.
                for (;;) {
                    WindowsNetworkAdapterMutationGuard mutation(std::chrono::seconds(2));
                    if (mutation.acquired()) {
                        functions->closeAdapter(adapter);
                        return true;
                    }
                    std::this_thread::sleep_for(std::chrono::milliseconds(50));
                }
            }, [](const bool) {}, localAgentResponseWait(std::chrono::seconds(2)), [call] { call->finish(); });
            if (!closed) {
                SetLastError(WAIT_TIMEOUT);
                recordNativeFailure(205U);
            }
        } catch (...) {
            SetLastError(ERROR_NOT_ENOUGH_MEMORY);
            recordNativeFailure(205U);
        }
    }
}

std::optional<std::uint64_t> WindowsWireGuardNtLibrary::adapterLuid(
    const WireGuardNtAdapterHandle adapter)
{
    if (!available() || adapter == nullptr) {
        return std::nullopt;
    }
    NET_LUID luid{};
    functions_->getAdapterLuid(adapter, &luid);
    return luid.Value;
}

bool WindowsWireGuardNtLibrary::setConfiguration(
    const WireGuardNtAdapterHandle adapter,
    const std::span<const std::uint8_t> configuration)
{
    if (!available() || adapter == nullptr || configuration.empty() ||
        configuration.size() >
            static_cast<std::size_t>((std::numeric_limits<DWORD>::max)()) ||
        reinterpret_cast<std::uintptr_t>(configuration.data()) %
                NativeAlignment !=
            0U) {
        return false;
    }
    const bool configured = functions_->setConfiguration(
               adapter,
               reinterpret_cast<const NativeInterface*>(configuration.data()),
               static_cast<DWORD>(configuration.size())) != FALSE;
    if (!configured) recordNativeFailure(202U);
    return configured;
}

bool WindowsWireGuardNtLibrary::setState(
    const WireGuardNtAdapterHandle adapter, const bool up)
{
    if (!available() || adapter == nullptr) return false;
    if (!up) {
        try {
            const auto functions = functions_;
            const auto completion = std::make_shared<detail::WindowsNativeOperationCompletion>();
            const auto call = std::make_shared<Functions::NativeCall>(functions);
            {
                const std::lock_guard lock(functions->stateOperationsMutex);
                const auto found = functions->stateOperations.find(adapter);
                const auto pending = found == functions->stateOperations.end() ? nullptr : found->second.lock();
                if (pending && !pending->completed()) {
                    SetLastError(ERROR_BUSY);
                    recordNativeFailure(204U);
                    return false;
                }
                functions->stateOperations[adapter] = completion;
            }
            const auto changed = detail::runWindowsBoundedNativeOperation<bool>([functions, call, adapter] {
                call->mutation = std::make_unique<WindowsNetworkAdapterMutationGuard>(std::chrono::seconds(2));
                if (!call->mutation->acquired()) {
                    SetLastError(call->mutation->error());
                    recordNativeFailure(204U);
                    return false;
                }
                const bool down = functions->setAdapterState(adapter, AdapterStateDown) != FALSE;
                if (!down) recordNativeFailure(204U);
                return down;
            }, [](const bool) {}, localAgentResponseWait(std::chrono::seconds(2)), [functions, call, completion, adapter] {
                call->finish();
                completion->finish();
                const std::lock_guard lock(functions->stateOperationsMutex);
                const auto found = functions->stateOperations.find(adapter);
                if (found != functions->stateOperations.end() && found->second.lock() == completion)
                    functions->stateOperations.erase(found);
            });
            if (!changed) {
                SetLastError(WAIT_TIMEOUT);
                recordNativeFailure(204U);
                return false;
            }
            return *changed;
        } catch (...) {
            SetLastError(ERROR_NOT_ENOUGH_MEMORY);
            recordNativeFailure(204U);
            return false;
        }
    }
    const bool changed = functions_->setAdapterState(
        adapter, up ? AdapterStateUp : AdapterStateDown) != FALSE;
    if (!changed) recordNativeFailure(up ? 203U : 204U);
    return changed;
}

std::optional<bool> WindowsWireGuardNtLibrary::state(
    const WireGuardNtAdapterHandle adapter)
{
    if (!available() || adapter == nullptr) {
        return std::nullopt;
    }
    std::uint32_t state = AdapterStateDown;
    if (functions_->getAdapterState(adapter, &state) == FALSE) {
        recordNativeFailure(205U);
        return std::nullopt;
    }
    if (state != AdapterStateDown && state != AdapterStateUp) {
        return std::nullopt;
    }
    return state == AdapterStateUp;
}

std::optional<WireGuardNtPeerStatistics> WindowsWireGuardNtLibrary::
    peerStatistics(
        const WireGuardNtAdapterHandle adapter)
{
    if (!available() || adapter == nullptr) {
        return std::nullopt;
    }
    DWORD required = 0U;
    if (functions_->getConfiguration(adapter, nullptr, &required) != FALSE ||
        GetLastError() != ERROR_MORE_DATA ||
        required < sizeof(NativeInterface) + sizeof(NativePeer) ||
        required > MaximumNativeConfigurationReadBytes) {
        return std::nullopt;
    }
    for (std::size_t attempt = 0U;
         attempt < MaximumNativeConfigurationReadAttempts;
         ++attempt) {
        auto* data = static_cast<std::byte*>(::operator new(
            required, std::align_val_t{NativeAlignment}, std::nothrow));
        if (data == nullptr) {
            return std::nullopt;
        }
        std::memset(data, 0, required);
        WireGuardNtConfigurationBuffer buffer(data, required);
        DWORD actual = required;
        if (functions_->getConfiguration(
                adapter, reinterpret_cast<NativeInterface*>(data), &actual) !=
            FALSE) {
            if (actual == 0U || actual > required) {
                return std::nullopt;
            }
            return parseWireGuardNtPeerStatistics(buffer.bytes().first(actual));
        }
        if (GetLastError() != ERROR_MORE_DATA || actual <= required ||
            actual > MaximumNativeConfigurationReadBytes) {
            return std::nullopt;
        }
        required = actual;
    }
    return std::nullopt;
}

std::wstring windowsWireGuardInstanceAdapterName(
    const std::wstring_view baseName, const std::size_t slot)
{
    // Slot 0 keeps the configured name unchanged, exactly as it keeps the
    // pinned GUID. That adapter is the installer-owned one, and a build that
    // renamed it would neither find nor be able to recreate what an earlier
    // build left behind: same GUID, different name is a collision WireGuardNT
    // refuses, and the slot would be lost for good.
    return slot == 0U ? std::wstring(baseName)
                      : std::wstring(baseName) + L" " +
                            std::to_wstring(slot + 1U);
}

std::array<std::uint8_t, WireGuardNtGuidBytes>
windowsWireGuardInstanceAdapterGuid(
    const std::array<std::uint8_t, WireGuardNtGuidBytes>& baseGuid,
    const std::size_t slot) noexcept
{
    return wireGuardTunnelSlotGuid(baseGuid, slot);
}

[[nodiscard]] WireGuardConfiguration policyConfiguration(
    WireGuardConfiguration configuration) noexcept
{
    configuration.interfaceConfiguration.privateKey = profile::SecretBytes{};
    configuration.peer.presharedKey.reset();
    return configuration;
}

WindowsWireGuardNtAdapter::WindowsWireGuardNtAdapter(
    WindowsWireGuardNtAdapterConfiguration configuration,
    std::shared_ptr<IWindowsWireGuardNtApi> api,
    std::shared_ptr<IWindowsWireGuardNetworkPolicy> networkPolicy,
    std::shared_ptr<IWindowsWireGuardEndpointResolver> endpointResolver)
    : configuration_(std::move(configuration)), api_(std::move(api)),
      networkPolicy_(std::move(networkPolicy)),
      endpointResolver_(std::move(endpointResolver))
{
    if (!validAdapterToken(configuration_.adapterName) ||
        !validAdapterToken(configuration_.tunnelType) ||
        !nonzeroGuid(configuration_.requestedGuid) ||
        configuration_.maximumHandshakeAge <= std::chrono::seconds::zero() ||
        configuration_.maximumHandshakeAge > std::chrono::hours(1) ||
        configuration_.instances == 0U ||
        configuration_.instances > MaximumWireGuardAdapterSlots ||
        (!configuration_.excludedAdapterGuids.empty() &&
         !uniqueNonzeroGuids(configuration_.excludedAdapterGuids)) || !api_ ||
        !networkPolicy_) {
        throw std::invalid_argument(
            "invalid Windows WireGuard adapter configuration");
    }

    // The WHOLE slot name space has to be derivable, not just the slots this
    // build was configured for. Recovery sweeps every one of them — a previous
    // run may have been configured for more — and a base name that only fits
    // slot 0 would turn a clean startup into a cleanup failure the operator
    // cannot act on.
    slots_.reserve(configuration_.instances);
    for (std::size_t slot = 0U; slot < MaximumWireGuardAdapterSlots; ++slot) {
        Slot value{
            .name = windowsWireGuardInstanceAdapterName(
                configuration_.adapterName, slot),
            .guid = windowsWireGuardInstanceAdapterGuid(
                configuration_.requestedGuid, slot),
        };
        // Derivation must not be able to produce a name WireGuardNT would
        // refuse or a GUID that collides with the null adapter: a slot that
        // cannot be created is a slot the pool would silently never fill.
        if (!validAdapterToken(value.name) || !nonzeroGuid(value.guid)) {
            throw std::invalid_argument(
                "invalid Windows WireGuard adapter configuration");
        }
        if (slot < configuration_.instances) {
            slots_.push_back(std::move(value));
        }
    }
}

WindowsWireGuardNtAdapter::~WindowsWireGuardNtAdapter()
{
    static_cast<void>(destroyAll());
}

std::size_t WindowsWireGuardNtAdapter::capacity() const noexcept
{
    return configuration_.instances;
}

WindowsWireGuardNtAdapter::Slot* WindowsWireGuardNtAdapter::findSlotLocked(
    const WindowsWireGuardInstanceHandle handle) noexcept
{
    if (handle == InvalidWindowsWireGuardInstanceHandle) {
        return nullptr;
    }
    const auto found = std::ranges::find(slots_, handle, &Slot::handle);
    return found == slots_.end() ? nullptr : &*found;
}

const WindowsWireGuardNtAdapter::Slot*
WindowsWireGuardNtAdapter::findSlotLocked(
    const WindowsWireGuardInstanceHandle handle) const noexcept
{
    if (handle == InvalidWindowsWireGuardInstanceHandle) {
        return nullptr;
    }
    const auto found = std::ranges::find(slots_, handle, &Slot::handle);
    return found == slots_.end() ? nullptr : &*found;
}

WindowsWireGuardInstanceResult WindowsWireGuardNtAdapter::create(
    const AgentProfileCandidate& candidate, profile::SecretBytes plaintext)
{
    return createInternal(candidate, std::move(plaintext), SlotRole::Active);
}

bool WindowsWireGuardNtAdapter::supportsStandby() const noexcept
{
    return capacity() >= 2U;
}

WindowsWireGuardInstanceResult WindowsWireGuardNtAdapter::createStandby(
    const AgentProfileCandidate& candidate, profile::SecretBytes plaintext)
{
    if (!supportsStandby()) {
        return {.error = WindowsWireGuardAdapterError::BackendUnavailable};
    }
    return createInternal(candidate, std::move(plaintext), SlotRole::Standby);
}

WindowsWireGuardInstanceResult WindowsWireGuardNtAdapter::createInternal(
    const AgentProfileCandidate& candidate, profile::SecretBytes plaintext,
    const SlotRole role)
{
    std::size_t slotIndex = slots_.size();
    std::wstring slotName;
    std::array<std::uint8_t, WireGuardNtGuidBytes> slotGuid{};
    std::vector<std::array<std::uint8_t, 16U>> excludedGuids;
    {
        std::scoped_lock lock(mutex_);
        if (!networkPolicy_->nativePayloadPolicySupported()) {
            return {.error = WindowsWireGuardAdapterError::BackendUnavailable};
        }
        if (!networkPolicy_->journalHealthy()) {
            return {.error = WindowsWireGuardAdapterError::NetworkGuardFailure};
        }
        for (const std::uint64_t pending :
             networkPolicy_->pendingInterfaceLuids()) {
            if (std::ranges::none_of(slots_, [pending](const Slot& slot) {
                    return slot.adapter != nullptr && slot.luid == pending;
                }) && !networkPolicy_->isIsolatedUserspaceRetirementLuid(pending)) {
                return {.error = WindowsWireGuardAdapterError::CleanupFailure};
            }
        }
        const auto free = std::ranges::find_if(slots_, [](const Slot& slot) {
            return slot.adapter == nullptr && !slot.luid.has_value() &&
                   !slot.reserved;
        });
        if (free == slots_.end()) {
            return {
                .error = std::ranges::any_of(
                             slots_,
                             [](const Slot& slot) {
                                 return slot.adapter == nullptr &&
                                        (slot.luid.has_value() ||
                                         slot.reserved);
                             })
                             ? WindowsWireGuardAdapterError::CleanupFailure
                             : WindowsWireGuardAdapterError::AlreadyActive,
            };
        }
        free->reserved = true;
        free->cancelRequested = false;
        free->role = role;
        free->lastPeerStatistics.reset();
        slotIndex = static_cast<std::size_t>(
            std::distance(slots_.begin(), free));
        slotName = free->name;
        slotGuid = free->guid;
        excludedGuids = configuration_.excludedAdapterGuids;
        excludedGuids.reserve((std::max)(excludedGuids.size(), slots_.size()));
        for (const Slot& slot : slots_) {
            if (std::ranges::find(excludedGuids, slot.guid) == excludedGuids.end()) {
                excludedGuids.push_back(slot.guid);
            }
        }
    }

    WireGuardNtAdapterHandle adapterHandle = nullptr;
    std::optional<std::uint64_t> luid;

    const auto clearReservation = [&]() noexcept {
        std::scoped_lock lock(mutex_);
        if (slotIndex < slots_.size() && slots_[slotIndex].reserved &&
            slots_[slotIndex].adapter == nullptr &&
            !slots_[slotIndex].luid.has_value()) {
            slots_[slotIndex].reserved = false;
            slots_[slotIndex].cancelRequested = false;
            slots_[slotIndex].role = SlotRole::Active;
        }
    };
    const auto quarantineLocal = [&]() noexcept {
        std::scoped_lock lock(mutex_);
        if (slotIndex >= slots_.size() || !luid.has_value()) {
            return InvalidWindowsWireGuardInstanceHandle;
        }
        Slot& slot = slots_[slotIndex];
        slot.adapter = adapterHandle;
        adapterHandle = nullptr;
        slot.luid = *luid;
        slot.candidateId.reset();
        slot.configuration.reset();
        if (slot.handle == InvalidWindowsWireGuardInstanceHandle) {
            slot.handle = nextHandle_++;
        }
        slot.role = role;
        slot.reserved = false;
        slot.cancelRequested = false;
        return slot.handle;
    };
    const auto canceled = [&]() noexcept {
        std::scoped_lock lock(mutex_);
        return slotIndex >= slots_.size() || !slots_[slotIndex].reserved ||
            slots_[slotIndex].cancelRequested;
    };

    const auto creationDiagnosticGeneration = nextWindowsRouteDiagnosticGeneration();
    const auto cleanupLocal = [&](const WindowsWireGuardAdapterError error) noexcept {
        const WindowsRouteDiagnosticScope routeScope(WindowsRouteReason::ActivationFailure,
            creationDiagnosticGeneration);
        bool cleaned = true;
        const auto payloadPlan = luid ? networkPolicy_->currentPayloadPlan(*luid) : nullptr;
        if (luid.has_value()) {
            cleaned = networkPolicy_->rollback(*luid) && cleaned;
            if (!cleaned && networkPolicy_->hasReplacementDebt(*luid)) {
                return WindowsWireGuardInstanceResult{
                    .handle = quarantineLocal(),
                    .error = WindowsWireGuardAdapterError::CleanupFailure,
                };
            }
        }
        bool down = true;
        bool downPending = false;
        if (adapterHandle != nullptr) {
            recordAdapterRouteWithdrawal(luid.value_or(0U), payloadPlan.get(), 21U, true, false);
            down = api_->setState(adapterHandle, false);
            downPending = !down && api_->adapterStateOperationPending(adapterHandle);
            api_->closeAdapter(adapterHandle);
            recordAdapterRouteWithdrawal(luid.value_or(0U), payloadPlan.get(), 21U, false,
                down && !api_->adapterOperationsPending());
            adapterHandle = nullptr;
        }
        cleaned = (down || downPending) && cleaned;
        if (luid.has_value() && (down || (downPending && cleaned))) {
            cleaned = networkPolicy_->release(*luid) && cleaned;
        }
        const bool nativePending = api_->adapterOperationsPending();
        if (!cleaned) {
            return WindowsWireGuardInstanceResult{
                .handle = quarantineLocal(),
                .error = nativePending ? WindowsWireGuardAdapterError::AdapterOperationTimedOut :
                    WindowsWireGuardAdapterError::CleanupFailure,
            };
        }
        clearReservation();
        return WindowsWireGuardInstanceResult{.error = error};
    };

    if (!api_->available()) {
        clearReservation();
        return {.error = WindowsWireGuardAdapterError::BackendUnavailable};
    }
    auto validated = validateProtocolConfiguration(candidate, plaintext);
    if (!validated.validated()) {
        clearReservation();
        return {.error = WindowsWireGuardAdapterError::InvalidConfiguration};
    }
    if (validated.wireGuard->peer.endpointHostname.has_value()) {
        if (!endpointResolver_) {
            clearReservation();
            return {
                .error =
                    WindowsWireGuardAdapterError::EndpointResolutionFailure};
        }
        const auto resolved = endpointResolver_->resolve(
            *validated.wireGuard->peer.endpointHostname);
        if (!resolved.has_value() ||
            !isValidWireGuardEndpointAddress(*resolved)) {
            clearReservation();
            return {
                .error =
                    WindowsWireGuardAdapterError::EndpointResolutionFailure};
        }
        validated.wireGuard->peer.endpoint.address = *resolved;
        validated.wireGuard->peer.endpointHostname.reset();
    }
    if (role == SlotRole::Standby) {
        validated.wireGuard->peer.persistentKeepaliveSeconds =
            StandbyPersistentKeepaliveSeconds;
    }
    auto native = packWireGuardNtConfiguration(*validated.wireGuard);
    if (!native.has_value() || native->empty()) {
        clearReservation();
        return {.error = WindowsWireGuardAdapterError::NativePackingFailure};
    }
    auto policyConfig = policyConfiguration(std::move(*validated.wireGuard));
    if (canceled()) {
        clearReservation();
        return {.error = WindowsWireGuardAdapterError::CleanupFailure};
    }

    diagnostics::DiagnosticSpan nativeCreateSpan(diagnostics::SpanPhase::NativeLibraryCreate);
    diagnostics::DiagnosticSpan outerPreflightSpan(diagnostics::SpanPhase::NativeOuterPreflight);
    const auto preflight = api_->creationPreflight();
    outerPreflightSpan.finish();
    if (preflight != WindowsWireGuardAdapterError::None) {
        clearReservation();
        return {.error = preflight};
    }
    adapterHandle = api_->createAdapter(
        slotName, configuration_.tunnelType, slotGuid);
    nativeCreateSpan.finish();
    if (adapterHandle == nullptr) {
        clearReservation();
        const auto cause = api_->lastCreationError();
        return {.error = cause == WindowsWireGuardAdapterError::None
            ? WindowsWireGuardAdapterError::AdapterCreationFailure : cause};
    }
    luid = api_->adapterLuid(adapterHandle);
    if (!luid.has_value()) {
        return cleanupLocal(WindowsWireGuardAdapterError::AdapterCreationFailure);
    }
    if (canceled()) {
        return cleanupLocal(WindowsWireGuardAdapterError::CleanupFailure);
    }
    if (!api_->setConfiguration(adapterHandle, native->bytes())) {
        return cleanupLocal(WindowsWireGuardAdapterError::ConfigurationFailure);
    }
    const bool prepared = role == SlotRole::Standby
        ? networkPolicy_->prepareOwnedStandby(*luid, policyConfig, excludedGuids)
        : networkPolicy_->prepare(*luid, policyConfig);
    if (!prepared) {
        return cleanupLocal(WindowsWireGuardAdapterError::NetworkGuardFailure);
    }
    if (canceled()) {
        return cleanupLocal(WindowsWireGuardAdapterError::CleanupFailure);
    }
    if (!api_->setState(adapterHandle, true)) {
        return cleanupLocal(WindowsWireGuardAdapterError::AdapterStateFailure);
    }
    if (role != SlotRole::Standby &&
        !networkPolicy_->commit(*luid, policyConfig)) {
        return cleanupLocal(WindowsWireGuardAdapterError::NetworkCommitFailure);
    }
    const auto state = api_->state(adapterHandle);
    if (!state.has_value() || !*state) {
        return cleanupLocal(WindowsWireGuardAdapterError::AdapterStateFailure);
    }
    bool observed = role == SlotRole::Standby
        ? networkPolicy_->observeStandby(*luid, policyConfig)
        : networkPolicy_->observe(*luid, policyConfig);
    if (!observed && role == SlotRole::Standby) {
        const auto plan = networkPolicy_->currentPayloadPlan(*luid);
        if (plan && plan->role == WindowsWireGuardNetworkPlanRole::ProbeStandby) {
            // IP Helper can publish a new SkipAsSource row as Deprecated
            // before WireGuardNT finishes making the interface operational.
            for (unsigned attempt = 0; attempt < 3U && !observed && !canceled(); ++attempt) {
                std::this_thread::sleep_for(std::chrono::milliseconds(250));
                observed = networkPolicy_->observeStandby(*luid, policyConfig);
            }
            if (!observed && !canceled() && networkPolicy_->retireStandbyProbePayload(*luid, policyConfig, excludedGuids))
                observed = networkPolicy_->observeStandby(*luid, policyConfig);
        }
    }
    if (!observed) {
        return cleanupLocal(WindowsWireGuardAdapterError::ObservationFailure);
    }

    bool publishCanceled = false;
    WindowsWireGuardInstanceHandle publishedHandle = InvalidWindowsWireGuardInstanceHandle;
    {
        std::scoped_lock lock(mutex_);
        publishCanceled = slotIndex >= slots_.size() || !slots_[slotIndex].reserved ||
            slots_[slotIndex].cancelRequested;
        if (!publishCanceled) {
            Slot& slot = slots_[slotIndex];
            slot.adapter = adapterHandle;
            adapterHandle = nullptr;
            slot.luid = *luid;
            slot.candidateId = candidate.id;
            slot.configuration = std::move(policyConfig);
            slot.handle = nextHandle_++;
            slot.role = role;
            slot.reserved = false;
            slot.cancelRequested = false;
            publishedHandle = slot.handle;
        }
    }
    if (publishCanceled) {
        return cleanupLocal(WindowsWireGuardAdapterError::CleanupFailure);
    }
    return {.handle = publishedHandle};
}
WindowsWireGuardAdapterResult WindowsWireGuardNtAdapter::destroy(
    const WindowsWireGuardInstanceHandle handle) noexcept
{
    try {
        std::scoped_lock lock(mutex_);
        Slot* slot = findSlotLocked(handle);
        if (slot == nullptr) {
            // Already gone, or never ours. Cleanup paths have to be able to
            // end here, so this is success — but a journal we cannot read is
            // still reported, because it means the answer is not knowable.
            return {
                .error = networkPolicy_->journalHealthy()
                             ? WindowsWireGuardAdapterError::None
                             : WindowsWireGuardAdapterError::
                                   NetworkGuardFailure,
            };
        }
        return failAndCleanupLocked(
            *slot, WindowsWireGuardAdapterError::None);
    } catch (...) {
        return {.error = WindowsWireGuardAdapterError::CleanupFailure};
    }
}

bool WindowsWireGuardNtAdapter::abandonedCreationSettled() noexcept
{
    try {
        std::scoped_lock lock(mutex_);
        // A timed-out create keeps its native call counted until the worker
        // has closed the late adapter.
        if (!api_->available() || api_->adapterOperationsPending() ||
            !networkPolicy_->journalHealthy() || networkPolicy_->hasReplacementDebt()) {
            return false;
        }
        for (const std::uint64_t pending : networkPolicy_->pendingInterfaceLuids()) {
            if (std::ranges::none_of(slots_, [pending](const Slot& slot) {
                    return slot.adapter != nullptr && slot.luid == pending;
                }) && !networkPolicy_->isIsolatedUserspaceRetirementLuid(pending)) {
                return false;
            }
        }
        for (std::size_t index = 0U; index < slots_.size(); ++index) {
            const Slot& slot = slots_[index];
            if (slot.reserved || (slot.adapter == nullptr && slot.luid.has_value())) return false;
            if (slot.adapter != nullptr) continue;
            const auto exists = api_->adapterExists(
                windowsWireGuardInstanceAdapterName(configuration_.adapterName, index));
            if (!exists || *exists) return false;
        }
        return true;
    } catch (...) {
        return false;
    }
}

WindowsWireGuardAdapterResult WindowsWireGuardNtAdapter::promoteStandby(
    const WindowsWireGuardInstanceHandle handle) noexcept
{
    try {
        std::scoped_lock lock(mutex_);
        if (!networkPolicy_->nativePayloadPolicySupported()) {
            return {.error = WindowsWireGuardAdapterError::BackendUnavailable};
        }
        Slot* slot = findSlotLocked(handle);
        if (slot == nullptr || slot->adapter == nullptr ||
            !slot->luid.has_value() || !slot->configuration.has_value() ||
            slot->role != SlotRole::Standby) {
            return {.error = WindowsWireGuardAdapterError::CleanupFailure};
        }
        const auto fresh =
            healthLocked(*slot, StandbyMaximumHandshakeAge, false);
        if (!fresh.engineHealthy || !fresh.nativeAuthenticated ||
            fresh.hardFailure) {
            return {.error = WindowsWireGuardAdapterError::ObservationFailure};
        }
        if (!networkPolicy_->promoteStandby(
                *slot->luid, *slot->configuration)) {
            return {.error = WindowsWireGuardAdapterError::NetworkCommitFailure};
        }
        slot->role = SlotRole::Active;
        if (!networkPolicy_->observe(*slot->luid, *slot->configuration)) {
            return {.error = WindowsWireGuardAdapterError::ObservationFailure};
        }
        return {};
    } catch (...) {
        return {.error = WindowsWireGuardAdapterError::CleanupFailure};
    }
}

WindowsWireGuardAdapterResult WindowsWireGuardNtAdapter::suspendActive(
    const WindowsWireGuardInstanceHandle handle) noexcept
{
    try {
        std::scoped_lock lock(mutex_);
        Slot* slot = findSlotLocked(handle);
        if (slot == nullptr || slot->adapter == nullptr ||
            !slot->luid.has_value() || slot->role != SlotRole::Active) {
            return {.error = WindowsWireGuardAdapterError::CleanupFailure};
        }
        if (!networkPolicy_->suspendActive(*slot->luid)) {
            return {.error = WindowsWireGuardAdapterError::CleanupFailure};
        }
        slot->role = SlotRole::SuspendedActive;
        return {};
    } catch (...) {
        return {.error = WindowsWireGuardAdapterError::CleanupFailure};
    }
}

WindowsWireGuardAdapterResult WindowsWireGuardNtAdapter::resumeActive(
    const WindowsWireGuardInstanceHandle handle) noexcept
{
    try {
        std::scoped_lock lock(mutex_);
        if (!networkPolicy_->nativePayloadPolicySupported()) {
            return {.error = WindowsWireGuardAdapterError::BackendUnavailable};
        }
        Slot* slot = findSlotLocked(handle);
        if (slot == nullptr || slot->adapter == nullptr ||
            !slot->luid.has_value() || !slot->configuration.has_value() ||
            (slot->role != SlotRole::SuspendedActive &&
             slot->role != SlotRole::Active)) {
            return {.error = WindowsWireGuardAdapterError::CleanupFailure};
        }
        // Failed suspension may already have removed payload state while the
        // slot still has the active role. The policy must reconcile that same
        // journaled identity and prove restoration before we report success.
        if (!networkPolicy_->resumeActive(
                *slot->luid, *slot->configuration)) {
            return {.error = WindowsWireGuardAdapterError::NetworkCommitFailure};
        }
        slot->role = SlotRole::Active;
        if (!networkPolicy_->observe(*slot->luid, *slot->configuration)) {
            return {.error = WindowsWireGuardAdapterError::ObservationFailure};
        }
        return {};
    } catch (...) {
        return {.error = WindowsWireGuardAdapterError::CleanupFailure};
    }
}

WindowsWireGuardAdapterResult WindowsWireGuardNtAdapter::destroyAll() noexcept
{
    try {
        std::scoped_lock lock(mutex_);
        auto error = WindowsWireGuardAdapterError::None;
        for (Slot& slot : slots_) {
            if (slot.reserved) {
                slot.cancelRequested = true;
                if (error == WindowsWireGuardAdapterError::None) {
                    error = WindowsWireGuardAdapterError::CleanupFailure;
                }
                continue;
            }
            if (slot.adapter == nullptr && !slot.luid.has_value()) {
                continue;
            }
            const auto result = failAndCleanupLocked(
                slot, WindowsWireGuardAdapterError::None);
            if (!result.succeeded() &&
                error == WindowsWireGuardAdapterError::None) {
                error = result.error;
            }
        }
        if (error == WindowsWireGuardAdapterError::None &&
            !networkPolicy_->journalHealthy()) {
            error = WindowsWireGuardAdapterError::NetworkGuardFailure;
        }
        return {.error = error};
    } catch (...) {
        return {.error = WindowsWireGuardAdapterError::CleanupFailure};
    }
}

WindowsWireGuardAdapterResult WindowsWireGuardNtAdapter::recover() noexcept
{
    try {
        std::scoped_lock lock(mutex_);
        if (api_->adapterOperationsPending()) {
            // A late close owns its exact native handle and DLL lease in the
            // worker. Once DOWN and every network obligation have completed,
            // it is no longer a session/protection recovery failure. Do not
            // reopen adapter names while that worker still owns them; create's
            // native preflight continues to prevent conflicting slot reuse.
            if (networkPolicy_->journalHealthy() &&
                !networkPolicy_->hasReplacementDebt() &&
                networkPolicy_->pendingInterfaceLuids().empty() &&
                std::ranges::none_of(slots_, [](const Slot& slot) {
                    return slot.adapter != nullptr || slot.luid.has_value() ||
                        slot.reserved;
                })) {
                return {};
            }
            return {.error = WindowsWireGuardAdapterError::AdapterOperationTimedOut};
        }
        if (networkPolicy_->hasReplacementDebt()) {
            return {.error = WindowsWireGuardAdapterError::CleanupFailure};
        }
        if (std::ranges::any_of(slots_, [](const Slot& slot) {
                return slot.adapter != nullptr;
            })) {
            return {.error = WindowsWireGuardAdapterError::AlreadyActive};
        }
        if (std::ranges::any_of(slots_, [](const Slot& slot) {
                return slot.reserved;
            })) {
            for (Slot& slot : slots_) {
                if (slot.reserved) {
                    slot.cancelRequested = true;
                }
            }
            return {.error = WindowsWireGuardAdapterError::CleanupFailure};
        }
        if (!networkPolicy_->journalHealthy()) {
            return {.error = WindowsWireGuardAdapterError::NetworkGuardFailure};
        }
        const auto pending = networkPolicy_->pendingInterfaceLuids();

        // Deny before allow. Every interface this build could have left behind
        // goes down first; only then are its permits withdrawn. The reverse
        // order would leave an adapter carrying traffic for the moment its
        // exemption still exists.
        //
        // The sweep covers the whole slot name space, not just the slots this
        // process was configured for: a previous run may have been configured
        // for more instances, and its adapters would otherwise stay up while
        // their permits were revoked underneath them — the exact ordering this
        // is here to prevent.
        //
        // Adapters are matched by slot name, not by journaled LUID: an adapter
        // under one of our names with no journal entry can only be one created
        // before `prepare` ran, so it has no addresses, routes or filters, and
        // bringing it down is the whole of its cleanup. Leaving it up would
        // instead cost that slot permanently — the next create() would collide
        // on the name.
        // Without the backend there is no way to prove an interface is down,
        // and permits may not be withdrawn on an unproven interface. There is
        // nothing to reconcile away either: a build that cannot reach the
        // backend cannot create a tunnel, so failing here costs only a retry.
        if (!api_->available()) {
            return {
                .error = pending.empty()
                             ? WindowsWireGuardAdapterError::None
                             : WindowsWireGuardAdapterError::CleanupFailure,
            };
        }

        bool cleaned = true;
        for (std::size_t slot = 0U; slot < MaximumWireGuardAdapterSlots; ++slot) {
            const auto name = windowsWireGuardInstanceAdapterName(configuration_.adapterName, slot);
            const auto exists = api_->adapterExists(name);
            if (!exists) { cleaned = false; continue; }
            if (!*exists) continue;
            const auto opened =
                api_->openAdapter(name);
            if (opened.status ==
                WindowsWireGuardAdapterOpenStatus::NotFound) {
                continue;
            }
            if (!opened.opened()) {
                cleaned = false;
                continue;
            }
            const auto recoveredLuid = api_->adapterLuid(opened.adapter);
            const auto recoveredPlan = recoveredLuid ? networkPolicy_->currentPayloadPlan(*recoveredLuid) : nullptr;
            const WindowsRouteDiagnosticScope routeScope(WindowsRouteReason::StartupRecovery,
                nextWindowsRouteDiagnosticGeneration());
            recordAdapterRouteWithdrawal(recoveredLuid.value_or(0U), recoveredPlan.get(), 22U, true, false);
            const bool currentDown = api_->setState(opened.adapter, false);
            cleaned = currentDown && cleaned;
            api_->closeAdapter(opened.adapter);
            recordAdapterRouteWithdrawal(recoveredLuid.value_or(0U), recoveredPlan.get(), 22U, false,
                currentDown && !api_->adapterOperationsPending());
        }
        if (!cleaned) {
            return {.error = WindowsWireGuardAdapterError::CleanupFailure};
        }

        for (const std::uint64_t luid : pending) {
            if (!networkPolicy_->rollback(luid) ||
                !networkPolicy_->release(luid)) {
                return {.error = WindowsWireGuardAdapterError::CleanupFailure};
            }
        }
        // Recovery has just proven every interface down and withdrawn every
        // journaled permit, so no slot owes anything any more. Leaving a slot
        // quarantined here would cost the pool that slot for the lifetime of
        // the process, with nothing left to explain why.
        for (Slot& slot : slots_) {
            slot.luid.reset();
            slot.candidateId.reset();
            slot.configuration.reset();
            slot.handle = InvalidWindowsWireGuardInstanceHandle;
            slot.role = SlotRole::Active;
            slot.reserved = false;
            slot.cancelRequested = false;
        }
        return {};
    } catch (...) {
        return {.error = WindowsWireGuardAdapterError::CleanupFailure};
    }
}

std::vector<WindowsWireGuardInstanceDescriptor>
WindowsWireGuardNtAdapter::instances() const
{
    std::scoped_lock lock(mutex_);
    std::vector<WindowsWireGuardInstanceDescriptor> descriptors;
    descriptors.reserve(slots_.size());
    for (const Slot& slot : slots_) {
        if (slot.handle == InvalidWindowsWireGuardInstanceHandle ||
            slot.adapter == nullptr || !slot.candidateId.has_value() ||
            !slot.luid.has_value()) {
            continue;
        }
        descriptors.push_back({
            .handle = slot.handle,
            .candidateId = *slot.candidateId,
            .interfaceLuid = *slot.luid,
        });
    }
    return descriptors;
}

std::optional<std::string> WindowsWireGuardNtAdapter::candidateId(
    const WindowsWireGuardInstanceHandle handle) const noexcept
{
    try {
        std::scoped_lock lock(mutex_);
        const Slot* slot = findSlotLocked(handle);
        if (slot == nullptr || slot->adapter == nullptr) {
            return std::nullopt;
        }
        return slot->candidateId;
    } catch (...) {
        return std::nullopt;
    }
}

std::optional<std::uint64_t> WindowsWireGuardNtAdapter::interfaceLuid(
    const WindowsWireGuardInstanceHandle handle) const noexcept
{
    try {
        std::scoped_lock lock(mutex_);
        const Slot* slot = findSlotLocked(handle);
        if (slot == nullptr || slot->adapter == nullptr ||
            !slot->candidateId.has_value()) {
            return std::nullopt;
        }
        return slot->luid;
    } catch (...) {
        return std::nullopt;
    }
}

WindowsWireGuardAdapterHealth WindowsWireGuardNtAdapter::health(
    const WindowsWireGuardInstanceHandle handle) noexcept
{
    try {
        std::scoped_lock lock(mutex_);
        Slot* slot = findSlotLocked(handle);
        if (slot == nullptr || slot->adapter == nullptr ||
            !slot->luid.has_value() || !slot->candidateId.has_value()) {
            return {.hardFailure = true, .peerStatisticsAvailable = false};
        }
        return healthLocked(
            *slot,
            slot->role == SlotRole::Standby
                ? StandbyMaximumHandshakeAge
                : configuration_.maximumHandshakeAge,
            slot->role != SlotRole::Standby);
    } catch (...) {
        return {.hardFailure = true, .peerStatisticsAvailable = false};
    }
}

WindowsWireGuardAdapterHealth WindowsWireGuardNtAdapter::healthLocked(
    Slot& slot, const std::chrono::seconds maximumHandshakeAge,
    const bool receiveRequired) noexcept
{
    const WindowsRouteDiagnosticScope routeScope(WindowsRouteReason::NativeObservation, slot.handle);
    try {
        if (slot.adapter == nullptr || !slot.luid.has_value()) {
            return {.hardFailure = true, .peerStatisticsAvailable = false};
        }
        const auto state = api_->state(slot.adapter);
        if (!state.has_value() || !*state || !slot.configuration ||
            !(slot.role == SlotRole::Standby
                  ? networkPolicy_->observeStandby(
                        *slot.luid, *slot.configuration)
                  : slot.role == SlotRole::Active &&
                        networkPolicy_->observe(*slot.luid, *slot.configuration))) {
            diagnostics::record(diagnostics::Event::RoutePresence, {
                {diagnostics::Field::Operation, 2U},
                {diagnostics::Field::RouteReason, 3U}, // aggregate native/policy failure
                {diagnostics::Field::InterfaceLuid, *slot.luid},
                {diagnostics::Field::Epoch, slot.handle},
                {diagnostics::Field::RoleGeneration, windowsRouteDiagnosticContext.roleGeneration},
                {diagnostics::Field::Success, 0U},
                {diagnostics::Field::HardFailure, 1U},
            });
            return {.hardFailure = true, .error = state.has_value() && !*state
                    ? WindowsWireGuardAdapterError::AdapterStateFailure : WindowsWireGuardAdapterError::ObservationFailure,
                .peerStatisticsAvailable = false};
        }
        WindowsWireGuardAdapterHealth result{
            .engineHealthy = true,
            .receiveRequired = receiveRequired,
            .peerStatisticsAvailable = false,
        };
        std::optional<WireGuardNtPeerStatistics> statistics;
        try { statistics = api_->peerStatistics(slot.adapter); }
        catch (...) { /* Failed statistics are unknown, never a native path failure. */ }
        if (statistics.has_value()) {
            slot.lastPeerStatistics = statistics;
            result.peerStatisticsAvailable = true;
        }
        if (!slot.lastPeerStatistics) return result;
        // Preserve the exact slot's counters through an unavailable read.
        // Consumers must inspect peerStatisticsAvailable before interpreting
        // an unchanged sample as a live RX observation or an RX stall.
        result.rxBytes = slot.lastPeerStatistics->rxBytes;
        result.txBytes = slot.lastPeerStatistics->txBytes;
        result.rxObserved = result.rxBytes != 0U;
        result.counterIdentity = traffic::TrafficCounterIdentity{
            .provenance =
                traffic::TrafficCounterProvenance::WireGuardPeer,
            .epoch = trafficEpochDigest(
                "devour.wgnt.counter.v1",
                {slot.handle, *slot.luid}),
        };
        if (!statistics) return result;
        result.peerHandshakeTimestamp = statistics->lastHandshakeWindowsFileTime;
        const std::uint64_t now = currentWindowsFileTime();
        const auto maximumAgeSeconds = static_cast<std::uint64_t>(
            maximumHandshakeAge.count());
        const std::uint64_t maximumAge =
            maximumAgeSeconds * WindowsFileTimeTicksPerSecond;
        result.nativeAuthenticated =
            statistics->lastHandshakeWindowsFileTime != 0U &&
            statistics->lastHandshakeWindowsFileTime <= now &&
            now - statistics->lastHandshakeWindowsFileTime <= maximumAge;
        result.handshakeAgeBucket = static_cast<std::uint8_t>(statistics->lastHandshakeWindowsFileTime == 0U ? 1U
            : statistics->lastHandshakeWindowsFileTime > now ? 4U
            : result.nativeAuthenticated ? 2U : 3U);
        return result;
    } catch (...) {
        return {.hardFailure = true, .peerStatisticsAvailable = false};
    }
}

WindowsWireGuardAdapterResult
WindowsWireGuardNtAdapter::failAndCleanupLocked(
    Slot& slot, const WindowsWireGuardAdapterError error) noexcept
{
    const WindowsRouteDiagnosticScope routeScope(error == WindowsWireGuardAdapterError::None
        ? WindowsRouteReason::AdapterDestroy : WindowsRouteReason::ActivationFailure, slot.handle);
    if (error != WindowsWireGuardAdapterError::None) {
        // Preserve the activation stage before teardown can replace it with a
        // cleanup error. Numeric categories never contain native configuration.
        diagnostics::record(diagnostics::Event::RuntimeFailure, {
            {diagnostics::Field::AdapterError, static_cast<std::uint64_t>(error)},
            {diagnostics::Field::Protocol, static_cast<std::uint64_t>(ProtocolEngineKind::WireGuard) + 1U},
        });
    }
    bool cleaned = true;
    const auto luid = slot.luid;
    const auto payloadPlan = luid ? networkPolicy_->currentPayloadPlan(*luid) : nullptr;
    if (luid.has_value()) {
        cleaned = networkPolicy_->rollback(*luid) && cleaned;
        if (!cleaned && networkPolicy_->hasReplacementDebt(*luid)) {
            return {.error = WindowsWireGuardAdapterError::CleanupFailure};
        }
    }
    bool down = true;
    bool downPending = false;
    if (slot.adapter != nullptr) {
        recordAdapterRouteWithdrawal(luid.value_or(0U), payloadPlan.get(), 20U, true, false);
        down = api_->setState(slot.adapter, false);
        downPending = !down && api_->adapterStateOperationPending(slot.adapter);
        // The handle is closed either way. WireGuardNT destroys an adapter it
        // created once the last handle goes, so a retry has no interface left
        // to bring down and may withdraw the permits it still owes.
        api_->closeAdapter(slot.adapter);
        recordAdapterRouteWithdrawal(luid.value_or(0U), payloadPlan.get(), 20U, false,
            down && !api_->adapterOperationsPending());
    }
    slot.adapter = nullptr;
    slot.candidateId.reset();
    slot.configuration.reset();
    slot.lastPeerStatistics.reset();
    slot.reserved = false;
    slot.cancelRequested = false;
    cleaned = (down || downPending) && cleaned;
    // A rejected DOWN retains the interface exemption. An exact deferred DOWN
    // has a different owner: its worker and the dependent close keep the native
    // handle alive, and route rollback below must already have succeeded.
    // An overdue exact-handle DOWN may finish in its worker. After successful
    // route/DNS rollback, release removes interface addresses and its exemption;
    // the independent global block remains owned by the protection coordinator.
    if (luid.has_value() && (down || (downPending && cleaned))) {
        cleaned = networkPolicy_->release(*luid) && cleaned;
    }
    const bool nativePending = api_->adapterOperationsPending();
    // closeAdapter hands an overdue exact-handle close to its native worker.
    // DOWN plus successful policy release is already a complete user-visible
    // teardown; that independent PnP wait must not retain the session or its
    // protection. Actual network cleanup failures remain addressable below.
    if (!cleaned) {
        // Cleanup is unfinished, so the slot keeps its handle and its LUID.
        // Forgetting them would make the next `destroy(handle)` answer "already
        // gone" for work that is still owed, and turn the caller's retry into a
        // false success. The instance is no longer live — `instances()` and
        // `health()` both refuse it, and the leg counts as unowned, so nothing
        // new may be built on it — but it stays addressable until the release
        // it owes actually goes through.
        return {.error = nativePending ? WindowsWireGuardAdapterError::AdapterOperationTimedOut :
            WindowsWireGuardAdapterError::CleanupFailure};
    }
    slot.luid.reset();
    slot.handle = InvalidWindowsWireGuardInstanceHandle;
    slot.role = SlotRole::Active;
    return {.error = error};
}

std::string_view windowsWireGuardAdapterErrorCode(
    const WindowsWireGuardAdapterError error) noexcept
{
    switch (error) {
    case WindowsWireGuardAdapterError::None:
        return "none";
    case WindowsWireGuardAdapterError::AlreadyActive:
        return "already_active";
    case WindowsWireGuardAdapterError::BackendUnavailable:
        return "backend_unavailable";
    case WindowsWireGuardAdapterError::InvalidConfiguration:
        return "invalid_configuration";
    case WindowsWireGuardAdapterError::EndpointResolutionFailure:
        return "endpoint_resolution_failure";
    case WindowsWireGuardAdapterError::EngineExited:
        return "engine_exited";
    case WindowsWireGuardAdapterError::EngineStartFailure:
        return "engine_start_failure";
    case WindowsWireGuardAdapterError::SharedDriverUpgradeRequired:
        return "driver_upgrade_required";
    case WindowsWireGuardAdapterError::ConnectDeadlineExceeded:
        return "connect_deadline_exceeded";
    case WindowsWireGuardAdapterError::Unauthorized:
        return "unauthorized";
    case WindowsWireGuardAdapterError::CertificatePinFailure:
        return "certificate_pin_failure";
    case WindowsWireGuardAdapterError::EgressProbeFailed:
        return "egress_probe_failed";
    case WindowsWireGuardAdapterError::XrayProbeConnectFailure:
        return "xray_probe_connect_failed";
    case WindowsWireGuardAdapterError::XrayProbeSendFailure:
        return "xray_probe_send_failed";
    case WindowsWireGuardAdapterError::XrayProbeReceiveFailure:
        return "xray_probe_receive_failed";
    case WindowsWireGuardAdapterError::XrayProbeTlsFailure:
        return "xray_probe_tls_failed";
    case WindowsWireGuardAdapterError::XrayProbeProxyFailure:
        return "xray_probe_proxy_failed";
    case WindowsWireGuardAdapterError::XrayProbeInvalidResponse:
        return "xray_probe_response_invalid";
    case WindowsWireGuardAdapterError::AdapterOperationTimedOut:
        return "adapter_operation_timeout";
    case WindowsWireGuardAdapterError::RetirementDebt:
        return "userspace_retirement_debt";
    case WindowsWireGuardAdapterError::ForeignVpnFullTunnel:
        return "foreign_vpn_full_tunnel";
    case WindowsWireGuardAdapterError::ForeignVpnInventoryUnavailable:
        return "foreign_vpn_inventory_unavailable";
    case WindowsWireGuardAdapterError::NativePackingFailure:
        return "native_packing_failure";
    case WindowsWireGuardAdapterError::AdapterCreationFailure:
        return "adapter_creation_failure";
    case WindowsWireGuardAdapterError::ConfigurationFailure:
        return "configuration_failure";
    case WindowsWireGuardAdapterError::NetworkGuardFailure:
        return "network_guard_failure";
    case WindowsWireGuardAdapterError::AdapterStateFailure:
        return "adapter_state_failure";
    case WindowsWireGuardAdapterError::NetworkCommitFailure:
        return "network_commit_failure";
    case WindowsWireGuardAdapterError::ObservationFailure:
        return "observation_failure";
    case WindowsWireGuardAdapterError::CleanupFailure:
        return "cleanup_failure";
    }
    return "unknown";
}

std::uint64_t windowsWireGuardAdapterDiagnosticCode(
    const std::string_view errorCode) noexcept
{
    if (errorCode.empty()) return 0U;
    for (unsigned int index = 0U;
         index <= static_cast<unsigned int>(WindowsWireGuardAdapterError::ForeignVpnInventoryUnavailable);
         ++index) {
        if (errorCode == windowsWireGuardAdapterErrorCode(
                static_cast<WindowsWireGuardAdapterError>(index))) {
            return index;
        }
    }
    return 65535U;
}

} // namespace devour::agent

#endif
