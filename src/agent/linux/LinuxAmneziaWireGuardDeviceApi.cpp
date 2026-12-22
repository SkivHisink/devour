#include "agent/linux/LinuxAmneziaWireGuardDeviceApi.h"

#include "agent/linux/LinuxAmneziaWireGuardUapi.h"
#include "agent/linux/LinuxTunnelInterfaceApi.h"

#include <arpa/inet.h>
#include <fcntl.h>
#include <net/if.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>

#include <algorithm>
#include <array>
#include <charconv>
#include <chrono>
#include <cerrno>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <limits>
#include <memory>
#include <optional>
#include <ranges>
#include <span>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace devour::agent {
namespace {

constexpr std::size_t MaximumUapiResponseBytes = 64U * 1024U;
constexpr char UapiDirectory[] = "/var/run/amneziawg";

class FileDescriptor final {
public:
    explicit FileDescriptor(const int descriptor = -1) noexcept
        : descriptor_(descriptor)
    {
    }
    FileDescriptor(const FileDescriptor&) = delete;
    FileDescriptor& operator=(const FileDescriptor&) = delete;
    ~FileDescriptor()
    {
        if (descriptor_ >= 0) {
            (void)close(descriptor_);
        }
    }
    [[nodiscard]] int get() const noexcept { return descriptor_; }
    [[nodiscard]] explicit operator bool() const noexcept
    {
        return descriptor_ >= 0;
    }

private:
    int descriptor_{-1};
};

[[nodiscard]] LinuxUserspaceProcessConfiguration processConfiguration(
    const LinuxAmneziaWireGuardDeviceApiConfiguration& configuration)
{
    return {
        .executablePath = configuration.executablePath,
        .expectedSha256 = configuration.expectedSha256,
        .arguments = {"-f", configuration.interfaceName},
        .configurationFileExtension = {},
        .readyLogMarkers = {"UAPI listener started"},
        .startupTimeout = configuration.startupTimeout,
        .readyImpliesAuthenticated = false,
        .ownedTunnelInterface = configuration.interfaceName,
    };
}

[[nodiscard]] std::string socketPath(const std::string& interfaceName)
{
    return std::string(UapiDirectory) + "/" + interfaceName + ".sock";
}

using UapiSocketIdentity = std::pair<dev_t, ino_t>;

[[nodiscard]] std::optional<UapiSocketIdentity> rootOwnedSocketIdentity(const std::string& path) noexcept
{
    struct stat directory {};
    struct stat state {};
    if (lstat(UapiDirectory, &directory) != 0 || !S_ISDIR(directory.st_mode) ||
        directory.st_uid != 0U || (directory.st_mode & (S_IWGRP | S_IWOTH)) != 0U ||
        lstat(path.c_str(), &state) != 0 ||
        !S_ISSOCK(state.st_mode) || state.st_uid != 0U || (state.st_mode & 077U) != 0U) return std::nullopt;
    return UapiSocketIdentity(state.st_dev, state.st_ino);
}

[[nodiscard]] timeval timeoutValue(
    const std::chrono::milliseconds timeout) noexcept
{
    const auto seconds =
        std::chrono::duration_cast<std::chrono::seconds>(timeout);
    const auto remainder = timeout - seconds;
    return {
        .tv_sec = static_cast<decltype(timeval::tv_sec)>(seconds.count()),
        .tv_usec = static_cast<decltype(timeval::tv_usec)>(
            std::chrono::duration_cast<std::chrono::microseconds>(remainder)
                .count()),
    };
}

[[nodiscard]] std::optional<profile::SecretBytes> exchange(
    const std::string& path,
    const std::chrono::milliseconds timeout,
    const std::uint32_t expectedProcess,
    const profile::SecretBytes& request) noexcept
{
    try {
        if (expectedProcess == 0U || !rootOwnedSocketIdentity(path) || request.size() == 0U ||
            request.size() > MaximumTypedProtocolConfigurationBytes ||
            path.size() >= sizeof(sockaddr_un::sun_path)) {
            return std::nullopt;
        }
        FileDescriptor descriptor(socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0));
        if (!descriptor) {
            return std::nullopt;
        }
        const timeval value = timeoutValue(timeout);
        if (setsockopt(descriptor.get(), SOL_SOCKET, SO_SNDTIMEO,
                       &value, sizeof(value)) != 0 ||
            setsockopt(descriptor.get(), SOL_SOCKET, SO_RCVTIMEO,
                       &value, sizeof(value)) != 0) {
            return std::nullopt;
        }
        sockaddr_un address{};
        address.sun_family = AF_UNIX;
        std::memcpy(address.sun_path, path.c_str(), path.size() + 1U);
        const auto addressLength = static_cast<socklen_t>(
            offsetof(sockaddr_un, sun_path) + path.size() + 1U);
        if (connect(descriptor.get(),
                    reinterpret_cast<const sockaddr*>(&address),
                    addressLength) != 0) {
            return std::nullopt;
        }
        ucred peer{};
        socklen_t peerSize = sizeof(peer);
        if (getsockopt(descriptor.get(), SOL_SOCKET, SO_PEERCRED, &peer, &peerSize) != 0 ||
            peerSize != sizeof(peer) || peer.uid != 0U || peer.pid <= 0 ||
            static_cast<std::uint32_t>(peer.pid) != expectedProcess) return std::nullopt;

        std::size_t offset = 0U;
        while (offset < request.size()) {
            const ssize_t written = send(
                descriptor.get(), request.bytes().data() + offset,
                request.size() - offset, MSG_NOSIGNAL);
            if (written <= 0) {
                return std::nullopt;
            }
            offset += static_cast<std::size_t>(written);
        }

        std::vector<std::uint8_t> response;
        response.reserve(4096U);
        std::array<std::uint8_t, 2048U> buffer{};
        while (response.size() <= MaximumUapiResponseBytes) {
            const ssize_t received = recv(
                descriptor.get(), buffer.data(), buffer.size(), 0);
            if (received <= 0) {
                return std::nullopt;
            }
            response.insert(
                response.end(), buffer.begin(),
                buffer.begin() + received);
            if (response.size() >= 2U &&
                response[response.size() - 2U] == '\n' &&
                response.back() == '\n') {
                return profile::SecretBytes(std::move(response));
            }
        }
        return std::nullopt;
    } catch (...) {
        return std::nullopt;
    }
}

[[nodiscard]] const profile::SecretBytes& uapiReadRequest()
{
    static const profile::SecretBytes request(
        std::vector<std::uint8_t>{'g', 'e', 't', '=', '1', '\n', '\n'});
    return request;
}

[[nodiscard]] bool successfulSetResponse(
    const profile::SecretBytes& response) noexcept
{
    static constexpr std::array<std::uint8_t, 9U> Expected{
        'e', 'r', 'r', 'n', 'o', '=', '0', '\n', '\n',
    };
    return std::ranges::equal(response.bytes(), Expected);
}

template <typename Unsigned>
[[nodiscard]] bool parseUnsigned(
    const std::string_view value, Unsigned& output) noexcept
{
    static_assert(std::is_unsigned_v<Unsigned>);
    if (value.empty()) {
        return false;
    }
    Unsigned parsed{};
    const auto result = std::from_chars(
        value.data(), value.data() + value.size(), parsed);
    if (result.ec != std::errc{} ||
        result.ptr != value.data() + value.size()) {
        return false;
    }
    output = parsed;
    return true;
}

[[nodiscard]] std::optional<std::array<std::uint8_t, WireGuardKeyBytes>>
parseKey(const std::string_view value) noexcept
{
    if (value.size() != WireGuardKeyBytes * 2U) {
        return std::nullopt;
    }
    const auto nibble = [](const char character) -> int {
        if (character >= '0' && character <= '9') {
            return character - '0';
        }
        if (character >= 'a' && character <= 'f') {
            return character - 'a' + 10;
        }
        return -1;
    };
    std::array<std::uint8_t, WireGuardKeyBytes> output{};
    for (std::size_t index = 0U; index < output.size(); ++index) {
        const int high = nibble(value[index * 2U]);
        const int low = nibble(value[index * 2U + 1U]);
        if (high < 0 || low < 0) {
            return std::nullopt;
        }
        output[index] = static_cast<std::uint8_t>((high << 4) | low);
    }
    return output;
}

[[nodiscard]] bool validKeyText(const std::string_view value) noexcept
{
    return value.size() == WireGuardKeyBytes * 2U &&
        std::ranges::all_of(value, [](const char character) {
            return (character >= '0' && character <= '9') ||
                (character >= 'a' && character <= 'f');
        });
}

[[nodiscard]] std::optional<WireGuardIpAddress> parseAddress(
    const std::string_view value) noexcept
{
    if (value.empty() || value.size() >= INET6_ADDRSTRLEN) {
        return std::nullopt;
    }
    const std::string text(value);
    WireGuardIpAddress output;
    if (inet_pton(AF_INET, text.c_str(), output.bytes.data()) == 1) {
        output.family = WireGuardAddressFamily::Ipv4;
    } else if (inet_pton(AF_INET6, text.c_str(), output.bytes.data()) == 1) {
        output.family = WireGuardAddressFamily::Ipv6;
    } else {
        return std::nullopt;
    }
    return output;
}

[[nodiscard]] std::optional<WireGuardEndpoint> parseEndpoint(
    const std::string_view value) noexcept
{
    std::string_view addressText;
    std::string_view portText;
    if (value.starts_with('[')) {
        const std::size_t closing = value.find(']');
        if (closing == std::string_view::npos || closing + 2U > value.size() ||
            value[closing + 1U] != ':') {
            return std::nullopt;
        }
        addressText = value.substr(1U, closing - 1U);
        portText = value.substr(closing + 2U);
    } else {
        const std::size_t separator = value.rfind(':');
        if (separator == std::string_view::npos ||
            value.find(':') != separator) {
            return std::nullopt;
        }
        addressText = value.substr(0U, separator);
        portText = value.substr(separator + 1U);
    }
    auto address = parseAddress(addressText);
    std::uint16_t port = 0U;
    if (!address || !parseUnsigned(portText, port) || port == 0U ||
        !isValidWireGuardEndpointAddress(*address)) {
        return std::nullopt;
    }
    return WireGuardEndpoint{.address = *address, .port = port};
}

[[nodiscard]] std::optional<WireGuardIpPrefix> parsePrefix(
    const std::string_view value) noexcept
{
    const std::size_t separator = value.rfind('/');
    if (separator == std::string_view::npos) {
        return std::nullopt;
    }
    auto address = parseAddress(value.substr(0U, separator));
    std::uint8_t prefix = 0U;
    if (!address ||
        !parseUnsigned(value.substr(separator + 1U), prefix) ||
        prefix > (address->family == WireGuardAddressFamily::Ipv4
                      ? 32U
                      : 128U)) {
        return std::nullopt;
    }
    return WireGuardIpPrefix{.address = *address, .prefixLength = prefix};
}

struct SeenFields {
    bool listenPort{false};
    bool firewallMark{false};
    bool publicKey{false};
    bool endpoint{false};
    bool handshake{false};
    bool receiveBytes{false};
    bool transmitBytes{false};
    bool errnoValue{false};
};

[[nodiscard]] std::optional<LinuxWireGuardDeviceSnapshot> parseSnapshot(
    const std::string& interfaceName,
    const profile::SecretBytes& response) noexcept
{
    try {
        if (response.size() < 9U || response.size() > MaximumUapiResponseBytes ||
            response.bytes()[response.size() - 2U] != '\n' ||
            response.bytes().back() != '\n') {
            return std::nullopt;
        }
        LinuxWireGuardDeviceSnapshot snapshot{
            .interfaceName = interfaceName,
            .firewallMark = 0U,
            .listenPort = 0U,
            .peerPublicKey = {},
            .endpoint = {},
            .allowedNetworks = {},
            .latestHandshakeUnixSeconds = 0,
            .receiveBytes = 0U,
            .transmitBytes = 0U,
        };
        SeenFields seen;
        const char* const first = reinterpret_cast<const char*>(
            response.bytes().data());
        std::string_view input(first, response.size());
        std::size_t offset = 0U;
        while (offset < input.size()) {
            const std::size_t end = input.find('\n', offset);
            if (end == std::string_view::npos) {
                return std::nullopt;
            }
            const std::string_view line = input.substr(offset, end - offset);
            offset = end + 1U;
            if (line.empty()) {
                return offset == input.size() && seen.publicKey &&
                        seen.endpoint && seen.handshake &&
                        seen.receiveBytes && seen.transmitBytes &&
                        seen.errnoValue &&
                        !snapshot.allowedNetworks.empty()
                    ? std::optional<LinuxWireGuardDeviceSnapshot>{
                          std::move(snapshot)}
                    : std::nullopt;
            }
            const std::size_t separator = line.find('=');
            if (separator == std::string_view::npos) {
                return std::nullopt;
            }
            const std::string_view key = line.substr(0U, separator);
            const std::string_view value = line.substr(separator + 1U);
            if (key == "private_key" || key == "preshared_key") {
                // Never decode, copy, return, or journal secret device keys.
                if (!validKeyText(value)) {
                    return std::nullopt;
                }
            } else if (key == "listen_port") {
                if (seen.listenPort ||
                    !parseUnsigned(value, snapshot.listenPort)) {
                    return std::nullopt;
                }
                seen.listenPort = true;
            } else if (key == "fwmark") {
                if (seen.firewallMark ||
                    !parseUnsigned(value, snapshot.firewallMark)) {
                    return std::nullopt;
                }
                seen.firewallMark = true;
            } else if (key == "public_key") {
                auto parsed = parseKey(value);
                if (seen.publicKey || !parsed) {
                    return std::nullopt;
                }
                snapshot.peerPublicKey = *parsed;
                seen.publicKey = true;
            } else if (key == "endpoint") {
                auto parsed = parseEndpoint(value);
                if (seen.endpoint || !parsed) {
                    return std::nullopt;
                }
                snapshot.endpoint = *parsed;
                seen.endpoint = true;
            } else if (key == "last_handshake_time_sec") {
                std::uint64_t parsed = 0U;
                if (seen.handshake || !parseUnsigned(value, parsed) ||
                    parsed > static_cast<std::uint64_t>(
                        (std::numeric_limits<std::int64_t>::max)())) {
                    return std::nullopt;
                }
                snapshot.latestHandshakeUnixSeconds =
                    static_cast<std::int64_t>(parsed);
                seen.handshake = true;
            } else if (key == "rx_bytes") {
                if (seen.receiveBytes ||
                    !parseUnsigned(value, snapshot.receiveBytes)) {
                    return std::nullopt;
                }
                seen.receiveBytes = true;
            } else if (key == "tx_bytes") {
                if (seen.transmitBytes ||
                    !parseUnsigned(value, snapshot.transmitBytes)) {
                    return std::nullopt;
                }
                seen.transmitBytes = true;
            } else if (key == "allowed_ip") {
                auto parsed = parsePrefix(value);
                if (!parsed || snapshot.allowedNetworks.size() >=
                                   MaximumWireGuardAllowedNetworks ||
                    std::ranges::find(snapshot.allowedNetworks, *parsed) !=
                        snapshot.allowedNetworks.end()) {
                    return std::nullopt;
                }
                snapshot.allowedNetworks.push_back(*parsed);
            } else if (key == "errno") {
                if (seen.errnoValue || value != "0") {
                    return std::nullopt;
                }
                seen.errnoValue = true;
            }
        }
        return std::nullopt;
    } catch (...) {
        return std::nullopt;
    }
}

class LinuxAmneziaWireGuardDeviceApi final
    : public ILinuxAmneziaWireGuardDeviceApi {
public:
    LinuxAmneziaWireGuardDeviceApi(
        LinuxAmneziaWireGuardDeviceApiConfiguration configuration,
        std::shared_ptr<ILinuxUserspaceProcessApi> process)
        : configuration_(std::move(configuration))
        , process_(std::move(process))
    {
        if (!isValidLinuxAmneziaWireGuardDeviceApiConfiguration(
                configuration_) || !process_) {
            throw std::invalid_argument(
                "invalid Linux AmneziaWG device API composition");
        }
    }

    ~LinuxAmneziaWireGuardDeviceApi() override
    {
        if (token_) {
            (void)process_->stop(*token_);
        }
    }

    bool createInterface(const std::string& interfaceName) override
    {
        std::scoped_lock lock(mutex_);
        if (interfaceName != configuration_.interfaceName || token_ ||
            if_nametoindex(interfaceName.c_str()) != 0U) {
            return false;
        }
        const std::string path = socketPath(interfaceName);
        struct stat socketState {};
        // The engine can replace a stale socket during UAPI startup. Do not
        // launch it if that pathname already exists with unknown ownership.
        if (lstat(path.c_str(), &socketState) == 0 || errno != ENOENT) return false;
        static constexpr std::string_view ControllerSentinel =
            "devour-amneziawg-controller-v1";
        std::vector<std::uint8_t> sentinel(
            ControllerSentinel.begin(), ControllerSentinel.end());
        auto started = process_->start(
            processConfiguration(configuration_),
            profile::SecretBytes(std::move(sentinel)));
        const auto owned = findLinuxOwnedTunnelLink(interfaceName);
        const auto socketIdentity = rootOwnedSocketIdentity(path);
        if (!started || !started->started() || !owned ||
            !socketIdentity || !exchange(path, configuration_.uapiTimeout,
                process_->trafficJournalProcess(), uapiReadRequest()) ||
            rootOwnedSocketIdentity(path) != socketIdentity) {
            if (started && started->started()) {
                (void)process_->stop(started->token);
            }
            return false;
        }
        token_ = started->token;
        socketIdentity_ = socketIdentity;
        linkIdentity_ = owned;
        return true;
    }

    bool applyConfiguration(
        const std::string& interfaceName,
        const std::uint32_t firewallMark,
        const WireGuardEndpoint& resolvedEndpoint,
        const AmneziaWireGuardConfiguration& configuration) override
    {
        std::scoped_lock lock(mutex_);
        if (!live(interfaceName)) {
            return false;
        }
        try {
            const auto request = renderLinuxAmneziaWireGuardUapiSet(
                configuration, resolvedEndpoint, firewallMark);
            const auto response = exchange(
                socketPath(interfaceName), configuration_.uapiTimeout,
                process_->trafficJournalProcess(),
                request);
            return response && successfulSetResponse(*response);
        } catch (...) {
            return false;
        }
    }

    bool setPeerKeepalive(const std::string& interfaceName,
        const std::array<std::uint8_t, WireGuardKeyBytes>& peerKey, const std::uint16_t interval) override
    {
        std::scoped_lock lock(mutex_);
        if (!live(interfaceName)) return false;
        const auto request = renderLinuxAmneziaWireGuardUapiKeepalive(peerKey, interval);
        const auto response = exchange(socketPath(interfaceName), configuration_.uapiTimeout,
            process_->trafficJournalProcess(), request);
        return response && successfulSetResponse(*response);
    }

    std::optional<LinuxWireGuardDeviceSnapshot> observe(
        const std::string& interfaceName) override
    {
        std::scoped_lock lock(mutex_);
        if (!live(interfaceName)) {
            return std::nullopt;
        }
        const auto response = exchange(
            socketPath(interfaceName), configuration_.uapiTimeout,
            process_->trafficJournalProcess(), uapiReadRequest());
        return response ? parseLinuxAmneziaWireGuardUapiSnapshot(
                              interfaceName, *response)
                        : std::nullopt;
    }

    bool clearConfiguration(const std::string& interfaceName) override
    {
        std::scoped_lock lock(mutex_);
        if (interfaceName != configuration_.interfaceName) {
            return false;
        }
        const auto links = inspectLinuxTunnelLinks(std::chrono::steady_clock::now() + std::chrono::seconds(2));
        if (!links) return false;
        const auto link = std::ranges::find(*links, interfaceName, &LinuxOwnedLink::name);
        if (link == links->end()) return true;
        if (!hasLinuxTunnelLinkReceipt(*link)) return true; // Removal reports the preserved link.
        // Recovery can have an owned persistent TUN with no live engine.
        // removeInterface retires any pending child before deleting the link.
        if (!token_) return true;
        if (!live(interfaceName)) {
            return false;
        }
        const auto request = renderLinuxAmneziaWireGuardUapiClear();
        const auto response = exchange(
            socketPath(interfaceName), configuration_.uapiTimeout,
            process_->trafficJournalProcess(), request);
        return response && successfulSetResponse(*response);
    }

    bool removeInterface(const std::string& interfaceName) override
    {
        std::scoped_lock lock(mutex_);
        if (interfaceName != configuration_.interfaceName) {
            return false;
        }
        const bool stopped = token_ ? process_->stop(*token_) : process_->stopAll();
        if (!stopped) return false;
        token_.reset();
        linkIdentity_.reset();
        const auto deadline = std::chrono::steady_clock::now() +
            configuration_.uapiTimeout;
        const bool removed = removeLinuxOwnedTunnelLink(interfaceName, deadline);
        const std::string path = socketPath(interfaceName);
        struct stat state {};
        if (lstat(path.c_str(), &state) != 0 && errno == ENOENT) {
            socketIdentity_.reset();
            return removed;
        }
        if (!socketIdentity_ || rootOwnedSocketIdentity(path) != socketIdentity_ ||
            unlink(path.c_str()) != 0) return false;
        socketIdentity_.reset();
        return removed;
    }

private:
    [[nodiscard]] bool live(const std::string& interfaceName) const noexcept
    {
        if (interfaceName != configuration_.interfaceName || !token_ ||
            !linkIdentity_ || findLinuxOwnedTunnelLink(interfaceName) != linkIdentity_ || !socketIdentity_) {
            return false;
        }
        const std::string path = socketPath(interfaceName);
        if (rootOwnedSocketIdentity(path) != socketIdentity_) return false;
        const auto health = process_->health(*token_);
        return health.alive && health.ready;
    }

    LinuxAmneziaWireGuardDeviceApiConfiguration configuration_;
    std::shared_ptr<ILinuxUserspaceProcessApi> process_;
    std::optional<std::uint64_t> token_;
    std::optional<UapiSocketIdentity> socketIdentity_;
    std::optional<LinuxOwnedLink> linkIdentity_;
    mutable std::mutex mutex_;
};

} // namespace

bool isValidLinuxAmneziaWireGuardDeviceApiConfiguration(
    const LinuxAmneziaWireGuardDeviceApiConfiguration& configuration)
    noexcept
{
    try {
        return configuration.interfaceName ==
                LinuxAmneziaWireGuardInterfaceName &&
            configuration.uapiTimeout >= std::chrono::milliseconds(250) &&
            configuration.uapiTimeout <= std::chrono::seconds(10) &&
            isValidLinuxUserspaceProcessConfiguration(
                processConfiguration(configuration));
    } catch (...) {
        return false;
    }
}

std::optional<LinuxWireGuardDeviceSnapshot>
parseLinuxAmneziaWireGuardUapiSnapshot(
    const std::string& interfaceName,
    const profile::SecretBytes& response) noexcept
{
    if (interfaceName != LinuxAmneziaWireGuardInterfaceName) {
        return std::nullopt;
    }
    return parseSnapshot(interfaceName, response);
}

std::shared_ptr<ILinuxAmneziaWireGuardDeviceApi>
makeLinuxAmneziaWireGuardDeviceApi(
    LinuxAmneziaWireGuardDeviceApiConfiguration configuration,
    std::shared_ptr<ILinuxUserspaceProcessApi> process)
{
    return std::make_shared<LinuxAmneziaWireGuardDeviceApi>(
        std::move(configuration), std::move(process));
}

} // namespace devour::agent
