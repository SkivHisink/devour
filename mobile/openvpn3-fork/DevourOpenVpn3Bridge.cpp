#include "mobile/openvpn3-fork/DevourOpenVpn3Bridge.h"

#include "agent/TypedProtocolConfigurations.h"

#include <client/ovpncli.hpp>
#include <openvpn/tun/layer.hpp>

#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <limits>
#include <memory>
#include <mutex>
#include <optional>
#include <ranges>
#include <span>
#include <sstream>
#include <string>
#include <string_view>
#include <thread>
#include <unordered_map>
#include <utility>
#include <vector>

#ifdef _WIN32
#include <Ws2tcpip.h>
#else
#include <arpa/inet.h>
#include <sys/socket.h>
#endif

namespace {

using devour::agent::OpenVpnConfiguration;
using devour::agent::OpenVpnTransport;
using devour::agent::WireGuardAddressFamily;
namespace ClientAPI = openvpn::ClientAPI;

constexpr std::size_t MaximumConfigurationBytes = 128U * 1024U;

void wipe(void* pointer, const std::size_t length) noexcept
{
    if (pointer == nullptr) {
        return;
    }
    volatile auto* bytes = static_cast<volatile std::uint8_t*>(pointer);
    for (std::size_t index = 0U; index < length; ++index) {
        bytes[index] = 0U;
    }
}

void wipeString(std::string& value) noexcept
{
    wipe(value.data(), value.size());
    value.clear();
    value.shrink_to_fit();
}

class WipeStringOnExit final {
  public:
    explicit WipeStringOnExit(std::string& value) noexcept : value_(&value) {}
    WipeStringOnExit(const WipeStringOnExit&) = delete;
    WipeStringOnExit& operator=(const WipeStringOnExit&) = delete;
    ~WipeStringOnExit()
    {
        wipeString(*value_);
    }

  private:
    std::string* value_;
};

[[nodiscard]] bool callbacksValid(const rbov_callbacks* callbacks) noexcept
{
    return callbacks != nullptr &&
        callbacks->struct_size == sizeof(rbov_callbacks) &&
        callbacks->protect_socket != nullptr &&
        callbacks->tun_new != nullptr &&
        callbacks->tun_set_remote != nullptr &&
        callbacks->tun_add_address != nullptr &&
        callbacks->tun_reroute_gateway != nullptr &&
        callbacks->tun_add_route != nullptr &&
        callbacks->tun_exclude_route != nullptr &&
        callbacks->tun_add_dns != nullptr &&
        callbacks->tun_add_search_domain != nullptr &&
        callbacks->tun_set_mtu != nullptr &&
        callbacks->tun_set_allow_family != nullptr &&
        callbacks->tun_establish != nullptr &&
        callbacks->tun_teardown != nullptr && callbacks->event != nullptr;
}

[[nodiscard]] std::optional<std::string> numericAddress(
    const std::uint8_t family,
    const std::array<std::uint8_t, 16U>& bytes) noexcept
{
    char output[INET6_ADDRSTRLEN]{};
    if (family == 4U) {
        if (!std::ranges::all_of(
                std::span(bytes).subspan(4U),
                [](const std::uint8_t byte) { return byte == 0U; }) ||
            inet_ntop(AF_INET, bytes.data(), output, sizeof(output)) ==
                nullptr) {
            return std::nullopt;
        }
    } else if (family == 6U) {
        if (inet_ntop(AF_INET6, bytes.data(), output, sizeof(output)) ==
            nullptr) {
            return std::nullopt;
        }
    } else {
        return std::nullopt;
    }
    return std::string(output);
}

void appendPem(
    std::string& profile,
    const std::string_view label,
    const devour::profile::SecretBytes& value)
{
    profile += '<';
    profile += label;
    profile += ">\n";
    const auto bytes = value.bytes();
    profile.append(
        reinterpret_cast<const char*>(bytes.data()), bytes.size());
    if (profile.empty() || profile.back() != '\n') {
        profile += '\n';
    }
    profile += "</";
    profile += label;
    profile += ">\n";
}

[[nodiscard]] std::string renderProfile(
    const OpenVpnConfiguration& configuration,
    const std::string_view endpoint)
{
    std::ostringstream header;
    header << "client\n"
           << "dev tun\n"
           << "proto "
           << (configuration.transport == OpenVpnTransport::Udp
                   ? "udp"
                   : "tcp-client")
           << "\nremote " << endpoint << ' ' << configuration.endpoint.address.port
           << "\nnobind\n"
           << "remote-cert-tls server\n"
           << "verify-x509-name " << configuration.serverName << " name\n"
           << "tls-version-min 1.2\n"
           << "auth-nocache\n"
           << "auth SHA256\n"
           << "data-ciphers AES-256-GCM:AES-128-GCM:CHACHA20-POLY1305\n"
           << "allow-compression no\n"
           << "tun-mtu " << configuration.mtu << '\n';
    if (configuration.username.has_value()) {
        header << "auth-user-pass\n";
    }
    std::string profile = header.str();
    try {
        appendPem(profile, "ca", configuration.caCertificatePem);
        appendPem(profile, "cert", configuration.clientCertificatePem);
        appendPem(profile, "key", configuration.clientPrivateKeyPem);
        return profile;
    } catch (...) {
        wipeString(profile);
        throw;
    }
}

class Session final : public ClientAPI::OpenVPNClient,
                      public std::enable_shared_from_this<Session> {
  public:
    Session(
        OpenVpnConfiguration configuration,
        std::string endpoint,
        void* context,
        const rbov_callbacks callbacks)
        : configuration_(std::move(configuration)),
          endpoint_(std::move(endpoint)),
          context_(context),
          callbacks_(callbacks)
    {
    }

    ~Session() override
    {
        stopAndJoin();
        wipeString(endpoint_);
    }

    [[nodiscard]] bool prepare() noexcept
    {
        try {
            std::string profile = renderProfile(configuration_, endpoint_);
            const WipeStringOnExit profileWiper(profile);
            ClientAPI::Config clientConfiguration;
            const WipeStringOnExit contentWiper(clientConfiguration.content);
            clientConfiguration.content = profile;
            clientConfiguration.guiVersion = "Devour 0.2.0";
            clientConfiguration.serverOverride = endpoint_;
            clientConfiguration.portOverride =
                std::to_string(configuration_.endpoint.address.port);
            clientConfiguration.protoOverride =
                configuration_.transport == OpenVpnTransport::Udp
                ? "udp"
                : "tcp";
            clientConfiguration.protoVersionOverride =
                configuration_.endpoint.address.address.family ==
                    WireGuardAddressFamily::Ipv4
                ? 4
                : 6;
            clientConfiguration.connTimeout = 30;
            clientConfiguration.tunPersist = false;
            clientConfiguration.googleDnsFallback = false;
            clientConfiguration.synchronousDnsLookup = true;
            clientConfiguration.compressionMode = "no";
            clientConfiguration.allowUnusedAddrFamilies = "no";
            clientConfiguration.allowLocalLanAccess = false;
            clientConfiguration.dco = false;
#ifdef OPENVPN_PLATFORM_ANDROID
            clientConfiguration.enableRouteEmulation = true;
#endif
            const ClientAPI::EvalConfig evaluation =
                eval_config(clientConfiguration);
            if (evaluation.error || evaluation.externalPki ||
                evaluation.privateKeyPasswordRequired ||
                evaluation.autologin == configuration_.username.has_value()) {
                return false;
            }
            if (configuration_.username.has_value()) {
                ClientAPI::ProvideCreds credentials;
                credentials.username = *configuration_.username;
                const WipeStringOnExit usernameWiper(credentials.username);
                const WipeStringOnExit passwordWiper(credentials.password);
                const auto password = configuration_.password->bytes();
                credentials.password.assign(
                    reinterpret_cast<const char*>(password.data()),
                    password.size());
                const ClientAPI::Status status = provide_creds(credentials);
                if (status.error) {
                    return false;
                }
            }
            prepared_.store(true, std::memory_order_release);
            return true;
        } catch (...) {
            return false;
        }
    }

    [[nodiscard]] bool start() noexcept
    {
        if (!prepared_.load(std::memory_order_acquire) || worker_.joinable()) {
            return false;
        }
        try {
            active_.store(true, std::memory_order_release);
            worker_ = std::thread([self = shared_from_this()] {
                try {
                    const ClientAPI::Status status = self->connect();
                    if (status.error &&
                        !self->stopping_.load(std::memory_order_acquire)) {
                        self->callbacks_.event(
                            self->context_, RBOV_EVENT_ERROR);
                    }
                } catch (...) {
                    if (!self->stopping_.load(std::memory_order_acquire)) {
                        self->callbacks_.event(
                            self->context_, RBOV_EVENT_ERROR);
                    }
                }
                self->connected_.store(false, std::memory_order_release);
                self->active_.store(false, std::memory_order_release);
            });
            return true;
        } catch (...) {
            active_.store(false, std::memory_order_release);
            return false;
        }
    }

    void stopAndJoin() noexcept
    {
        stopping_.store(true, std::memory_order_release);
        try {
            stop();
        } catch (...) {
        }
        if (worker_.joinable() &&
            worker_.get_id() != std::this_thread::get_id()) {
            worker_.join();
        }
        connected_.store(false, std::memory_order_release);
        active_.store(false, std::memory_order_release);
    }

    [[nodiscard]] bool healthy() const noexcept
    {
        return active_.load(std::memory_order_acquire) &&
            !stopping_.load(std::memory_order_acquire);
    }

    [[nodiscard]] bool connected() const noexcept
    {
        return connected_.load(std::memory_order_acquire) && healthy();
    }

    bool socket_protect(
        const openvpn_io::detail::socket_type socket,
        std::string remote,
        const bool) override
    {
        const bool exact = remote == endpoint_;
        wipeString(remote);
        return exact && socket >= 0 &&
            callbacks_.protect_socket(context_, static_cast<int32_t>(socket)) ==
            1;
    }

    bool tun_builder_new() override
    {
        return callbacks_.tun_new(context_) == 1;
    }

    bool tun_builder_set_layer(const int layer) override
    {
        // NetworkExtension/VpnService cannot provide an Ethernet/TAP layer.
        // TunBuilder receives Layer::value() (3 for TUN), not the enum's
        // internal ordinal (currently 2 because NONE precedes L2 and L3).
        return layer ==
            openvpn::Layer(openvpn::Layer::OSI_LAYER_3).value();
    }

    bool tun_builder_set_remote_address(
        const std::string& address,
        const bool ipv6) override
    {
        return address == endpoint_ &&
            callbacks_.tun_set_remote(
                context_, address.c_str(), ipv6 ? 1 : 0) == 1;
    }

    bool tun_builder_add_address(
        const std::string& address,
        const int prefixLength,
        const std::string& gateway,
        const bool ipv6,
        const bool net30) override
    {
        const int maximum = ipv6 ? 128 : 32;
        return prefixLength >= 0 && prefixLength <= maximum &&
            callbacks_.tun_add_address(
                context_, address.c_str(), prefixLength, gateway.c_str(),
                ipv6 ? 1 : 0, net30 ? 1 : 0) == 1;
    }

    bool tun_builder_reroute_gw(
        const bool ipv4,
        const bool ipv6,
        const unsigned int flags) override
    {
        return callbacks_.tun_reroute_gateway(
                   context_, ipv4 ? 1 : 0, ipv6 ? 1 : 0, flags) == 1;
    }

    bool tun_builder_add_route(
        const std::string& address,
        const int prefixLength,
        const int metric,
        const bool ipv6) override
    {
        return callbacks_.tun_add_route(
                   context_, address.c_str(), prefixLength, metric,
                   ipv6 ? 1 : 0) == 1;
    }

    bool tun_builder_exclude_route(
        const std::string& address,
        const int prefixLength,
        const int metric,
        const bool ipv6) override
    {
        return callbacks_.tun_exclude_route(
                   context_, address.c_str(), prefixLength, metric,
                   ipv6 ? 1 : 0) == 1;
    }

    bool tun_builder_set_dns_options(
        const openvpn::DnsOptions& dns) override
    {
        for (const auto& [priority, server] : dns.servers) {
            static_cast<void>(priority);
            if (server.transport != openvpn::DnsServer::Transport::Unset &&
                server.transport != openvpn::DnsServer::Transport::Plain) {
                return false;
            }
            for (const auto& address : server.addresses) {
                if ((address.port != 0U && address.port != 53U) ||
                    callbacks_.tun_add_dns(
                        context_, address.address.c_str()) != 1) {
                    return false;
                }
            }
        }
        for (const auto& domain : dns.search_domains) {
            if (callbacks_.tun_add_search_domain(
                    context_, domain.domain.c_str()) != 1) {
                return false;
            }
        }
        return true;
    }

    bool tun_builder_set_mtu(const int mtu) override
    {
        return mtu >= 1280 && mtu <= 9000 &&
            callbacks_.tun_set_mtu(context_, mtu) == 1;
    }

    bool tun_builder_set_session_name(const std::string&) override
    {
        return true;
    }

    bool tun_builder_set_allow_family(const int af, const bool allow) override
    {
        return (af == AF_INET || af == AF_INET6) &&
            callbacks_.tun_set_allow_family(
                context_, af, allow ? 1 : 0) == 1;
    }

    int tun_builder_establish() override
    {
        return callbacks_.tun_establish(context_);
    }

    bool tun_builder_persist() override
    {
        return false;
    }

    void tun_builder_teardown(const bool disconnect) override
    {
        callbacks_.tun_teardown(context_, disconnect ? 1 : 0);
    }

    bool pause_on_connection_timeout() override
    {
        return false;
    }

    void event(const ClientAPI::Event& event) override
    {
        if (event.name == "CONNECTED") {
            connected_.store(true, std::memory_order_release);
            callbacks_.event(context_, RBOV_EVENT_CONNECTED);
        } else if (event.name == "DISCONNECTED") {
            connected_.store(false, std::memory_order_release);
            callbacks_.event(context_, RBOV_EVENT_DISCONNECTED);
        } else if (event.fatal) {
            connected_.store(false, std::memory_order_release);
            callbacks_.event(context_, RBOV_EVENT_ERROR);
        }
    }

    void acc_event(const ClientAPI::AppCustomControlMessageEvent&) override
    {
    }

    void log(const ClientAPI::LogInfo&) override
    {
        // OpenVPN logs may contain endpoint/profile identity. The native
        // mobile boundary deliberately emits only fixed-size event codes.
    }

    void external_pki_cert_request(
        ClientAPI::ExternalPKICertRequest& request) override
    {
        request.error = true;
        request.errorText = "external PKI is disabled";
    }

    void external_pki_sign_request(
        ClientAPI::ExternalPKISignRequest& request) override
    {
        request.error = true;
        request.errorText = "external PKI is disabled";
    }

  private:
    OpenVpnConfiguration configuration_;
    std::string endpoint_;
    void* context_{nullptr};
    rbov_callbacks callbacks_{};
    std::thread worker_;
    std::atomic_bool prepared_{false};
    std::atomic_bool active_{false};
    std::atomic_bool connected_{false};
    std::atomic_bool stopping_{false};
};

std::mutex RegistryMutex;
std::unordered_map<std::int32_t, std::shared_ptr<Session>> Registry;
std::atomic<std::int32_t> NextHandle{1};

[[nodiscard]] std::shared_ptr<Session> findSession(
    const std::int32_t handle) noexcept
{
    std::scoped_lock lock(RegistryMutex);
    const auto found = Registry.find(handle);
    return found == Registry.end() ? nullptr : found->second;
}

} // namespace

extern "C" int32_t rbovTurnOn(
    uint8_t* payload,
    const size_t payloadLength,
    const uint8_t endpointFamily,
    uint8_t* endpointBytes,
    const uint16_t endpointPort,
    void* context,
    const rbov_callbacks* callbacks)
{
    std::array<std::uint8_t, 16U> preparedAddress{};
    if (endpointBytes != nullptr) {
        std::ranges::copy_n(endpointBytes, preparedAddress.size(),
                            preparedAddress.begin());
        wipe(endpointBytes, preparedAddress.size());
    }
    if (payload == nullptr || payloadLength == 0U ||
        payloadLength > MaximumConfigurationBytes || endpointBytes == nullptr ||
        context == nullptr || !callbacksValid(callbacks)) {
        wipe(payload, payloadLength);
        wipe(preparedAddress.data(), preparedAddress.size());
        return -1;
    }

    try {
        std::vector<std::uint8_t> copiedPayload(
            payload, payload + payloadLength);
        wipe(payload, payloadLength);
        devour::profile::SecretBytes secret(std::move(copiedPayload));
        auto parsed = devour::agent::parseOpenVpnConfiguration(secret);
        if (!parsed.parsed()) {
            wipe(preparedAddress.data(), preparedAddress.size());
            return -1;
        }
        OpenVpnConfiguration configuration =
            std::move(parsed.configuration.value());
        const auto expectedFamily = endpointFamily == 4U
            ? WireGuardAddressFamily::Ipv4
            : WireGuardAddressFamily::Ipv6;
        if ((endpointFamily != 4U && endpointFamily != 6U) ||
            configuration.endpoint.address.address.family != expectedFamily ||
            configuration.endpoint.address.address.bytes != preparedAddress ||
            configuration.endpoint.address.port != endpointPort) {
            wipe(preparedAddress.data(), preparedAddress.size());
            return -1;
        }
        const auto endpoint = numericAddress(endpointFamily, preparedAddress);
        wipe(preparedAddress.data(), preparedAddress.size());
        if (!endpoint.has_value()) {
            return -1;
        }
        auto session = std::make_shared<Session>(
            std::move(configuration), *endpoint, context, *callbacks);
        if (!session->prepare()) {
            return -1;
        }
        const std::int32_t handle =
            NextHandle.fetch_add(1, std::memory_order_relaxed);
        if (handle <= 0) {
            return -1;
        }
        {
            std::scoped_lock lock(RegistryMutex);
            if (!Registry.emplace(handle, session).second) {
                return -1;
            }
        }
        if (!session->start()) {
            std::scoped_lock lock(RegistryMutex);
            Registry.erase(handle);
            return -1;
        }
        return handle;
    } catch (...) {
        wipe(payload, payloadLength);
        wipe(preparedAddress.data(), preparedAddress.size());
        return -1;
    }
}

extern "C" int32_t rbovHealthy(const int32_t handle)
{
    const auto session = findSession(handle);
    return session != nullptr && session->healthy() ? 1 : 0;
}

extern "C" int32_t rbovConnected(const int32_t handle)
{
    const auto session = findSession(handle);
    return session != nullptr && session->connected() ? 1 : 0;
}

extern "C" void rbovTurnOff(const int32_t handle)
{
    std::shared_ptr<Session> session;
    {
        std::scoped_lock lock(RegistryMutex);
        const auto found = Registry.find(handle);
        if (found == Registry.end()) {
            return;
        }
        session = std::move(found->second);
        Registry.erase(found);
    }
    session->stopAndJoin();
}
