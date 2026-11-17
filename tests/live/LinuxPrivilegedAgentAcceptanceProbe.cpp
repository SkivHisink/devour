#include "agent/CredentialEnvelope.h"
#include "agent/LocalAgentContract.h"
#include "agent/ProtocolConfiguration.h"
#include "agent/linux/LinuxSystemBusAgentClient.h"
#include "profile/SecretBytes.h"

#include <QCoreApplication>

#include <nlohmann/json.hpp>

#include <openssl/crypto.h>

#include <arpa/inet.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

#include <algorithm>
#include <array>
#include <cerrno>
#include <chrono>
#include <cstdint>
#include <exception>
#include <iostream>
#include <memory>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>

namespace {

constexpr std::string_view ServiceName = "app.devour.client.Agent1";
constexpr std::string_view ObjectPath = "/app/devour/client/Agent1";
constexpr std::string_view InterfaceName = "app.devour.client.Agent1";
constexpr std::string_view ProfileId =
    "22222222-2222-4222-8222-222222222222";
constexpr std::string_view DeviceId =
    "33333333-3333-4333-8333-333333333333";
constexpr std::string_view CandidateId =
    "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa";
constexpr std::string_view FallbackCandidateId =
    "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb";
constexpr std::string_view AmneziaProfileId =
    "66666666-6666-4666-8666-666666666666";
constexpr std::string_view AmneziaDeviceId =
    "88888888-8888-4888-8888-888888888888";
constexpr std::string_view AmneziaCandidateId =
    "cccccccc-cccc-4ccc-8ccc-cccccccccccc";
constexpr std::string_view AmneziaFallbackCandidateId =
    "dddddddd-dddd-4ddd-8ddd-dddddddddddd";
constexpr std::string_view XrayProfileId =
    "12121212-1212-4212-8212-121212121212";
constexpr std::string_view XrayDeviceId =
    "13131313-1313-4313-8313-131313131313";
constexpr std::string_view XrayCandidateId =
    "eeeeeeee-eeee-4eee-8eee-eeeeeeeeeeee";
constexpr std::string_view XrayFallbackCandidateId =
    "ffffffff-ffff-4fff-8fff-ffffffffffff";
constexpr std::string_view HysteriaProfileId =
    "14141414-1414-4414-8414-141414141414";
constexpr std::string_view HysteriaDeviceId =
    "15151515-1515-4515-8515-151515151515";
constexpr std::string_view HysteriaCandidateId =
    "abababab-abab-4bab-8bab-abababababab";
constexpr std::string_view HysteriaFallbackCandidateId =
    "bcbcbcbc-bcbc-4cbc-8cbc-bcbcbcbcbcbc";
constexpr std::string_view OpenVpnProfileId =
    "26262626-2626-4626-8626-262626262626";
constexpr std::string_view OpenVpnDeviceId =
    "27272727-2727-4727-8727-272727272727";
constexpr std::string_view OpenVpnCandidateId =
    "cdcdcdcd-cdcd-4dcd-8dcd-cdcdcdcdcdcd";
constexpr std::string_view OpenVpnFallbackCandidateId =
    "dededede-dede-4ede-8ede-dededededede";
constexpr std::array<std::uint8_t, 8U> OpenVpnBundleMagic{
    'R', 'B', 'O', 'V', 'P', 'K', 'I', '1'};

[[nodiscard]] std::vector<std::string> expectedProtocols()
{
    return {
        "amneziawg",
        "hy2_adaptive",
        "hy2_adaptive_lan",
        "hy2_xray",
        "hy2_xray_lan",
        "hysteria2",
        "openvpn",
        "wg_adaptive",
        "xray_client",
    };
}

[[nodiscard]] std::unique_ptr<devour::agent::LinuxSystemBusAgentClient>
makeClient(const std::string& expectedSha256)
{
    return std::make_unique<devour::agent::LinuxSystemBusAgentClient>(
        devour::agent::LinuxSystemBusAgentClientConfiguration{
            .serviceName = std::string(ServiceName),
            .objectPath = std::string(ObjectPath),
            .interfaceName = std::string(InterfaceName),
            .expectedServerExecutableSha256 = expectedSha256,
            .requestTimeout = devour::agent::LinuxAgentRequestTimeout,
        },
        devour::agent::makeQtLinuxSystemBusAgentTransport());
}

[[nodiscard]] devour::profile::SecretBytes wireGuardPlaintext()
{
    using Json = nlohmann::json;
    const auto binary = [](std::vector<std::uint8_t> bytes) {
        return Json::binary(std::move(bytes));
    };
    const std::vector<std::uint8_t> zeroV4(4U, 0U);
    const std::vector<std::uint8_t> zeroV6(16U, 0U);
    // Fixed non-production test values live only in the probe process. They
    // exercise the real kernel/netlink/nftables path without writing key
    // material to disk or contacting a VPN service.
    Json value = Json::array({
        1U,
        Json::array({
            binary(std::vector<std::uint8_t>(32U, 0x11U)),
            51821U,
            Json::array({Json::array({
                4U,
                binary(std::vector<std::uint8_t>{10U, 66U, 0U, 2U}),
                32U,
            })}),
            Json::array({Json::array({
                4U,
                binary(std::vector<std::uint8_t>{1U, 1U, 1U, 1U}),
            })}),
            1280U,
        }),
        Json::array({
            binary(std::vector<std::uint8_t>(32U, 0x22U)),
            nullptr,
            Json::array({
                4U,
                binary(std::vector<std::uint8_t>{198U, 51U, 100U, 9U}),
                51820U,
            }),
            Json::array({
                Json::array({4U, binary(zeroV4), 0U}),
                Json::array({6U, binary(zeroV6), 0U}),
            }),
            25U,
        }),
    });
    return devour::profile::SecretBytes(Json::to_cbor(value));
}

[[nodiscard]] devour::profile::SecretBytes amneziaWireGuardPlaintext()
{
    using Json = nlohmann::json;
    auto wireGuard = wireGuardPlaintext();
    Json value = Json::array({
        2U,
        Json::binary(std::vector<std::uint8_t>(
            wireGuard.bytes().begin(), wireGuard.bytes().end())),
        Json::array({
            5U,
            40U,
            1000U,
            128U,
            128U,
            16U,
            8U,
            4136342092U,
            1554590791U,
            384387082U,
            3318813352U,
        }),
    });
    return devour::profile::SecretBytes(Json::to_cbor(value));
}

[[nodiscard]] devour::profile::SecretBytes xrayRealityPlaintext(
    const std::array<std::uint8_t, 4U>& endpointAddress)
{
    using Json = nlohmann::json;
    // The endpoint is a loopback-only listener owned by the disposable
    // acceptance container. The fixed public identity material is deliberately
    // non-deployable and exists only to make the real Xray/Reality client emit
    // a TLS ClientHello after a packet is submitted through its TUN device.
    std::vector<std::uint8_t> userId(16U, 0x11U);
    userId[6] = 0x41U;
    userId[8] = 0x81U;
    const Json value = Json::array({
        1U,
        Json::array({
            4U,
            Json::binary(std::vector<std::uint8_t>(
                endpointAddress.begin(), endpointAddress.end())),
            41823U,
        }),
        Json::binary(std::move(userId)),
        Json::binary(std::vector<std::uint8_t>(32U, 0x22U)),
        "www.microsoft.com",
        Json::binary(std::vector<std::uint8_t>{
            0x33U, 0x44U, 0x55U, 0x66U}),
        1U,
        1U,
        1500U,
    });
    return devour::profile::SecretBytes(Json::to_cbor(value));
}

[[nodiscard]] devour::agent::StageProfileRequest xrayStageRequest(
    const devour::agent::AgentEncryptionIdentity& identity,
    const std::array<std::uint8_t, 4U>& endpointAddress)
{
    using namespace devour::agent;
    StageProfileRequest request{
        .profileId = std::string(XrayProfileId),
        .deviceId = std::string(XrayDeviceId),
        .manifestVersion = 44U,
        .expectedExitRegion = "de",
        .connectGraceSeconds = 30U,
        .candidates = {},
    };
    for (const std::string_view candidateId :
         {XrayCandidateId, XrayFallbackCandidateId}) {
        AgentProfileCandidate candidate{
            .id = std::string(candidateId),
            .entryCode = candidateId == XrayCandidateId
                ? "enx_01"
                : "enx_02",
            .faultDomain = candidateId == XrayCandidateId
                ? "enx/rack-a"
                : "enx/rack-b",
            .protocol = "xray_client",
            .priority = candidateId == XrayCandidateId ? 100U : 90U,
            .transport = devour::profile::CandidateTransport::TcpTls,
            .probePolicy = AgentHealthProbePolicy::TunnelNativeHttps204,
            .envelopeVersion = 1U,
            .recipientKeyId = identity.keyId,
            .encryptedConfiguration = {},
        };
        auto plaintext = xrayRealityPlaintext(endpointAddress);
        const auto validated = validateProtocolConfiguration(
            candidate, plaintext);
        if (!validated.validated()) {
            throw std::runtime_error(
                "invalid in-memory Xray/Reality acceptance profile: " +
                std::string(protocolConfigurationErrorCode(
                    validated.error)));
        }
        auto sealed = sealCredentialEnvelope(
            identity,
            credentialEnvelopeContext(request, candidate),
            plaintext);
        if (!sealed.sealed()) {
            throw std::runtime_error(
                "unable to seal the in-memory Xray/Reality acceptance profile");
        }
        candidate.encryptedConfiguration = std::move(*sealed.ciphertext);
        request.candidates.push_back(std::move(candidate));
    }
    return request;
}

[[nodiscard]] std::optional<std::array<std::uint8_t, 4U>> ipv4Address(
    const char* encoded) noexcept
{
    std::array<std::uint8_t, 4U> result{};
    return encoded != nullptr &&
            inet_pton(AF_INET, encoded, result.data()) == 1
        ? std::optional(result)
        : std::nullopt;
}

[[nodiscard]] std::optional<std::array<std::uint8_t, 32U>> sha256(
    const std::string_view encoded) noexcept
{
    if (encoded.size() != 64U) {
        return std::nullopt;
    }
    const auto nibble = [](const char character) -> std::optional<std::uint8_t> {
        if (character >= '0' && character <= '9') {
            return static_cast<std::uint8_t>(character - '0');
        }
        if (character >= 'a' && character <= 'f') {
            return static_cast<std::uint8_t>(character - 'a' + 10);
        }
        return std::nullopt;
    };
    std::array<std::uint8_t, 32U> result{};
    for (std::size_t index = 0U; index < result.size(); ++index) {
        const auto high = nibble(encoded[index * 2U]);
        const auto low = nibble(encoded[(index * 2U) + 1U]);
        if (!high || !low) {
            return std::nullopt;
        }
        result[index] = static_cast<std::uint8_t>((*high << 4U) | *low);
    }
    return result;
}

struct OpenVpnClientPki {
    devour::profile::SecretBytes certificateAuthority;
    devour::profile::SecretBytes clientCertificate;
    devour::profile::SecretBytes clientPrivateKey;
};

[[nodiscard]] bool canonicalOpenVpnBundlePath(
    const std::string_view path) noexcept
{
    constexpr std::string_view Prefix = "/proc/";
    constexpr std::string_view Suffix = "/fd/7";
    if (!path.starts_with(Prefix) || !path.ends_with(Suffix) ||
        path.size() <= Prefix.size() + Suffix.size()) {
        return false;
    }
    const std::string_view process = path.substr(
        Prefix.size(), path.size() - Prefix.size() - Suffix.size());
    return process.size() <= 20U && process.front() != '0' &&
        std::ranges::all_of(process, [](const char character) {
            return character >= '0' && character <= '9';
        });
}

[[nodiscard]] std::uint32_t readBigEndianLength(
    const std::span<const std::uint8_t, 4U> bytes) noexcept
{
    return (static_cast<std::uint32_t>(bytes[0]) << 24U) |
        (static_cast<std::uint32_t>(bytes[1]) << 16U) |
        (static_cast<std::uint32_t>(bytes[2]) << 8U) |
        static_cast<std::uint32_t>(bytes[3]);
}

[[nodiscard]] std::optional<OpenVpnClientPki> readOpenVpnClientPki(
    const std::string_view bundlePath)
{
    if (!canonicalOpenVpnBundlePath(bundlePath)) {
        return std::nullopt;
    }
    const int descriptor = open(
        std::string(bundlePath).c_str(), O_RDONLY | O_CLOEXEC);
    if (descriptor < 0) {
        return std::nullopt;
    }
    struct DescriptorGuard {
        int value{-1};
        ~DescriptorGuard()
        {
            if (value >= 0) {
                (void)close(value);
            }
        }
    } guard{descriptor};
    struct stat status {};
    const int seals = fcntl(descriptor, F_GET_SEALS);
    constexpr int ExpectedSeals =
        F_SEAL_WRITE | F_SEAL_GROW | F_SEAL_SHRINK | F_SEAL_SEAL;
    if (fstat(descriptor, &status) != 0 || !S_ISREG(status.st_mode) ||
        status.st_uid != 0U || (status.st_mode & 0777U) != 0600U ||
        status.st_nlink != 0U || status.st_size < 204U ||
        status.st_size > 96 * 1024 ||
        (seals & ExpectedSeals) != ExpectedSeals) {
        return std::nullopt;
    }
    std::vector<std::uint8_t> bytes(
        static_cast<std::size_t>(status.st_size));
    std::size_t offset = 0U;
    while (offset < bytes.size()) {
        const ssize_t count = read(
            descriptor, bytes.data() + offset, bytes.size() - offset);
        if (count > 0) {
            offset += static_cast<std::size_t>(count);
            continue;
        }
        if (count < 0 && errno == EINTR) {
            continue;
        }
        OPENSSL_cleanse(bytes.data(), bytes.size());
        return std::nullopt;
    }
    if (!std::ranges::equal(
            OpenVpnBundleMagic,
            std::span<const std::uint8_t>(bytes).first(
                OpenVpnBundleMagic.size()))) {
        OPENSSL_cleanse(bytes.data(), bytes.size());
        return std::nullopt;
    }
    offset = OpenVpnBundleMagic.size();
    std::array<std::uint32_t, 3U> lengths{};
    for (auto& length : lengths) {
        length = readBigEndianLength(std::span<const std::uint8_t, 4U>(
            bytes.data() + offset, 4U));
        offset += 4U;
        if (length < 64U || length > 32U * 1024U) {
            OPENSSL_cleanse(bytes.data(), bytes.size());
            return std::nullopt;
        }
    }
    const std::size_t payloadBytes =
        static_cast<std::size_t>(lengths[0]) + lengths[1] + lengths[2];
    if (payloadBytes != bytes.size() - offset) {
        OPENSSL_cleanse(bytes.data(), bytes.size());
        return std::nullopt;
    }
    const auto extract = [&](const std::size_t size) {
        std::vector<std::uint8_t> result(
            bytes.begin() + static_cast<std::ptrdiff_t>(offset),
            bytes.begin() + static_cast<std::ptrdiff_t>(offset + size));
        offset += size;
        return result;
    };
    OpenVpnClientPki result{
        .certificateAuthority = devour::profile::SecretBytes(
            extract(lengths[0])),
        .clientCertificate = devour::profile::SecretBytes(
            extract(lengths[1])),
        .clientPrivateKey = devour::profile::SecretBytes(
            extract(lengths[2])),
    };
    OPENSSL_cleanse(bytes.data(), bytes.size());
    return result;
}

[[nodiscard]] bool isHysteriaProtocol(const std::string_view protocol)
{
    static constexpr std::array<std::string_view, 5U> Protocols{
        "hysteria2",
        "hy2_adaptive",
        "hy2_adaptive_lan",
        "hy2_xray",
        "hy2_xray_lan",
    };
    return std::ranges::find(Protocols, protocol) != Protocols.end();
}

[[nodiscard]] std::string_view hysteriaConnectOperationId(
    const std::string_view protocol)
{
    if (protocol == "hysteria2") {
        return "16161616-1616-4616-8616-161616161616";
    }
    if (protocol == "hy2_adaptive") {
        return "17171717-1717-4717-8717-171717171717";
    }
    if (protocol == "hy2_adaptive_lan") {
        return "18181818-1818-4818-8818-181818181818";
    }
    if (protocol == "hy2_xray") {
        return "19191919-1919-4919-8919-191919191919";
    }
    return "20202020-2020-4020-8020-202020202020";
}

[[nodiscard]] std::string_view hysteriaDisconnectOperationId(
    const std::string_view protocol)
{
    if (protocol == "hysteria2") {
        return "21212121-2121-4121-8121-212121212121";
    }
    if (protocol == "hy2_adaptive") {
        return "22222222-2222-4222-8222-222222222229";
    }
    if (protocol == "hy2_adaptive_lan") {
        return "23232323-2323-4323-8323-232323232323";
    }
    if (protocol == "hy2_xray") {
        return "24242424-2424-4424-8424-242424242424";
    }
    return "25252525-2525-4525-8525-252525252525";
}

[[nodiscard]] devour::profile::SecretBytes hysteria2Plaintext(
    const std::array<std::uint8_t, 4U>& endpointAddress,
    const std::array<std::uint8_t, 32U>& certificateSha256,
    const bool excludeLan)
{
    using Json = nlohmann::json;
    const std::string password = "test-only-token";
    const Json value = Json::array({
        1U,
        Json::array({
            4U,
            Json::binary(std::vector<std::uint8_t>(
                endpointAddress.begin(), endpointAddress.end())),
            41824U,
        }),
        "client@hy2",
        Json::binary(std::vector<std::uint8_t>(
            password.begin(), password.end())),
        "hy2.acceptance.invalid",
        2U,
        Json::binary(std::vector<std::uint8_t>(
            certificateSha256.begin(), certificateSha256.end())),
        1500U,
        excludeLan,
    });
    return devour::profile::SecretBytes(Json::to_cbor(value));
}

[[nodiscard]] devour::agent::StageProfileRequest hysteriaStageRequest(
    const devour::agent::AgentEncryptionIdentity& identity,
    const std::array<std::uint8_t, 4U>& endpointAddress,
    const std::array<std::uint8_t, 32U>& certificateSha256,
    const std::string_view protocol)
{
    using namespace devour::agent;
    StageProfileRequest request{
        .profileId = std::string(HysteriaProfileId),
        .deviceId = std::string(HysteriaDeviceId),
        .manifestVersion = 45U,
        .expectedExitRegion = "de",
        .connectGraceSeconds = 30U,
        .candidates = {},
    };
    for (const std::string_view candidateId :
         {HysteriaCandidateId, HysteriaFallbackCandidateId}) {
        AgentProfileCandidate candidate{
            .id = std::string(candidateId),
            .entryCode = candidateId == HysteriaCandidateId
                ? "enx_01"
                : "enx_02",
            .faultDomain = candidateId == HysteriaCandidateId
                ? "enx/rack-a"
                : "enx/rack-b",
            .protocol = std::string(protocol),
            .priority = candidateId == HysteriaCandidateId ? 100U : 90U,
            .transport = devour::profile::CandidateTransport::UdpQuic,
            .probePolicy = AgentHealthProbePolicy::TunnelNativeHttps204,
            .envelopeVersion = 1U,
            .recipientKeyId = identity.keyId,
            .encryptedConfiguration = {},
        };
        auto plaintext = hysteria2Plaintext(
            endpointAddress, certificateSha256,
            protocol.ends_with("_lan"));
        const auto validated = validateProtocolConfiguration(
            candidate, plaintext);
        if (!validated.validated()) {
            throw std::runtime_error(
                "invalid in-memory Hysteria2 acceptance profile: " +
                std::string(protocolConfigurationErrorCode(
                    validated.error)));
        }
        auto sealed = sealCredentialEnvelope(
            identity,
            credentialEnvelopeContext(request, candidate),
            plaintext);
        if (!sealed.sealed()) {
            throw std::runtime_error(
                "unable to seal the in-memory Hysteria2 acceptance profile");
        }
        candidate.encryptedConfiguration = std::move(*sealed.ciphertext);
        request.candidates.push_back(std::move(candidate));
    }
    return request;
}

[[nodiscard]] devour::profile::SecretBytes openVpnPlaintext(
    const std::array<std::uint8_t, 4U>& endpointAddress,
    const OpenVpnClientPki& pki)
{
    using Json = nlohmann::json;
    const Json value = Json::array({
        1U,
        Json::array({
            4U,
            Json::binary(std::vector<std::uint8_t>(
                endpointAddress.begin(), endpointAddress.end())),
            41825U,
        }),
        1U,
        Json::binary(std::vector<std::uint8_t>(
            pki.certificateAuthority.bytes().begin(),
            pki.certificateAuthority.bytes().end())),
        Json::binary(std::vector<std::uint8_t>(
            pki.clientCertificate.bytes().begin(),
            pki.clientCertificate.bytes().end())),
        Json::binary(std::vector<std::uint8_t>(
            pki.clientPrivateKey.bytes().begin(),
            pki.clientPrivateKey.bytes().end())),
        nullptr,
        nullptr,
        "openvpn.acceptance.invalid",
        1500U,
    });
    return devour::profile::SecretBytes(Json::to_cbor(value));
}

[[nodiscard]] devour::agent::StageProfileRequest openVpnStageRequest(
    const devour::agent::AgentEncryptionIdentity& identity,
    const std::array<std::uint8_t, 4U>& endpointAddress,
    const OpenVpnClientPki& pki)
{
    using namespace devour::agent;
    StageProfileRequest request{
        .profileId = std::string(OpenVpnProfileId),
        .deviceId = std::string(OpenVpnDeviceId),
        .manifestVersion = 46U,
        .expectedExitRegion = "de",
        .connectGraceSeconds = 30U,
        .candidates = {},
    };
    for (const std::string_view candidateId :
         {OpenVpnCandidateId, OpenVpnFallbackCandidateId}) {
        AgentProfileCandidate candidate{
            .id = std::string(candidateId),
            .entryCode = candidateId == OpenVpnCandidateId
                ? "enx_01"
                : "enx_02",
            .faultDomain = candidateId == OpenVpnCandidateId
                ? "enx/rack-a"
                : "enx/rack-b",
            .protocol = "openvpn",
            .priority = candidateId == OpenVpnCandidateId ? 100U : 90U,
            .transport = devour::profile::CandidateTransport::Udp,
            .probePolicy = AgentHealthProbePolicy::TunnelNativeHttps204,
            .envelopeVersion = 1U,
            .recipientKeyId = identity.keyId,
            .encryptedConfiguration = {},
        };
        auto plaintext = openVpnPlaintext(endpointAddress, pki);
        const auto validated = validateProtocolConfiguration(
            candidate, plaintext);
        if (!validated.validated()) {
            throw std::runtime_error(
                "invalid in-memory OpenVPN acceptance profile: " +
                std::string(protocolConfigurationErrorCode(
                    validated.error)));
        }
        auto sealed = sealCredentialEnvelope(
            identity,
            credentialEnvelopeContext(request, candidate),
            plaintext);
        if (!sealed.sealed()) {
            throw std::runtime_error(
                "unable to seal the in-memory OpenVPN acceptance profile");
        }
        candidate.encryptedConfiguration = std::move(*sealed.ciphertext);
        request.candidates.push_back(std::move(candidate));
    }
    return request;
}

[[nodiscard]] devour::agent::StageProfileRequest stageRequest(
    const devour::agent::AgentEncryptionIdentity& identity,
    const bool amneziaWireGuard)
{
    using namespace devour::agent;
    StageProfileRequest request{
        .profileId = std::string(
            amneziaWireGuard ? AmneziaProfileId : ProfileId),
        .deviceId = std::string(
            amneziaWireGuard ? AmneziaDeviceId : DeviceId),
        .manifestVersion = amneziaWireGuard ? 43U : 42U,
        .expectedExitRegion = "de",
        .connectGraceSeconds = 30U,
        .candidates = {},
    };
    request.candidates.push_back({
        .id = std::string(
            amneziaWireGuard ? AmneziaCandidateId : CandidateId),
        .entryCode = "enx_01",
        .faultDomain = "enx/rack-a",
        .protocol = amneziaWireGuard ? "amneziawg" : "wg_adaptive",
        .priority = 100U,
        .transport = devour::profile::CandidateTransport::Udp,
        .probePolicy = AgentHealthProbePolicy::TunnelNativeHttps204,
        .envelopeVersion = 1U,
        .recipientKeyId = identity.keyId,
        .encryptedConfiguration = {},
    });
    request.candidates.push_back({
        .id = std::string(amneziaWireGuard
                ? AmneziaFallbackCandidateId
                : FallbackCandidateId),
        .entryCode = "enx_02",
        .faultDomain = "enx/rack-b",
        .protocol = amneziaWireGuard ? "amneziawg" : "wg_adaptive",
        .priority = 90U,
        .transport = devour::profile::CandidateTransport::Udp,
        .probePolicy = AgentHealthProbePolicy::TunnelNativeHttps204,
        .envelopeVersion = 1U,
        .recipientKeyId = identity.keyId,
        .encryptedConfiguration = {},
    });
    for (auto& candidate : request.candidates) {
        auto plaintext = amneziaWireGuard
            ? amneziaWireGuardPlaintext()
            : wireGuardPlaintext();
        const auto validated = validateProtocolConfiguration(
            candidate, plaintext);
        if (!validated.validated()) {
            throw std::runtime_error(
                "invalid in-memory " +
                std::string(amneziaWireGuard
                        ? "AmneziaWG"
                        : "WireGuard") +
                " acceptance profile: " +
                std::string(protocolConfigurationErrorCode(
                    validated.error)));
        }
        auto sealed = sealCredentialEnvelope(
            identity,
            credentialEnvelopeContext(request, candidate),
            plaintext);
        if (!sealed.sealed()) {
            throw std::runtime_error(
                "unable to seal the in-memory " +
                std::string(amneziaWireGuard
                        ? "AmneziaWG"
                        : "WireGuard") +
                " acceptance profile");
        }
        candidate.encryptedConfiguration =
            std::move(*sealed.ciphertext);
    }
    return request;
}

[[nodiscard]] devour::agent::LocalAgentSessionSelection selection()
{
    return {
        .profileId = std::string(ProfileId),
        .deviceId = std::string(DeviceId),
        .manifestVersion = 42U,
        .candidateId = std::string(CandidateId),
    };
}

[[nodiscard]] devour::agent::LocalAgentSessionSelection amneziaSelection()
{
    return {
        .profileId = std::string(AmneziaProfileId),
        .deviceId = std::string(AmneziaDeviceId),
        .manifestVersion = 43U,
        .candidateId = std::string(AmneziaCandidateId),
    };
}

[[nodiscard]] devour::agent::LocalAgentSessionSelection xraySelection()
{
    return {
        .profileId = std::string(XrayProfileId),
        .deviceId = std::string(XrayDeviceId),
        .manifestVersion = 44U,
        .candidateId = std::string(XrayCandidateId),
    };
}

[[nodiscard]] devour::agent::LocalAgentSessionSelection hysteriaSelection()
{
    return {
        .profileId = std::string(HysteriaProfileId),
        .deviceId = std::string(HysteriaDeviceId),
        .manifestVersion = 45U,
        .candidateId = std::string(HysteriaCandidateId),
    };
}

[[nodiscard]] devour::agent::LocalAgentSessionSelection openVpnSelection()
{
    return {
        .profileId = std::string(OpenVpnProfileId),
        .deviceId = std::string(OpenVpnDeviceId),
        .manifestVersion = 46U,
        .candidateId = std::string(OpenVpnCandidateId),
    };
}

} // namespace

int main(int argc, char* argv[])
{
    QCoreApplication application(argc, argv);
    if (argc < 2 || argc > 6) {
        std::cerr << "usage: devour_linux_privileged_acceptance_probe "
                     "<agent-sha256> [capabilities|wireguard-connect|status|"
                     "disconnect|amneziawg-connect|amneziawg-status|"
                     "amneziawg-disconnect|xray-connect|xray-status|"
                     "xray-disconnect|hysteria2-connect|hysteria2-status|"
                     "hysteria2-disconnect|openvpn-connect|openvpn-status|"
                     "openvpn-disconnect] [endpoint-ipv4] [credential] "
                     "[protocol-or-cycle]\n";
        return 2;
    }

    try {
        const std::string mode = argc >= 3 ? argv[2] : "capabilities";
        auto client = makeClient(argv[1]);

        if (mode == "openvpn-connect") {
            const auto endpoint = argc == 6 ? ipv4Address(argv[3])
                                            : std::nullopt;
            auto pki = argc == 6
                ? readOpenVpnClientPki(argv[4])
                : std::optional<OpenVpnClientPki>{};
            const std::string_view cycle = argc == 6
                ? std::string_view(argv[5])
                : std::string_view{};
            if (!endpoint || !pki ||
                (cycle != "primary" && cycle != "recovery")) {
                std::cerr << "RBLA0018: canonical OpenVPN endpoint, sealed "
                             "one-use PKI bundle, and cycle are required\n";
                return 2;
            }
            auto identity = client->encryptionIdentity();
            if (!identity.succeeded()) {
                std::cerr << "RBLA0018: encryption identity unavailable; "
                          << "error=" << static_cast<int>(identity.error)
                          << "; client_error="
                          << static_cast<int>(client->lastError()) << '\n';
                return 1;
            }
            auto staged = client->stageProfile(openVpnStageRequest(
                *identity.identity, *endpoint, *pki));
            if (!staged.succeeded()) {
                std::cerr << "RBLA0018: profile stage failed; error="
                          << static_cast<int>(staged.error)
                          << "; client_error="
                          << static_cast<int>(client->lastError()) << '\n';
                return 1;
            }
            auto connected = client->connectSession(
                openVpnSelection(),
                cycle == "primary"
                    ? "connect-session:28282828-2828-4828-8828-282828282828"
                    : "connect-session:29292929-2929-4929-8929-292929292929");
            if (!connected.succeeded() ||
                connected.state !=
                    devour::agent::LocalAgentConnectionState::Connected) {
                std::cerr << "RBLA0018: OpenVPN connect failed; error="
                          << static_cast<int>(connected.error)
                          << "; session_error="
                          << static_cast<int>(connected.sessionError)
                          << "; adapter_error="
                          << connected.adapterErrorCode << '\n';
                return 1;
            }
            std::cout << "RBLA0018 PASS: encrypted stage, mutual TLS, and "
                         "committed OpenVPN session accepted; cycle="
                      << cycle << '\n';
            return 0;
        }

        if (mode == "hysteria2-connect") {
            const auto endpoint = argc == 6 ? ipv4Address(argv[3])
                                            : std::nullopt;
            const auto certificate = argc == 6 ? sha256(argv[4])
                                               : std::nullopt;
            const std::string_view protocol = argc == 6
                ? std::string_view(argv[5])
                : std::string_view{};
            if (!endpoint || !certificate ||
                !isHysteriaProtocol(protocol)) {
                std::cerr << "RBLA0014: canonical Hysteria2 endpoint, "
                             "certificate pin, and protocol are required\n";
                return 2;
            }
            auto identity = client->encryptionIdentity();
            if (!identity.succeeded()) {
                std::cerr << "RBLA0014: encryption identity unavailable; "
                          << "error=" << static_cast<int>(identity.error)
                          << "; client_error="
                          << static_cast<int>(client->lastError()) << '\n';
                return 1;
            }
            auto staged = client->stageProfile(hysteriaStageRequest(
                *identity.identity, *endpoint, *certificate, protocol));
            if (!staged.succeeded()) {
                std::cerr << "RBLA0014: profile stage failed; error="
                          << static_cast<int>(staged.error)
                          << "; client_error="
                          << static_cast<int>(client->lastError()) << '\n';
                return 1;
            }
            auto connected = client->connectSession(
                hysteriaSelection(),
                "connect-session:" +
                    std::string(hysteriaConnectOperationId(protocol)));
            if (!connected.succeeded() ||
                connected.state !=
                    devour::agent::LocalAgentConnectionState::Connected) {
                std::cerr << "RBLA0014: Hysteria2 connect failed; error="
                          << static_cast<int>(connected.error)
                          << "; session_error="
                          << static_cast<int>(connected.sessionError)
                          << "; adapter_error="
                          << connected.adapterErrorCode << '\n';
                return 1;
            }
            std::cout << "RBLA0014 PASS: encrypted stage, authenticated "
                         "QUIC/TLS, and committed Hysteria2 session accepted; "
                      << "protocol=" << protocol << '\n';
            return 0;
        }

        if (mode == "wireguard-connect" ||
            mode == "amneziawg-connect" || mode == "xray-connect") {
            const bool amneziaWireGuard = mode == "amneziawg-connect";
            const bool xray = mode == "xray-connect";
            const std::string_view acceptanceCode = xray
                ? "RBLA0010"
                : (amneziaWireGuard ? "RBLA0006" : "RBLA0002");
            const std::string_view protocolName = xray
                ? "Xray/Reality"
                : (amneziaWireGuard ? "AmneziaWG" : "WireGuard");
            auto identity = client->encryptionIdentity();
            if (!identity.succeeded()) {
                std::cerr << acceptanceCode
                          << ": encryption identity unavailable; "
                          << "error=" << static_cast<int>(identity.error)
                          << "; client_error="
                          << static_cast<int>(client->lastError())
                          << '\n';
                return 1;
            }
            const auto xrayEndpoint = xray && argc == 4
                ? ipv4Address(argv[3])
                : std::optional<std::array<std::uint8_t, 4U>>{};
            if (xray && !xrayEndpoint) {
                std::cerr << acceptanceCode
                          << ": canonical Xray endpoint IPv4 is required\n";
                return 2;
            }
            auto staged = client->stageProfile(xray
                    ? xrayStageRequest(*identity.identity, *xrayEndpoint)
                    : stageRequest(*identity.identity, amneziaWireGuard));
            if (!staged.succeeded()) {
                std::cerr << acceptanceCode
                          << ": profile stage failed; error="
                          << static_cast<int>(staged.error)
                          << "; client_error="
                          << static_cast<int>(client->lastError()) << '\n';
                return 1;
            }
            auto connected = client->connectSession(
                xray ? xraySelection()
                     : (amneziaWireGuard ? amneziaSelection() : selection()),
                xray
                    ? "connect-session:12121212-1212-4212-8212-121212121212"
                    : amneziaWireGuard
                    ? "connect-session:66666666-6666-4666-8666-666666666666"
                    : "connect-session:55555555-5555-4555-8555-555555555555");
            if (!connected.succeeded() ||
                connected.state !=
                    devour::agent::LocalAgentConnectionState::Connected) {
                std::cerr << acceptanceCode << ": " << protocolName
                          << " connect failed; error="
                          << static_cast<int>(connected.error)
                          << "; session_error="
                          << static_cast<int>(connected.sessionError)
                          << "; adapter_error="
                          << connected.adapterErrorCode << '\n';
                return 1;
            }
            std::cout << acceptanceCode
                      << " PASS: encrypted stage and committed "
                      << protocolName
                      << " session accepted\n";
            return 0;
        }

        if (mode == "status" || mode == "amneziawg-status" ||
            mode == "xray-status" || mode == "hysteria2-status" ||
            mode == "openvpn-status") {
            const bool amneziaWireGuard = mode == "amneziawg-status";
            const bool xray = mode == "xray-status";
            const bool hysteria = mode == "hysteria2-status";
            const bool openVpn = mode == "openvpn-status";
            const std::string_view acceptanceCode = openVpn
                ? "RBLA0019"
                : hysteria
                ? "RBLA0015"
                : xray
                ? "RBLA0011"
                : (amneziaWireGuard ? "RBLA0007" : "RBLA0003");
            const std::string_view expectedCandidate = openVpn
                ? OpenVpnCandidateId
                : hysteria
                ? HysteriaCandidateId
                : xray
                ? XrayCandidateId
                : (amneziaWireGuard ? AmneziaCandidateId : CandidateId);
            auto status = client->sessionStatus();
            if (!status.succeeded() ||
                status.state !=
                    devour::agent::LocalAgentConnectionState::Connected ||
                !status.selection.has_value() ||
                status.selection->candidateId != expectedCandidate) {
                std::cerr << acceptanceCode
                          << ": connected session status failed; "
                          << "error=" << static_cast<int>(status.error)
                          << "; session_error="
                          << static_cast<int>(status.sessionError)
                          << "; state=" << static_cast<int>(status.state)
                          << "; adapter_error="
                          << status.adapterErrorCode
                          << "; client_error="
                          << static_cast<int>(client->lastError()) << '\n';
                return 1;
            }
            auto health = client->sessionHealth();
            if (!health.succeeded() || !health.snapshot->engineHealthy ||
                health.snapshot->hardFailure) {
                std::cerr << acceptanceCode
                          << ": native topology health failed; "
                          << "session_error="
                          << static_cast<int>(health.sessionError)
                          << "; adapter_error="
                          << health.adapterErrorCode << '\n';
                return 1;
            }
            std::cout << acceptanceCode
                      << " PASS: committed "
                      << (openVpn ? "OpenVPN"
                              : hysteria ? "Hysteria2"
                              : xray ? "Xray/Reality"
                               : (amneziaWireGuard ? "AmneziaWG" : "WireGuard"))
                      << " session and exact native device/network/"
                         "leak-guard topology observed\n";
            return 0;
        }

        if (mode == "disconnect" || mode == "amneziawg-disconnect" ||
            mode == "xray-disconnect" || mode == "hysteria2-disconnect" ||
            mode == "openvpn-disconnect") {
            const bool amneziaWireGuard = mode == "amneziawg-disconnect";
            const bool xray = mode == "xray-disconnect";
            const bool hysteria = mode == "hysteria2-disconnect";
            const bool openVpn = mode == "openvpn-disconnect";
            const std::string_view acceptanceCode = openVpn
                ? "RBLA0020"
                : hysteria
                ? "RBLA0016"
                : xray
                ? "RBLA0012"
                : (amneziaWireGuard ? "RBLA0008" : "RBLA0004");
            const std::string_view protocolName = openVpn
                ? "OpenVPN"
                : hysteria
                ? "Hysteria2"
                : xray
                ? "Xray/Reality"
                : (amneziaWireGuard ? "AmneziaWG" : "WireGuard");
            const std::string_view hysteriaProtocol =
                hysteria && argc == 4 ? std::string_view(argv[3])
                                      : std::string_view{};
            if (hysteria && !isHysteriaProtocol(hysteriaProtocol)) {
                std::cerr << "RBLA0016: canonical Hysteria2 protocol is "
                             "required for disconnect\n";
                return 2;
            }
            auto disconnected = client->disconnectSession(
                openVpn
                    ? "disconnect-session:30303030-3030-4030-8030-303030303030"
                    : hysteria
                    ? "disconnect-session:" + std::string(
                        hysteriaDisconnectOperationId(hysteriaProtocol))
                    : xray
                    ? "disconnect-session:13131313-1313-4313-8313-131313131313"
                    : amneziaWireGuard
                    ? "disconnect-session:88888888-8888-4888-8888-888888888888"
                    : "disconnect-session:77777777-7777-4777-8777-777777777777");
            if (!disconnected.succeeded() ||
                disconnected.state !=
                    devour::agent::LocalAgentConnectionState::Disconnected) {
                std::cerr << acceptanceCode << ": " << protocolName
                          << " disconnect failed; "
                          << "session_error="
                          << static_cast<int>(disconnected.sessionError)
                          << "; adapter_error="
                          << disconnected.adapterErrorCode << '\n';
                return 1;
            }
            std::cout << acceptanceCode
                      << " PASS: committed "
                      << protocolName
                      << " session and owned network state removed\n";
            return 0;
        }

        if (mode != "capabilities") {
            std::cerr << "unknown mode: " << mode << '\n';
            return 2;
        }

        auto capabilities = client->capabilities();
        auto actualProtocols = capabilities.supportedProtocols;
        std::ranges::sort(actualProtocols);
        const auto expected = expectedProtocols();
        if (!capabilities.available ||
            capabilities.protocolVersion !=
                devour::agent::LocalAgentProtocolVersion ||
            capabilities.maximumRequestBytes !=
                devour::agent::MaximumAgentRequestBytes ||
            !capabilities.sessionCommandsAvailable ||
            !capabilities.healthCommandAvailable ||
            actualProtocols != expected) {
            std::cerr << "RBLA0001: privileged D-Bus capability proof failed; "
                      << "client_error="
                      << static_cast<int>(client->lastError())
                      << "; available=" << capabilities.available
                      << "; protocols=";
            for (const auto& protocol : actualProtocols) {
                std::cerr << protocol << ',';
            }
            std::cerr << '\n';
            return 1;
        }

        std::cout << "RBLA0001 PASS: root-owned executable identity, system "
                     "D-Bus Exchange/Acknowledge, protocol version, request "
                     "bound, and all nine Linux protocol codes accepted\n";
        for (const auto& protocol : actualProtocols) {
            std::cout << "protocol=" << protocol << '\n';
        }
        return 0;
    } catch (const std::exception& error) {
        std::cerr << "RBLA0001: acceptance probe failed: "
                  << error.what() << '\n';
        return 1;
    }
}
