#include "agent/ResumableOpenVpnLanSession.h"
#include "agent/OpenVpnLanProfile.h"
#include "agent/ProtectionState.h"

#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/x509v3.h>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdlib>
#include <iomanip>
#include <iostream>
#include <memory>
#include <optional>
#include <sstream>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace {
using namespace devour::agent;
using devour::profile::SecretBytes;

constexpr std::string_view SensitiveMarker = "RBAT_SYNTHETIC_LAN_SECRET_MARKER";

void expect(const bool condition, const std::string_view message)
{
    if (!condition) {
        std::cerr << "FAIL: " << message << '\n';
        std::exit(EXIT_FAILURE);
    }
}

SecretBytes secret(const std::string_view text)
{
    return SecretBytes(std::vector<std::uint8_t>(text.begin(), text.end()));
}

std::string text(const SecretBytes& bytes)
{
    return std::string(bytes.bytes().begin(), bytes.bytes().end());
}

std::string key(const std::string_view operation, const unsigned number = 1U)
{
    std::ostringstream output;
    output << "openvpn-lan-" << operation << ":00000000-0000-4000-8000-"
           << std::hex << std::setw(12) << std::setfill('0') << number;
    return output.str();
}

bool zero(const devour::agent::protection::Digest32& proof) noexcept
{
    return devour::agent::protection::isZeroDigest(proof);
}

// Synthetic in-memory fixture only. No profile files, native engine, network,
// trust store, OS credentials, external secret material or filesystem inputs
// are read. The OpenVPN parser validates this exact fixture before use.
const std::string& profileText()
{
    static const std::string value = [] {
        std::array<unsigned char, 32U> seed{};
        seed.fill(0x5aU);
        const std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)> privateKey(
            EVP_PKEY_new_raw_private_key(EVP_PKEY_ED25519, nullptr, seed.data(), seed.size()), EVP_PKEY_free);
        const std::unique_ptr<X509, decltype(&X509_free)> certificate(X509_new(), X509_free);
        expect(privateKey && certificate, "fixture allocation failed");
        expect(X509_set_version(certificate.get(), 2) == 1 &&
            ASN1_INTEGER_set(X509_get_serialNumber(certificate.get()), 7) == 1 &&
            X509_gmtime_adj(X509_getm_notBefore(certificate.get()), -60) &&
            X509_gmtime_adj(X509_getm_notAfter(certificate.get()), 3600) &&
            X509_set_pubkey(certificate.get(), privateKey.get()) == 1,
            "fixture certificate construction failed");
        auto* name = X509_get_subject_name(certificate.get());
        constexpr auto CommonName = "Synthetic resumable LAN fixture";
        expect(X509_NAME_add_entry_by_txt(name, "CN", MBSTRING_ASC,
            reinterpret_cast<const unsigned char*>(CommonName), -1, -1, 0) == 1 &&
            X509_set_issuer_name(certificate.get(), name) == 1,
            "fixture certificate name failed");
        const std::unique_ptr<X509_EXTENSION, decltype(&X509_EXTENSION_free)> extension(
            X509V3_EXT_conf_nid(nullptr, nullptr, NID_basic_constraints, "critical,CA:TRUE"), X509_EXTENSION_free);
        expect(extension && X509_add_ext(certificate.get(), extension.get(), -1) == 1 &&
            X509_sign(certificate.get(), privateKey.get(), nullptr) > 0,
            "fixture certificate signing failed");
        const std::unique_ptr<BIO, decltype(&BIO_free)> certBio(BIO_new(BIO_s_mem()), BIO_free);
        const std::unique_ptr<BIO, decltype(&BIO_free)> keyBio(BIO_new(BIO_s_mem()), BIO_free);
        expect(certBio && keyBio && PEM_write_bio_X509(certBio.get(), certificate.get()) == 1 &&
            PEM_write_bio_PrivateKey(keyBio.get(), privateKey.get(), nullptr, nullptr, 0, nullptr, nullptr) == 1,
            "fixture PEM construction failed");
        const auto contents = [](BIO* bio) {
            char* bytes = nullptr;
            const auto size = BIO_get_mem_data(bio, &bytes);
            return std::string(bytes, static_cast<std::size_t>(size));
        };
        const auto cert = contents(certBio.get());
        return "client\ndev tun\nproto udp\nremote 203.0.113.9 1194\n"
            "remote-cert-tls server\nverify-x509-name lan.example.net name\n"
            "# " + std::string(SensitiveMarker) + "\n"
            "<ca>\n" + cert + "</ca>\n<cert>\n" + cert + "</cert>\n<key>\n" +
            contents(keyBio.get()) + "</key>\n";
    }();
    return value;
}

OpenVpnLanConnectRequest request(
    std::string routes = "10.42.0.0/16\n192.168.50.0/24",
    std::string serverName = {})
{
    auto value = OpenVpnLanConnectRequest{.profile = secret(profileText()),
        .routesText = std::move(routes), .serverNameOverride = std::move(serverName)};
    const auto parsed = parseOpenVpnLanProfile(value.profile, value.routesText, value.serverNameOverride);
    expect(parsed.parsed(), "valid OpenVPN LAN parser fixture rejected");
    expect(isValidOpenVpnLanConnectRequest(value), "valid resumable LAN connect request rejected");
    return value;
}

OpenVpnLanStatus connected()
{
    return {.error = LocalAgentError::None, .available = true, .connected = true,
        .protectionRetained = true, .interfaceLuid = 42U, .nativeAuthenticated = true,
        .routes = {"10.42.0.0/16", "192.168.50.0/24"}};
}

OpenVpnLanStatus disconnected()
{
    return {.error = LocalAgentError::None, .available = true, .connected = false,
        .protectionRetained = true, .nativeAuthenticated = true};
}

class FakeLanSession final : public IOpenVpnLanSession {
public:
    OpenVpnLanStatus connect(OpenVpnLanConnectRequest value, std::string keyValue) override
    {
        ++connects;
        keys.push_back(std::move(keyValue));
        received.push_back(copy(value));
        if (connectResults.empty()) return connected();
        auto result = connectResults.front();
        connectResults.erase(connectResults.begin());
        return result;
    }

    OpenVpnLanStatus disconnect(std::string keyValue) override
    {
        ++disconnects;
        keys.push_back(std::move(keyValue));
        if (disconnectResults.empty()) return disconnected();
        auto result = disconnectResults.front();
        disconnectResults.erase(disconnectResults.begin());
        return result;
    }

    OpenVpnLanStatus status() override
    {
        ++statuses;
        return current;
    }

    OpenVpnLanStatus releaseProtection(std::string keyValue) override
    {
        ++releases;
        keys.push_back(std::move(keyValue));
        return disconnected();
    }

    bool acknowledge(const std::string_view keyValue) noexcept override
    {
        ++acks;
        acknowledged.push_back(std::string(keyValue));
        return acknowledgeResult;
    }

    void abandon(const std::string_view keyValue) noexcept override
    {
        ++abandons;
        abandoned.push_back(std::string(keyValue));
    }

    static OpenVpnLanConnectRequest copy(const OpenVpnLanConnectRequest& source)
    {
        return {.profile = SecretBytes(std::vector<std::uint8_t>(source.profile.bytes().begin(), source.profile.bytes().end())),
            .routesText = source.routesText, .serverNameOverride = source.serverNameOverride};
    }

    int connects{0};
    int disconnects{0};
    int statuses{0};
    int releases{0};
    int acks{0};
    int abandons{0};
    bool acknowledgeResult{true};
    OpenVpnLanStatus current{.error = LocalAgentError::None, .available = true};
    std::vector<OpenVpnLanStatus> connectResults;
    std::vector<OpenVpnLanStatus> disconnectResults;
    std::vector<OpenVpnLanConnectRequest> received;
    std::vector<std::string> keys;
    std::vector<std::string> acknowledged;
    std::vector<std::string> abandoned;
};

std::shared_ptr<FakeLanSession> fake()
{
    return std::make_shared<FakeLanSession>();
}

std::string hex(const devour::agent::protection::Digest32& proof)
{
    std::ostringstream output;
    for (const auto byte : proof) output << std::hex << std::setw(2) << std::setfill('0') << static_cast<unsigned>(byte);
    return output.str();
}

struct PublicLanResumeProjection {
    bool restoreRequired{false};
    devour::agent::protection::Digest32 opaqueProof{};
};

std::string publicSnapshot(const PublicLanResumeProjection& projection)
{
    return std::string("restore_required=") + (projection.restoreRequired ? "true" : "false") + ";proof=" + hex(projection.opaqueProof);
}

void authenticatedConnectCreatesOpaqueProofAndReplayPreservesIt()
{
    auto inner = fake();
    ResumableOpenVpnLanSession session(inner);
    const auto first = session.connect(request(), key("connect", 1U));
    const auto proof = session.resumeProof();
    expect(first.error == LocalAgentError::None && first.connected && first.nativeAuthenticated,
        "authenticated connect failed");
    expect(!zero(proof), "authenticated connect did not create opaque proof");

    const auto second = session.connect(request(), key("connect", 2U));
    expect(second.error == LocalAgentError::None && session.resumeProof() == proof,
        "exact replay of same profile/routes renewed opaque proof");
    expect(inner->connects == 2 && inner->received.size() == 2U &&
        text(inner->received[0].profile).find(SensitiveMarker) != std::string::npos,
        "fake did not receive the synthetic profile fixture");
}

void changedProfileRotatesProofAndFailedConnectKeepsValidReceipt()
{
    auto inner = fake();
    ResumableOpenVpnLanSession session(inner);
    expect(session.connect(request(), key("connect", 3U)).connected, "initial connect failed");
    const auto proof = session.resumeProof();

    auto failed = connected();
    failed.error = LocalAgentError::Rejected;
    failed.connected = false;
    failed.nativeAuthenticated = false;
    failed.errorCode = "lan_guard_failed";
    inner->connectResults.push_back(failed);
    const auto rejected = session.connect(request("10.43.0.0/16"), key("connect", 4U));
    expect(rejected.error == LocalAgentError::Rejected && session.resumeProof() == proof,
        "failed changed-profile connect replaced valid resume receipt");

    const auto changed = session.connect(request("10.43.0.0/16"), key("connect", 5U));
    expect(changed.error == LocalAgentError::None && !zero(session.resumeProof()) && session.resumeProof() != proof,
        "successful changed profile did not rotate opaque proof");
}

void incompleteConnectDoesNotReplaceValidReceipt()
{
    auto inner = fake();
    ResumableOpenVpnLanSession session(inner);
    expect(session.connect(request(), key("connect", 6U)).connected, "initial connect failed");
    const auto proof = session.resumeProof();

    auto incomplete = connected();
    incomplete.connected = true;
    incomplete.nativeAuthenticated = false;
    inner->connectResults.push_back(incomplete);
    const auto result = session.connect(request("10.44.0.0/16"), key("connect", 7U));
    expect(result.error == LocalAgentError::None && result.connected && !result.nativeAuthenticated,
        "fixture did not produce incomplete connect");
    expect(session.resumeProof() == proof, "incomplete connect replaced valid resume receipt");
}

void stopForPauseCleansAndAcknowledgesButPreservesReceipt()
{
    auto inner = fake();
    ResumableOpenVpnLanSession session(inner);
    expect(session.connect(request(), key("connect", 8U)).connected, "initial connect failed");
    const auto proof = session.resumeProof();
    const auto stopped = session.stopForPause(key("disconnect", 8U));
    expect(stopped.error == LocalAgentError::None && inner->disconnects == 1 && inner->acks == 1,
        "stopForPause did not clean and acknowledge");
    expect(inner->acknowledged.back() == key("disconnect", 8U), "stopForPause acknowledged wrong key");
    expect(session.resumeProof() == proof, "stopForPause dropped volatile SecretBytes receipt");
}

void resumeForPauseUsesOriginalProfileRoutesAndNoCredentialRenewal()
{
    auto inner = fake();
    ResumableOpenVpnLanSession session(inner);
    const auto original = request("10.45.0.0/16", "lan.example.net");
    expect(session.connect(FakeLanSession::copy(original), key("connect", 9U)).connected,
        "initial connect failed");
    const auto proof = session.resumeProof();
    expect(session.stopForPause(key("disconnect", 9U)).error == LocalAgentError::None,
        "stopForPause failed");

    const auto resumed = session.resumeForPause(key("connect", 10U));
    expect(resumed.error == LocalAgentError::None && inner->connects == 2 && inner->acks == 2,
        "resumeForPause did not reconnect and acknowledge");
    expect(inner->received.back().routesText == original.routesText &&
        inner->received.back().serverNameOverride == original.serverNameOverride &&
        std::ranges::equal(inner->received.back().profile.bytes(), original.profile.bytes()),
        "resumeForPause did not reuse exact original profile/routes");
    expect(session.resumeProof() == proof, "resumeForPause renewed opaque proof instead of preserving receipt");
}

void incompleteResumeForPauseMustNotAcknowledge()
{
    auto inner = fake();
    ResumableOpenVpnLanSession session(inner);
    expect(session.connect(request(), key("connect", 11U)).connected, "initial connect failed");
    expect(session.stopForPause(key("disconnect", 11U)).error == LocalAgentError::None,
        "stopForPause failed");
    auto incomplete = connected();
    incomplete.connected = true;
    incomplete.nativeAuthenticated = false;
    inner->connectResults.push_back(incomplete);
    const auto beforeAcks = inner->acks;
    const auto resumed = session.resumeForPause(key("connect", 12U));
    expect(resumed.error == LocalAgentError::None && resumed.connected && !resumed.nativeAuthenticated,
        "fixture did not produce incomplete resume");
    expect(inner->acks == beforeAcks, "incomplete resumeForPause was acknowledged as durable");
}

void explicitDisconnectForgetAndAbandonClearProofAndPreventRestore()
{
    {
        auto inner = fake();
        ResumableOpenVpnLanSession session(inner);
        expect(session.connect(request(), key("connect", 13U)).connected, "connect for disconnect failed");
        expect(!zero(session.resumeProof()), "connect did not create proof before disconnect");
        expect(session.disconnect(key("disconnect", 13U)).error == LocalAgentError::None, "disconnect failed");
        expect(zero(session.resumeProof()), "explicit disconnect did not clear proof");
        const auto restore = session.resumeForPause(key("connect", 14U));
        expect(restore.error == LocalAgentError::Unavailable && restore.errorCode == "lan_restore_required",
            "disconnect did not prevent restore");
    }
    {
        auto inner = fake();
        ResumableOpenVpnLanSession session(inner);
        expect(session.connect(request(), key("connect", 15U)).connected, "connect for forget failed");
        session.forgetResume();
        expect(zero(session.resumeProof()), "forgetResume did not clear proof");
        expect(session.resumeForPause(key("connect", 16U)).error == LocalAgentError::Unavailable,
            "forgetResume did not prevent restore");
    }
    {
        auto inner = fake();
        ResumableOpenVpnLanSession session(inner);
        expect(session.connect(request(), key("connect", 17U)).connected, "connect for abandon failed");
        session.abandon(key("connect", 17U));
        expect(inner->abandons == 1 && zero(session.resumeProof()), "abandon did not clear proof");
        expect(session.resumeForPause(key("connect", 18U)).error == LocalAgentError::Unavailable,
            "abandon did not prevent restore");
    }
}

void failedFirstConnectAndRestartWithoutCredentialsCannotRestore()
{
    auto failedInner = fake();
    ResumableOpenVpnLanSession failed(failedInner);
    auto failure = connected();
    failure.error = LocalAgentError::Rejected;
    failure.connected = false;
    failure.nativeAuthenticated = false;
    failure.errorCode = "lan_guard_failed";
    failedInner->connectResults.push_back(failure);
    expect(failed.connect(request(), key("connect", 19U)).error == LocalAgentError::Rejected,
        "failed first connect fixture did not fail");
    expect(zero(failed.resumeProof()), "failed first connect created a resume proof");
    expect(failed.resumeForPause(key("connect", 20U)).error == LocalAgentError::Unavailable,
        "failed first connect became restorable");

    auto restartedInner = fake();
    ResumableOpenVpnLanSession restarted(restartedInner);
    const auto restored = restarted.resumeForPause(key("connect", 21U));
    expect(restored.error == LocalAgentError::Unavailable && restored.errorCode == "lan_restore_required" &&
        restartedInner->connects == 0,
        "service wrapper restart without volatile LAN credentials attempted restore");
}

void publicJournalProjectionNeverContainsPlaintextCredentials()
{
    auto inner = fake();
    ResumableOpenVpnLanSession session(inner);
    expect(session.connect(request(), key("connect", 22U)).connected, "connect failed");
    const PublicLanResumeProjection projection{.restoreRequired = false, .opaqueProof = session.resumeProof()};
    const auto rendered = publicSnapshot(projection);
    expect(rendered.find(SensitiveMarker) == std::string::npos &&
        rendered.find("BEGIN CERTIFICATE") == std::string::npos &&
        rendered.find("BEGIN PRIVATE KEY") == std::string::npos &&
        rendered.find("remote 203.0.113.9") == std::string::npos &&
        rendered.find("10.42.0.0") == std::string::npos,
        "public journal/snapshot projection leaked plaintext LAN credentials");
    expect(rendered.find(hex(session.resumeProof())) != std::string::npos,
        "public projection omitted the opaque proof-only receipt");
}

} // namespace

int main()
{
    authenticatedConnectCreatesOpaqueProofAndReplayPreservesIt();
    changedProfileRotatesProofAndFailedConnectKeepsValidReceipt();
    incompleteConnectDoesNotReplaceValidReceipt();
    stopForPauseCleansAndAcknowledgesButPreservesReceipt();
    resumeForPauseUsesOriginalProfileRoutesAndNoCredentialRenewal();
    incompleteResumeForPauseMustNotAcknowledge();
    explicitDisconnectForgetAndAbandonClearProofAndPreventRestore();
    failedFirstConnectAndRestartWithoutCredentialsCannotRestore();
    publicJournalProjectionNeverContainsPlaintextCredentials();
    return EXIT_SUCCESS;
}


