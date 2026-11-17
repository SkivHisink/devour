#pragma once

#include "client/ClientApi.h"
#include "agent/LocalAgentContract.h"
#include "client/QtClientApiUdpTransport.h"

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

class QByteArray;

namespace devour::client {

// Entry control discovery as GET /v1/entry-control returns it; also the
// on-disk cache format. Anything unexpected is refused as a whole.
[[nodiscard]] std::optional<EntryControlDiscovery> parseEntryControlDiscovery(
    const QByteArray& json);
[[nodiscard]] QByteArray serializeEntryControlDiscovery(
    const EntryControlDiscovery& discovery);
// The gateways of `discovery` that share a /24 with one of the tunnel's own
// IPv4 source addresses: the entry this tunnel ends at. Others would only
// time out through it.
[[nodiscard]] std::vector<std::string> entryControlAddressesFor(
    const EntryControlDiscovery& discovery,
    const std::vector<std::string>& tunnelSourceAddresses);

inline constexpr std::chrono::milliseconds ClientApiOriginProbeBudget{5000};
inline constexpr std::chrono::milliseconds ClientApiOriginProbeUdpShare{1500};

struct QtNetworkClientApiConfiguration {
    // Empty means discovery has not happened yet. No request can leave until
    // setOrigin/setSignedOrigin accepts an origin supplied by the owner key or
    // an authenticated cached policy.
    std::string baseUrl;
    // PEM bundle of the only roots accepted in CertificateAuthority mode.
    // Empty keeps the platform store only for HTTPS/TCP; HTTP/3 CA mode requires
    // an explicit bundle and LeafSha256 mode requires this field to be empty.
    // A non-empty bundle replaces it outright rather than adding to it: the
    // point of pinning is that a compromised public authority cannot mint a
    // certificate this client will accept.
    std::string trustedCaPem;
    // Current binary capability, not the version persisted at enrollment.
    // Empty keeps the legacy request shape for independently composed clients.
    std::string appVersion;
    std::string profileBootId;
    std::optional<std::uint64_t> profileBootElapsedMilliseconds;
    std::chrono::milliseconds requestDeadline{15000};
    std::size_t maximumRequestBytes{64U * 1024U};
    std::size_t maximumResponseBytes{1024U * 1024U};
    std::size_t maximumErrorResponseBytes{16U * 1024U};
    std::size_t maximumResponseHeaderBytes{32U * 1024U};
    int maximumJsonDepth{32};
    bool allowInsecureLoopbackForTests{false};
    ClientApiTransportMode transportMode{ClientApiTransportMode::HttpsTcp};
    std::filesystem::path udpHelperPath;
    std::string udpHelperExpectedSha256;
    ClientApiTrustMode trustMode{ClientApiTrustMode::CertificateAuthority};
    // Exact DER leaf certificate SHA-256 from trusted compiled configuration.
    // Only HTTP/3 supports this mode; trustedCaPem must then be empty.
    std::string leafCertificateSha256;
    // Canonical sha256/<base64 SHA-256 of DER SubjectPublicKeyInfo>.
    std::string spkiSha256;
    // Independently trusted bootstrap SPKI for HTTPS when QUIC is unavailable.
    // Never learned from the failing peer. Signed origins use their own pin.
    std::string tcpFallbackSpkiSha256;
};

class QtNetworkClientApi final : public IClientApi {
public:
    [[nodiscard]] ClientApiResult<LocalNetworks> localNetworks(
        const ClientRequestContext&, std::string_view,
        std::span<const std::uint8_t>, std::string_view,
        const LocalNetworkCommand&) override;
    explicit QtNetworkClientApi(
        QtNetworkClientApiConfiguration configuration);
    ~QtNetworkClientApi() override;

    QtNetworkClientApi(const QtNetworkClientApi&) = delete;
    QtNetworkClientApi& operator=(const QtNetworkClientApi&) = delete;
    QtNetworkClientApi(QtNetworkClientApi&&) = delete;
    QtNetworkClientApi& operator=(QtNetworkClientApi&&) = delete;

    // Points every later request at a different entry origin. Returns false and
    // changes nothing if a non-empty origin fails the constructor validation.
    // An empty value explicitly clears discovery and blocks every request.
    //
    // Callers must switch the enrolment lifecycle to the same origin: proofs
    // are bound to the URL they authorise, so an origin change that only
    // reaches this object produces proofs the service will reject.
    [[nodiscard]] bool setOrigin(std::string_view origin);
    // Only a previously verified signed policy may supply this origin/pin.
    // A later setOrigin restores the constructor's compiled trust settings.
    [[nodiscard]] bool setSignedOrigin(std::string_view origin,
        std::string_view spkiPin);
    [[nodiscard]] bool setProfileBootContext(std::string_view bootId,
        std::optional<std::uint64_t> elapsedMilliseconds);
    // Worker-thread scoped control for a whole enrollment operation. Every
    // request shares its original absolute deadline and cancellation token.
    void setOperationControl(ClientApiRequestControl control);

    // Public, identity-verified availability probe. It never depends on an
    // optional signed catalog and shares the caller's original deadline.
    [[nodiscard]] ClientApiResult<bool> probeOrigin(const ClientRequestContext& context);

    // Applies to the entire control-plane operation (including token refresh).
    // Required with no route deliberately fails closed before any network I/O.
    // The caller must match the agent's route selection to its active session.
    [[nodiscard]] bool setTunnelRoute(bool required,
        std::optional<agent::LocalAgentTunnelRoute> route = std::nullopt);

    [[nodiscard]] ClientApiResult<CatalogFetchResponse>
    fetchCatalog(const ClientRequestContext& context) override;

    [[nodiscard]] ClientApiResult<SignedResourceResponse> fetchSignedResource(
        const ClientRequestContext& context, ClientSignedResource resource,
        std::string_view deviceId,
        std::span<const std::uint8_t> accessToken,
        std::string_view dpopProof, std::string_view etag,
        std::string_view locale = "ru") override;

    [[nodiscard]] ClientApiResult<DiagnosticsSubmitResponse> submitDiagnostics(
        const ClientRequestContext& context, std::string_view deviceId,
        std::span<const std::uint8_t> accessToken, std::string_view dpopProof,
        std::string_view canonicalPackage, const ClientApiRequestControl& control = {}) override;

    [[nodiscard]] ClientApiResult<SignedResourceResponse> renameAccountDevice(
        const ClientRequestContext& context,
        std::string_view targetId,
        std::span<const std::uint8_t> accessToken,
        std::string_view dpopProof,
        std::string_view canonicalNameJson) override;

    [[nodiscard]] ClientApiResult<SignedResourceResponse> revokeAccountDevice(
        const ClientRequestContext& context,
        std::string_view targetId,
        std::span<const std::uint8_t> accessToken,
        std::string_view dpopProof) override;

    [[nodiscard]] ClientApiResult<EnrollmentChallenge>
    createEnrollmentChallenge(
        const ClientRequestContext& context,
        const EnrollmentChallengeRequest& request) override;

    [[nodiscard]] ClientApiResult<EnrollmentCompletion>
    completeEnrollment(
        const ClientRequestContext& context,
        std::string_view challengeId,
        std::string_view dpopProof) override;

    [[nodiscard]] ClientApiResult<PairingClaimResponse> claimPairing(
        const ClientRequestContext& context,
        const PairingClaimRequest& request,
        std::string_view dpopProof) override;

    [[nodiscard]] ClientApiResult<PairingStatusResponse> fetchPairingStatus(
        const ClientRequestContext& context,
        std::string_view pairingId,
        std::string_view dpopProof,
        std::string_view etag = {}) override;

    [[nodiscard]] ClientApiResult<PairingCompletion> completePairing(
        const ClientRequestContext& context,
        std::string_view pairingId,
        std::string_view dpopProof) override;

    [[nodiscard]] ClientApiResult<SessionTokens> refreshSession(
        const ClientRequestContext& context,
        std::string_view deviceId,
        std::span<const std::uint8_t> refreshCredential,
        std::string_view dpopProof) override;

    [[nodiscard]] ClientApiResult<ProfileFetchResponse>
    fetchProfile(
        const ClientRequestContext& context,
        std::string_view deviceId,
        std::span<const std::uint8_t> accessToken,
        std::string_view dpopProof,
        std::string_view etag) override;

    [[nodiscard]] ClientApiResult<ReconcileResponse>
    reconcileProfile(
        const ClientRequestContext& context,
        std::string_view deviceId,
        std::string_view profileId,
        ReconcileReason reason,
        std::uint64_t lastAcceptedVersion,
        std::span<const std::uint8_t> accessToken,
        std::string_view dpopProof) override;

    [[nodiscard]] ClientApiResult<RevokeResponse> revokeDevice(
        const ClientRequestContext& context,
        std::string_view deviceId,
        std::span<const std::uint8_t> accessToken,
        std::string_view dpopProof) override;

    [[nodiscard]] ClientApiResult<SubscriptionStatus> fetchSubscription(
        const ClientRequestContext& context,
        std::string_view deviceId,
        std::span<const std::uint8_t> accessToken,
        std::string_view dpopProof) override;

    [[nodiscard]] ClientApiResult<DeviceExits> fetchExits(
        const ClientRequestContext& context,
        std::string_view deviceId,
        std::span<const std::uint8_t> accessToken,
        std::string_view dpopProof) override;

    [[nodiscard]] ClientApiResult<DeviceExits> selectExit(
        const ClientRequestContext& context,
        std::string_view deviceId,
        std::span<const std::uint8_t> accessToken,
        std::string_view dpopProof,
        std::string_view exitCode) override;

    [[nodiscard]] ClientApiResult<EntryControlDiscovery> fetchEntryControl(
        const ClientRequestContext& context,
        std::string_view deviceId,
        std::span<const std::uint8_t> accessToken,
        std::string_view dpopProof) override;

    // The entry's own exit-switch service, reached through the captured
    // tunnel route only (never the underlay): lists the exits, or switches
    // to `exitCode` when given. TransportFailure without a tunnel route or
    // without a gateway of `discovery` in the tunnel's own /24.
    [[nodiscard]] ClientApiResult<DeviceExits> entryControlExits(
        const EntryControlDiscovery& discovery,
        std::optional<std::string_view> exitCode);

private:
    class Impl;
    std::unique_ptr<Impl> impl_;
};

} // namespace devour::client
