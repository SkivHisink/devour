#include "agent/OpenVpnClientConfig.h"
#include "agent/OpenVpnLanProfile.h"

#include <openssl/ec.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/pkcs12.h>
#if OPENSSL_VERSION_NUMBER >= 0x30000000L
#include <openssl/provider.h>
#endif
#include <openssl/x509.h>
#include <openssl/x509v3.h>

#include <array>
#include <functional>
#include <iostream>
#include <memory>
#include <set>
#include <stdexcept>
#include <string>
#include <string_view>
#include <vector>

#if defined(DEVOUR_OPENSSL_BUILTIN_LEGACY_PROVIDER) && DEVOUR_OPENSSL_BUILTIN_LEGACY_PROVIDER
extern "C" int ossl_legacy_provider_init(const OSSL_CORE_HANDLE*, const OSSL_DISPATCH*, const OSSL_DISPATCH**, void**);
#endif

namespace {
using namespace devour::agent;
using devour::profile::SecretBytes;
using Key = std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)>;
using Cert = std::unique_ptr<X509, decltype(&X509_free)>;
using Bio = std::unique_ptr<BIO, decltype(&BIO_free)>;

void expect(bool condition, const char* message)
{
    if (!condition) throw std::runtime_error(message);
}

SecretBytes bytes(std::string_view text) { return SecretBytes(std::vector<std::uint8_t>(text.begin(), text.end())); }
std::string text(const SecretBytes& bytes)
{
    return {reinterpret_cast<const char*>(bytes.bytes().data()), bytes.size()};
}

std::string bioText(BIO* bio)
{
    char* data = nullptr;
    const auto size = BIO_get_mem_data(bio, &data);
    expect(size > 0 && data, "synthetic PEM encoding failed");
    return {data, static_cast<std::size_t>(size)};
}

Key makeKey()
{
    std::unique_ptr<EVP_PKEY_CTX, decltype(&EVP_PKEY_CTX_free)> context(EVP_PKEY_CTX_new_id(EVP_PKEY_EC, nullptr), EVP_PKEY_CTX_free);
    EVP_PKEY* raw = nullptr;
    expect(context && EVP_PKEY_keygen_init(context.get()) == 1 &&
        EVP_PKEY_CTX_set_ec_paramgen_curve_nid(context.get(), NID_X9_62_prime256v1) == 1 &&
        EVP_PKEY_keygen(context.get(), &raw) == 1, "synthetic key generation failed");
    return Key(raw, EVP_PKEY_free);
}

Cert makeCertificate(EVP_PKEY* key, bool ca, X509* issuer, EVP_PKEY* issuerKey)
{
    Cert certificate(X509_new(), X509_free);
    expect(certificate && X509_set_version(certificate.get(), 2L) == 1 &&
        ASN1_INTEGER_set(X509_get_serialNumber(certificate.get()), ca ? 1L : 2L) == 1 &&
        X509_gmtime_adj(X509_getm_notBefore(certificate.get()), -60L) &&
        X509_gmtime_adj(X509_getm_notAfter(certificate.get()), 86400L) &&
        X509_set_pubkey(certificate.get(), key) == 1, "synthetic certificate setup failed");
    auto* subject = X509_get_subject_name(certificate.get());
    const std::string name = ca ? "Devour LAN test CA" : "synthetic-client";
    expect(X509_NAME_add_entry_by_txt(subject, "CN", MBSTRING_ASC,
        reinterpret_cast<const unsigned char*>(name.data()), static_cast<int>(name.size()), -1, 0) == 1,
        "synthetic certificate name failed");
    expect(X509_set_issuer_name(certificate.get(), issuer ? X509_get_subject_name(issuer) : subject) == 1,
        "synthetic issuer failed");
    auto* extension = X509V3_EXT_conf_nid(nullptr, nullptr, NID_basic_constraints,
        const_cast<char*>(ca ? "critical,CA:TRUE" : "critical,CA:FALSE"));
    expect(extension && X509_add_ext(certificate.get(), extension, -1) == 1, "synthetic CA constraint failed");
    X509_EXTENSION_free(extension);
    expect(X509_sign(certificate.get(), issuerKey ? issuerKey : key, EVP_sha256()) > 0,
        "synthetic certificate signature failed");
    return certificate;
}

std::string pemCertificate(X509* certificate)
{
    Bio bio(BIO_new(BIO_s_mem()), BIO_free);
    expect(bio && PEM_write_bio_X509(bio.get(), certificate) == 1, "synthetic certificate encoding failed");
    return bioText(bio.get());
}

std::string pemKey(EVP_PKEY* key, bool encrypted = false)
{
    Bio bio(BIO_new(BIO_s_mem()), BIO_free);
    constexpr std::string_view password = "synthetic-only";
    expect(bio && PEM_write_bio_PrivateKey(bio.get(), key, encrypted ? EVP_aes_256_cbc() : nullptr,
        encrypted ? reinterpret_cast<const unsigned char*>(password.data()) : nullptr,
        encrypted ? static_cast<int>(password.size()) : 0, nullptr, nullptr) == 1,
        "synthetic private key encoding failed");
    return bioText(bio.get());
}

struct Fixture {
    Key caKey{makeKey()}, clientKey{makeKey()};
    Cert ca{makeCertificate(caKey.get(), true, nullptr, nullptr)};
    Cert client{makeCertificate(clientKey.get(), false, ca.get(), caKey.get())};
    std::string caPem{pemCertificate(ca.get())}, certPem{pemCertificate(client.get())}, keyPem{pemKey(clientKey.get())};
    std::string profile(std::string_view directives = "remote vpn.example.test 1194\nproto udp\n") const
    {
        return "client\ndev tun\n" + std::string(directives) +
            "<ca>\n" + caPem + "</ca>\n<cert>\n" + certPem + "</cert>\n<key>\n" + keyPem + "</key>\n";
    }
};

const Fixture& fixture() { static const Fixture value; return value; }

std::string staticKey()
{
    std::string result = "# Synthetic test control key\n-----BEGIN OpenVPN Static key V1-----\n";
    for (unsigned line = 0U; line < 16U; ++line) result += "0123456789abcdef0123456789abcdef\n";
    return result + "-----END OpenVPN Static key V1-----\n";
}

std::string pkcs12Fixture(const char* password = "", bool legacy = false, int macIterations = 2048, int iterations = 2048,
    bool includeCa = true)
{
    const auto& source = fixture();
#if OPENSSL_VERSION_NUMBER >= 0x30000000L
    std::unique_ptr<OSSL_LIB_CTX, decltype(&OSSL_LIB_CTX_free)> context(OSSL_LIB_CTX_new(), OSSL_LIB_CTX_free);
    std::unique_ptr<OSSL_PROVIDER, decltype(&OSSL_PROVIDER_unload)> standard(
        context ? OSSL_PROVIDER_load(context.get(), "default") : nullptr, OSSL_PROVIDER_unload);
    std::unique_ptr<OSSL_PROVIDER, decltype(&OSSL_PROVIDER_unload)> old(nullptr, OSSL_PROVIDER_unload);
    expect(context && standard, "synthetic provider setup failed");
    if (legacy) {
#if defined(DEVOUR_OPENSSL_BUILTIN_LEGACY_PROVIDER) && DEVOUR_OPENSSL_BUILTIN_LEGACY_PROVIDER
        expect(OSSL_PROVIDER_add_builtin(context.get(), "test-pkcs12-legacy", ossl_legacy_provider_init) == 1,
            "synthetic builtin legacy registration failed");
        old.reset(OSSL_PROVIDER_load(context.get(), "test-pkcs12-legacy"));
        expect(static_cast<bool>(old), "synthetic builtin legacy activation failed");
#else
        throw std::runtime_error("builtin legacy test was called on an unsupported build");
#endif
    }
#endif
    auto* ca = sk_X509_new_null();
    expect(ca != nullptr, "synthetic certificate list failed");
    if (includeCa) expect(sk_X509_push(ca, source.ca.get()) == 1, "synthetic CA list failed");
    std::unique_ptr<PKCS12, decltype(&PKCS12_free)> container(
#if OPENSSL_VERSION_NUMBER >= 0x30000000L
        PKCS12_create_ex(password, "synthetic-client",
        source.clientKey.get(), source.client.get(), ca,
        legacy ? NID_pbe_WithSHA1And3_Key_TripleDES_CBC : 0,
        legacy ? NID_pbe_WithSHA1And40BitRC2_CBC : 0,
        iterations, macIterations, 0, context.get(), nullptr),
#else
        PKCS12_create(password, "synthetic-client", source.clientKey.get(), source.client.get(), ca,
            0, 0, iterations, macIterations, 0),
#endif
        PKCS12_free);
    sk_X509_free(ca);
    expect(static_cast<bool>(container), "synthetic PKCS12 creation failed");
    unsigned char* der = nullptr;
    const int count = i2d_PKCS12(container.get(), &der);
    expect(count > 0 && der, "synthetic PKCS12 DER encoding failed");
    std::string encoded(static_cast<std::size_t>((count + 2) / 3 * 4), '\0');
    const int written = EVP_EncodeBlock(reinterpret_cast<unsigned char*>(encoded.data()), der, count);
    OPENSSL_clear_free(der, static_cast<std::size_t>(count));
    expect(written > 0 && static_cast<std::size_t>(written) == encoded.size(), "synthetic PKCS12 base64 failed");
    return encoded + '\n';
}

std::string trialStationProfile(const std::string& pkcs12, std::string_view extra = {})
{
    // Sanitized directive structure only. Every certificate/key is generated
    // in memory; no real profile, private-key file, or password is read.
    return "client\nport 4000\nremote 203.0.113.8\nremote 198.51.100.9\nproto tcp\ndev tun\ntls-client\n"
        "key-direction 1\ncipher AES-256-CBC\npersist-key\npersist-tun\nkeepalive 10 120\nlink-mtu 1560\n" +
        std::string(extra) + "<tls-auth>\n" + staticKey() + "</tls-auth>\n<pkcs12>\n" + pkcs12 + "</pkcs12>\n";
}

OpenVpnLanProfileResult parse(std::string_view input, std::string_view routes = "192.168.20.0/24", std::string_view identity = {})
{
    return parseOpenVpnLanProfile(bytes(input), routes, identity);
}

void rejected(std::string_view input, std::string_view error, std::string_view routes = "192.168.20.0/24")
{
    const auto result = parse(input, routes);
    expect(!result.parsed() && !result.profile && result.errorCode == error, "unexpected safe rejection code");
    expect(result.errorCode.find("BEGIN") == std::string::npos && result.errorCode.find("example") == std::string::npos,
        "source material leaked in error");
}

void importsMinimalHostnameProfile()
{
    const auto result = parse(fixture().profile(), "10.0.0.0/8,172.16.0.0/12;192.168.0.0/16");
    expect(result.parsed(), "valid self-contained profile rejected");
    const auto& profile = *result.profile;
    expect(profile.configuration.endpoint.hostname == "vpn.example.test" && profile.configuration.endpoint.address.port == 1194U,
        "remote endpoint not retained");
    expect(profile.configuration.serverName == "vpn.example.test" && profile.configuration.mtu == 1500U &&
        profile.configuration.transport == OpenVpnTransport::Udp, "strict default policy incorrect");
    expect(profile.routes.size() == 3U && isValidOpenVpnLanRoutes(profile.routes), "explicit private routes rejected");
    expect(!openVpnLanProfileUsesCaAndServerEkuOnly(bytes(fixture().profile())),
        "import preview ignored the exact name inferred from the endpoint hostname");
}

void importsLiteralEndpointAndExplicitIdentity()
{
    const auto input = fixture().profile("remote 203.0.113.8 443 tcp-client\nverify-x509-name server.example.test name\n");
    const auto result = parse(input, "10.0.0.7/32", "override.example.test");
    expect(result.parsed() && !result.profile->configuration.endpoint.hostname &&
        result.profile->configuration.transport == OpenVpnTransport::TcpTls &&
        result.profile->configuration.serverName == "override.example.test", "literal endpoint/override rejected");
    const auto caOnlyInput = fixture().profile("remote 203.0.113.8 1194\n");
    const auto caOnly = parse(caOnlyInput);
    expect(caOnly.parsed() && caOnly.profile->configuration.localImportPolicy->caAndServerEkuOnly &&
        caOnly.profile->configuration.serverName.empty(), "local CA/EKU-only identity policy rejected");
    expect(!openVpnLanProfileUsesCaAndServerEkuOnly(bytes(input)) &&
        openVpnLanProfileUsesCaAndServerEkuOnly(bytes(caOnlyInput)) &&
        !openVpnLanProfileUsesCaAndServerEkuOnly(bytes("invalid profile")),
        "import preview did not distinguish an exact name, CA/EKU-only verification, and invalid input");
}

void preservesExportedCertificateCommonName()
{
    const auto input = fixture().profile("remote 203.0.113.8 1194\nverify-x509-name server_ABc123 name\n");
    auto result = parse(input);
    expect(result.parsed() && result.profile->configuration.serverName == "server_ABc123", "exported CN case or underscore lost");
    const auto rendered = text(renderOpenVpnClientConfiguration(result.profile->configuration));
    expect(rendered.find("verify-x509-name server_ABc123 name\n") != std::string::npos, "renderer changed exact X509 CN");
    result = parse(input, "192.168.20.0/24", "New_SERVER-42");
    expect(result.parsed() && result.profile->configuration.serverName == "New_SERVER-42", "explicit CN override rejected");
    expect(!isSafeOpenVpnServerName("server name") && !isSafeOpenVpnServerName("name\nup") &&
        !isSafeOpenVpnServerName(std::string(254U, 'a')), "unsafe or oversized CN accepted");
}

void harmlessDirectivesAreParsedButNotExecuted()
{
    const auto input = fixture().profile("# comment\r\nremote vpn.example.test 1194 ; comment\r\nproto udp4\n"
        "dev-type tun\nnobind\npersist-key\npersist-tun\nresolv-retry infinite\nauth-nocache\n"
        "remote-cert-tls server\nverb 3\nmute 10\nsndbuf 0\nrcvbuf 0\nexplicit-exit-notify 1\n"
        "route-nopull\ntun-mtu 1400\ncipher AES-256-GCM\ndata-ciphers AES-256-GCM:AES-128-GCM\nauth SHA256\n"
        "tls-version-min 1.2\ntls-cert-profile preferred\nallow-compression no\n");
    auto result = parse(input);
    expect(result.parsed() && result.profile->configuration.mtu == 1400U, "safe export directives rejected");
    result.profile->configuration.endpoint.hostname.reset();
    result.profile->configuration.endpoint.address.address.bytes[0] = 203U;
    result.profile->configuration.endpoint.address.address.bytes[1] = 0U;
    result.profile->configuration.endpoint.address.address.bytes[2] = 113U;
    result.profile->configuration.endpoint.address.address.bytes[3] = 8U;
    const auto rendered = text(renderOpenVpnClientConfiguration(result.profile->configuration));
    expect(rendered.find("resolv-retry infinite") == std::string::npos && rendered.find("sndbuf") == std::string::npos,
        "original preferences passed through");
}

void importsTlsAuthDirectionOne()
{
    const auto input = fixture().profile("remote vpn.example.test 1194\nkey-direction 1\n") +
        "<tls-auth>\n" + staticKey() + "</tls-auth>\n";
    const auto result = parse(input);
    expect(result.parsed() && result.profile->configuration.tlsAuthKey &&
        result.profile->configuration.tlsAuthDirection == 1U && !result.profile->configuration.tlsCryptKey,
        "inline tls-auth client direction rejected");
}

void importsTlsCryptAndInlineAuthentication()
{
    const auto input = fixture().profile() + "<tls-crypt>\n" + staticKey() + "</tls-crypt>\n"
        "auth-user-pass\n<auth-user-pass>\nunit_user\n password with spaces \n</auth-user-pass>\n";
    const auto result = parse(input);
    expect(result.parsed() && result.profile->configuration.tlsCryptKey &&
        result.profile->configuration.username == "unit_user" &&
        text(*result.profile->configuration.password) == " password with spaces ", "inline credentials changed");
}

void rejectsExternalFilesAndExecutableDirectives()
{
    for (const auto directive : {"ca external.crt", "cert external.crt", "key external.key", "tls-auth external.key 1",
        "tls-crypt external.key", "auth-user-pass external.txt", "pkcs12 external.p12"})
        rejected(fixture().profile() + directive + "\n", "external_reference");
    for (const auto directive : {"script-security 2", "up exploit", "down exploit", "plugin exploit", "config nested.ovpn",
        "management 127.0.0.1 6666", "log output.log", "status output.log", "cd parent", "setenv NAME VALUE",
        "http-proxy proxy.example.test 80", "socks-proxy proxy.example.test 1080"})
        rejected(fixture().profile() + directive + "\n", "unsupported_directive");
}

void rejectsRoutingDnsAndWeakCryptoControls()
{
    for (const auto directive : {"redirect-gateway def1", "route 10.0.0.0 255.0.0.0", "dhcp-option DNS 1.1.1.1",
        "dns server 0 address 1.1.1.1", "block-outside-dns", "pull-filter accept route", "comp-lzo", "compress lz4"})
        rejected(fixture().profile() + directive + "\n", "unsupported_directive");
    for (const auto directive : {"cipher BF-CBC", "auth SHA1", "data-ciphers AES-256-GCM:AES-256-CBC"})
        rejected(fixture().profile() + directive + "\n", "unsupported_crypto");
    rejected(fixture().profile() + "tls-version-min 1.0\n", "invalid_policy");
    rejected(fixture().profile() + "remote-cert-tls client\n", "invalid_tls_identity");
}

void rejectsDuplicateAndMalformedBlocks()
{
    rejected(fixture().profile() + "remote vpn.example.test 1194\n", "duplicate_directive");
    rejected(fixture().profile() + "<ca>\n" + fixture().caPem + "</ca>\n", "duplicate_directive");
    rejected(fixture().profile() + "<connection>\nremote evil 443\n</connection>\n", "unsupported_inline_block");
    rejected(fixture().profile() + "<tls-crypt>\nnot closed\n", "malformed_inline_block");
    rejected(fixture().profile() + "<tls-crypt>\n<key>\n</tls-crypt>\n", "malformed_inline_block");
    rejected("client\ndev tun\nremote vpn.example.test\n", "missing_inline_credentials");
    rejected(fixture().profile() + "auth-user-pass\n", "missing_inline_credentials");
}

void rejectsInvalidEndpointAndTlsIdentity()
{
    for (const auto remote : {"remote 127.0.0.1 1194", "remote 0.0.0.0 1194", "remote vpn.example.test 0",
        "remote vpn.example.test 65536", "remote vpn.example.test 01194", "remote user@vpn.example.test 1194"})
        rejected(fixture().profile(std::string(remote) + "\n"), "invalid_endpoint");
    rejected(fixture().profile("remote vpn.example.test 1194\nproto udp6\n"), "invalid_transport");
    rejected(fixture().profile("remote vpn.example.test 1194 tcp-client\nproto udp\n"), "invalid_transport");
    expect(!parse(fixture().profile(), "10.0.0.0/8", "name\nup exploit").parsed(), "identity directive injection accepted");
    rejected(fixture().profile() + "verify-x509-name vpn.example.test name-prefix\n", "invalid_tls_identity");
}

void rejectsMalformedAndMismatchedPem()
{
    Fixture altered;
    altered.keyPem = "-----BEGIN PRIVATE KEY-----\nnot-base64\n-----END PRIVATE KEY-----\n";
    rejected(altered.profile(), "invalid_credential");
}

void rejectsDifferentAndEncryptedKeys()
{
    Fixture altered;
    altered.keyPem = fixture().keyPem;
    rejected(altered.profile(), "invalid_credential");
    altered.keyPem = pemKey(altered.clientKey.get(), true);
    rejected(altered.profile(), "invalid_credential");
    altered.keyPem = pemKey(altered.clientKey.get());
    altered.caPem = altered.certPem;
    rejected(altered.profile(), "invalid_credential");
}

void rejectsInvalidControlKeysAndDirections()
{
    rejected(fixture().profile() + "<tls-auth>\n" + staticKey() + "</tls-auth>\n", "invalid_tls_control_key");
    rejected(fixture().profile() + "key-direction 0\n", "invalid_tls_control_key");
    rejected(fixture().profile() + "key-direction 1\n<tls-crypt>\n" + staticKey() + "</tls-crypt>\n", "invalid_tls_control_key");
    rejected(fixture().profile() + "<tls-crypt>\nnot a key\n</tls-crypt>\n", "invalid_tls_control_key");
    rejected(fixture().profile() + "key-direction 1\n<tls-auth>\n" + staticKey() + "</tls-auth>\n<tls-crypt>\n" +
        staticKey() + "</tls-crypt>\n", "invalid_tls_control_key");
}

void rejectsNoncanonicalAndNonprivateRoutes()
{
    for (const auto route : {"0.0.0.0/0", "10.0.0.1/24", "010.0.0.0/8", "10.0.0.0/08", "10.0.0.0/33",
        "10.0.0.0/255.0.0.0", "10.0.0.0", "fd00::/8", "10.0.0.0/8\nup", "default"})
        rejected(fixture().profile(), "invalid_route", route);
    for (const auto route : {"8.0.0.0/8", "10.0.0.0/7", "172.0.0.0/8", "172.32.0.0/16", "192.168.0.0/15",
        "127.0.0.0/8", "169.254.0.0/16", "100.64.0.0/10", "224.0.0.0/4"})
        rejected(fixture().profile(), "non_private_route", route);
    rejected(fixture().profile(), "routes_required", " \r\n");
}

void rejectsOverlappingAndExcessRoutes()
{
    for (const auto routes : {"10.0.0.0/8 10.0.1.0/24", "10.0.1.0/24 10.0.0.0/8", "192.168.1.0/24,192.168.1.0/24"})
        rejected(fixture().profile(), "overlapping_routes", routes);
    std::string routes;
    for (unsigned index = 0; index < 33U; ++index) routes += "10.0." + std::to_string(index) + ".0/24 ";
    rejected(fixture().profile(), "too_many_routes", routes);
    rejected(fixture().profile(), "routes_too_large", std::string(4097U, ' '));
}

void validatesRuntimeRouteObjectsIndependently()
{
    auto result = parse(fixture().profile(), "192.168.1.0/24 10.1.0.0/16");
    expect(result.parsed() && isValidOpenVpnLanRoutes(result.profile->routes), "unsorted disjoint routes rejected");
    auto routes = result.profile->routes;
    routes[0].address.bytes[15] = 1U;
    expect(!isValidOpenVpnLanRoutes(routes), "hidden IPv4 bytes accepted");
    routes = result.profile->routes;
    routes[0].address.family = WireGuardAddressFamily::Ipv6;
    expect(!isValidOpenVpnLanRoutes(routes), "IPv6 object accepted");
    routes = result.profile->routes;
    routes[0].prefixLength = 0U;
    expect(!isValidOpenVpnLanRoutes(routes) && !isValidOpenVpnLanRoutes({}), "default or empty route set accepted");
    routes = result.profile->routes;
    routes.push_back(routes[0]);
    expect(!isValidOpenVpnLanRoutes(routes), "duplicate typed route accepted");
}

void boundsInputAndRejectsBinaryOrQuotedSyntax()
{
    rejected({}, "empty_profile");
    rejected(std::string(MaximumOpenVpnLanProfileBytes + 1U, 'a'), "profile_too_large");
    auto binary = fixture().profile(); binary.push_back('\0');
    rejected(binary, "invalid_text");
    rejected(fixture().profile() + "remote \"vpn.example.test\" 1194\n", "malformed_directive");
    rejected(fixture().profile() + std::string(2049U, 'x'), "malformed_directive");
}

void rendererPreservesManagedDefaultsAndIsolatesLanAlias()
{
    auto result = parse(fixture().profile("remote 203.0.113.8 443 tcp-client\nverify-x509-name vpn.example.test name\n"));
    expect(result.parsed(), "renderer fixture rejected");
    const auto managed = text(renderOpenVpnClientConfiguration(result.profile->configuration));
    expect(managed.find("dev-node DevourOpenVPN\n") != std::string::npos &&
        managed.find("route 203.0.113.8 255.255.255.255 net_gateway 1\n") != std::string::npos &&
        managed.find("\nnobind\n") != std::string::npos && managed.find("\nlport ") == std::string::npos,
        "managed defaults changed");
    WireGuardIpAddress source; source.bytes[0] = 192U; source.bytes[1] = 168U; source.bytes[2] = 1U; source.bytes[3] = 9U;
    const auto lan = text(renderOpenVpnClientConfiguration(result.profile->configuration, "DevourOpenVPNLAN", false, source));
    expect(lan.find("dev-node DevourOpenVPNLAN\n") != std::string::npos && lan.find("local 192.168.1.9\n") != std::string::npos &&
        lan.find("\nlport 0\n") != std::string::npos && lan.find("\nnobind\n") == std::string::npos &&
        lan.find("net_gateway") == std::string::npos && lan.find("redirect-gateway") == std::string::npos, "LAN route ownership escaped");
    for (const auto required : {"route-nopull\n", "pull-filter ignore \"dns\"\n", "remote-cert-tls server\n",
        "verify-x509-name vpn.example.test name\n", "tls-version-min 1.2\n", "allow-compression no\n"})
        expect(lan.find(required) != std::string::npos, "strict TLS/DNS renderer policy missing");
}

void rendererSourceBindingUsesEphemeralPortForUdpAndTcp()
{
    auto result = parse(fixture().profile("remote 203.0.113.8 1194\nverify-x509-name vpn.example.test name\n"));
    expect(result.parsed(), "source binding fixture rejected");
    WireGuardIpAddress source;
    source.bytes[0] = 192U; source.bytes[1] = 168U; source.bytes[2] = 1U; source.bytes[3] = 9U;
    for (const auto transport : {OpenVpnTransport::Udp, OpenVpnTransport::TcpTls}) {
        result.profile->configuration.transport = transport;
        const auto bound = text(renderOpenVpnClientConfigurationForPlatform(
            result.profile->configuration, OpenVpnClientPlatform::Windows, "DevourOpenVPNLAN", false, source));
        expect(bound.find("\nlocal 192.168.1.9\n") != std::string::npos &&
            bound.find("\nlport 0\n") != std::string::npos && bound.find("\nnobind\n") == std::string::npos,
            "source-bound client has conflicting bind policy or a fixed local port");
        const auto unbound = text(renderOpenVpnClientConfigurationForPlatform(
            result.profile->configuration, OpenVpnClientPlatform::Windows, "DevourOpenVPNLAN", false));
        expect(unbound.find("\nnobind\n") != std::string::npos &&
            unbound.find("\nlocal ") == std::string::npos && unbound.find("\nlport ") == std::string::npos,
            "client without explicit source changed binding behavior");
        const auto linuxConfig = text(renderOpenVpnClientConfigurationForPlatform(
            result.profile->configuration, OpenVpnClientPlatform::Linux));
        expect(linuxConfig.find("\nnobind\n") != std::string::npos && linuxConfig.find("\nlport ") == std::string::npos,
            "Linux managed binding behavior changed");
    }
}

void rendererEmitsInlineControlKeyAndRejectsInjection()
{
    auto result = parse(fixture().profile("remote 203.0.113.8 1194\nverify-x509-name vpn.example.test name\nkey-direction 1\n") +
        "<tls-auth>\n" + staticKey() + "</tls-auth>\n");
    expect(result.parsed(), "tls-auth renderer fixture rejected");
    const auto rendered = text(renderOpenVpnClientConfiguration(result.profile->configuration, "DevourOpenVPNLAN", false));
    expect(rendered.find("key-direction 1\n<tls-auth>\n") != std::string::npos, "control key not rendered");
    const auto mustThrow = [&](std::string_view alias) {
        try { (void)renderOpenVpnClientConfiguration(result.profile->configuration, alias); }
        catch (const std::invalid_argument&) { return; }
        throw std::runtime_error("renderer accepted alias injection");
    };
    mustThrow("unsafe alias"); mustThrow("name\nup exploit"); mustThrow(""); mustThrow(std::string(64U, 'a'));
    result.profile->configuration.tlsAuthDirection = 0U;
    try { (void)renderOpenVpnClientConfiguration(result.profile->configuration); }
    catch (const std::invalid_argument&) { return; }
    throw std::runtime_error("renderer accepted invalid TLS direction");
}

void importsTrialStationShapeWithoutReadingRealProfile()
{
    const auto result = parse(trialStationProfile(pkcs12Fixture()));
    expect(result.parsed(), "sanitized TrialStation shape rejected");
    const auto& config = result.profile->configuration;
    expect(config.localImportPolicy && config.localImportPolicy->remoteEndpoints.size() == 2U &&
        config.endpoint.address.port == 4000U && config.localImportPolicy->remoteEndpoints[1].address.port == 4000U &&
        config.endpoint.address.address.bytes[0] == 203U &&
        config.localImportPolicy->remoteEndpoints[1].address.address.bytes[0] == 198U,
        "ordered remotes or standalone port were lost");
    expect(config.transport == OpenVpnTransport::TcpTls && config.tlsAuthKey && config.tlsAuthDirection == 1U &&
        config.localImportPolicy->dataChannel == OpenVpnDataChannelMode::LegacyAes256CbcSha1 &&
        config.localImportPolicy->linkMtu == 1560U && config.localImportPolicy->keepaliveSeconds == std::array<std::uint16_t, 2>{10U, 120U},
        "legacy import policy not retained");
    expect(config.localImportPolicy->caAndServerEkuOnly && config.serverName.empty() &&
        text(config.caCertificatePem).starts_with("-----BEGIN CERTIFICATE-----") &&
        text(config.clientPrivateKeyPem).starts_with("-----BEGIN PRIVATE KEY-----"), "PKCS12 did not become validated inline PEM");
}

void importsLegacyPkcs12OnlyThroughBuiltinProvider()
{
#if defined(DEVOUR_OPENSSL_BUILTIN_LEGACY_PROVIDER) && DEVOUR_OPENSSL_BUILTIN_LEGACY_PROVIDER
    const int before = OSSL_PROVIDER_available(nullptr, "legacy");
    const auto encoded = pkcs12Fixture("", true);
    const auto result = parse(trialStationProfile(encoded));
    expect(result.parsed(), "builtin legacy RC2 PKCS12 was rejected");
    expect(OSSL_PROVIDER_available(nullptr, "legacy") == before, "import changed process-global legacy provider availability");
    const auto modernInput = "client\ndev tun\nremote vpn.example.test 1194\n<pkcs12>\n" + encoded + "</pkcs12>\n";
    rejected(modernInput, "pkcs12_unsupported_encryption");
#endif
}

void avoidsFalsePasswordPromptForEmptyPasswordLegacyPkcs12()
{
#if OPENSSL_VERSION_NUMBER >= 0x30000000L && defined(DEVOUR_OPENSSL_BUILTIN_LEGACY_PROVIDER) && DEVOUR_OPENSSL_BUILTIN_LEGACY_PROVIDER
    const auto encoded = pkcs12Fixture("", true);
    {
        // OpenVPN 2.7.5 ssl_openssl.c::tls_ctx_load_pkcs12 first calls
        // PKCS12_parse(..., "", ...), then prompts on ANY parse failure.
        // Reproduce the unsupported-RC2 branch without running a VPN engine,
        // opening credentials, enabling a global provider, or asking a password.
        std::unique_ptr<OSSL_LIB_CTX, decltype(&OSSL_LIB_CTX_free)> context(OSSL_LIB_CTX_new(), OSSL_LIB_CTX_free);
        std::unique_ptr<OSSL_PROVIDER, decltype(&OSSL_PROVIDER_unload)> standard(
            context ? OSSL_PROVIDER_load(context.get(), "default") : nullptr, OSSL_PROVIDER_unload);
        expect(context && standard, "isolated default provider failed");
        auto* previous = OSSL_LIB_CTX_set0_default(context.get());
        expect(previous != nullptr, "isolated thread context failed");
        struct RestoreContext {
            OSSL_LIB_CTX* previous;
            OSSL_LIB_CTX* current;
            ~RestoreContext()
            {
                OSSL_LIB_CTX_set0_default(previous);
                OPENSSL_thread_stop_ex(current);
                ERR_clear_error();
            }
        } restore{previous, context.get()};
        Bio input(BIO_new_mem_buf(encoded.data(), static_cast<int>(encoded.size() - 1U)), BIO_free);
        Bio base64(BIO_new(BIO_f_base64()), BIO_free);
        expect(input && base64 && BIO_push(base64.get(), input.get()), "synthetic base64 reader failed");
        BIO_set_flags(base64.get(), BIO_FLAGS_BASE64_NO_NL);
        std::unique_ptr<PKCS12, decltype(&PKCS12_free)> container(d2i_PKCS12_bio(base64.get(), nullptr), PKCS12_free);
        expect(static_cast<bool>(container), "synthetic container DER decoding failed");
        expect(PKCS12_verify_mac(container.get(), "", 0) == 1,
            "empty password must authenticate the legacy fixture");
        EVP_PKEY* rawKey = nullptr;
        X509* rawCertificate = nullptr;
        STACK_OF(X509)* rawCa = nullptr;
        const auto parsed = PKCS12_parse(container.get(), "", &rawKey, &rawCertificate, &rawCa);
        EVP_PKEY_free(rawKey);
        X509_free(rawCertificate);
        sk_X509_pop_free(rawCa, X509_free);
        expect(parsed == 0, "default-only parse must reproduce the misleading password-prompt branch");
    }

    auto result = parse(trialStationProfile(encoded));
    expect(result.parsed(), "Devour must import the same empty-password legacy container");
    const auto& config = result.profile->configuration;
    expect(!config.username && !config.password, "import invented account authentication");
    const auto rendered = text(renderOpenVpnClientConfiguration(config, "DevourOpenVPNLAN", false, {},
        WindowsOpenVpnDriver::TapWindows6));
    for (const auto forbidden : {"pkcs12", "askpass", "auth-user-pass", "management", "providers ", "ENCRYPTED"})
        expect(rendered.find(forbidden) == std::string::npos, "rendered policy retained a password-prompt source");
    expect(rendered.find("<ca>\n") != std::string::npos && rendered.find("<cert>\n") != std::string::npos &&
        rendered.find("<key>\n-----BEGIN PRIVATE KEY-----\n") != std::string::npos,
        "rendered policy did not use converted inline PEM");
    int passwordCallbacks = 0;
    Bio keyInput(BIO_new_mem_buf(config.clientPrivateKeyPem.bytes().data(),
        static_cast<int>(config.clientPrivateKeyPem.size())), BIO_free);
    Key key(keyInput ? PEM_read_bio_PrivateKey(keyInput.get(), nullptr,
        [](char*, int, int, void* count) {
            ++*static_cast<int*>(count);
            return 0;
        }, &passwordCallbacks) : nullptr, EVP_PKEY_free);
    expect(key && passwordCallbacks == 0, "converted key attempted a password callback");
#endif
}

void rejectsPkcs12PasswordAndMalformedEncoding()
{
    rejected(trialStationProfile(pkcs12Fixture("synthetic-password")), "pkcs12_password_or_integrity");
    rejected(trialStationProfile("not base64!\n"), "invalid_pkcs12");
    rejected(trialStationProfile("AAAA\n"), "invalid_pkcs12");
    rejected(trialStationProfile(pkcs12Fixture() + "AAAA\n"), "invalid_pkcs12");
    rejected(trialStationProfile(pkcs12Fixture("", false, 2048, 2048, false)), "invalid_pkcs12");
}

void boundsPkcs12WorkBeforeDecrypting()
{
    rejected(trialStationProfile(pkcs12Fixture("", false, 100001)), "pkcs12_limits_exceeded");
    rejected(trialStationProfile(pkcs12Fixture("", false, 2048, 100001)), "pkcs12_limits_exceeded");
}

void rejectsMixedCredentialSources()
{
    rejected(fixture().profile() + "<pkcs12>\n" + pkcs12Fixture() + "</pkcs12>\n", "invalid_policy");
    rejected(trialStationProfile(pkcs12Fixture(), "ca [inline]\n"), "invalid_policy");
    rejected(fixture().profile() + "pkcs12 [inline]\n", "missing_inline_credentials");
}

void supportsOrderedRemotesAndExplicitPortOverrides()
{
    auto result = parse(fixture().profile("remote vpn.example.test\nremote backup.example.test 443\nport 4000\nproto tcp\n"));
    expect(result.parsed() && result.profile->configuration.localImportPolicy->remoteEndpoints.size() == 2U &&
        result.profile->configuration.localImportPolicy->remoteEndpoints[0].address.port == 4000U &&
        result.profile->configuration.localImportPolicy->remoteEndpoints[1].address.port == 443U,
        "remote port/default ordering changed");
    rejected(fixture().profile("remote one.example.test\nremote two.example.test\nremote three.example.test\n"
        "remote four.example.test\nremote five.example.test\n"), "too_many_remotes");
    rejected(fixture().profile("remote one.example.test 1194 udp\nremote two.example.test 1194 tcp-client\n"), "invalid_transport");
    rejected(fixture().profile("port 0\nremote vpn.example.test\n"), "invalid_endpoint");
    rejected(fixture().profile("port 4000\nport 4001\nremote vpn.example.test\n"), "duplicate_directive");
}

void boundsKeepaliveAndMutuallyExclusiveMtu()
{
    for (const auto directive : {"keepalive 0 120", "keepalive 10 19", "keepalive 121 600", "keepalive 10 601",
        "link-mtu 1279", "link-mtu 9001"}) rejected(fixture().profile() + directive + "\n", "invalid_policy");
    rejected(fixture().profile() + "link-mtu 1560\ntun-mtu 1500\n", "invalid_policy");
    rejected(fixture().profile() + "cipher AES-256-CBC\nauth SHA256\n", "unsupported_crypto");
}

void rendersExplicitLegacyTapWithoutWeakeningManagedPolicy()
{
    auto result = parse(trialStationProfile(pkcs12Fixture()));
    expect(result.parsed(), "legacy renderer fixture rejected");
    const auto legacy = text(renderOpenVpnClientConfiguration(result.profile->configuration, "DevourOpenVPNLAN", false, {},
        WindowsOpenVpnDriver::TapWindows6));
    for (const auto required : {"windows-driver tap-windows6\ndisable-dco\n", "remote-cert-tls server\n",
        "tls-version-min 1.2\ntls-cert-profile preferred\n", "data-ciphers AES-256-GCM:AES-128-GCM:CHACHA20-POLY1305:AES-256-CBC\n",
        "data-ciphers-fallback AES-256-CBC\n", "auth SHA1\n", "keepalive 10 120\n", "link-mtu 1560\n", "route-nopull\n",
        "pull-filter ignore \"ifconfig-ipv6\"\n"})
        expect(legacy.find(required) != std::string::npos, "legacy TAP policy missing");
    expect(legacy.find("verify-x509-name") == std::string::npos && legacy.find("tun-mtu ") == std::string::npos &&
        legacy.find("<pkcs12>") == std::string::npos && legacy.find("providers ") == std::string::npos,
        "legacy policy bypassed identity contract, combined MTU settings, or exposed original PKCS12");
    bool blockedDco = false;
    try { (void)renderOpenVpnClientConfiguration(result.profile->configuration); }
    catch (const std::invalid_argument&) { blockedDco = true; }
    expect(blockedDco, "CBC silently used the managed DCO path");
    result.profile->configuration.localImportPolicy.reset();
    result.profile->configuration.serverName = "managed.example.test";
    const auto managed = text(renderOpenVpnClientConfiguration(result.profile->configuration));
    expect(managed.find("auth SHA256\n") != std::string::npos && managed.find("AES-256-CBC") == std::string::npos &&
        managed.find("disable-dco") == std::string::npos && managed.find("verify-x509-name managed.example.test name\n") != std::string::npos &&
        managed.find("pull-filter ignore \"ifconfig-ipv6\"") == std::string::npos,
        "managed defaults inherited local legacy relaxation");
}

void legacyExplicitNameStillMustMatchExactly()
{
    auto result = parse(trialStationProfile(pkcs12Fixture(), "verify-x509-name TrialStation_SERVER name\n"));
    expect(result.parsed() && !result.profile->configuration.localImportPolicy->caAndServerEkuOnly, "explicit name lost");
    const auto rendered = text(renderOpenVpnClientConfiguration(result.profile->configuration, "DevourOpenVPNLAN", false, {},
        WindowsOpenVpnDriver::TapWindows6));
    expect(rendered.find("verify-x509-name TrialStation_SERVER name\n") != std::string::npos &&
        rendered.find("remote-cert-tls server\n") != std::string::npos, "explicit legacy name verification removed");
}
} // namespace

int main()
{
    const std::vector<std::pair<const char*, std::function<void()>>> tests{
        {"minimal hostname profile and RFC1918 policy", importsMinimalHostnameProfile},
        {"literal endpoint and explicit TLS identity", importsLiteralEndpointAndExplicitIdentity},
        {"exact exported X509 common name", preservesExportedCertificateCommonName},
        {"harmless source directives never executed", harmlessDirectivesAreParsedButNotExecuted},
        {"inline tls-auth direction one", importsTlsAuthDirectionOne},
        {"inline tls-crypt and authentication", importsTlsCryptAndInlineAuthentication},
        {"external files scripts and plugins rejected", rejectsExternalFilesAndExecutableDirectives},
        {"route DNS and weak crypto controls rejected", rejectsRoutingDnsAndWeakCryptoControls},
        {"duplicate and malformed blocks rejected", rejectsDuplicateAndMalformedBlocks},
        {"invalid endpoint and TLS identity rejected", rejectsInvalidEndpointAndTlsIdentity},
        {"malformed PEM rejected", rejectsMalformedAndMismatchedPem},
        {"mismatched encrypted and non-CA credentials rejected", rejectsDifferentAndEncryptedKeys},
        {"invalid control keys and directions rejected", rejectsInvalidControlKeysAndDirections},
        {"noncanonical and nonprivate routes rejected", rejectsNoncanonicalAndNonprivateRoutes},
        {"overlapping and excessive routes rejected", rejectsOverlappingAndExcessRoutes},
        {"runtime route objects independently validated", validatesRuntimeRouteObjectsIndependently},
        {"bounded text and restricted syntax", boundsInputAndRejectsBinaryOrQuotedSyntax},
        {"renderer managed defaults and LAN isolation", rendererPreservesManagedDefaultsAndIsolatesLanAlias},
        {"renderer ephemeral source binding for UDP and TCP", rendererSourceBindingUsesEphemeralPortForUdpAndTcp},
        {"renderer inline control key and injection rejection", rendererEmitsInlineControlKeyAndRejectsInjection},
#if OPENSSL_VERSION_NUMBER >= 0x30000000L
        {"sanitized TrialStation shape with inline PKCS12", importsTrialStationShapeWithoutReadingRealProfile},
#if defined(DEVOUR_OPENSSL_BUILTIN_LEGACY_PROVIDER) && DEVOUR_OPENSSL_BUILTIN_LEGACY_PROVIDER
        {"legacy PKCS12 uses only isolated builtin provider", importsLegacyPkcs12OnlyThroughBuiltinProvider},
        {"empty-password legacy PKCS12 avoids OpenVPN false password prompt", avoidsFalsePasswordPromptForEmptyPasswordLegacyPkcs12},
#endif
        {"PKCS12 password and malformed encoding rejected", rejectsPkcs12PasswordAndMalformedEncoding},
        {"PKCS12 KDF work bounded before decryption", boundsPkcs12WorkBeforeDecrypting},
        {"mixed PEM and PKCS12 sources rejected", rejectsMixedCredentialSources},
#endif
        {"ordered remotes standalone port and bounds", supportsOrderedRemotesAndExplicitPortOverrides},
        {"keepalive and MTU bounds", boundsKeepaliveAndMutuallyExclusiveMtu},
#if OPENSSL_VERSION_NUMBER >= 0x30000000L
        {"legacy TAP policy isolated from managed defaults", rendersExplicitLegacyTapWithoutWeakeningManagedPolicy},
        {"legacy explicit X509 name retained", legacyExplicitNameStillMustMatchExactly},
#endif
    };
    std::size_t passed = 0U;
    for (const auto& [name, test] : tests) {
        try { test(); ++passed; std::cout << "[PASS] " << name << '\n'; }
        catch (const std::exception& error) { std::cerr << "[FAIL] " << name << ": " << error.what() << '\n'; }
    }
    std::cout << passed << '/' << tests.size() << " tests passed\n";
    return passed == tests.size() ? 0 : 1;
}
