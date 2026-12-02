#include "agent/OpenVpnLanProfile.h"
#include "agent/OpenVpnClientConfig.h"

#include <openssl/evp.h>
#include <openssl/err.h>
#include <openssl/pem.h>
#include <openssl/pkcs12.h>
#if OPENSSL_VERSION_NUMBER >= 0x30000000L
#include <openssl/provider.h>
#endif
#include <openssl/x509.h>
#include <openssl/x509v3.h>

#include <algorithm>
#include <array>
#include <charconv>
#include <memory>
#include <set>
#include <span>
#include <utility>

#if defined(DEVOUR_OPENSSL_BUILTIN_LEGACY_PROVIDER) && DEVOUR_OPENSSL_BUILTIN_LEGACY_PROVIDER
extern "C" int ossl_legacy_provider_init(const OSSL_CORE_HANDLE*, const OSSL_DISPATCH*, const OSSL_DISPATCH**, void**);
#endif

namespace devour::agent {
namespace {
using View = std::string_view;
constexpr std::size_t MaximumInlineBytes = 32U * 1024U;
constexpr std::size_t MaximumRoutesTextBytes = 4096U;

View trim(View text) noexcept
{
    const auto first = text.find_first_not_of(" \t\r\n");
    if (first == View::npos) return {};
    return text.substr(first, text.find_last_not_of(" \t\r\n") - first + 1U);
}

View nextLine(View& text) noexcept
{
    const auto end = text.find('\n');
    auto line = text.substr(0, end);
    text = end == View::npos ? View{} : text.substr(end + 1U);
    if (!line.empty() && line.back() == '\r') line.remove_suffix(1U);
    return line;
}

bool printableText(View text) noexcept
{
    return std::ranges::all_of(text, [](unsigned char character) {
        return (character >= 32U && character <= 126U) || character == '\t' || character == '\r' || character == '\n';
    });
}

bool number(View text, unsigned maximum, unsigned& result) noexcept
{
    if (text.empty() || (text.size() > 1U && text.front() == '0')) return false;
    const auto converted = std::from_chars(text.data(), text.data() + text.size(), result);
    return converted.ec == std::errc{} && converted.ptr == text.data() + text.size() && result <= maximum;
}

bool ipv4(View text, WireGuardIpAddress& address) noexcept
{
    address = {};
    for (std::size_t index = 0; index < 4U; ++index) {
        const auto end = text.find('.');
        if ((index < 3U) != (end != View::npos)) return false;
        unsigned octet = 0;
        if (!number(text.substr(0, end), 255U, octet)) return false;
        address.bytes[index] = static_cast<std::uint8_t>(octet);
        text = end == View::npos ? View{} : text.substr(end + 1U);
    }
    return true;
}

std::uint32_t ipv4Value(const WireGuardIpAddress& address) noexcept
{
    return (static_cast<std::uint32_t>(address.bytes[0]) << 24U) |
        (static_cast<std::uint32_t>(address.bytes[1]) << 16U) |
        (static_cast<std::uint32_t>(address.bytes[2]) << 8U) | address.bytes[3];
}

const char* parseRoutes(View text, std::vector<WireGuardIpPrefix>& routes)
{
    if (text.size() > MaximumRoutesTextBytes) return "routes_too_large";
    if (trim(text).empty()) return "routes_required";
    if (!printableText(text)) return "invalid_route";
    while (!text.empty()) {
        const auto begin = text.find_first_not_of(" \t\r\n,;");
        if (begin == View::npos) break;
        text.remove_prefix(begin);
        const auto end = text.find_first_of(" \t\r\n,;");
        const auto token = text.substr(0, end);
        text = end == View::npos ? View{} : text.substr(end);
        if (routes.size() >= MaximumOpenVpnLanRoutes) return "too_many_routes";
        const auto slash = token.find('/');
        WireGuardIpPrefix route;
        unsigned length = 0U;
        if (slash == View::npos || !ipv4(token.substr(0, slash), route.address) ||
            !number(token.substr(slash + 1U), 32U, length) || length == 0U) return "invalid_route";
        route.prefixLength = static_cast<std::uint8_t>(length);
        const auto bits = ipv4Value(route.address);
        const auto mask = std::uint32_t{0xffffffffU} << (32U - length);
        if ((bits & mask) != bits) return "invalid_route";
        const bool privateNetwork = (length >= 8U && (bits & 0xff000000U) == 0x0a000000U) ||
            (length >= 12U && (bits & 0xfff00000U) == 0xac100000U) ||
            (length >= 16U && (bits & 0xffff0000U) == 0xc0a80000U);
        if (!privateNetwork) return "non_private_route";
        for (const auto& prior : routes) {
            const auto common = (std::min)(length, static_cast<unsigned>(prior.prefixLength));
            const auto commonMask = std::uint32_t{0xffffffffU} << (32U - common);
            if ((bits & commonMask) == (ipv4Value(prior.address) & commonMask)) return "overlapping_routes";
        }
        routes.push_back(route);
    }
    return routes.empty() ? "routes_required" : nullptr;
}

profile::SecretBytes secret(View text)
{
    return profile::SecretBytes(std::vector<std::uint8_t>(text.begin(), text.end()));
}

using Certificate = std::unique_ptr<X509, decltype(&X509_free)>;
using Bio = std::unique_ptr<BIO, decltype(&BIO_free)>;
using PrivateKey = std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)>;

bool readCertificates(View text, bool ca, Certificate& first)
{
    constexpr View begin = "-----BEGIN CERTIFICATE-----";
    constexpr View end = "-----END CERTIFICATE-----";
    unsigned count = 0U;
    while (!(text = trim(text)).empty()) {
        if (++count > 8U || !text.starts_with(begin)) return false;
        const auto finish = text.find(end);
        if (finish == View::npos) return false;
        const auto pem = text.substr(0, finish + end.size());
        Bio bio(BIO_new_mem_buf(pem.data(), static_cast<int>(pem.size())), BIO_free);
        Certificate certificate(bio ? PEM_read_bio_X509(bio.get(), nullptr, nullptr, nullptr) : nullptr, X509_free);
        if (!certificate || (ca && X509_check_ca(certificate.get()) <= 0)) return false;
        if (!first) first = std::move(certificate);
        text.remove_prefix(pem.size());
    }
    return count > 0U;
}

int refusePassword(char*, int, int, void*) noexcept { return 0; }

bool validCredentials(View ca, View certificate, View key)
{
    Certificate caFirst(nullptr, X509_free), client(nullptr, X509_free);
    if (!readCertificates(ca, true, caFirst) || !readCertificates(certificate, false, client)) return false;
    key = trim(key);
    if (key.find("ENCRYPTED") != View::npos || key.find('<') != View::npos || key.find('>') != View::npos) return false;
    constexpr std::array<View, 3> labels{"PRIVATE KEY", "RSA PRIVATE KEY", "EC PRIVATE KEY"};
    bool envelope = false;
    for (const auto label : labels) {
        const auto begin = "-----BEGIN " + std::string(label) + "-----";
        const auto end = "-----END " + std::string(label) + "-----";
        if (key.starts_with(begin) && key.ends_with(end) && key.find(end) == key.size() - end.size()) envelope = true;
    }
    if (!envelope) return false;
    Bio bio(BIO_new_mem_buf(key.data(), static_cast<int>(key.size())), BIO_free);
    PrivateKey privateKey(bio ? PEM_read_bio_PrivateKey(bio.get(), nullptr, refusePassword, nullptr) : nullptr, EVP_PKEY_free);
    if (!privateKey || X509_check_private_key(client.get(), privateKey.get()) != 1) return false;
    const auto type = EVP_PKEY_base_id(privateKey.get());
    const auto bits = EVP_PKEY_bits(privateKey.get());
    return (type == EVP_PKEY_RSA && bits >= 2048) || (type == EVP_PKEY_EC && bits >= 256) || type == EVP_PKEY_ED25519;
}

#if OPENSSL_VERSION_NUMBER >= 0x30000000L
struct WipingVector {
    std::vector<std::uint8_t> value;
    ~WipingVector() { profile::secureWipe(value); }
};

bool decodeBase64(View input, WipingVector& output)
{
    output.value.reserve(input.size() / 4U * 3U + 3U);
    std::array<unsigned, 4U> block{};
    std::size_t count = 0U;
    bool finished = false;
    for (const unsigned char character : input) {
        if (character == '\r' || character == '\n' || character == ' ' || character == '\t') continue;
        if (finished) return false;
        unsigned value = 64U;
        if (character >= 'A' && character <= 'Z') value = character - 'A';
        else if (character >= 'a' && character <= 'z') value = character - 'a' + 26U;
        else if (character >= '0' && character <= '9') value = character - '0' + 52U;
        else if (character == '+') value = 62U;
        else if (character == '/') value = 63U;
        else if (character != '=') return false;
        block[count++] = value;
        if (count != 4U) continue;
        if (block[0] == 64U || block[1] == 64U || (block[2] == 64U && block[3] != 64U) ||
            (block[2] == 64U && (block[1] & 15U) != 0U) || (block[3] == 64U && block[2] != 64U && (block[2] & 3U) != 0U)) return false;
        output.value.push_back(static_cast<std::uint8_t>((block[0] << 2U) | (block[1] >> 4U)));
        if (block[2] != 64U) output.value.push_back(static_cast<std::uint8_t>((block[1] << 4U) | (block[2] >> 2U)));
        if (block[3] != 64U) output.value.push_back(static_cast<std::uint8_t>((block[2] << 6U) | block[3]));
        finished = block[3] == 64U;
        count = 0U;
    }
    return count == 0U && !output.value.empty();
}

bool boundedInteger(const ASN1_INTEGER* value, std::uint64_t maximum, std::uint64_t minimum = 1U) noexcept
{
    std::uint64_t decoded = 0U;
    return value && ASN1_INTEGER_get_uint64(&decoded, value) == 1 && decoded >= minimum && decoded <= maximum;
}

View algorithmParameters(const X509_ALGOR* algorithm) noexcept
{
    int type = 0;
    const void* parameter = nullptr;
    X509_ALGOR_get0(nullptr, &type, &parameter, algorithm);
    if (type != V_ASN1_SEQUENCE || !parameter) return {};
    const auto* bytes = static_cast<const ASN1_STRING*>(parameter);
    const auto size = ASN1_STRING_length(bytes);
    return size > 0 ? View(reinterpret_cast<const char*>(ASN1_STRING_get0_data(bytes)), static_cast<std::size_t>(size)) : View{};
}

const char* boundedEncryption(const X509_ALGOR* algorithm, bool& needsLegacy)
{
    if (!algorithm) return "invalid_pkcs12";
    const int type = OBJ_obj2nid(algorithm->algorithm);
    const auto parameters = algorithmParameters(algorithm);
    if (parameters.empty()) return "invalid_pkcs12";
    const auto* cursor = reinterpret_cast<const unsigned char*>(parameters.data());
    const auto* end = cursor + parameters.size();
    if (type == NID_pbe_WithSHA1And3_Key_TripleDES_CBC || type == NID_pbe_WithSHA1And40BitRC2_CBC ||
        type == NID_pbe_WithSHA1And128BitRC2_CBC) {
        std::unique_ptr<PBEPARAM, decltype(&PBEPARAM_free)> pbe(d2i_PBEPARAM(nullptr, &cursor, static_cast<long>(parameters.size())), PBEPARAM_free);
        if (!pbe || cursor != end || !pbe->salt || ASN1_STRING_length(pbe->salt) < 1 || ASN1_STRING_length(pbe->salt) > 64)
            return "invalid_pkcs12";
        if (!boundedInteger(pbe->iter, 100000U)) return "pkcs12_limits_exceeded";
        needsLegacy = type != NID_pbe_WithSHA1And3_Key_TripleDES_CBC;
        return nullptr;
    }
    if (type != NID_pbes2) return "pkcs12_unsupported_encryption";
    std::unique_ptr<PBE2PARAM, decltype(&PBE2PARAM_free)> pbe(d2i_PBE2PARAM(nullptr, &cursor, static_cast<long>(parameters.size())), PBE2PARAM_free);
    if (!pbe || cursor != end || !pbe->keyfunc || !pbe->encryption || OBJ_obj2nid(pbe->keyfunc->algorithm) != NID_id_pbkdf2)
        return "pkcs12_unsupported_encryption";
    const auto cipher = OBJ_obj2nid(pbe->encryption->algorithm);
    if (cipher != NID_aes_128_cbc && cipher != NID_aes_192_cbc && cipher != NID_aes_256_cbc) return "pkcs12_unsupported_encryption";
    const auto kdfParameters = algorithmParameters(pbe->keyfunc);
    if (kdfParameters.empty()) return "invalid_pkcs12";
    cursor = reinterpret_cast<const unsigned char*>(kdfParameters.data());
    end = cursor + kdfParameters.size();
    std::unique_ptr<PBKDF2PARAM, decltype(&PBKDF2PARAM_free)> kdf(
        d2i_PBKDF2PARAM(nullptr, &cursor, static_cast<long>(kdfParameters.size())), PBKDF2PARAM_free);
    if (!kdf || cursor != end || !kdf->salt || kdf->salt->type != V_ASN1_OCTET_STRING || !kdf->salt->value.octet_string ||
        ASN1_STRING_length(kdf->salt->value.octet_string) < 1 || ASN1_STRING_length(kdf->salt->value.octet_string) > 64)
        return "invalid_pkcs12";
    if (!boundedInteger(kdf->iter, 100000U) || (kdf->keylength && !boundedInteger(kdf->keylength, 64U)))
        return "pkcs12_limits_exceeded";
    if (kdf->prf) {
        const auto digest = OBJ_obj2nid(kdf->prf->algorithm);
        if (digest != NID_hmacWithSHA1 && digest != NID_hmacWithSHA256 && digest != NID_hmacWithSHA384 && digest != NID_hmacWithSHA512)
            return "pkcs12_unsupported_encryption";
    }
    return nullptr;
}

class LocalPkcs12Context {
public:
    LocalPkcs12Context() : context_(OSSL_LIB_CTX_new(), OSSL_LIB_CTX_free),
        defaultProvider_(context_ ? OSSL_PROVIDER_load(context_.get(), "default") : nullptr, OSSL_PROVIDER_unload)
    {
        if (context_ && defaultProvider_) previous_ = OSSL_LIB_CTX_set0_default(context_.get());
    }
    ~LocalPkcs12Context()
    {
        if (previous_) OSSL_LIB_CTX_set0_default(previous_);
        if (context_) OPENSSL_thread_stop_ex(context_.get());
        ERR_clear_error();
    }
    bool valid() const noexcept { return previous_ != nullptr; }
    OSSL_LIB_CTX* get() const noexcept { return context_.get(); }
    bool enableBuiltinLegacy()
    {
        if (legacyProvider_) return true;
#if defined(DEVOUR_OPENSSL_BUILTIN_LEGACY_PROVIDER) && DEVOUR_OPENSSL_BUILTIN_LEGACY_PROVIDER
        // This symbol is compile/link-probed against pinned libcrypto. No
        // OPENSSL_MODULES, environment, config, or filesystem module search.
        if (!OSSL_PROVIDER_add_builtin(context_.get(), "devour-pkcs12-legacy", ossl_legacy_provider_init)) return false;
        legacyProvider_.reset(OSSL_PROVIDER_load(context_.get(), "devour-pkcs12-legacy"));
        return static_cast<bool>(legacyProvider_);
#else
        return false;
#endif
    }
private:
    std::unique_ptr<OSSL_LIB_CTX, decltype(&OSSL_LIB_CTX_free)> context_;
    std::unique_ptr<OSSL_PROVIDER, decltype(&OSSL_PROVIDER_unload)> defaultProvider_;
    std::unique_ptr<OSSL_PROVIDER, decltype(&OSSL_PROVIDER_unload)> legacyProvider_{nullptr, OSSL_PROVIDER_unload};
    OSSL_LIB_CTX* previous_{nullptr};
};

void wipePrivateInfo(const PKCS8_PRIV_KEY_INFO* info) noexcept
{
    const unsigned char* bytes = nullptr;
    int length = 0;
    if (info && PKCS8_pkey_get0(nullptr, &bytes, &length, nullptr, info) && bytes && length > 0)
        profile::secureWipe(std::span(const_cast<unsigned char*>(bytes), static_cast<std::size_t>(length)));
}

struct BagsDeleter {
    void operator()(STACK_OF(PKCS12_SAFEBAG)* bags) const noexcept
    {
        if (!bags) return;
        for (int index = 0; index < sk_PKCS12_SAFEBAG_num(bags); ++index) {
            const auto* bag = sk_PKCS12_SAFEBAG_value(bags, index);
            if (PKCS12_SAFEBAG_get_nid(bag) == NID_keyBag) wipePrivateInfo(PKCS12_SAFEBAG_get0_p8inf(bag));
        }
        sk_PKCS12_SAFEBAG_pop_free(bags, PKCS12_SAFEBAG_free);
    }
};
struct SafeDeleter {
    void operator()(STACK_OF(PKCS7)* safes) const noexcept
    {
        if (!safes) return;
        for (int index = 0; index < sk_PKCS7_num(safes); ++index) {
            auto* safe = sk_PKCS7_value(safes, index);
            // An unencrypted safe may retain a DER copy of a plaintext keybag
            // even after its separately decoded key object has been wiped.
            if (safe && PKCS7_type_is_data(safe) && safe->d.data) {
                const auto length = ASN1_STRING_length(safe->d.data);
                const auto* data = ASN1_STRING_get0_data(safe->d.data);
                if (data && length > 0) profile::secureWipe(std::span(
                    const_cast<unsigned char*>(data), static_cast<std::size_t>(length)));
            }
        }
        sk_PKCS7_pop_free(safes, PKCS7_free);
    }
};
struct WipingBioDeleter {
    void operator()(BIO* bio) const noexcept
    {
        if (!bio) return;
        char* data = nullptr;
        const auto length = BIO_get_mem_data(bio, &data);
        if (length > 0 && data) profile::secureWipe(std::span(reinterpret_cast<std::uint8_t*>(data), static_cast<std::size_t>(length)));
        BIO_free(bio);
    }
};
using WipingBio = std::unique_ptr<BIO, WipingBioDeleter>;

std::optional<profile::SecretBytes> secretFromBio(BIO* bio)
{
    char* data = nullptr;
    const auto length = BIO_get_mem_data(bio, &data);
    if (!data || length <= 0 || length > static_cast<long>(MaximumInlineBytes)) return std::nullopt;
    return secret(View(data, static_cast<std::size_t>(length)));
}

View trimmedView(View value) noexcept
{
    const auto space = [](const char character) {
        return character == ' ' || character == '\t' || character == '\r' || character == '\n';
    };
    while (!value.empty() && space(value.front())) value.remove_prefix(1U);
    while (!value.empty() && space(value.back())) value.remove_suffix(1U);
    return value;
}

// Some exporters wrap an inline <pkcs12> in PEM armour ("-----BEGIN
// CERTIFICATE-----" ... "-----END CERTIFICATE-----"), which OpenVPN itself
// tolerates because its base64 reader skips those lines. Accept exactly one
// leading BEGIN line with its matching trailing END line, nothing else.
View withoutPemArmour(View input) noexcept
{
    View body = trimmedView(input);
    if (!body.starts_with("-----BEGIN ")) return input;
    const auto firstBreak = body.find('\n');
    if (firstBreak == View::npos || !trimmedView(body.substr(0U, firstBreak)).ends_with("-----")) return input;
    body = trimmedView(body.substr(firstBreak + 1U));
    const auto lastBreak = body.rfind('\n');
    if (lastBreak == View::npos) return input;
    const View tail = trimmedView(body.substr(lastBreak + 1U));
    if (!tail.starts_with("-----END ") || !tail.ends_with("-----")) return input;
    return body.substr(0U, lastBreak);
}

const char* readPkcs12(View encoded, bool allowLegacy, OpenVpnConfiguration& configuration)
{
    WipingVector decoded;
    if (!decodeBase64(withoutPemArmour(encoded), decoded)) return "invalid_pkcs12";
    LocalPkcs12Context context;
    if (!context.valid()) return "invalid_pkcs12";
    const auto* cursor = decoded.value.data();
    const auto* end = cursor + decoded.value.size();
    std::unique_ptr<PKCS12, decltype(&PKCS12_free)> container(
        d2i_PKCS12(nullptr, &cursor, static_cast<long>(decoded.value.size())), PKCS12_free);
    if (!container || cursor != end || !PKCS12_mac_present(container.get())) return "invalid_pkcs12";
    const ASN1_INTEGER* iterations = nullptr;
    const ASN1_OCTET_STRING* salt = nullptr;
    const X509_ALGOR* macAlgorithm = nullptr;
    PKCS12_get0_mac(nullptr, &macAlgorithm, &salt, &iterations, container.get());
    if (!salt || ASN1_STRING_length(salt) < 1 || ASN1_STRING_length(salt) > 64 ||
        (iterations && !boundedInteger(iterations, 100000U))) return "pkcs12_limits_exceeded";
    const auto mac = macAlgorithm ? OBJ_obj2nid(macAlgorithm->algorithm) : NID_undef;
    if (mac != NID_sha1 && mac != NID_sha256 && mac != NID_sha384 && mac != NID_sha512) return "pkcs12_unsupported_encryption";
    // Empty-string and absent-password are the two specified encodings of no
    // password, not password guessing. Never prompt or read another source.
    const char* password = nullptr;
    if (PKCS12_verify_mac(container.get(), nullptr, 0) != 1) {
        if (PKCS12_verify_mac(container.get(), "", 0) != 1) return "pkcs12_password_or_integrity";
        password = "";
    }
    std::unique_ptr<STACK_OF(PKCS7), SafeDeleter> safes(PKCS12_unpack_authsafes(container.get()));
    if (!safes || sk_PKCS7_num(safes.get()) < 1 || sk_PKCS7_num(safes.get()) > 4) return "pkcs12_limits_exceeded";
    PrivateKey privateKey(nullptr, EVP_PKEY_free);
    std::vector<Certificate> certificates;
    unsigned bagCount = 0U;
    for (int index = 0; index < sk_PKCS7_num(safes.get()); ++index) {
        auto* safe = sk_PKCS7_value(safes.get(), index);
        std::unique_ptr<STACK_OF(PKCS12_SAFEBAG), BagsDeleter> bags;
        if (PKCS7_type_is_data(safe)) bags.reset(PKCS12_unpack_p7data(safe));
        else if (PKCS7_type_is_encrypted(safe)) {
            bool needsLegacy = false;
            if (!safe->d.encrypted || !safe->d.encrypted->enc_data) return "invalid_pkcs12";
            if (const auto* error = boundedEncryption(safe->d.encrypted->enc_data->algorithm, needsLegacy)) return error;
            if (needsLegacy && (!allowLegacy || !context.enableBuiltinLegacy())) return "pkcs12_unsupported_encryption";
            bags.reset(PKCS12_unpack_p7encdata(safe, password, password ? 0 : -1));
        } else return "invalid_pkcs12";
        if (!bags) return "pkcs12_password_or_integrity";
        for (int item = 0; item < sk_PKCS12_SAFEBAG_num(bags.get()); ++item) {
            if (++bagCount > 10U) return "pkcs12_limits_exceeded";
            const auto* bag = sk_PKCS12_SAFEBAG_value(bags.get(), item);
            const auto kind = PKCS12_SAFEBAG_get_nid(bag);
            if (kind == NID_keyBag || kind == NID_pkcs8ShroudedKeyBag) {
                if (privateKey) return "invalid_pkcs12";
                if (kind == NID_keyBag) privateKey.reset(EVP_PKCS82PKEY_ex(PKCS12_SAFEBAG_get0_p8inf(bag), context.get(), nullptr));
                else {
                    const X509_ALGOR* algorithm = nullptr;
                    X509_SIG_get0(PKCS12_SAFEBAG_get0_pkcs8(bag), &algorithm, nullptr);
                    bool needsLegacy = false;
                    if (const auto* error = boundedEncryption(algorithm, needsLegacy)) return error;
                    if (needsLegacy && (!allowLegacy || !context.enableBuiltinLegacy())) return "pkcs12_unsupported_encryption";
                    std::unique_ptr<PKCS8_PRIV_KEY_INFO, decltype(&PKCS8_PRIV_KEY_INFO_free)> keyInfo(
                        PKCS12_decrypt_skey_ex(bag, password, password ? 0 : -1, context.get(), nullptr), PKCS8_PRIV_KEY_INFO_free);
                    if (!keyInfo) return "pkcs12_password_or_integrity";
                    privateKey.reset(EVP_PKCS82PKEY_ex(keyInfo.get(), context.get(), nullptr));
                    wipePrivateInfo(keyInfo.get());
                }
                if (!privateKey) return "invalid_pkcs12";
            } else if (kind == NID_certBag && PKCS12_SAFEBAG_get_bag_nid(bag) == NID_x509Certificate) {
                if (certificates.size() >= 9U) return "pkcs12_limits_exceeded";
                Certificate certificate(PKCS12_SAFEBAG_get1_cert(bag), X509_free);
                if (!certificate) return "invalid_pkcs12";
                certificates.push_back(std::move(certificate));
            } else return "invalid_pkcs12"; // No recursive bags, CRLs, secret bags or ignored private keys.
        }
    }
    if (!privateKey || certificates.size() < 2U) return "invalid_pkcs12";
    WipingBio caBio(BIO_new(BIO_s_mem())), certificateBio(BIO_new(BIO_s_mem())), keyBio(BIO_new(BIO_s_mem()));
    if (!caBio || !certificateBio || !keyBio) return "invalid_pkcs12";
    bool matched = false;
    unsigned caCount = 0U;
    for (const auto& certificate : certificates) {
        if (X509_check_private_key(certificate.get(), privateKey.get()) == 1) {
            if (matched || X509_check_ca(certificate.get()) > 0 || PEM_write_bio_X509(certificateBio.get(), certificate.get()) != 1)
                return "invalid_pkcs12";
            matched = true;
        } else {
            if (X509_check_ca(certificate.get()) <= 0 || PEM_write_bio_X509(caBio.get(), certificate.get()) != 1) return "invalid_pkcs12";
            ++caCount;
        }
    }
    if (!matched || caCount == 0U || PEM_write_bio_PrivateKey(keyBio.get(), privateKey.get(), nullptr, nullptr, 0, nullptr, nullptr) != 1)
        return "invalid_pkcs12";
    auto ca = secretFromBio(caBio.get()), certificate = secretFromBio(certificateBio.get()), key = secretFromBio(keyBio.get());
    if (!ca || !certificate || !key) return "pkcs12_limits_exceeded";
    const auto view = [](const profile::SecretBytes& value) { return View(reinterpret_cast<const char*>(value.bytes().data()), value.size()); };
    if (!validCredentials(view(*ca), view(*certificate), view(*key))) return "invalid_credential";
    configuration.caCertificatePem = std::move(*ca);
    configuration.clientCertificatePem = std::move(*certificate);
    configuration.clientPrivateKeyPem = std::move(*key);
    return nullptr;
}
#else
const char* readPkcs12(View, bool, OpenVpnConfiguration&)
{
    // The explicit unpinned OpenSSL 1.1.1 local-test build retains PEM import,
    // but cannot provide an isolated provider context for PKCS12 credentials.
    return "pkcs12_unsupported_encryption";
}
#endif

bool validStaticKey(View text) noexcept
{
    bool started = false, ended = false;
    std::size_t digits = 0;
    while (!text.empty()) {
        const auto line = trim(nextLine(text));
        if (line.empty() || line.starts_with('#')) continue;
        if (!started) {
            if (line != "-----BEGIN OpenVPN Static key V1-----") return false;
            started = true;
        } else if (line == "-----END OpenVPN Static key V1-----") {
            if (ended) return false;
            ended = true;
        } else {
            if (ended || line.size() > 128U) return false;
            for (const char character : line) {
                if (!((character >= '0' && character <= '9') || (character >= 'a' && character <= 'f') ||
                      (character >= 'A' && character <= 'F'))) return false;
                ++digits;
            }
        }
    }
    return started && ended && digits == 512U;
}

struct Tokens {
    std::array<View, 5> values{};
    std::size_t count{0};
};

bool tokenize(View text, Tokens& tokens) noexcept
{
    while (!(text = trim(text)).empty()) {
        if (text.starts_with('#') || text.starts_with(';')) return true;
        if (tokens.count == tokens.values.size()) return false;
        const auto end = text.find_first_of(" \t");
        const auto token = text.substr(0, end);
        if (token.find_first_of("\"'\\<>\r") != View::npos) return false;
        tokens.values[tokens.count++] = token;
        text = end == View::npos ? View{} : text.substr(end);
    }
    return true;
}

bool transport(View text, OpenVpnTransport& result) noexcept
{
    if (text == "udp" || text == "udp4") result = OpenVpnTransport::Udp;
    else if (text == "tcp" || text == "tcp-client" || text == "tcp4-client") result = OpenVpnTransport::TcpTls;
    else return false;
    return true;
}

bool aeadCiphers(View text)
{
    std::set<View> values;
    while (!text.empty()) {
        const auto separator = text.find(':');
        const auto item = text.substr(0, separator);
        if ((item != "AES-256-GCM" && item != "AES-128-GCM" && item != "CHACHA20-POLY1305") ||
            !values.insert(item).second) return false;
        if (separator == View::npos) return true;
        text.remove_prefix(separator + 1U);
    }
    return false;
}

bool credentialLine(View text, std::size_t maximum) noexcept
{
    return !text.empty() && text.size() <= maximum && std::ranges::all_of(text, [](unsigned char character) {
        return character >= 32U && character <= 126U && character != '<' && character != '>';
    });
}
} // namespace

bool isValidOpenVpnLanRoutes(const std::span<const WireGuardIpPrefix> routes) noexcept
{
    if (routes.empty() || routes.size() > MaximumOpenVpnLanRoutes) return false;
    for (std::size_t index = 0U; index < routes.size(); ++index) {
        const auto& route = routes[index];
        if (route.address.family != WireGuardAddressFamily::Ipv4 || route.prefixLength == 0U || route.prefixLength > 32U ||
            !std::all_of(route.address.bytes.begin() + 4, route.address.bytes.end(), [](std::uint8_t byte) { return byte == 0U; })) return false;
        const auto bits = ipv4Value(route.address);
        const auto length = route.prefixLength;
        if ((bits & (std::uint32_t{0xffffffffU} << (32U - length))) != bits) return false;
        if (!((length >= 8U && (bits & 0xff000000U) == 0x0a000000U) ||
              (length >= 12U && (bits & 0xfff00000U) == 0xac100000U) ||
              (length >= 16U && (bits & 0xffff0000U) == 0xc0a80000U))) return false;
        for (std::size_t prior = 0; prior < index; ++prior) {
            const auto mask = std::uint32_t{0xffffffffU} << (32U - (std::min)(length, routes[prior].prefixLength));
            if ((bits & mask) == (ipv4Value(routes[prior].address) & mask)) return false;
        }
    }
    return true;
}

namespace {

OpenVpnLanProfileResult parseProfile(
    const profile::SecretBytes& ovpn, const std::optional<View> routesText, const View serverNameOverride) noexcept
{
    try {
        if (ovpn.size() == 0U) return {.errorCode = "empty_profile"};
        if (ovpn.size() > MaximumOpenVpnLanProfileBytes) return {.errorCode = "profile_too_large"};
        View source(reinterpret_cast<const char*>(ovpn.bytes().data()), ovpn.size());
        if (!printableText(source)) return {.errorCode = "invalid_text"};
        OpenVpnLanProfile result;
        if (routesText) {
            if (const auto* error = parseRoutes(*routesText, result.routes)) return {.errorCode = error};
        }
        result.configuration.mtu = 1500U;
        auto& config = result.configuration;
        config.localImportPolicy.emplace();
        auto& localPolicy = *config.localImportPolicy;
        std::set<View> directives;
        std::array<View, 7> blocks{};
        constexpr std::array<View, 7> blockNames{"ca", "cert", "key", "auth-user-pass", "tls-auth", "tls-crypt", "pkcs12"};
        struct Remote { View host; std::optional<unsigned> port; std::optional<OpenVpnTransport> transport; };
        std::array<Remote, MaximumOpenVpnLanRemotes> remotes{};
        std::size_t remoteCount = 0U;
        std::optional<OpenVpnTransport> globalTransport;
        View declaredName, declaredAuth;
        bool legacyCipher = false;
        std::optional<std::uint8_t> direction;
        unsigned port = 1194U;
        std::size_t lines = 0;
        while (!source.empty()) {
            if (++lines > 4096U) return {.errorCode = "profile_too_large"};
            const auto line = trim(nextLine(source));
            if (line.empty() || line.starts_with('#') || line.starts_with(';')) continue;
            if (line.size() > 2048U) return {.errorCode = "malformed_directive"};
            if (line.starts_with('<')) {
                const auto name = line.size() >= 3U && line.ends_with('>') ? line.substr(1U, line.size() - 2U) : View{};
                const auto found = std::ranges::find(blockNames, name);
                if (found == blockNames.end()) return {.errorCode = "unsupported_inline_block"};
                const auto index = static_cast<std::size_t>(found - blockNames.begin());
                if (!blocks[index].empty()) return {.errorCode = "duplicate_directive"};
                const auto start = source;
                const auto closing = "</" + std::string(name) + ">";
                bool closed = false;
                while (!source.empty()) {
                    if (++lines > 4096U) return {.errorCode = "profile_too_large"};
                    const auto before = source;
                    const auto blockLine = trim(nextLine(source));
                    if (blockLine == closing) {
                        const auto contents = start.substr(0, start.size() - before.size());
                        blocks[index] = index == 3U ? contents : trim(contents);
                        closed = true;
                        break;
                    }
                    if (blockLine.find('<') != View::npos || blockLine.find('>') != View::npos ||
                        start.size() - source.size() > MaximumInlineBytes) return {.errorCode = "malformed_inline_block"};
                }
                if (!closed || blocks[index].empty() || blocks[index].size() > MaximumInlineBytes)
                    return {.errorCode = "malformed_inline_block"};
                continue;
            }
            Tokens tokens;
            if (!tokenize(line, tokens) || tokens.count == 0U) return {.errorCode = "malformed_directive"};
            const auto command = tokens.values[0];
            const auto arg = tokens.values[1];
            if (!directives.insert(command).second && command != "remote") return {.errorCode = "duplicate_directive"};
            if (command == "client" || command == "tls-client" || command == "nobind" || command == "persist-key" ||
                command == "persist-tun" || command == "auth-nocache" || command == "route-nopull") {
                if (tokens.count != 1U) return {.errorCode = "malformed_directive"};
            } else if (command == "dev" || command == "dev-type") {
                if (tokens.count != 2U || arg != "tun") return {.errorCode = "invalid_policy"};
            } else if (command == "proto") {
                OpenVpnTransport parsed;
                if (tokens.count != 2U || !transport(arg, parsed)) return {.errorCode = "invalid_transport"};
                globalTransport = parsed;
            } else if (command == "remote") {
                if (remoteCount == remotes.size()) return {.errorCode = "too_many_remotes"};
                unsigned remotePort = 0U;
                if (tokens.count < 2U || tokens.count > 4U ||
                    (tokens.count >= 3U && (!number(tokens.values[2], 65535U, remotePort) || remotePort == 0U)))
                    return {.errorCode = "invalid_endpoint"};
                auto& remote = remotes[remoteCount++];
                remote.host = arg;
                if (tokens.count >= 3U) remote.port = remotePort;
                if (tokens.count == 4U) {
                    OpenVpnTransport parsed;
                    if (!transport(tokens.values[3], parsed)) return {.errorCode = "invalid_transport"};
                    remote.transport = parsed;
                }
            } else if (command == "port") {
                if (tokens.count != 2U || !number(arg, 65535U, port) || port == 0U) return {.errorCode = "invalid_endpoint"};
            } else if (command == "verify-x509-name") {
                if (tokens.count != 3U || tokens.values[2] != "name") return {.errorCode = "invalid_tls_identity"};
                declaredName = arg;
            } else if (command == "remote-cert-tls") {
                if (tokens.count != 2U || arg != "server") return {.errorCode = "invalid_tls_identity"};
            } else if (command == "key-direction") {
                if (tokens.count != 2U || arg != "1" || direction) return {.errorCode = "invalid_tls_control_key"};
                direction = 1U;
            } else if (command == "ca" || command == "cert" || command == "key" || command == "tls-auth" || command == "tls-crypt" || command == "pkcs12") {
                if (tokens.count < 2U || arg != "[inline]" || tokens.count > (command == "tls-auth" ? 3U : 2U))
                    return {.errorCode = "external_reference"};
                if (tokens.count == 3U) {
                    if (tokens.values[2] != "1" || direction) return {.errorCode = "invalid_tls_control_key"};
                    direction = 1U;
                }
            } else if (command == "auth-user-pass") {
                if (tokens.count != 1U && !(tokens.count == 2U && arg == "[inline]")) return {.errorCode = "external_reference"};
            } else if (command == "cipher" || command == "data-ciphers") {
                if (command == "cipher" && tokens.count == 2U && arg == "AES-256-CBC") legacyCipher = true;
                else if (tokens.count != 2U || !aeadCiphers(arg) || (command == "cipher" && arg.find(':') != View::npos))
                    return {.errorCode = "unsupported_crypto"};
            } else if (command == "auth") {
                if (tokens.count != 2U || (arg != "SHA256" && arg != "SHA1")) return {.errorCode = "unsupported_crypto"};
                declaredAuth = arg;
            } else if (command == "tls-version-min" || command == "tls-cert-profile" || command == "allow-compression") {
                const auto wanted = command == "tls-version-min" ? "1.2" : command == "tls-cert-profile" ? "preferred" : "no";
                if (tokens.count != 2U || arg != wanted) return {.errorCode = "invalid_policy"};
            } else if (command == "tun-mtu") {
                unsigned mtu = 0;
                if (tokens.count != 2U || !number(arg, 9000U, mtu) || mtu < 1280U) return {.errorCode = "invalid_policy"};
                config.mtu = static_cast<std::uint16_t>(mtu);
            } else if (command == "link-mtu") {
                unsigned mtu = 0U;
                if (tokens.count != 2U || !number(arg, 9000U, mtu) || mtu < 1280U) return {.errorCode = "invalid_policy"};
                localPolicy.linkMtu = static_cast<std::uint16_t>(mtu);
            } else if (command == "keepalive") {
                unsigned interval = 0U, timeout = 0U;
                if (tokens.count != 3U || !number(arg, 120U, interval) || interval == 0U ||
                    !number(tokens.values[2], 600U, timeout) || timeout < interval * 2U) return {.errorCode = "invalid_policy"};
                localPolicy.keepaliveSeconds = std::array<std::uint16_t, 2U>{
                    static_cast<std::uint16_t>(interval), static_cast<std::uint16_t>(timeout)};
            } else if (command == "resolv-retry" && tokens.count == 2U && arg == "infinite") {
                // Harmless source retry preference is replaced by bounded runtime policy.
            } else if (command == "verb" || command == "mute" || command == "resolv-retry" || command == "connect-retry-max" ||
                command == "sndbuf" || command == "rcvbuf" || command == "explicit-exit-notify") {
                unsigned ignored = 0U;
                const unsigned maximum = command == "verb" ? 4U : command == "mute" ? 100U :
                    command == "explicit-exit-notify" ? 1U : command == "connect-retry-max" ? 10U :
                    command == "resolv-retry" ? 86400U : 1048576U;
                if (!(command == "explicit-exit-notify" && tokens.count == 1U) &&
                    (tokens.count != 2U || !number(arg, maximum, ignored))) return {.errorCode = "invalid_policy"};
            } else {
                return {.errorCode = "unsupported_directive"};
            }
        }
        if (!directives.contains("client") || !directives.contains("dev")) return {.errorCode = "invalid_policy"};
        if (localPolicy.linkMtu && directives.contains("tun-mtu")) return {.errorCode = "invalid_policy"};
        if (legacyCipher) {
            if (!declaredAuth.empty() && declaredAuth != "SHA1") return {.errorCode = "unsupported_crypto"};
            localPolicy.dataChannel = OpenVpnDataChannelMode::LegacyAes256CbcSha1;
        } else if (declaredAuth == "SHA1") return {.errorCode = "unsupported_crypto"};
        const bool hasPkcs12 = !blocks[6].empty();
        if (hasPkcs12 && (!blocks[0].empty() || !blocks[1].empty() || !blocks[2].empty() ||
            directives.contains("ca") || directives.contains("cert") || directives.contains("key"))) return {.errorCode = "invalid_policy"};
        if ((!hasPkcs12 && (blocks[0].empty() || blocks[1].empty() || blocks[2].empty())) ||
            (directives.contains("pkcs12") && !hasPkcs12)) return {.errorCode = "missing_inline_credentials"};
        if (directives.contains("auth-user-pass") && blocks[3].empty()) return {.errorCode = "missing_inline_credentials"};
        if (remoteCount == 0U) return {.errorCode = "invalid_endpoint"};
        std::optional<OpenVpnTransport> selectedTransport;
        for (std::size_t index = 0U; index < remoteCount; ++index) {
            const auto& remote = remotes[index];
            const auto remoteTransport = remote.transport.value_or(globalTransport.value_or(OpenVpnTransport::Udp));
            if ((globalTransport && remote.transport && *globalTransport != *remote.transport) ||
                (selectedTransport && *selectedTransport != remoteTransport)) return {.errorCode = "invalid_transport"};
            selectedTransport = remoteTransport;
            ProtocolEndpoint endpoint;
            endpoint.address.port = static_cast<std::uint16_t>(remote.port.value_or(port));
            if (ipv4(remote.host, endpoint.address.address)) {
                if (!isValidWireGuardEndpointAddress(endpoint.address.address)) return {.errorCode = "invalid_endpoint"};
            } else {
                if (!isCanonicalWireGuardEndpointHostname(remote.host)) return {.errorCode = "invalid_endpoint"};
                endpoint.hostname = std::string(remote.host);
            }
            for (const auto& previous : localPolicy.remoteEndpoints) {
                if (previous.hostname == endpoint.hostname && previous.address == endpoint.address) return {.errorCode = "duplicate_directive"};
            }
            localPolicy.remoteEndpoints.push_back(std::move(endpoint));
        }
        config.endpoint = localPolicy.remoteEndpoints.front();
        config.transport = *selectedTransport;
        const auto identity = !serverNameOverride.empty() ? serverNameOverride : !declaredName.empty() ? declaredName :
            config.endpoint.hostname ? remotes[0].host : View{};
        if ((!identity.empty() && !isSafeOpenVpnServerName(identity)) ||
            (!declaredName.empty() && !isSafeOpenVpnServerName(declaredName))) return {.errorCode = "invalid_tls_identity"};
        localPolicy.caAndServerEkuOnly = identity.empty();
        config.serverName = identity;
        if (hasPkcs12) {
            if (const auto* error = readPkcs12(blocks[6], legacyCipher, config)) return {.errorCode = error};
        } else {
            if (!validCredentials(blocks[0], blocks[1], blocks[2])) return {.errorCode = "invalid_credential"};
            config.caCertificatePem = secret(blocks[0]);
            config.clientCertificatePem = secret(blocks[1]);
            config.clientPrivateKeyPem = secret(blocks[2]);
        }
        if (!blocks[3].empty()) {
            auto authentication = blocks[3];
            const auto username = nextLine(authentication);
            const auto password = nextLine(authentication);
            if (!credentialLine(username, 128U) || !credentialLine(password, 256U) || !trim(authentication).empty())
                return {.errorCode = "invalid_credential"};
            config.username = std::string(username);
            config.password = secret(password);
        }
        if ((!blocks[4].empty() && !blocks[5].empty()) || (direction && blocks[4].empty()) ||
            (!blocks[4].empty() && (!direction || !validStaticKey(blocks[4]))) ||
            (!blocks[5].empty() && !validStaticKey(blocks[5])) ||
            (directives.contains("tls-auth") && blocks[4].empty()) ||
            (directives.contains("tls-crypt") && blocks[5].empty())) return {.errorCode = "invalid_tls_control_key"};
        if (!blocks[4].empty()) { config.tlsAuthKey = secret(blocks[4]); config.tlsAuthDirection = direction; }
        if (!blocks[5].empty()) config.tlsCryptKey = secret(blocks[5]);
        return {.profile = std::move(result), .errorCode = {}};
    } catch (...) {
        return {.errorCode = "import_failed"};
    }
}

} // namespace

OpenVpnLanProfileResult parseOpenVpnLanProfile(
    const profile::SecretBytes& ovpn, const View routesText, const View serverNameOverride) noexcept
{
    return parseProfile(ovpn, routesText, serverNameOverride);
}

bool openVpnLanProfileUsesCaAndServerEkuOnly(const profile::SecretBytes& ovpn) noexcept
{
    const auto result = parseProfile(ovpn, std::nullopt, {});
    return result.parsed() && result.profile->configuration.localImportPolicy->caAndServerEkuOnly;
}

} // namespace devour::agent
