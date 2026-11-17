#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/rsa.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>

#include <fcntl.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <unistd.h>

#include <array>
#include <cerrno>
#include <cstdint>
#include <cstring>
#include <iostream>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace {

constexpr std::string_view ServerName = "hy2.acceptance.invalid";

class FileDescriptor final {
public:
    explicit FileDescriptor(const int value = -1) noexcept : value_(value) {}
    FileDescriptor(const FileDescriptor&) = delete;
    FileDescriptor& operator=(const FileDescriptor&) = delete;
    FileDescriptor(FileDescriptor&& other) noexcept
        : value_(std::exchange(other.value_, -1))
    {
    }
    FileDescriptor& operator=(FileDescriptor&& other) noexcept
    {
        if (this != &other) {
            reset(std::exchange(other.value_, -1));
        }
        return *this;
    }
    ~FileDescriptor() { reset(); }

    [[nodiscard]] int get() const noexcept { return value_; }
    [[nodiscard]] explicit operator bool() const noexcept
    {
        return value_ >= 0;
    }
    void reset(const int value = -1) noexcept
    {
        if (value_ >= 0) {
            (void)close(value_);
        }
        value_ = value;
    }

private:
    int value_{-1};
};

[[nodiscard]] FileDescriptor makeAnonymousFile(const char* name) noexcept
{
#if defined(SYS_memfd_create)
    return FileDescriptor(static_cast<int>(syscall(
        SYS_memfd_create, name,
        static_cast<unsigned int>(MFD_CLOEXEC | MFD_ALLOW_SEALING))));
#else
    static_cast<void>(name);
    return FileDescriptor{};
#endif
}

[[nodiscard]] bool writeExact(
    const int descriptor, const std::span<const std::uint8_t> bytes) noexcept
{
    std::size_t offset = 0U;
    while (offset < bytes.size()) {
        const ssize_t count = write(
            descriptor, bytes.data() + offset, bytes.size() - offset);
        if (count > 0) {
            offset += static_cast<std::size_t>(count);
            continue;
        }
        if (count < 0 && errno == EINTR) {
            continue;
        }
        return false;
    }
    return true;
}

[[nodiscard]] bool seal(
    const int descriptor, const std::span<const std::uint8_t> bytes) noexcept
{
    return writeExact(descriptor, bytes) && lseek(descriptor, 0, SEEK_SET) == 0 &&
        fcntl(
            descriptor, F_ADD_SEALS,
            F_SEAL_WRITE | F_SEAL_GROW | F_SEAL_SHRINK | F_SEAL_SEAL) == 0;
}

[[nodiscard]] std::vector<std::uint8_t> bioBytes(BIO* bio)
{
    char* data = nullptr;
    const long size = BIO_get_mem_data(bio, &data);
    if (size <= 0 || data == nullptr) {
        return {};
    }
    return std::vector<std::uint8_t>(
        reinterpret_cast<const std::uint8_t*>(data),
        reinterpret_cast<const std::uint8_t*>(data) + size);
}

struct CertificateMaterial {
    std::vector<std::uint8_t> certificate;
    std::vector<std::uint8_t> privateKey;
    std::array<std::uint8_t, 32U> fingerprint{};
};

[[nodiscard]] std::optional<CertificateMaterial> makeCertificate()
{
    using KeyContext = std::unique_ptr<EVP_PKEY_CTX, decltype(&EVP_PKEY_CTX_free)>;
    using Key = std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)>;
    using Certificate = std::unique_ptr<X509, decltype(&X509_free)>;
    using Extension = std::unique_ptr<X509_EXTENSION, decltype(&X509_EXTENSION_free)>;
    using Bio = std::unique_ptr<BIO, decltype(&BIO_free)>;

    KeyContext context(EVP_PKEY_CTX_new_id(EVP_PKEY_RSA, nullptr), &EVP_PKEY_CTX_free);
    EVP_PKEY* generated = nullptr;
    if (!context || EVP_PKEY_keygen_init(context.get()) != 1 ||
        EVP_PKEY_CTX_set_rsa_keygen_bits(context.get(), 2048) != 1 ||
        EVP_PKEY_keygen(context.get(), &generated) != 1) {
        return std::nullopt;
    }
    Key key(generated, &EVP_PKEY_free);
    Certificate certificate(X509_new(), &X509_free);
    if (!certificate || X509_set_version(certificate.get(), 2L) != 1 ||
        ASN1_INTEGER_set(X509_get_serialNumber(certificate.get()), 1L) != 1 ||
        X509_gmtime_adj(X509_getm_notBefore(certificate.get()), -60L) == nullptr ||
        X509_gmtime_adj(X509_getm_notAfter(certificate.get()), 3600L) == nullptr ||
        X509_set_pubkey(certificate.get(), key.get()) != 1) {
        return std::nullopt;
    }
    X509_NAME* subject = X509_get_subject_name(certificate.get());
    if (subject == nullptr ||
        X509_NAME_add_entry_by_txt(
            subject, "CN", MBSTRING_ASC,
            reinterpret_cast<const unsigned char*>(ServerName.data()),
            static_cast<int>(ServerName.size()), -1, 0) != 1 ||
        X509_set_issuer_name(certificate.get(), subject) != 1) {
        return std::nullopt;
    }
    X509V3_CTX extensionContext{};
    X509V3_set_ctx(
        &extensionContext, certificate.get(), certificate.get(), nullptr,
        nullptr, 0);
    const std::string san = "DNS:" + std::string(ServerName);
    Extension extension(
        X509V3_EXT_conf_nid(
            nullptr, &extensionContext, NID_subject_alt_name,
            const_cast<char*>(san.c_str())),
        &X509_EXTENSION_free);
    if (!extension || X509_add_ext(certificate.get(), extension.get(), -1) != 1 ||
        X509_sign(certificate.get(), key.get(), EVP_sha256()) <= 0) {
        return std::nullopt;
    }

    Bio certificateBio(BIO_new(BIO_s_mem()), &BIO_free);
    Bio privateKeyBio(BIO_new(BIO_s_mem()), &BIO_free);
    CertificateMaterial result;
    unsigned int fingerprintBytes = 0U;
    if (!certificateBio || !privateKeyBio ||
        PEM_write_bio_X509(certificateBio.get(), certificate.get()) != 1 ||
        PEM_write_bio_PrivateKey(
            privateKeyBio.get(), key.get(), nullptr, nullptr, 0, nullptr,
            nullptr) != 1 ||
        X509_digest(
            certificate.get(), EVP_sha256(), result.fingerprint.data(),
            &fingerprintBytes) != 1 ||
        fingerprintBytes != result.fingerprint.size()) {
        return std::nullopt;
    }
    result.certificate = bioBytes(certificateBio.get());
    result.privateKey = bioBytes(privateKeyBio.get());
    if (result.certificate.empty() || result.privateKey.empty()) {
        return std::nullopt;
    }
    return result;
}

[[nodiscard]] std::string hexadecimal(
    const std::span<const std::uint8_t> bytes)
{
    static constexpr char Digits[] = "0123456789abcdef";
    std::string result;
    result.reserve(bytes.size() * 2U);
    for (const std::uint8_t byte : bytes) {
        result.push_back(Digits[byte >> 4U]);
        result.push_back(Digits[byte & 0x0fU]);
    }
    return result;
}

[[nodiscard]] bool exposeDescriptor(
    const int source, const int destination) noexcept
{
    return dup2(source, destination) == destination &&
        fcntl(destination, F_SETFD, 0) == 0;
}

} // namespace

int main(const int argc, char* argv[])
{
    if (argc != 2) {
        std::cerr << "usage: devour_linux_hysteria2_server_fixture "
                     "<hysteria-executable>\n";
        return 2;
    }
    auto material = makeCertificate();
    if (!material) {
        std::cerr << "RBHY0001: ephemeral certificate generation failed\n";
        return 3;
    }
    auto config = makeAnonymousFile("devour-hy2-server-config");
    auto certificate = makeAnonymousFile("devour-hy2-server-certificate");
    auto privateKey = makeAnonymousFile("devour-hy2-server-private");
    const std::string yaml =
        "listen: 192.0.2.2:41824\n"
        "tls:\n"
        "  cert: /proc/self/fd/4\n"
        "  key: /proc/self/fd/5\n"
        "  sniGuard: disable\n"
        "auth:\n"
        "  type: userpass\n"
        "  userpass:\n"
        "    client@hy2: test-only-token\n"
        "disableUDP: true\n";
    if (!config || !certificate || !privateKey ||
        !seal(
            config.get(),
            std::span(
                reinterpret_cast<const std::uint8_t*>(yaml.data()),
                yaml.size())) ||
        !seal(certificate.get(), material->certificate) ||
        !seal(privateKey.get(), material->privateKey)) {
        std::cerr << "RBHY0001: anonymous sealed fixture creation failed\n";
        return 4;
    }

    FileDescriptor stableConfig(fcntl(config.get(), F_DUPFD_CLOEXEC, 10));
    FileDescriptor stableCertificate(
        fcntl(certificate.get(), F_DUPFD_CLOEXEC, 10));
    FileDescriptor stablePrivateKey(
        fcntl(privateKey.get(), F_DUPFD_CLOEXEC, 10));
    if (!stableConfig || !stableCertificate || !stablePrivateKey ||
        !exposeDescriptor(stableConfig.get(), 3) ||
        !exposeDescriptor(stableCertificate.get(), 4) ||
        !exposeDescriptor(stablePrivateKey.get(), 5)) {
        std::cerr << "RBHY0001: fixture descriptor exposure failed\n";
        return 5;
    }
    std::string configurationAlias =
        "/tmp/devour-hy2-server-fixture.yaml";
    if (symlink("/proc/self/fd/3", configurationAlias.c_str()) != 0) {
        std::cerr << "RBHY0001: root-private YAML alias creation failed\n";
        return 5;
    }

    std::cout << "RBHY0001 READY certificate_sha256="
              << hexadecimal(material->fingerprint) << '\n';
    std::cout.flush();
    material.reset();

    std::array<char*, 10U> arguments{
        const_cast<char*>("devour-hysteria2-server-fixture"),
        const_cast<char*>("server"),
        const_cast<char*>("--config"),
        configurationAlias.data(),
        const_cast<char*>("--log-level"),
        const_cast<char*>("debug"),
        const_cast<char*>("--log-format"),
        const_cast<char*>("json"),
        const_cast<char*>("--disable-update-check"),
        nullptr,
    };
    execv(argv[1], arguments.data());
    std::cerr << "RBHY0001: pinned Hysteria server exec failed: "
              << std::strerror(errno) << '\n';
    return 6;
}
