#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/rsa.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>

#include <fcntl.h>
#include <signal.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

#include <array>
#include <algorithm>
#include <cerrno>
#include <cstdint>
#include <cstring>
#include <iostream>
#include <limits>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace {

constexpr std::string_view ServerName = "openvpn.acceptance.invalid";
constexpr std::string_view ClientName = "devour-openvpn-client";
constexpr std::array<std::uint8_t, 8U> BundleMagic{
    'R', 'B', 'O', 'V', 'P', 'K', 'I', '1'};

volatile sig_atomic_t ServerProcess = -1;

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

using Key = std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)>;
using Certificate = std::unique_ptr<X509, decltype(&X509_free)>;
using Extension =
    std::unique_ptr<X509_EXTENSION, decltype(&X509_EXTENSION_free)>;
using Bio = std::unique_ptr<BIO, decltype(&BIO_free)>;

struct Identity {
    Key key{nullptr, &EVP_PKEY_free};
    Certificate certificate{nullptr, &X509_free};
    std::vector<std::uint8_t> certificatePem;
    std::vector<std::uint8_t> privateKeyPem;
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
    return fchmod(descriptor, S_IRUSR | S_IWUSR) == 0 &&
        writeExact(descriptor, bytes) && lseek(descriptor, 0, SEEK_SET) == 0 &&
        fcntl(
            descriptor, F_ADD_SEALS,
            F_SEAL_WRITE | F_SEAL_GROW | F_SEAL_SHRINK | F_SEAL_SEAL) == 0;
}

void cleanse(std::vector<std::uint8_t>& bytes) noexcept
{
    if (!bytes.empty()) {
        OPENSSL_cleanse(bytes.data(), bytes.size());
        bytes.clear();
        bytes.shrink_to_fit();
    }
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

[[nodiscard]] Key makeKey()
{
    using KeyContext =
        std::unique_ptr<EVP_PKEY_CTX, decltype(&EVP_PKEY_CTX_free)>;
    KeyContext context(
        EVP_PKEY_CTX_new_id(EVP_PKEY_RSA, nullptr), &EVP_PKEY_CTX_free);
    EVP_PKEY* generated = nullptr;
    if (!context || EVP_PKEY_keygen_init(context.get()) != 1 ||
        EVP_PKEY_CTX_set_rsa_keygen_bits(context.get(), 2048) != 1 ||
        EVP_PKEY_keygen(context.get(), &generated) != 1) {
        return {nullptr, &EVP_PKEY_free};
    }
    return {generated, &EVP_PKEY_free};
}

[[nodiscard]] bool addExtension(
    X509* certificate,
    X509* issuer,
    const int nid,
    const std::string& value)
{
    X509V3_CTX context{};
    X509V3_set_ctx(&context, issuer, certificate, nullptr, nullptr, 0);
    Extension extension(
        X509V3_EXT_conf_nid(
            nullptr, &context, nid, const_cast<char*>(value.c_str())),
        &X509_EXTENSION_free);
    return extension && X509_add_ext(certificate, extension.get(), -1) == 1;
}

[[nodiscard]] std::optional<Identity> makeIdentity(
    const std::string_view commonName,
    const long serial,
    const Identity* issuer,
    const bool certificateAuthority,
    const std::string_view extendedKeyUsage,
    const std::string_view subjectAlternativeName)
{
    Identity result;
    result.key = makeKey();
    result.certificate.reset(X509_new());
    if (!result.key || !result.certificate ||
        X509_set_version(result.certificate.get(), 2L) != 1 ||
        ASN1_INTEGER_set(
            X509_get_serialNumber(result.certificate.get()), serial) != 1 ||
        X509_gmtime_adj(
            X509_getm_notBefore(result.certificate.get()), -60L) == nullptr ||
        X509_gmtime_adj(
            X509_getm_notAfter(result.certificate.get()), 3600L) == nullptr ||
        X509_set_pubkey(result.certificate.get(), result.key.get()) != 1) {
        return std::nullopt;
    }

    X509_NAME* subject = X509_get_subject_name(result.certificate.get());
    if (subject == nullptr ||
        X509_NAME_add_entry_by_txt(
            subject, "CN", MBSTRING_ASC,
            reinterpret_cast<const unsigned char*>(commonName.data()),
            static_cast<int>(commonName.size()), -1, 0) != 1) {
        return std::nullopt;
    }
    X509* issuerCertificate = issuer
        ? issuer->certificate.get()
        : result.certificate.get();
    EVP_PKEY* issuerKey = issuer ? issuer->key.get() : result.key.get();
    if (issuerCertificate == nullptr || issuerKey == nullptr ||
        X509_set_issuer_name(
            result.certificate.get(),
            X509_get_subject_name(issuerCertificate)) != 1 ||
        !addExtension(
            result.certificate.get(), issuerCertificate,
            NID_basic_constraints,
            certificateAuthority ? "critical,CA:TRUE" : "critical,CA:FALSE") ||
        !addExtension(
            result.certificate.get(), issuerCertificate, NID_key_usage,
            certificateAuthority
                ? "critical,keyCertSign,cRLSign"
                : "critical,digitalSignature,keyEncipherment")) {
        return std::nullopt;
    }
    if (!extendedKeyUsage.empty() &&
        !addExtension(
            result.certificate.get(), issuerCertificate,
            NID_ext_key_usage, std::string(extendedKeyUsage))) {
        return std::nullopt;
    }
    if (!subjectAlternativeName.empty() &&
        !addExtension(
            result.certificate.get(), issuerCertificate,
            NID_subject_alt_name, std::string(subjectAlternativeName))) {
        return std::nullopt;
    }
    if (X509_sign(result.certificate.get(), issuerKey, EVP_sha256()) <= 0) {
        return std::nullopt;
    }

    Bio certificateBio(BIO_new(BIO_s_mem()), &BIO_free);
    Bio privateKeyBio(BIO_new(BIO_s_mem()), &BIO_free);
    if (!certificateBio || !privateKeyBio ||
        PEM_write_bio_X509(
            certificateBio.get(), result.certificate.get()) != 1 ||
        PEM_write_bio_PrivateKey(
            privateKeyBio.get(), result.key.get(), nullptr, nullptr, 0,
            nullptr, nullptr) != 1) {
        return std::nullopt;
    }
    result.certificatePem = bioBytes(certificateBio.get());
    result.privateKeyPem = bioBytes(privateKeyBio.get());
    if (result.certificatePem.empty() || result.privateKeyPem.empty()) {
        return std::nullopt;
    }
    return result;
}

[[nodiscard]] std::array<std::uint8_t, 32U> fingerprint(X509* certificate)
{
    std::array<std::uint8_t, 32U> result{};
    unsigned int bytes = 0U;
    if (certificate == nullptr ||
        X509_digest(
            certificate, EVP_sha256(), result.data(), &bytes) != 1 ||
        bytes != result.size()) {
        result.fill(0U);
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

[[nodiscard]] bool appendLength(
    std::vector<std::uint8_t>& output, const std::size_t length)
{
    if (length > (std::numeric_limits<std::uint32_t>::max)()) {
        return false;
    }
    const auto value = static_cast<std::uint32_t>(length);
    output.push_back(static_cast<std::uint8_t>(value >> 24U));
    output.push_back(static_cast<std::uint8_t>(value >> 16U));
    output.push_back(static_cast<std::uint8_t>(value >> 8U));
    output.push_back(static_cast<std::uint8_t>(value));
    return true;
}

[[nodiscard]] std::optional<std::vector<std::uint8_t>> makeClientBundle(
    const Identity& certificateAuthority,
    const Identity& client)
{
    std::vector<std::uint8_t> result(
        BundleMagic.begin(), BundleMagic.end());
    if (!appendLength(result, certificateAuthority.certificatePem.size()) ||
        !appendLength(result, client.certificatePem.size()) ||
        !appendLength(result, client.privateKeyPem.size())) {
        return std::nullopt;
    }
    result.insert(
        result.end(), certificateAuthority.certificatePem.begin(),
        certificateAuthority.certificatePem.end());
    result.insert(
        result.end(), client.certificatePem.begin(),
        client.certificatePem.end());
    result.insert(
        result.end(), client.privateKeyPem.begin(),
        client.privateKeyPem.end());
    return result;
}

[[nodiscard]] bool exposeDescriptor(
    const int source, const int destination) noexcept
{
    return dup2(source, destination) == destination &&
        fcntl(destination, F_SETFD, 0) == 0;
}

void forwardSignal(const int signal) noexcept
{
    const pid_t process = static_cast<pid_t>(ServerProcess);
    if (process > 0) {
        (void)kill(process, signal);
    }
}

[[nodiscard]] bool installSignalForwarding() noexcept
{
    struct sigaction action {};
    action.sa_handler = forwardSignal;
    sigemptyset(&action.sa_mask);
    return sigaction(SIGTERM, &action, nullptr) == 0 &&
        sigaction(SIGINT, &action, nullptr) == 0 &&
        sigaction(SIGHUP, &action, nullptr) == 0;
}

} // namespace

int main(const int argc, char* argv[])
{
    if (argc != 2) {
        std::cerr << "usage: devour_linux_openvpn_server_fixture "
                     "<openvpn-executable>\n";
        return 2;
    }

    auto certificateAuthority = makeIdentity(
        "Devour OpenVPN Acceptance CA", 1L, nullptr, true, {}, {});
    auto server = certificateAuthority
        ? makeIdentity(
              ServerName, 2L, &*certificateAuthority, false, "serverAuth",
              "DNS:" + std::string(ServerName))
        : std::nullopt;
    auto client = certificateAuthority
        ? makeIdentity(
              ClientName, 3L, &*certificateAuthority, false, "clientAuth", {})
        : std::nullopt;
    if (!certificateAuthority || !server || !client) {
        std::cerr << "RBOV0001: ephemeral mutual-TLS PKI generation failed\n";
        return 3;
    }
    const auto caFingerprint = fingerprint(
        certificateAuthority->certificate.get());
    if (caFingerprint == std::array<std::uint8_t, 32U>{}) {
        std::cerr << "RBOV0001: ephemeral CA fingerprint failed\n";
        return 3;
    }
    auto bundleBytes = makeClientBundle(*certificateAuthority, *client);
    const std::string configurationText =
        "mode server\n"
        "tls-server\n"
        "proto udp4\n"
        "local 192.0.2.2\n"
        "port 41825\n"
        "dev rbos0\n"
        "dev-type tun\n"
        "topology subnet\n"
        "ifconfig 10.67.0.1 255.255.255.0\n"
        "ifconfig-pool 10.67.0.2 10.67.0.10 255.255.255.0\n"
        "push \"topology subnet\"\n"
        "push \"route-gateway 10.67.0.1\"\n"
        "ca /proc/self/fd/4\n"
        "cert /proc/self/fd/5\n"
        "key /proc/self/fd/6\n"
        "dh none\n"
        "remote-cert-tls client\n"
        "keepalive 10 60\n"
        "data-ciphers AES-256-GCM:AES-128-GCM:CHACHA20-POLY1305\n"
        "auth SHA256\n"
        "tls-version-min 1.2\n"
        "tls-cert-profile preferred\n"
        "allow-compression no\n"
        "script-security 0\n"
        "persist-key\n"
        "machine-readable-output\n"
        "verb 4\n";

    auto config = makeAnonymousFile("devour-openvpn-server-config");
    auto ca = makeAnonymousFile("devour-openvpn-server-ca");
    auto certificate = makeAnonymousFile("devour-openvpn-server-certificate");
    auto privateKey = makeAnonymousFile("devour-openvpn-server-private");
    auto clientBundle = makeAnonymousFile("devour-openvpn-client-bundle");
    const auto configurationBytes = std::span(
        reinterpret_cast<const std::uint8_t*>(configurationText.data()),
        configurationText.size());
    if (!bundleBytes || !config || !ca || !certificate || !privateKey ||
        !clientBundle || !seal(config.get(), configurationBytes) ||
        !seal(ca.get(), certificateAuthority->certificatePem) ||
        !seal(certificate.get(), server->certificatePem) ||
        !seal(privateKey.get(), server->privateKeyPem) ||
        !seal(clientBundle.get(), *bundleBytes)) {
        if (bundleBytes) {
            cleanse(*bundleBytes);
        }
        cleanse(certificateAuthority->privateKeyPem);
        cleanse(server->privateKeyPem);
        cleanse(client->privateKeyPem);
        std::cerr << "RBOV0001: anonymous sealed fixture creation failed\n";
        return 4;
    }

    std::array<FileDescriptor, 5U> stable{
        FileDescriptor(fcntl(config.get(), F_DUPFD_CLOEXEC, 20)),
        FileDescriptor(fcntl(ca.get(), F_DUPFD_CLOEXEC, 20)),
        FileDescriptor(fcntl(certificate.get(), F_DUPFD_CLOEXEC, 20)),
        FileDescriptor(fcntl(privateKey.get(), F_DUPFD_CLOEXEC, 20)),
        FileDescriptor(fcntl(clientBundle.get(), F_DUPFD_CLOEXEC, 20)),
    };
    const bool duplicated = std::all_of(
        stable.begin(), stable.end(), [](const FileDescriptor& descriptor) {
            return static_cast<bool>(descriptor);
        });
    config.reset();
    ca.reset();
    certificate.reset();
    privateKey.reset();
    clientBundle.reset();
    bool exposed = true;
    for (std::size_t index = 0U; index < stable.size(); ++index) {
        exposed = duplicated &&
            exposeDescriptor(stable[index].get(), static_cast<int>(index) + 3) &&
            exposed;
    }
    cleanse(*bundleBytes);
    cleanse(certificateAuthority->privateKeyPem);
    cleanse(server->privateKeyPem);
    cleanse(client->privateKeyPem);
    bundleBytes.reset();
    client.reset();
    server.reset();
    certificateAuthority.reset();
    for (auto& descriptor : stable) {
        descriptor.reset();
    }
    if (!exposed) {
        for (int descriptor = 3; descriptor <= 7; ++descriptor) {
            (void)close(descriptor);
        }
        std::cerr << "RBOV0001: fixture descriptor exposure failed\n";
        return 5;
    }

    const pid_t child = fork();
    if (child < 0) {
        std::cerr << "RBOV0001: pinned server fork failed: "
                  << std::strerror(errno) << '\n';
        return 6;
    }
    if (child == 0) {
        (void)close(7);
        std::array<char*, 4U> arguments{
            const_cast<char*>("devour-openvpn-server-fixture"),
            const_cast<char*>("--config"),
            const_cast<char*>("/proc/self/fd/3"),
            nullptr,
        };
        execv(argv[1], arguments.data());
        std::cerr << "RBOV0001: pinned OpenVPN server exec failed: "
                  << std::strerror(errno) << '\n';
        _exit(127);
    }

    ServerProcess = static_cast<sig_atomic_t>(child);
    (void)close(3);
    (void)close(4);
    (void)close(5);
    (void)close(6);
    if (!installSignalForwarding()) {
        (void)kill(child, SIGTERM);
        (void)waitpid(child, nullptr, 0);
        (void)close(7);
        std::cerr << "RBOV0001: signal-forwarding setup failed\n";
        return 7;
    }

    std::cout << "RBOV0001 READY client_bundle=/proc/" << getpid()
              << "/fd/7 server_pid=" << child
              << " ca_sha256=" << hexadecimal(caFingerprint) << '\n';
    std::cout.flush();

    int status = 0;
    pid_t waited = -1;
    do {
        waited = waitpid(child, &status, 0);
    } while (waited < 0 && errno == EINTR);
    ServerProcess = -1;
    (void)close(7);
    if (waited != child) {
        return 8;
    }
    if (WIFEXITED(status)) {
        return WEXITSTATUS(status);
    }
    return WIFSIGNALED(status) ? 128 + WTERMSIG(status) : 8;
}
