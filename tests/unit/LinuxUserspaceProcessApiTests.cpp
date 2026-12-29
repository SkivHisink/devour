#include "agent/linux/LinuxUserspaceProcessApi.h"

#include <openssl/evp.h>

#include <fcntl.h>
#include <signal.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>

#include <algorithm>
#include <array>
#include <cerrno>
#include <chrono>
#include <cstdint>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <iterator>
#include <memory>
#include <stdexcept>
#include <string>
#include <string_view>
#include <thread>
#include <vector>

namespace {
using namespace devour::agent;
namespace fs = std::filesystem;
constexpr std::string_view PublicConfiguration = "devour-public-process-test-v1\n";
constexpr std::string_view ReadyMarker = "DEVOUR_PROCESS_TEST_READY";

void expect(const bool condition, const std::string& message)
{
    if (!condition) { throw std::runtime_error(message); }
}

std::string sha256(const fs::path& path)
{
    std::ifstream file(path, std::ios::binary);
    expect(file.good(), "cannot read public executable fixture");
    std::unique_ptr<EVP_MD_CTX, decltype(&EVP_MD_CTX_free)> context(
        EVP_MD_CTX_new(), &EVP_MD_CTX_free);
    expect(context && EVP_DigestInit_ex(context.get(), EVP_sha256(), nullptr) == 1,
        "cannot initialize executable SHA256");
    std::array<char, 32768U> buffer{};
    while (file.read(buffer.data(), buffer.size()) || file.gcount() > 0) {
        expect(EVP_DigestUpdate(context.get(), buffer.data(),
            static_cast<std::size_t>(file.gcount())) == 1, "executable SHA256 failed");
    }
    expect(file.eof(), "executable fixture read failed");
    std::array<unsigned char, 32U> digest{};
    unsigned int size = 0U;
    expect(EVP_DigestFinal_ex(context.get(), digest.data(), &size) == 1 &&
        size == digest.size(), "cannot finalize executable SHA256");
    constexpr char Hex[] = "0123456789abcdef";
    std::string result;
    for (const auto byte : digest) {
        result.push_back(Hex[byte >> 4U]);
        result.push_back(Hex[byte & 15U]);
    }
    expect(result != std::string(64U, '0'), "fixture must use a nonzero actual pin");
    return result;
}

class Fixture final {
public:
    Fixture()
    {
        struct stat rootStatus{};
        expect(lstat("/", &rootStatus) == 0 && S_ISDIR(rootStatus.st_mode) &&
            rootStatus.st_uid == 0U && rootStatus.st_gid == 0U &&
            (rootStatus.st_mode & (S_IWGRP | S_IWOTH)) == 0,
            "fixture requires a trusted root directory");
        std::string pattern = "/devour-userspace-process-XXXXXX";
        expect(mkdtemp(pattern.data()) != nullptr, "cannot create root-owned fixture directory");
        root_ = pattern;
        try {
            struct stat status{};
            expect(lstat(root_.c_str(), &status) == 0 && S_ISDIR(status.st_mode) &&
                status.st_uid == 0U && status.st_gid == 0U &&
                (status.st_mode & (S_IWGRP | S_IWOTH)) == 0,
                "fixture directory ownership or mode unsafe");
            expect(fs::copy_file("/proc/self/exe", executable()), "cannot copy executable fixture");
            expect(chown(executable().c_str(), 0U, 0U) == 0 &&
                chmod(executable().c_str(), 0755) == 0, "cannot secure executable fixture");
            pin = sha256(executable());
        } catch (...) {
            cleanup();
            throw;
        }
    }
    ~Fixture() { cleanup(); }
    fs::path executable() const { return root_ / "fixture"; }
    fs::path linked() const { return root_ / "linked"; }
    fs::path readinessSocket() const { return root_ / "ready.sock"; }
    std::string pin;
private:
    void cleanup() noexcept
    {
        if (!root_.empty()) {
            (void)unlink(readinessSocket().c_str());
            (void)unlink(linked().c_str());
            (void)unlink(executable().c_str());
            (void)rmdir(root_.c_str());
            root_.clear();
        }
    }
    fs::path root_;
};

// Preserve any descriptor inherited from CTest; the regression deliberately
// controls FD 3 only during one real production start/stop operation.
class DescriptorThree final {
public:
    explicit DescriptorThree(const bool occupied)
    {
        for (int descriptor = 0; descriptor != 3; ++descriptor)
            expect(fcntl(descriptor, F_GETFD) >= 0, "standard test stream is closed");
        originalFlags_ = fcntl(3, F_GETFD);
        if (originalFlags_ >= 0) {
            saved_ = fcntl(3, F_DUPFD_CLOEXEC, 64);
            expect(saved_ >= 0, "cannot preserve inherited FD 3");
        } else {
            expect(errno == EBADF, "cannot inspect inherited FD 3");
        }
        (void)close(3);
        if (occupied) {
            const int descriptor = open("/dev/null", O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
            if (descriptor != 3) {
                if (descriptor >= 0) { (void)close(descriptor); }
                restore();
                throw std::runtime_error("cannot occupy exactly FD 3");
            }
        }
        const int observed = fcntl(3, F_GETFD);
        if (!(occupied ? observed >= 0 : (observed < 0 && errno == EBADF))) {
            restore();
            throw std::runtime_error("FD 3 precondition was not established");
        }
    }
    ~DescriptorThree() { restore(); }
private:
    void restore() noexcept
    {
        (void)close(3);
        if (saved_ >= 0) {
            (void)dup2(saved_, 3);
            (void)fcntl(3, F_SETFD, originalFlags_);
            (void)close(saved_);
            saved_ = -1;
        }
    }
    int saved_{-1};
    int originalFlags_{-1};
};

devour::profile::SecretBytes publicConfiguration()
{
    return devour::profile::SecretBytes(std::vector<std::uint8_t>(
        PublicConfiguration.begin(), PublicConfiguration.end()));
}

LinuxUserspaceProcessConfiguration configuration(const Fixture& fixture)
{
    return {
        .executablePath = fixture.executable(),
        .expectedSha256 = fixture.pin,
        .arguments = {"--public-fixture-child"},
        .configurationFileExtension = {},
        .readyLogMarkers = {std::string(ReadyMarker)},
        .startupTimeout = std::chrono::seconds(3),
        .readyImpliesAuthenticated = false,
    };
}

std::uint64_t runWithDescriptorThree(ILinuxUserspaceProcessApi& api,
    const Fixture& fixture, const bool occupied, const std::uint64_t obsoleteToken)
{
    const auto config = configuration(fixture);
    DescriptorThree descriptor(occupied);
    const auto started = api.start(config, publicConfiguration());
    expect(started && started->started(), occupied ?
        "real start failed with occupied FD 3" : "real start failed with vacant FD 3");
    const auto health = api.health(started->token);
    expect(health.alive && health.ready && !health.authenticated,
        "real public child did not become ready");
    if (obsoleteToken != 0U) {
        expect(obsoleteToken != started->token &&
            !api.health(obsoleteToken).alive && !api.quiesce(obsoleteToken) &&
            api.stop(obsoleteToken), "obsolete token was reused or incorrectly authorized");
        expect(api.health(started->token).alive && api.health(started->token).ready,
            "obsolete token changed the current child");
    }
    expect(api.quiesce(started->token), "real owned child quiesce failed");
    const auto quiesced = api.health(started->token);
    expect(quiesced.alive && !quiesced.ready && !quiesced.authenticated,
        "quiesced child health incorrect");
    expect(api.stop(started->token) && api.stop(started->token),
        "real child stop or repeated stop failed");
    expect(!api.health(started->token).alive && !api.quiesce(started->token),
        "stopped child token remains usable");
    std::cout << "[PASS] real sealed configuration, exact executable, "
        << (occupied ? "occupied" : "vacant") << " FD 3, quiesce and stop\n";
    return started->token;
}

void identityNegatives(ILinuxUserspaceProcessApi& api, const Fixture& fixture)
{
    auto config = configuration(fixture);
    config.expectedSha256[0] = config.expectedSha256[0] == '0' ? '1' : '0';
    expect(!api.start(config, publicConfiguration()), "wrong executable SHA accepted");
    config = configuration(fixture);
    expect(symlink("fixture", fixture.linked().c_str()) == 0, "cannot create symlink fixture");
    config.executablePath = fixture.linked();
    expect(!api.start(config, publicConfiguration()), "symlink executable accepted");
    config = configuration(fixture);
    expect(chmod(fixture.executable().c_str(), 0777) == 0, "cannot set writable fixture mode");
    expect(!api.start(config, publicConfiguration()), "writable executable accepted");
    expect(chmod(fixture.executable().c_str(), 0755) == 0, "cannot restore fixture mode");
    expect(chown(fixture.executable().c_str(), 1000U, 0U) == 0, "cannot set nonroot fixture owner");
    expect(!api.start(config, publicConfiguration()), "nonroot executable accepted");
    expect(chown(fixture.executable().c_str(), 0U, 0U) == 0, "cannot restore root fixture owner");
    expect(verifyLinuxUserspaceExecutableIdentity(fixture.executable(), fixture.pin),
        "restored exact executable identity rejected");
    std::cout << "[PASS] wrong SHA, symlink, writable and nonroot executable refused\n";
}

bool sealedPublicConfiguration()
{
    std::array<char, 128U> bytes{};
    const ssize_t size = read(3, bytes.data(), bytes.size());
    constexpr int Required = F_SEAL_WRITE | F_SEAL_GROW | F_SEAL_SHRINK | F_SEAL_SEAL;
    const int seals = fcntl(3, F_GET_SEALS);
    return size == static_cast<ssize_t>(PublicConfiguration.size()) &&
        std::string_view(bytes.data(), static_cast<std::size_t>(size)) == PublicConfiguration &&
        seals >= 0 && (seals & Required) == Required && getpgrp() == getpid();
}

bool writeAll(const std::string_view value)
{
    return write(STDOUT_FILENO, value.data(), value.size()) ==
        static_cast<ssize_t>(value.size());
}

int publicFixtureChild()
{
    if (!sealedPublicConfiguration()) { return 125; }
    if (!writeAll(ReadyMarker)) { return 126; }
    for (;;) { pause(); }
}

int publicFixtureReadinessChild(const std::string_view path, const std::string_view mode)
{
    if (!sealedPublicConfiguration()) return 125;
    if (mode == "other-process") {
        const auto child = fork();
        if (child < 0) return 126;
        if (child > 0) for (;;) { pause(); }
    }
    sockaddr_un address{};
    if (path.size() >= sizeof(address.sun_path)) return 126;
    address.sun_family = AF_UNIX;
    std::ranges::copy(path, address.sun_path);
    const int listener = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (listener < 0 || bind(listener, reinterpret_cast<const sockaddr*>(&address), sizeof(address)) != 0 ||
        listen(listener, 1) != 0 || !writeAll(ReadyMarker)) return 126;
    const int client = accept4(listener, nullptr, nullptr, SOCK_CLOEXEC);
    constexpr std::string_view good = "HTTP/1.1 204 No Content\r\n\r\n";
    constexpr std::string_view bad = "HTTP/1.1 503 Service Unavailable\r\n\r\n";
    const auto response = mode == "service-unavailable" ? bad : good;
    std::array<char, 256U> request{};
    if (client >= 0) {
        std::size_t length = 0;
        while (length < request.size()) {
            const auto count = recv(client, request.data() + length, request.size() - length, 0);
            if (count <= 0) break;
            length += static_cast<std::size_t>(count);
            const std::string_view message(request.data(), length);
            if (message.starts_with("GET http://cp.cloudflare.com/generate_204 HTTP/1.1\r\n") &&
                message.ends_with("\r\n\r\n")) {
                (void)send(client, response.data(), response.size(), MSG_NOSIGNAL);
                break;
            }
        }
        (void)close(client);
    }
    (void)close(listener);
    for (;;) { pause(); }
}

void alternateReadinessRequiresExactChildResponse(ILinuxUserspaceProcessApi& api, const Fixture& fixture)
{
    for (const std::string mode : {"service-unavailable", "other-process", "exact-child"}) {
        auto config = configuration(fixture);
        config.xrayReadinessSocket = fixture.readinessSocket().string();
        config.arguments = {"--public-fixture-readiness-child", config.xrayReadinessSocket, mode};
        const auto started = api.start(config, publicConfiguration());
        expect(started && started->started(), "private response fixture start failed");
        std::this_thread::sleep_for(std::chrono::milliseconds(1100));
        const auto observed = api.health(started->token);
        expect(observed.alive && observed.ready && observed.authenticated == (mode == "exact-child"),
            "private response authentication returned the wrong verdict for " + mode);
        expect(api.stop(started->token), "private response fixture stop failed");
        (void)unlink(fixture.readinessSocket().c_str());
    }
    std::cout << "[PASS] private readiness validates the exact process and the remote 204 response\n";
}

constexpr std::string_view ProbeMessage =
    "[Info] app/observatory: the outbound devour-reality is alive:";

constexpr std::string_view ProbeFailureMessage =
    "app/observatory: the outbound devour-reality is dead: GET request failed:";

// Ready, then a forged probe line inside a sniff record; the genuine line is
// written in two parts only after the parent creates `release`.
int publicFixtureAuthenticationChild(const char* const release)
{
    if (!sealedPublicConfiguration()) { return 125; }
    const std::string forged = std::string(ReadyMarker) +
        "\n2026/11/16 10:00:00.000001 [Info] [7] app/dispatcher: sniffed domain: " +
        std::string(ProbeMessage) + "1\n";
    if (!writeAll(forged)) { return 126; }
    while (access(release, F_OK) != 0) { usleep(10000); }
    const std::string genuine = "2026/11/16 10:00:01.000002 " + std::string(ProbeMessage) + "0.25\n";
    if (!writeAll(std::string_view(genuine).substr(0U, 40U))) { return 126; }
    usleep(100000);
    if (!writeAll(std::string_view(genuine).substr(40U))) { return 126; }

    const auto waitFor = [&](const std::string_view suffix) {
        const auto path = std::string(release) + std::string(suffix);
        while (access(path.c_str(), F_OK) != 0) { usleep(10000); }
    };
    const auto slowProbe = "2026/11/16 10:00:31.000002 [Info] " + std::string(ProbeFailureMessage) +
        " outbound failed to relay connection: context deadline exceeded\n";
    waitFor(".slow");
    if (!writeAll(slowProbe + slowProbe + slowProbe)) return 126;
    waitFor(".after-slow");
    if (!writeAll(genuine)) return 126;
    const auto failure = std::string(ProbeFailureMessage) +
        " detail with outbound handler report underlying connection failed > "
        "app/observatory: underlying connection error > "
        "app/proxyman/outbound: failed to process outbound traffic > "
        "proxy/vless/outbound: failed to find an available destination > detail\n";
    waitFor(".single");
    if (!writeAll("2026/11/16 10:02:01.000002 [Warning] " + failure)) return 126;
    waitFor(".sustained");
    if (!writeAll("2026/11/16 10:02:31.000002 [Warning] " + failure) ||
        !writeAll("2026/11/16 10:03:01.000002 [Error] " + failure)) return 126;
    waitFor(".restored");
    if (!writeAll(genuine)) return 126;
    for (;;) { pause(); }
}

void authenticationEvidence(ILinuxUserspaceProcessApi& api, const Fixture& fixture)
{
    const auto release = fixture.executable().parent_path() / "release";
    auto config = configuration(fixture);
    config.arguments = {"--public-fixture-auth-child", release.string()};
    config.authenticatedLogMessage = std::string(ProbeMessage);
    config.failedProbeLogMessage = std::string(ProbeFailureMessage);
    const auto started = api.start(config, publicConfiguration());
    expect(started && started->started(), "authentication fixture start failed");
    std::this_thread::sleep_for(std::chrono::milliseconds(300));
    const auto forged = api.health(started->token);
    expect(forged.alive && forged.ready && !forged.authenticated,
        "probe text embedded in a sniff record authenticated the engine");
    { std::ofstream create(release); expect(create.good(), "cannot release genuine probe line"); }
    bool authenticated = false;
    for (int attempt = 0; attempt < 300 && !authenticated; ++attempt) {
        authenticated = api.health(started->token).authenticated;
        if (!authenticated) { std::this_thread::sleep_for(std::chrono::milliseconds(10)); }
    }
    (void)unlink(release.c_str());
    expect(authenticated && api.health(started->token).recentProbeSuccess,
        "genuine split probe line did not authenticate the engine");
    const auto awaitProbe = [&](const std::string& suffix, const bool success, const bool failed) {
        const auto path = release.string() + suffix;
        { std::ofstream create(path); expect(create.good(), "cannot release next probe observation"); }
        LinuxUserspaceProcessHealth observed;
        for (int attempt = 0; attempt < 300; ++attempt) {
            observed = api.health(started->token);
            if (observed.recentProbeSuccess == success && observed.confirmedProbeFailure == failed) break;
            std::this_thread::sleep_for(std::chrono::milliseconds(10));
        }
        (void)unlink(path.c_str());
        expect(observed.alive && observed.ready && observed.authenticated &&
            observed.recentProbeSuccess == success && observed.confirmedProbeFailure == failed,
            "wrong verdict for probe sequence " + suffix);
    };
    awaitProbe(".slow", false, false);
    awaitProbe(".after-slow", true, false);
    awaitProbe(".single", false, false);
    awaitProbe(".sustained", false, true);
    awaitProbe(".restored", true, false);
    expect(api.quiesce(started->token) && !api.health(started->token).authenticated,
        "quiesced engine kept authentication");
    expect(api.stop(started->token), "authentication fixture stop failed");
    std::cout << "[PASS] engine probe line authenticates only as a complete exact line\n";
}
} // namespace

int main(const int argc, char** argv)
{
    if (argc == 2 && std::string_view(argv[1]) == "--public-fixture-child") {
        return publicFixtureChild();
    }
    if (argc == 3 && std::string_view(argv[1]) == "--public-fixture-auth-child") {
        return publicFixtureAuthenticationChild(argv[2]);
    }
    if (argc == 4 && std::string_view(argv[1]) == "--public-fixture-readiness-child") {
        return publicFixtureReadinessChild(argv[2], argv[3]);
    }
    if (argc != 1) { return 64; }
    if (geteuid() != 0U) {
        std::cerr << "NOT EXECUTED: real executable ownership fixtures require root\n";
        return 77;
    }
    try {
        Fixture fixture;
        auto api = makeLinuxUserspaceProcessApi();
        expect(static_cast<bool>(api), "real process API missing");
        const auto obsolete = runWithDescriptorThree(*api, fixture, false, 0U);
        (void)runWithDescriptorThree(*api, fixture, true, obsolete);
        identityNegatives(*api, fixture);
        authenticationEvidence(*api, fixture);
        alternateReadinessRequiresExactChildResponse(*api, fixture);
        expect(api->stopAll(), "real process cleanup failed");
    } catch (const std::exception& error) {
        std::cerr << "[FAIL] " << error.what() << '\n';
        return 1;
    }
    return 0;
}
