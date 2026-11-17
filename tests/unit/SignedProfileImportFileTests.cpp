#include "client/SignedProfileImportFile.h"
#include "client/OfflineProfileRequest.h"

#include <nlohmann/json.hpp>

#include <array>
#include <filesystem>
#include <fstream>
#include <functional>
#include <iostream>
#include <limits>
#include <random>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>

#ifndef _WIN32
#include <sys/stat.h>
#endif

namespace {
using namespace devour::client;

void expect(const bool condition, const char* message)
{
    if (!condition) throw std::runtime_error(message);
}

class Fixture final {
public:
    Fixture()
    {
        std::random_device source;
        for (int attempt = 0; attempt < 8; ++attempt) {
            path_ = std::filesystem::temp_directory_path() /
                ("devour-signed-import-test-" + std::to_string(source()) +
                 "-" + std::to_string(source()));
            if (std::filesystem::create_directory(path_)) return;
        }
        throw std::runtime_error("cannot create isolated import fixture");
    }
    ~Fixture()
    {
        std::error_code ignored;
        // The path is the exact isolated directory created by this fixture.
        std::filesystem::remove_all(path_, ignored);
    }
    [[nodiscard]] std::filesystem::path file(const std::string& name = "profile.json") const
    {
        return path_ / name;
    }
    [[nodiscard]] const std::filesystem::path& directory() const { return path_; }
    void write(const std::string& body)
    {
        std::ofstream output(file(), std::ios::binary);
        output.write(body.data(), static_cast<std::streamsize>(body.size()));
        expect(output.good(), "fixture write failed");
    }
private:
    std::filesystem::path path_;
};

void exactReadDoesNotChangeSource()
{
    Fixture fixture;
    const std::string body = "{\"schema\":2}\r\n";
    fixture.write(body);
    const auto modified = std::filesystem::last_write_time(fixture.file());
    const auto result = readSignedProfileImportFile(fixture.file());
    expect(result.error == SignedProfileImportError::None && result.document == body,
           "file import changed signed bytes");
    expect(std::filesystem::last_write_time(fixture.file()) == modified &&
           std::filesystem::file_size(fixture.file()) == body.size(), "source file was changed");
}

void emptyAndOversizedAreBounded()
{
    Fixture fixture;
    fixture.write("");
    expect(readSignedProfileImportFile(fixture.file()).error ==
           SignedProfileImportError::InvalidInput, "empty file accepted");
    fixture.write(std::string(MaximumSignedProfileImportBytes, 'x'));
    expect(readSignedProfileImportFile(fixture.file()).document.size() ==
           MaximumSignedProfileImportBytes, "exact size bound rejected");
    fixture.write(std::string(MaximumSignedProfileImportBytes + 1U, 'x'));
    const auto oversized = readSignedProfileImportFile(fixture.file());
    expect(oversized.error == SignedProfileImportError::TooLarge && oversized.document.empty(),
           "oversized file accepted or contents exposed");
}

void pathMustBeExplicitLocalRegularFile()
{
    Fixture fixture;
    fixture.write("{}");
    for (const auto& path : {std::filesystem::path{}, std::filesystem::path("profile.json"),
                            fixture.directory() / "child" / ".." / "profile.json"}) {
        expect(readSignedProfileImportFile(path).error == SignedProfileImportError::UnsafePath,
               "ambiguous or traversal path accepted");
    }
    expect(readSignedProfileImportFile(fixture.directory()).error != SignedProfileImportError::None,
           "directory accepted");
    expect(readSignedProfileImportFile(fixture.file("missing.json")).error ==
           SignedProfileImportError::ReadFailure, "missing file accepted");
#ifdef _WIN32
    for (const auto& path : {std::filesystem::path(L"\\\\invalid.example\\share\\profile.json"),
                            std::filesystem::path(L"\\\\?\\C:\\profile.json"),
                            std::filesystem::path(fixture.file().wstring() + L":stream")}) {
        expect(readSignedProfileImportFile(path).error == SignedProfileImportError::UnsafePath,
               "network/device/alternate stream path accepted");
    }
#endif
}

void linksAndSpecialFilesAreRejected()
{
    Fixture fixture;
    fixture.write("{}");
    std::error_code error;
    const auto link = fixture.file("link.json");
    std::filesystem::create_symlink(fixture.file(), link, error);
    if (!error) {
        expect(readSignedProfileImportFile(link).error == SignedProfileImportError::UnsafePath,
               "final symlink accepted");
    } else {
#ifdef _WIN32
        // Windows test accounts may not have developer-mode symlink privilege.
        std::cout << "[GATED] symlink creation unavailable for this test account\n";
#else
        throw std::runtime_error("symlink fixture creation failed");
#endif
    }
#ifndef _WIN32
    const auto fifo = fixture.file("pipe");
    expect(mkfifo(fifo.c_str(), 0600) == 0, "cannot create named-pipe fixture");
    expect(readSignedProfileImportFile(fifo).error == SignedProfileImportError::UnsafePath,
           "named pipe accepted or blocked");
#endif
}

OfflineProfileRequestMetadata metadata()
{
    return {.deviceId = "11111111-1111-4111-8111-111111111111",
        .profileId = "22222222-2222-4222-8222-222222222222",
        .recipientKeyId = "recipient-1", .bootSessionId = std::string(64U, 'a'),
        .bootElapsedMilliseconds = (std::numeric_limits<std::uint64_t>::max)(),
        .minimumManifestVersion = 43U};
}

void publicMetadataHasExactBoundedShape()
{
    const auto result = makeOfflineProfileRequestDocument(metadata());
    expect(result.error == SignedProfileImportError::None && result.document.size() <= 4096U,
           "valid public request failed");
    const auto document = nlohmann::json::parse(result.document);
    expect(document.is_object() && document.size() == 8U && document.at("schema") == 1 &&
           document.at("kind") == "devour-offline-profile-request", "request shape drifted");
    expect(document.at("boot_elapsed_milliseconds").is_number_unsigned() &&
           document.at("boot_elapsed_milliseconds").get<std::uint64_t>() ==
               (std::numeric_limits<std::uint64_t>::max)(), "boot elapsed lost integer precision");
    expect(document.at("minimum_manifest_version") == 43U, "minimum version is not inclusive");
    const std::array<std::string, 8U> fields{"schema", "kind", "device_id", "profile_id",
        "recipient_key_id", "boot_session_id", "boot_elapsed_milliseconds", "minimum_manifest_version"};
    for (const auto& field : fields) expect(document.contains(field), "required public field missing");
}

void publicMetadataRejectsInvalidIdentityAndBounds()
{
    for (const std::string& recipient : std::array<std::string, 5U>{
            "", "-recipient", "UPPER", "token:secret", std::string(65U, 'a')}) {
        auto input = metadata(); input.recipientKeyId = recipient;
        expect(makeOfflineProfileRequestDocument(input).error == SignedProfileImportError::InvalidInput,
               "invalid recipient accepted");
    }
    for (const std::uint64_t version : {std::uint64_t{0U},
            static_cast<std::uint64_t>((std::numeric_limits<std::int64_t>::max)()) + 1U}) {
        auto input = metadata(); input.minimumManifestVersion = version;
        expect(makeOfflineProfileRequestDocument(input).document.empty(), "invalid minimum version accepted");
    }
    auto input = metadata(); input.deviceId = "not-an-enrolled-device";
    expect(makeOfflineProfileRequestDocument(input).document.empty(), "noncanonical device accepted");
    input = metadata(); input.profileId = "not-a-profile";
    expect(makeOfflineProfileRequestDocument(input).document.empty(), "noncanonical profile accepted");
    input = metadata(); input.bootSessionId = std::string(64U, 'A');
    expect(makeOfflineProfileRequestDocument(input).document.empty(), "invalid boot proof accepted");
    input = metadata(); input.recipientKeyId = "a"; input.bootElapsedMilliseconds = 0U;
    input.minimumManifestVersion = static_cast<std::uint64_t>((std::numeric_limits<std::int64_t>::max)());
    expect(makeOfflineProfileRequestDocument(input).error == SignedProfileImportError::None,
           "valid inclusive edge values rejected");
}

} // namespace

int main()
{
    const std::vector<std::pair<std::string, std::function<void()>>> tests{
        {"file bytes preserved", exactReadDoesNotChangeSource},
        {"file size bounded", emptyAndOversizedAreBounded},
        {"local regular path required", pathMustBeExplicitLocalRegularFile},
        {"links and special files rejected", linksAndSpecialFilesAreRejected},
        {"exact public request shape", publicMetadataHasExactBoundedShape},
        {"public request identity and bounds", publicMetadataRejectsInvalidIdentityAndBounds},
    };
    std::size_t passed = 0U;
    for (const auto& [name, test] : tests) {
        try { test(); ++passed; std::cout << "[PASS] " << name << '\n'; }
        catch (const std::exception& error) { std::cerr << "[FAIL] " << name << ": " << error.what() << '\n'; }
    }
    std::cout << passed << '/' << tests.size() << " tests passed\n";
    return passed == tests.size() ? 0 : 1;
}
