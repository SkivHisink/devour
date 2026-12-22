#include "agent/linux/LinuxAgentIdentity.h"

#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

#include <filesystem>
#include <cstdlib>
#include <iostream>
#include <stdexcept>
#include <string>
#include <vector>

namespace {
using namespace devour::agent;

void expect(const bool condition, const std::string& message)
{
    if (!condition) { throw std::runtime_error(message); }
}

class Fixture final {
public:
    Fixture()
    {
        // The build tree may be writable by other users. A positive trust
        // fixture must have no writable ancestor, independently of CTest's cwd.
        std::string pattern = "/devour-agent-trust-XXXXXX";
        expect(mkdtemp(pattern.data()) != nullptr, "cannot create contained root-owned fixture");
        root = pattern;
        const int file = open((root / "agent").c_str(), O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0755);
        expect(file >= 0, "cannot create agent fixture");
        constexpr std::string_view content = "trusted agent fixture\n";
        const auto count = write(file, content.data(), content.size());
        static_cast<void>(close(file));
        expect(count == static_cast<ssize_t>(content.size()), "cannot populate fixture");
        expect(chmod((root / "agent").c_str(), 0755) == 0, "cannot set fixture mode");
    }
    ~Fixture()
    {
        std::error_code error;
        std::filesystem::remove_all(root, error);
    }
    std::filesystem::path root;
    [[nodiscard]] std::string agent() const { return (root / "agent").string(); }
};

void refused(const std::string& path, const LinuxAgentIdentityFailure expected, const std::string& label)
{
    const auto result = trustedLinuxAgentExecutableSha256(path);
    expect(!result.sha256 && result.failure == expected,
        label + " produced " + std::string(linuxAgentIdentityFailureCode(result.failure)));
    std::cout << "[PASS] " << label << '\n';
}
} // namespace

int main()
{
    if (geteuid() != 0U) {
        std::cerr << "NOT EXECUTED: real ownership/symlink fixtures require root\n";
        return 77;
    }
    try {
        Fixture fixture;
        const auto valid = trustedLinuxAgentExecutableSha256(fixture.agent());
        expect(valid.sha256 && *valid.sha256 ==
            "8c2a3eae73a57b239ca1fb970d92d7f691e6f86ead56a4be1de4756f2006647d" &&
            valid.failure == LinuxAgentIdentityFailure::None,
            "root-owned regular file in safe parent did not produce exact SHA-256");
        std::cout << "[PASS] real safe descriptor traversal and exact digest\n";

        // The digest is remembered once the file has settled; new bytes of the
        // same size and modification time must still be noticed.
        sleep(3U);
        expect(trustedLinuxAgentExecutableSha256(fixture.agent()).sha256 == valid.sha256 &&
            trustedLinuxAgentExecutableSha256(fixture.agent()).sha256 == valid.sha256,
            "unchanged executable changed its digest");
        struct stat original {};
        expect(stat(fixture.agent().c_str(), &original) == 0, "cannot read fixture times");
        const auto rewrite = [&](const std::string_view content) {
            const int file = open(fixture.agent().c_str(), O_WRONLY | O_CLOEXEC);
            expect(file >= 0, "cannot reopen agent fixture");
            const auto count = write(file, content.data(), content.size());
            const struct timespec times[2]{original.st_atim, original.st_mtim};
            const bool kept = futimens(file, times) == 0;
            static_cast<void>(close(file));
            expect(count == static_cast<ssize_t>(content.size()) && kept, "cannot rewrite fixture");
        };
        rewrite("trusted agent FIXTURE\n");
        const auto replaced = trustedLinuxAgentExecutableSha256(fixture.agent());
        expect(replaced.sha256 && replaced.sha256 != valid.sha256, "changed executable kept its old digest");
        rewrite("trusted agent fixture\n");
        std::cout << "[PASS] remembered digest follows the file\n";

        for (const mode_t mode : {static_cast<mode_t>(0775), static_cast<mode_t>(0757)}) {
            expect(chmod(fixture.agent().c_str(), mode) == 0, "cannot change file mode");
            refused(fixture.agent(), LinuxAgentIdentityFailure::UnsafeFile, "writable file");
        }
        expect(chmod(fixture.agent().c_str(), 0755) == 0, "cannot restore file mode");
        expect(chown(fixture.agent().c_str(), 1000U, 0U) == 0, "cannot change file owner");
        refused(fixture.agent(), LinuxAgentIdentityFailure::UnsafeFile, "non-root file owner");
        expect(chown(fixture.agent().c_str(), 0U, 1000U) == 0, "cannot change file group");
        refused(fixture.agent(), LinuxAgentIdentityFailure::UnsafeFile, "non-root file group");
        expect(chown(fixture.agent().c_str(), 0U, 0U) == 0, "cannot restore file ownership");

        const auto fileLink = fixture.root / "file-link";
        expect(symlink("agent", fileLink.c_str()) == 0, "cannot create file symlink");
        refused(fileLink.string(), LinuxAgentIdentityFailure::Symlink, "file symlink");
        const auto parentLink = fixture.root / "parent-link";
        expect(symlink(".", parentLink.c_str()) == 0, "cannot create parent symlink");
        refused((parentLink / "agent").string(), LinuxAgentIdentityFailure::Symlink, "parent symlink");

        const auto directory = fixture.root / "directory";
        expect(mkdir(directory.c_str(), 0755) == 0, "cannot create non-regular fixture");
        refused(directory.string(), LinuxAgentIdentityFailure::UnsafeFile, "directory instead of file");
        const auto fifo = fixture.root / "fifo";
        expect(mkfifo(fifo.c_str(), 0600) == 0, "cannot create FIFO fixture");
        refused(fifo.string(), LinuxAgentIdentityFailure::UnsafeFile, "FIFO refused without blocking");

        for (const mode_t mode : {static_cast<mode_t>(0770), static_cast<mode_t>(0707)}) {
            expect(chmod(fixture.root.c_str(), mode) == 0, "cannot change parent mode");
            refused(fixture.agent(), LinuxAgentIdentityFailure::UnsafeParent, "writable parent");
        }
        expect(chmod(fixture.root.c_str(), 0700) == 0, "cannot restore parent mode");
        expect(chown(fixture.root.c_str(), 1000U, 0U) == 0, "cannot change parent owner");
        refused(fixture.agent(), LinuxAgentIdentityFailure::UnsafeParent, "non-root parent owner");
        expect(chown(fixture.root.c_str(), 0U, 0U) == 0, "cannot restore parent owner");
        refused(fixture.root.string() + "/../agent", LinuxAgentIdentityFailure::UnsafePath,
            "dot-dot path rejected without normalization");
        refused((fixture.root / "missing").string(), LinuxAgentIdentityFailure::ExecutableReadFailed,
            "missing installed file is not service absence");
        expect(trustedLinuxAgentExecutableSha256(fixture.agent()).sha256 == valid.sha256,
            "fixture did not recover exact trusted bytes");
        std::cout << "[PASS] trust restored only after safe ownership and mode\n";
    } catch (const std::exception& error) {
        std::cerr << "[FAIL] " << error.what() << '\n';
        return 1;
    }
    return 0;
}
