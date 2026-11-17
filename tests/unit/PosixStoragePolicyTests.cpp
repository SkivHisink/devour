#include "profile/PosixStoragePolicy.h"
#include "profile/StorageSupport.h"

#include <filesystem>
#include <functional>
#include <iostream>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>

#ifndef _WIN32
#include <sys/stat.h>
#include <unistd.h>
#endif

namespace {

using devour::profile::storage::posix_policy::NodeKind;
using devour::profile::storage::posix_policy::NodeMetadata;
using devour::profile::storage::posix_policy::canHardenPrivateDirectory;
using devour::profile::storage::posix_policy::canHardenPrivateFile;
using devour::profile::storage::posix_policy::isPrivateDirectory;
using devour::profile::storage::posix_policy::isPrivateFile;
using devour::profile::storage::posix_policy::isSafeAncestorDirectory;
using devour::profile::storage::posix_policy::isSafePathComponent;
using devour::profile::storage::posix_policy::isCanonicalAbsolutePath;
using devour::profile::storage::posix_policy::isStrictDescendantPath;
using devour::profile::storage::posix_policy::isExactAndroidPrivateDirectory;
using devour::profile::storage::posix_policy::isExactAndroidPrivateFile;
using devour::profile::storage::PrivateDirectoryError;
using devour::profile::storage::ensurePrivateDirectory;

constexpr std::uint64_t UserId = 1000U;

void expect(const bool condition, const std::string& message)
{
    if (!condition) {
        throw std::runtime_error(message);
    }
}

void pathComponentsAreSingleAndRelative()
{
    expect(
        isSafePathComponent("manifest.json") &&
            !isSafePathComponent("") && !isSafePathComponent(".") &&
            !isSafePathComponent("..") &&
            !isSafePathComponent("child/file") &&
            !isSafePathComponent(std::string_view("bad\0name", 8U)),
        "unsafe descriptor-relative path component was accepted");
}

void ancestorsRejectWritableOrNonDirectories()
{
    expect(
        isSafeAncestorDirectory(
            {NodeKind::Directory, 0U, 0755U, 2U}) &&
            isSafeAncestorDirectory(
                {NodeKind::Directory, 0U, 01777U, 2U}) &&
            !isSafeAncestorDirectory(
                {NodeKind::Directory, UserId, 0777U, 2U}) &&
            !isSafeAncestorDirectory(
                {NodeKind::RegularFile, UserId, 0700U, 1U}),
        "unsafe ancestor-directory metadata was accepted");
}

void androidAnchorAdmissionRejectsAliasesAndSiblingPrefixes()
{
    constexpr std::string_view root = "/data/user/0/app.devour.client/files";
    expect(isCanonicalAbsolutePath(root) &&
        isStrictDescendantPath(root, "/data/user/0/app.devour.client/files/client/state") &&
        !isStrictDescendantPath(root, root) &&
        !isStrictDescendantPath(root, "/data/user/0/app.devour.client/files-other/state") &&
        !isStrictDescendantPath(root, "/data/data/app.devour.client/files/state") &&
        !isStrictDescendantPath(root, "/data/user/0/app.devour.client/files/../state") &&
        !isStrictDescendantPath(root, "/data/user/0/app.devour.client/files//state") &&
        !isStrictDescendantPath(root, "/data/user/0/app.devour.client/files/./state") &&
        !isStrictDescendantPath(root, "/data/user/0/app.devour.client/files/state/") &&
        !isCanonicalAbsolutePath("relative/files") &&
        !isCanonicalAbsolutePath("/") &&
        !isCanonicalAbsolutePath(std::string_view("/data/files\0/state", 18U)),
        "Android storage anchor accepted an alias, escape, or sibling prefix");
}

void privateDirectoryIsOwnedAndExact()
{
    const NodeMetadata exact{NodeKind::Directory, UserId, 0700U, 2U};
    const NodeMetadata readable{NodeKind::Directory, UserId, 0755U, 2U};
    expect(
        isPrivateDirectory(exact, UserId) &&
            canHardenPrivateDirectory(readable, UserId) &&
            !isPrivateDirectory(readable, UserId) &&
            !canHardenPrivateDirectory(
                {NodeKind::Directory, UserId, 0770U, 2U}, UserId) &&
            !canHardenPrivateDirectory(
                {NodeKind::Directory, 2000U, 0700U, 2U}, UserId),
        "private-directory ownership/mode policy drifted");
}

void privateFileRejectsOwnerTypeAndHardLinks()
{
    const NodeMetadata exact{NodeKind::RegularFile, UserId, 0600U, 1U};
    expect(
        isPrivateFile(exact, UserId) &&
            !isPrivateFile(
                {NodeKind::RegularFile, 2000U, 0600U, 1U}, UserId) &&
            !isPrivateFile(
                {NodeKind::Directory, UserId, 0600U, 1U}, UserId) &&
            !isPrivateFile(
                {NodeKind::RegularFile, UserId, 0600U, 2U}, UserId),
        "private-file owner/type/link policy drifted");
}

void privateFileCanTightenReadButNeverWriteExposure()
{
    expect(
        canHardenPrivateFile(
            {NodeKind::RegularFile, UserId, 0644U, 1U}, UserId) &&
            !canHardenPrivateFile(
                {NodeKind::RegularFile, UserId, 0660U, 1U}, UserId) &&
            !canHardenPrivateFile(
                {NodeKind::RegularFile, UserId, 0600U, 2U}, UserId),
        "private-file repair policy permits writable or linked aliases");
}

void androidDescendantsRejectModesOwnersAndHardLinks()
{
    expect(isExactAndroidPrivateDirectory({NodeKind::Directory, UserId, 0700U, 2U}, UserId) &&
        !isExactAndroidPrivateDirectory({NodeKind::Directory, UserId, 0755U, 2U}, UserId) &&
        !isExactAndroidPrivateDirectory({NodeKind::Directory, UserId, 0771U, 2U}, UserId) &&
        !isExactAndroidPrivateDirectory({NodeKind::Directory, UserId, 02700U, 2U}, UserId) &&
        !isExactAndroidPrivateDirectory({NodeKind::Directory, 2000U, 0700U, 2U}, UserId) &&
        isExactAndroidPrivateFile({NodeKind::RegularFile, UserId, 0600U, 1U}, UserId) &&
        !isExactAndroidPrivateFile({NodeKind::RegularFile, UserId, 0644U, 1U}, UserId) &&
        !isExactAndroidPrivateFile({NodeKind::RegularFile, UserId, 04600U, 1U}, UserId) &&
        !isExactAndroidPrivateFile({NodeKind::RegularFile, UserId, 0600U, 2U}, UserId) &&
        !isExactAndroidPrivateFile({NodeKind::RegularFile, 2000U, 0600U, 1U}, UserId),
        "Android descendant admission weakened ownership, exact mode, or link checks");
}

void privateDirectoryTraversalRejectsAliases()
{
#ifndef _WIN32
    const auto root = std::filesystem::temp_directory_path() /
        ("devour-private-directory-" +
         std::to_string(static_cast<unsigned long long>(getpid())));
    std::error_code error;
    std::filesystem::remove_all(root, error);
    error.clear();
    std::filesystem::create_directory(root, error);
    expect(!error && chmod(root.c_str(), 0700) == 0,
        "unable to create private-directory fixture");

    const auto privateDirectory = root / "private" / "lease";
    expect(
        ensurePrivateDirectory(privateDirectory) ==
            PrivateDirectoryError::None,
        "safe private-directory traversal failed");
    struct stat privateStatus {};
    expect(
        stat(privateDirectory.c_str(), &privateStatus) == 0 &&
            S_ISDIR(privateStatus.st_mode) &&
            (privateStatus.st_mode & 0777U) == 0700U,
        "private-directory mode is not exact");

    const auto realParent = root / "real-parent";
    std::filesystem::create_directory(realParent, error);
    expect(!error && chmod(realParent.c_str(), 0700) == 0,
        "unable to create alias target");
    const auto alias = root / "alias";
    expect(symlink(realParent.c_str(), alias.c_str()) == 0,
        "unable to create directory alias");
    expect(
        ensurePrivateDirectory(alias / "lease") ==
            PrivateDirectoryError::UnsafePath,
        "symlinked private-directory ancestor was accepted");

    const auto writableParent = root / "writable-parent";
    std::filesystem::create_directory(writableParent, error);
    expect(!error && chmod(writableParent.c_str(), 0770) == 0,
        "unable to create writable ancestor");
    expect(
        ensurePrivateDirectory(writableParent / "lease") ==
            PrivateDirectoryError::UnsafePath,
        "group-writable private-directory ancestor was accepted");

    std::filesystem::remove_all(root, error);
    expect(!error, "unable to clean private-directory fixture");
#endif
}

} // namespace

int main()
{
    const std::vector<
        std::pair<std::string, std::function<void()>>>
        tests{
            {"safe path components", pathComponentsAreSingleAndRelative},
            {"Android anchor path admission", androidAnchorAdmissionRejectsAliasesAndSiblingPrefixes},
            {"Android private descendant metadata", androidDescendantsRejectModesOwnersAndHardLinks},
            {"safe ancestor directories", ancestorsRejectWritableOrNonDirectories},
            {"private directory metadata", privateDirectoryIsOwnedAndExact},
            {"private file metadata", privateFileRejectsOwnerTypeAndHardLinks},
            {"private file hardening", privateFileCanTightenReadButNeverWriteExposure},
            {"private directory traversal", privateDirectoryTraversalRejectsAliases},
        };

    std::size_t passed = 0U;
    for (const auto& [name, test] : tests) {
        try {
            test();
            ++passed;
            std::cout << "[PASS] " << name << '\n';
        } catch (const std::exception& error) {
            std::cerr << "[FAIL] " << name << ": "
                      << error.what() << '\n';
        }
    }
    std::cout << passed << '/' << tests.size() << " tests passed\n";
    return passed == tests.size() ? 0 : 1;
}
