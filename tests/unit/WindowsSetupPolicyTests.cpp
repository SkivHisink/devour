// Compile the real Setup helpers without its GUI entry point. The tests never
// execute UAC, Windows Installer, service operations or installed-path reads.
#define DEVOUR_SETUP_NO_ENTRYPOINT
#include "../../packaging/windows/DevourSetup.cpp"
#include <iostream>

namespace {
void windowsMinimumBuildRegression() {
    using namespace devour::installer;
    for (const auto build : {17763U, 18362U, 18363U, 19040U})
        check(!windowsBuildSupported(10U, build), "Pre-2004 Windows was admitted.");
    for (const auto build : {19041U, 19045U, 22000U, 26100U})
        check(windowsBuildSupported(10U, build), "Supported Windows was refused.");
    check(!windowsBuildSupported(WindowsBuild{10U, 26100U, ERROR_PROC_NOT_FOUND}), "Failed native OS observation was admitted.");
    check(!windowsBuildSupported(6U, 99999U), "Old major version was admitted.");
    const auto actual = currentWindowsBuild();
    check(actual.error == ERROR_SUCCESS && windowsBuildSupported(actual), "Real kernel version rejected this supported build machine.");
    check(windowsKernelBuild(0xf00065f4U) == 26100U && windowsKernelBuild(0xc0004a61U) == 19041U,
        "NT build flavour flags were mistaken for the OS build number.");
    check(plainInstallFailure(L"RB_WINDOWS_VERSION_UNSUPPORTED").find(L"19041") != std::wstring::npos,
        "MSI minimum-version reason is not understandable.");
    std::cout << "PASS C18 named WindowsMinimumBuildBeforeServiceStop (17763/18363 refuse; 19041 accepts; real native query)\n";
}
void recipientAndElevationRegressions() {
    const std::wstring desktop = L"S-1-5-21-100-200-300-1001", admin = L"S-1-5-21-100-200-300-1002";
    check(selectSetupRecipient(L"", true, admin, desktop) == desktop, "Already elevated OTS Setup chose the admin instead of desktop user.");
    check(selectSetupRecipient(L"", false, desktop, L"") == desktop, "Unelevated Setup lost its explicit pre-UAC recipient.");
    check(selectSetupRecipient(desktop, true, admin, L"") == desktop, "UAC handoff replaced the recipient SID.");
    bool rejected = false;
    try { (void)selectSetupRecipient(L"", true, admin, L""); } catch (const SetupNativeFailure&) { rejected = true; }
    check(rejected, "Unknown interactive recipient silently fell back to admin.");
    check(setupNeedsElevation(false, false) && !setupNeedsElevation(false, true) && !setupNeedsElevation(true, true), "Elevation decision changed.");
    rejected = false;
    try { (void)setupNeedsElevation(true, false); } catch (const SetupNativeFailure& error) { rejected = error.win32 == ERROR_ELEVATION_REQUIRED; }
    check(rejected, "A non-elevated handoff can recurse into runas.");
    for (const auto code : {ERROR_CANCELLED, ERROR_ACCESS_DENIED, ERROR_ELEVATION_REQUIRED}) {
        try { failIo("native elevation fixture", code, L"C:\\test-only\\Setup.exe"); }
        catch (const SetupNativeFailure& error) { check(error.win32 == code, "Native UAC/policy error was flattened to 1603."); }
    }
    std::cout << "PASS C16 ElevatedSetupUsesInteractiveRecipient; C36 UacCancellationDistinctAndSingleElevation\n";
}
void openVpnOwnershipRegressions() {
    using namespace devour::setup;
    const OpenVpnMsiIdentity incoming{L"{00000000-0000-4000-8000-000000000107}",
        L"{00000000-0000-4000-8000-000000000001}", L"2.7.6"};
    const OpenVpnOwnershipEvidence owned{true, true, true, true,
        L"{00000000-0000-4000-8000-000000000106}", incoming.upgrade};
    check(mayUpgradeOwnedOpenVpn(owned, incoming), "Protected exact old product in the verified incoming family could not upgrade.");
    check(onlyOwnedRelatedOpenVpnProducts({owned.product}, owned.product) &&
        !onlyOwnedRelatedOpenVpnProducts({owned.product, incoming.product}, owned.product) &&
        !onlyOwnedRelatedOpenVpnProducts({}, owned.product), "A second foreign related product could be removed by vendor MSI upgrade.");
    for (unsigned field = 0U; field < 6U; ++field) {
        auto invalid = owned;
        if (field == 0U) invalid.protectedReceipt = false;
        if (field == 1U) invalid.registeredMachineProduct = false;
        if (field == 2U) invalid.relatedUpgradeFamily = false;
        if (field == 3U) invalid.canonicalInstallRoot = false;
        if (field == 4U) invalid.product.clear();
        if (field == 5U) invalid.upgrade = L"{00000000-0000-4000-8000-000000000002}";
        check(!mayUpgradeOwnedOpenVpn(invalid, incoming), "Foreign/missing/incomplete OpenVPN ownership admitted vendor MSI execution.");
    }
    std::cout << "PASS C37 OwnedOpenVpnPinDriftUpgradeAndForeignNonTouch\n";
}
void verifiedVendorMetadataRegression(const wchar_t* candidate) {
    if (!candidate || !*candidate) { std::cout << "SKIP vendor MSI metadata: no repository candidate configured\n"; return; }
    Handle file(CreateFileW(candidate, GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT, nullptr));
    checkIo(file.value != INVALID_HANDLE_VALUE, "Open repository vendor MSI metadata fixture", candidate);
    LARGE_INTEGER bytes{}; checkIo(GetFileSizeEx(file.value, &bytes) != FALSE, "Read vendor MSI metadata length", candidate);
    check(static_cast<std::uint64_t>(bytes.QuadPart) == pinnedOpenVpnBytes &&
        hex(hashRegion(file.value, 0U, pinnedOpenVpnBytes).data(), 32U) == pinnedOpenVpnSha, "Metadata fixture is not the pinned repository vendor package.");
    const auto identity = openVpnMsiIdentity(candidate);
    check(canonicalMsiGuid(identity.product) && canonicalMsiGuid(identity.upgrade) && canonicalMsiGuid(identity.mainExecutableComponent),
        "Real pinned vendor MSI lost its exact product/upgrade/component identity.");
    std::cout << "PASS C37 PinnedVendorMsiProductUpgradeAndMainComponent actual read-only database\n";
}
void protectedPreStageErrorRegression() {
    // Real scratch objects exercise the production file creation, owner/ACL,
    // truncation and UTF-8 writer. A standard token cannot assign BA ownership.
    if (!elevated()) {
        std::cout << "SKIP C36 protected scratch writer requires an administrator token; no UAC requested\n";
        return;
    }
    wchar_t temp[MAX_PATH]{}; check(GetTempPathW(MAX_PATH, temp) != 0U, "Scratch location unavailable.");
    GUID guid{}; check(SUCCEEDED(CoCreateGuid(&guid)), "Scratch identifier unavailable.");
    wchar_t name[40]{}; check(StringFromGUID2(guid, name, 40), "Scratch identifier conversion failed.");
    const auto root = std::filesystem::path(temp) / (L"DevourSetupPolicy-" + std::wstring(name));
    ProtectedFileSecurity security(root);
    checkIo(CreateDirectoryW(root.c_str(), &security.attributes) != FALSE, "CreateDirectoryW(policy scratch)", root);
    struct Scratch {
        std::filesystem::path root;
        ~Scratch() { DeleteFileW((root / L"DevourSetup-last-error.json").c_str()); RemoveDirectoryW(root.c_str()); }
    } scratch{root};
    const auto path = setupRecordPath({}, root);
    check(path.filename() == L"DevourSetup-last-error.json", "Pre-stage failure has no fallback record path.");
    const std::string reason = "ACL refusal; path=C:\\synthetic\\ProgramData; sid=S-1-5-21-100-200-300-1005; mask=0x00040000; UTF8=\xd0\x9e\xd1\x88\xd0\xb8\xd0\xb1\xd0\xba\xd0\xb0";
    writeSetupRecordFile(path, "FAILED", "protected-staging", ERROR_ACCESS_DENIED, reason);
    Handle file(CreateFileW(path.c_str(), GENERIC_READ | READ_CONTROL, FILE_SHARE_READ, nullptr, OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT, nullptr));
    checkIo(file.value != INVALID_HANDLE_VALUE, "Open actual pre-stage record", path);
    assertSafeHandle(file.value);
    char bytes[8192]{}; DWORD count{};
    checkIo(ReadFile(file.value, bytes, sizeof(bytes), &count, nullptr) != FALSE, "Read actual pre-stage record", path);
    const std::string text(bytes, count);
    check(text.find("\"win32\":5") != text.npos && text.find("S-1-5-21-100-200-300-1005") != text.npos &&
        text.find("0x00040000") != text.npos && text.find("\xd0\x9e\xd1\x88") != text.npos, "Protected fallback lost native ACL/UTF8 evidence.");
    std::cout << "PASS C36 ProtectedLastErrorBeforeStage uses actual BA-owned scratch record and UTF8\n";
}
} // namespace

int wmain(int argc, wchar_t** argv) {
    SetErrorMode(SEM_FAILCRITICALERRORS | SEM_NOGPFAULTERRORBOX | SEM_NOOPENFILEERRORBOX);
    try {
        windowsMinimumBuildRegression(); recipientAndElevationRegressions(); openVpnOwnershipRegressions();
        verifiedVendorMetadataRegression(argc == 2 ? argv[1] : nullptr);
        protectedPreStageErrorRegression();
        return 0;
    } catch (const std::exception& error) { std::cerr << "FAIL Setup policy: " << error.what() << '\n'; return 1; }
}
