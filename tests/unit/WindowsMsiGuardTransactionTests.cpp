// Pure production boundary predicates only. This executable cannot open MSI,
// control SCM/WFP, launch a process/GUI, or modify a file/registry/ACL.
#include "../../packaging/windows/DevourMsiGuardContract.h"
#include <iostream>
#include <stdexcept>

namespace {
struct JournalReadLease {
    bool& open;
    explicit JournalReadLease(bool& value):open(value){open=true;}
    JournalReadLease(const JournalReadLease&)=delete;
    ~JournalReadLease(){open=false;}
};
void expect(bool value, const char* message) { if (!value) throw std::runtime_error(message); }
constexpr auto attempt = "4f428ffd-cd42-4a70-8189-8f710a755299";
std::string manifest(const std::vector<std::string>& names) {
    std::string result = std::string("RBMSIBRIDGE1\n") + attempt + "\n";
    for (const auto& name : names) result += name + '\t' + std::string(64, 'a') + '\n';
    return result;
}
bool refused(const std::string& bytes) {
    try { (void)devour::installer::parseBridgeManifest(bytes, attempt); return false; }
    catch (const std::runtime_error&) { return true; }
}
}
int main() {
    using namespace devour::installer;
    try {
        bool journalOpen=false;
        const auto snapshot=readMutableTransactionSnapshot([&]{return JournalReadLease(journalOpen);},
            [&](const auto&){expect(journalOpen,"journal read requires its scoped lease");return std::string("authenticated baseline");});
        expect(!journalOpen && snapshot=="authenticated baseline", "mutable journal must close before commit/rollback child publishes");
        bool parseFailed=false;
        try{(void)readMutableTransactionSnapshot([&]{return JournalReadLease(journalOpen);},
            [](const auto&)->std::string{throw std::runtime_error("invalid journal");});}
        catch(const std::runtime_error&){parseFailed=true;}
        expect(parseFailed && !journalOpen,"refused journal must release its lease before compensation");
        const auto environment = systemProcessEnvironment(L"C:\\Windows", L"C:\\Windows\\System32",
            L"C:\\ProgramData", L"D:\\Program Files");
        expect(environment.at(L"SystemDrive") == L"C:", "machine DPAPI needs the Windows system drive in the isolated child");
        expect(environment.at(L"ProgramFiles") == L"D:\\Program Files" &&
            environment.at(L"PSModulePath") == L"C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\Modules",
            "isolated child uses trusted platform folders, including a separate program volume");
        const auto otherDrive = systemProcessEnvironment(L"E:\\WinNT", L"E:\\WinNT\\System32", L"F:\\Data", L"G:\\Programs");
        expect(otherDrive.at(L"SystemDrive") == L"E:", "system drive must be derived, never hardcoded or inherited");
        for (const auto* invalid : {L"", L"Windows", L"C:Windows", L"\\\\server\\Windows"}) {
            bool rejected = false;
            try { (void)systemProcessEnvironment(invalid, L"system", L"data", L"programs"); }
            catch (const std::runtime_error&) { rejected = true; }
            expect(rejected, "an unproved system drive cannot become process authority");
        }
        expect(canonicalAttempt(attempt), "canonical attempt");
        for (const auto* invalid : {"{4f428ffd-cd42-4a70-8189-8f710a755299}", "4F428FFD-cd42-4a70-8189-8f710a755299",
                                    "00000000-0000-0000-0000-000000000000", "4f428ffd-cd42-4a70-8189-8f710a755299 -File evil"})
            expect(!canonicalAttempt(invalid), "noncanonical journal/CAD identity");
        for (const auto* good : {"DevourInstallerNative.dll", "bin/devour-vpn-agent.exe", "bin/libcrypto-3-x64.dll"})
            expect(bridgeRelativePath(good), "canonical dependency path");
        for (const auto* invalid : {"", "/absolute", "../escape", "bin/../escape", "bin//engine.dll", "bin/", "bin\\engine.dll",
                                    "C:/engine.dll", "bin/engine.dll:stream", "bin/name.", "bin/aux.txt", "bin/COM1", "bin/nul.dll", "a\t.dll"})
            expect(!bridgeRelativePath(invalid), "path aliases and command/path injection refused");
        const std::vector<std::string> names{"DevourInstallerNative.dll", "bin/devour-vpn-agent.exe", "bin/libcrypto-3-x64.dll",
            "devour-install-diagnostics.ps1", "devour-installer-native.ps1", "devour-user-account.ps1", "provision-agent.ps1"};
        const auto valid = manifest(names);
        expect(parseBridgeManifest(valid, attempt).size() == names.size(), "full bridge incl helper siblings/dependency pin");
        for (std::size_t missing = 0; missing < names.size(); ++missing) {
            if (names[missing] == "bin/libcrypto-3-x64.dll") continue;
            auto shortNames = names; shortNames.erase(shortNames.begin() + static_cast<std::ptrdiff_t>(missing));
            expect(refused(manifest(shortNames)), "every mandatory script/helper/agent pin required");
        }
        auto wrongOrder = names; std::swap(wrongOrder.front(), wrongOrder.back());
        expect(refused(manifest(wrongOrder)), "ordinal ordering required");
        auto duplicate = names; duplicate.insert(duplicate.begin() + 1, duplicate.front());
        expect(refused(manifest(duplicate)), "duplicate pin refused");
        auto alias = names; alias.insert(alias.begin() + 1, "DEVOURINSTALLERNATIVE.DLL"); std::sort(alias.begin(), alias.end());
        expect(refused(manifest(alias)), "Win32 case alias refused even if ordinal unique");
        auto badHash = valid; badHash[badHash.find('\t') + 1] = 'A'; expect(refused(badHash), "hash must be lower hex");
        expect(refused(valid.substr(0, valid.size() - 1)), "truncated manifest refused");
        expect(refused(valid + '\n'), "empty pin row refused");
        expect(refused(std::string("\xef\xbb\xbf") + valid), "BOM not allowed");
        auto crlf = valid; crlf.insert(crlf.find('\n'), 1, '\r'); expect(refused(crlf), "CRLF not canonical");
        expect(refused(std::string(65537, 'a')), "manifest byte bound");
        expect(!bridgeRelativePath(std::string(513, 'a')), "relative path byte bound");
        auto tooMany = names;
        for (unsigned i = 0; i < 130; ++i) tooMany.push_back("bin/extra" + std::to_string(i) + ".dll");
        std::sort(tooMany.begin(), tooMany.end()); expect(refused(manifest(tooMany)), "file-count bound");
        auto otherAttempt = valid; otherAttempt[otherAttempt.find('\n') + 1] = '5';
        expect(refused(otherAttempt), "manifest from another transaction refused");
        expect(policyRefusesScript(true, 0, L"RemoteSigned"), "disabled script GPO");
        expect(policyRefusesScript(true, 1, L"AllSigned") && policyRefusesScript(false, 0, L"ALLSIGNED"), "AllSigned machine/user policy refused");
        expect(!policyRefusesScript(false, 0, L"") && !policyRefusesScript(true, 1, L"RemoteSigned"), "unrestricted GPO interpretation");
        expect(missingRegisteredComponentAllowed(3, true, false), "registered present local component");
        expect(missingRegisteredComponentAllowed(2, true, true) && missingRegisteredComponentAllowed(0, true, true), "own missing script repair");
        expect(!missingRegisteredComponentAllowed(2, true, false) && !missingRegisteredComponentAllowed(3, false, true) && !missingRegisteredComponentAllowed(-1, true, true), "missing is not unsafe/foreign/unregistered");
        const std::wstring agent = L"C:\\ProgramData\\DevourAgent\\DevourVpnAgent.exe";
        expect(exactOwnedService(L"DevourVpnAgent", L"\"" + agent + L"\"", L"LocalSystem", 0x10, agent), "canonical SCM ownership");
        expect(exactOwnedService(L"DevourAmneziaWireGuardTunnel", L"\"" + agent + L"\" --amneziawg-tunnel-helper", L"LocalSystem", 0x10, agent), "exact helper ownership");
        for (const auto* foreign : {L"Corp", L"VendorGuard", L"AvProduct", L"TAP", L"Lab"})
            expect(!exactOwnedService(foreign, L"\"" + agent + L"\"", L"LocalSystem", 0x10, agent), "foreign service never admitted");
        expect(!exactOwnedService(L"DevourVpnAgent", agent, L"LocalSystem", 0x10, agent), "unquoted ambiguous image refused");
        expect(!exactOwnedService(L"DevourVpnAgent", L"\"" + agent + L"\" --extra", L"LocalSystem", 0x10, agent), "unexpected command arguments refused");
        expect(!exactOwnedService(L"DevourVpnAgent", L"\"" + agent + L"\"", L"User", 0x10, agent), "foreign service account refused");
        std::cout << "[PASS] pure MSI UUID/manifest/policy/repair/exact-service predicates; no process or system calls\n";
        return 0;
    } catch (const std::exception& error) { std::cerr << "[FAIL] " << error.what() << '\n'; return 1; }
}
