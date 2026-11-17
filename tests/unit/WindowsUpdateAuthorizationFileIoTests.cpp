#include "agent/windows/WindowsUpdateAuthorizationFileIo.h"
#include "agent/windows/WindowsProtectionStateFileIo.h"
#include "agent/windows/WindowsUpdateLaunch.h"
#ifdef _WIN32
#define NOMINMAX
#include <windows.h>
#include <sddl.h>
#endif
#include <iostream>
#include <stdexcept>
int main() {
    try {
        using namespace devour::agent;
        const std::filesystem::path root = "C:/synthetic-protected-identity";
        WindowsUpdateAuthorizationFileIo update(root);
        WindowsProtectionStateFileIo protection(root);
        if (update.stateDirectory() == protection.stateDirectory() ||
            update.filePath(WindowsUpdateAuthorizationFile::Floor).filename() != "update-floor-v1.dpapi" ||
            update.filePath(WindowsUpdateAuthorizationFile::Record).filename() != "update-operation-v1.dpapi")
            throw std::runtime_error("update floor namespace must not alias frozen protection storage");
        // Lock is deliberately never acquired: these cases perform no native IO.
        if (update.readProtected(WindowsUpdateAuthorizationFile::Floor, 100).error != WindowsUpdateAuthorizationFileIoError::LockFailure ||
            update.writeAtomicProtected(WindowsUpdateAuthorizationFile::Record, {}) != WindowsUpdateAuthorizationFileIoError::LockFailure)
            throw std::runtime_error("protected storage rejects unlocked operations");
#ifdef _WIN32
        auto descriptor = [](const wchar_t* text, bool expected, bool directory) {
            PSECURITY_DESCRIPTOR security = nullptr;
            if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(text, SDDL_REVISION_1, &security, nullptr))
                throw std::runtime_error("synthetic descriptor parse");
            const bool actual = validWindowsFixedUpdateExecutableSecurityDescriptor(security, directory);
            LocalFree(security);
            if (actual != expected) throw std::runtime_error("fixed verifier ACL mutation admission");
        };
        descriptor(L"O:BAG:SYD:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FRFX;;;BU)", true, false);
        descriptor(L"O:BAG:SYD:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FRFX;;;BU)", true, true);
        descriptor(L"O:BAG:SYD:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FA;;;BU)", false, false);
        descriptor(L"O:BAG:SYD:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;WD;;;BU)", false, true);
        descriptor(L"O:BAG:SYD:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;DC;;;BU)", false, true);
        // Actual LA04 shape, synthetic SIDs: inherited Modify on the fixed
        // NTFS volume root. No machine/user literals enter public fixtures.
        WindowsVolumeRootObservation volumeObservation{true,true,true,true,false,5,0};
        if(!validWindowsImmutableVolumeRootObservation(volumeObservation))throw std::runtime_error("fixed NTFS MFT5 root proof");
        for(unsigned field=0;field<7;++field){auto bad=volumeObservation;
            if(field==0)bad.canonicalDriveRoot=false;if(field==1)bad.finalPathMatches=false;
            if(field==2)bad.fixedDrive=false;if(field==3)bad.ntfs=false;if(field==4)bad.reparse=true;
            if(field==5)bad.fileIdLow=6;if(field==6)bad.fileIdHigh=1;
            if(validWindowsImmutableVolumeRootObservation(bad))throw std::runtime_error("substituted root accepted");}
        PSECURITY_DESCRIPTOR realShape{},installer{};
        if(!ConvertStringSidToSidW(L"S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464",&installer) ||
           !ConvertStringSecurityDescriptorToSecurityDescriptorW(
             L"O:S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464G:SYD:AI(A;;LC;;;AU)(A;OICIIO;SDGXGWGR;;;AU)(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1200a9;;;BU)(A;OICI;0x1301bf;;;S-1-5-21-11-22-33-1001)(A;OICI;0x1301bf;;;S-1-5-21-44-55-66-1002)(A;OICI;0x1301bf;;;S-1-5-21-77-88-99-1003)(A;OICI;0x1301bf;;;S-1-5-21-111-222-333-1004)(A;;0xa1;;;S-1-15-2-111-222-333-444-555-666-777)",
             SDDL_REVISION_1,&realShape,nullptr))throw std::runtime_error("real-shape root fixture");
        if(validWindowsFixedUpdateExecutableSecurityDescriptor(realShape,true,installer,false) ||
           !validWindowsFixedUpdateExecutableSecurityDescriptor(realShape,true,installer,false,true) ||
           validWindowsFixedUpdateExecutableSecurityDescriptor(realShape,true,installer,true,true) ||
           validWindowsFixedUpdateExecutableSecurityDescriptor(realShape,false,installer,false,true))throw std::runtime_error("narrow immutable-root DELETE parity");
        LocalFree(realShape);LocalFree(installer);
        for(const auto* right:{L"0x40",L"0x40000",L"0x80000"}){
            const auto text=std::wstring(L"O:BAG:SYD:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;")+right+L";;;BU)";
            PSECURITY_DESCRIPTOR attack{};if(!ConvertStringSecurityDescriptorToSecurityDescriptorW(text.c_str(),SDDL_REVISION_1,&attack,nullptr))throw std::runtime_error("attack descriptor");
            const bool accepted=validWindowsFixedUpdateExecutableSecurityDescriptor(attack,true,nullptr,false,true);LocalFree(attack);
            if(accepted)throw std::runtime_error("delete-child/DAC/owner root bypass");
        }
        PSECURITY_DESCRIPTOR safe{};
        if(!ConvertStringSecurityDescriptorToSecurityDescriptorW(L"O:BAG:SYD:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FRFX;;;BU)",SDDL_REVISION_1,&safe,nullptr))throw std::runtime_error("fixture");
        for(const auto attrs:{FILE_ATTRIBUTE_REPARSE_POINT,FILE_ATTRIBUTE_DIRECTORY|FILE_ATTRIBUTE_REPARSE_POINT})
            if(validWindowsProtectedPathObservation(attrs,true,true,safe))throw std::runtime_error("reparse ancestor accepted");
        if(validWindowsProtectedPathObservation(FILE_ATTRIBUTE_DIRECTORY,true,false,safe) ||
            validWindowsProtectedPathObservation(0,true,true,safe) ||
            !validWindowsProtectedPathObservation(FILE_ATTRIBUTE_DIRECTORY,true,true,safe))throw std::runtime_error("held path identity/type gate");
        LocalFree(safe);
        descriptor(L"O:BUG:SYD:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FRFX;;;BU)", false, false);
#endif
        std::cout << "Windows update authorization IO offline boundary PASS\n"; return 0;
    } catch (const std::exception& e) { std::cerr << e.what() << '\n'; return 1; }
}
