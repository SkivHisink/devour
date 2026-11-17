#include "agent/windows/WindowsPrivateReceipt.h"
#include "profile/StorageSupport.h"
#include "../helpers/WindowsTestJunction.h"

#include <windows.h>
#include <array>
#include <filesystem>
#include <iostream>
#include <stdexcept>
#include <string>
#include <vector>

using namespace devour;

namespace {
void require(bool value,const char* why){if(!value)throw std::runtime_error(why);}

class Fixture final {
public:
    Fixture()
    {
        // Resolve only the test temporary boundary. No installed Devour path,
        // registry, service, network share or actual KnownFolder is modified.
        const auto temporary=agent::resolveWindowsKnownFolderStorageRoot(
            std::filesystem::temp_directory_path().lexically_normal());
        require(temporary.held!=nullptr,"temporary fixture boundary refused");
        root=temporary.path/(L"devour-known-folder-"+std::to_wstring(GetCurrentProcessId())+
            L"-"+std::to_wstring(GetTickCount64()));
        require(std::filesystem::create_directory(root),"fixture directory creation failed");
    }
    ~Fixture()
    {
        for(const auto& link:links){std::error_code error;std::filesystem::remove(link,error);}
        std::error_code error;std::filesystem::remove_all(root,error);
    }
    void junction(const std::filesystem::path& link,const std::filesystem::path& target)
    {
        require(tests::windowsTestPathWithin(link,root)&&tests::windowsTestPathWithin(target,root),
            "junction escaped isolated fixture");
        require(tests::createWindowsTestDirectoryJunction(root,link,target),"fixture junction creation failed");
        links.push_back(link);
    }
    std::filesystem::path root;
    std::vector<std::filesystem::path> links;
};

void trustedRedirectKeepsExistingStore()
{
    Fixture fixture;
    const auto profileFinal=fixture.root/L"profile-final";
    const auto local=profileFinal/L"AppData"/L"Local";
    const auto client=local/L"Devour"/L"Devour"/L"client";
    std::filesystem::create_directories(client);
    const std::array<std::uint8_t,4> oldState{2,4,6,8};
    require(profile::storage::atomicWriteFile(client/L"synthetic-state.bin",oldState)==
        profile::storage::AtomicWriteError::None,"existing synthetic store creation failed");
    const auto redirectedProfile=fixture.root/L"profile";
    fixture.junction(redirectedProfile,profileFinal);
    const auto trustedKnownFolder=redirectedProfile/L"AppData"/L"Local";
    auto resolved=agent::resolveWindowsKnownFolderStorageRoot(trustedKnownFolder);
    require(resolved.held&&resolved.path==local&&resolved.refusalReason==0U&&resolved.nativeError==0U,
        "redirected KnownFolder ancestor was not resolved to held final folder");
    const auto resolvedClient=resolved.path/L"Devour"/L"Devour"/L"client";
    const auto existing=profile::storage::readFileBounded(resolvedClient/L"synthetic-state.bin",oldState.size());
    require(existing.loaded()&&existing.bytes==std::vector<std::uint8_t>(oldState.begin(),oldState.end()),
        "resolved root lost preexisting store bytes");
    auto reopened=agent::resolveWindowsKnownFolderStorageRoot(trustedKnownFolder);
    require(reopened.held&&reopened.path==resolved.path,
        "reopening redirected KnownFolder selected a different store root");
    require(agent::admitWindowsStateStoragePath(resolvedClient).route==
        agent::WindowsStateStorageRoute::CurrentUser,"canonical redirected root was not admitted");
    require(agent::admitWindowsStateStoragePath(trustedKnownFolder/L"Devour"/L"Devour"/L"client").route==
        agent::WindowsStateStorageRoute::Refused,"raw unpinned redirect alias received store authority");

    const auto moved=fixture.root/L"moved-local";
    SetLastError(ERROR_SUCCESS);
    const bool renamed=MoveFileExW(local.c_str(),moved.c_str(),0)!=FALSE;
    const auto renameError=GetLastError();
    require(!renamed&&(renameError==ERROR_SHARING_VIOLATION||renameError==ERROR_ACCESS_DENIED)&&
        std::filesystem::is_directory(local)&&!std::filesystem::exists(moved),
        "held canonical KnownFolder did not preserve its directory entry");
    const auto nextProfile=fixture.root/L"profile-next";
    std::filesystem::create_directories(nextProfile/L"AppData"/L"Local");
    require(std::filesystem::remove(redirectedProfile),"fixture redirect could not be retargeted");
    fixture.junction(redirectedProfile,nextProfile);
    const auto afterRetarget=profile::storage::readFileBounded(resolvedClient/L"synthetic-state.bin",oldState.size());
    require(afterRetarget.loaded()&&afterRetarget.bytes==existing.bytes,
        "retargeting trusted alias redirected held canonical store authority");
    require(std::filesystem::is_empty(nextProfile/L"AppData"/L"Local"),"resolved IO followed changed alias");
    resolved.held.reset();
    reopened.held.reset();
    require(MoveFileExW(local.c_str(),moved.c_str(),0)!=FALSE&&
        std::filesystem::is_directory(moved)&&!std::filesystem::exists(local),
        "unheld rename control failed, so the lease test did not isolate sharing protection");
}

void trustedRootRedirectDoesNotTrustItsChildren()
{
    Fixture fixture;
    const auto target=fixture.root/L"local-final";
    const auto other=fixture.root/L"other";
    std::filesystem::create_directories(target/L"Devour"/L"Devour"/L"client");
    std::filesystem::create_directory(other);
    const auto rootLink=fixture.root/L"local-link";
    fixture.junction(rootLink,target);
    const auto resolved=agent::resolveWindowsKnownFolderStorageRoot(rootLink);
    require(resolved.held&&resolved.path==target,"KnownFolder leaf junction was not resolved");
    const auto child=resolved.path/L"Devour"/L"Devour"/L"client"/L"credentials";
    fixture.junction(child,other);
    const auto refused=agent::admitWindowsStateStoragePath(child/L"synthetic.bin");
    require(refused.route==agent::WindowsStateStorageRoute::Refused&&refused.refusalReason!=0U&&
        refused.nativeError!=0U,"child junction lost bounded refusal diagnostics");
    const std::array<std::uint8_t,1> bytes{42};
    require(profile::storage::atomicWriteFile(child/L"synthetic.bin",bytes)!=profile::storage::AtomicWriteError::None&&
        std::filesystem::is_empty(other),"child junction followed during canonical-root write");
    const auto absent=agent::resolveWindowsKnownFolderStorageRoot(fixture.root/L"missing");
    require(!absent.held&&absent.path.empty()&&absent.refusalReason!=0U&&absent.nativeError!=0U,
        "missing trusted root lost refusal diagnostics");
}
}

int main()
{
    SetErrorMode(GetErrorMode()|SEM_FAILCRITICALERRORS|SEM_NOGPFAULTERRORBOX|SEM_NOOPENFILEERRORBOX);
    try {
        trustedRedirectKeepsExistingStore();
        trustedRootRedirectDoesNotTrustItsChildren();
        std::cout<<"Isolated KnownFolder ancestor/leaf redirects preserve existing canonical stores; held-root and child-alias guards PASS\n";
        return 0;
    }catch(const std::exception& error){std::cerr<<error.what()<<'\n';return 1;}
}
