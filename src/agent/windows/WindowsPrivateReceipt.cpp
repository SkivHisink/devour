#include "agent/windows/WindowsPrivateReceipt.h"
#include "agent/windows/WindowsProcessIdentity.h"
#include "diagnostics/DiagnosticSpan.h"
#ifdef _WIN32
#include "agent/windows/WindowsClientUsersPolicy.h"
#include "agent/windows/WindowsProtectionStateFileIo.h"
#include "agent/windows/WindowsManagedAwgDiagnostics.h"
#include "agent/windows/WindowsUpdateLaunch.h"
#define NOMINMAX
#include <windows.h>
#include <sddl.h>
#include <aclapi.h>
#include <vector>
#include <string>
#include <atomic>
#include <algorithm>
#include <cstring>
#include <utility>
#include <mutex>
#include <objbase.h>
#include <shlobj.h>
#include "agent/windows/WindowsNativeDiagnosticAccumulator.h"

namespace devour::agent {
namespace {
bool privateIoFailure(const std::uint32_t step, const std::uint32_t status = ERROR_SUCCESS) noexcept {
    return windowsManagedAwgDiagnosticFailure(static_cast<WindowsManagedAwgDiagnosticStep>(step), status);
}
}
bool retryWindowsStateFileOperation(const std::function<std::uint32_t()>& operation,
    const std::function<void(std::uint32_t)>& wait) noexcept {
    try {
        for(unsigned attempt=0U;attempt!=4U;++attempt){
            const auto error=operation();
            if(error==ERROR_SUCCESS)return true;
            if(attempt==3U||(error!=ERROR_SHARING_VIOLATION&&error!=ERROR_LOCK_VIOLATION&&error!=ERROR_BUSY)){
                SetLastError(error);return false;
            }
            const auto delay=25U<<attempt;
            diagnostics::DiagnosticSpan waitSpan(diagnostics::SpanPhase::ProtectedRetryWait);
            if(wait)wait(delay);else Sleep(delay);
        }
    }catch(...){SetLastError(ERROR_GEN_FAILURE);}
    return false;
}
void* openWindowsStateFileForRead(const std::filesystem::path& path,bool writableDescriptor) noexcept {
    HANDLE handle=INVALID_HANDLE_VALUE;
    (void)retryWindowsStateFileOperation([&]()->std::uint32_t{
        handle=CreateFileW(path.c_str(),GENERIC_READ|READ_CONTROL|(writableDescriptor?WRITE_DAC:0U),
            FILE_SHARE_READ|FILE_SHARE_DELETE,nullptr,OPEN_EXISTING,
            FILE_FLAG_OPEN_REPARSE_POINT|FILE_FLAG_SEQUENTIAL_SCAN,nullptr);
        return handle==INVALID_HANDLE_VALUE?GetLastError():ERROR_SUCCESS;
    });
    return handle;
}
bool isWindowsPrivateWriterTemporary(std::wstring_view name,std::wstring_view leaf) noexcept {
    if(leaf.empty()||name.size()<=leaf.size()||name.substr(0U,leaf.size())!=leaf)return false;
    const auto suffix=name.substr(leaf.size());
    if(suffix.size()==43U&&suffix.substr(0U,2U)==L".{"&&suffix.substr(38U)==L"}.tmp"){
        for(std::size_t i=2U;i!=38U;++i){
            const auto c=suffix[i];
            if(i==10U||i==15U||i==20U||i==25U){if(c!=L'-')return false;}
            else if(!((c>=L'0'&&c<=L'9')||(c>=L'a'&&c<=L'f')||(c>=L'A'&&c<=L'F')))return false;
        }
        return true;
    }
    if(!suffix.starts_with(L".tmp."))return false;
    const auto body=suffix.substr(5U);const auto dot=body.find(L'.');
    if(dot==std::wstring_view::npos)return false;
    const auto decimal=[](std::wstring_view text){return !text.empty()&&std::ranges::all_of(text,
        [](wchar_t c){return c>=L'0'&&c<=L'9';});};
    return decimal(body.substr(0U,dot))&&decimal(body.substr(dot+1U));
}
namespace {
bool privateWriterTemporary(const std::filesystem::path& path,std::wstring_view leaf,bool remove) noexcept {
    try {
        if(!isWindowsPrivateWriterTemporary(path.filename().wstring(),leaf)){SetLastError(ERROR_INVALID_NAME);return false;}
        const auto admission=admitWindowsStateStoragePath(path);
        const bool machine=admission.route!=WindowsStateStorageRoute::CurrentUser;
        const auto parent=machine?holdWindowsProtectedPath(path.parent_path(),true):admission.held;
        if(!parent){SetLastError(ERROR_ACCESS_DENIED);return false;}
        HANDLE handle=INVALID_HANDLE_VALUE;
        const auto opened=retryWindowsStateFileOperation([&]()->std::uint32_t{
            handle=CreateFileW(path.c_str(),READ_CONTROL|FILE_READ_ATTRIBUTES|(remove?DELETE:0U),
                FILE_SHARE_READ|FILE_SHARE_WRITE|FILE_SHARE_DELETE,nullptr,OPEN_EXISTING,
                FILE_FLAG_OPEN_REPARSE_POINT,nullptr);
            return handle==INVALID_HANDLE_VALUE?GetLastError():ERROR_SUCCESS;
        });
        if(!opened){const DWORD status=GetLastError();return privateIoFailure(5270U,status);}
        struct Close{HANDLE h;~Close(){CloseHandle(h);}} close{handle};
        BY_HANDLE_FILE_INFORMATION info{};
        if(!(machine?validWindowsPrivateHandle(handle,false,true):windowsCurrentUserStateHandleOwned(handle,false))){
            SetLastError(ERROR_ACCESS_DENIED);return false;
        }
        if(!GetFileInformationByHandle(handle,&info)){const DWORD status=GetLastError();return privateIoFailure(5271U,status);}
        if(info.nNumberOfLinks!=1U){SetLastError(ERROR_INVALID_DATA);return false;}
        if(!remove){SetLastError(ERROR_SUCCESS);return true;}
        FILE_DISPOSITION_INFO disposition{TRUE};
        const bool removed=retryWindowsStateFileOperation([&]()->std::uint32_t{
            return SetFileInformationByHandle(handle,FileDispositionInfo,&disposition,sizeof(disposition))?
                ERROR_SUCCESS:GetLastError();
        });
        if(!removed){const DWORD status=GetLastError();return privateIoFailure(5272U,status);}return true;
    }catch(...){return false;}
}
}
bool windowsPrivateWriterTemporaryIsSafe(const std::filesystem::path& path,std::wstring_view leaf) noexcept {
    return privateWriterTemporary(path,leaf,false);
}
bool removeWindowsPrivateWriterTemporary(const std::filesystem::path& path,std::wstring_view leaf) noexcept {
    return privateWriterTemporary(path,leaf,true);
}
namespace {
struct WindowsStorageLease {
    std::vector<HANDLE> handles;
    std::vector<std::shared_ptr<void>> parents;
    ~WindowsStorageLease(){for(auto h:handles)CloseHandle(h);}
};
WindowsStateStorageAdmission storageRefusal(std::uint32_t reason,DWORD error) noexcept {
    SetLastError(error);return {.refusalReason=reason,.nativeError=error};
}
std::filesystem::path knownStorageFolder(REFKNOWNFOLDERID id,DWORD& error) {
    PWSTR raw{};std::filesystem::path result;
    const auto status=SHGetKnownFolderPath(id,KF_FLAG_DONT_VERIFY,nullptr,&raw);
    if(SUCCEEDED(status)&&raw)result=raw;
    CoTaskMemFree(raw);
    error=result.empty()?(FAILED(status)?static_cast<DWORD>(status):ERROR_PATH_NOT_FOUND):ERROR_SUCCESS;
    return result;
}
// Parse the Win32 roots we can prove. UNC traversal starts at the SHARE, not
// std::filesystem::root_path() (which is only the server). Device namespaces,
// short aliases and dot components never receive authority from this parser.
std::size_t storageRootLength(const std::filesystem::path& path) {
    if(path.empty()||path.lexically_normal()!=path)return 0U;
    const auto& s=path.native();
    if(s.size()>=3U&&((s[0]>=L'A'&&s[0]<=L'Z')||(s[0]>=L'a'&&s[0]<=L'z'))&&s[1]==L':'&&s[2]==L'\\')
        return s.find(L':',2U)==std::wstring::npos?3U:0U;
    if(s.size()>=11U&&_wcsnicmp(s.c_str(),L"\\\\?\\Volume{",11U)==0){
        if(s.size()<49U||s[47]!=L'}'||s[48]!=L'\\'||s.find(L':')!=std::wstring::npos)return 0U;
        for(std::size_t i=11U;i<47U;++i){const auto c=s[i];
            if(i==19U||i==24U||i==29U||i==34U){if(c!=L'-')return 0U;}
            else if(!((c>=L'0'&&c<=L'9')||(c>=L'a'&&c<=L'f')||(c>=L'A'&&c<=L'F')))return 0U;
        }
        return 49U;
    }
    if(!s.starts_with(L"\\\\")||s.starts_with(L"\\\\?\\")||s.starts_with(L"\\\\.\\")||s.find(L':')!=std::wstring::npos)return 0U;
    const auto server=s.find(L'\\',2U);
    if(server==std::wstring::npos||server==2U)return 0U;
    const auto share=s.find(L'\\',server+1U);
    if(server+1U==s.size()||share==server+1U)return 0U;
    return share==std::wstring::npos?s.size():share+1U;
}
bool storagePathEqual(const std::filesystem::path& a,const std::filesystem::path& b) {
    auto left=std::wstring_view(a.native());auto right=std::wstring_view(b.native());
    // SMB providers differ on whether a share-root final name ends in '\\'.
    // It still names the same held directory, rather than a different alias.
    if(left.size()>3U&&left.back()==L'\\')left.remove_suffix(1U);
    if(right.size()>3U&&right.back()==L'\\')right.remove_suffix(1U);
    return left.size()==right.size()&&_wcsnicmp(left.data(),right.data(),left.size())==0;
}
bool storagePathWithin(const std::filesystem::path& child,const std::filesystem::path& root) {
    const auto& c=child.native();const auto& r=root.native();
    return !r.empty()&&c.size()>=r.size()&&_wcsnicmp(c.c_str(),r.c_str(),r.size())==0&&
        (c.size()==r.size()||r.back()==L'\\'||c[r.size()]==L'\\');
}
std::filesystem::path finalStoragePath(HANDLE handle) {
    wchar_t final[32768]{};
    auto n=GetFinalPathNameByHandleW(handle,final,32768,FILE_NAME_NORMALIZED|VOLUME_NAME_DOS);
    if(!n&&GetLastError()==ERROR_PATH_NOT_FOUND)
        n=GetFinalPathNameByHandleW(handle,final,32768,FILE_NAME_NORMALIZED|VOLUME_NAME_GUID);
    if(!n||n>=32768){if(n>=32768)SetLastError(ERROR_FILENAME_EXCED_RANGE);return {};}
    std::wstring s(final,n);
    if(s.starts_with(L"\\\\?\\UNC\\"))s=L"\\\\"+s.substr(8U);
    else if(s.size()>=7U&&s.starts_with(L"\\\\?\\")&&s[5]==L':')s.erase(0U,4U);
    std::filesystem::path result(s);
    if(!storageRootLength(result)){SetLastError(ERROR_INVALID_NAME);return {};}
    return result;
}
WindowsStateStorageAdmission admitCanonicalUserStoragePath(const std::filesystem::path& p,
    const std::filesystem::path& anchor,WindowsStateStorageUse use,std::shared_ptr<void> anchorLease={}) {
    const auto rootLength=storageRootLength(p);
    if(!rootLength)return storageRefusal(1U,ERROR_INVALID_NAME);
    auto lease=std::make_shared<WindowsStorageLease>();
    if(anchorLease)lease->parents.push_back(std::move(anchorLease));
    const auto& text=p.native();
    std::vector<std::filesystem::path> parts{std::filesystem::path(text.substr(0U,rootLength))};
    for(auto at=rootLength;at<text.size();){
        const auto end=text.find(L'\\',at);
        parts.emplace_back(text.substr(0U,end));
        if(end==std::wstring::npos)break;at=end+1U;
    }
    bool observedRoot=false;
    for(const auto& part:parts){
        const auto attrs=GetFileAttributesW(part.c_str());
        if(attrs==INVALID_FILE_ATTRIBUTES){const auto error=GetLastError();
            if(observedRoot&&(error==ERROR_FILE_NOT_FOUND||error==ERROR_PATH_NOT_FOUND))break;
            return storageRefusal(4U,error);}
        if(attrs&FILE_ATTRIBUTE_REPARSE_POINT)return storageRefusal(5U,ERROR_REPARSE_TAG_INVALID);
        const bool directory=(attrs&FILE_ATTRIBUTE_DIRECTORY)!=0;
        if(!storagePathEqual(part,p)&&!directory)return storageRefusal(6U,ERROR_DIRECTORY);
        // Metadata-only opens do not participate in the Windows sharing
        // algorithm. FILE_TRAVERSE has the FILE_EXECUTE bit, which participates
        // as read access in sharing checks, without requiring directory listing.
        HANDLE h=CreateFileW(part.c_str(),READ_CONTROL|FILE_READ_ATTRIBUTES|(directory?FILE_TRAVERSE:0U),
            FILE_SHARE_READ|FILE_SHARE_WRITE|(directory?0U:FILE_SHARE_DELETE),nullptr,OPEN_EXISTING,
            FILE_FLAG_OPEN_REPARSE_POINT|(directory?FILE_FLAG_BACKUP_SEMANTICS:0U),nullptr);
        if(h==INVALID_HANDLE_VALUE)return storageRefusal(7U,GetLastError());
        lease->handles.push_back(h);
        FILE_ATTRIBUTE_TAG_INFO tag{};
        if(!GetFileInformationByHandleEx(h,FileAttributeTagInfo,&tag,sizeof(tag)))return storageRefusal(8U,GetLastError());
        if(tag.FileAttributes&FILE_ATTRIBUTE_REPARSE_POINT)return storageRefusal(8U,ERROR_REPARSE_TAG_INVALID);
        const auto final=finalStoragePath(h);
        if(final.empty())return storageRefusal(8U,GetLastError());
        if(!storagePathEqual(final,part))return storageRefusal(8U,ERROR_INVALID_NAME);
        if(storagePathWithin(part,anchor)){
            if(!windowsCurrentUserStateHandleOwned(h,directory))return storageRefusal(9U,ERROR_ACCESS_DENIED);
            if(storagePathEqual(part,anchor))observedRoot=true;
        }
        // MoveFileEx replaces a directory entry. Release only the validated old
        // file; every canonical parent and the resolved KnownFolder stay pinned.
        if(!directory&&use==WindowsStateStorageUse::AtomicReplace){
            CloseHandle(h);lease->handles.pop_back();
        }
    }
    if(!observedRoot)return storageRefusal(10U,ERROR_PATH_NOT_FOUND);
    return {WindowsStateStorageRoute::CurrentUser,lease};
}
}
WindowsKnownFolderStorageRoot resolveWindowsKnownFolderStorageRoot(const std::filesystem::path& trusted) noexcept {
    try {
        const auto refused=[](std::uint32_t reason,DWORD error){
            SetLastError(error);return WindowsKnownFolderStorageRoot{.refusalReason=reason,.nativeError=error};};
        const auto sid=currentProcessUserSid();
        if(!sid||*sid==L"S-1-5-18")return refused(12U,ERROR_ACCESS_DENIED);
        if(!storageRootLength(trusted))return refused(12U,ERROR_INVALID_NAME);
        auto lease=std::make_shared<WindowsStorageLease>();
        // This ONE open follows the OS-supplied boundary. Application children
        // are never passed here. The target is then reopened via its canonical
        // no-reparse chain and compared to this held identity before use.
        const auto h=CreateFileW(trusted.c_str(),READ_CONTROL|FILE_READ_ATTRIBUTES|FILE_TRAVERSE,
            FILE_SHARE_READ|FILE_SHARE_WRITE,nullptr,OPEN_EXISTING,FILE_FLAG_BACKUP_SEMANTICS,nullptr);
        if(h==INVALID_HANDLE_VALUE)return refused(13U,GetLastError());
        lease->handles.push_back(h);
        if(!windowsCurrentUserStateHandleOwned(h,true))return refused(14U,ERROR_ACCESS_DENIED);
        const auto canonical=finalStoragePath(h);
        if(canonical.empty())return refused(15U,GetLastError());
        const auto held=admitCanonicalUserStoragePath(canonical,canonical,WindowsStateStorageUse::Read);
        if(held.route!=WindowsStateStorageRoute::CurrentUser)return refused(held.refusalReason,held.nativeError);
        lease->parents.push_back(held.held);
        const auto& canonicalLease=*std::static_pointer_cast<WindowsStorageLease>(held.held);
        BY_HANDLE_FILE_INFORMATION original{},reopened{};
        if(canonicalLease.handles.empty())return refused(16U,ERROR_INVALID_HANDLE);
        if(!GetFileInformationByHandle(h,&original)||
            !GetFileInformationByHandle(canonicalLease.handles.back(),&reopened))return refused(16U,GetLastError());
        if(original.dwVolumeSerialNumber!=reopened.dwVolumeSerialNumber||original.nFileIndexHigh!=reopened.nFileIndexHigh||
            original.nFileIndexLow!=reopened.nFileIndexLow)return refused(16U,ERROR_INVALID_DATA);
        return {canonical,lease};
    }catch(...){SetLastError(ERROR_GEN_FAILURE);return {.refusalReason=11U,.nativeError=ERROR_GEN_FAILURE};}
}
WindowsKnownFolderStorageRoot resolveWindowsLocalAppDataStorageRoot() noexcept {
    try {
        // Every store in this process uses one successful KnownFolder identity.
        // Retargeting the original alias cannot silently switch an account
        // index and its credentials to different physical roots mid-session.
        static std::mutex guard;
        static WindowsKnownFolderStorageRoot stable;
        const std::lock_guard lock(guard);
        if(stable.held)return stable;
        DWORD error{};const auto local=knownStorageFolder(FOLDERID_LocalAppData,error);
        if(local.empty()){SetLastError(error);return {.refusalReason=2U,.nativeError=error};}
        auto result=resolveWindowsKnownFolderStorageRoot(local);
        if(result.held)stable=result;
        return result;
    }catch(...){SetLastError(ERROR_GEN_FAILURE);return {.refusalReason=11U,.nativeError=ERROR_GEN_FAILURE};}
}
WindowsStateStorageAdmission admitWindowsStateStoragePath(const std::filesystem::path& p,WindowsStateStorageUse use) noexcept {
    try {
        const auto sid=currentProcessUserSid();
        if(!sid||*sid==L"S-1-5-18")return {.route=WindowsStateStorageRoute::Machine};
        if(!storageRootLength(p))return storageRefusal(1U,ERROR_INVALID_NAME);
        DWORD error{};const auto programData=knownStorageFolder(FOLDERID_ProgramData,error);
        if(programData.empty())return storageRefusal(2U,error);
        // Machine namespaces are checked before current-user authority, even if
        // their directory is corrupt/user-owned. A canonical alias is machine
        // too; resolving a KnownFolder must never adopt machine state as user IO.
        const auto machine=[&](const std::filesystem::path& root){return
            storagePathWithin(p,root/L"DevourAgent")||storagePathWithin(p,root/L"Devour");};
        if(machine(programData))return {.route=WindowsStateStorageRoute::Machine};
        const auto machineHandle=CreateFileW(programData.c_str(),FILE_READ_ATTRIBUTES,
            FILE_SHARE_READ|FILE_SHARE_WRITE|FILE_SHARE_DELETE,nullptr,OPEN_EXISTING,FILE_FLAG_BACKUP_SEMANTICS,nullptr);
        if(machineHandle!=INVALID_HANDLE_VALUE){
            const auto canonical=finalStoragePath(machineHandle);CloseHandle(machineHandle);
            if(!canonical.empty()&&machine(canonical))return {.route=WindowsStateStorageRoute::Machine};
        }
        const auto local=resolveWindowsLocalAppDataStorageRoot();
        if(local.held&&storagePathWithin(p,local.path))
            return admitCanonicalUserStoragePath(p,local.path,use,local.held);
        wchar_t temporary[32768]{};const auto n=GetTempPathW(32768,temporary);
        auto temp=n&&n<32768?std::filesystem::path(temporary).lexically_normal():std::filesystem::path{};
        if(!temp.empty()&&temp!=temp.root_path()&&temp.filename().empty())temp=temp.parent_path();
        const auto resolvedTemp=resolveWindowsKnownFolderStorageRoot(temp);
        if(resolvedTemp.held&&storagePathWithin(p,resolvedTemp.path))
            return admitCanonicalUserStoragePath(p,resolvedTemp.path,use,resolvedTemp.held);
        if(!local.held)return storageRefusal(local.refusalReason,local.nativeError);
        return storageRefusal(3U,ERROR_ACCESS_DENIED);
    }catch(...){return storageRefusal(11U,ERROR_GEN_FAILURE);}
}
std::shared_ptr<void> holdWindowsCurrentUserStoragePath(const std::filesystem::path& p) noexcept {
    auto proof=admitWindowsStateStoragePath(p);
    return proof.route==WindowsStateStorageRoute::CurrentUser?proof.held:std::shared_ptr<void>{};
}
bool windowsMachinePrivateStateRequired(const std::filesystem::path& p) noexcept {
    return admitWindowsStateStoragePath(p).route!=WindowsStateStorageRoute::CurrentUser;
}
bool windowsCurrentUserStateHandleOwned(void* value,bool directory) noexcept {
    try {
        const auto sid=currentProcessUserSid();if(!sid||*sid==L"S-1-5-18")return false;
        HANDLE h=static_cast<HANDLE>(value);FILE_ATTRIBUTE_TAG_INFO tag{};
        if(!GetFileInformationByHandleEx(h,FileAttributeTagInfo,&tag,sizeof(tag))||
           (tag.FileAttributes&FILE_ATTRIBUTE_REPARSE_POINT)||((tag.FileAttributes&FILE_ATTRIBUTE_DIRECTORY)!=0)!=directory)return false;
        PSECURITY_DESCRIPTOR sd{};PSID owner{};
        if(GetSecurityInfo(h,SE_FILE_OBJECT,OWNER_SECURITY_INFORMATION,&owner,nullptr,nullptr,nullptr,&sd)!=ERROR_SUCCESS)return false;
        LPWSTR text{};const bool converted=owner&&ConvertSidToStringSidW(owner,&text);
        const bool owned=converted&&(*sid==text||std::wstring_view(text)==L"S-1-5-32-544");
        if(text)LocalFree(text);LocalFree(sd);return owned;
    }catch(...){return false;}
}
bool prepareWindowsPrivateObject(IWindowsPrivateCreationIo& io) noexcept {
    try {return (io.holdPrivateParent()||privateIoFailure(5250U))&&
        (io.createProtectedOrOpen()||privateIoFailure(5251U))&&
        (io.observePrivateOrExactInherited()||privateIoFailure(5252U))&&
        (io.validateExistingContent()||privateIoFailure(5253U))&&
        (io.sealExactInherited()||privateIoFailure(5254U))&&
        (io.verifyProtected()||privateIoFailure(5255U));}catch(...){return privateIoFailure(5256U);}
}
WindowsPrivateReceiptWriteError writeWindowsPrivateReceipt(IWindowsPrivateReceiptIo& io,std::span<const std::uint8_t> b,std::size_t maximumBytes) noexcept {
    try {
        if(maximumBytes>16U*1024U*1024U||b.empty()||b.size()>maximumBytes||!io.holdPrivateParent()){(void)privateIoFailure(5240U);return WindowsPrivateReceiptWriteError::Parent;}
        if(!io.createProtectedTemporary()){(void)privateIoFailure(5241U);return WindowsPrivateReceiptWriteError::Create;}
        if(!io.write(b)){(void)privateIoFailure(5242U);return WindowsPrivateReceiptWriteError::Write;}
        if(!io.flush()){(void)privateIoFailure(5243U);return WindowsPrivateReceiptWriteError::Flush;}
        if(!io.replace()){(void)privateIoFailure(5244U);return WindowsPrivateReceiptWriteError::Replace;}
        if(!io.verifyProtected(b)){(void)privateIoFailure(5245U);return WindowsPrivateReceiptWriteError::Readback;}
        return WindowsPrivateReceiptWriteError::None;
    }catch(...){(void)privateIoFailure(5246U);return WindowsPrivateReceiptWriteError::Readback;}
}
bool validWindowsInheritedPrivateDescriptor(const void* raw,bool directory) noexcept {
    try {
        auto sd=const_cast<void*>(raw);SECURITY_DESCRIPTOR_CONTROL control{};DWORD revision{},size{};
        if(!sd||!IsValidSecurityDescriptor(sd)||!GetSecurityDescriptorControl(sd,&control,&revision)||(control&SE_DACL_PROTECTED))return false;
        PACL acl{};BOOL present{},def{};
        if(!GetSecurityDescriptorDacl(sd,&present,&acl,&def)||!present||!acl||acl->AceCount!=2)return false;
        for(DWORD i=0;i<2;i++){void* ace{};if(!GetAce(acl,i,&ace))return false;const auto* h=static_cast<ACE_HEADER*>(ace);
            const auto flags=directory ? INHERITED_ACE|OBJECT_INHERIT_ACE|CONTAINER_INHERIT_ACE : INHERITED_ACE;
            if(h->AceType!=ACCESS_ALLOWED_ACE_TYPE||h->AceFlags!=flags)return false;}
        std::vector<std::uint8_t> copy;
        if(control&SE_SELF_RELATIVE){size=GetSecurityDescriptorLength(sd);if(!size||size>65536)return false;copy.resize(size);std::memcpy(copy.data(),sd,size);}
        else{MakeSelfRelativeSD(sd,nullptr,&size);if(!size||size>65536)return false;copy.resize(size);if(!MakeSelfRelativeSD(sd,copy.data(),&size))return false;}
        if(!SetSecurityDescriptorControl(copy.data(),SE_DACL_PROTECTED,SE_DACL_PROTECTED))return false;
        return validWindowsProtectionStateSecurityDescriptor(copy.data());
    }catch(...){return false;}
}
bool validWindowsInheritedPrivateReceiptDescriptor(const void* raw) noexcept {
    return validWindowsInheritedPrivateDescriptor(raw,false);
}
bool validWindowsPrivateHandle(void* h,bool directory,bool inherited) noexcept {
    FILE_ATTRIBUTE_TAG_INFO tag{};PSECURITY_DESCRIPTOR sd{};
    if(!h||h==INVALID_HANDLE_VALUE)return false;
    if(!GetFileInformationByHandleEx(h,FileAttributeTagInfo,&tag,sizeof(tag))) {
        const DWORD status=GetLastError();return privateIoFailure(5200U,status);
    }
    if((tag.FileAttributes&FILE_ATTRIBUTE_REPARSE_POINT)||(((tag.FileAttributes&FILE_ATTRIBUTE_DIRECTORY)!=0)!=directory))return false;
    const DWORD status=GetSecurityInfo(h,SE_FILE_OBJECT,OWNER_SECURITY_INFORMATION|DACL_SECURITY_INFORMATION,nullptr,nullptr,nullptr,nullptr,&sd);
    if(status!=ERROR_SUCCESS)return privateIoFailure(5201U,status);
    const bool safe=validWindowsProtectionStateSecurityDescriptor(sd)||
        (inherited&&validWindowsInheritedPrivateDescriptor(sd,directory));LocalFree(sd);return safe;
}
bool recoverWindowsInheritedPrivateHandle(void* h,bool directory,bool validatedContent) noexcept {
    if(!validatedContent||!validWindowsPrivateHandle(h,directory,true))return false;
    if(validWindowsPrivateHandle(h,directory))return true;
    PSECURITY_DESCRIPTOR sd{};PACL acl{};BOOL present{},def{};
    const DWORD securityStatus=GetSecurityInfo(h,SE_FILE_OBJECT,OWNER_SECURITY_INFORMATION|DACL_SECURITY_INFORMATION,nullptr,nullptr,nullptr,nullptr,&sd);
    if(securityStatus!=ERROR_SUCCESS)return privateIoFailure(5202U,securityStatus);
    // Preserve the exact owner and content; no take-ownership or arbitrary ACL
    // reset. Only the separately proved .48 inherited SY/BA descriptor is sealed.
    const bool exact=validWindowsInheritedPrivateDescriptor(sd,directory)&&GetSecurityDescriptorDacl(sd,&present,&acl,&def)&&present;
    if(exact)for(DWORD i=0;i<acl->AceCount;++i){void* ace{};GetAce(acl,i,&ace);static_cast<ACE_HEADER*>(ace)->AceFlags&=~INHERITED_ACE;}
    const DWORD sealStatus=exact?SetSecurityInfo(h,SE_FILE_OBJECT,DACL_SECURITY_INFORMATION|PROTECTED_DACL_SECURITY_INFORMATION,nullptr,nullptr,acl,nullptr):ERROR_SUCCESS;
    if(sealStatus!=ERROR_SUCCESS)(void)privateIoFailure(5203U,sealStatus);
    const bool ok=exact&&sealStatus==ERROR_SUCCESS;
    LocalFree(sd);return ok&&validWindowsPrivateHandle(h,directory);
}
bool windowsSystemPrivateOrInheritedPath(const std::filesystem::path& p,bool directory) noexcept {
    try {
        const auto parent=holdWindowsProtectedPath(p.parent_path(),true);if(!parent)return false;
        HANDLE h=CreateFileW(p.c_str(),READ_CONTROL|FILE_READ_ATTRIBUTES,FILE_SHARE_READ|FILE_SHARE_WRITE|FILE_SHARE_DELETE,nullptr,OPEN_EXISTING,FILE_FLAG_OPEN_REPARSE_POINT|(directory?FILE_FLAG_BACKUP_SEMANTICS:0U),nullptr);
        if(h==INVALID_HANDLE_VALUE){const DWORD status=GetLastError();return privateIoFailure(5204U,status);}const bool safe=validWindowsPrivateHandle(h,directory,true);CloseHandle(h);return safe;
    }catch(...){return false;}
}
bool windowsPrivateMissingPathIsSafe(const std::filesystem::path& p) noexcept {
    try {
        if(!p.is_absolute())return false;
        auto current=p;
        for(;;){
            const auto attributes=GetFileAttributesW(current.c_str());
            if(attributes!=INVALID_FILE_ATTRIBUTES){
                return current!=p&&(attributes&FILE_ATTRIBUTE_DIRECTORY)!=0U&&
                    (attributes&FILE_ATTRIBUTE_REPARSE_POINT)==0U&&windowsSystemPrivateOrInheritedPath(current,true);
            }
            const auto error=GetLastError();
            if(error!=ERROR_FILE_NOT_FOUND&&error!=ERROR_PATH_NOT_FOUND)return false;
            const auto parent=current.parent_path();if(parent.empty()||parent==current)return false;current=parent;
        }
    }catch(...){return false;}
}
namespace {
class NativeCreation final:public IWindowsPrivateCreationIo {
    std::filesystem::path path_;bool directory_;
public:
    std::shared_ptr<void> parent;HANDLE handle{INVALID_HANDLE_VALUE};
    NativeCreation(std::filesystem::path p,bool d):path_(std::move(p)),directory_(d){}
    ~NativeCreation(){if(handle!=INVALID_HANDLE_VALUE)CloseHandle(handle);}
    bool holdPrivateParent()override {
        if(!windowsSystemPrivatePath(path_.parent_path(),true))return false;
        parent=holdWindowsProtectedPath(path_.parent_path(),true);return bool(parent);
    }
    bool createProtectedOrOpen()override {
        PSECURITY_DESCRIPTOR sd{};
        const auto text=directory_?L"O:BAG:SYD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)":L"O:BAG:SYD:P(A;;FA;;;SY)(A;;FA;;;BA)";
        if(!ConvertStringSecurityDescriptorToSecurityDescriptorW(text,1,&sd,nullptr)){const DWORD status=GetLastError();return privateIoFailure(5210U,status);}
        SECURITY_ATTRIBUTES sa{sizeof(sa),sd,FALSE};bool ok=true;
        if(directory_){ok=CreateDirectoryW(path_.c_str(),&sa)!=FALSE;if(!ok){const DWORD status=GetLastError();ok=status==ERROR_ALREADY_EXISTS;if(!ok)(void)privateIoFailure(5211U,status);}
            if(ok)(void)retryWindowsStateFileOperation([&]()->std::uint32_t{
                handle=CreateFileW(path_.c_str(),READ_CONTROL|WRITE_DAC|FILE_READ_ATTRIBUTES,FILE_SHARE_READ|FILE_SHARE_WRITE,nullptr,OPEN_EXISTING,FILE_FLAG_BACKUP_SEMANTICS|FILE_FLAG_OPEN_REPARSE_POINT,nullptr);
                return handle==INVALID_HANDLE_VALUE?GetLastError():ERROR_SUCCESS;
            });
        }else (void)retryWindowsStateFileOperation([&]()->std::uint32_t{
            handle=CreateFileW(path_.c_str(),GENERIC_READ|GENERIC_WRITE|READ_CONTROL|WRITE_DAC,FILE_SHARE_READ|FILE_SHARE_WRITE,&sa,OPEN_ALWAYS,FILE_ATTRIBUTE_HIDDEN|FILE_FLAG_OPEN_REPARSE_POINT,nullptr);
            return handle==INVALID_HANDLE_VALUE?GetLastError():ERROR_SUCCESS;
        });
        const DWORD openStatus=handle==INVALID_HANDLE_VALUE?GetLastError():ERROR_SUCCESS;
        if(ok&&handle==INVALID_HANDLE_VALUE)(void)privateIoFailure(5212U,openStatus);
        LocalFree(sd);return ok&&handle!=INVALID_HANDLE_VALUE;
    }
    bool observePrivateOrExactInherited()override {return validWindowsPrivateHandle(handle,directory_,true);}
    bool validateExistingContent()override {LARGE_INTEGER size{};if(directory_)return true;
        if(!GetFileSizeEx(handle,&size)){const DWORD status=GetLastError();return privateIoFailure(5213U,status);}return size.QuadPart==0;}
    bool sealExactInherited()override {return recoverWindowsInheritedPrivateHandle(handle,directory_,true);}
    bool verifyProtected()override {return validWindowsPrivateHandle(handle,directory_);}
};
}
bool ensureWindowsPrivateStateDirectory(const std::filesystem::path& p) noexcept {
    try {NativeCreation io(p,true);return prepareWindowsPrivateObject(io);}catch(...){return false;}
}
void* openWindowsPrivateLock(const std::filesystem::path& p,std::shared_ptr<void>& parent) noexcept {
    try {NativeCreation io(p,false);if(!prepareWindowsPrivateObject(io))return INVALID_HANDLE_VALUE;
        parent=std::move(io.parent);return std::exchange(io.handle,INVALID_HANDLE_VALUE);
    }catch(...){return INVALID_HANDLE_VALUE;}
}
void* createWindowsPrivateNewFile(const std::filesystem::path& p,std::shared_ptr<void>& parent) noexcept {
    try {
        if(!windowsSystemPrivatePath(p.parent_path(),true))return INVALID_HANDLE_VALUE;
        parent=holdWindowsProtectedPath(p.parent_path(),true);if(!parent)return INVALID_HANDLE_VALUE;
        PSECURITY_DESCRIPTOR sd{};if(!ConvertStringSecurityDescriptorToSecurityDescriptorW(L"O:BAG:SYD:P(A;;FA;;;SY)(A;;FA;;;BA)",1,&sd,nullptr))return INVALID_HANDLE_VALUE;
        SECURITY_ATTRIBUTES sa{sizeof(sa),sd,FALSE};
        HANDLE h=CreateFileW(p.c_str(),GENERIC_READ|GENERIC_WRITE|READ_CONTROL,FILE_SHARE_READ|FILE_SHARE_DELETE,&sa,CREATE_NEW,FILE_FLAG_OPEN_REPARSE_POINT,nullptr);LocalFree(sd);
        if(!validWindowsPrivateHandle(h,false)){if(h!=INVALID_HANDLE_VALUE)CloseHandle(h);return INVALID_HANDLE_VALUE;}return h;
    }catch(...){return INVALID_HANDLE_VALUE;}
}
WindowsPrivateReceiptObservation inspectWindowsPrivateReceipt(const std::filesystem::path& p,std::string_view expected) noexcept {
    using O=WindowsPrivateReceiptObservation;
    // Operation 3 is a standalone inspection; an enclosing write-readback
    // joins this work into its operation 1 (small) or 2 (large) accumulator.
    detail::WindowsNativeDiagnosticScope timing(detail::protectedReadbackDiagnostics,
        diagnostics::SpanPhase::ProtectedReadbackDetails, 3U);
    try {
        if(expected.empty()||expected.size()>4096||!detail::measureWindowsNativeDiagnostic(
                detail::protectedReadbackDiagnostics, diagnostics::SpanPhase::ProtectedReadbackPredicate,
                [&]{return windowsSystemPrivatePath(p.parent_path(),true);}))return O::Invalid;
        const auto parent=detail::measureWindowsNativeDiagnostic(detail::protectedReadbackDiagnostics,
            diagnostics::SpanPhase::ProtectedReadbackLease,[&]{return holdWindowsProtectedPath(p.parent_path(),true);});
        if(!parent)return O::Invalid;
        HANDLE h=detail::measureWindowsNativeDiagnostic(detail::protectedReadbackDiagnostics,
            diagnostics::SpanPhase::ProtectedReadbackOpen,[&]{return openWindowsStateFileForRead(p);});
        if(h==INVALID_HANDLE_VALUE){const DWORD status=GetLastError();if(status!=ERROR_FILE_NOT_FOUND)(void)privateIoFailure(5260U,status);return status==ERROR_FILE_NOT_FOUND?O::Missing:O::Invalid;}
        struct Close{HANDLE h;~Close(){CloseHandle(h);}} close{h};
        FILE_ATTRIBUTE_TAG_INFO tag{};LARGE_INTEGER size{};
        if(!detail::measureWindowsNativeDiagnostic(detail::protectedReadbackDiagnostics,
                diagnostics::SpanPhase::ProtectedReadbackMetadata,
                [&]{return GetFileInformationByHandleEx(h,FileAttributeTagInfo,&tag,sizeof(tag));})){const DWORD status=GetLastError();(void)privateIoFailure(5261U,status);return O::Invalid;}
        if(tag.FileAttributes&(FILE_ATTRIBUTE_DIRECTORY|FILE_ATTRIBUTE_REPARSE_POINT))return O::Invalid;
        if(!detail::measureWindowsNativeDiagnostic(detail::protectedReadbackDiagnostics,
                diagnostics::SpanPhase::ProtectedReadbackMetadata,
                [&]{return GetFileSizeEx(h,&size);})){const DWORD status=GetLastError();(void)privateIoFailure(5262U,status);return O::Invalid;}
        if(size.QuadPart!=static_cast<LONGLONG>(expected.size()))return O::Invalid;
        PSECURITY_DESCRIPTOR raw{};const DWORD securityStatus=detail::measureWindowsNativeDiagnostic(
            detail::protectedReadbackDiagnostics, diagnostics::SpanPhase::ProtectedReadbackSecurity,
            [&]{return GetSecurityInfo(h,SE_FILE_OBJECT,OWNER_SECURITY_INFORMATION|DACL_SECURITY_INFORMATION,nullptr,nullptr,nullptr,nullptr,&raw);});
        if(securityStatus!=ERROR_SUCCESS){(void)privateIoFailure(5263U,securityStatus);return O::Invalid;}
        const bool protectedLeaf=detail::measureWindowsNativeDiagnostic(detail::protectedReadbackDiagnostics,
            diagnostics::SpanPhase::ProtectedReadbackAcl,[&]{return validWindowsProtectionStateSecurityDescriptor(raw);});
        const bool inherited=detail::measureWindowsNativeDiagnostic(detail::protectedReadbackDiagnostics,
            diagnostics::SpanPhase::ProtectedReadbackAcl,[&]{return validWindowsInheritedPrivateReceiptDescriptor(raw);});
        LocalFree(raw);
        if(!protectedLeaf&&!inherited)return O::Invalid;
        std::string bytes(expected.size(),'\0');DWORD n{};
        if(!detail::measureWindowsNativeDiagnostic(detail::protectedReadbackDiagnostics,
                diagnostics::SpanPhase::ProtectedReadbackRead,
                [&]{return ReadFile(h,bytes.data(),static_cast<DWORD>(bytes.size()),&n,nullptr);})){const DWORD status=GetLastError();(void)privateIoFailure(5264U,status);return O::Invalid;}
        if(detail::measureWindowsNativeDiagnostic(detail::protectedReadbackDiagnostics,
                diagnostics::SpanPhase::ProtectedReadbackCompare,
                [&]{return n!=bytes.size()||bytes!=expected;}))return O::Invalid;
        return protectedLeaf?O::Protected:O::InheritedNeedsSeal;
    }catch(...){return O::Invalid;}
}
namespace {
class Native final:public IWindowsPrivateReceiptIo {
    std::filesystem::path path_,temporary_;std::shared_ptr<void> parent_;HANDLE handle_{INVALID_HANDLE_VALUE};
public:
    explicit Native(std::filesystem::path p):path_(std::move(p)){}
    ~Native(){if(handle_!=INVALID_HANDLE_VALUE)CloseHandle(handle_);if(!temporary_.empty())DeleteFileW(temporary_.c_str());}
    bool holdPrivateParent()override {
        if(!windowsSystemPrivatePath(path_.parent_path(),true))return false;
        parent_=holdWindowsProtectedPath(path_.parent_path(),true);if(!parent_)return false;
        HANDLE h=openWindowsStateFileForRead(path_);
        if(h==INVALID_HANDLE_VALUE){const DWORD status=GetLastError();return status==ERROR_FILE_NOT_FOUND||privateIoFailure(5220U,status);}
        FILE_ATTRIBUTE_TAG_INFO tag{};PSECURITY_DESCRIPTOR sd{};
        const BOOL tagRead=GetFileInformationByHandleEx(h,FileAttributeTagInfo,&tag,sizeof(tag));
        if(!tagRead){const DWORD status=GetLastError();(void)privateIoFailure(5221U,status);}
        const bool regular=tagRead&&!(tag.FileAttributes&(FILE_ATTRIBUTE_REPARSE_POINT|FILE_ATTRIBUTE_DIRECTORY));
        const DWORD securityStatus=regular?GetSecurityInfo(h,SE_FILE_OBJECT,OWNER_SECURITY_INFORMATION|DACL_SECURITY_INFORMATION,nullptr,nullptr,nullptr,nullptr,&sd):ERROR_SUCCESS;
        if(securityStatus!=ERROR_SUCCESS)(void)privateIoFailure(5222U,securityStatus);
        const bool metadata=regular&&securityStatus==ERROR_SUCCESS;
        const bool safe=metadata&&(validWindowsProtectionStateSecurityDescriptor(sd)||validWindowsInheritedPrivateReceiptDescriptor(sd));
        if(sd)LocalFree(sd);CloseHandle(h);return safe;
    }
    bool createProtectedTemporary()override {
        GUID nonce{};wchar_t suffix[39]{};const HRESULT guidStatus=CoCreateGuid(&nonce);
        if(FAILED(guidStatus))return privateIoFailure(5223U,static_cast<std::uint32_t>(guidStatus));
        if(StringFromGUID2(nonce,suffix,39)!=39)return privateIoFailure(5224U);
        temporary_=path_;temporary_+=std::wstring(L".")+suffix+L".tmp";
        PSECURITY_DESCRIPTOR raw{};if(!ConvertStringSecurityDescriptorToSecurityDescriptorW(L"O:BAG:SYD:P(A;;FA;;;SY)(A;;FA;;;BA)",SDDL_REVISION_1,&raw,nullptr)){const DWORD status=GetLastError();return privateIoFailure(5225U,status);}
        SECURITY_ATTRIBUTES sa{sizeof(sa),raw,FALSE};
        (void)retryWindowsStateFileOperation([&]()->std::uint32_t{
            handle_=CreateFileW(temporary_.c_str(),GENERIC_WRITE|READ_CONTROL,FILE_SHARE_READ|FILE_SHARE_DELETE,&sa,CREATE_NEW,FILE_FLAG_OPEN_REPARSE_POINT,nullptr);
            return handle_==INVALID_HANDLE_VALUE?GetLastError():ERROR_SUCCESS;
        });const DWORD openStatus=handle_==INVALID_HANDLE_VALUE?GetLastError():ERROR_SUCCESS;LocalFree(raw);
        if(handle_==INVALID_HANDLE_VALUE){(void)privateIoFailure(5226U,openStatus);temporary_.clear();return false;}
        PSECURITY_DESCRIPTOR held{};const DWORD securityStatus=GetSecurityInfo(handle_,SE_FILE_OBJECT,OWNER_SECURITY_INFORMATION|DACL_SECURITY_INFORMATION,nullptr,nullptr,nullptr,nullptr,&held);
        if(securityStatus!=ERROR_SUCCESS)return privateIoFailure(5227U,securityStatus);
        const bool valid=validWindowsProtectionStateSecurityDescriptor(held);LocalFree(held);return valid;
    }
    bool write(std::span<const std::uint8_t> b)override {diagnostics::DiagnosticSpan span(diagnostics::SpanPhase::ProtectedWrite);DWORD n{};if(!WriteFile(handle_,b.data(),static_cast<DWORD>(b.size()),&n,nullptr)){const DWORD status=GetLastError();return privateIoFailure(5228U,status);}return n==b.size()||privateIoFailure(5229U);}
    bool flush()override{diagnostics::DiagnosticSpan span(diagnostics::SpanPhase::ProtectedFlush);const bool ok=retryWindowsStateFileOperation([&]()->std::uint32_t{
        return FlushFileBuffers(handle_)?ERROR_SUCCESS:GetLastError();});if(!ok){const DWORD status=GetLastError();return privateIoFailure(5230U,status);}return true;}
    bool replace()override {
        diagnostics::DiagnosticSpan span(diagnostics::SpanPhase::ProtectedReplace);
        if(!retryWindowsStateFileOperation([&]()->std::uint32_t{
            return MoveFileExW(temporary_.c_str(),path_.c_str(),MOVEFILE_REPLACE_EXISTING|MOVEFILE_WRITE_THROUGH)?ERROR_SUCCESS:GetLastError();
        })){const DWORD status=GetLastError();return privateIoFailure(5231U,status);}
        temporary_.clear();CloseHandle(handle_);handle_=INVALID_HANDLE_VALUE;return true;
    }
    bool verifyProtected(std::span<const std::uint8_t> b)override {
        diagnostics::DiagnosticSpan span(diagnostics::SpanPhase::ProtectedReadback);
        detail::WindowsNativeDiagnosticScope timing(detail::protectedReadbackDiagnostics,
            diagnostics::SpanPhase::ProtectedReadbackDetails, b.size()>4096?2U:1U);
        if(b.size()>4096){
            if(!detail::measureWindowsNativeDiagnostic(detail::protectedReadbackDiagnostics,
                    diagnostics::SpanPhase::ProtectedReadbackPredicate,
                    [&]{return windowsSystemPrivatePath(path_,false);}))return false;
            const auto held=detail::measureWindowsNativeDiagnostic(detail::protectedReadbackDiagnostics,
                diagnostics::SpanPhase::ProtectedReadbackLease,[&]{return holdWindowsProtectedPath(path_,false);});
            if(!held)return false;
            HANDLE h=detail::measureWindowsNativeDiagnostic(detail::protectedReadbackDiagnostics,
                diagnostics::SpanPhase::ProtectedReadbackOpen,[&]{return openWindowsStateFileForRead(path_);});
            if(h==INVALID_HANDLE_VALUE){const DWORD status=GetLastError();return privateIoFailure(5232U,status);}
            LARGE_INTEGER size{};std::vector<std::uint8_t> actual(b.size());DWORD n{};
            const BOOL sizeRead=detail::measureWindowsNativeDiagnostic(detail::protectedReadbackDiagnostics,
                diagnostics::SpanPhase::ProtectedReadbackMetadata,[&]{return GetFileSizeEx(h,&size);});
            if(!sizeRead){const DWORD status=GetLastError();(void)privateIoFailure(5233U,status);}
            const bool correctSize=sizeRead&&size.QuadPart==static_cast<LONGLONG>(b.size());
            const BOOL bytesRead=correctSize?detail::measureWindowsNativeDiagnostic(
                detail::protectedReadbackDiagnostics, diagnostics::SpanPhase::ProtectedReadbackRead,
                [&]{return ReadFile(h,actual.data(),static_cast<DWORD>(actual.size()),&n,nullptr);}):TRUE;
            if(!bytesRead){const DWORD status=GetLastError();(void)privateIoFailure(5234U,status);}
            const bool same=detail::measureWindowsNativeDiagnostic(detail::protectedReadbackDiagnostics,
                diagnostics::SpanPhase::ProtectedReadbackCompare,
                [&]{return correctSize&&bytesRead&&n==b.size()&&std::equal(b.begin(),b.end(),actual.begin());});
            CloseHandle(h);return same;
        }
        return inspectWindowsPrivateReceipt(path_,std::string_view(reinterpret_cast<const char*>(b.data()),b.size()))==WindowsPrivateReceiptObservation::Protected;
    }
};
}
bool writeWindowsPrivateReceipt(const std::filesystem::path& p,std::string_view b) noexcept {
    try {Native io(p);return writeWindowsPrivateReceipt(io,std::span<const std::uint8_t>(reinterpret_cast<const std::uint8_t*>(b.data()),b.size()))==WindowsPrivateReceiptWriteError::None;}catch(...){return false;}
}
bool ensureWindowsPrivateReceipt(const std::filesystem::path& p,std::string_view expected) noexcept {
    const auto observation=inspectWindowsPrivateReceipt(p,expected);
    if(observation==WindowsPrivateReceiptObservation::Protected)return true;
    if(observation!=WindowsPrivateReceiptObservation::InheritedNeedsSeal)return false;
    // Only an exact public receipt under the protected namespace is resealed.
    // An unsafe/foreign parent, extra ACE, wrong schema/content never migrates.
    return writeWindowsPrivateReceipt(p,expected);
}
bool writeWindowsSystemPrivateBlobAtomic(const std::filesystem::path& p,std::span<const std::uint8_t> b) noexcept {
    try {Native io(p);return writeWindowsPrivateReceipt(io,b,16U*1024U*1024U)==WindowsPrivateReceiptWriteError::None;}catch(...){return false;}
}
}
#endif
