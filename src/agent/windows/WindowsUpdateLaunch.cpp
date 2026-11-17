#include "agent/windows/WindowsUpdateLaunch.h"
#include <cstring>
#include "agent/windows/WindowsUpdateAuthorizationFileIo.h"
#include "client/UpdateProductionTrustConfiguration.h"
#include "client/UpdateAuthorizationRecordCodec.h"
#include <openssl/evp.h>
#include <array>
#include <filesystem>
#include <string>
#include <vector>
#ifdef _WIN32
#define NOMINMAX
#include <windows.h>
#include <shellapi.h>
#include <aclapi.h>
#include <sddl.h>
#include <shlobj.h>
#include "agent/windows/WindowsNativeDiagnosticAccumulator.h"
#include "../../../packaging/windows/WindowsInstallerAcl.h"
#include "../../../packaging/windows/WindowsMinimumBuild.h"
#endif
#ifndef DEVOUR_UPDATE_VERIFIER_SHA256
#define DEVOUR_UPDATE_VERIFIER_SHA256 ""
#endif
namespace devour::agent {
#ifdef _WIN32
bool validWindowsImmutableVolumeRootObservation(const WindowsVolumeRootObservation& o) noexcept {
    return o.canonicalDriveRoot && o.finalPathMatches && o.fixedDrive && o.ntfs && !o.reparse &&
        (o.fileIdLow & 0x0000ffffffffffffULL)==5U && o.fileIdHigh==0U;
}
bool windowsImmutableVolumeRoot(const std::filesystem::path& path, void* handle) noexcept {
    try {
        if(path!=path.root_path() || path.native().size()!=3U || path.native()[1]!=L':' || path.native()[2]!=L'\\')return false;
        FILE_ID_INFO id{};FILE_ATTRIBUTE_TAG_INFO tag{};DWORD serial{},maximum{},flags{};wchar_t fs[32]{},final[32768]{};
        if(!detail::measureWindowsNativeDiagnostic(detail::protectedReadbackDiagnostics,
                diagnostics::SpanPhase::ProtectedPathMetadata,
                [&]{return GetFileInformationByHandleEx(handle,FileIdInfo,&id,sizeof(id));}) ||
           !detail::measureWindowsNativeDiagnostic(detail::protectedReadbackDiagnostics,
                diagnostics::SpanPhase::ProtectedPathMetadata,
                [&]{return GetFileInformationByHandleEx(handle,FileAttributeTagInfo,&tag,sizeof(tag));}) || !(tag.FileAttributes&FILE_ATTRIBUTE_DIRECTORY) ||
           !detail::measureWindowsNativeDiagnostic(detail::protectedReadbackDiagnostics,
                diagnostics::SpanPhase::ProtectedPathVolumeInformation,
                [&]{return GetVolumeInformationByHandleW(handle,nullptr,0,&serial,&maximum,&flags,fs,32);}))return false;
        const auto n=detail::measureWindowsNativeDiagnostic(detail::protectedReadbackDiagnostics,
            diagnostics::SpanPhase::ProtectedPathCanonical,[&]{return GetFinalPathNameByHandleW(handle,final,32768,0);});
        std::uint64_t low{},high{};std::memcpy(&low,id.FileId.Identifier,8);std::memcpy(&high,id.FileId.Identifier+8,8);
        return validWindowsImmutableVolumeRootObservation({true,n>0 && n<32768 && _wcsicmp(final,(L"\\\\?\\"+path.wstring()).c_str())==0,
            detail::measureWindowsNativeDiagnostic(detail::protectedReadbackDiagnostics,
                diagnostics::SpanPhase::ProtectedPathDriveType,[&]{return GetDriveTypeW(path.c_str());})==DRIVE_FIXED,
            _wcsicmp(fs,L"NTFS")==0,(tag.FileAttributes&FILE_ATTRIBUTE_REPARSE_POINT)!=0,low,high});
    }catch(...){return false;}
}
bool validWindowsFixedUpdateExecutableSecurityDescriptor(const void* raw, bool directory, const void* trustedInstaller, bool strictDirectory, bool immutableVolumeRoot) noexcept {
    try {
        namespace acl = devour::installer::acl;
        // Keep source compatibility with older callers. TrustedInstaller is
        // always the fixed service SID; a supplied arbitrary SID is no proof.
        (void)trustedInstaller;
        const auto scope = !directory || strictDirectory ? acl::Scope::Own
            : immutableVolumeRoot ? acl::Scope::VolumeRoot : acl::Scope::Ancestor;
        return acl::inspectSecurityDescriptor(raw, scope).allowed;
    } catch (...) { return false; }
}
bool validWindowsProtectedPathObservation(std::uint32_t attributes,bool directory,bool finalMatches,
    const void* descriptor,const void* installer,bool strict,bool immutableVolumeRoot) noexcept {
    return !(attributes&FILE_ATTRIBUTE_REPARSE_POINT) && (((attributes&FILE_ATTRIBUTE_DIRECTORY)!=0)==directory) &&
        finalMatches && validWindowsFixedUpdateExecutableSecurityDescriptor(descriptor,directory,installer,strict,immutableVolumeRoot);
}
bool windowsFixedAgentProgramDataAncestor(const std::filesystem::path& requested,
    const std::filesystem::path& ancestor,const std::filesystem::path& programData) noexcept {
    try {
        const auto canonical=[](const auto& p){return p.is_absolute() && p.lexically_normal()==p &&
            !p.native().starts_with(L"\\\\") && p.native().find(L':',2)==std::wstring::npos;};
        if(!canonical(requested)||!canonical(ancestor)||!canonical(programData)||
            programData==programData.root_path()||_wcsicmp(ancestor.c_str(),programData.c_str())!=0)return false;
        auto child=requested.begin();
        for(auto parent=programData.begin();parent!=programData.end();++parent,++child)
            if(child==requested.end()||_wcsicmp(child->c_str(),parent->c_str())!=0)return false;
        return child!=requested.end()&&_wcsicmp(child->c_str(),L"DevourAgent")==0;
    }catch(...){return false;}
}
std::shared_ptr<void> holdWindowsProtectedPath(const std::filesystem::path& path, bool directory, std::wstring* refusalDetail) noexcept {
    try {
        if(refusalDetail)refusalDetail->clear();
        if (!path.is_absolute() || path.lexically_normal() != path || path.native().starts_with(L"\\\\") ||
            path.native().find(L':', 2) != std::wstring::npos) return {};
        struct Held { std::vector<HANDLE> paths; ~Held(){for(auto h:paths)CloseHandle(h);} };
        auto held=std::make_shared<Held>();
        PWSTR knownProgramData{};std::filesystem::path programData;
        if(SUCCEEDED(detail::measureWindowsNativeDiagnostic(detail::protectedReadbackDiagnostics,
                diagnostics::SpanPhase::ProtectedPathKnownFolder,
                [&]{return SHGetKnownFolderPath(FOLDERID_ProgramData,KF_FLAG_DONT_VERIFY,nullptr,&knownProgramData);}))&&knownProgramData)
            programData=knownProgramData;
        if(knownProgramData)CoTaskMemFree(knownProgramData);
        auto cursor=path.root_path();
        std::vector<std::filesystem::path> parts{cursor};
        for(const auto& part:path.relative_path()){cursor/=part;parts.push_back(cursor);}
        bool product=false;
        for(const auto& part:parts){
            const auto name=part.filename().wstring();
            if(_wcsicmp(name.c_str(),L"Devour")==0 || _wcsicmp(name.c_str(),L"Devour")==0 || _wcsicmp(name.c_str(),L"DevourAgent")==0)product=true;
            const bool isDirectory=part!=path || directory;
            const HANDLE h=detail::measureWindowsNativeDiagnostic(detail::protectedReadbackDiagnostics,
                diagnostics::SpanPhase::ProtectedPathOpen,[&]{return CreateFileW(part.c_str(), READ_CONTROL|FILE_READ_ATTRIBUTES,
                    FILE_SHARE_READ|FILE_SHARE_WRITE,nullptr,OPEN_EXISTING,
                    FILE_FLAG_OPEN_REPARSE_POINT|(isDirectory?FILE_FLAG_BACKUP_SEMANTICS:0U),nullptr);});
            if(h==INVALID_HANDLE_VALUE)return {};
            held->paths.push_back(h);
            FILE_ATTRIBUTE_TAG_INFO tag{};
            if(!detail::measureWindowsNativeDiagnostic(detail::protectedReadbackDiagnostics,
                    diagnostics::SpanPhase::ProtectedPathMetadata,
                    [&]{return GetFileInformationByHandleEx(h,FileAttributeTagInfo,&tag,sizeof(tag));}) ||
                (tag.FileAttributes&FILE_ATTRIBUTE_REPARSE_POINT) ||
                (((tag.FileAttributes&FILE_ATTRIBUTE_DIRECTORY)!=0)!=isDirectory))return {};
            std::array<wchar_t,32768> final{};
            const auto n=detail::measureWindowsNativeDiagnostic(detail::protectedReadbackDiagnostics,
                diagnostics::SpanPhase::ProtectedPathCanonical,
                [&]{return GetFinalPathNameByHandleW(h,final.data(),static_cast<DWORD>(final.size()),0);});
            const auto expected=L"\\\\?\\"+part.wstring();
            if(!n || n>=final.size() || _wcsicmp(final.data(),expected.c_str())!=0)return {};
            PSECURITY_DESCRIPTOR raw{};
            const auto status=detail::measureWindowsNativeDiagnostic(detail::protectedReadbackDiagnostics,
                diagnostics::SpanPhase::ProtectedPathSecurity,
                [&]{return GetSecurityInfo(h,SE_FILE_OBJECT,OWNER_SECURITY_INFORMATION|DACL_SECURITY_INFORMATION,
                    nullptr,nullptr,nullptr,nullptr,&raw);});
            const bool sharedProgramData=windowsFixedAgentProgramDataAncestor(path,part,programData);
            namespace acl=devour::installer::acl;
            const bool strict=product || part==path || (part==path.parent_path()&&!sharedProgramData);
            const auto scope=!isDirectory || strict ? acl::Scope::Own
                : windowsImmutableVolumeRoot(part,h) ? acl::Scope::VolumeRoot : acl::Scope::Ancestor;
            const auto inspection=status==ERROR_SUCCESS ? detail::measureWindowsNativeDiagnostic(
                    detail::protectedReadbackDiagnostics, diagnostics::SpanPhase::ProtectedPathAcl,
                    [&]{return acl::inspectSecurityDescriptor(raw,scope);})
                : acl::Result{false,L"<unavailable>",0U,L"UnreadableSecurityDescriptor"};
            if(raw)LocalFree(raw);
            if(!inspection.allowed){if(refusalDetail)*refusalDetail=acl::diagnostic(part.wstring(),inspection);return {};}
        }
        return held;
    }catch(...){return {};}
}

#endif
WindowsUpdateLaunchResult launchFixedWindowsUpdateVerifier(std::string_view operation) noexcept {
    using R = WindowsUpdateLaunchResult;
    constexpr std::string_view expected = DEVOUR_UPDATE_VERIFIER_SHA256;
    if (!client::productionUpdateReleaseKeysConfigured() || expected.size() != 64) return R::Unsupported;
    if (!client::isValidUpdateOperationId(operation)) return R::Failed;
#ifdef _WIN32
    try {
        if(!devour::installer::windowsBuildSupported(devour::installer::currentWindowsBuild()))return R::Unsupported;
        wchar_t module[32768]{};
        const auto length = GetModuleFileNameW(nullptr, module, 32768);
        if (!length || length >= 32768) return R::Failed;
        const auto directory = std::filesystem::path(module).parent_path();
        const auto path = directory / L"devour-update-verifier.exe";
        // Deny user-writable or reparse ancestors and keep the exact verifier
        // handle open without share-write/delete until the elevated child ends.
        const auto ancestors=holdWindowsProtectedPath(path,false);
        if(!ancestors)return R::Failed;
        HANDLE verifier = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING,
            FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_SEQUENTIAL_SCAN, nullptr);
        if (verifier == INVALID_HANDLE_VALUE) return R::Failed;
        struct Held { HANDLE h; ~Held() { CloseHandle(h); } } held{verifier};
        LARGE_INTEGER size{};
        if (!GetFileSizeEx(verifier, &size) || size.QuadPart < 1 || size.QuadPart > 128LL * 1024 * 1024) return R::Failed;
        EVP_MD_CTX* context = EVP_MD_CTX_new();
        if (!context) return R::Failed;
        struct Digest { EVP_MD_CTX* c; ~Digest() { EVP_MD_CTX_free(c); } } digest{context};
        if (EVP_DigestInit_ex(context, EVP_sha256(), nullptr) != 1) return R::Failed;
        std::array<unsigned char, 65536> buffer{};
        for (;;) { DWORD read = 0; if (!ReadFile(verifier, buffer.data(), static_cast<DWORD>(buffer.size()), &read, nullptr)) return R::Failed;
            if (!read) break; if (EVP_DigestUpdate(context, buffer.data(), read) != 1) return R::Failed; }
        std::array<unsigned char, 32> hash{}; unsigned bytes = 0;
        if (EVP_DigestFinal_ex(context, hash.data(), &bytes) != 1 || bytes != hash.size()) return R::Failed;
        constexpr char digits[] = "0123456789abcdef"; std::string actual;
        for (const auto byte : hash) { actual += digits[byte >> 4]; actual += digits[byte & 15]; }
        if (actual != expected) return R::Failed;
        std::wstring arguments = L"--operation-id "; for (const char c : operation) arguments.push_back(c);
        SHELLEXECUTEINFOW request{sizeof(request)};
        request.fMask = SEE_MASK_NOCLOSEPROCESS | SEE_MASK_NOASYNC;
        request.lpVerb = L"runas"; request.lpFile = path.c_str(); request.lpParameters = arguments.c_str();
        request.lpDirectory = directory.c_str(); request.nShow = SW_HIDE;
        if (!ShellExecuteExW(&request)) return GetLastError() == ERROR_CANCELLED ? R::UacCancelled : R::Failed;
        if (!request.hProcess) return R::Failed;
        Held child{request.hProcess};
        if (WaitForSingleObject(child.h, 35UL * 60 * 1000) != WAIT_OBJECT_0) return R::Failed;
        DWORD result = ~0UL; if (!GetExitCodeProcess(child.h, &result)) return R::Failed;
        return result == 0 ? R::Completed : result == 11 ? R::RebootRequired : R::Failed;
    } catch (...) { return R::Failed; }
#else
    return R::Unsupported;
#endif
}
}
