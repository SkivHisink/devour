#include "agent/windows/WindowsUpdateArtifactStage.h"
#include "agent/windows/WindowsPrivateReceipt.h"
#include "client/UpdateStageAdoption.h"
#include "agent/windows/WindowsUpdateAuthorizationFileIo.h"
#include "agent/windows/WindowsUpdateLaunch.h"
#include "agent/windows/WindowsClientUsersPolicy.h"
#include "agent/windows/WindowsProcessIdentity.h"
#include "agent/windows/WindowsClientRuntimeTrust.h"
#include <openssl/evp.h>
#include <algorithm>
#include <array>
#include <string>
#include <map>
#include <nlohmann/json.hpp>
#include <fstream>
#ifdef _WIN32
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <aclapi.h>
#include <sddl.h>
#include <msi.h>
#include <msiquery.h>
#include <bcrypt.h>
#include <setupapi.h>
#include <shlobj.h>
#endif

namespace devour::agent {
bool isSafeWindowsUpdateLocalPath(const std::filesystem::path& path) noexcept {
    try {
        const auto s = path.generic_wstring();
        if (s.size() < 4 || s.size() > 1024 || s[1] != L':' || s[2] != L'/' ||
            !((s[0] >= L'A' && s[0] <= L'Z') || (s[0] >= L'a' && s[0] <= L'z'))) return false;
        for (std::size_t i = 0; i < s.size(); ++i)
            if (s[i] < 32 || s[i] == L'"' || (s[i] == L':' && i != 1)) return false;
        for (const auto& part : path) if (part == "." || part == "..") return false;
        return true;
    } catch (...) { return false; }
}
bool windowsInstallerExecutionIdle() noexcept {
#ifdef _WIN32
    const HANDLE mutex=OpenMutexW(SYNCHRONIZE|MUTEX_MODIFY_STATE,FALSE,L"Global\\_MSIExecute");
    if(mutex){const auto wait=WaitForSingleObject(mutex,0);if(wait==WAIT_OBJECT_0)ReleaseMutex(mutex);CloseHandle(mutex);if(wait!=WAIT_OBJECT_0)return false;}
    else if(GetLastError()!=ERROR_FILE_NOT_FOUND)return false;
    SC_HANDLE manager=OpenSCManagerW(nullptr,nullptr,SC_MANAGER_CONNECT);if(!manager)return false;
    SC_HANDLE service=OpenServiceW(manager,L"msiserver",SERVICE_QUERY_STATUS);if(!service){CloseServiceHandle(manager);return false;}
    SERVICE_STATUS_PROCESS state{};DWORD size{};
    const bool observed=QueryServiceStatusEx(service,SC_STATUS_PROCESS_INFO,reinterpret_cast<LPBYTE>(&state),sizeof(state),&size)!=FALSE;
    CloseServiceHandle(service);CloseServiceHandle(manager);
    return observed && (state.dwCurrentState==SERVICE_STOPPED ||
        (state.dwCurrentState==SERVICE_RUNNING && state.dwControlsAccepted!=SERVICE_ACCEPT_SHUTDOWN));
#else
    return false;
#endif
}
class WindowsUpdateArtifactStage::Impl {
public:
    std::shared_ptr<void> privateParentChain;
    unsigned long exitCode{~0UL};
    bool runningOrUnknown{false},wasResumed{false};
#ifdef _WIN32
    HANDLE source{INVALID_HANDLE_VALUE}, staged{INVALID_HANDLE_VALUE};
    std::filesystem::path destination;
    ~Impl() { if (staged != INVALID_HANDLE_VALUE) CloseHandle(staged); if (source != INVALID_HANDLE_VALUE) CloseHandle(source); }
#endif
};
WindowsUpdateArtifactStage::WindowsUpdateArtifactStage() : impl_(std::make_unique<Impl>()) {}
WindowsUpdateArtifactStage::~WindowsUpdateArtifactStage() = default;
bool WindowsUpdateArtifactStage::installerWasResumed() const noexcept {return impl_->wasResumed;}
bool WindowsUpdateArtifactStage::installerRunningOrUnknown() const noexcept {return impl_->runningOrUnknown;}
unsigned long WindowsUpdateArtifactStage::installerExitCode() const noexcept { return impl_->exitCode; }
#ifdef _WIN32
namespace {
std::string pathAsUtf8(const std::filesystem::path& path) {
    const auto bytes = path.u8string();
    return {reinterpret_cast<const char*>(bytes.data()), bytes.size()};
}
bool safeAncestors(const std::filesystem::path& path) {
    auto current = path.root_path();
    for (const auto& part : path.relative_path()) {
        current /= part;
        const DWORD a = GetFileAttributesW(current.c_str());
        if (a == INVALID_FILE_ATTRIBUTES || (a & FILE_ATTRIBUTE_REPARSE_POINT) != 0) return false;
        if (current != path && (a & FILE_ATTRIBUTE_DIRECTORY) == 0) return false;
    }
    return true;
}
bool protectedHandle(HANDLE handle, bool directory) {
    BY_HANDLE_FILE_INFORMATION info{};
    if (!GetFileInformationByHandle(handle, &info) || (info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) ||
        ((info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0) != directory) return false;
    PSECURITY_DESCRIPTOR descriptor = nullptr;
    if (GetSecurityInfo(handle, SE_FILE_OBJECT, OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
            nullptr, nullptr, nullptr, nullptr, &descriptor) != ERROR_SUCCESS || !descriptor) return false;
    const bool ok = validWindowsUpdateAuthorizationSecurityDescriptor(descriptor);
    LocalFree(descriptor); return ok;
}
std::optional<std::pair<std::uint64_t,std::string>> hashHeld(HANDLE handle) {
    LARGE_INTEGER zero{}, size{};
    if (!GetFileSizeEx(handle, &size) || size.QuadPart <= 0 ||
        static_cast<std::uint64_t>(size.QuadPart) > client::MaxUpdateArtifactBytes ||
        !SetFilePointerEx(handle, zero, nullptr, FILE_BEGIN)) return std::nullopt;
    auto hash = std::unique_ptr<EVP_MD_CTX, decltype(&EVP_MD_CTX_free)>(EVP_MD_CTX_new(), EVP_MD_CTX_free);
    if (!hash || EVP_DigestInit_ex(hash.get(), EVP_sha256(), nullptr) != 1) return std::nullopt;
    std::array<unsigned char,65536> buffer{}; std::uint64_t total = 0;
    for (;;) {
        DWORD read = 0;
        if (!ReadFile(handle, buffer.data(), static_cast<DWORD>(buffer.size()), &read, nullptr)) return std::nullopt;
        if (!read) break;
        total += read;
        if (total > client::MaxUpdateArtifactBytes || EVP_DigestUpdate(hash.get(), buffer.data(), read) != 1) return std::nullopt;
    }
    std::array<unsigned char,32> digest{}; unsigned int length = 0;
    if (total != static_cast<std::uint64_t>(size.QuadPart) || EVP_DigestFinal_ex(hash.get(), digest.data(), &length) != 1 || length != 32) return std::nullopt;
    std::string hex; constexpr char digits[] = "0123456789abcdef";
    for (const auto b : digest) { hex.push_back(digits[b >> 4]); hex.push_back(digits[b & 15]); }
    return std::pair{total,hex};
}
std::optional<std::string> msiProperty(MSIHANDLE database, const wchar_t* name) {
    const std::wstring query = L"SELECT `Value` FROM `Property` WHERE `Property`='" + std::wstring(name) + L"'";
    PMSIHANDLE view, record;
    if (MsiDatabaseOpenViewW(database, query.c_str(), &view) != ERROR_SUCCESS ||
        MsiViewExecute(view, 0) != ERROR_SUCCESS || MsiViewFetch(view, &record) != ERROR_SUCCESS) return std::nullopt;
    wchar_t value[256]{}; DWORD length = 255;
    if (MsiRecordGetStringW(record, 1, value, &length) != ERROR_SUCCESS || length == 0 || length >= 255) return std::nullopt;
    std::string text;
    for (DWORD i=0;i<length;++i) { if (value[i] > 127) return std::nullopt; text.push_back(static_cast<char>(value[i])); }
    return text;
}
std::optional<std::string> canonicalMsiUuid(const std::optional<std::string>& raw) {
    if (!raw || raw->size() != 38 || raw->front() != '{' || raw->back() != '}') return std::nullopt;
    std::string id = raw->substr(1,36);
    for (auto& c : id) if (c >= 'A' && c <= 'F') c = static_cast<char>(c + ('a'-'A'));
    return client::isCanonicalUpdateUuid(id) ? std::optional{id} : std::nullopt;
}
}
#endif
std::optional<client::UpdateStagedArtifact> WindowsUpdateArtifactStage::stage(
    const std::filesystem::path& input, const std::filesystem::path& root, std::string_view operation,
    const client::UpdateArtifactIdentity& expected) {
#ifdef _WIN32
    if (impl_->staged != INVALID_HANDLE_VALUE || !client::isValidUpdateOperationId(operation) ||
        !isSafeWindowsUpdateLocalPath(input) || !isSafeWindowsUpdateLocalPath(root) || !safeAncestors(input) ||
        !safeAncestors(root) || expected.size == 0 || expected.size > client::MaxUpdateArtifactBytes) return std::nullopt;
    impl_->privateParentChain=holdWindowsProtectedPath(root,true);
    if(!impl_->privateParentChain)return std::nullopt;
    HANDLE parent = CreateFileW(root.c_str(), READ_CONTROL, FILE_SHARE_READ, nullptr, OPEN_EXISTING,
        FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
    if (parent == INVALID_HANDLE_VALUE) return std::nullopt;
    const bool protectedRoot = protectedHandle(parent, true); CloseHandle(parent);
    if (!protectedRoot) return std::nullopt;
    impl_->source = CreateFileW(input.c_str(), GENERIC_READ | READ_CONTROL, FILE_SHARE_READ, nullptr, OPEN_EXISTING,
        FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_SEQUENTIAL_SCAN, nullptr);
    BY_HANDLE_FILE_INFORMATION info{};
    if (impl_->source == INVALID_HANDLE_VALUE || !GetFileInformationByHandle(impl_->source, &info) ||
        (info.dwFileAttributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT))) return std::nullopt;
    std::array<unsigned char,16> random{};
    if(BCryptGenRandom(nullptr,random.data(),static_cast<ULONG>(random.size()),BCRYPT_USE_SYSTEM_PREFERRED_RNG)!=0)return std::nullopt;
    std::string leaf(operation);leaf.push_back('-');constexpr char digits[]="0123456789abcdef";
    for(const auto byte:random){leaf.push_back(digits[byte>>4]);leaf.push_back(digits[byte&15]);}
    const auto directory = root / leaf;
    PSECURITY_DESCRIPTOR descriptor = nullptr;
    if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(L"O:BAG:SYD:P(A;;FA;;;SY)(A;;FA;;;BA)",
            SDDL_REVISION_1, &descriptor, nullptr)) return std::nullopt;
    SECURITY_ATTRIBUTES security{sizeof(SECURITY_ATTRIBUTES),descriptor,FALSE};
    const bool created = CreateDirectoryW(directory.c_str(), &security) != FALSE;
    if (!created) { LocalFree(descriptor); return std::nullopt; }
    if(!windowsSystemPrivatePath(directory,true)){LocalFree(descriptor);return std::nullopt;}
    impl_->privateParentChain=holdWindowsProtectedPath(directory,true);
    if(!impl_->privateParentChain){LocalFree(descriptor);return std::nullopt;}
    impl_->destination = directory / L"artifact.msi";
    impl_->staged = CreateFileW(impl_->destination.c_str(), GENERIC_READ | GENERIC_WRITE | READ_CONTROL,
        FILE_SHARE_READ, &security, CREATE_NEW, FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_SEQUENTIAL_SCAN, nullptr);
    LocalFree(descriptor);
    if (impl_->staged == INVALID_HANDLE_VALUE || !protectedHandle(impl_->staged, false)) return std::nullopt;
    std::array<unsigned char,65536> buffer{}; std::uint64_t copied=0;
    for (;;) {
        DWORD read=0,written=0;
        if (!ReadFile(impl_->source, buffer.data(), static_cast<DWORD>(buffer.size()), &read, nullptr)) return std::nullopt;
        if (!read) break;
        copied += read;
        if (copied > expected.size || !WriteFile(impl_->staged,buffer.data(),read,&written,nullptr) || written != read) return std::nullopt;
    }
    if (copied != expected.size || !FlushFileBuffers(impl_->staged)) return std::nullopt;
    // MSI's read-only database opener must be able to share this file with a
    // read-only holder. Remove the writer handle inside the protected private
    // directory, reopen denying write/delete, then hash/validate that holder.
    CloseHandle(impl_->staged);
    impl_->staged = CreateFileW(impl_->destination.c_str(), GENERIC_READ | READ_CONTROL,
        FILE_SHARE_READ, nullptr, OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_SEQUENTIAL_SCAN, nullptr);
    if (impl_->staged == INVALID_HANDLE_VALUE || !protectedHandle(impl_->staged, false)) return std::nullopt;
    const auto digest = hashHeld(impl_->staged);
    if (!digest || digest->first != expected.size || digest->second != expected.sha256) return std::nullopt;
    return client::UpdateStagedArtifact{pathAsUtf8(impl_->destination),digest->first,digest->second};
#else
    (void)input;(void)root;(void)operation;(void)expected;return std::nullopt;
#endif
}
bool WindowsUpdateArtifactStage::rehashMatches(const client::UpdateStagedArtifact& artifact) {
#ifdef _WIN32
    if (impl_->staged == INVALID_HANDLE_VALUE || artifact.protectedPath != pathAsUtf8(impl_->destination) ||
        !protectedHandle(impl_->staged,false)) return false;
    const auto observed = hashHeld(impl_->staged);
    return observed && observed->first == artifact.size && observed->second == artifact.sha256;
#else
    (void)artifact;return false;
#endif
}
std::optional<client::UpdateMsiIdentity> WindowsUpdateArtifactStage::readIdentity(const client::UpdateStagedArtifact& artifact) {
#ifdef _WIN32
    if (!rehashMatches(artifact)) return std::nullopt;
    PMSIHANDLE database, summary;
    // SDK MSIDBOPEN_READONLY is an encoding-neutral (LPCTSTR)0 macro;
    // the explicit wide API receives the same read-only zero mode.
    if (MsiOpenDatabaseW(impl_->destination.c_str(), nullptr, &database) != ERROR_SUCCESS) return std::nullopt;
    const auto product = canonicalMsiUuid(msiProperty(database,L"ProductCode"));
    const auto upgrade = canonicalMsiUuid(msiProperty(database,L"UpgradeCode"));
    const auto version = msiProperty(database,L"ProductVersion");
    if (!product || !upgrade || !version || MsiGetSummaryInformationW(database,nullptr,0,&summary) != ERROR_SUCCESS) return std::nullopt;
    wchar_t platform[128]{}; DWORD length=127; UINT type=0; int integer=0; FILETIME time{};
    if (MsiSummaryInfoGetPropertyW(summary,7,&type,&integer,&time,platform,&length) != ERROR_SUCCESS ||
        type != VT_LPSTR || length < 4 || std::wstring_view(platform,length).substr(0,4) != L"x64;") return std::nullopt;
    return client::UpdateMsiIdentity{*product,*upgrade,*version,"x64"};
#else
    (void)artifact;return std::nullopt;
#endif
}

bool WindowsUpdateArtifactStage::adoptProtectedStage(const client::UpdateStagedArtifact& artifact) {
#ifdef _WIN32
    if(impl_->staged!=INVALID_HANDLE_VALUE || !isSafeWindowsUpdateLocalPath(std::filesystem::u8path(artifact.protectedPath)))return false;
    const auto destination=std::filesystem::u8path(artifact.protectedPath);
    const auto chain=holdWindowsProtectedPath(destination,false);if(!chain)return false;
    // Transfer only a fully validated handle. Every refusal leaves stage()
    // available for exact restaging on this same instance.
    const auto candidate=CreateFileW(destination.c_str(),GENERIC_READ|READ_CONTROL,FILE_SHARE_READ,nullptr,OPEN_EXISTING,FILE_FLAG_OPEN_REPARSE_POINT,nullptr);
    return client::adoptUpdateStageHandle(impl_->staged,impl_->destination,destination,candidate,INVALID_HANDLE_VALUE,
        [&](HANDLE h){
            if(!protectedHandle(h,false))return false;
            const auto observed=hashHeld(h);
            return observed && observed->first==artifact.size && observed->second==artifact.sha256;
        },[](HANDLE h){CloseHandle(h);});
#else
    (void)artifact;return false;
#endif
}
std::optional<client::UpdateInstalledProof> WindowsUpdateArtifactStage::installedProof(
    const client::UpdateStagedArtifact& artifact,const client::UpdatePendingOperation& pending) {
#ifdef _WIN32
    try {
        if(impl_->runningOrUnknown || !windowsInstallerExecutionIdle() ||
            !rehashMatches(artifact) || !readWindowsClientUsersPolicy())return std::nullopt;
        const auto identity=readIdentity(artifact);
        if(!identity || identity->productCode!=pending.manifest.artifact.productCode || identity->upgradeCode!=pending.manifest.artifact.upgradeCode ||
            identity->productVersion!=pending.manifest.version || identity->productVersion!=pending.manifest.artifact.productVersion)return std::nullopt;
        const std::wstring product=L"{"+std::wstring(identity->productCode.begin(),identity->productCode.end())+L"}";
        auto registered=[&](const wchar_t* property)->std::optional<std::wstring>{
            wchar_t value[32768]{};DWORD n=32767;
            if(MsiGetProductInfoExW(product.c_str(),nullptr,MSIINSTALLCONTEXT_MACHINE,property,value,&n)!=ERROR_SUCCESS || !n || n>=32767)return {};
            return std::wstring(value,n);
        };
        const auto version=registered(L"VersionString");
        const auto cache=registered(L"LocalPackage");
        if(!version || std::string(version->begin(),version->end())!=identity->productVersion || !cache ||
            !holdWindowsProtectedPath(*cache,false))return {};
        PMSIHANDLE database,cached;
        if(MsiOpenDatabaseW(impl_->destination.c_str(),nullptr,&database)!=ERROR_SUCCESS ||
            MsiOpenDatabaseW(cache->c_str(),nullptr,&cached)!=ERROR_SUCCESS)return {};
        if(canonicalMsiUuid(msiProperty(cached,L"ProductCode"))!=std::optional{identity->productCode} ||
            canonicalMsiUuid(msiProperty(cached,L"UpgradeCode"))!=std::optional{identity->upgradeCode} ||
            msiProperty(cached,L"ProductVersion")!=std::optional{identity->productVersion})return {};
        PWSTR known{};if(FAILED(SHGetKnownFolderPath(FOLDERID_ProgramFiles, KF_FLAG_DEFAULT_PATH,nullptr,&known)))return {};
        const auto installRoot=std::filesystem::path(known)/L"Devour";CoTaskMemFree(known);
        const auto heldRoot=holdWindowsProtectedPath(installRoot,true);if(!heldRoot)return {};
        std::array<unsigned char,8> proofNonce{};
        if(BCryptGenRandom(nullptr,proofNonce.data(),static_cast<ULONG>(proofNonce.size()),BCRYPT_USE_SYSTEM_PREFERRED_RNG)!=0)return {};
        constexpr char hex[]="0123456789abcdef";std::wstring proofLeaf=L"verified-payload-";
        for(const auto byte:proofNonce){proofLeaf+=static_cast<wchar_t>(hex[byte>>4]);proofLeaf+=static_cast<wchar_t>(hex[byte&15]);}
        const auto extracted=impl_->destination.parent_path()/proofLeaf;
        PSECURITY_DESCRIPTOR sd{};
        if(!ConvertStringSecurityDescriptorToSecurityDescriptorW(L"O:BAG:SYD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)",SDDL_REVISION_1,&sd,nullptr))return {};
        SECURITY_ATTRIBUTES sa{sizeof(sa),sd,FALSE};const bool created=CreateDirectoryW(extracted.c_str(),&sa)!=FALSE;LocalFree(sd);
        if(!created)return {};const auto extractionRoot=holdWindowsProtectedPath(extracted,true);if(!extractionRoot)return {};
        struct File {std::wstring id;std::filesystem::path installed,target;bool extracted=false;};
        struct Extraction {std::map<std::wstring,File> files;bool failed=false;std::uint64_t bytes=0;} extraction;
        auto wideField=[](MSIHANDLE record,UINT field)->std::optional<std::wstring>{wchar_t v[32768]{};DWORD n=32767;
            if(MsiRecordGetStringW(record,field,v,&n)!=ERROR_SUCCESS || !n || n>=32767)return {};return std::wstring(v,n);};
        PMSIHANDLE files,row;
        if(MsiDatabaseOpenViewW(database,L"SELECT `File`.`File`, `Component`.`ComponentId`, `Component`.`KeyPath` FROM `File`, `Component` WHERE `File`.`Component_` = `Component`.`Component`",&files)!=ERROR_SUCCESS || MsiViewExecute(files,0)!=ERROR_SUCCESS)return {};
        for(;;){const auto rc=MsiViewFetch(files,&row);if(rc==ERROR_NO_MORE_ITEMS)break;if(rc!=ERROR_SUCCESS)return {};
            const auto id=wideField(row,1),component=wideField(row,2),key=wideField(row,3);
            if(!id || !component || key!=id || id->size()>128 || id->find_first_not_of(L"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789._-")!=std::wstring::npos || extraction.files.size()>=2048)return {};
            wchar_t path[32768]{};DWORD n=32767;
            if(MsiGetComponentPathExW(product.c_str(),component->c_str(),nullptr,MSIINSTALLCONTEXT_MACHINE,path,&n)!=INSTALLSTATE_LOCAL || !n || n>=32767)return {};
            const std::filesystem::path actual(path);
            const auto relative=actual.lexically_relative(installRoot);
            if(relative.empty() || relative.native().starts_with(L"..") || !holdWindowsProtectedPath(actual,false))return {};
            extraction.files.emplace(*id,File{*id,actual,extracted/(*id+L".payload"),false});
        }
        if(extraction.files.empty())return {};
        auto callback=+[](PVOID context,UINT notification,UINT_PTR p1,UINT_PTR)->UINT {
            auto& e=*static_cast<Extraction*>(context);
            if(notification==SPFILENOTIFY_FILEINCABINET){auto* f=reinterpret_cast<FILE_IN_CABINET_INFO_W*>(p1);
                const auto it=e.files.find(f->NameInCabinet);if(it==e.files.end()){e.failed=true;return FILEOP_ABORT;}
                if(it->second.extracted || f->FileSize>client::MaxUpdateArtifactBytes || (e.bytes+=f->FileSize)>512ULL*1024*1024 || it->second.target.native().size()>=MAX_PATH){e.failed=true;return FILEOP_ABORT;}
                // Setup's existing-file CREATE_ALWAYS preserves this descriptor;
                // the held protected extraction root excludes ordinary users.
                std::shared_ptr<void> parent;const auto leaf=createWindowsPrivateNewFile(it->second.target,parent);
                if(leaf==INVALID_HANDLE_VALUE){e.failed=true;return FILEOP_ABORT;}CloseHandle(leaf);
                wcscpy_s(f->FullTargetName,it->second.target.c_str());it->second.extracted=true;return FILEOP_DOIT;
            }
            if(notification==SPFILENOTIFY_FILEEXTRACTED){if(reinterpret_cast<FILEPATHS_W*>(p1)->Win32Error){e.failed=true;return ERROR_INVALID_DATA;}}
            return NO_ERROR;
        };
        PMSIHANDLE media,mediaRow;
        if(MsiDatabaseOpenViewW(database,L"SELECT `Cabinet` FROM `Media`",&media)!=ERROR_SUCCESS || MsiViewExecute(media,0)!=ERROR_SUCCESS)return {};
        unsigned cabinets=0;
        for(;;){auto rc=MsiViewFetch(media,&mediaRow);if(rc==ERROR_NO_MORE_ITEMS)break;if(rc!=ERROR_SUCCESS || ++cabinets>16)return {};
            const auto name=wideField(mediaRow,1);if(!name || name->size()<2 || name->front()!=L'#')return {};
            const auto stream=name->substr(1);if(stream.find_first_not_of(L"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789._-")!=std::wstring::npos)return {};
            const auto query=L"SELECT `Data` FROM `_Streams` WHERE `Name`='"+stream+L"'";PMSIHANDLE view,data;
            if(MsiDatabaseOpenViewW(database,query.c_str(),&view)!=ERROR_SUCCESS || MsiViewExecute(view,0)!=ERROR_SUCCESS || MsiViewFetch(view,&data)!=ERROR_SUCCESS)return {};
            const auto cab=extracted/(L"cab-"+std::to_wstring(cabinets)+L".cab");
            std::shared_ptr<void> cabParent;const auto cabHandle=createWindowsPrivateNewFile(cab,cabParent);if(cabHandle==INVALID_HANDLE_VALUE)return {};
            const std::shared_ptr<void> output(cabHandle,[](void* h){CloseHandle(h);});std::array<char,65536> buffer{};std::uint64_t total=0;
            for(;;){DWORD n=static_cast<DWORD>(buffer.size());if(MsiRecordReadStream(data,1,buffer.data(),&n)!=ERROR_SUCCESS)return {};if(!n)break;
                DWORD written{};if((total+=n)>client::MaxUpdateArtifactBytes || !WriteFile(cabHandle,buffer.data(),n,&written,nullptr) || written!=n)return {};}
            if(!FlushFileBuffers(cabHandle))return {};const auto heldCab=holdWindowsProtectedPath(cab,false);if(!heldCab || !SetupIterateCabinetW(cab.c_str(),0,callback,&extraction) || extraction.failed)return {};
        }
        std::map<std::filesystem::path,std::string> payload;
        for(const auto& [id,file]:extraction.files){
            if(!file.extracted || !windowsSystemPrivatePath(file.target,false))return {};const auto chain=holdWindowsProtectedPath(file.installed,false);
            HANDLE h=CreateFileW(file.installed.c_str(),GENERIC_READ,FILE_SHARE_READ,nullptr,OPEN_EXISTING,FILE_FLAG_OPEN_REPARSE_POINT,nullptr);
            if(!chain || h==INVALID_HANDLE_VALUE)return {};const auto observed=hashHeld(h);CloseHandle(h);
            const auto expected=fileSha256(file.target);
            if(!observed || !expected || observed->second!=*expected)return {};payload[file.installed]=*expected;
        }
        const auto agentPayload=payload.find(installRoot/L"bin"/L"devour-vpn-agent.exe");
        const auto clientPayload=payload.find(installRoot/L"bin"/L"Devour.exe");
        if(agentPayload==payload.end() || clientPayload==payload.end())return {};
        PWSTR dataRoot{};if(FAILED(SHGetKnownFolderPath(FOLDERID_ProgramData,KF_FLAG_DEFAULT_PATH,nullptr,&dataRoot)))return {};
        const auto servicePath=std::filesystem::path(dataRoot)/L"DevourAgent"/L"DevourVpnAgent.exe";CoTaskMemFree(dataRoot);
        const auto heldAgent=holdWindowsProtectedPath(servicePath,false);if(!heldAgent || fileSha256(servicePath)!=std::optional{agentPayload->second})return {};
        wchar_t clientPin[256]{};DWORD pinSize=sizeof(clientPin);
        if(RegGetValueW(HKEY_LOCAL_MACHINE,L"SOFTWARE\\Devour\\VpnAgent",L"AllowedClientSha256",RRF_RT_REG_SZ|RRF_SUBKEY_WOW6464KEY,nullptr,clientPin,&pinSize)!=ERROR_SUCCESS ||
            std::string(clientPin,clientPin+wcslen(clientPin))!=clientPayload->second)return {};
        const auto callerTrust = readWindowsAgentCallerTrustRegistry(clientPayload->second);
        if (callerTrust.status == WindowsAgentTrustReadStatus::Invalid) return {};
        if (callerTrust.trust) {
            const auto& trust = *callerTrust.trust;
            if (std::filesystem::u8path(trust.guiPath) != clientPayload->first ||
                std::filesystem::u8path(trust.servicePath) != servicePath || trust.serviceSha256 != agentPayload->second) return {};
            const auto daemon = std::filesystem::u8path(trust.daemonPath);
            const auto heldDaemon = holdWindowsProtectedPath(daemon, false);
            if (!heldDaemon || fileSha256(daemon) != std::optional{trust.daemonSha256}) return {};
        }

        auto registryString=[](const std::wstring& name)->std::optional<std::wstring>{
            wchar_t value[32768]{};DWORD bytes=sizeof(value);
            if(RegGetValueW(HKEY_LOCAL_MACHINE,L"SOFTWARE\\Devour\\VpnAgent",name.c_str(),RRF_RT_REG_SZ|RRF_SUBKEY_WOW6464KEY,nullptr,value,&bytes)!=ERROR_SUCCESS || !value[0])return {};
            return std::wstring(value);
        };
        const std::vector<std::pair<std::wstring,std::wstring>> runtimePins{
            {L"WireGuardDllPath",L"WireGuardDllSha256"},{L"AmneziaWireGuardDllPath",L"AmneziaWireGuardDllSha256"},
            {L"AmneziaWireGuardWintunPath",L"AmneziaWireGuardWintunSha256"},{L"Hysteria2ExecutablePath",L"Hysteria2ExecutableSha256"},
            {L"XrayExecutablePath",L"XrayExecutableSha256"},{L"XrayWintunPath",L"XrayWintunSha256"},
            };
        for(const auto& [pathName,pinName]:runtimePins){
            const auto file=registryString(pathName),pin=registryString(pinName);
            if(!file && !pin && pathName!=L"WireGuardDllPath")continue;
            if(!file || !pin)return {};
            const auto chain=holdWindowsProtectedPath(*file,false);const auto hash=fileSha256(*file);
            const std::string expected(pin->begin(),pin->end());
            if(!chain || !hash || *hash!=expected || std::none_of(payload.begin(),payload.end(),[&](const auto& entry){return entry.second==expected;}))return {};
        }

        // OpenVPN is an existing separately installed pinned vendor product:
        // its DLL paths are derived from its executable, not registry fields.
        // The exact public runtime manifest is itself a verified MSI payload.
        if(const auto openVpn=registryString(L"OpenVpnExecutablePath")){
            const auto manifestPath=installRoot/L"bin"/L"engines"/L"openvpn"/L"openvpn.manifest.json";
            if(!payload.contains(manifestPath) || std::filesystem::file_size(manifestPath)>65536)return {};
            std::ifstream input(manifestPath);nlohmann::json manifest;input>>manifest;
            if(!manifest.contains("runtimePayload") || !manifest["runtimePayload"].is_object())return {};
            const std::vector<std::pair<std::wstring,std::string>> dependencies{
                {L"OpenVpnExecutableSha256","openvpn.exe"},{L"OpenVpnLibCryptoSha256","libcrypto-3-x64.dll"},
                {L"OpenVpnLibSslSha256","libssl-3-x64.dll"},{L"OpenVpnPkcs11HelperSha256","libpkcs11-helper-1.dll"},
                {L"OpenVpnVcRuntimeSha256","vcruntime140.dll"}};
            for(const auto& [pinName,name]:dependencies){
                const auto pin=registryString(pinName);if(!pin || !manifest["runtimePayload"].contains(name))return {};
                const auto& item=manifest["runtimePayload"][name];
                if(!item.contains("sha256") || !item["sha256"].is_string())return {};
                const auto expected=item["sha256"].get<std::string>();
                const auto file=std::filesystem::path(*openVpn).parent_path()/name;
                if(std::string(pin->begin(),pin->end())!=expected || !holdWindowsProtectedPath(file,false) || fileSha256(file)!=std::optional{expected})return {};
            }
        }
        SC_HANDLE scm=OpenSCManagerW(nullptr,nullptr,SC_MANAGER_CONNECT);if(!scm)return {};
        SC_HANDLE svc=OpenServiceW(scm,L"DevourVpnAgent",SERVICE_QUERY_CONFIG|SERVICE_QUERY_STATUS);if(!svc){CloseServiceHandle(scm);return {};}
        std::array<unsigned char,8192> config{};DWORD needed{};const bool queried=QueryServiceConfigW(svc,reinterpret_cast<QUERY_SERVICE_CONFIGW*>(config.data()),static_cast<DWORD>(config.size()),&needed)!=FALSE;
        SERVICE_STATUS_PROCESS serviceStatus{};DWORD statusSize{};
        const bool running=QueryServiceStatusEx(svc,SC_STATUS_PROCESS_INFO,reinterpret_cast<LPBYTE>(&serviceStatus),sizeof(serviceStatus),&statusSize)!=FALSE && serviceStatus.dwCurrentState==SERVICE_RUNNING;
        CloseServiceHandle(svc);CloseServiceHandle(scm);if(!queried || !running)return {};
        const auto* info=reinterpret_cast<QUERY_SERVICE_CONFIGW*>(config.data());
        const auto expectedImage=L"\""+servicePath.wstring()+L"\"";
        if(!info->lpBinaryPathName || _wcsicmp(info->lpBinaryPathName,expectedImage.c_str()) || !info->lpServiceStartName || _wcsicmp(info->lpServiceStartName,L"LocalSystem") || info->dwServiceType!=SERVICE_WIN32_OWN_PROCESS || info->dwStartType!=SERVICE_AUTO_START)return {};
        if(!windowsInstallerExecutionIdle())return {};
        return client::UpdateInstalledProof{pending.operationId,identity->productVersion,pending.manifest.canonicalUnsignedSha256,
            true,true,true,true,true,false}; // protected install receipt is checked by the verifier store owner
    }catch(...){return {};}
#else
    (void)artifact;(void)pending;return {};
#endif
}
bool WindowsUpdateArtifactStage::install(const client::UpdateStagedArtifact& artifact, const std::function<bool(std::uint64_t,std::uint64_t)>& authorize) {
#ifdef _WIN32
    if (!rehashMatches(artifact)) return false;
    wchar_t system[32768]{}; const UINT length=GetSystemDirectoryW(system,32768);
    if (!length || length >= 32768) return false;
    const auto executable = std::filesystem::path(system) / L"msiexec.exe";
    const auto arguments = client::fixedMsiexecArgumentForUpdate(pathAsUtf8(impl_->destination));
    if (!arguments) return false;
    const std::wstring command = L"\"" + executable.wstring() + L"\" /i \"" + impl_->destination.wstring() + L"\" /passive /norestart";
    std::vector<wchar_t> mutableCommand(command.begin(),command.end()); mutableCommand.push_back(L'\0');
    STARTUPINFOEXW startup{};startup.StartupInfo.cb=sizeof(startup); PROCESS_INFORMATION process{};
    HANDLE job=CreateJobObjectW(nullptr,nullptr);
    if(!job)return false;
    struct Job {HANDLE h;~Job(){CloseHandle(h);}} heldJob{job};
    JOBOBJECT_EXTENDED_LIMIT_INFORMATION limits{};
    limits.BasicLimitInformation.LimitFlags=JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
    if(!SetInformationJobObject(job,JobObjectExtendedLimitInformation,&limits,sizeof(limits)))return false;
    SIZE_T attributeBytes{};InitializeProcThreadAttributeList(nullptr,1,0,&attributeBytes);
    std::vector<unsigned char> attributeStorage(attributeBytes);
    startup.lpAttributeList=reinterpret_cast<LPPROC_THREAD_ATTRIBUTE_LIST>(attributeStorage.data());
    if(!InitializeProcThreadAttributeList(startup.lpAttributeList,1,0,&attributeBytes))return false;
    struct Attributes{LPPROC_THREAD_ATTRIBUTE_LIST p;~Attributes(){DeleteProcThreadAttributeList(p);}} attributes{startup.lpAttributeList};
    if(!UpdateProcThreadAttribute(startup.lpAttributeList,0,PROC_THREAD_ATTRIBUTE_JOB_LIST,&job,sizeof(job),nullptr,nullptr))return false;
    if (!CreateProcessW(executable.c_str(),mutableCommand.data(),nullptr,nullptr,FALSE,
        CREATE_SUSPENDED|EXTENDED_STARTUPINFO_PRESENT,nullptr,system,&startup.StartupInfo,&process)) return false;
    struct Child {PROCESS_INFORMATION p;~Child(){CloseHandle(p.hThread);CloseHandle(p.hProcess);}} heldChild{process};
    FILETIME creation{},exitTime{},kernel{},user{};
    ULARGE_INTEGER creationId{};
    if(!GetProcessTimes(process.hProcess,&creation,&exitTime,&kernel,&user)){
        TerminateProcess(process.hProcess,ERROR_CANCELLED);WaitForSingleObject(process.hProcess,5000);return false;
    }
    creationId.LowPart=creation.dwLowDateTime;creationId.HighPart=creation.dwHighDateTime;
    if(!authorize || !authorize(process.dwProcessId,creationId.QuadPart)){
        TerminateProcess(process.hProcess,ERROR_CANCELLED);WaitForSingleObject(process.hProcess,5000);return false;
    }
    // Installing is durable before any MSI code executes. After this point a
    // crash is indeterminate until actual installed tuple reconciliation.
    if(ResumeThread(process.hThread)==static_cast<DWORD>(-1)){
        TerminateProcess(process.hProcess,ERROR_CANCELLED);WaitForSingleObject(process.hProcess,5000);return false;
    }
    impl_->wasResumed=true;impl_->runningOrUnknown=true;
    limits.BasicLimitInformation.LimitFlags=0;
    // On a failure keep the job alive through the wait; never claim NotStarted
    // for a resumed child. A crash outcome remains indeterminate.
    (void)SetInformationJobObject(job,JobObjectExtendedLimitInformation,&limits,sizeof(limits));
    const DWORD wait=WaitForSingleObject(process.hProcess,30U*60U*1000U);
    DWORD exit=~0UL;
    const bool finished=wait == WAIT_OBJECT_0 && GetExitCodeProcess(process.hProcess,&exit);
    impl_->runningOrUnknown=!finished; impl_->exitCode=exit;
    return finished && (exit == ERROR_SUCCESS || exit == ERROR_SUCCESS_REBOOT_REQUIRED);
#else
    (void)artifact;(void)authorize;return false;
#endif
}
} // namespace devour::agent
