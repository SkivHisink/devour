#include "client_runtime/windows/WindowsDpapiRuntimeStateStore.h"
#ifdef _WIN32
#include "agent/windows/WindowsPrivateReceipt.h"
#include "profile/StorageSupport.h"
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <Windows.h>
#include <dpapi.h>
#include <algorithm>
#include <limits>
#include <string_view>
#include <utility>
namespace devour::client_runtime {
namespace {
constexpr std::size_t MaximumClearBytes=256U*1024U;
constexpr std::size_t MaximumProtectedBytes=MaximumClearBytes+64U*1024U;
constexpr char Entropy[]="Devour.ClientRuntimeState.v1";
std::mutex processStorageMutex;
class RuntimeWriterLock final {
public:
    explicit RuntimeWriterLock(const std::filesystem::path& root) {
        handle_=CreateFileW((root/".runtime-state.lock").c_str(),GENERIC_READ|GENERIC_WRITE,
            FILE_SHARE_READ|FILE_SHARE_WRITE,nullptr,OPEN_ALWAYS,
            FILE_ATTRIBUTE_HIDDEN|FILE_FLAG_OPEN_REPARSE_POINT,nullptr);
        const DWORD creation=GetLastError();
        if(handle_==INVALID_HANDLE_VALUE) return;
        newlyCreated_=creation==ERROR_SUCCESS;
        FILE_ATTRIBUTE_TAG_INFO attributes{};
        if(GetFileType(handle_)!=FILE_TYPE_DISK ||
            !GetFileInformationByHandleEx(handle_,FileAttributeTagInfo,&attributes,sizeof(attributes)) ||
            (attributes.FileAttributes&(FILE_ATTRIBUTE_REPARSE_POINT|FILE_ATTRIBUTE_DIRECTORY))!=0U ||
            !agent::windowsCurrentUserStateHandleOwned(handle_,false)) return;
        locked_=LockFileEx(handle_,LOCKFILE_EXCLUSIVE_LOCK|LOCKFILE_FAIL_IMMEDIATELY,0,1,0,&overlapped_)!=FALSE;
    }
    RuntimeWriterLock(const RuntimeWriterLock&)=delete;
    RuntimeWriterLock& operator=(const RuntimeWriterLock&)=delete;
    ~RuntimeWriterLock() {
        if(locked_) UnlockFileEx(handle_,0,1,0,&overlapped_);
        if(handle_!=INVALID_HANDLE_VALUE) CloseHandle(handle_);
    }
    [[nodiscard]] bool locked() const noexcept { return locked_; }
    [[nodiscard]] bool newlyCreated() const noexcept { return newlyCreated_; }
private:
    HANDLE handle_{INVALID_HANDLE_VALUE};
    OVERLAPPED overlapped_{};
    bool locked_{};
    bool newlyCreated_{};
};
RuntimeStateBytes crypt(std::span<const std::uint8_t> bytes,bool protect) {
    if(bytes.empty() || bytes.size()>(protect?MaximumClearBytes:MaximumProtectedBytes) ||
        bytes.size()>std::numeric_limits<DWORD>::max()) return {RuntimeStateError::Corrupt,{}};
    DATA_BLOB input{static_cast<DWORD>(bytes.size()),const_cast<BYTE*>(bytes.data())};
    DATA_BLOB entropy{static_cast<DWORD>(sizeof(Entropy)-1U),reinterpret_cast<BYTE*>(const_cast<char*>(Entropy))};
    DATA_BLOB output{};
    const BOOL ok=protect?CryptProtectData(&input,L"Devour runtime state",&entropy,nullptr,nullptr,CRYPTPROTECT_UI_FORBIDDEN,&output):
        CryptUnprotectData(&input,nullptr,&entropy,nullptr,nullptr,CRYPTPROTECT_UI_FORBIDDEN,&output);
    if(!ok || !output.pbData) {
        if(output.pbData) { SecureZeroMemory(output.pbData,output.cbData); LocalFree(output.pbData); }
        return {protect?RuntimeStateError::Unavailable:RuntimeStateError::Corrupt,{}};
    }
    std::vector<std::uint8_t> result(output.pbData,output.pbData+output.cbData);
    SecureZeroMemory(output.pbData,output.cbData); LocalFree(output.pbData);
    if(result.empty() || result.size()>(protect?MaximumProtectedBytes:MaximumClearBytes)) return {RuntimeStateError::Corrupt,{}};
    return {RuntimeStateError::None,std::move(result)};
}
RuntimeStateBytes readClear(const std::filesystem::path& root) {
    const auto input=profile::storage::readFileBounded(root/"runtime-state.dpapi",MaximumProtectedBytes);
    if(input.error==profile::storage::BoundedReadError::NotFound) return {RuntimeStateError::NotFound,{}};
    if(input.error!=profile::storage::BoundedReadError::None) return {RuntimeStateError::Unavailable,{}};
    return crypt(input.bytes,false);
}
}
WindowsDpapiRuntimeStateStore::WindowsDpapiRuntimeStateStore(std::filesystem::path root):root_(std::move(root)) {}
RuntimeStateBytes WindowsDpapiRuntimeStateStore::read() {
    const std::lock_guard processLock(processStorageMutex);
    const std::lock_guard instanceLock(mutex_);
    try {
        const auto held=agent::holdWindowsCurrentUserStoragePath(root_);
        if(!held) return {};
        auto loaded=readClear(root_);
        if(loaded.error==RuntimeStateError::NotFound) {
            const auto marker=GetFileAttributesW((root_/".runtime-state.lock").c_str());
            const DWORD error=GetLastError();
            if(marker!=INVALID_FILE_ATTRIBUTES || (error!=ERROR_FILE_NOT_FOUND && error!=ERROR_PATH_NOT_FOUND))
                return {RuntimeStateError::Unavailable,{}};
        }
        return loaded;
    } catch(...) { return {}; }
}
RuntimeStateError WindowsDpapiRuntimeStateStore::compareExchange(std::span<const std::uint8_t> expected,
    std::span<const std::uint8_t> replacement) {
    const std::lock_guard processLock(processStorageMutex);
    const std::lock_guard instanceLock(mutex_);
    try {
        const auto held=agent::holdWindowsCurrentUserStoragePath(root_);
        if(!held || !decodeRuntimeState(replacement).loaded()) return RuntimeStateError::Unavailable;
        if(profile::storage::ensurePrivateDirectory(root_)!=profile::storage::PrivateDirectoryError::None)
            return RuntimeStateError::Unavailable;
        // The held, owner-checked, no-reparse sidecar serializes the ENTIRE
        // compare/protect/replace/readback CAS, including separate instances.
        RuntimeWriterLock writer(root_);
        if(!writer.locked()) return RuntimeStateError::Unavailable;
        const auto current=readClear(root_);
        if(current.error!=RuntimeStateError::None && current.error!=RuntimeStateError::NotFound) return current.error;
        // The persistent sidecar is also a fail-closed presence marker. A
        // missing committed blob cannot erase revocations/retired-ID history.
        // Only this CAS's freshly created lock may initialize an absent blob.
        if(current.error==RuntimeStateError::NotFound && !writer.newlyCreated()) return RuntimeStateError::Unavailable;
        if(current.error==RuntimeStateError::None && !decodeRuntimeState(current.bytes).loaded()) return RuntimeStateError::Corrupt;
        if(current.error==RuntimeStateError::NotFound && !expected.empty()) return RuntimeStateError::Conflict;
        if(current.error==RuntimeStateError::None && !std::equal(expected.begin(),expected.end(),current.bytes.begin(),current.bytes.end()))
            return RuntimeStateError::Conflict;
        auto protectedBytes=crypt(replacement,true);
        if(protectedBytes.error!=RuntimeStateError::None) return protectedBytes.error;
        const auto written=profile::storage::atomicWriteFile(root_/"runtime-state.dpapi",protectedBytes.bytes);
        SecureZeroMemory(protectedBytes.bytes.data(),protectedBytes.bytes.size());
        if(written!=profile::storage::AtomicWriteError::None) return RuntimeStateError::OutcomeUnknown;
        auto verified=readClear(root_);
        const bool exact=verified.error==RuntimeStateError::None &&
            std::equal(replacement.begin(),replacement.end(),verified.bytes.begin(),verified.bytes.end());
        SecureZeroMemory(verified.bytes.data(),verified.bytes.size());
        return exact?RuntimeStateError::None:RuntimeStateError::OutcomeUnknown;
    } catch(...) { return RuntimeStateError::Unavailable; }
}
}
#endif
