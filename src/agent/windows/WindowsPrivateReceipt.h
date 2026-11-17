#pragma once
#ifdef _WIN32
#include <filesystem>
#include <span>
#include <string_view>
#include <cstdint>
#include <memory>
#include <functional>
namespace devour::agent {
// Four attempts, with a total of 175 ms backoff, for sharing/lock/busy errors.
// ACL, schema, reparse and other permanent refusals are never retried as success.
[[nodiscard]] bool retryWindowsStateFileOperation(
    const std::function<std::uint32_t()>& operation,
    const std::function<void(std::uint32_t)>& wait = {}) noexcept;
[[nodiscard]] void* openWindowsStateFileForRead(const std::filesystem::path&,
    bool writableDescriptor = false) noexcept;
// Exact names produced by our two historical atomic writers only. A temporary
// never carries committed journal/floor authority and is never promoted on load.
[[nodiscard]] bool isWindowsPrivateWriterTemporary(std::wstring_view name,
    std::wstring_view committedLeaf) noexcept;
[[nodiscard]] bool windowsPrivateWriterTemporaryIsSafe(const std::filesystem::path&,
    std::wstring_view committedLeaf) noexcept;
// Caller must hold the corresponding store's cross-process writer lock.
[[nodiscard]] bool removeWindowsPrivateWriterTemporary(const std::filesystem::path&,
    std::wstring_view committedLeaf) noexcept;
enum class WindowsStateStorageRoute { Refused, Machine, CurrentUser };
enum class WindowsStateStorageUse { Read, AtomicReplace };
struct WindowsStateStorageAdmission {
    WindowsStateStorageRoute route{WindowsStateStorageRoute::Refused};
    std::shared_ptr<void> held;
    std::uint32_t refusalReason{0}; // bounded metadata-only diagnostics
    std::uint32_t nativeError{0};
};
// refusalReason: 1 syntax; 2 KnownFolder lookup; 3 outside admitted roots;
// 4 ancestor attributes; 5 reparse child; 6 object type; 7 open;
// 8 final-path proof; 9 owner; 10 missing anchor; 11 exception;
// 12 trusted-root syntax/token; 13 trusted-root open; 14 trusted-root owner;
// 15 trusted-root final path; 16 trusted-root identity changed.
struct WindowsKnownFolderStorageRoot {
    std::filesystem::path path;
    std::shared_ptr<void> held;
    std::uint32_t refusalReason{0};
    std::uint32_t nativeError{0};
};
// Resolve ONLY a trusted OS KnownFolder boundary, before appending application
// children. Redirects at/above this boundary are followed once; the final root
// identity and all canonical ancestors are pinned without delete sharing.
// This does not admit arbitrary children or register a new storage authority.
// The explicit path overload also supports isolated redirected-folder fixtures.
[[nodiscard]] WindowsKnownFolderStorageRoot resolveWindowsKnownFolderStorageRoot(
    const std::filesystem::path& trustedKnownFolder) noexcept;
[[nodiscard]] WindowsKnownFolderStorageRoot resolveWindowsLocalAppDataStorageRoot() noexcept;
// Explicit current-user storage contract: canonical native LocalAppData/temp
// root, process-token owner and canonical no-reparse handles. A caller using a
// redirected KnownFolder must first use the resolved final path above. Trusted
// UNC/volume roots work under the same held-handle proof; untrusted aliases and
// all reparse children still refuse. Machine/legacy ProgramData roots never
// receive a user fallback, including aliases.
[[nodiscard]] WindowsStateStorageAdmission admitWindowsStateStoragePath(
    const std::filesystem::path&,
    WindowsStateStorageUse use = WindowsStateStorageUse::Read) noexcept;
[[nodiscard]] std::shared_ptr<void> holdWindowsCurrentUserStoragePath(
    const std::filesystem::path&) noexcept;
// Mixed historical stores use the stronger contract for Machine OR Refused.
[[nodiscard]] bool windowsMachinePrivateStateRequired(const std::filesystem::path&) noexcept;
[[nodiscard]] bool windowsCurrentUserStateHandleOwned(void*,bool directory) noexcept;
enum class WindowsPrivateReceiptObservation { Invalid, Missing, Protected, InheritedNeedsSeal };
enum class WindowsPrivateReceiptWriteError { None, Parent, Create, Write, Flush, Replace, Readback };
class IWindowsPrivateReceiptIo {
public:
    virtual ~IWindowsPrivateReceiptIo()=default;
    virtual bool holdPrivateParent()=0;
    virtual bool createProtectedTemporary()=0;
    virtual bool write(std::span<const std::uint8_t>)=0;
    virtual bool flush()=0;
    virtual bool replace()=0;
    virtual bool verifyProtected(std::span<const std::uint8_t>)=0;
};
class IWindowsPrivateCreationIo {
public:
    virtual ~IWindowsPrivateCreationIo()=default;
    virtual bool holdPrivateParent()=0;
    virtual bool createProtectedOrOpen()=0;
    virtual bool observePrivateOrExactInherited()=0;
    virtual bool validateExistingContent()=0;
    virtual bool sealExactInherited()=0;
    virtual bool verifyProtected()=0;
};
[[nodiscard]] bool prepareWindowsPrivateObject(IWindowsPrivateCreationIo&) noexcept;
[[nodiscard]] WindowsPrivateReceiptWriteError writeWindowsPrivateReceipt(
    IWindowsPrivateReceiptIo&,std::span<const std::uint8_t>,std::size_t maximumBytes=4096) noexcept;
// Exact real .48 writer shape only: inherited SY/BA full, SY/BA owner, private
// protected parent under held no-reparse chain. No user ACE or foreign owner.
[[nodiscard]] bool validWindowsInheritedPrivateReceiptDescriptor(const void*) noexcept;
[[nodiscard]] bool validWindowsInheritedPrivateDescriptor(const void*,bool directory) noexcept;
// Descriptor/type validation never changes an existing object. Recovery is
// separate and requires a validated body (or an empty lock) under a held parent.
[[nodiscard]] bool validWindowsPrivateHandle(void*,bool directory,bool inherited=false) noexcept;
[[nodiscard]] bool recoverWindowsInheritedPrivateHandle(void*,bool directory,bool validatedContent) noexcept;
[[nodiscard]] void* openWindowsPrivateLock(const std::filesystem::path&,std::shared_ptr<void>& parent) noexcept;
[[nodiscard]] void* createWindowsPrivateNewFile(const std::filesystem::path&,std::shared_ptr<void>& parent) noexcept;
[[nodiscard]] bool ensureWindowsPrivateStateDirectory(const std::filesystem::path&) noexcept;
[[nodiscard]] bool windowsSystemPrivateOrInheritedPath(const std::filesystem::path&,bool directory) noexcept;
// Missing state is fresh only beneath a proven private existing ancestor;
// an unsafe existing parent must not become NotFound/fresh authority.
[[nodiscard]] bool windowsPrivateMissingPathIsSafe(const std::filesystem::path&) noexcept;
[[nodiscard]] WindowsPrivateReceiptObservation inspectWindowsPrivateReceipt(
    const std::filesystem::path&,std::string_view expected) noexcept;
[[nodiscard]] bool ensureWindowsPrivateReceipt(const std::filesystem::path&,std::string_view expected) noexcept;
[[nodiscard]] bool writeWindowsPrivateReceipt(const std::filesystem::path&,std::string_view bytes) noexcept;
// Controlled old-reader export: preserve the exact encrypted bytes, while
// preventing the generic inherited-DACL writer from breaking strict readback.
[[nodiscard]] bool writeWindowsSystemPrivateBlobAtomic(const std::filesystem::path&,std::span<const std::uint8_t>) noexcept;
}
#endif
