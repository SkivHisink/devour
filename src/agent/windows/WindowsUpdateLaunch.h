#pragma once
#include <string_view>
#include <filesystem>
#include <memory>
#include <cstdint>
namespace devour::agent {
#ifdef _WIN32
bool validWindowsFixedUpdateExecutableSecurityDescriptor(const void* descriptor, bool directory,
    const void* trustedInstallerSid = nullptr, bool strictDirectory = true,
    bool immutableVolumeRoot = false) noexcept;
struct WindowsVolumeRootObservation {
    bool canonicalDriveRoot{}, finalPathMatches{}, fixedDrive{}, ntfs{}, reparse{};
    std::uint64_t fileIdLow{}, fileIdHigh{};
};
bool validWindowsImmutableVolumeRootObservation(const WindowsVolumeRootObservation&) noexcept;
// Read-only metadata; proof must come from this exact retained handle.
bool windowsImmutableVolumeRoot(const std::filesystem::path&, void* handle) noexcept;
// ProgramData may grant ordinary users child creation. It is an ancestor,
// never the private leaf, ONLY for the fixed DevourAgent namespace beneath the
// OS-known ProgramData root. The complete opened chain must still be proved.
bool windowsFixedAgentProgramDataAncestor(const std::filesystem::path& requested,
    const std::filesystem::path& ancestor, const std::filesystem::path& programData) noexcept;
// Optional bounded path/SID/mask detail is for the protected installer attempt
// log. It never changes the admission decision or creates a diagnostic sink.
std::shared_ptr<void> holdWindowsProtectedPath(const std::filesystem::path&, bool directory,
    std::wstring* refusalDetail = nullptr) noexcept;
bool validWindowsProtectedPathObservation(std::uint32_t attributes, bool directory, bool finalPathMatches,
    const void* descriptor, const void* trustedInstallerSid=nullptr, bool strictDirectory=true,
    bool immutableVolumeRoot=false) noexcept;
#endif
enum class WindowsUpdateLaunchResult { Completed, RebootRequired, UacCancelled, Unsupported, Failed };
// UI boundary: the only caller-controlled input is an authenticated prepared
// operation id. Path and byte pin are compiled/derived from installed identity.
WindowsUpdateLaunchResult launchFixedWindowsUpdateVerifier(std::string_view operationId) noexcept;
}
