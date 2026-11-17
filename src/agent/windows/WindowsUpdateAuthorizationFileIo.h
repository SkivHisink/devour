#pragma once
#include <memory>

#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <span>
#include <vector>

namespace devour::agent {

#ifdef _WIN32
// In-memory descriptor validation; no filesystem, registry, DPAPI or WFP IO.
[[nodiscard]] bool validWindowsUpdateAuthorizationSecurityDescriptor(const void*) noexcept;
#endif

enum class WindowsUpdateAuthorizationFile : std::uint8_t {
    Record = 1,
    Floor = 2,
    InstallHistory = 3,
};

enum class WindowsUpdateAuthorizationFileIoError : std::uint8_t {
    None = 0,
    NotFound = 1,
    Unavailable = 2,
    ReparseDetected = 3,
    Oversize = 4,
    StorageFailure = 5,
    LockFailure = 6,
};

struct WindowsUpdateAuthorizationFileRead {
    std::vector<std::uint8_t> bytes;
    WindowsUpdateAuthorizationFileIoError error{WindowsUpdateAuthorizationFileIoError::None};

    [[nodiscard]] bool loaded() const noexcept
    {
        return error == WindowsUpdateAuthorizationFileIoError::None;
    }
};

class IWindowsUpdateAuthorizationFileIo {
public:
    [[nodiscard]] virtual WindowsUpdateAuthorizationFileIoError lock() = 0;
    [[nodiscard]] virtual WindowsUpdateAuthorizationFileRead readProtected(
        WindowsUpdateAuthorizationFile file,
        std::size_t maximumBytes) = 0;
    [[nodiscard]] virtual WindowsUpdateAuthorizationFileIoError writeAtomicProtected(
        WindowsUpdateAuthorizationFile file,
        std::span<const std::uint8_t> plaintext) = 0;
    virtual ~IWindowsUpdateAuthorizationFileIo() = default;
};

class WindowsUpdateAuthorizationFileIo final : public IWindowsUpdateAuthorizationFileIo {
public:
    explicit WindowsUpdateAuthorizationFileIo(std::filesystem::path identityDirectory);

    [[nodiscard]] WindowsUpdateAuthorizationFileIoError lock() override;
    void unlock() noexcept;
    [[nodiscard]] WindowsUpdateAuthorizationFileRead readProtected(
        WindowsUpdateAuthorizationFile file,
        std::size_t maximumBytes) override;
    [[nodiscard]] WindowsUpdateAuthorizationFileRead readOnlySnapshotProtected(
        WindowsUpdateAuthorizationFile file,std::size_t maximumBytes);
    [[nodiscard]] WindowsUpdateAuthorizationFileIoError writeAtomicProtected(
        WindowsUpdateAuthorizationFile file,
        std::span<const std::uint8_t> plaintext) override;

    ~WindowsUpdateAuthorizationFileIo() override;

    [[nodiscard]] const std::filesystem::path& identityDirectory() const noexcept;
    [[nodiscard]] std::filesystem::path stateDirectory() const;
    [[nodiscard]] std::filesystem::path filePath(WindowsUpdateAuthorizationFile file) const;

private:
    [[nodiscard]] WindowsUpdateAuthorizationFileRead readProtectedImpl(
        WindowsUpdateAuthorizationFile file,std::size_t maximumBytes,bool snapshot);
    std::filesystem::path identityDirectory_;
    std::shared_ptr<void> lockParent_;
    void* lockHandle_{nullptr};
    bool locked_{false};
};

} // namespace devour::agent

