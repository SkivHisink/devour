#pragma once
#include "agent/windows/WindowsUpdateAuthorizationFileIo.h"
#include "client/UpdateAuthorizationStore.h"
namespace devour::agent {
class WindowsUpdateAuthorizationBackend final : public client::IUpdateAuthorizationBackend {
public:
    explicit WindowsUpdateAuthorizationBackend(std::filesystem::path identityDirectory, bool holdAcrossVerifier=false);
    client::UpdateAuthorizationBackendError lock() override;
    void unlock() noexcept override;
    client::UpdateAuthorizationBackendLoad readRecord(std::size_t) override;
    client::UpdateAuthorizationBackendLoad readFloor(std::size_t) override;
    client::UpdateAuthorizationBackendError writeRecordAtomic(std::span<const std::uint8_t>) override;
    client::UpdateAuthorizationBackendError writeFloorAtomic(std::span<const std::uint8_t>) override;
    void releaseForInstaller() noexcept { io_.unlock(); }
    client::UpdateAuthorizationBackendLoad readInstallHistory() { return read(WindowsUpdateAuthorizationFile::InstallHistory,16U); }
    std::filesystem::path protectedDirectory() const { return io_.stateDirectory(); }
    client::UpdateAuthorizationStoreError provisionTrustedBaseline(const client::UpdateAuthorizationProvisioningContext&);
private:
    client::UpdateAuthorizationBackendLoad read(WindowsUpdateAuthorizationFile,std::size_t);
    WindowsUpdateAuthorizationFileIo io_;
    bool holdAcrossVerifier_{false};
};
} // namespace devour::agent
