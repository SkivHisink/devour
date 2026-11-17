#include "agent/windows/WindowsUpdateAuthorizationBackend.h"
#include <utility>
namespace devour::agent {
namespace {
client::UpdateAuthorizationBackendError map(WindowsUpdateAuthorizationFileIoError e) {
    using A=client::UpdateAuthorizationBackendError; using B=WindowsUpdateAuthorizationFileIoError;
    if(e==B::None) return A::None;
    if(e==B::NotFound) return A::NotFound;
    if(e==B::LockFailure) return A::LockFailure;
    return A::StorageFailure;
}
}
WindowsUpdateAuthorizationBackend::WindowsUpdateAuthorizationBackend(std::filesystem::path path,bool hold) : io_(std::move(path)),holdAcrossVerifier_(hold) {}
client::UpdateAuthorizationStoreError WindowsUpdateAuthorizationBackend::provisionTrustedBaseline(
    const client::UpdateAuthorizationProvisioningContext& context) {
    using E = client::UpdateAuthorizationStoreError;
    if (!holdAcrossVerifier_ || lock() != client::UpdateAuthorizationBackendError::None) return E::BackendFailure;
    const auto history = io_.readProtected(WindowsUpdateAuthorizationFile::InstallHistory, 16);
    const std::vector<std::uint8_t> marker{'R','B','U','H','I','S','T','1'};
    if (history.loaded() && history.bytes != marker) return E::InvalidRecord;
    if (!history.loaded() && history.error != WindowsUpdateAuthorizationFileIoError::NotFound) return E::BackendFailure;
    client::UpdateAuthorizationStore store(*this);
    const auto loaded = store.load();
    if (!loaded.loaded() && loaded.error != E::NotFound) return loaded.error;
    if (!loaded.loaded() && history.loaded()) return E::FloorRollback;
    if (!history.loaded() && io_.writeAtomicProtected(WindowsUpdateAuthorizationFile::InstallHistory, marker)
        != WindowsUpdateAuthorizationFileIoError::None) return E::BackendFailure;
    // If provisioning crashes after history but before floor initialization,
    // subsequent installs require explicit recovery, never a reset to 1.
    return loaded.loaded() ? E::None : store.initializeBaselineFromTrustedProvisioning(context, false);
}
client::UpdateAuthorizationBackendError WindowsUpdateAuthorizationBackend::lock() { return map(io_.lock()); }
void WindowsUpdateAuthorizationBackend::unlock() noexcept { if(!holdAcrossVerifier_)io_.unlock(); }
client::UpdateAuthorizationBackendLoad WindowsUpdateAuthorizationBackend::read(WindowsUpdateAuthorizationFile file,std::size_t cap) {
    auto value=io_.readProtected(file,cap); return {std::move(value.bytes),map(value.error)};
}
client::UpdateAuthorizationBackendLoad WindowsUpdateAuthorizationBackend::readRecord(std::size_t cap) { return read(WindowsUpdateAuthorizationFile::Record,cap); }
client::UpdateAuthorizationBackendLoad WindowsUpdateAuthorizationBackend::readFloor(std::size_t cap) { return read(WindowsUpdateAuthorizationFile::Floor,cap); }
client::UpdateAuthorizationBackendError WindowsUpdateAuthorizationBackend::writeRecordAtomic(std::span<const std::uint8_t> bytes) { return map(io_.writeAtomicProtected(WindowsUpdateAuthorizationFile::Record,bytes)); }
client::UpdateAuthorizationBackendError WindowsUpdateAuthorizationBackend::writeFloorAtomic(std::span<const std::uint8_t> bytes) { return map(io_.writeAtomicProtected(WindowsUpdateAuthorizationFile::Floor,bytes)); }
} // namespace devour::agent
