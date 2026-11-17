#include "agent/apple/AppleKeychainMobileStageProfileBackend.h"

#if defined(__APPLE__)

#include "client/apple/AppleKeychainRecordStore.h"

#include <string>
#include <string_view>
#include <utility>

namespace devour::agent::mobile {
namespace {

using AppleError = client::apple::AppleKeychainRecordError;
constexpr std::string_view StageProfileAccount =
    "mobile-stage-profile-v1";

[[nodiscard]] MobileStageProfileBackendError mapLoadError(
    const AppleError error) noexcept
{
    switch (error) {
    case AppleError::None:
        return MobileStageProfileBackendError::None;
    case AppleError::NotFound:
        return MobileStageProfileBackendError::NotFound;
    case AppleError::Conflict:
        return MobileStageProfileBackendError::Conflict;
    case AppleError::InvalidRecord:
        return MobileStageProfileBackendError::InvalidRecord;
    case AppleError::AccessDenied:
    case AppleError::DecodeFailure:
        return MobileStageProfileBackendError::UnprotectFailure;
    case AppleError::StorageFailure:
        return MobileStageProfileBackendError::StorageFailure;
    }
    return MobileStageProfileBackendError::StorageFailure;
}

[[nodiscard]] MobileStageProfileBackendError mapWriteError(
    const AppleError error) noexcept
{
    switch (error) {
    case AppleError::None:
        return MobileStageProfileBackendError::None;
    case AppleError::NotFound:
        return MobileStageProfileBackendError::NotFound;
    case AppleError::Conflict:
        return MobileStageProfileBackendError::Conflict;
    case AppleError::InvalidRecord:
        return MobileStageProfileBackendError::InvalidRecord;
    case AppleError::AccessDenied:
        return MobileStageProfileBackendError::ProtectFailure;
    case AppleError::DecodeFailure:
    case AppleError::StorageFailure:
        return MobileStageProfileBackendError::StorageFailure;
    }
    return MobileStageProfileBackendError::StorageFailure;
}

} // namespace

class AppleKeychainMobileStageProfileBackend::Impl final {
public:
    Impl(std::string service, std::string accessGroup)
        : store_(
              std::move(service),
              std::string(StageProfileAccount),
              std::move(accessGroup),
              MaximumMobileStageProfileRecordBytes)
    {
    }

    client::apple::AppleKeychainRecordStore store_;
};

AppleKeychainMobileStageProfileBackend::
    AppleKeychainMobileStageProfileBackend(
        std::string service,
        std::string accessGroup)
    : impl_(std::make_unique<Impl>(
          std::move(service), std::move(accessGroup)))
{
}

AppleKeychainMobileStageProfileBackend::
    ~AppleKeychainMobileStageProfileBackend() = default;

MobileStageProfileBackendLoad
AppleKeychainMobileStageProfileBackend::load()
{
    auto loaded = impl_->store_.load();
    if (!loaded.loaded()) {
        return {.error = mapLoadError(loaded.error)};
    }
    return {
        .record = std::move(loaded.record),
        .error = MobileStageProfileBackendError::None,
    };
}

MobileStageProfileBackendError
AppleKeychainMobileStageProfileBackend::addIfAbsent(
    const std::span<const std::uint8_t> record,
    const std::span<const std::uint8_t> binding)
{
    return mapWriteError(impl_->store_.addIfAbsent(record, binding));
}

MobileStageProfileBackendError
AppleKeychainMobileStageProfileBackend::replaceIfBindingMatches(
    const std::span<const std::uint8_t> record,
    const std::span<const std::uint8_t> expectedBinding,
    const std::span<const std::uint8_t> replacementBinding)
{
    return mapWriteError(impl_->store_.replaceIfBindingMatches(
        record, expectedBinding, replacementBinding));
}

} // namespace devour::agent::mobile

#endif
