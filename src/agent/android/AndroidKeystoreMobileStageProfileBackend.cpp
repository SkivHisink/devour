#include "agent/android/AndroidKeystoreMobileStageProfileBackend.h"

#if defined(__ANDROID__) || \
    defined(DEVOUR_ANDROID_STORAGE_HOST_CONTRACT)

#include "client/android/AndroidKeystoreRecordStore.h"

#include <string>
#include <string_view>
#include <utility>

namespace devour::agent::mobile {
namespace {

using AndroidError =
    client::android_secure::AndroidKeystoreRecordError;
constexpr std::string_view StageProfileAccount =
    "mobile-stage-profile-v1";

[[nodiscard]] MobileStageProfileBackendError mapLoadError(
    const AndroidError error) noexcept
{
    switch (error) {
    case AndroidError::None:
        return MobileStageProfileBackendError::None;
    case AndroidError::NotFound:
        return MobileStageProfileBackendError::NotFound;
    case AndroidError::Conflict:
        return MobileStageProfileBackendError::Conflict;
    case AndroidError::InvalidRecord:
        return MobileStageProfileBackendError::InvalidRecord;
    case AndroidError::AccessDenied:
    case AndroidError::DecodeFailure:
        return MobileStageProfileBackendError::UnprotectFailure;
    case AndroidError::StorageFailure:
        return MobileStageProfileBackendError::StorageFailure;
    }
    return MobileStageProfileBackendError::StorageFailure;
}

[[nodiscard]] MobileStageProfileBackendError mapWriteError(
    const AndroidError error) noexcept
{
    switch (error) {
    case AndroidError::None:
        return MobileStageProfileBackendError::None;
    case AndroidError::NotFound:
        return MobileStageProfileBackendError::NotFound;
    case AndroidError::Conflict:
        return MobileStageProfileBackendError::Conflict;
    case AndroidError::InvalidRecord:
        return MobileStageProfileBackendError::InvalidRecord;
    case AndroidError::AccessDenied:
        return MobileStageProfileBackendError::ProtectFailure;
    case AndroidError::DecodeFailure:
    case AndroidError::StorageFailure:
        return MobileStageProfileBackendError::StorageFailure;
    }
    return MobileStageProfileBackendError::StorageFailure;
}

} // namespace

class AndroidKeystoreMobileStageProfileBackend::Impl final {
public:
    explicit Impl(std::string service)
        : store_(
              std::move(service),
              std::string(StageProfileAccount),
              MaximumMobileStageProfileRecordBytes)
    {
    }

    client::android_secure::AndroidKeystoreRecordStore store_;
};

AndroidKeystoreMobileStageProfileBackend::
    AndroidKeystoreMobileStageProfileBackend(std::string service)
    : impl_(std::make_unique<Impl>(std::move(service)))
{
}

AndroidKeystoreMobileStageProfileBackend::
    ~AndroidKeystoreMobileStageProfileBackend() = default;

MobileStageProfileBackendLoad
AndroidKeystoreMobileStageProfileBackend::load()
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
AndroidKeystoreMobileStageProfileBackend::addIfAbsent(
    const std::span<const std::uint8_t> record,
    const std::span<const std::uint8_t> binding)
{
    return mapWriteError(impl_->store_.addIfAbsent(record, binding));
}

MobileStageProfileBackendError
AndroidKeystoreMobileStageProfileBackend::replaceIfBindingMatches(
    const std::span<const std::uint8_t> record,
    const std::span<const std::uint8_t> expectedBinding,
    const std::span<const std::uint8_t> replacementBinding)
{
    return mapWriteError(impl_->store_.replaceIfBindingMatches(
        record, expectedBinding, replacementBinding));
}

} // namespace devour::agent::mobile

#endif
