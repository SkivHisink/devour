#include "client/apple/AppleKeychainRecordStore.h"

#if defined(__APPLE__)

#include <CoreFoundation/CoreFoundation.h>
#include <Security/Security.h>

#include <cstddef>
#include <cstdint>
#include <limits>
#include <span>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace devour::client::apple {
namespace {

constexpr std::size_t MaximumConfigurationValueSize = 255U;
constexpr std::size_t MaximumBindingSize = 512U;

template <typename T>
class OwnedCf final {
public:
    OwnedCf() noexcept = default;

    explicit OwnedCf(T value) noexcept
        : value_(value)
    {
    }

    OwnedCf(const OwnedCf&) = delete;
    OwnedCf& operator=(const OwnedCf&) = delete;

    OwnedCf(OwnedCf&& other) noexcept
        : value_(std::exchange(other.value_, nullptr))
    {
    }

    OwnedCf& operator=(OwnedCf&& other) noexcept
    {
        if (this != &other) {
            reset();
            value_ = std::exchange(other.value_, nullptr);
        }
        return *this;
    }

    ~OwnedCf()
    {
        reset();
    }

    [[nodiscard]] T get() const noexcept
    {
        return value_;
    }

    [[nodiscard]] explicit operator bool() const noexcept
    {
        return value_ != nullptr;
    }

private:
    void reset() noexcept
    {
        if (value_ != nullptr) {
            CFRelease(value_);
            value_ = nullptr;
        }
    }

    T value_{nullptr};
};

[[nodiscard]] bool isValidConfigurationValue(
    const std::string_view value,
    const bool allowEmpty) noexcept
{
    if ((!allowEmpty && value.empty()) ||
        value.size() > MaximumConfigurationValueSize) {
        return false;
    }
    for (const char character : value) {
        const auto byte = static_cast<unsigned char>(character);
        if (byte < 0x21U || byte > 0x7eU) {
            return false;
        }
    }
    return true;
}

[[nodiscard]] OwnedCf<CFStringRef> makeString(
    const std::string_view value)
{
    if (value.size() >
        static_cast<std::size_t>((std::numeric_limits<CFIndex>::max)())) {
        return {};
    }
    return OwnedCf<CFStringRef>(CFStringCreateWithBytes(
        kCFAllocatorDefault,
        reinterpret_cast<const UInt8*>(value.data()),
        static_cast<CFIndex>(value.size()),
        kCFStringEncodingUTF8,
        false));
}

[[nodiscard]] OwnedCf<CFDataRef> makeData(
    const std::span<const std::uint8_t> bytes)
{
    if (bytes.empty() ||
        bytes.size() >
            static_cast<std::size_t>(
                (std::numeric_limits<CFIndex>::max)())) {
        return {};
    }
    return OwnedCf<CFDataRef>(CFDataCreateWithBytesNoCopy(
        kCFAllocatorDefault,
        bytes.data(),
        static_cast<CFIndex>(bytes.size()),
        kCFAllocatorNull));
}

[[nodiscard]] OwnedCf<CFMutableDictionaryRef> makeDictionary()
{
    return OwnedCf<CFMutableDictionaryRef>(CFDictionaryCreateMutable(
        kCFAllocatorDefault,
        0,
        &kCFTypeDictionaryKeyCallBacks,
        &kCFTypeDictionaryValueCallBacks));
}

[[nodiscard]] OwnedCf<CFMutableDictionaryRef> makeBaseQuery(
    const std::string_view service,
    const std::string_view account,
    const std::string_view accessGroup)
{
    auto query = makeDictionary();
    auto serviceValue = makeString(service);
    auto accountValue = makeString(account);
    if (!query || !serviceValue || !accountValue) {
        return {};
    }

    CFDictionarySetValue(query.get(), kSecClass, kSecClassGenericPassword);
    CFDictionarySetValue(
        query.get(), kSecAttrService, serviceValue.get());
    CFDictionarySetValue(
        query.get(), kSecAttrAccount, accountValue.get());
    CFDictionarySetValue(
        query.get(), kSecAttrSynchronizable, kCFBooleanFalse);
    CFDictionarySetValue(
        query.get(), kSecUseDataProtectionKeychain, kCFBooleanTrue);

    if (!accessGroup.empty()) {
        auto accessGroupValue = makeString(accessGroup);
        if (!accessGroupValue) {
            return {};
        }
        CFDictionarySetValue(
            query.get(), kSecAttrAccessGroup, accessGroupValue.get());
    }
    return query;
}

[[nodiscard]] AppleKeychainRecordError mapStatus(
    const OSStatus status) noexcept
{
    if (status == errSecSuccess) {
        return AppleKeychainRecordError::None;
    }
    if (status == errSecItemNotFound) {
        return AppleKeychainRecordError::NotFound;
    }
    if (status == errSecInteractionNotAllowed ||
        status == errSecAuthFailed || status == errSecNotAvailable ||
        status == errSecMissingEntitlement ||
        status == errSecNoAccessForItem) {
        return AppleKeychainRecordError::AccessDenied;
    }
    if (status == errSecDecode) {
        return AppleKeychainRecordError::DecodeFailure;
    }
    return AppleKeychainRecordError::StorageFailure;
}

} // namespace

AppleKeychainRecordStore::AppleKeychainRecordStore(
    std::string service,
    std::string account,
    std::string accessGroup,
    const std::size_t maximumRecordSize)
    : service_(std::move(service)),
      account_(std::move(account)),
      accessGroup_(std::move(accessGroup)),
      maximumRecordSize_(maximumRecordSize)
{
    if (!isValidConfigurationValue(service_, false) ||
        !isValidConfigurationValue(account_, false) ||
        !isValidConfigurationValue(accessGroup_, true) ||
        maximumRecordSize_ == 0U ||
        maximumRecordSize_ >
            static_cast<std::size_t>(
                (std::numeric_limits<CFIndex>::max)())) {
        throw std::invalid_argument(
            "invalid Apple data-protection keychain configuration");
    }
}

AppleKeychainRecordError AppleKeychainRecordStore::save(
    const std::span<const std::uint8_t> record,
    const std::span<const std::uint8_t> binding) const
{
    try {
        if (record.empty() || record.size() > maximumRecordSize_ ||
            binding.empty() || binding.size() > MaximumBindingSize) {
            return AppleKeychainRecordError::InvalidRecord;
        }
        auto recordData = makeData(record);
        auto bindingData = makeData(binding);
        auto query = makeBaseQuery(service_, account_, accessGroup_);
        auto attributes = makeDictionary();
        if (!recordData || !bindingData || !query || !attributes) {
            return AppleKeychainRecordError::StorageFailure;
        }

        CFDictionarySetValue(
            attributes.get(), kSecValueData, recordData.get());
        CFDictionarySetValue(
            attributes.get(), kSecAttrGeneric, bindingData.get());
        CFDictionarySetValue(
            attributes.get(),
            kSecAttrAccessible,
            kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly);

        OSStatus status = SecItemUpdate(query.get(), attributes.get());
        if (status == errSecItemNotFound) {
            CFDictionarySetValue(
                query.get(), kSecValueData, recordData.get());
            CFDictionarySetValue(
                query.get(), kSecAttrGeneric, bindingData.get());
            CFDictionarySetValue(
                query.get(),
                kSecAttrAccessible,
                kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly);
            status = SecItemAdd(query.get(), nullptr);
            // A peer process or extension can win the update/add race.
            if (status == errSecDuplicateItem) {
                auto retryQuery =
                    makeBaseQuery(service_, account_, accessGroup_);
                if (!retryQuery) {
                    return AppleKeychainRecordError::StorageFailure;
                }
                status = SecItemUpdate(
                    retryQuery.get(), attributes.get());
            }
        }
        return mapStatus(status);
    } catch (...) {
        return AppleKeychainRecordError::StorageFailure;
    }
}

AppleKeychainRecordError AppleKeychainRecordStore::addIfAbsent(
    const std::span<const std::uint8_t> record,
    const std::span<const std::uint8_t> binding) const
{
    try {
        if (record.empty() || record.size() > maximumRecordSize_ ||
            binding.empty() || binding.size() > MaximumBindingSize) {
            return AppleKeychainRecordError::InvalidRecord;
        }
        auto recordData = makeData(record);
        auto bindingData = makeData(binding);
        auto query = makeBaseQuery(service_, account_, accessGroup_);
        if (!recordData || !bindingData || !query) {
            return AppleKeychainRecordError::StorageFailure;
        }
        CFDictionarySetValue(
            query.get(), kSecValueData, recordData.get());
        CFDictionarySetValue(
            query.get(), kSecAttrGeneric, bindingData.get());
        CFDictionarySetValue(
            query.get(),
            kSecAttrAccessible,
            kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly);
        const OSStatus status = SecItemAdd(query.get(), nullptr);
        return status == errSecDuplicateItem
            ? AppleKeychainRecordError::Conflict
            : mapStatus(status);
    } catch (...) {
        return AppleKeychainRecordError::StorageFailure;
    }
}

AppleKeychainRecordError
AppleKeychainRecordStore::replaceIfBindingMatches(
    const std::span<const std::uint8_t> record,
    const std::span<const std::uint8_t> expectedBinding,
    const std::span<const std::uint8_t> replacementBinding) const
{
    try {
        if (record.empty() || record.size() > maximumRecordSize_ ||
            expectedBinding.empty() ||
            expectedBinding.size() > MaximumBindingSize ||
            replacementBinding.empty() ||
            replacementBinding.size() > MaximumBindingSize) {
            return AppleKeychainRecordError::InvalidRecord;
        }
        auto recordData = makeData(record);
        auto expectedData = makeData(expectedBinding);
        auto replacementData = makeData(replacementBinding);
        auto query = makeBaseQuery(service_, account_, accessGroup_);
        auto attributes = makeDictionary();
        if (!recordData || !expectedData || !replacementData || !query ||
            !attributes) {
            return AppleKeychainRecordError::StorageFailure;
        }
        CFDictionarySetValue(
            query.get(), kSecAttrGeneric, expectedData.get());
        CFDictionarySetValue(
            attributes.get(), kSecValueData, recordData.get());
        CFDictionarySetValue(
            attributes.get(), kSecAttrGeneric, replacementData.get());
        CFDictionarySetValue(
            attributes.get(),
            kSecAttrAccessible,
            kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly);
        const OSStatus status = SecItemUpdate(query.get(), attributes.get());
        return status == errSecItemNotFound
            ? AppleKeychainRecordError::Conflict
            : mapStatus(status);
    } catch (...) {
        return AppleKeychainRecordError::StorageFailure;
    }
}

AppleKeychainRecordLoad AppleKeychainRecordStore::load() const
{
    try {
        auto query = makeBaseQuery(service_, account_, accessGroup_);
        if (!query) {
            return {.error = AppleKeychainRecordError::StorageFailure};
        }
        CFDictionarySetValue(query.get(), kSecReturnData, kCFBooleanTrue);
        CFDictionarySetValue(query.get(), kSecMatchLimit, kSecMatchLimitOne);

        CFTypeRef rawResult = nullptr;
        const OSStatus status =
            SecItemCopyMatching(query.get(), &rawResult);
        OwnedCf<CFTypeRef> result(rawResult);
        if (status != errSecSuccess) {
            return {.error = mapStatus(status)};
        }
        if (!result || CFGetTypeID(result.get()) != CFDataGetTypeID()) {
            return {.error = AppleKeychainRecordError::InvalidRecord};
        }

        const auto data = static_cast<CFDataRef>(result.get());
        const CFIndex size = CFDataGetLength(data);
        if (size <= 0 ||
            static_cast<std::size_t>(size) > maximumRecordSize_) {
            return {.error = AppleKeychainRecordError::InvalidRecord};
        }
        const UInt8* input = CFDataGetBytePtr(data);
        if (input == nullptr) {
            return {.error = AppleKeychainRecordError::InvalidRecord};
        }
        std::vector<std::uint8_t> record(
            input, input + static_cast<std::size_t>(size));
        return {
            .record = profile::SecretBytes(std::move(record)),
            .error = AppleKeychainRecordError::None,
        };
    } catch (...) {
        return {.error = AppleKeychainRecordError::StorageFailure};
    }
}

AppleKeychainRecordError AppleKeychainRecordStore::remove() const
{
    try {
        auto query = makeBaseQuery(service_, account_, accessGroup_);
        if (!query) {
            return AppleKeychainRecordError::StorageFailure;
        }
        return mapStatus(SecItemDelete(query.get()));
    } catch (...) {
        return AppleKeychainRecordError::StorageFailure;
    }
}

AppleKeychainRecordError AppleKeychainRecordStore::removeIfBindingMatches(
    const std::span<const std::uint8_t> binding) const
{
    try {
        if (binding.empty() || binding.size() > MaximumBindingSize) {
            return AppleKeychainRecordError::InvalidRecord;
        }
        auto query = makeBaseQuery(service_, account_, accessGroup_);
        auto bindingData = makeData(binding);
        if (!query || !bindingData) {
            return AppleKeychainRecordError::StorageFailure;
        }
        CFDictionarySetValue(
            query.get(), kSecAttrGeneric, bindingData.get());
        return mapStatus(SecItemDelete(query.get()));
    } catch (...) {
        return AppleKeychainRecordError::StorageFailure;
    }
}

} // namespace devour::client::apple

#endif
