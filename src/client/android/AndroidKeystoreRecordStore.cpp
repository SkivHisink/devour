#include "client/android/AndroidKeystoreRecordStore.h"

#if defined(__ANDROID__) || \
    defined(DEVOUR_ANDROID_STORAGE_HOST_CONTRACT)

#include "client/android/AndroidKeystoreJniProtocol.h"
#include "client/SecretServiceRecordEnvelope.h"

#if defined(__ANDROID__)
#include <QCoreApplication>
#include <QJniEnvironment>
#include <QJniObject>
#include <jni.h>
#include <android/log.h>
#endif

#include <algorithm>
#include <optional>
#include <stdexcept>
#include <string_view>
#include <utility>
#include <vector>

namespace devour::client::android_secure {
namespace {

using JniStatus = jni_protocol::Status;
using RecordError = AndroidKeystoreRecordError;

constexpr std::size_t MaximumConfigurationValueSize = 255U;
constexpr std::size_t MaximumRecordSize = 1024U * 1024U;

enum class Operation : int {
    Save = 0,
    AddIfAbsent = 1,
    ReplaceIfBindingMatches = 2,
    Load = 3,
    Remove = 4,
    RemoveIfBindingMatches = 5,
};

[[nodiscard]] bool isValidConfigurationValue(
    const std::string_view value) noexcept
{
    return !value.empty() &&
        value.size() <= MaximumConfigurationValueSize &&
        std::ranges::all_of(value, [](const char character) {
            const auto byte =
                static_cast<unsigned char>(character);
            return byte >= 0x21U && byte <= 0x7eU;
        });
}

[[nodiscard]] RecordError mapStatus(const JniStatus status) noexcept
{
    switch (status) {
    case JniStatus::None:
        return RecordError::None;
    case JniStatus::NotFound:
        return RecordError::NotFound;
    case JniStatus::AccessDenied:
        return RecordError::AccessDenied;
    case JniStatus::DecodeFailure:
        return RecordError::DecodeFailure;
    case JniStatus::InvalidRecord:
        return RecordError::InvalidRecord;
    case JniStatus::Conflict:
        return RecordError::Conflict;
    case JniStatus::StorageFailure:
        return RecordError::StorageFailure;
    }
    return RecordError::StorageFailure;
}

#if defined(__ANDROID__)
[[nodiscard]] jbyteArray makeByteArray(
    JNIEnv* environment,
    const std::span<const std::uint8_t> bytes)
{
    const auto length = static_cast<jsize>(bytes.size());
    jbyteArray array = environment->NewByteArray(length);
    if (array != nullptr && !bytes.empty()) {
        environment->SetByteArrayRegion(
            array,
            0,
            length,
            reinterpret_cast<const jbyte*>(bytes.data()));
    }
    return array;
}
#endif

} // namespace

class AndroidKeystoreRecordStore::Impl final {
public:
    Impl(
        std::string service,
        std::string account,
        const std::size_t maximumRecordSize)
        : service_(std::move(service)),
          account_(std::move(account)),
          maximumRecordSize_(maximumRecordSize)
    {
        if (!isValidConfigurationValue(service_) ||
            !isValidConfigurationValue(account_) ||
            maximumRecordSize_ == 0U ||
            maximumRecordSize_ > MaximumRecordSize) {
            throw std::invalid_argument(
                "invalid Android Keystore configuration");
        }
    }

    [[nodiscard]] RecordError save(
        const std::span<const std::uint8_t> record,
        const std::span<const std::uint8_t> binding) const
    {
        return write(Operation::Save, record, {}, binding);
    }

    [[nodiscard]] RecordError addIfAbsent(
        const std::span<const std::uint8_t> record,
        const std::span<const std::uint8_t> binding) const
    {
        return write(Operation::AddIfAbsent, record, {}, binding);
    }

    [[nodiscard]] RecordError replaceIfBindingMatches(
        const std::span<const std::uint8_t> record,
        const std::span<const std::uint8_t> expectedBinding,
        const std::span<const std::uint8_t> replacementBinding) const
    {
        return write(
            Operation::ReplaceIfBindingMatches,
            record,
            expectedBinding,
            replacementBinding);
    }

    [[nodiscard]] AndroidKeystoreRecordLoad load() const
    {
        auto result = transact(Operation::Load, {}, {}, {});
        if (!result) {
            return {.error = RecordError::DecodeFailure};
        }
        if (result->status != JniStatus::None) {
            return {.error = mapStatus(result->status)};
        }
        if (result->payload.empty()) {
            return {.error = RecordError::DecodeFailure};
        }
        return {
            .record = profile::SecretBytes(
                std::move(result->payload)),
            .error = RecordError::None,
        };
    }

    [[nodiscard]] RecordError remove() const
    {
        return mutation(Operation::Remove, {}, {}, {});
    }

    [[nodiscard]] RecordError removeIfBindingMatches(
        const std::span<const std::uint8_t> binding) const
    {
        if (!isValidBinding(binding)) {
            return RecordError::InvalidRecord;
        }
        return mutation(
            Operation::RemoveIfBindingMatches,
            {},
            binding,
            {});
    }

private:
    [[nodiscard]] static bool isValidBinding(
        const std::span<const std::uint8_t> binding) noexcept
    {
        return !binding.empty() &&
            binding.size() <= secret_service::MaximumBindingSize;
    }

    [[nodiscard]] RecordError write(
        const Operation operation,
        const std::span<const std::uint8_t> record,
        const std::span<const std::uint8_t> expectedBinding,
        const std::span<const std::uint8_t> replacementBinding) const
    {
        if (record.empty() || record.size() > maximumRecordSize_ ||
            !isValidBinding(replacementBinding) ||
            (operation == Operation::ReplaceIfBindingMatches &&
             !isValidBinding(expectedBinding))) {
            return RecordError::InvalidRecord;
        }
        return mutation(
            operation,
            record,
            expectedBinding,
            replacementBinding);
    }

    [[nodiscard]] RecordError mutation(
        const Operation operation,
        const std::span<const std::uint8_t> record,
        const std::span<const std::uint8_t> expectedBinding,
        const std::span<const std::uint8_t> replacementBinding) const
    {
        const auto result = transact(
            operation,
            record,
            expectedBinding,
            replacementBinding);
        if (!result) {
            return RecordError::DecodeFailure;
        }
        return mapStatus(result->status);
    }

    [[nodiscard]] std::optional<jni_protocol::Result> transact(
        const Operation operation,
        const std::span<const std::uint8_t> record,
        const std::span<const std::uint8_t> expectedBinding,
        const std::span<const std::uint8_t> replacementBinding) const
    {
#if defined(__ANDROID__)
        QJniEnvironment environment;
        JNIEnv* env = environment.jniEnv();
        const QJniObject context =
            QNativeInterface::QAndroidApplication::context();
        if (!context.isValid()) {
            __android_log_print(ANDROID_LOG_ERROR, "DevourStore",
                "code=330 op=%d status=2 context=0", static_cast<int>(operation));
            return jni_protocol::Result{
                .status = JniStatus::AccessDenied};
        }

        jclass storageClass = environment.findClass(
            "app/devour/client/DevourSecureRecordStore");
        jmethodID transactMethod = storageClass == nullptr
            ? nullptr
            : environment.findStaticMethod(
                  storageClass,
                  "transact",
                  "(Landroid/content/Context;Ljava/lang/String;"
                  "Ljava/lang/String;II[B[B[B)[B");
        const bool lookupFailed =
            environment.checkAndClearExceptions(
                QJniEnvironment::OutputMode::Silent);
        jstring service = env->NewStringUTF(service_.c_str());
        jstring account = env->NewStringUTF(account_.c_str());
        jbyteArray javaRecord = makeByteArray(env, record);
        jbyteArray javaExpected = makeByteArray(env, expectedBinding);
        jbyteArray javaReplacement =
            makeByteArray(env, replacementBinding);
        const bool allocationFailed = lookupFailed ||
            storageClass == nullptr ||
            transactMethod == nullptr || service == nullptr ||
            account == nullptr || javaRecord == nullptr ||
            javaExpected == nullptr || javaReplacement == nullptr;
        jbyteArray response = nullptr;
        if (!allocationFailed && !env->ExceptionCheck()) {
            response = static_cast<jbyteArray>(
                env->CallStaticObjectMethod(
                    storageClass,
                    transactMethod,
                    context.object<jobject>(),
                    service,
                    account,
                    static_cast<jint>(maximumRecordSize_),
                    static_cast<jint>(operation),
                    javaRecord,
                    javaExpected,
                    javaReplacement));
        }
        const bool callFailed =
            environment.checkAndClearExceptions(
                QJniEnvironment::OutputMode::Silent);
        const bool failed =
            allocationFailed || callFailed || response == nullptr;

        const std::size_t maximumPayload =
            operation == Operation::Load ? maximumRecordSize_ : 0U;
        const std::size_t maximumResponse =
            jni_protocol::ResultEnvelopeHeaderSize + maximumPayload;
        bool invalidResponseSize = false;
        std::vector<std::uint8_t> encoded;
        if (!failed) {
            const jsize length = env->GetArrayLength(response);
            if (length <= 0 ||
                static_cast<std::size_t>(length) >
                    maximumResponse) {
                invalidResponseSize = true;
            } else {
                encoded.resize(static_cast<std::size_t>(length));
                env->GetByteArrayRegion(
                    response,
                    0,
                    length,
                    reinterpret_cast<jbyte*>(encoded.data()));
            }
        }
        if (response != nullptr) {
            env->DeleteLocalRef(response);
        }
        if (javaReplacement != nullptr) {
            env->DeleteLocalRef(javaReplacement);
        }
        if (javaExpected != nullptr) {
            env->DeleteLocalRef(javaExpected);
        }
        if (javaRecord != nullptr) {
            env->DeleteLocalRef(javaRecord);
        }
        if (account != nullptr) {
            env->DeleteLocalRef(account);
        }
        if (service != nullptr) {
            env->DeleteLocalRef(service);
        }
        const bool copyFailed =
            environment.checkAndClearExceptions(
                QJniEnvironment::OutputMode::Silent);
        if (failed || copyFailed || invalidResponseSize) {
            __android_log_print(ANDROID_LOG_ERROR, "DevourStore",
                "code=331 op=%d allocation=%d call=%d copy=%d size=%d",
                static_cast<int>(operation), allocationFailed ? 1 : 0, callFailed ? 1 : 0,
                copyFailed ? 1 : 0, invalidResponseSize ? 1 : 0);
            return jni_protocol::Result{
                .status = JniStatus::AccessDenied};
        }
        auto decoded =
            jni_protocol::decodeResult(encoded, maximumPayload);
        if (!decoded || (decoded->status != JniStatus::None && decoded->status != JniStatus::NotFound)) {
            __android_log_print(ANDROID_LOG_WARN, "DevourStore",
                "code=332 op=%d status=%d", static_cast<int>(operation),
                decoded ? static_cast<int>(decoded->status) : -1);
        }
        profile::secureWipe(
            std::span<std::uint8_t>(encoded));
        return decoded;
#else
        static_cast<void>(operation);
        static_cast<void>(record);
        static_cast<void>(expectedBinding);
        static_cast<void>(replacementBinding);
        return jni_protocol::Result{
            .status = JniStatus::AccessDenied};
#endif
    }

    std::string service_;
    std::string account_;
    std::size_t maximumRecordSize_;
};

AndroidKeystoreRecordStore::AndroidKeystoreRecordStore(
    std::string service,
    std::string account,
    const std::size_t maximumRecordSize)
    : impl_(std::make_unique<Impl>(
          std::move(service),
          std::move(account),
          maximumRecordSize))
{
}

AndroidKeystoreRecordStore::~AndroidKeystoreRecordStore() = default;

AndroidKeystoreRecordError AndroidKeystoreRecordStore::save(
    const std::span<const std::uint8_t> record,
    const std::span<const std::uint8_t> binding) const
{
    return impl_->save(record, binding);
}

AndroidKeystoreRecordError AndroidKeystoreRecordStore::addIfAbsent(
    const std::span<const std::uint8_t> record,
    const std::span<const std::uint8_t> binding) const
{
    return impl_->addIfAbsent(record, binding);
}

AndroidKeystoreRecordError
AndroidKeystoreRecordStore::replaceIfBindingMatches(
    const std::span<const std::uint8_t> record,
    const std::span<const std::uint8_t> expectedBinding,
    const std::span<const std::uint8_t> replacementBinding) const
{
    return impl_->replaceIfBindingMatches(
        record, expectedBinding, replacementBinding);
}

AndroidKeystoreRecordLoad AndroidKeystoreRecordStore::load() const
{
    return impl_->load();
}

AndroidKeystoreRecordError AndroidKeystoreRecordStore::remove() const
{
    return impl_->remove();
}

AndroidKeystoreRecordError
AndroidKeystoreRecordStore::removeIfBindingMatches(
    const std::span<const std::uint8_t> binding) const
{
    return impl_->removeIfBindingMatches(binding);
}

} // namespace devour::client::android_secure

#endif
