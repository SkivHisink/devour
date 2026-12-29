#include "agent/android/AndroidVpnServiceBridge.h"

#if defined(__ANDROID__) || defined(DEVOUR_ANDROID_VPN_HOST_CONTRACT)

#if defined(__ANDROID__)
#include <QCoreApplication>
#include <QJniEnvironment>
#include <QJniObject>
#include <jni.h>
#endif

#include "agent/mobile/MobileStageProfileActivation.h"
#include "agent/mobile/MobileProtocolHandoff.h"
#include "agent/mobile/MobileWireGuardHandoff.h"

#include <array>
#include <cstdint>
#include <span>
#include <vector>

namespace devour::agent::android_vpn {
namespace {

[[nodiscard]] protocol::Snapshot unavailableSnapshot() noexcept
{
    return {
        .status = protocol::Status::ServiceUnavailable,
        .state = protocol::State::Unavailable,
    };
}

[[nodiscard]] protocol::Snapshot invalidRequestSnapshot() noexcept
{
    return {
        .status = protocol::Status::InvalidRequest,
        .state = protocol::State::Unavailable,
    };
}

#if defined(__ANDROID__)
void wipeJavaArray(
    JNIEnv* env,
    const jbyteArray array,
    const jsize length) noexcept
{
    if (env == nullptr || array == nullptr || length <= 0) {
        return;
    }
    constexpr std::array<jbyte, 4096U> Zeros{};
    for (jsize offset = 0; offset < length;) {
        const jsize count = (std::min)(length - offset, static_cast<jsize>(Zeros.size()));
        env->SetByteArrayRegion(array, offset, count, Zeros.data());
        if (env->ExceptionCheck()) { env->ExceptionClear(); return; }
        offset += count;
    }
}

[[nodiscard]] protocol::Snapshot decodeJavaResponse(
    QJniEnvironment& environment,
    JNIEnv* env,
    const jbyteArray response) noexcept
{
    if (response == nullptr) {
        return unavailableSnapshot();
    }
    const jsize length = env->GetArrayLength(response);
    if (environment.checkAndClearExceptions(
            QJniEnvironment::OutputMode::Silent) ||
        length != static_cast<jsize>(protocol::ResponseEnvelopeSize)) {
        env->DeleteLocalRef(response);
        return unavailableSnapshot();
    }
    std::array<std::uint8_t, protocol::ResponseEnvelopeSize> encoded{};
    env->GetByteArrayRegion(
        response,
        0,
        length,
        reinterpret_cast<jbyte*>(encoded.data()));
    const bool readFailed = environment.checkAndClearExceptions(
        QJniEnvironment::OutputMode::Silent);
    env->DeleteLocalRef(response);
    return readFailed
        ? unavailableSnapshot()
        : protocol::decodeResponse(encoded).value_or(
              unavailableSnapshot());
}

[[nodiscard]] protocol::Snapshot callOwnedRequest(
    const char* method, const std::span<const std::uint8_t> bytes) noexcept
{
    QJniEnvironment environment;
    JNIEnv* env = environment.jniEnv();
    const QJniObject context = QNativeInterface::QAndroidApplication::context();
    if (!context.isValid()) return unavailableSnapshot();
    const jclass bridgeClass = environment.findClass("app/devour/client/DevourVpnServiceContract");
    const jmethodID request = bridgeClass == nullptr ? nullptr :
        environment.findStaticMethod(bridgeClass, method, "(Landroid/content/Context;[B)[B");
    if (environment.checkAndClearExceptions(QJniEnvironment::OutputMode::Silent) || !request)
        return unavailableSnapshot();
    const auto length = static_cast<jsize>(bytes.size());
    const jbyteArray payload = env->NewByteArray(length);
    if (environment.checkAndClearExceptions(QJniEnvironment::OutputMode::Silent) || !payload)
        return unavailableSnapshot();
    env->SetByteArrayRegion(payload, 0, length, reinterpret_cast<const jbyte*>(bytes.data()));
    if (environment.checkAndClearExceptions(QJniEnvironment::OutputMode::Silent)) {
        wipeJavaArray(env, payload, length);
        env->DeleteLocalRef(payload);
        return unavailableSnapshot();
    }
    const auto response = static_cast<jbyteArray>(env->CallStaticObjectMethod(
        bridgeClass, request, context.object<jobject>(), payload));
    const bool failed = environment.checkAndClearExceptions(QJniEnvironment::OutputMode::Silent);
    // Java consumes/wipes its byte[] on every path, including Binder failures.
    // No handoff is persisted or copied into an Intent/string.
    env->DeleteLocalRef(payload);
    if (failed) {
        if (response) env->DeleteLocalRef(response);
        return unavailableSnapshot();
    }
    return decodeJavaResponse(environment, env, response);
}
#endif

} // namespace

protocol::Snapshot AndroidVpnServiceBridge::query() const
{
    return transact(Operation::Query);
}

protocol::Snapshot AndroidVpnServiceBridge::requestConsent() const
{
    return transact(Operation::RequestConsent);
}

protocol::Snapshot AndroidVpnServiceBridge::requestPreparedStart(
    profile::SecretBytes handoff,
    profile::SecretBytes routeToken) const
{
    if (handoff.size() < mobile::MobileProtocolHandoffHeaderSize ||
        handoff.size() > mobile::MaximumMobileProtocolHandoffBytes ||
        routeToken.size() != mobile::MobileRouteTokenBytes) {
        return invalidRequestSnapshot();
    }
#if defined(__ANDROID__)
    QJniEnvironment environment;
    JNIEnv* env = environment.jniEnv();
    const QJniObject context =
        QNativeInterface::QAndroidApplication::context();
    if (!context.isValid()) {
        return unavailableSnapshot();
    }

    // findClass returns Qt's cached global reference, not a local JNI ref.
    // Its lifetime belongs to Qt; deleting it as local corrupts ART's table.
    jclass bridgeClass = environment.findClass(
        "app/devour/client/DevourVpnServiceContract");
    jmethodID requestMethod = bridgeClass == nullptr
        ? nullptr
        : environment.findStaticMethod(
              bridgeClass,
              "requestPreparedStart",
              "(Landroid/content/Context;[B[B)[B");
    const bool lookupFailed = environment.checkAndClearExceptions(
        QJniEnvironment::OutputMode::Silent);
    if (lookupFailed || bridgeClass == nullptr || requestMethod == nullptr) {
        return unavailableSnapshot();
    }

    const auto handoffLength = static_cast<jsize>(handoff.size());
    const auto tokenLength = static_cast<jsize>(routeToken.size());
    jbyteArray javaHandoff = env->NewByteArray(handoffLength);
    jbyteArray javaRouteToken = env->NewByteArray(tokenLength);
    if (javaHandoff == nullptr || javaRouteToken == nullptr ||
        environment.checkAndClearExceptions(
            QJniEnvironment::OutputMode::Silent)) {
        wipeJavaArray(env, javaHandoff, handoffLength);
        wipeJavaArray(env, javaRouteToken, tokenLength);
        if (javaHandoff != nullptr) {
            env->DeleteLocalRef(javaHandoff);
        }
        if (javaRouteToken != nullptr) {
            env->DeleteLocalRef(javaRouteToken);
        }
        return unavailableSnapshot();
    }
    env->SetByteArrayRegion(
        javaHandoff,
        0,
        handoffLength,
        reinterpret_cast<const jbyte*>(handoff.bytes().data()));
    env->SetByteArrayRegion(
        javaRouteToken,
        0,
        tokenLength,
        reinterpret_cast<const jbyte*>(routeToken.bytes().data()));
    if (environment.checkAndClearExceptions(
            QJniEnvironment::OutputMode::Silent)) {
        wipeJavaArray(env, javaHandoff, handoffLength);
        wipeJavaArray(env, javaRouteToken, tokenLength);
        env->DeleteLocalRef(javaHandoff);
        env->DeleteLocalRef(javaRouteToken);
        return unavailableSnapshot();
    }

    jbyteArray response = static_cast<jbyteArray>(
        env->CallStaticObjectMethod(
            bridgeClass,
            requestMethod,
            context.object<jobject>(),
            javaHandoff,
            javaRouteToken));
    // The Java method consumes or wipes both arrays on every return path. Do
    // not zero them here: the process-local registry may own javaHandoff.
    env->DeleteLocalRef(javaHandoff);
    env->DeleteLocalRef(javaRouteToken);
    const bool callFailed = environment.checkAndClearExceptions(
        QJniEnvironment::OutputMode::Silent);
    if (callFailed) {
        if (response != nullptr) {
            env->DeleteLocalRef(response);
        }
        return unavailableSnapshot();
    }
    return decodeJavaResponse(environment, env, response);
#else
    return unavailableSnapshot();
#endif
}

protocol::Snapshot AndroidVpnServiceBridge::requestStart() const
{
    return transact(Operation::Start);
}

protocol::Snapshot AndroidVpnServiceBridge::requestPreparedPlan(profile::SecretBytes plan) const
{
    if (plan.size() < 16U || plan.size() > protocol::MaximumPreparedPlanBytes)
        return invalidRequestSnapshot();
#if defined(__ANDROID__)
    return callOwnedRequest("requestPreparedPlan", plan.bytes());
#else
    return unavailableSnapshot();
#endif
}

void AndroidVpnServiceBridge::clearUserStop(const std::uint64_t epoch) const
{
#if defined(__ANDROID__)
    std::array<std::uint8_t, 8U> bytes{};
    for (unsigned index = 0U; index < bytes.size(); ++index)
        bytes[index] = static_cast<std::uint8_t>(epoch >> (8U * index));
    (void)callOwnedRequest("clearUserStop", bytes);
#else
    (void)epoch;
#endif
}

std::optional<protocol::OwnedSnapshot> AndroidVpnServiceBridge::queryOwnedSession() const
{
#if defined(__ANDROID__)
    QJniEnvironment environment;
    JNIEnv* env = environment.jniEnv();
    const QJniObject context = QNativeInterface::QAndroidApplication::context();
    if (!context.isValid()) return std::nullopt;
    const jclass bridgeClass = environment.findClass("app/devour/client/DevourVpnServiceContract");
    const jmethodID query = bridgeClass == nullptr ? nullptr : environment.findStaticMethod(
        bridgeClass, "queryOwnedSession", "(Landroid/content/Context;)[B");
    if (environment.checkAndClearExceptions(QJniEnvironment::OutputMode::Silent) || !query)
        return std::nullopt;
    const auto response = static_cast<jbyteArray>(env->CallStaticObjectMethod(
        bridgeClass, query, context.object<jobject>()));
    if (environment.checkAndClearExceptions(QJniEnvironment::OutputMode::Silent) || !response) {
        if (response) env->DeleteLocalRef(response);
        return std::nullopt;
    }
    const jsize size = env->GetArrayLength(response);
    if (environment.checkAndClearExceptions(QJniEnvironment::OutputMode::Silent) ||
        (size != static_cast<jsize>(protocol::OwnedResponseEnvelopeSize) &&
         size != static_cast<jsize>(protocol::LegacyOwnedResponseEnvelopeSize))) {
        env->DeleteLocalRef(response);
        return std::nullopt;
    }
    std::array<std::uint8_t, protocol::OwnedResponseEnvelopeSize> bytes{};
    env->GetByteArrayRegion(response, 0, size, reinterpret_cast<jbyte*>(bytes.data()));
    const bool failed = environment.checkAndClearExceptions(QJniEnvironment::OutputMode::Silent);
    env->DeleteLocalRef(response);
    return failed ? std::nullopt : protocol::decodeOwnedResponse(
        std::span<const std::uint8_t>(bytes).first(static_cast<std::size_t>(size)));
#else
    return std::nullopt;
#endif
}

protocol::Snapshot AndroidVpnServiceBridge::requestOwnedStop(const protocol::OwnedSnapshot& expected) const
{
    const auto bytes = protocol::encodeOwnedResponse(expected);
    if (bytes.empty()) return invalidRequestSnapshot();
#if defined(__ANDROID__)
    return callOwnedRequest("requestOwnedStop", bytes);
#else
    return unavailableSnapshot();
#endif
}

protocol::Snapshot AndroidVpnServiceBridge::requestStop() const
{
    return transact(Operation::Stop);
}

protocol::Snapshot AndroidVpnServiceBridge::transact(
    const Operation operation) const
{
#if defined(__ANDROID__)
    QJniEnvironment environment;
    JNIEnv* env = environment.jniEnv();
    const QJniObject context =
        QNativeInterface::QAndroidApplication::context();
    if (!context.isValid()) {
        return unavailableSnapshot();
    }

    jclass bridgeClass = environment.findClass(
        "app/devour/client/DevourVpnServiceContract");
    jmethodID transactMethod = bridgeClass == nullptr
        ? nullptr
        : environment.findStaticMethod(
              bridgeClass,
              "transact",
              "(Landroid/content/Context;I)[B");
    const bool lookupFailed = environment.checkAndClearExceptions(
        QJniEnvironment::OutputMode::Silent);
    if (lookupFailed || bridgeClass == nullptr ||
        transactMethod == nullptr) {
        return unavailableSnapshot();
    }

    jbyteArray response = static_cast<jbyteArray>(
        env->CallStaticObjectMethod(
            bridgeClass,
            transactMethod,
            context.object<jobject>(),
            static_cast<jint>(operation)));
    const bool callFailed = environment.checkAndClearExceptions(
        QJniEnvironment::OutputMode::Silent);
    if (callFailed || response == nullptr) {
        if (response != nullptr) {
            env->DeleteLocalRef(response);
        }
        return unavailableSnapshot();
    }

    const jsize length = env->GetArrayLength(response);
    if (environment.checkAndClearExceptions(
            QJniEnvironment::OutputMode::Silent) ||
        length != static_cast<jsize>(protocol::ResponseEnvelopeSize)) {
        env->DeleteLocalRef(response);
        return unavailableSnapshot();
    }

    std::vector<std::uint8_t> encoded(protocol::ResponseEnvelopeSize);
    env->GetByteArrayRegion(
        response,
        0,
        length,
        reinterpret_cast<jbyte*>(encoded.data()));
    const bool readFailed = environment.checkAndClearExceptions(
        QJniEnvironment::OutputMode::Silent);
    env->DeleteLocalRef(response);
    if (readFailed) {
        return unavailableSnapshot();
    }

    const auto decoded = protocol::decodeResponse(encoded);
    return decoded.value_or(unavailableSnapshot());
#else
    static_cast<void>(operation);
    return unavailableSnapshot();
#endif
}

} // namespace devour::agent::android_vpn

#endif
