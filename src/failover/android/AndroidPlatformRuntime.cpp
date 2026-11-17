#include "failover/android/AndroidPlatformRuntime.h"

#if defined(__ANDROID__) || \
    defined(DEVOUR_ANDROID_RUNTIME_HOST_CONTRACT)

#if defined(__ANDROID__)
#include <QCoreApplication>
#include <QJniEnvironment>
#include <QJniObject>
#include <jni.h>
#include <android/log.h>
#endif

#include "agent/android/AndroidEndpointPreparationProtocol.h"
#include "profile/SecretBytes.h"

#include <algorithm>
#include <array>
#include <bit>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <mutex>
#include <stdexcept>
#include <string>
#include <thread>
#include <utility>
#include <vector>

namespace devour::failover::android_runtime {
namespace {

namespace endpoint_protocol =
    agent::android_endpoint::protocol;

constexpr std::size_t MaximumNamespaceSize = 255U;

[[nodiscard]] bool isValidNamespace(
    const std::string_view value) noexcept
{
    return !value.empty() && value.size() <= MaximumNamespaceSize &&
        std::ranges::all_of(value, [](const char character) {
            const auto byte = static_cast<unsigned char>(character);
            return byte >= 0x21U && byte <= 0x7eU;
        });
}

[[nodiscard]] std::string hexDigest(
    const std::array<std::uint8_t, protocol::DigestSize>& digest)
{
    constexpr std::array<char, 16> Hex{
        '0', '1', '2', '3', '4', '5', '6', '7',
        '8', '9', 'a', 'b', 'c', 'd', 'e', 'f',
    };
    std::string encoded;
    encoded.reserve(digest.size() * 2U);
    for (const std::uint8_t byte : digest) {
        encoded.push_back(Hex[(byte >> 4U) & 0x0fU]);
        encoded.push_back(Hex[byte & 0x0fU]);
    }
    return encoded;
}

[[nodiscard]] FailoverControllerLeaseStatus mapLeaseStatus(
    const protocol::Status status) noexcept
{
    switch (status) {
    case protocol::Status::Success:
        return FailoverControllerLeaseStatus::Acquired;
    case protocol::Status::Contended:
        return FailoverControllerLeaseStatus::Contended;
    case protocol::Status::Unavailable:
    case protocol::Status::Failure:
        return FailoverControllerLeaseStatus::Failure;
    }
    return FailoverControllerLeaseStatus::Failure;
}

class WipeVectorOnExit final {
public:
    explicit WipeVectorOnExit(
        std::vector<std::uint8_t>& bytes) noexcept
        : bytes_(bytes)
    {
    }

    WipeVectorOnExit(const WipeVectorOnExit&) = delete;
    WipeVectorOnExit& operator=(const WipeVectorOnExit&) = delete;

    ~WipeVectorOnExit()
    {
        profile::secureWipe(bytes_);
    }

private:
    std::vector<std::uint8_t>& bytes_;
};

template<std::size_t Size>
class WipeArrayOnExit final {
public:
    explicit WipeArrayOnExit(
        std::array<std::uint8_t, Size>& bytes) noexcept
        : bytes_(bytes)
    {
    }

    WipeArrayOnExit(const WipeArrayOnExit&) = delete;
    WipeArrayOnExit& operator=(const WipeArrayOnExit&) = delete;

    ~WipeArrayOnExit()
    {
        profile::secureWipe(bytes_);
    }

private:
    std::array<std::uint8_t, Size>& bytes_;
};

class AndroidEndpointPreparationBridge final {
public:
    [[nodiscard]] endpoint_protocol::Response prepare(
        const std::uint64_t monitorToken,
        const std::uint64_t generation,
        const agent::WireGuardEndpoint& signedEndpoint,
        const std::optional<std::string_view> hostname) const noexcept
    {
#if defined(__ANDROID__)
        try {
            endpoint_protocol::Request request{
                .signedEndpoint = signedEndpoint,
            };
            if (hostname.has_value()) {
                request.hostname.emplace(*hostname);
            }
            auto encodedRequest = endpoint_protocol::encodeRequest(request);
            WipeVectorOnExit wipeRequest(encodedRequest);
            if (encodedRequest.empty()) {
                return endpoint_protocol::failureResponse();
            }

            QJniEnvironment environment;
            JNIEnv* env = environment.jniEnv();
            const QJniObject context =
                QNativeInterface::QAndroidApplication::context();
            if (!context.isValid()) {
                return endpoint_protocol::failureResponse();
            }
            // Qt owns the cached global class reference returned by findClass.
            jclass runtimeClass = environment.findClass(
                "app/devour/client/DevourAndroidPlatformRuntime");
            jmethodID prepareMethod = runtimeClass == nullptr
                ? nullptr
                : environment.findStaticMethod(
                      runtimeClass,
                      "prepareEndpoint",
                      "(Landroid/content/Context;JJ[B)[B");
            const bool lookupFailed =
                environment.checkAndClearExceptions(
                    QJniEnvironment::OutputMode::Silent);
            jbyteArray javaRequest = env->NewByteArray(
                static_cast<jsize>(encodedRequest.size()));
            if (lookupFailed || runtimeClass == nullptr ||
                prepareMethod == nullptr || javaRequest == nullptr ||
                env->ExceptionCheck()) {
                if (javaRequest != nullptr) {
                    env->DeleteLocalRef(javaRequest);
                }
                (void)environment.checkAndClearExceptions(
                    QJniEnvironment::OutputMode::Silent);
                return endpoint_protocol::failureResponse();
            }
            env->SetByteArrayRegion(
                javaRequest,
                0,
                static_cast<jsize>(encodedRequest.size()),
                reinterpret_cast<const jbyte*>(encodedRequest.data()));
            if (environment.checkAndClearExceptions(
                    QJniEnvironment::OutputMode::Silent)) {
                env->DeleteLocalRef(javaRequest);
                return endpoint_protocol::failureResponse();
            }

            static_assert(sizeof(jlong) == sizeof(std::uint64_t));
            jbyteArray response = static_cast<jbyteArray>(
                env->CallStaticObjectMethod(
                    runtimeClass,
                    prepareMethod,
                    context.object<jobject>(),
                    std::bit_cast<jlong>(monitorToken),
                    std::bit_cast<jlong>(generation),
                    javaRequest));
            env->DeleteLocalRef(javaRequest);
            const bool callFailed =
                environment.checkAndClearExceptions(
                    QJniEnvironment::OutputMode::Silent);
            if (callFailed || response == nullptr) {
                if (response != nullptr) {
                    env->DeleteLocalRef(response);
                }
                return endpoint_protocol::failureResponse();
            }
            const jsize length = env->GetArrayLength(response);
            if (length !=
                static_cast<jsize>(endpoint_protocol::ResponseSize)) {
                env->DeleteLocalRef(response);
                (void)environment.checkAndClearExceptions(
                    QJniEnvironment::OutputMode::Silent);
                return endpoint_protocol::failureResponse();
            }
            std::vector<std::uint8_t> encodedResponse(
                endpoint_protocol::ResponseSize);
            WipeVectorOnExit wipeResponse(encodedResponse);
            env->GetByteArrayRegion(
                response,
                0,
                length,
                reinterpret_cast<jbyte*>(encodedResponse.data()));
            const std::array<jbyte, endpoint_protocol::ResponseSize>
                clearedResponse{};
            env->SetByteArrayRegion(
                response,
                0,
                length,
                clearedResponse.data());
            env->DeleteLocalRef(response);
            if (environment.checkAndClearExceptions(
                    QJniEnvironment::OutputMode::Silent)) {
                return endpoint_protocol::failureResponse();
            }
            return endpoint_protocol::decodeResponse(encodedResponse)
                .value_or(endpoint_protocol::failureResponse());
        } catch (...) {
            return endpoint_protocol::failureResponse();
        }
#else
        static_cast<void>(monitorToken);
        static_cast<void>(generation);
        static_cast<void>(signedEndpoint);
        static_cast<void>(hostname);
        return endpoint_protocol::failureResponse();
#endif
    }
};

} // namespace

protocol::Response AndroidPlatformRuntimeBridge::transact(
    const protocol::Operation operation,
    const std::uint64_t token,
    const std::uint64_t generation,
    const std::string_view stateNamespace) const noexcept
{
#if defined(__ANDROID__)
    try {
        QJniEnvironment environment;
        JNIEnv* env = environment.jniEnv();
        const QJniObject context =
            QNativeInterface::QAndroidApplication::context();
        if (!context.isValid()) {
            return protocol::failureResponse(operation);
        }

        jclass runtimeClass = environment.findClass(
            "app/devour/client/DevourAndroidPlatformRuntime");
        jmethodID transactMethod = runtimeClass == nullptr
            ? nullptr
            : environment.findStaticMethod(
                  runtimeClass,
                  "transact",
                  "(Landroid/content/Context;IJJ"
                  "Ljava/lang/String;)[B");
        const bool lookupFailed =
            environment.checkAndClearExceptions(
                QJniEnvironment::OutputMode::Silent);

        const std::string namespaceCopy(stateNamespace);
        jstring javaNamespace =
            env->NewStringUTF(namespaceCopy.c_str());
        if (lookupFailed || runtimeClass == nullptr ||
            transactMethod == nullptr || javaNamespace == nullptr ||
            env->ExceptionCheck()) {
            if (javaNamespace != nullptr) {
                env->DeleteLocalRef(javaNamespace);
            }
            (void)environment.checkAndClearExceptions(
                QJniEnvironment::OutputMode::Silent);
            return protocol::failureResponse(operation);
        }

        static_assert(sizeof(jlong) == sizeof(std::uint64_t));
        const jlong javaToken = std::bit_cast<jlong>(token);
        const jlong javaGeneration =
            std::bit_cast<jlong>(generation);
        jbyteArray response = static_cast<jbyteArray>(
            env->CallStaticObjectMethod(
                runtimeClass,
                transactMethod,
                context.object<jobject>(),
                static_cast<jint>(operation),
                javaToken,
                javaGeneration,
                javaNamespace));
        env->DeleteLocalRef(javaNamespace);
        const bool callFailed =
            environment.checkAndClearExceptions(
                QJniEnvironment::OutputMode::Silent);
        if (callFailed || response == nullptr) {
            if (response != nullptr) {
                env->DeleteLocalRef(response);
            }
            return protocol::failureResponse(operation);
        }

        const jsize length = env->GetArrayLength(response);
        if (length != static_cast<jsize>(protocol::ResponseSize)) {
            env->DeleteLocalRef(response);
            (void)environment.checkAndClearExceptions(
                QJniEnvironment::OutputMode::Silent);
            return protocol::failureResponse(operation);
        }
        std::vector<std::uint8_t> encoded(protocol::ResponseSize);
        env->GetByteArrayRegion(
            response,
            0,
            length,
            reinterpret_cast<jbyte*>(encoded.data()));
        env->DeleteLocalRef(response);
        const bool copyFailed =
            environment.checkAndClearExceptions(
                QJniEnvironment::OutputMode::Silent);
        if (copyFailed) {
            return protocol::failureResponse(operation);
        }
        const auto decoded =
            protocol::decodeResponse(encoded, operation);
        return decoded.value_or(
            protocol::failureResponse(operation));
    } catch (...) {
        return protocol::failureResponse(operation);
    }
#else
    static_cast<void>(token);
    static_cast<void>(generation);
    static_cast<void>(stateNamespace);
    return protocol::failureResponse(operation);
#endif
}

AndroidFailoverControllerLease::AndroidFailoverControllerLease(
    std::string stateNamespace)
    : stateNamespace_(std::move(stateNamespace))
{
    if (!isValidNamespace(stateNamespace_)) {
        throw std::invalid_argument(
            "invalid Android failover-controller namespace");
    }
    (void)tryAcquire();
}

AndroidFailoverControllerLease::~AndroidFailoverControllerLease()
{
    if (token_ != 0U) {
        (void)bridge_.transact(
            protocol::Operation::LeaseRelease,
            token_);
        token_ = 0U;
    }
}

FailoverControllerLeaseStatus
AndroidFailoverControllerLease::tryAcquire() noexcept
{
    const protocol::Operation operation = token_ == 0U
        ? protocol::Operation::LeaseAcquire
        : protocol::Operation::LeaseStatus;
    const auto response = bridge_.transact(
        operation,
        token_,
        0U,
        operation == protocol::Operation::LeaseAcquire
            ? std::string_view(stateNamespace_)
            : std::string_view{});
    status_ = mapLeaseStatus(response.status);
    if (status_ == FailoverControllerLeaseStatus::Acquired &&
        response.token != 0U &&
        (token_ == 0U || response.token == token_)) {
        token_ = response.token;
        return status_;
    }
    token_ = 0U;
    if (status_ == FailoverControllerLeaseStatus::Acquired) {
        status_ = FailoverControllerLeaseStatus::Failure;
    }
    return status_;
}

FailoverControllerLeaseStatus
AndroidFailoverControllerLease::status() const noexcept
{
    return status_;
}

class AndroidNetworkRuntime::Impl final {
public:
#if defined(DEVOUR_ANDROID_RUNTIME_HOST_CONTRACT) && !defined(__ANDROID__)
    explicit Impl(std::shared_ptr<IAndroidNetworkRuntimeTestTransport> transport = {}) noexcept
        : testTransport_(std::move(transport))
#else
    Impl() noexcept
#endif
    {
        const auto response = transact(
            protocol::Operation::MonitorStart);
        if (response.status == protocol::Status::Success &&
            response.token != 0U) {
            token_ = response.token;
            generation_ = response.generation;
            healthy_ = true;
        }
    }

    ~Impl()
    {
        std::scoped_lock lock(mutex_);
        healthy_ = false;
        if (token_ != 0U) {
            (void)transact(
                protocol::Operation::MonitorStop,
                token_);
            token_ = 0U;
        }
    }

    [[nodiscard]] bool healthy() const noexcept
    {
        std::scoped_lock lock(mutex_);
        return healthy_;
    }

    [[nodiscard]] NetworkScopeResult currentScope() noexcept
    {
        std::scoped_lock lock(mutex_);
        if (!healthy_ || token_ == 0U) {
            return {};
        }
        const auto response = transact(
            protocol::Operation::NetworkScope,
            token_,
            generation_);
        if ((response.status != protocol::Status::Success &&
             response.status != protocol::Status::Unavailable) ||
            response.token != token_ ||
            response.generation < generation_) {
            healthy_ = false;
            return {};
        }
        generation_ = response.generation;
        if (response.status == protocol::Status::Unavailable) {
            return {
                .status = NetworkScopeStatus::Unavailable,
            };
        }
        return {
            .status = NetworkScopeStatus::Available,
            .scopeId = hexDigest(response.digest),
        };
    }

    [[nodiscard]] NetworkChangeEvents consumeEvents() noexcept
    {
        std::scoped_lock lock(mutex_);
        if (!healthy_ || token_ == 0U) {
            return {};
        }
        const auto response = transact(
            protocol::Operation::MonitorPoll,
            token_,
            generation_);
        const bool generationAdvanced =
            response.generation > generation_;
        const bool reportsNetworkChange =
            (response.flags & protocol::NetworkChangedFlag) != 0U;
        if (response.status != protocol::Status::Success ||
            response.token != token_ ||
            response.generation < generation_ ||
            generationAdvanced != reportsNetworkChange) {
            healthy_ = false;
            return {};
        }
        generation_ = response.generation;
        return {
            .networkChanged = reportsNetworkChange,
            .suspended =
                (response.flags & protocol::SuspendedFlag) != 0U,
            .resumed =
                (response.flags & protocol::ResumedFlag) != 0U,
        };
    }

    [[nodiscard]] std::optional<
        agent::mobile::MobileWireGuardEndpointPreparation>
    prepare(
        const agent::WireGuardEndpoint& signedEndpoint,
        const std::optional<std::string_view> hostname) noexcept
    {
        try {
            // This owner can be used only for endpoint preparation, without
            // the controller's event poller. Android callbacks may advance its
            // generation after MonitorStart; sample it immediately before
            // preparing rather than reusing that constructor-time generation.
            // Java still rejects any change during resolution/token issuance.
            // A freshly registered callback may not have delivered its first
            // capabilities yet. Wait only for that transient unavailable
            // state, with no runtime mutex held while callbacks arrive.
            const auto readinessDeadline = std::chrono::steady_clock::now() +
                std::chrono::milliseconds(500);
            auto scope = currentScope();
            while (scope.status == NetworkScopeStatus::Unavailable) {
                const auto now = std::chrono::steady_clock::now();
                if (now >= readinessDeadline) break;
                std::this_thread::sleep_until(std::min(readinessDeadline,
                    now + std::chrono::milliseconds(20)));
                scope = currentScope();
            }
            if (scope.status != NetworkScopeStatus::Available) {
#if defined(__ANDROID__)
                __android_log_print(ANDROID_LOG_WARN, "DevourVpn",
                    "code=180 event=endpoint_refused reason=mobile_underlay_unavailable");
#endif
                return std::nullopt;
            }
            std::uint64_t token = 0U;
            std::uint64_t generation = 0U;
            {
                std::scoped_lock lock(mutex_);
                if (!healthy_ || token_ == 0U) {
                    return std::nullopt;
                }
                token = token_;
                generation = generation_;
            }
            auto response = prepareEndpoint(
                token, generation, signedEndpoint, hostname);
            WipeArrayOnExit wipeToken(response.routeToken);
            {
                std::scoped_lock lock(mutex_);
                if (!healthy_ || token_ != token ||
                    generation_ != generation) {
                    return std::nullopt;
                }
                if (response.status == endpoint_protocol::Status::Failure) {
                    healthy_ = false;
                    return std::nullopt;
                }
            }
            if (response.status != endpoint_protocol::Status::Success) {
#if defined(__ANDROID__)
                __android_log_print(ANDROID_LOG_WARN, "DevourVpn",
                    "code=181 event=endpoint_refused reason=mobile_endpoint_generation_or_resolution status=%u",
                    static_cast<unsigned>(response.status));
#endif
                return std::nullopt;
            }
#if defined(__ANDROID__)
            __android_log_print(ANDROID_LOG_INFO, "DevourVpn",
                "code=182 event=endpoint_ready reason=none");
#endif
            return agent::mobile::MobileWireGuardEndpointPreparation{
                .address = response.address,
                .routeToken = profile::SecretBytes(
                    std::vector<std::uint8_t>(
                        response.routeToken.begin(),
                        response.routeToken.end())),
            };
        } catch (...) {
            return std::nullopt;
        }
    }

private:
    [[nodiscard]] protocol::Response transact(protocol::Operation operation,
        std::uint64_t token = 0U, std::uint64_t generation = 0U) noexcept
    {
#if defined(DEVOUR_ANDROID_RUNTIME_HOST_CONTRACT) && !defined(__ANDROID__)
        if (testTransport_) return testTransport_->transact(operation, token, generation);
#endif
        return bridge_.transact(operation, token, generation);
    }

    [[nodiscard]] endpoint_protocol::Response prepareEndpoint(
        const std::uint64_t token, const std::uint64_t generation,
        const agent::WireGuardEndpoint& endpoint,
        const std::optional<std::string_view> hostname) noexcept
    {
#if defined(DEVOUR_ANDROID_RUNTIME_HOST_CONTRACT) && !defined(__ANDROID__)
        if (testTransport_) return testTransport_->prepare(token, generation, endpoint, hostname);
#endif
        return endpointBridge_.prepare(token, generation, endpoint, hostname);
    }

#if defined(DEVOUR_ANDROID_RUNTIME_HOST_CONTRACT) && !defined(__ANDROID__)
    std::shared_ptr<IAndroidNetworkRuntimeTestTransport> testTransport_;
#endif
    AndroidPlatformRuntimeBridge bridge_;
    AndroidEndpointPreparationBridge endpointBridge_;
    mutable std::mutex mutex_;
    std::uint64_t token_{0U};
    std::uint64_t generation_{0U};
    bool healthy_{false};
};

AndroidNetworkRuntime::AndroidNetworkRuntime() noexcept
{
    try {
        impl_ = std::make_unique<Impl>();
    } catch (...) {
        impl_.reset();
    }
}

AndroidNetworkRuntime::~AndroidNetworkRuntime() = default;

#if defined(DEVOUR_ANDROID_RUNTIME_HOST_CONTRACT) && !defined(__ANDROID__)
AndroidNetworkRuntime::AndroidNetworkRuntime(
    std::shared_ptr<IAndroidNetworkRuntimeTestTransport> transport) noexcept
{
    try {
        impl_ = std::make_unique<Impl>(std::move(transport));
    } catch (...) {
        impl_.reset();
    }
}
#endif

bool AndroidNetworkRuntime::healthy() const noexcept
{
    return impl_ && impl_->healthy();
}

NetworkScopeResult AndroidNetworkRuntime::currentScope() noexcept
{
    return impl_ ? impl_->currentScope() : NetworkScopeResult{};
}

NetworkChangeEvents AndroidNetworkRuntime::consumeEvents() noexcept
{
    return impl_ ? impl_->consumeEvents() : NetworkChangeEvents{};
}

std::optional<agent::mobile::MobileWireGuardEndpointPreparation>
AndroidNetworkRuntime::prepare(
    const agent::WireGuardEndpoint& signedEndpoint,
    const std::optional<std::string_view> hostname) noexcept
{
    return impl_ ? impl_->prepare(signedEndpoint, hostname)
                 : std::nullopt;
}

AndroidNetworkScopeProvider::AndroidNetworkScopeProvider(
    std::shared_ptr<AndroidNetworkRuntime> runtime)
    : runtime_(std::move(runtime))
{
    if (!runtime_) {
        throw std::invalid_argument(
            "Android network runtime is required");
    }
}

NetworkScopeResult AndroidNetworkScopeProvider::currentScope()
{
    return runtime_->currentScope();
}

AndroidNetworkChangeMonitor::AndroidNetworkChangeMonitor(
    std::shared_ptr<AndroidNetworkRuntime> runtime)
    : runtime_(std::move(runtime))
{
    if (!runtime_) {
        throw std::invalid_argument(
            "Android network runtime is required");
    }
}

bool AndroidNetworkChangeMonitor::healthy() const noexcept
{
    return runtime_ && runtime_->healthy();
}

NetworkChangeEvents
AndroidNetworkChangeMonitor::consumeEvents() noexcept
{
    return runtime_ ? runtime_->consumeEvents()
                    : NetworkChangeEvents{};
}

std::optional<FailoverSessionTimePoint>
AndroidFailoverSessionTimeSource::sample() const noexcept
{
    const auto response = bridge_.transact(
        protocol::Operation::SessionTime);
    if (response.status != protocol::Status::Success) {
        return std::nullopt;
    }
    return FailoverSessionTimePoint{
        .sessionAnchorId = hexDigest(response.digest),
        .monotonicMilliseconds = response.monotonicMilliseconds,
    };
}

} // namespace devour::failover::android_runtime

#endif
