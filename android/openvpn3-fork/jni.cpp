#include "mobile/openvpn3-fork/DevourOpenVpn3Bridge.h"

#include <jni.h>

#include <cstdint>
#include <limits>
#include <memory>
#include <mutex>
#include <unordered_map>

namespace {

struct Context {
    JavaVM* vm{nullptr};
    jobject bridge{nullptr};
    jmethodID protectSocket{nullptr};
    jmethodID resetTunnel{nullptr};
    jmethodID setRemoteAddress{nullptr};
    jmethodID addAddress{nullptr};
    jmethodID rerouteGateway{nullptr};
    jmethodID addRoute{nullptr};
    jmethodID excludeRoute{nullptr};
    jmethodID addDnsServer{nullptr};
    jmethodID addSearchDomain{nullptr};
    jmethodID setMtu{nullptr};
    jmethodID setAllowFamily{nullptr};
    jmethodID establishTunnel{nullptr};
    jmethodID teardownTunnel{nullptr};
    jmethodID onNativeEvent{nullptr};
};

std::mutex ContextMutex;
std::unordered_map<std::int32_t, std::unique_ptr<Context>> Contexts;

class AttachedEnv final {
  public:
    explicit AttachedEnv(JavaVM* vm) : vm_(vm)
    {
        if (vm_ == nullptr) {
            return;
        }
        void* raw = nullptr;
        const jint status = vm_->GetEnv(&raw, JNI_VERSION_1_6);
        if (status == JNI_OK) {
            env_ = static_cast<JNIEnv*>(raw);
        } else if (status == JNI_EDETACHED) {
            JNIEnv* attachedEnvironment = nullptr;
            if (vm_->AttachCurrentThread(
                    &attachedEnvironment, nullptr) == JNI_OK) {
                env_ = attachedEnvironment;
                attached_ = true;
            }
        }
    }

    ~AttachedEnv()
    {
        if (attached_) {
            vm_->DetachCurrentThread();
        }
    }

    [[nodiscard]] JNIEnv* get() const noexcept { return env_; }

  private:
    JavaVM* vm_{nullptr};
    JNIEnv* env_{nullptr};
    bool attached_{false};
};

bool clearException(JNIEnv* env) noexcept
{
    if (env == nullptr || !env->ExceptionCheck()) {
        return false;
    }
    env->ExceptionClear();
    return true;
}

[[nodiscard]] int32_t callBoolean(
    Context* context,
    const jmethodID method,
    const auto... arguments) noexcept
{
    AttachedEnv attached(context == nullptr ? nullptr : context->vm);
    JNIEnv* env = attached.get();
    if (env == nullptr || context->bridge == nullptr || method == nullptr) {
        return 0;
    }
    const jboolean result =
        env->CallBooleanMethod(context->bridge, method, arguments...);
    return clearException(env) ? 0 : result == JNI_TRUE ? 1 : 0;
}

[[nodiscard]] jstring makeString(JNIEnv* env, const char* value) noexcept
{
    return env == nullptr || value == nullptr ? nullptr : env->NewStringUTF(value);
}

int32_t protectSocket(void* opaque, const int32_t socketFd)
{
    auto* context = static_cast<Context*>(opaque);
    return callBoolean(context, context->protectSocket, static_cast<jint>(socketFd));
}

int32_t resetTunnel(void* opaque)
{
    auto* context = static_cast<Context*>(opaque);
    return callBoolean(context, context->resetTunnel);
}

int32_t setRemote(void* opaque, const char* address, const int32_t ipv6)
{
    auto* context = static_cast<Context*>(opaque);
    AttachedEnv attached(context->vm);
    JNIEnv* env = attached.get();
    jstring text = makeString(env, address);
    if (text == nullptr) {
        clearException(env);
        return 0;
    }
    const jboolean result = env->CallBooleanMethod(
        context->bridge, context->setRemoteAddress, text,
        ipv6 != 0 ? JNI_TRUE : JNI_FALSE);
    env->DeleteLocalRef(text);
    return clearException(env) ? 0 : result == JNI_TRUE ? 1 : 0;
}

int32_t addAddress(
    void* opaque,
    const char* address,
    const int32_t prefixLength,
    const char* gateway,
    const int32_t ipv6,
    const int32_t net30)
{
    auto* context = static_cast<Context*>(opaque);
    AttachedEnv attached(context->vm);
    JNIEnv* env = attached.get();
    jstring addressText = makeString(env, address);
    jstring gatewayText = makeString(env, gateway == nullptr ? "" : gateway);
    if (addressText == nullptr || gatewayText == nullptr) {
        if (addressText != nullptr) env->DeleteLocalRef(addressText);
        if (gatewayText != nullptr) env->DeleteLocalRef(gatewayText);
        clearException(env);
        return 0;
    }
    const jboolean result = env->CallBooleanMethod(
        context->bridge, context->addAddress, addressText,
        static_cast<jint>(prefixLength), gatewayText,
        ipv6 != 0 ? JNI_TRUE : JNI_FALSE,
        net30 != 0 ? JNI_TRUE : JNI_FALSE);
    env->DeleteLocalRef(addressText);
    env->DeleteLocalRef(gatewayText);
    return clearException(env) ? 0 : result == JNI_TRUE ? 1 : 0;
}

int32_t rerouteGateway(
    void* opaque,
    const int32_t ipv4,
    const int32_t ipv6,
    const uint32_t flags)
{
    if (flags > static_cast<uint32_t>((std::numeric_limits<jint>::max)())) {
        return 0;
    }
    auto* context = static_cast<Context*>(opaque);
    return callBoolean(
        context, context->rerouteGateway,
        ipv4 != 0 ? JNI_TRUE : JNI_FALSE,
        ipv6 != 0 ? JNI_TRUE : JNI_FALSE, static_cast<jint>(flags));
}

int32_t route(
    Context* context,
    const jmethodID method,
    const char* address,
    const int32_t prefixLength,
    const int32_t metric,
    const int32_t ipv6)
{
    AttachedEnv attached(context->vm);
    JNIEnv* env = attached.get();
    jstring text = makeString(env, address);
    if (text == nullptr) {
        clearException(env);
        return 0;
    }
    const jboolean result = env->CallBooleanMethod(
        context->bridge, method, text, static_cast<jint>(prefixLength),
        static_cast<jint>(metric), ipv6 != 0 ? JNI_TRUE : JNI_FALSE);
    env->DeleteLocalRef(text);
    return clearException(env) ? 0 : result == JNI_TRUE ? 1 : 0;
}

int32_t addRoute(
    void* opaque,
    const char* address,
    const int32_t prefixLength,
    const int32_t metric,
    const int32_t ipv6)
{
    auto* context = static_cast<Context*>(opaque);
    return route(
        context, context->addRoute, address, prefixLength, metric, ipv6);
}

int32_t excludeRoute(
    void* opaque,
    const char* address,
    const int32_t prefixLength,
    const int32_t metric,
    const int32_t ipv6)
{
    auto* context = static_cast<Context*>(opaque);
    return route(
        context, context->excludeRoute, address, prefixLength, metric, ipv6);
}

int32_t callStringBoolean(
    void* opaque,
    const jmethodID Context::* member,
    const char* value)
{
    auto* context = static_cast<Context*>(opaque);
    AttachedEnv attached(context->vm);
    JNIEnv* env = attached.get();
    jstring text = makeString(env, value);
    if (text == nullptr) {
        clearException(env);
        return 0;
    }
    const jboolean result =
        env->CallBooleanMethod(context->bridge, context->*member, text);
    env->DeleteLocalRef(text);
    return clearException(env) ? 0 : result == JNI_TRUE ? 1 : 0;
}

int32_t addDns(void* opaque, const char* address)
{
    return callStringBoolean(opaque, &Context::addDnsServer, address);
}

int32_t addSearchDomain(void* opaque, const char* domain)
{
    return callStringBoolean(opaque, &Context::addSearchDomain, domain);
}

int32_t setMtu(void* opaque, const int32_t mtu)
{
    auto* context = static_cast<Context*>(opaque);
    return callBoolean(context, context->setMtu, static_cast<jint>(mtu));
}

int32_t setAllowFamily(
    void* opaque, const int32_t family, const int32_t allow)
{
    auto* context = static_cast<Context*>(opaque);
    return callBoolean(
        context, context->setAllowFamily, static_cast<jint>(family),
        allow != 0 ? JNI_TRUE : JNI_FALSE);
}

int32_t establish(void* opaque)
{
    auto* context = static_cast<Context*>(opaque);
    AttachedEnv attached(context->vm);
    JNIEnv* env = attached.get();
    if (env == nullptr) {
        return -1;
    }
    const jint result =
        env->CallIntMethod(context->bridge, context->establishTunnel);
    return clearException(env) ? -1 : static_cast<int32_t>(result);
}

void teardown(void* opaque, const int32_t disconnect)
{
    auto* context = static_cast<Context*>(opaque);
    AttachedEnv attached(context->vm);
    JNIEnv* env = attached.get();
    if (env == nullptr) {
        return;
    }
    env->CallVoidMethod(
        context->bridge, context->teardownTunnel,
        disconnect != 0 ? JNI_TRUE : JNI_FALSE);
    clearException(env);
}

void event(void* opaque, const int32_t eventCode)
{
    auto* context = static_cast<Context*>(opaque);
    AttachedEnv attached(context->vm);
    JNIEnv* env = attached.get();
    if (env == nullptr) {
        return;
    }
    env->CallVoidMethod(
        context->bridge, context->onNativeEvent,
        static_cast<jint>(eventCode));
    clearException(env);
}

constexpr rbov_callbacks Callbacks{
    .struct_size = sizeof(rbov_callbacks),
    .protect_socket = protectSocket,
    .tun_new = resetTunnel,
    .tun_set_remote = setRemote,
    .tun_add_address = addAddress,
    .tun_reroute_gateway = rerouteGateway,
    .tun_add_route = addRoute,
    .tun_exclude_route = excludeRoute,
    .tun_add_dns = addDns,
    .tun_add_search_domain = addSearchDomain,
    .tun_set_mtu = setMtu,
    .tun_set_allow_family = setAllowFamily,
    .tun_establish = establish,
    .tun_teardown = teardown,
    .event = event,
};

[[nodiscard]] std::unique_ptr<Context> makeContext(
    JNIEnv* env, jobject bridge) noexcept
{
    auto context = std::make_unique<Context>();
    if (env->GetJavaVM(&context->vm) != JNI_OK) {
        return nullptr;
    }
    context->bridge = env->NewGlobalRef(bridge);
    jclass type = env->GetObjectClass(bridge);
    if (context->bridge == nullptr || type == nullptr) {
        if (context->bridge != nullptr) env->DeleteGlobalRef(context->bridge);
        clearException(env);
        return nullptr;
    }
    context->protectSocket = env->GetMethodID(type, "protectSocket", "(I)Z");
    context->resetTunnel = env->GetMethodID(type, "resetTunnel", "()Z");
    context->setRemoteAddress =
        env->GetMethodID(type, "setRemoteAddress", "(Ljava/lang/String;Z)Z");
    context->addAddress = env->GetMethodID(
        type, "addAddress", "(Ljava/lang/String;ILjava/lang/String;ZZ)Z");
    context->rerouteGateway =
        env->GetMethodID(type, "rerouteGateway", "(ZZI)Z");
    context->addRoute = env->GetMethodID(
        type, "addRoute", "(Ljava/lang/String;IIZ)Z");
    context->excludeRoute = env->GetMethodID(
        type, "excludeRoute", "(Ljava/lang/String;IIZ)Z");
    context->addDnsServer = env->GetMethodID(
        type, "addDnsServer", "(Ljava/lang/String;)Z");
    context->addSearchDomain = env->GetMethodID(
        type, "addSearchDomain", "(Ljava/lang/String;)Z");
    context->setMtu = env->GetMethodID(type, "setMtu", "(I)Z");
    context->setAllowFamily =
        env->GetMethodID(type, "setAllowFamily", "(IZ)Z");
    context->establishTunnel =
        env->GetMethodID(type, "establishTunnel", "()I");
    context->teardownTunnel =
        env->GetMethodID(type, "teardownTunnel", "(Z)V");
    context->onNativeEvent =
        env->GetMethodID(type, "onNativeEvent", "(I)V");
    env->DeleteLocalRef(type);
    if (clearException(env) || context->protectSocket == nullptr ||
        context->resetTunnel == nullptr ||
        context->setRemoteAddress == nullptr || context->addAddress == nullptr ||
        context->rerouteGateway == nullptr || context->addRoute == nullptr ||
        context->excludeRoute == nullptr || context->addDnsServer == nullptr ||
        context->addSearchDomain == nullptr || context->setMtu == nullptr ||
        context->setAllowFamily == nullptr ||
        context->establishTunnel == nullptr ||
        context->teardownTunnel == nullptr || context->onNativeEvent == nullptr) {
        env->DeleteGlobalRef(context->bridge);
        return nullptr;
    }
    return context;
}

void destroyContext(JNIEnv* env, std::unique_ptr<Context> context) noexcept
{
    if (context != nullptr && context->bridge != nullptr) {
        env->DeleteGlobalRef(context->bridge);
    }
}

} // namespace

extern "C" JNIEXPORT jint JNICALL
Java_app_devour_client_DevourOpenVpnNativeBridge_nativeStart(
    JNIEnv* env,
    jobject bridge,
    const jint endpointFamily,
    jbyteArray endpointAddress,
    const jint endpointPort,
    jbyteArray configuration)
{
    if (endpointAddress == nullptr || configuration == nullptr ||
        env->GetArrayLength(endpointAddress) != 16 || endpointPort <= 0 ||
        endpointPort > 65535) {
        return -1;
    }
    const jsize configurationLength = env->GetArrayLength(configuration);
    if (configurationLength <= 0 || configurationLength > 128 * 1024) {
        return -1;
    }
    auto context = makeContext(env, bridge);
    if (context == nullptr) {
        return -1;
    }
    jbyte* endpoint = env->GetByteArrayElements(endpointAddress, nullptr);
    jbyte* payload = env->GetByteArrayElements(configuration, nullptr);
    if (endpoint == nullptr || payload == nullptr) {
        if (endpoint != nullptr) {
            env->ReleaseByteArrayElements(endpointAddress, endpoint, 0);
        }
        if (payload != nullptr) {
            env->ReleaseByteArrayElements(configuration, payload, 0);
        }
        destroyContext(env, std::move(context));
        clearException(env);
        return -1;
    }
    const jint handle = rbovTurnOn(
        reinterpret_cast<uint8_t*>(payload),
        static_cast<size_t>(configurationLength),
        static_cast<uint8_t>(endpointFamily),
        reinterpret_cast<uint8_t*>(endpoint),
        static_cast<uint16_t>(endpointPort), context.get(), &Callbacks);
    env->ReleaseByteArrayElements(endpointAddress, endpoint, 0);
    env->ReleaseByteArrayElements(configuration, payload, 0);
    if (handle < 0) {
        destroyContext(env, std::move(context));
        return -1;
    }
    bool registered;
    {
        std::scoped_lock lock(ContextMutex);
        registered = Contexts.try_emplace(handle, std::move(context)).second;
    }
    if (!registered) {
        rbovTurnOff(handle);
        destroyContext(env, std::move(context));
        return -1;
    }
    return handle;
}

extern "C" JNIEXPORT jboolean JNICALL
Java_app_devour_client_DevourOpenVpnNativeBridge_nativeHealthy(
    JNIEnv*, jclass, const jint handle)
{
    return rbovHealthy(handle) == 1 ? JNI_TRUE : JNI_FALSE;
}

extern "C" JNIEXPORT jboolean JNICALL
Java_app_devour_client_DevourOpenVpnNativeBridge_nativeConnected(
    JNIEnv*, jclass, const jint handle)
{
    return rbovConnected(handle) == 1 ? JNI_TRUE : JNI_FALSE;
}

extern "C" JNIEXPORT void JNICALL
Java_app_devour_client_DevourOpenVpnNativeBridge_nativeClose(
    JNIEnv* env, jclass, const jint handle)
{
    std::unique_ptr<Context> context;
    {
        std::scoped_lock lock(ContextMutex);
        const auto found = Contexts.find(handle);
        if (found != Contexts.end()) {
            context = std::move(found->second);
            Contexts.erase(found);
        }
    }
    if (context == nullptr) {
        return;
    }
    // One closer owns the context until TurnOff joins the callback worker.
    // Never hold ContextMutex while joining, or let a duplicate close free it.
    rbovTurnOff(handle);
    destroyContext(env, std::move(context));
}
