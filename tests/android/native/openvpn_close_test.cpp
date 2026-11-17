// Host regression for the real OpenVPN JNI context owner. No OpenVPN Core or
// Android runtime is linked: the JNI tables and worker lifecycle are stubbed.
// Override DEVOUR_OPENVPN_JNI_SOURCE to run the same test against a baseline.
#ifndef DEVOUR_OPENVPN_JNI_SOURCE
#define DEVOUR_OPENVPN_JNI_SOURCE "../../../android/openvpn3-fork/jni.cpp"
#endif
#include DEVOUR_OPENVPN_JNI_SOURCE

#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdarg>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <thread>
#include <type_traits>
#include <utility>
#include <vector>

namespace {

using TestEnvTable = std::remove_const_t<std::remove_pointer_t<
    decltype(std::declval<JNIEnv>().functions)>>;
using TestVmTable = std::remove_const_t<std::remove_pointer_t<
    decltype(std::declval<JavaVM>().functions)>>;

TestEnvTable TestJniFunctions{};
TestVmTable TestVmFunctions{};
JNIEnv TestEnv{&TestJniFunctions};
JavaVM TestVm{&TestVmFunctions};
_jobject TestBridge;
_jobject TestOtherBridge;
_jclass TestClass;
int TestMethodTag;

struct TestArray final : _jbyteArray {
    explicit TestArray(const std::size_t size) : bytes(size) {}
    std::vector<jbyte> bytes;
};

struct TestState {
    std::mutex mutex;
    std::condition_variable changed;
    bool callbackEntered{false};
    bool releaseCallback{false};
    bool stopEntered{false};
    bool duplicateReturned{false};
    bool callbackFinished{false};
    bool spawnStartupWorker{false};
    int startResult{17};
    int createdRefs{0};
    int turnOffCalls{0};
    int attachedThreads{0};
    int detachedThreads{0};
    std::vector<jobject> deletedRefs;
};

TestState Test;
std::thread TestWorker;

[[noreturn]] void fail(const char* message)
{
    std::fprintf(stderr, "FAIL: %s\n", message);
    std::fflush(stderr);
    std::exit(1);
}

void require(const bool condition, const char* message)
{
    if (!condition) {
        fail(message);
    }
}

template <typename Predicate>
void waitFor(Predicate predicate, const char* message)
{
    std::unique_lock lock(Test.mutex);
    if (!Test.changed.wait_for(lock, std::chrono::seconds(5), predicate)) {
        fail(message);
    }
}

void reset()
{
    require(!TestWorker.joinable(), "previous callback worker was not joined");
    {
        std::scoped_lock lock(ContextMutex);
        require(Contexts.empty(), "previous test left a registered context");
    }
    std::scoped_lock lock(Test.mutex);
    Test.callbackEntered = false;
    Test.releaseCallback = false;
    Test.stopEntered = false;
    Test.duplicateReturned = false;
    Test.callbackFinished = false;
    Test.spawnStartupWorker = false;
    Test.startResult = 17;
    Test.createdRefs = 0;
    Test.turnOffCalls = 0;
    Test.attachedThreads = 0;
    Test.detachedThreads = 0;
    Test.deletedRefs.clear();
}

jobject JNICALL newGlobalRef(JNIEnv*, const jobject bridge)
{
    std::scoped_lock lock(Test.mutex);
    ++Test.createdRefs;
    return bridge;
}

void JNICALL deleteGlobalRef(JNIEnv*, const jobject bridge)
{
    std::scoped_lock lock(Test.mutex);
    require(!Test.callbackEntered || Test.callbackFinished,
            "global ref deleted while callback worker is still running");
    Test.deletedRefs.push_back(bridge);
}

jint JNICALL getJavaVm(JNIEnv*, JavaVM** output)
{
    *output = &TestVm;
    return JNI_OK;
}

jclass JNICALL getObjectClass(JNIEnv*, jobject) { return &TestClass; }
jmethodID JNICALL getMethodId(JNIEnv*, jclass, const char*, const char*)
{
    return reinterpret_cast<jmethodID>(&TestMethodTag);
}
void JNICALL deleteLocalRef(JNIEnv*, jobject) {}
jboolean JNICALL exceptionCheck(JNIEnv*) { return JNI_FALSE; }
void JNICALL exceptionClear(JNIEnv*) {}
jsize JNICALL getArrayLength(JNIEnv*, jarray array)
{
    return static_cast<jsize>(static_cast<TestArray*>(array)->bytes.size());
}
jbyte* JNICALL getByteArrayElements(JNIEnv*, jbyteArray array, jboolean*)
{
    return static_cast<TestArray*>(array)->bytes.data();
}
void JNICALL releaseByteArrayElements(JNIEnv*, jbyteArray, jbyte*, jint) {}

jint JNICALL getEnv(JavaVM*, void**, jint) { return JNI_EDETACHED; }
template <typename EnvPointer>
jint JNICALL attachThread(JavaVM*, EnvPointer output, void*)
{
    *output = &TestEnv;
    std::scoped_lock lock(Test.mutex);
    ++Test.attachedThreads;
    return JNI_OK;
}
jint JNICALL detachThread(JavaVM*)
{
    std::scoped_lock lock(Test.mutex);
    ++Test.detachedThreads;
    return JNI_OK;
}

jboolean JNICALL callBooleanMethodV(
    JNIEnv*, const jobject bridge, const jmethodID method, va_list arguments)
{
    require(bridge != nullptr && method != nullptr,
            "callback received a null global ref or method ID");
    require(va_arg(arguments, jint) == 77, "protect callback lost socket FD");
    std::unique_lock lock(Test.mutex);
    Test.callbackEntered = true;
    Test.changed.notify_all();
    if (!Test.changed.wait_for(lock, std::chrono::seconds(5), [] {
            return Test.releaseCallback;
        })) {
        fail("callback worker was not released");
    }
    require(Test.deletedRefs.empty(), "callback used a deleted global ref");
    return JNI_TRUE;
}

void startWorker(void* context, const rbov_callbacks* callbacks)
{
    TestWorker = std::thread([context, callbacks] {
        require(callbacks->protect_socket(context, 77) == 1,
                "live protect callback was rejected");
        std::scoped_lock lock(Test.mutex);
        Test.callbackFinished = true;
        Test.changed.notify_all();
    });
    waitFor([] { return Test.callbackEntered; },
            "callback worker did not enter Java");
}

void releaseWorker()
{
    std::scoped_lock lock(Test.mutex);
    Test.releaseCallback = true;
    Test.changed.notify_all();
}

void requireRegistryUnlocked()
{
    std::atomic_bool acquired{false};
    std::thread observer([&] {
        std::scoped_lock lock(ContextMutex);
        std::scoped_lock stateLock(Test.mutex);
        acquired.store(true);
        Test.changed.notify_all();
    });
    waitFor([&] { return acquired.load(); },
            "ContextMutex held across rbovTurnOff worker join");
    observer.join();
}

void initializeJni()
{
    TestJniFunctions.NewGlobalRef = newGlobalRef;
    TestJniFunctions.DeleteGlobalRef = deleteGlobalRef;
    TestJniFunctions.GetJavaVM = getJavaVm;
    TestJniFunctions.GetObjectClass = getObjectClass;
    TestJniFunctions.GetMethodID = getMethodId;
    TestJniFunctions.DeleteLocalRef = deleteLocalRef;
    TestJniFunctions.ExceptionCheck = exceptionCheck;
    TestJniFunctions.ExceptionClear = exceptionClear;
    TestJniFunctions.GetArrayLength = getArrayLength;
    TestJniFunctions.GetByteArrayElements = getByteArrayElements;
    TestJniFunctions.ReleaseByteArrayElements = releaseByteArrayElements;
    TestJniFunctions.CallBooleanMethodV = callBooleanMethodV;
    TestVmFunctions.GetEnv = getEnv;
    TestVmFunctions.AttachCurrentThread = attachThread;
    TestVmFunctions.DetachCurrentThread = detachThread;
}

int start(jobject bridge)
{
    TestArray endpoint(16);
    TestArray configuration(1);
    return Java_app_devour_client_DevourOpenVpnNativeBridge_nativeStart(
        &TestEnv, bridge, 4, &endpoint, 443, &configuration);
}

void close(const int handle)
{
    Java_app_devour_client_DevourOpenVpnNativeBridge_nativeClose(
        &TestEnv, nullptr, handle);
}

void testNormalAndRepeatedClose()
{
    reset();
    const int handle = start(&TestBridge);
    require(handle == 17, "normal startup failed");
    close(handle);
    close(handle);
    require(Test.turnOffCalls == 1 && Test.createdRefs == 1 &&
                Test.deletedRefs.size() == 1,
            "normal/repeated close did not release exactly one context");
    std::puts("PASS OpenVPN normal and repeated close");
}

void testUnknownClose()
{
    reset();
    close(999);
    require(Test.turnOffCalls == 0 && Test.deletedRefs.empty(),
            "unknown close touched engine or JNI ownership");
    std::puts("PASS OpenVPN unknown close");
}

void testFailedStart()
{
    reset();
    Test.startResult = -1;
    require(start(&TestBridge) == -1, "failed startup was accepted");
    require(Test.turnOffCalls == 0 && Test.createdRefs == 1 &&
                Test.deletedRefs.size() == 1,
            "failed startup leaked its global ref");
    std::puts("PASS OpenVPN failed startup cleanup");
}

void testDuplicateCloseDuringCallback()
{
    reset();
    const int handle = start(&TestBridge);
    Context* context;
    {
        std::scoped_lock lock(ContextMutex);
        context = Contexts.at(handle).get();
    }
    startWorker(context, &Callbacks);
    std::thread first([handle] { close(handle); });
    waitFor([] { return Test.stopEntered; },
            "first close did not start waiting for callback worker");
    std::thread second([handle] {
        close(handle);
        std::scoped_lock lock(Test.mutex);
        Test.duplicateReturned = true;
        Test.changed.notify_all();
    });
    waitFor([] { return Test.duplicateReturned; },
            "duplicate close blocked behind callback worker");
    requireRegistryUnlocked();
    {
        std::scoped_lock lock(Test.mutex);
        require(Test.turnOffCalls == 1 && Test.deletedRefs.empty(),
                "duplicate close stopped or deleted the active callback owner");
    }
    second.join();
    releaseWorker();
    first.join();
    require(Test.deletedRefs.size() == 1 && Test.callbackFinished &&
                Test.attachedThreads == 1 && Test.detachedThreads == 1,
            "callback close did not join, detach and release exactly once");
    std::puts("PASS OpenVPN duplicate close waits for callback owner");
}

void testStartupHandleCollision()
{
    reset();
    const int handle = start(&TestBridge);
    Test.spawnStartupWorker = true;
    int secondResult = 0;
    std::thread secondStart([&] { secondResult = start(&TestOtherBridge); });
    waitFor([] { return Test.stopEntered; },
            "colliding startup did not join its callback worker");
    requireRegistryUnlocked();
    {
        std::scoped_lock lock(Test.mutex);
        require(Test.deletedRefs.empty(),
                "colliding startup deleted a running worker's global ref");
    }
    releaseWorker();
    secondStart.join();
    require(secondResult == -1 && Test.deletedRefs.size() == 1 &&
                Test.deletedRefs.front() == &TestOtherBridge,
            "colliding startup did not release only its rejected context");
    {
        std::scoped_lock lock(ContextMutex);
        require(Contexts.at(handle)->bridge == &TestBridge,
                "colliding startup changed the existing context owner");
    }
    close(handle);
    require(Test.deletedRefs.size() == 2,
            "existing context could not close after startup collision");
    std::puts("PASS OpenVPN startup collision retains context until worker join");
}

} // namespace

extern "C" int32_t rbovTurnOn(
    uint8_t*, size_t, uint8_t, uint8_t*, uint16_t,
    void* context, const rbov_callbacks* callbacks)
{
    if (Test.spawnStartupWorker) {
        startWorker(context, callbacks);
    }
    return Test.startResult;
}

extern "C" int32_t rbovHealthy(int32_t) { return 1; }
extern "C" int32_t rbovConnected(int32_t) { return 1; }

extern "C" void rbovTurnOff(int32_t)
{
    bool first;
    {
        std::scoped_lock lock(Test.mutex);
        first = ++Test.turnOffCalls == 1;
        Test.stopEntered = true;
        Test.changed.notify_all();
    }
    // Match the real Session registry: a duplicate TurnOff sees no session and
    // returns while the original owner is still joining its callback worker.
    if (first && TestWorker.joinable()) {
        TestWorker.join();
    }
}

int main(const int argc, const char* const argv[])
{
    initializeJni();
    if (argc == 2 && std::strcmp(argv[1], "--duplicate-close-only") == 0) {
        testDuplicateCloseDuringCallback();
        reset();
        return 0;
    }
    require(argc == 1, "unexpected test argument");
    testNormalAndRepeatedClose();
    testUnknownClose();
    testFailedStart();
    testDuplicateCloseDuringCallback();
    testStartupHandleCollision();
    reset();
    std::puts("PASS OpenVPN JNI close regression: 5 cases");
    return 0;
}
