/* Compile the actual JNI bridge; only the VM and Go engine are synthetic. */
#include <assert.h>
#include <stdio.h>
#include <string.h>
#include <windows.h>
#ifndef DEVOUR_JNI_SOURCE
#define DEVOUR_JNI_SOURCE "../../../android/sing-box-fork/jni.c"
#endif
#include DEVOUR_JNI_SOURCE

typedef struct { jsize length; jbyte bytes[16]; } TestArray;
typedef struct { int alive; } TestRef;
static JNIEnv test_env;
static JavaVM test_vm;
static uintptr_t last_cookie;
static rbse_protect_fn last_callback;
static int32_t next_handle = 1;
static int fail_start;
static volatile LONG calls, deletes, active, attaches, detaches, offs;
static volatile LONG storm_stop;
static HANDLE callback_entered, callback_continue, off_entered, close_done;
static __declspec(thread) int env_mode;
static __declspec(thread) int exception_pending;
static int block_callback;

static void wait_event(HANDLE event)
{
    assert(WaitForSingleObject(event, 10000) == WAIT_OBJECT_0);
}
static jint fake_get_env(JavaVM *vm, void **env, jint version)
{
    assert(vm == &test_vm && version == JNI_VERSION_1_6);
    *env = env_mode == 0 ? &test_env : NULL;
    return env_mode == 0 ? JNI_OK : (env_mode == 3 ? JNI_EVERSION : JNI_EDETACHED);
}
static jint fake_attach(JavaVM *vm, JNIEnv **env, void *args)
{
    (void)args;
    assert(vm == &test_vm);
    if (env_mode == 2)
        return JNI_ERR;
    InterlockedIncrement(&attaches);
    *env = &test_env;
    return JNI_OK;
}
static jint fake_detach(JavaVM *vm)
{
    assert(vm == &test_vm);
    InterlockedIncrement(&detaches);
    return JNI_OK;
}
static jboolean fake_call(JNIEnv *env, jobject bridge, jmethodID method, ...)
{
    assert(env == &test_env && method == (jmethodID)(uintptr_t)123);
    assert(bridge != NULL && ((TestRef *)bridge)->alive == 1);
    InterlockedIncrement(&active);
    InterlockedIncrement(&calls);
    if (block_callback) {
        SetEvent(callback_entered);
        wait_event(callback_continue);
    }
    assert(((TestRef *)bridge)->alive == 1);
    InterlockedDecrement(&active);
    return JNI_TRUE;
}
static jboolean fake_exception(JNIEnv *env)
{
    (void)env;
    return exception_pending ? JNI_TRUE : JNI_FALSE;
}
static void fake_clear(JNIEnv *env) { (void)env; exception_pending = 0; }
static jobject fake_global(JNIEnv *env, jobject obj)
{
    (void)env;
    assert(obj != NULL);
    TestRef *ref = malloc(sizeof(*ref));
    assert(ref != NULL);
    ref->alive = 1;
    return (jobject)ref;
}
static void fake_delete(JNIEnv *env, jobject obj)
{
    assert(env == &test_env && active == 0);
    TestRef *ref = (TestRef *)obj;
    assert(ref->alive == 1);
    ref->alive = 0;
    free(ref);
    InterlockedIncrement(&deletes);
}
static jint fake_vm(JNIEnv *env, JavaVM **vm)
{
    assert(env == &test_env);
    *vm = &test_vm;
    return JNI_OK;
}
static jclass fake_class(JNIEnv *env, jobject obj) { (void)env; return (jclass)obj; }
static void fake_local_delete(JNIEnv *env, jobject obj) { (void)env; (void)obj; }
static jmethodID fake_method(JNIEnv *env, jclass cls, const char *name, const char *sig)
{
    (void)env; (void)cls;
    assert(strcmp(name, "protectSocket") == 0 && strcmp(sig, "(I)Z") == 0);
    return (jmethodID)(uintptr_t)123;
}
static jsize fake_length(JNIEnv *env, jarray array)
{
    (void)env;
    return ((TestArray *)array)->length;
}
static void fake_bytes(JNIEnv *env, jbyteArray array, jsize start, jsize size, jbyte *dest)
{
    (void)env;
    TestArray *value = (TestArray *)array;
    assert(start >= 0 && start + size <= value->length);
    memcpy(dest, value->bytes + start, (size_t)size);
}

int32_t rbseAndroidTurnOn(uint8_t *payload, size_t size, int32_t kind, uint8_t family,
        uint8_t *endpoint, uint16_t port, int32_t fd, uintptr_t cookie, rbse_protect_fn callback)
{
    (void)payload; (void)size; (void)kind; (void)family;
    (void)endpoint; (void)port; (void)fd;
    last_cookie = cookie;
    last_callback = callback;
    /* Protect must work during Start, before a numeric handle is published. */
    assert(callback(cookie, 7) == 1);
    return fail_start ? -1 : next_handle++;
}
int32_t rbseHealthy(int32_t handle) { return handle > 0; }
void rbseTurnOff(int32_t handle)
{
    assert(handle > 0);
    InterlockedIncrement(&offs);
    /* A shutdown that waits for a dialer must not deadlock on the C mutex. */
    assert(last_callback(last_cookie, 7) == 0);
    SetEvent(off_entered);
}

static jint start(void)
{
    TestArray endpoint = {16, {127, 0, 0, 1}};
    TestArray config = {1, {1}};
    return Java_app_devour_client_DevourUserspaceNativeBridge_nativeStart(
            &test_env, (jobject)(uintptr_t)1, 3, 4, 4,
            (jbyteArray)&endpoint, 443, (jbyteArray)&config);
}
static void close_handle(jint handle)
{
    Java_app_devour_client_DevourUserspaceNativeBridge_nativeClose(&test_env, NULL, handle);
}
static DWORD WINAPI callback_thread(void *cookie)
{
    env_mode = 1; /* Native Go thread: attach then detach. */
    assert(last_callback((uintptr_t)cookie, 7) == 1);
    return 0;
}
static DWORD WINAPI close_thread(void *handle)
{
    close_handle((jint)(intptr_t)handle);
    SetEvent(close_done);
    return 0;
}
static DWORD WINAPI storm_thread(void *cookie)
{
    while (InterlockedCompareExchange(&storm_stop, 0, 0) == 0)
        (void)last_callback((uintptr_t)cookie, 7);
    for (int index = 0; index < 10000; ++index)
        assert(last_callback((uintptr_t)cookie, 7) == 0);
    return 0;
}
static void join(HANDLE thread)
{
    assert(thread != NULL);
    wait_event(thread);
    CloseHandle(thread);
}
static void test_close_drains(void)
{
    jint handle = start();
    uintptr_t cookie = last_cookie;
    LONG before = deletes, before_offs = offs;
    ResetEvent(callback_continue); ResetEvent(callback_entered);
    ResetEvent(off_entered); ResetEvent(close_done);
    block_callback = 1;
    HANDLE callback = CreateThread(NULL, 0, callback_thread, (void *)cookie, 0, NULL);
    wait_event(callback_entered);
    HANDLE closer = CreateThread(NULL, 0, close_thread, (void *)(intptr_t)handle, 0, NULL);
    wait_event(off_entered);
    assert(WaitForSingleObject(close_done, 50) == WAIT_TIMEOUT);
    assert(deletes == before);
    for (int index = 0; index < 10000; ++index)
        assert(last_callback(cookie, 7) == 0);
    close_handle(handle); /* A second closer must not steal callback ownership. */
    assert(offs == before_offs + 1 && deletes == before);
    SetEvent(callback_continue);
    join(callback); join(closer);
    block_callback = 0;
    assert(deletes == before + 1 && context_head == NULL);
    assert(last_callback(cookie, 7) == 0);
    puts("PASS close drains admitted callback; late/duplicate close rejected; shutdown reentry does not deadlock");
}
static void test_error_exits(void)
{
    jint handle = start();
    for (int mode = 0; mode <= 3; ++mode) {
        env_mode = mode;
        assert(last_callback(last_cookie, 7) == (mode < 2 ? 1 : 0));
    }
    env_mode = 0;
    exception_pending = 1;
    assert(last_callback(last_cookie, 7) == 0 && exception_pending == 0);
    assert(last_callback(last_cookie, -1) == 0);
    assert(last_callback(0, 7) == 0);
    close_handle(handle);
    assert(context_head == NULL && attaches == detaches);
    fail_start = 1;
    assert(start() == -1 && context_head == NULL);
    assert(last_callback(last_cookie, 7) == 0);
    fail_start = 0;
    puts("PASS startup protect/failure cleanup; attach/GetEnv errors and exceptions drain pins");
}
static void test_stress_and_cookie_reuse(void)
{
    uintptr_t old_cookie = last_cookie;
    for (int round = 0; round < 100; ++round) {
        jint handle = start();
        assert(last_cookie != old_cookie);
        assert(last_callback(old_cookie, 7) == 0);
        old_cookie = last_cookie;
        storm_stop = 0;
        HANDLE workers[4];
        for (int index = 0; index < 4; ++index)
            workers[index] = CreateThread(NULL, 0, storm_thread, (void *)last_cookie, 0, NULL);
        SwitchToThread();
        close_handle(handle);
        InterlockedExchange(&storm_stop, 1);
        for (int index = 0; index < 4; ++index)
            join(workers[index]);
        assert(context_head == NULL);
    }
    /* Exhaustion never wraps/reuses a stale cookie. */
    next_context_token = UINTPTR_MAX;
    jint handle = start();
    close_handle(handle);
    LONG before = deletes;
    assert(start() == -1 && deletes == before + 1 && context_head == NULL);
    puts("PASS 100 close/restart rounds, 4 callback threads, 4,000,000 post-close calls; cookie exhaustion fails closed");
}
int main(void)
{
    static const struct JNINativeInterface native_table = {
        .NewGlobalRef = fake_global, .DeleteGlobalRef = fake_delete,
        .GetJavaVM = fake_vm, .GetObjectClass = fake_class,
        .DeleteLocalRef = fake_local_delete, .GetMethodID = fake_method,
        .GetArrayLength = fake_length, .GetByteArrayRegion = fake_bytes,
        .CallBooleanMethod = fake_call,
        .ExceptionCheck = fake_exception, .ExceptionClear = fake_clear
    };
    static const struct JNIInvokeInterface vm_table = {
        .GetEnv = fake_get_env, .AttachCurrentThread = fake_attach,
        .DetachCurrentThread = fake_detach
    };
    test_env = &native_table;
    test_vm = &vm_table;
    callback_entered = CreateEvent(NULL, TRUE, FALSE, NULL);
    callback_continue = CreateEvent(NULL, TRUE, TRUE, NULL);
    off_entered = CreateEvent(NULL, TRUE, FALSE, NULL);
    close_done = CreateEvent(NULL, TRUE, FALSE, NULL);
    test_close_drains();
    test_error_exits();
    test_stress_and_cookie_reuse();
    assert(active == 0 && attaches == detaches && deletes == 105);
    printf("PASS all protect lifetime checks; JNI calls=%ld refs deleted=%ld attaches=%ld detaches=%ld\n",
            calls, deletes, attaches, detaches);
    CloseHandle(callback_entered); CloseHandle(callback_continue);
    CloseHandle(off_entered); CloseHandle(close_done);
    return 0;
}
