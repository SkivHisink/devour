/* SPDX-License-Identifier: Apache-2.0 */

#include <jni.h>
#include <pthread.h>
#include <stdint.h>
#include <stdlib.h>

typedef int32_t (*rbse_protect_fn)(uintptr_t, int32_t);

extern int32_t rbseAndroidTurnOn(
        uint8_t *payload,
        size_t payload_size,
        int32_t engine_kind,
        uint8_t endpoint_family,
        uint8_t *endpoint_bytes,
        uint16_t endpoint_port,
        int32_t tun_file_descriptor,
        uintptr_t protect_context,
        rbse_protect_fn protect_callback);
extern int32_t rbseHealthy(int32_t handle);
extern void rbseTurnOff(int32_t handle);
extern int32_t rbseSetRouting(uint8_t *document, size_t document_size, char *directory);
extern int32_t rbseTrafficJournal(uint64_t since, int32_t set_enabled,
        uint8_t **output, size_t *output_size);

typedef struct devour_jni_context {
    JavaVM *vm;
    jobject bridge;
    jmethodID protect_socket;
    uintptr_t token;
    int32_t handle;
    int closing;
    size_t in_flight;
    struct devour_jni_context *next;
} devour_jni_context;

static pthread_mutex_t context_mutex = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t context_drained = PTHREAD_COND_INITIALIZER;
static devour_jni_context *context_head = NULL;
static uintptr_t next_context_token = 1;

/* The opaque cookie is a non-reused integer, never a context pointer. Keep it
 * integer-typed through cgo too, so Go never sees a fabricated unsafe.Pointer.
 * Look it up before dereferencing; pin admitted callbacks until they return.
 * Close rejects new pins before TurnOff, which must run without this mutex.
 * Exhaustion fails closed instead of reusing a cookie (including address ABA).
 */
static int register_context(devour_jni_context *context)
{
    pthread_mutex_lock(&context_mutex);
    if (next_context_token == 0) {
        pthread_mutex_unlock(&context_mutex);
        return 0;
    }
    context->token = next_context_token++;
    context->handle = -1;
    context->next = context_head;
    context_head = context;
    pthread_mutex_unlock(&context_mutex);
    return 1;
}

static devour_jni_context *acquire_context(uintptr_t cookie)
{
    devour_jni_context *result = NULL;
    pthread_mutex_lock(&context_mutex);
    for (devour_jni_context *entry = context_head; entry != NULL; entry = entry->next) {
        if (entry->token == cookie && !entry->closing) {
            ++entry->in_flight;
            result = entry;
            break;
        }
    }
    pthread_mutex_unlock(&context_mutex);
    return result;
}

static void finish_callback(devour_jni_context *context)
{
    pthread_mutex_lock(&context_mutex);
    if (--context->in_flight == 0)
        pthread_cond_broadcast(&context_drained);
    pthread_mutex_unlock(&context_mutex);
}

static void devour_secure_wipe(void *memory, size_t size)
{
    volatile unsigned char *bytes = (volatile unsigned char *)memory;
    while (size-- > 0)
        *bytes++ = 0;
}

static int32_t devour_protect_socket(
        uintptr_t opaque_context,
        int32_t file_descriptor)
{
    if (opaque_context == 0 || file_descriptor < 0)
        return 0;
    devour_jni_context *context = acquire_context(opaque_context);
    if (context == NULL)
        return 0;

    JNIEnv *env = NULL;
    int attached = 0;
    jboolean accepted = JNI_FALSE;
    jint state = (*context->vm)->GetEnv(
            context->vm, (void **)&env, JNI_VERSION_1_6);
    if (state == JNI_EDETACHED) {
        if ((*context->vm)->AttachCurrentThread(
                    context->vm, &env, NULL) != JNI_OK)
            goto done;
        attached = 1;
    } else if (state != JNI_OK || env == NULL) {
        goto done;
    }
    if (env == NULL)
        goto detach;

    accepted = (*env)->CallBooleanMethod(
            env,
            context->bridge,
            context->protect_socket,
            (jint)file_descriptor);
    if ((*env)->ExceptionCheck(env)) {
        (*env)->ExceptionClear(env);
        accepted = JNI_FALSE;
    }
detach:
    if (attached)
        (*context->vm)->DetachCurrentThread(context->vm);
done:
    finish_callback(context);
    return accepted == JNI_TRUE ? 1 : 0;
}

static void release_context(JNIEnv *env, devour_jni_context *context)
{
    if (context == NULL)
        return;
    pthread_mutex_lock(&context_mutex);
    context->closing = 1;
    while (context->in_flight != 0)
        pthread_cond_wait(&context_drained, &context_mutex);
    devour_jni_context **cursor = &context_head;
    while (*cursor != NULL && *cursor != context)
        cursor = &(*cursor)->next;
    if (*cursor == context)
        *cursor = context->next;
    pthread_mutex_unlock(&context_mutex);
    if (context->bridge != NULL)
        (*env)->DeleteGlobalRef(env, context->bridge);
    devour_secure_wipe(context, sizeof(*context));
    free(context);
}

static void remember_context(int32_t handle, devour_jni_context *context)
{
    pthread_mutex_lock(&context_mutex);
    context->handle = handle;
    pthread_mutex_unlock(&context_mutex);
}

static devour_jni_context *take_context(int32_t handle)
{
    devour_jni_context *result = NULL;
    pthread_mutex_lock(&context_mutex);
    for (devour_jni_context *entry = context_head; entry != NULL; entry = entry->next) {
        if (entry->handle == handle && !entry->closing) {
            entry->closing = 1;
            result = entry;
            break;
        }
    }
    pthread_mutex_unlock(&context_mutex);
    return result;
}

JNIEXPORT jint JNICALL
Java_app_devour_client_DevourUserspaceNativeBridge_nativeStart(
        JNIEnv *env,
        jobject bridge,
        jint tun_file_descriptor,
        jint engine_kind,
        jint endpoint_family,
        jbyteArray endpoint_address,
        jint endpoint_port,
        jbyteArray configuration)
{
    if (bridge == NULL || tun_file_descriptor < 0 ||
        (engine_kind != 3 && engine_kind != 4) ||
        (endpoint_family != 4 && endpoint_family != 6) ||
        endpoint_address == NULL || endpoint_port <= 0 ||
        endpoint_port > UINT16_MAX || configuration == NULL)
        return -1;

    jsize address_size = (*env)->GetArrayLength(env, endpoint_address);
    jsize configuration_size = (*env)->GetArrayLength(env, configuration);
    if (address_size != 16 || configuration_size < 1 ||
        configuration_size > 128 * 1024)
        return -1;

    unsigned char *address = calloc(16, 1);
    unsigned char *payload = malloc((size_t)configuration_size);
    devour_jni_context *context = calloc(1, sizeof(*context));
    if (address == NULL || payload == NULL || context == NULL) {
        free(address);
        free(payload);
        free(context);
        return -1;
    }
    (*env)->GetByteArrayRegion(
            env, endpoint_address, 0, address_size, (jbyte *)address);
    (*env)->GetByteArrayRegion(
            env, configuration, 0, configuration_size, (jbyte *)payload);
    if ((*env)->ExceptionCheck(env)) {
        (*env)->ExceptionClear(env);
        devour_secure_wipe(address, 16);
        devour_secure_wipe(payload, (size_t)configuration_size);
        free(address);
        free(payload);
        free(context);
        return -1;
    }
    if (endpoint_family == 4) {
        unsigned char aggregate = 0;
        for (size_t index = 4; index < 16; ++index)
            aggregate |= address[index];
        if (aggregate != 0) {
            devour_secure_wipe(address, 16);
            devour_secure_wipe(payload, (size_t)configuration_size);
            free(address);
            free(payload);
            free(context);
            return -1;
        }
    }

    if ((*env)->GetJavaVM(env, &context->vm) != JNI_OK)
        context->vm = NULL;
    context->bridge = (*env)->NewGlobalRef(env, bridge);
    jclass bridge_class = (*env)->GetObjectClass(env, bridge);
    if (bridge_class != NULL) {
        context->protect_socket = (*env)->GetMethodID(
                env, bridge_class, "protectSocket", "(I)Z");
        (*env)->DeleteLocalRef(env, bridge_class);
    }
    if ((*env)->ExceptionCheck(env))
        (*env)->ExceptionClear(env);
    if (context->vm == NULL || context->bridge == NULL ||
        context->protect_socket == NULL || !register_context(context)) {
        devour_secure_wipe(address, 16);
        devour_secure_wipe(payload, (size_t)configuration_size);
        free(address);
        free(payload);
        release_context(env, context);
        return -1;
    }

    int32_t handle = rbseAndroidTurnOn(
            payload,
            (size_t)configuration_size,
            (int32_t)engine_kind,
            (uint8_t)endpoint_family,
            address,
            (uint16_t)endpoint_port,
            (int32_t)tun_file_descriptor,
            context->token,
            devour_protect_socket);
    devour_secure_wipe(address, 16);
    devour_secure_wipe(payload, (size_t)configuration_size);
    free(address);
    free(payload);
    if (handle < 0) {
        release_context(env, context);
        return -1;
    }
    remember_context(handle, context);
    return (jint)handle;
}

JNIEXPORT jboolean JNICALL
Java_app_devour_client_DevourUserspaceNativeBridge_nativeHealthy(
        JNIEnv *env,
        jclass type,
        jint handle)
{
    (void)env;
    (void)type;
    return handle >= 0 && rbseHealthy((int32_t)handle) == 1
            ? JNI_TRUE : JNI_FALSE;
}

JNIEXPORT void JNICALL
Java_app_devour_client_DevourUserspaceNativeBridge_nativeClose(
        JNIEnv *env,
        jclass type,
        jint handle)
{
    (void)type;
    if (handle < 0)
        return;
    devour_jni_context *context = take_context((int32_t)handle);
    if (context == NULL)
        return;
    rbseTurnOff((int32_t)handle);
    release_context(env, context);
}

/* Device routing rules (ROADMAP 19) for the next userspace start: the app's
 * Xray-format export JSON (NULL/empty = off) and the extracted geodata
 * directory. Returns 0 when bound; any refusal leaves rules off. */
JNIEXPORT jint JNICALL
Java_app_devour_client_DevourUserspaceNativeBridge_nativeSetRouting(
        JNIEnv *env,
        jclass type,
        jbyteArray document,
        jstring directory)
{
    (void)type;
    if (document == NULL)
        return (jint)rbseSetRouting(NULL, 0, NULL);
    jsize size = (*env)->GetArrayLength(env, document);
    /* Mirrors the Java guard and devourmobile.MaximumRoutingDocumentBytes. */
    if (size < 1 || size > 10 * 1024 * 1024 || directory == NULL) {
        (void)rbseSetRouting(NULL, 0, NULL);
        return -1;
    }
    unsigned char *bytes = malloc((size_t)size);
    const char *path = (*env)->GetStringUTFChars(env, directory, NULL);
    if (bytes == NULL || path == NULL) {
        free(bytes);
        if (path != NULL)
            (*env)->ReleaseStringUTFChars(env, directory, path);
        if ((*env)->ExceptionCheck(env))
            (*env)->ExceptionClear(env);
        (void)rbseSetRouting(NULL, 0, NULL);
        return -1;
    }
    (*env)->GetByteArrayRegion(env, document, 0, size, (jbyte *)bytes);
    jint result = -1;
    if ((*env)->ExceptionCheck(env)) {
        (*env)->ExceptionClear(env);
        (void)rbseSetRouting(NULL, 0, NULL);
    } else {
        result = (jint)rbseSetRouting(bytes, (size_t)size, (char *)path);
    }
    (*env)->ReleaseStringUTFChars(env, directory, path);
    free(bytes);
    return result;
}

/* RAM traffic journal (ROADMAP 18): setEnabled -1 keeps, 0/1 switches.
 * Returns the CBOR snapshot, or NULL. */
JNIEXPORT jbyteArray JNICALL
Java_app_devour_client_DevourUserspaceNativeBridge_nativeTrafficJournal(
        JNIEnv *env,
        jclass type,
        jlong since,
        jint set_enabled)
{
    (void)type;
    if (since < 0 || set_enabled < -1 || set_enabled > 1)
        return NULL;
    uint8_t *output = NULL;
    size_t output_size = 0;
    if (rbseTrafficJournal((uint64_t)since, (int32_t)set_enabled, &output, &output_size) != 0 ||
        output == NULL || output_size == 0 || output_size > 1024 * 1024) {
        free(output);
        return NULL;
    }
    jbyteArray result = (*env)->NewByteArray(env, (jsize)output_size);
    if (result != NULL)
        (*env)->SetByteArrayRegion(env, result, 0, (jsize)output_size, (const jbyte *)output);
    if ((*env)->ExceptionCheck(env)) {
        (*env)->ExceptionClear(env);
        result = NULL;
    }
    free(output);
    return result;
}
