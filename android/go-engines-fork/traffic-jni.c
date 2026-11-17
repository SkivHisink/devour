#include <jni.h>
#include <stdint.h>

extern int32_t rbwgTrafficStatistics(int32_t handle, int64_t *received, int64_t *sent);
extern int32_t rbawgTrafficStatistics(int32_t handle, int64_t *received, int64_t *sent);

typedef int32_t (*traffic_accessor)(int32_t, int64_t *, int64_t *);

static jlongArray devour_traffic_statistics(JNIEnv *env, jint handle, traffic_accessor accessor)
{
    int64_t received, sent;
    if (handle < 0 || accessor((int32_t)handle, &received, &sent) != 1 || received < 0 || sent < 0)
        return NULL;
    jlongArray result = (*env)->NewLongArray(env, 2);
    if (result == NULL)
        return NULL;
    const jlong values[2] = {(jlong)received, (jlong)sent};
    (*env)->SetLongArrayRegion(env, result, 0, 2, values);
    return (*env)->ExceptionCheck(env) ? NULL : result;
}

JNIEXPORT jlongArray JNICALL
Java_app_devour_client_DevourWireGuardNativeBridge_nativeTrafficStatistics(
        JNIEnv *env, jclass type, jint handle)
{
    (void)type;
    return devour_traffic_statistics(env, handle, rbwgTrafficStatistics);
}

JNIEXPORT jlongArray JNICALL
Java_app_devour_client_DevourAmneziaWireGuardNativeBridge_nativeTrafficStatistics(
        JNIEnv *env, jclass type, jint handle)
{
    (void)type;
    return devour_traffic_statistics(env, handle, rbawgTrafficStatistics);
}
