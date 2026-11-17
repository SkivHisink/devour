/* SPDX-License-Identifier: Apache-2.0
 *
 * Copyright (C) 2017-2025 WireGuard LLC. All Rights Reserved.
 * Copyright (C) 2026 Devour contributors.
 */

#include <jni.h>
#include <stdint.h>
#include <stdlib.h>

extern int32_t rbwgOpenEmpty(int32_t tun_fd, uint16_t listen_port);
extern int32_t rbwgSocketV4(int32_t handle);
extern int32_t rbwgSocketV6(int32_t handle);
extern int32_t rbwgApplyBinary(
        int32_t handle,
        void *payload,
        int32_t payload_size);
extern int32_t rbwgHealthy(int32_t handle);
extern int32_t rbwgAwaitStopped(int32_t handle);
extern int32_t rbwgHandshakeAgeSeconds(int32_t handle);
extern void rbwgClose(int32_t handle);

static void devour_secure_wipe(void *memory, size_t size)
{
    volatile unsigned char *bytes = (volatile unsigned char *)memory;
    while (size-- > 0)
        *bytes++ = 0;
}

JNIEXPORT jint JNICALL
Java_app_devour_client_DevourWireGuardNativeBridge_nativeOpenEmptyDevice(
        JNIEnv *env,
        jclass type,
        jint tun_fd,
        jint listen_port)
{
    (void)env;
    (void)type;
    if (tun_fd < 0 || listen_port < 0 || listen_port > UINT16_MAX)
        return -1;
    return (jint)rbwgOpenEmpty((int32_t)tun_fd, (uint16_t)listen_port);
}

JNIEXPORT jint JNICALL
Java_app_devour_client_DevourWireGuardNativeBridge_nativeSocketV4(
        JNIEnv *env,
        jclass type,
        jint handle)
{
    (void)env;
    (void)type;
    return (jint)rbwgSocketV4((int32_t)handle);
}

JNIEXPORT jint JNICALL
Java_app_devour_client_DevourWireGuardNativeBridge_nativeSocketV6(
        JNIEnv *env,
        jclass type,
        jint handle)
{
    (void)env;
    (void)type;
    return (jint)rbwgSocketV6((int32_t)handle);
}

JNIEXPORT jboolean JNICALL
Java_app_devour_client_DevourWireGuardNativeBridge_nativeApplyBinaryConfiguration(
        JNIEnv *env,
        jclass type,
        jint handle,
        jbyteArray payload)
{
    (void)type;
    if (payload == NULL)
        return JNI_FALSE;
    jsize payload_size = (*env)->GetArrayLength(env, payload);
    if (payload_size < 138 || payload_size > 926)
        return JNI_FALSE;

    unsigned char *mutable_copy = malloc((size_t)payload_size);
    if (mutable_copy == NULL)
        return JNI_FALSE;
    (*env)->GetByteArrayRegion(
            env,
            payload,
            0,
            payload_size,
            (jbyte *)mutable_copy);
    if ((*env)->ExceptionCheck(env)) {
        devour_secure_wipe(mutable_copy, (size_t)payload_size);
        free(mutable_copy);
        return JNI_FALSE;
    }

    int32_t accepted = rbwgApplyBinary(
            (int32_t)handle,
            mutable_copy,
            (int32_t)payload_size);
    devour_secure_wipe(mutable_copy, (size_t)payload_size);
    free(mutable_copy);
    return accepted == 1 ? JNI_TRUE : JNI_FALSE;
}

JNIEXPORT jboolean JNICALL
Java_app_devour_client_DevourWireGuardNativeBridge_nativeHealthy(
        JNIEnv *env,
        jclass type,
        jint handle)
{
    (void)env;
    (void)type;
    return rbwgHealthy((int32_t)handle) == 1 ? JNI_TRUE : JNI_FALSE;
}

JNIEXPORT void JNICALL
Java_app_devour_client_DevourWireGuardNativeBridge_nativeClose(
        JNIEnv *env,
        jclass type,
        jint handle)
{
    (void)env;
    (void)type;
    rbwgClose((int32_t)handle);
}

JNIEXPORT jboolean JNICALL
Java_app_devour_client_DevourWireGuardNativeBridge_nativeAwaitStopped(
        JNIEnv *env,
        jclass type,
        jint handle)
{
    (void)env;
    (void)type;
    return handle >= 0 && rbwgAwaitStopped((int32_t)handle) == 1
            ? JNI_TRUE : JNI_FALSE;
}

JNIEXPORT jint JNICALL
Java_app_devour_client_DevourWireGuardNativeBridge_nativeHandshakeAgeSeconds(
        JNIEnv *env, jclass type, jint handle)
{
    (void)env;
    (void)type;
    return handle >= 0 ? (jint)rbwgHandshakeAgeSeconds((int32_t)handle) : -1;
}
