/* SPDX-License-Identifier: Apache-2.0
 *
 * Copyright (C) 2026 Devour contributors.
 */

#include <jni.h>
#include <stdint.h>

extern int32_t rbtunMuxOpen(int32_t tun_fd);
extern void rbtunMuxClose(int32_t mux);
extern int32_t rbwgOpenOnMux(int32_t mux, uint16_t listen_port);
extern int32_t rbwgMuxActivate(int32_t handle);
extern int32_t rbwgMuxIsActive(int32_t handle);
extern int32_t rbwgSetKeepalive(int32_t handle, uint16_t seconds);

JNIEXPORT jint JNICALL
Java_app_devour_client_DevourTunnelMuxNativeBridge_nativeOpen(
        JNIEnv *env, jclass type, jint tun_fd)
{
    (void)env;
    (void)type;
    if (tun_fd < 0)
        return -1;
    return (jint)rbtunMuxOpen((int32_t)tun_fd);
}

JNIEXPORT void JNICALL
Java_app_devour_client_DevourTunnelMuxNativeBridge_nativeClose(
        JNIEnv *env, jclass type, jint mux)
{
    (void)env;
    (void)type;
    if (mux > 0)
        rbtunMuxClose((int32_t)mux);
}

JNIEXPORT jint JNICALL
Java_app_devour_client_DevourWireGuardNativeBridge_nativeOpenOnMux(
        JNIEnv *env, jclass type, jint mux, jint listen_port)
{
    (void)env;
    (void)type;
    if (mux <= 0 || listen_port < 0 || listen_port > UINT16_MAX)
        return -1;
    return (jint)rbwgOpenOnMux((int32_t)mux, (uint16_t)listen_port);
}

JNIEXPORT jboolean JNICALL
Java_app_devour_client_DevourWireGuardNativeBridge_nativeMuxActivate(
        JNIEnv *env, jclass type, jint handle)
{
    (void)env;
    (void)type;
    return rbwgMuxActivate((int32_t)handle) == 1 ? JNI_TRUE : JNI_FALSE;
}

JNIEXPORT jboolean JNICALL
Java_app_devour_client_DevourWireGuardNativeBridge_nativeMuxIsActive(
        JNIEnv *env, jclass type, jint handle)
{
    (void)env;
    (void)type;
    return rbwgMuxIsActive((int32_t)handle) == 1 ? JNI_TRUE : JNI_FALSE;
}

JNIEXPORT jboolean JNICALL
Java_app_devour_client_DevourWireGuardNativeBridge_nativeSetKeepalive(
        JNIEnv *env, jclass type, jint handle, jint seconds)
{
    (void)env;
    (void)type;
    if (seconds < 0 || seconds > UINT16_MAX)
        return JNI_FALSE;
    return rbwgSetKeepalive((int32_t)handle, (uint16_t)seconds) == 1 ? JNI_TRUE : JNI_FALSE;
}

extern int32_t rbwgProbe(int32_t handle, const uint8_t *local_ipv4);
extern int32_t rbwgProbeEntry(int32_t handle);

JNIEXPORT jint JNICALL
Java_app_devour_client_DevourWireGuardNativeBridge_nativeProbe(
        JNIEnv *env, jclass type, jint handle, jbyteArray local_ipv4)
{
    (void)type;
    if (handle <= 0 || local_ipv4 == NULL || (*env)->GetArrayLength(env, local_ipv4) != 4)
        return -1;
    uint8_t address[4];
    (*env)->GetByteArrayRegion(env, local_ipv4, 0, 4, (jbyte *)address);
    if ((*env)->ExceptionCheck(env))
        return -1;
    return (jint)rbwgProbe((int32_t)handle, address);
}

JNIEXPORT jint JNICALL
Java_app_devour_client_DevourWireGuardNativeBridge_nativeProbeEntry(
        JNIEnv *env, jclass type, jint handle)
{
    (void)env;
    (void)type;
    return handle > 0 ? (jint)rbwgProbeEntry((int32_t)handle) : -1;
}

extern int32_t rbwgSetAddressMap(int32_t handle, const uint8_t *encoded, int32_t length);

JNIEXPORT jboolean JNICALL
Java_app_devour_client_DevourWireGuardNativeBridge_nativeSetAddressMap(
        JNIEnv *env, jclass type, jint handle, jbyteArray encoded)
{
    (void)type;
    if (handle <= 0 || encoded == NULL)
        return JNI_FALSE;
    jsize length = (*env)->GetArrayLength(env, encoded);
    if (length < 0 || length > 4096)
        return JNI_FALSE;
    uint8_t data[4096];
    if (length > 0)
        (*env)->GetByteArrayRegion(env, encoded, 0, length, (jbyte *)data);
    if ((*env)->ExceptionCheck(env))
        return JNI_FALSE;
    return rbwgSetAddressMap((int32_t)handle, data, (int32_t)length) == 1 ? JNI_TRUE : JNI_FALSE;
}
