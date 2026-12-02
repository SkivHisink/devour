#include <dlfcn.h>
#include <jni.h>
#include <stdint.h>
#include <stdlib.h>

extern int rbJournalSelect(int32_t engine);
extern uint8_t *rbJournalDrain(size_t *length);

typedef void (*Select)(uint64_t);
typedef size_t (*Read)(uint8_t *, size_t, size_t *, int *);
static void *openvpn;
static Select select_openvpn;
static Read read_openvpn;

// Resolved at source selection for an already-loaded OpenVPN DSO.
// Older DSOs without the tap are reported unavailable through the same IPC.
int journalOpenVpnSelect(uint64_t epoch) {
    if (openvpn) {
        select_openvpn(0);
        dlclose(openvpn);
        openvpn = NULL;
        select_openvpn = NULL;
        read_openvpn = NULL;
    }
    if (!epoch) return 1;
    openvpn = dlopen("libdevour-openvpn3.so", RTLD_NOW | RTLD_NOLOAD);
    if (!openvpn) return 0;
    select_openvpn = (Select)dlsym(openvpn, "devourOpenVpnJournalSelectV2");
    read_openvpn = (Read)dlsym(openvpn, "devourOpenVpnJournalReadV2");
    if (!select_openvpn || !read_openvpn) {
        dlclose(openvpn);
        openvpn = NULL;
        select_openvpn = NULL;
        read_openvpn = NULL;
        return 0;
    }
    select_openvpn(epoch);
    return 1;
}

size_t journalOpenVpnRead(uint8_t *data, size_t capacity, size_t *size, int *from_app) {
    return read_openvpn ? read_openvpn(data, capacity, size, from_app) : 0;
}

JNIEXPORT jboolean JNICALL
Java_app_devour_client_DevourTrafficJournal_nativeSelect(JNIEnv *env, jclass type, jint engine) {
    (void)env; (void)type;
    return rbJournalSelect(engine) ? JNI_TRUE : JNI_FALSE;
}

JNIEXPORT jbyteArray JNICALL
Java_app_devour_client_DevourTrafficJournal_nativeDrain(JNIEnv *env, jclass type) {
    (void)type;
    size_t size = 0;
    uint8_t *bytes = rbJournalDrain(&size);
    jbyteArray result = (*env)->NewByteArray(env, (jsize)size);
    if (result && size) (*env)->SetByteArrayRegion(env, result, 0, (jsize)size, (const jbyte *)bytes);
    free(bytes);
    return result;
}
