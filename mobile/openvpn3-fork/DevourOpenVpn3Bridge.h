#pragma once

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

enum {
    RBOV_EVENT_CONNECTED = 1,
    RBOV_EVENT_DISCONNECTED = 2,
    RBOV_EVENT_ERROR = 3,
};

// Every callback is invoked from OpenVPN 3's owned worker thread. String
// arguments are non-secret validated network metadata and live only for the
// duration of the call. The context must remain valid until rbovTurnOff.
typedef struct rbov_callbacks {
    uint32_t struct_size;
    int32_t (*protect_socket)(void* context, int32_t socket_fd);
    int32_t (*tun_new)(void* context);
    int32_t (*tun_set_remote)(
        void* context, const char* address, int32_t ipv6);
    int32_t (*tun_add_address)(
        void* context,
        const char* address,
        int32_t prefix_length,
        const char* gateway,
        int32_t ipv6,
        int32_t net30);
    int32_t (*tun_reroute_gateway)(
        void* context, int32_t ipv4, int32_t ipv6, uint32_t flags);
    int32_t (*tun_add_route)(
        void* context,
        const char* address,
        int32_t prefix_length,
        int32_t metric,
        int32_t ipv6);
    int32_t (*tun_exclude_route)(
        void* context,
        const char* address,
        int32_t prefix_length,
        int32_t metric,
        int32_t ipv6);
    int32_t (*tun_add_dns)(void* context, const char* address);
    int32_t (*tun_add_search_domain)(void* context, const char* domain);
    int32_t (*tun_set_mtu)(void* context, int32_t mtu);
    int32_t (*tun_set_allow_family)(
        void* context, int32_t address_family, int32_t allow);
    int32_t (*tun_establish)(void* context);
    void (*tun_teardown)(void* context, int32_t disconnect);
    void (*event)(void* context, int32_t event_code);
} rbov_callbacks;

// Consumes and zeros payload and endpoint_bytes synchronously. The returned
// handle owns the asynchronous OpenVPN 3 client until rbovTurnOff.
int32_t rbovTurnOn(
    uint8_t* payload,
    size_t payload_length,
    uint8_t endpoint_family,
    uint8_t* endpoint_bytes,
    uint16_t endpoint_port,
    void* context,
    const rbov_callbacks* callbacks);
int32_t rbovHealthy(int32_t handle);
int32_t rbovConnected(int32_t handle);
void rbovTurnOff(int32_t handle);

#ifdef __cplusplus
}
#endif
