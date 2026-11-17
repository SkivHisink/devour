#pragma once

#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>

#define RBWG_CTLIOCGINFO 0xc0644e03UL

struct rbwg_ctl_info {
    uint32_t ctl_id;
    char ctl_name[96];
};

struct rbwg_sockaddr_ctl {
    unsigned char sc_len;
    unsigned char sc_family;
    uint16_t ss_sysaddr;
    uint32_t sc_id;
    uint32_t sc_unit;
    uint32_t sc_reserved[5];
};

#ifdef __cplusplus
extern "C" {
#endif

// Consumes and zeros the caller-owned RBMH0001 buffer before returning. The
// returned handle is owned by wgTurnOff from the pinned wireguard-apple bridge.
int32_t rbwgAppleTurnOn(
    uint8_t* payload,
    size_t payload_length,
    int32_t tunnel_file_descriptor);
void rbwgAppleTurnOff(int32_t handle);
void rbwgAppleBumpSockets(int32_t handle);

#ifdef __cplusplus
}
#endif
