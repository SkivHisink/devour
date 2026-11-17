#pragma once

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

// Consumes and zeros the caller-owned RBMA0001 buffer before returning.
int32_t rbawgAppleTurnOn(
    uint8_t* payload,
    size_t payload_length,
    int32_t tunnel_file_descriptor);
void rbawgAppleTurnOff(int32_t handle);
void rbawgAppleBumpSockets(int32_t handle);

#ifdef __cplusplus
}
#endif
