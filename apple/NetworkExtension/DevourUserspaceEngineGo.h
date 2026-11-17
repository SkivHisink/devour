#pragma once

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

// Consumes and zeros the caller-owned typed-CBOR payload synchronously. The
// TUN descriptor is duplicated by the unified Apple Go archive.
int32_t rbseAppleTurnOn(
    uint8_t* payload,
    size_t payload_length,
    int32_t engine_kind,
    uint8_t endpoint_family,
    uint8_t* endpoint_bytes,
    uint16_t endpoint_port,
    int32_t tunnel_file_descriptor);
int32_t rbseHealthy(int32_t handle);
void rbseTurnOff(int32_t handle);

#ifdef __cplusplus
}
#endif
