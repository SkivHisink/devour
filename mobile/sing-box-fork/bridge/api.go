package main

/*
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

typedef int32_t (*rbse_protect_fn)(uintptr_t, int32_t);

static inline int32_t rbse_call_protect(
    rbse_protect_fn callback,
    uintptr_t context,
    int32_t file_descriptor)
{
    if (callback == NULL || context == 0)
        return 0;
    return callback(context, file_descriptor);
}
*/
import "C"

import (
	"math"
	"net/netip"
	"sync"
	"sync/atomic"
	"unsafe"

	"github.com/sagernet/sing-box/devourmobile"
)

type devourUserspaceHandle struct {
	engine *devourmobile.Engine
	closed *atomic.Bool
}

var devourUserspaceRegistry = struct {
	sync.Mutex
	handles map[int32]*devourUserspaceHandle
}{handles: make(map[int32]*devourUserspaceHandle)}

//export rbseAndroidTurnOn
func rbseAndroidTurnOn(
	payload *C.uint8_t,
	payloadLength C.size_t,
	engineKind C.int32_t,
	endpointFamily C.uint8_t,
	endpointBytes *C.uint8_t,
	endpointPort C.uint16_t,
	tunFileDescriptor C.int32_t,
	protectContext C.uintptr_t,
	protectCallback C.rbse_protect_fn,
) C.int32_t {
	if protectContext == 0 || protectCallback == nil {
		wipeInput(payload, payloadLength)
		return -1
	}
	closed := &atomic.Bool{}
	handle := startDevourUserspace(
		payload,
		payloadLength,
		engineKind,
		endpointFamily,
		endpointBytes,
		endpointPort,
		tunFileDescriptor,
		false,
		closed,
		func(fileDescriptor int) bool {
			if closed.Load() || fileDescriptor < 0 || fileDescriptor > math.MaxInt32 {
				return false
			}
			return C.rbse_call_protect(
				protectCallback,
				protectContext,
				C.int32_t(fileDescriptor),
			) == 1
		},
	)
	if handle < 0 {
		closed.Store(true)
	}
	return handle
}

//export rbseAppleTurnOn
func rbseAppleTurnOn(
	payload *C.uint8_t,
	payloadLength C.size_t,
	engineKind C.int32_t,
	endpointFamily C.uint8_t,
	endpointBytes *C.uint8_t,
	endpointPort C.uint16_t,
	tunFileDescriptor C.int32_t,
) C.int32_t {
	return startDevourUserspace(
		payload,
		payloadLength,
		engineKind,
		endpointFamily,
		endpointBytes,
		endpointPort,
		tunFileDescriptor,
		true,
		nil,
		nil,
	)
}

func startDevourUserspace(
	payload *C.uint8_t,
	payloadLength C.size_t,
	engineKind C.int32_t,
	endpointFamily C.uint8_t,
	endpointBytes *C.uint8_t,
	endpointPort C.uint16_t,
	tunFileDescriptor C.int32_t,
	underNetworkExtension bool,
	closed *atomic.Bool,
	protect devourmobile.SocketProtector,
) C.int32_t {
	if payload == nil || payloadLength == 0 ||
		payloadLength > C.size_t(128*1024) || endpointBytes == nil ||
		endpointPort == 0 || tunFileDescriptor < 0 {
		wipeInput(payload, payloadLength)
		return -1
	}
	addressLength := 0
	switch uint8(endpointFamily) {
	case 4:
		addressLength = 4
	case 6:
		addressLength = 16
	default:
		wipeInput(payload, payloadLength)
		return -1
	}
	configuration := C.GoBytes(unsafe.Pointer(payload), C.int(payloadLength))
	C.memset(unsafe.Pointer(payload), 0, payloadLength)
	defer wipeBridgeBytes(configuration)
	addressBytes := C.GoBytes(unsafe.Pointer(endpointBytes), C.int(addressLength))
	defer wipeBridgeBytes(addressBytes)
	var address netip.Addr
	if addressLength == 4 {
		var value [4]byte
		copy(value[:], addressBytes)
		address = netip.AddrFrom4(value)
	} else {
		var value [16]byte
		copy(value[:], addressBytes)
		address = netip.AddrFrom16(value)
	}
	preparedEndpoint := netip.AddrPortFrom(address, uint16(endpointPort))
	engine, err := devourmobile.Start(
		int(engineKind),
		configuration,
		preparedEndpoint,
		int(tunFileDescriptor),
		underNetworkExtension,
		protect,
	)
	if err != nil {
		return -1
	}

	devourUserspaceRegistry.Lock()
	defer devourUserspaceRegistry.Unlock()
	for candidate := int32(1); candidate < math.MaxInt32; candidate++ {
		if _, occupied := devourUserspaceRegistry.handles[candidate]; occupied {
			continue
		}
		devourUserspaceRegistry.handles[candidate] =
			&devourUserspaceHandle{engine: engine, closed: closed}
		return C.int32_t(candidate)
	}
	if closed != nil {
		closed.Store(true)
	}
	_ = engine.Close()
	return -1
}

//export rbseHealthy
func rbseHealthy(handle C.int32_t) C.int32_t {
	devourUserspaceRegistry.Lock()
	owned := devourUserspaceRegistry.handles[int32(handle)]
	devourUserspaceRegistry.Unlock()
	if owned == nil || !owned.engine.Healthy() {
		return 0
	}
	return 1
}

//export rbseTurnOff
func rbseTurnOff(handle C.int32_t) {
	devourUserspaceRegistry.Lock()
	owned := devourUserspaceRegistry.handles[int32(handle)]
	if owned != nil && owned.closed != nil {
		// Already-admitted C calls are drained by JNI; late dialers stop here.
		owned.closed.Store(true)
	}
	delete(devourUserspaceRegistry.handles, int32(handle))
	devourUserspaceRegistry.Unlock()
	if owned != nil {
		_ = owned.engine.Close()
	}
}

// rbseSetRouting binds device routing rules (the app's Xray-format export
// JSON; empty = off) and the shipped geodata directory for the next start.
//
//export rbseSetRouting
func rbseSetRouting(document *C.uint8_t, documentLength C.size_t, directory *C.char) C.int32_t {
	if documentLength > C.size_t(devourmobile.MaximumRoutingDocumentBytes) || (documentLength > 0 && (document == nil || directory == nil)) {
		_ = devourmobile.SetRouting(nil, "")
		return -1
	}
	var bytes []byte
	if documentLength > 0 {
		bytes = C.GoBytes(unsafe.Pointer(document), C.int(documentLength))
	}
	path := ""
	if directory != nil {
		path = C.GoString(directory)
	}
	if devourmobile.SetRouting(bytes, path) != nil {
		return -1
	}
	return 0
}

// rbseTrafficJournal applies setEnabled (-1 keep, 0 off, 1 on) and returns a
// malloc'd CBOR ["traffic_journal_v1", enabled, next, [[seq, ms, network,
// destination, domain, rule, outbound]...]]; the caller frees it.
//
//export rbseTrafficJournal
func rbseTrafficJournal(since C.uint64_t, setEnabled C.int32_t, output **C.uint8_t, outputLength *C.size_t) C.int32_t {
	if output == nil || outputLength == nil {
		return -1
	}
	if setEnabled == 0 || setEnabled == 1 {
		devourmobile.SetJournalEnabled(setEnabled == 1)
	}
	enabled, next, entries := devourmobile.JournalSnapshot(uint64(since))
	encoded := devourmobile.EncodeJournalSnapshot(enabled, next, entries)
	memory := C.malloc(C.size_t(len(encoded)))
	if memory == nil {
		return -1
	}
	C.memcpy(memory, unsafe.Pointer(&encoded[0]), C.size_t(len(encoded)))
	*output = (*C.uint8_t)(memory)
	*outputLength = C.size_t(len(encoded))
	return 0
}

func wipeInput(payload *C.uint8_t, payloadLength C.size_t) {
	if payload != nil && payloadLength > 0 && payloadLength <= C.size_t(128*1024) {
		C.memset(unsafe.Pointer(payload), 0, payloadLength)
	}
}

func wipeBridgeBytes(values []byte) {
	for index := range values {
		values[index] = 0
	}
}
