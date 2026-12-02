package singapi

/*
#include <stdint.h>
#include <stdlib.h>
int journalOpenVpnSelect(uint64_t epoch);
size_t journalOpenVpnRead(uint8_t *data, size_t capacity, size_t *size, int *from_app);
*/
import "C"

import (
	"encoding/binary"
	"time"
	"unsafe"

	"app.devour.client/a1-go-engines/packetjournal"
	"github.com/sagernet/sing-box/devourmobile"
)

// These fields are confined to the serialized Java journal control/worker
// calls. Packet producers see only the atomic capture selection.
var journalSource struct {
	engine           packetjournal.Engine
	capture          *packetjournal.Capture
	epoch, xraySince uint64
	lastPrune        time.Time
}

//export rbJournalSelect
func rbJournalSelect(engine C.int32_t) C.int {
	selected := packetjournal.Engine(engine)
	if journalSource.engine == packetjournal.OpenVPN {
		C.journalOpenVpnSelect(0)
	}
	devourmobile.SetJournalEnabled(selected == packetjournal.Xray)
	journalSource.engine, journalSource.xraySince = 0, 0
	journalSource.capture = packetjournal.Select(selected)
	if selected == packetjournal.OpenVPN {
		journalSource.epoch++
		if C.journalOpenVpnSelect(C.uint64_t(journalSource.epoch)) == 0 {
			journalSource.capture = packetjournal.Select(0)
			return 0
		}
	}
	journalSource.engine = selected
	return 1
}

func encodeRow(out []byte, row packetjournal.Row) []byte {
	out = append(out, byte(row.Engine))
	out = binary.BigEndian.AppendUint64(out, uint64(row.At.UnixMilli()))
	protocol := row.Tuple.Protocol
	local, remote := row.Tuple.Local, row.Tuple.Remote
	out = append(out, protocol, byte(local.Addr().BitLen()/8))
	if local.IsValid() {
		out = append(out, local.Addr().AsSlice()...)
		out = append(out, remote.Addr().AsSlice()...)
		out = binary.BigEndian.AppendUint16(out, local.Port())
		out = binary.BigEndian.AppendUint16(out, remote.Port())
	}
	for _, value := range [...]string{row.Destination, row.Domain, row.Rule, row.Outbound} {
		out = binary.BigEndian.AppendUint16(out, uint16(len(value)))
		out = append(out, value...)
	}
	return out
}

//export rbJournalDrain
func rbJournalDrain(length *C.size_t) *C.uint8_t {
	const batch = 128
	var out []byte
	if journalSource.engine == packetjournal.Xray {
		_, _, rows := devourmobile.JournalSnapshot(journalSource.xraySince)
		for _, row := range rows[:min(batch, len(rows))] {
			protocol := uint8(packetjournal.TCP)
			if row.Network == "udp" {
				protocol = packetjournal.UDP
			}
			out = encodeRow(out, packetjournal.Row{
				At: time.UnixMilli(row.UnixMillis), Tuple: packetjournal.Tuple{Protocol: protocol}, Engine: packetjournal.Xray,
				Destination: row.Destination, Domain: row.Domain, Rule: row.Rule, Outbound: row.Outbound,
			})
			journalSource.xraySince = row.Sequence
		}
	}
	if capture := journalSource.capture; capture != nil {
		if journalSource.engine == packetjournal.OpenVPN {
			var data [256 + 2048 + 2]C.uint8_t
			var size C.size_t
			var fromApp C.int
			for i := 0; i < batch; i++ {
				n := C.journalOpenVpnRead(&data[0], C.size_t(len(data)), &size, &fromApp)
				if n == 0 {
					break
				}
				prefix := unsafe.Slice((*byte)(unsafe.Pointer(&data[0])), int(n))
				capture.Observe(packetjournal.OpenVPN, packetjournal.Packet{First: prefix, Size: int(size)}, fromApp != 0)
			}
			clear(data[:])
		}
		capture.Drain(batch, func(row packetjournal.Row) { out = encodeRow(out, row) })
		if now := time.Now(); now.Sub(journalSource.lastPrune) >= time.Second {
			capture.Prune(now)
			journalSource.lastPrune = now
		}
	}
	*length = C.size_t(len(out))
	if len(out) == 0 {
		return nil
	}
	return (*C.uint8_t)(C.CBytes(out))
}
