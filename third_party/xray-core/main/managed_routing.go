package main

import (
	"encoding/binary"
	"encoding/json"
	"io"

	"github.com/xtls/xray-core/app/router"
	"github.com/xtls/xray-core/infra/conf"
)

// The agent owns both pipes. The startup frame is consumed by the existing
// config loader. Each later frame contains a length, a sequence and rule-only
// JSON. A fixed acknowledgement is written only after rejection or atomic
// replacement. Stdin EOF remains the graceful managed-child shutdown signal.
func serveManagedRouting(in io.Reader, ack io.Writer, replace func(*router.Config) error) {
	var header [12]byte
	var response [9]byte
	for {
		if _, err := io.ReadFull(in, header[:]); err != nil {
			return
		}
		size := binary.LittleEndian.Uint32(header[:4])
		if size == 0 || size > 1024*1024-12 {
			return
		}
		data := make([]byte, size)
		if _, err := io.ReadFull(in, data); err != nil {
			return
		}
		copy(response[:8], header[4:])
		response[8] = 0
		var config conf.RouterConfig
		if binary.LittleEndian.Uint64(header[4:]) != 0 && json.Unmarshal(data, &config) == nil {
			if built, err := config.Build(); err == nil && replace(built) == nil {
				response[8] = 1
			}
		}
		if n, err := ack.Write(response[:]); err != nil || n != len(response) {
			return
		}
	}
}
