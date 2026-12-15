package main

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"

	"github.com/xtls/xray-core/app/router"
	"github.com/xtls/xray-core/infra/conf"
	"github.com/xtls/xray-core/main/confloader"
)

// The agent owns both pipes. The startup frame is consumed by the existing
// config loader. Each later frame contains a length, a sequence and rule-only
// JSON. A fixed acknowledgement is written only after rejection or atomic
// replacement. Stdin EOF remains the graceful managed-child shutdown signal.
func serveManagedRouting(in io.Reader, ack io.Writer, replace func(*router.Config) error, application *router.Router) {
	var header [12]byte
	var response [9]byte
	for {
		if _, err := io.ReadFull(in, header[:]); err != nil {
			return
		}
		size := binary.LittleEndian.Uint32(header[:4])
		if size == 0 || size > confloader.MaximumManagedConfigurationBytes-uint32(len(header)) {
			return
		}
		data := make([]byte, size)
		if _, err := io.ReadFull(in, data); err != nil {
			return
		}
		copy(response[:8], header[4:])
		response[8] = 0
		var config conf.RouterConfig
		if binary.LittleEndian.Uint64(header[4:]) != 0 {
			if bytes.HasPrefix(data, []byte(`{"rules":false,"devourApplicationPolicy":`)) {
				response[8] = managedApplicationReply(data, application)
			} else if json.Unmarshal(data, &config) == nil {
				if built, err := config.Build(); err == nil {
					if err := replace(built); err == nil {
						response[8] = 1
					} else if errors.Is(err, router.ErrManagedApplicationFlowUnconfirmed) {
						response[8] = 3
					}
				}
			}
		}
		if n, err := ack.Write(response[:]); err != nil || n != len(response) {
			return
		}
	}
}

func managedApplicationReply(data []byte, application *router.Router) byte {
	if application == nil || !application.ManagedApplicationPolicyEnabled() {
		return 0
	}
	var control struct {
		Command  string          `json:"devourApplicationPolicy"`
		Revision uint64          `json:"revision"`
		Routing  json.RawMessage `json:"routing"`
	}
	if json.Unmarshal(data, &control) != nil {
		return 0
	}
	if control.Command == "probe" && control.Revision == 0 && len(control.Routing) == 0 {
		return 2
	}
	var config *router.Config
	if control.Command == "prepare" {
		var routing conf.RouterConfig
		if json.Unmarshal(control.Routing, &routing) != nil {
			return 0
		}
		var err error
		config, err = routing.Build()
		if err != nil {
			return 0
		}
	} else if len(control.Routing) != 0 {
		return 0
	}
	err := application.ManagedApplicationPolicy(control.Command, control.Revision, config)
	if errors.Is(err, router.ErrManagedApplicationFlowUnconfirmed) {
		return 3
	}
	if err != nil {
		return 0
	}
	return 2
}
