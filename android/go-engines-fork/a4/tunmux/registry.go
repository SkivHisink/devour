package tunmux

import (
	"math"
	"sync"
)

// The JNI layer refers to a Mux by a small positive id, shared by every
// engine package in the single Go runtime.
var registry = struct {
	sync.Mutex
	muxes map[int32]*Mux
}{muxes: make(map[int32]*Mux)}

// Register returns a new id for m, or -1 when none is free.
func Register(m *Mux) int32 {
	registry.Lock()
	defer registry.Unlock()
	for id := int32(1); id < math.MaxInt32; id++ {
		if _, used := registry.muxes[id]; !used {
			registry.muxes[id] = m
			return id
		}
	}
	return -1
}

// Lookup returns the Mux registered under id, or nil.
func Lookup(id int32) *Mux {
	registry.Lock()
	defer registry.Unlock()
	return registry.muxes[id]
}

// Unregister removes id and returns its Mux, or nil.
func Unregister(id int32) *Mux {
	registry.Lock()
	defer registry.Unlock()
	m := registry.muxes[id]
	delete(registry.muxes, id)
	return m
}
