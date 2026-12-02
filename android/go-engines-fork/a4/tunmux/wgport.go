package tunmux

import (
	"os"
	"sync"

	"app.devour.client/a1-go-engines/packetjournal"
	"golang.zx2c4.com/wireguard/tun"
)

// WireGuardPort adapts a Port to the WireGuard tun.Device interface.
type WireGuardPort struct {
	*Port
	events    chan tun.Event
	closeOnce sync.Once
}

// AttachWireGuard returns an inactive Port usable as a WireGuard tun.Device.
func (m *Mux) AttachWireGuard() (*WireGuardPort, error) {
	port, err := m.attach(packetjournal.WireGuard)
	if err != nil {
		return nil, err
	}
	w := &WireGuardPort{Port: port, events: make(chan tun.Event, 1)}
	// The real tun is already up; the engine must see it as up too.
	w.events <- tun.EventUp
	return w, nil
}

func (w *WireGuardPort) File() *os.File { return nil }

func (w *WireGuardPort) Name() (string, error) { return "devour-mux", nil }

func (w *WireGuardPort) Events() <-chan tun.Event { return w.events }

func (w *WireGuardPort) Close() error {
	w.closeOnce.Do(func() {
		_ = w.Port.Close()
		close(w.events)
	})
	return nil
}

var _ tun.Device = (*WireGuardPort)(nil)
