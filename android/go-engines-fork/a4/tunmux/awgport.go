package tunmux

import (
	"os"
	"sync"

	"app.devour.client/a1-go-engines/packetjournal"
	"github.com/amnezia-vpn/amneziawg-go/v3/tun"
)

// AmneziaPort adapts a Port to the AmneziaWG tun.Device interface.
type AmneziaPort struct {
	*Port
	events    chan tun.Event
	closeOnce sync.Once
}

// AttachAmnezia returns an inactive Port usable as an AmneziaWG tun.Device.
func (m *Mux) AttachAmnezia() (*AmneziaPort, error) {
	port, err := m.attach(packetjournal.AmneziaWG)
	if err != nil {
		return nil, err
	}
	w := &AmneziaPort{Port: port, events: make(chan tun.Event, 1)}
	// The real tun is already up; the engine must see it as up too.
	w.events <- tun.EventUp
	return w, nil
}

func (w *AmneziaPort) File() *os.File { return nil }

func (w *AmneziaPort) Name() (string, error) { return "devour-mux", nil }

func (w *AmneziaPort) Events() <-chan tun.Event { return w.events }

func (w *AmneziaPort) Close() error {
	w.closeOnce.Do(func() {
		_ = w.Port.Close()
		close(w.events)
	})
	return nil
}

var _ tun.Device = (*AmneziaPort)(nil)
