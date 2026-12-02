package wireguard

import (
	"fmt"
	"strings"

	awgconn "github.com/amnezia-vpn/amneziawg-go/v3/conn"
	awgdevice "github.com/amnezia-vpn/amneziawg-go/v3/device"
	awgtun "github.com/amnezia-vpn/amneziawg-go/v3/tun"
	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun"
)

var amneziaFields = [...]string{"jc", "jmin", "jmax", "s1", "s2", "s3", "s4", "h1", "h2", "h3", "h4"}

// ValidateAmnezia checks the bounds of the signed Devour AWG V1/V2
// configuration and rejects the ordinary WireGuard reserved-byte rewrite.
func (c *DeviceConfig) ValidateAmnezia() error {
	values := c.AmneziaObfuscation
	if values == nil {
		return nil
	}
	if !c.IsClient || !c.NoKernelTun || len(c.Reserved) != 0 {
		return fmt.Errorf("AmneziaWG requires a userspace outbound without WireGuard reserved bytes")
	}
	if len(values) != len(amneziaFields) ||
		values[0] > 128 || values[1] > values[2] || values[2] > 1280 ||
		values[3] > 1132 || values[4] > 1188 || values[5] > 1216 || values[6] > 1280 {
		return fmt.Errorf("invalid AmneziaWG obfuscation bounds")
	}
	headers := values[7:]
	for i, header := range headers {
		if header == 0 {
			return fmt.Errorf("invalid AmneziaWG message header")
		}
		for _, previous := range headers[:i] {
			if header == previous {
				return fmt.Errorf("duplicate AmneziaWG message header")
			}
		}
	}
	return nil
}

func appendAmneziaIPC(request *strings.Builder, values []uint32) {
	for i, value := range values {
		fmt.Fprintf(request, "%s=%d\n", amneziaFields[i], value)
	}
}

// Keep the established Xray gVisor TUN and interface-bound UDP dialer. Only
// the encryption device changes. The forks use distinct names for the same
// TUN event and socket callback interfaces.
func newAmneziaDevice(virtualTun tun.Device, bind conn.Bind, log *device.Logger) *awgdevice.Device {
	eventChannel := make(chan awgtun.Event, 1)
	go func() {
		defer close(eventChannel)
		for event := range virtualTun.Events() {
			eventChannel <- awgtun.Event(event)
		}
	}()
	return awgdevice.NewDevice(
		amneziaTun{Device: virtualTun, events: eventChannel},
		amneziaBind{Bind: bind},
		&awgdevice.Logger{Verbosef: log.Verbosef, Errorf: log.Errorf},
	)
}

type amneziaTun struct {
	tun.Device
	events <-chan awgtun.Event
}

func (t amneziaTun) Events() <-chan awgtun.Event { return t.events }

type amneziaBind struct{ conn.Bind }

func (bind amneziaBind) Open(port uint16) ([]awgconn.ReceiveFunc, uint16, error) {
	receivers, actualPort, err := bind.Bind.Open(port)
	if err != nil {
		return nil, 0, err
	}
	result := make([]awgconn.ReceiveFunc, len(receivers))
	for i, receive := range receivers {
		endpoints := make([]conn.Endpoint, bind.BatchSize())
		result[i] = func(packets [][]byte, sizes []int, peers []awgconn.Endpoint) (int, error) {
			n, err := receive(packets, sizes, endpoints[:len(peers)])
			for j := range n {
				peers[j] = endpoints[j]
				endpoints[j] = nil
			}
			return n, err
		}
	}
	return result, actualPort, nil
}

func (bind amneziaBind) Send(packets [][]byte, endpoint awgconn.Endpoint) error {
	return bind.Bind.Send(packets, endpoint)
}

func (bind amneziaBind) ParseEndpoint(endpoint string) (awgconn.Endpoint, error) {
	return bind.Bind.ParseEndpoint(endpoint)
}
