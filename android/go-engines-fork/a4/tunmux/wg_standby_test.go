package tunmux

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"net/netip"
	"regexp"
	"strconv"
	"testing"
	"time"

	"golang.org/x/crypto/curve25519"
	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun"
	"golang.zx2c4.com/wireguard/tun/tuntest"
)

var (
	clientAddress = netip.MustParseAddr("10.77.0.2")
	targetAddress = netip.MustParseAddr("10.77.0.1")
)

type keyPair struct{ private, public string }

func newKeyPair(t *testing.T) keyPair {
	t.Helper()
	var private [32]byte
	if _, err := rand.Read(private[:]); err != nil {
		t.Fatal(err)
	}
	private[0] &= 248
	private[31] = (private[31] & 127) | 64
	public, err := curve25519.X25519(private[:], curve25519.Basepoint)
	if err != nil {
		t.Fatal(err)
	}
	return keyPair{hex.EncodeToString(private[:]), hex.EncodeToString(public)}
}

var listenPortPattern = regexp.MustCompile(`(?m)^listen_port=(\d+)$`)

func listenPort(t *testing.T, d *device.Device) int {
	t.Helper()
	state, err := d.IpcGet()
	if err != nil {
		t.Fatal(err)
	}
	match := listenPortPattern.FindStringSubmatch(state)
	if match == nil {
		t.Fatal("no listen_port")
	}
	port, _ := strconv.Atoi(match[1])
	return port
}

func newDevice(t *testing.T, tunDevice tun.Device, name string) *device.Device {
	t.Helper()
	d := device.NewDevice(tunDevice, conn.NewStdNetBind(), device.NewLogger(device.LogLevelError, name+": "))
	t.Cleanup(d.Close)
	return d
}

// server is a remote entry: a WireGuard device on its own channel tun.
type server struct {
	keys   keyPair
	tun    *tuntest.ChannelTUN
	device *device.Device
	port   int
}

func newServer(t *testing.T, client keyPair) *server {
	t.Helper()
	s := &server{keys: newKeyPair(t), tun: tuntest.NewChannelTUN()}
	s.device = newDevice(t, s.tun.TUN(), "server")
	config := fmt.Sprintf("private_key=%s\nlisten_port=0\nreplace_peers=true\npublic_key=%s\nallowed_ip=%s/32\n",
		s.keys.private, client.public, clientAddress)
	if err := s.device.IpcSet(config); err != nil {
		t.Fatal(err)
	}
	if err := s.device.Up(); err != nil {
		t.Fatal(err)
	}
	s.port = listenPort(t, s.device)
	return s
}

// newClient configures a client device on a mux port towards s.
func newClient(t *testing.T, port *WireGuardPort, client keyPair, s *server) *device.Device {
	t.Helper()
	d := newDevice(t, port, "client")
	config := fmt.Sprintf("private_key=%s\nlisten_port=0\nreplace_peers=true\npublic_key=%s\nendpoint=127.0.0.1:%d\nallowed_ip=0.0.0.0/0\n",
		client.private, s.keys.public, s.port)
	if err := d.IpcSet(config); err != nil {
		t.Fatal(err)
	}
	if err := d.Up(); err != nil {
		t.Fatal(err)
	}
	// The server learns the client's endpoint from the first handshake.
	return d
}

func waitHandshake(t *testing.T, d *device.Device, within time.Duration) {
	t.Helper()
	deadline := time.Now().Add(within)
	for time.Now().Before(deadline) {
		if age := d.DevourHandshakeAgeSeconds(); age >= 0 {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatal("standby device did not complete a handshake")
}

func expectAtServer(t *testing.T, s *server, want []byte) {
	t.Helper()
	select {
	case got := <-s.tun.Inbound:
		if !bytes.Equal(got, want) {
			t.Fatalf("server received a different packet")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("packet did not reach the server")
	}
}

func expectNoneAtServer(t *testing.T, s *server) {
	t.Helper()
	select {
	case <-s.tun.Inbound:
		t.Fatal("standby server received user traffic")
	case <-time.After(300 * time.Millisecond):
	}
}

func TestStandbyWireGuardHandshakesWithoutTrafficAndTakesOverOnActivate(t *testing.T) {
	real := tuntest.NewChannelTUN()
	m := New(real.TUN())
	defer m.Close()
	client := newKeyPair(t)

	primaryServer := newServer(t, client)
	standbyServer := newServer(t, client)

	primaryPort, err := m.AttachWireGuard()
	if err != nil {
		t.Fatal(err)
	}
	standbyPort, err := m.AttachWireGuard()
	if err != nil {
		t.Fatal(err)
	}
	primary := newClient(t, primaryPort, client, primaryServer)
	standby := newClient(t, standbyPort, client, standbyServer)
	if err := primaryPort.Activate(); err != nil {
		t.Fatal(err)
	}

	// The standby keeps its own authenticated session with no user traffic.
	standby.DevourSetKeepalive(1)
	waitHandshake(t, standby, 5*time.Second)

	ping := tuntest.Ping(targetAddress, clientAddress)
	real.Outbound <- ping
	expectAtServer(t, primaryServer, ping)
	expectNoneAtServer(t, standbyServer)

	// Replies decrypted by the primary reach the shared tun.
	reply := tuntest.Ping(clientAddress, targetAddress)
	primaryServer.tun.Outbound <- reply
	select {
	case got := <-real.Inbound:
		if !bytes.Equal(got, reply) {
			t.Fatal("tun received a different reply")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("primary reply did not reach the tun")
	}

	// Promotion: the next packet uses the already authenticated standby, and
	// the tun is never closed or reopened.
	if err := standbyPort.Activate(); err != nil {
		t.Fatal(err)
	}
	ping2 := tuntest.Ping(targetAddress, clientAddress)
	real.Outbound <- ping2
	expectAtServer(t, standbyServer, ping2)

	// A late reply from the old primary still reaches the tun (make-before-break).
	primaryServer.tun.Outbound <- reply
	select {
	case <-real.Inbound:
	case <-time.After(5 * time.Second):
		t.Fatal("late primary reply was lost after the switch")
	}

	// The old primary can be retired without touching the tun.
	primary.Close()
	ping3 := tuntest.Ping(targetAddress, clientAddress)
	real.Outbound <- ping3
	expectAtServer(t, standbyServer, ping3)
	if m.Err() != nil {
		t.Fatalf("mux stopped: %v", m.Err())
	}
}

// The inactive engine gets a private probe through its authenticated encrypted
// transport. Neither the active engine nor the shared real TUN sees that probe.
func TestInactiveWireGuardProbeRequiresEncryptedEchoAndDoesNotLeakToTun(t *testing.T) {
	real := tuntest.NewChannelTUN()
	m := New(real.TUN())
	defer m.Close()
	client := newKeyPair(t)
	primaryServer := newServer(t, client)
	standbyServer := newServer(t, client)
	primaryPort, _ := m.AttachWireGuard()
	standbyPort, _ := m.AttachWireGuard()
	_ = newClient(t, primaryPort, client, primaryServer)
	_ = newClient(t, standbyPort, client, standbyServer)
	_ = primaryPort.Activate()
	result := make(chan int, 1)
	go func() { result <- standbyPort.ProbeIPv4(clientAddress.AsSlice(), 1500*time.Millisecond) }()
	var request []byte
	select {
	case request = <-standbyServer.tun.Inbound:
	case <-time.After(1500 * time.Millisecond):
		t.Fatal("encrypted reserve probe not received")
	}
	if len(request) != 64 || !bytes.Equal(request[16:20], []byte{1, 1, 1, 1}) {
		t.Fatal("wrong ICMP probe target")
	}
	standbyServer.tun.Outbound <- echoReply(request)
	select {
	case status := <-result:
		if status != ProbeSuccess {
			t.Fatalf("status=%d", status)
		}
	case <-time.After(1500 * time.Millisecond):
		t.Fatal("encrypted reply did not complete probe")
	}
	expectNoneAtServer(t, primaryServer)
	select {
	case <-real.Inbound:
		t.Fatal("private probe response leaked to shared TUN")
	case <-time.After(100 * time.Millisecond):
	}
	if !primaryPort.IsActive() || standbyPort.IsActive() {
		t.Fatal("probe activated reserve")
	}
}

func TestEntryProbeRequiresNewHandshakeAndHonorsRateGuard(t *testing.T) {
	real := tuntest.NewChannelTUN()
	m := New(real.TUN())
	defer m.Close()
	client := newKeyPair(t)
	remote := newServer(t, client)
	port, _ := m.AttachWireGuard()
	d := newClient(t, port, client, remote)
	if got := d.DevourProbeEntry(1500 * time.Millisecond); got != 1 {
		t.Fatalf("fresh authenticated handshake=%d", got)
	}
	if got := d.DevourProbeEntry(1500 * time.Millisecond); got != -1 {
		t.Fatalf("rate limited probe=%d", got)
	}
	remote.device.Close()
	time.Sleep(device.RekeyTimeout + 50*time.Millisecond)
	start := time.Now()
	if got := d.DevourProbeEntry(1500 * time.Millisecond); got != 0 {
		t.Fatalf("dead remote probe=%d", got)
	}
	if time.Since(start) > 2*time.Second {
		t.Fatal("entry probe exceeded bounded timeout")
	}
}
