package wireguard

import (
	"bytes"
	"net/netip"
	"slices"
	"strings"
	"testing"

	"google.golang.org/protobuf/proto"
)

func TestAmneziaObfuscationReachesDevice(t *testing.T) {
	const privateKey = "1010101010101010101010101010101010101010101010101010101010101010"
	obfuscation := []uint32{5, 32, 64, 9, 11, 13, 15, 16909060, 286397204, 555885348, 825373492}
	config := &DeviceConfig{
		SecretKey: privateKey, IsClient: true, NoKernelTun: true,
		AmneziaObfuscation: obfuscation,
	}
	encoded, err := proto.Marshal(config)
	if err != nil {
		t.Fatal(err)
	}
	received := new(DeviceConfig)
	if err := proto.Unmarshal(encoded, received); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(received.GetAmneziaObfuscation(), obfuscation) {
		t.Fatal("protobuf transport lost AWG obfuscation")
	}
	if err := received.ValidateAmnezia(); err != nil {
		t.Fatal(err)
	}

	virtualTun, err := createGVisorTun([]netip.Addr{netip.MustParseAddr("192.0.2.10")}, 1280, nil)
	if err != nil {
		t.Fatal(err)
	}
	bind := &netBindClient{
		netBind: netBind{workers: 1, readQueue: make(chan *netReadInfo)},
		amnezia: true,
	}
	defer virtualTun.Close()
	handler := &Handler{conf: received, bind: bind}
	if err := virtualTun.BuildDevice(handler.createIPCRequest(), bind, true); err != nil {
		t.Fatal(err)
	}
	device := virtualTun.(*gvisorNet).device.(interface{ IpcGet() (string, error) })
	applied, err := device.IpcGet()
	if err != nil {
		t.Fatal(err)
	}
	const expected = "jc=5\njmin=32\njmax=64\ns1=9\ns2=11\ns3=13\ns4=15\nh1=16909060\nh2=286397204\nh3=555885348\nh4=825373492\n"
	if !strings.Contains(applied, expected) {
		t.Fatal("the AmneziaWG device did not retain every signed obfuscation field")
	}
}

func TestAmneziaRejectsWireGuardReservedBytes(t *testing.T) {
	config := &DeviceConfig{
		IsClient: true, NoKernelTun: true, Reserved: []byte{1, 2, 3},
		AmneziaObfuscation: []uint32{5, 32, 64, 9, 11, 13, 15, 1, 2, 3, 4},
	}
	if err := config.ValidateAmnezia(); err == nil {
		t.Fatal("accepted WireGuard reserved bytes on an AWG outbound")
	}
}

func TestAmneziaDoesNotRewriteDatagramHeader(t *testing.T) {
	datagram := []byte{4, 3, 2, 1, 99, 98}
	for _, amnezia := range []bool{false, true} {
		bind := &netBindClient{amnezia: amnezia}
		got := bytes.Clone(datagram)
		bind.normalizeReply(got)
		want := datagram
		if !amnezia {
			want = []byte{4, 0, 0, 0, 99, 98}
		}
		if !bytes.Equal(got, want) {
			t.Fatalf("AmneziaWG=%t: unexpected datagram bytes %v", amnezia, got)
		}
	}
}
