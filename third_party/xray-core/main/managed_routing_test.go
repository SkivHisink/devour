package main

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"sync"
	"testing"

	"github.com/xtls/xray-core/app/router"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/session"
	routingsession "github.com/xtls/xray-core/features/routing/session"
	"github.com/xtls/xray-core/infra/conf"
)

func routingFrame(sequence uint64, policy string) []byte {
	var frame [12]byte
	binary.LittleEndian.PutUint32(frame[:4], uint32(len(policy)))
	binary.LittleEndian.PutUint64(frame[4:], sequence)
	return append(frame[:], policy...)
}

func TestApplicationExtensionCannotReachHistoricalRoutingBuild(t *testing.T) {
	for _, frame := range []string{
		`{"rules":false,"devourApplicationPolicy":"probe","revision":0}`,
		`{"rules":false,"devourApplicationPolicy":"prepare","revision":1,"routing":{"rules":[]}}`,
		`{"rules":false,"devourApplicationPolicy":"publish","revision":1}`,
	} {
		var legacy conf.RouterConfig
		if json.Unmarshal([]byte(frame), &legacy) == nil {
			t.Fatalf("legacy RouterConfig accepted extension: %s", frame)
		}
		var ack bytes.Buffer
		serveManagedRouting(bytes.NewReader(routingFrame(1, frame)), &ack, func(*router.Config) error {
			t.Fatal("peer without application policy attempted legacy replacement")
			return nil
		}, nil)
		if reply := ack.Bytes(); len(reply) != 9 || reply[8] != 0 {
			t.Fatalf("peer without application policy sent wrong acknowledgement: %x", reply)
		}
	}
}

func TestManagedRoutingFramesPreservePriorPolicyOnReject(t *testing.T) {
	const (
		block = `{"type":"field","ip":["192.168.10.66"],"network":"tcp","outboundTag":"devour-block"}`
		local = `{"type":"field","ip":["192.168.0.0/16"],"outboundTag":"devour-direct"}`
		entry = `{"type":"field","network":"tcp,udp","outboundTag":"devour-reality"}`
	)
	rules := func(contents string) string {
		return `{"domainStrategy":"AsIs","rules":[` + contents + `]}`
	}
	r := new(router.Router)
	if err := r.Init(context.Background(), &router.Config{}, nil, nil, nil); err != nil {
		t.Fatal(err)
	}
	var ack bytes.Buffer
	apply := func(rev uint64, policy string, status byte) {
		t.Helper()
		ack.Reset()
		serveManagedRouting(bytes.NewReader(routingFrame(rev, policy)), &ack, r.ReplaceManagedRules, nil)
		got := ack.Bytes()
		if len(got) != 9 || binary.LittleEndian.Uint64(got) != rev || got[8] != status {
			t.Fatalf("bad acknowledgement %x", got)
		}
	}
	pick := func(address string, network net.Network) (string, error) {
		ctx := session.ContextWithOutbounds(context.Background(), []*session.Outbound{{
			Target: net.Destination{Network: network, Address: net.ParseAddress(address), Port: 3389},
		}})
		route, err := r.PickRoute(routingsession.AsRoutingContext(ctx))
		if err != nil {
			return "", err
		}
		return route.GetOutboundTag(), nil
	}
	expect := func(address string, network net.Network, want string) {
		t.Helper()
		if got, err := pick(address, network); err != nil || got != want {
			t.Fatalf("%s got %q with %v, want %q", address, got, err, want)
		}
	}
	apply(1, rules(block+","+local+","+entry), 1)
	expect("192.168.10.66", net.Network_TCP, "devour-block")
	expect("192.168.10.66", net.Network_UDP, "devour-direct")
	expect("192.168.10.1", net.Network_TCP, "devour-direct")
	expect("8.8.8.8", net.Network_TCP, "devour-reality")

	apply(2, rules(entry+`,{"outboundTag":"devour-block"}`), 0)
	expect("192.168.10.66", net.Network_TCP, "devour-block")
	apply(3, rules(entry), 1)
	expect("192.168.10.66", net.Network_TCP, "devour-reality")
	apply(4, rules(local+","+block+","+entry), 1)
	expect("192.168.10.66", net.Network_TCP, "devour-direct")

	// Concurrent routing can observe either complete revision and must
	// always have the unaffected entry fallback available.
	var traffic sync.WaitGroup
	traffic.Go(func() {
		for range 10000 {
			if got, err := pick("8.8.8.8", net.Network_TCP); err != nil || got != "devour-reality" {
				t.Errorf("entry fallback interrupted: %q, %v", got, err)
				return
			}
		}
	})
	apply(5, rules(block+","+entry), 1)
	apply(6, rules(local+","+entry), 1)
	traffic.Wait()
	expect("192.168.10.66", net.Network_TCP, "devour-direct")
}
