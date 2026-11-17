package tun

import (
	"sync"
	"testing"
	"time"

	"github.com/xtls/xray-core/common/net"
)

func TestUDPSourceSocketCannotReuseAnotherDestinationsRoutingDecision(t *testing.T) {
	handler := newUdpConnectionHandler(func(net.Conn, net.Destination) {}, func([]byte, net.Destination, net.Destination) error { return nil })
	source := net.UDPDestination(net.ParseAddress("192.0.2.10"), 40000)
	first := net.UDPDestination(net.ParseAddress("198.51.100.1"), 443)
	second := net.UDPDestination(net.ParseAddress("203.0.113.1"), 443)
	handler.HandlePacket(source, first, []byte("first site"))
	handler.HandlePacket(source, second, []byte("second site"))
	handler.HandlePacket(source, first, []byte("same site"))
	if len(handler.udpConns) != 2 {
		t.Fatal("destinations shared a cached direct/proxy decision")
	}
	firstConn := handler.udpConns[udpFlow{src: source, dst: first}]
	secondConn := handler.udpConns[udpFlow{src: source, dst: second}]
	if len(firstConn.egress) != 2 || len(secondConn.egress) != 1 {
		t.Fatal("packets entered another destination's routed flow")
	}
	firstConn.Close()
	if len(handler.udpConns) != 1 || handler.udpConns[udpFlow{src: source, dst: second}] != secondConn {
		t.Fatal("retiring one destination removed the other destination")
	}
	secondConn.Close()
}

func TestUDPReplyAndRetirementShareTheSameLifetimeBarrier(t *testing.T) {
	entered, release := make(chan struct{}), make(chan struct{})
	writes := 0
	handler := newUdpConnectionHandler(func(net.Conn, net.Destination) {}, func([]byte, net.Destination, net.Destination) error {
		writes++
		close(entered)
		<-release
		return nil
	})
	handler.capture = func(net.Destination, net.Destination) (net.ProcessRoutingWitness, bool) {
		return net.ProcessRoutingWitness{}, false
	}
	source := net.UDPDestination(net.ParseAddress("192.0.2.10"), 40000)
	target := net.UDPDestination(net.ParseAddress("198.51.100.1"), 443)
	handler.HandlePacket(source, target, []byte("request"))
	old := handler.udpConns[udpFlow{src: source, dst: target}]
	wrote := make(chan struct{})
	go func() { old.Write([]byte("reply")); close(wrote) }()
	select {
	case <-entered:
	case <-time.After(time.Second):
		t.Fatal("reply did not enter its fake callback")
	}
	retired := make(chan struct{})
	go func() { old.Close(); close(retired) }()
	select {
	case <-retired:
		t.Fatal("retirement completed while a reply crossed its lifetime barrier")
	default:
	}
	close(release)
	<-wrote
	<-retired
	if _, err := old.Write([]byte("late reply")); err == nil || writes != 1 {
		t.Fatal("retired flow sent a reply into a replacement source tuple")
	}
}

func TestUDPPortOwnerAndPolicyEpochReuseRetiresOnlyTheOldFlow(t *testing.T) {
	handler := newUdpConnectionHandler(func(net.Conn, net.Destination) {}, func([]byte, net.Destination, net.Destination) error { return nil })
	witness := net.ProcessRoutingWitness{Process: net.SourceProcessIdentity{PID: 7, StartedAt: 11, AbsolutePath: "C:/Apps/first.exe"}, Epoch: "one"}
	handler.capture = func(net.Destination, net.Destination) (net.ProcessRoutingWitness, bool) { return witness, true }
	source := net.UDPDestination(net.ParseAddress("192.0.2.10"), 40000)
	target := net.UDPDestination(net.ParseAddress("198.51.100.1"), 443)
	var previous *udpConn
	for step := 0; step < 5; step++ {
		handler.HandlePacket(source, target, []byte("current packet"))
		if len(handler.udpConns) != 1 {
			t.Fatal("retired UDP identities accumulated without bound")
		}
		var current *udpConn
		for _, conn := range handler.udpConns {
			current = conn
		}
		if current == previous || current.SourceProcessIdentity() == nil || *current.SourceProcessIdentity() != witness.Process {
			t.Fatal("new packet reused an old owner/policy association")
		}
		if previous != nil {
			previous.Close()
			if len(handler.udpConns) != 1 {
				t.Fatal("late old-flow cleanup deleted the replacement owner")
			}
			if _, open := <-previous.egress; open {
				t.Fatal("old owner retained queued packets")
			}
		}
		previous = current
		switch step {
		case 0:
			witness.Process.PID++
		case 1:
			witness.Process.StartedAt++
		case 2:
			witness.Epoch = "new selected destination"
		case 3:
			witness.Process = net.SourceProcessIdentity{Unresolved: true}
		}
	}
	previous.Close()
}

func TestUDPSendingAndLateRetirementCannotCloseAReplacementChannel(t *testing.T) {
	handler := newUdpConnectionHandler(func(net.Conn, net.Destination) {}, func([]byte, net.Destination, net.Destination) error { return nil })
	handler.capture = func(net.Destination, net.Destination) (net.ProcessRoutingWitness, bool) {
		return net.ProcessRoutingWitness{}, false
	}
	source := net.UDPDestination(net.ParseAddress("192.0.2.10"), 40000)
	target := net.UDPDestination(net.ParseAddress("198.51.100.1"), 443)
	handler.HandlePacket(source, target, []byte("first"))
	old := handler.udpConns[udpFlow{src: source, dst: target}]
	var workers sync.WaitGroup
	workers.Add(2)
	go func() {
		defer workers.Done()
		for count := 0; count < 1000; count++ {
			handler.HandlePacket(source, target, []byte("packet"))
		}
	}()
	go func() {
		defer workers.Done()
		for count := 0; count < 1000; count++ {
			old.Close()
		}
	}()
	workers.Wait()
	for _, current := range handler.udpConns {
		current.Close()
	}
}

func TestUDPEffectiveRouteChangeRetiresOnlyItsDestination(t *testing.T) {
	handler := newUdpConnectionHandler(func(net.Conn, net.Destination) {}, func([]byte, net.Destination, net.Destination) error { return nil })
	source := net.UDPDestination(net.ParseAddress("192.0.2.10"), 40000)
	first := net.UDPDestination(net.ParseAddress("198.51.100.1"), 443)
	second := net.UDPDestination(net.ParseAddress("203.0.113.1"), 443)
	owner := net.SourceProcessIdentity{PID: 7, StartedAt: 11, AbsolutePath: "C:/Apps/first.exe"}
	routes := map[net.Destination]string{first: "unmatched", second: "unmatched"}
	handler.capture = func(src, dst net.Destination) (net.ProcessRoutingWitness, bool) {
		if src != source {
			t.Fatal("routing witness did not receive the source tuple")
		}
		return net.ProcessRoutingWitness{Process: owner, Epoch: routes[dst]}, true
	}
	handler.HandlePacket(source, first, []byte("first"))
	handler.HandlePacket(source, second, []byte("second"))
	firstFlow := udpFlow{src: source, dst: first, owner: owner, epoch: "unmatched"}
	secondFlow := udpFlow{src: source, dst: second, owner: owner, epoch: "unmatched"}
	firstConn, secondConn := handler.udpConns[firstFlow], handler.udpConns[secondFlow]
	routes[second] = "matched"
	handler.HandlePacket(source, first, []byte("unchanged"))
	if handler.udpConns[firstFlow] != firstConn || firstConn.retired.Load() || len(firstConn.egress) != 2 {
		t.Fatal("another destination's route change replaced the established association")
	}
	handler.HandlePacket(source, second, []byte("changed"))
	if !secondConn.retired.Load() || len(handler.udpConns) != 2 || handler.udpConns[firstFlow] != firstConn {
		t.Fatal("effective route change did not retire only the affected destination")
	}
	if _, err := secondConn.Write([]byte("late reply")); err == nil {
		t.Fatal("retired route accepted a late reply")
	}
	for _, current := range handler.udpConns {
		current.Close()
	}
}

func TestUDPSelectorChangePreservesOnlyTheSameProvenRouteAndOwner(t *testing.T) {
	handler := newUdpConnectionHandler(func(net.Conn, net.Destination) {}, func([]byte, net.Destination, net.Destination) error { return nil })
	source := net.UDPDestination(net.ParseAddress("192.0.2.10"), 40000)
	target := net.UDPDestination(net.ParseAddress("198.51.100.1"), 443)
	witness := net.ProcessRoutingWitness{Process: net.SourceProcessIdentity{PID: 7, StartedAt: 11, AbsolutePath: "C:/Apps/first.exe"}, Epoch: "unmatched"}
	handler.capture = func(net.Destination, net.Destination) (net.ProcessRoutingWitness, bool) { return witness, true }
	handler.HandlePacket(source, target, []byte("domain-selected proxy"))
	firstFlow := udpFlow{src: source, dst: target, owner: witness.Process, epoch: witness.Epoch}
	first := handler.udpConns[firstFlow]
	checks := 0
	tag, proven := "proxy", true
	first.RecordRoutingDecision("proxy", func() (string, bool) { checks++; return tag, proven })
	witness.Epoch = "matched"
	handler.HandlePacket(source, target, []byte("own IP learned"))
	currentFlow := udpFlow{src: source, dst: target, owner: witness.Process, epoch: witness.Epoch}
	if handler.udpConns[currentFlow] != first || first.retired.Load() || len(first.egress) != 2 || checks != 1 {
		t.Fatal("unchanged proven proxy decision replaced its existing UDP socket")
	}
	tag = "direct"
	witness.Epoch = "unmatched"
	handler.HandlePacket(source, target, []byte("effective route changed"))
	second := handler.udpConns[firstFlow]
	if !first.retired.Load() || second == nil || second == first || checks != 2 {
		t.Fatal("changed effective route retained the old UDP socket")
	}
	second.RecordRoutingDecision("direct", func() (string, bool) { checks++; return "", false })
	witness.Epoch = "matched"
	handler.HandlePacket(source, target, []byte("route unavailable"))
	third := handler.udpConns[currentFlow]
	if !second.retired.Load() || third == nil || third == second || checks != 3 {
		t.Fatal("unproven route retained the old UDP socket")
	}
	third.RecordRoutingDecision("proxy", func() (string, bool) { t.Fatal("changed owner reused an old route proof"); return "proxy", true })
	witness.Process.StartedAt++
	handler.HandlePacket(source, target, []byte("new owner"))
	if !third.retired.Load() || len(handler.udpConns) != 1 {
		t.Fatal("changed owner retained an old UDP association")
	}
	for _, current := range handler.udpConns {
		current.Close()
	}
}
