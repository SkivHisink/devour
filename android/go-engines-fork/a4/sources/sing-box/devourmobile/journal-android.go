//go:build android && with_gvisor

package devourmobile

import (
	"app.devour.client/a1-go-engines/packetjournal"
	"github.com/sagernet/gvisor/pkg/tcpip"
	"github.com/sagernet/gvisor/pkg/tcpip/stack"
	tun "github.com/sagernet/sing-tun"
)

func init() {
	wrapHysteriaTun = func(device tun.Tun) tun.Tun {
		return &journalTun{device.(tun.GVisorTun)}
	}
}

type journalTun struct{ tun.GVisorTun }

func (t *journalTun) NewEndpoint() (stack.LinkEndpoint, stack.NICOptions, error) {
	endpoint, options, err := t.GVisorTun.NewEndpoint()
	if err == nil {
		endpoint = &journalEndpoint{endpoint}
	}
	return endpoint, options, err
}

func (t *journalTun) Write(data []byte) (int, error) {
	n, err := t.GVisorTun.Write(data)
	if capture := packetjournal.Active(packetjournal.Hysteria2); capture != nil && n == len(data) {
		capture.Observe(packetjournal.Hysteria2, packetjournal.Bytes(data), false)
	}
	return n, err
}

func (t *journalTun) WritePacket(packet *stack.PacketBuffer) (int, error) {
	n, err := t.GVisorTun.WritePacket(packet)
	if capture := packetjournal.Active(packetjournal.Hysteria2); capture != nil && n == packet.Size() {
		observeJournalPacket(capture, packet, false)
	}
	return n, err
}

type journalEndpoint struct{ stack.LinkEndpoint }

func (e *journalEndpoint) Attach(dispatcher stack.NetworkDispatcher) {
	if dispatcher != nil {
		dispatcher = journalDispatcher{dispatcher}
	}
	e.LinkEndpoint.Attach(dispatcher)
}

func (e *journalEndpoint) WritePackets(packets stack.PacketBufferList) (int, tcpip.Error) {
	// The native fd endpoint consumes the vectors synchronously and leaves
	// their PacketBuffers owned by the caller.
	n, err := e.LinkEndpoint.WritePackets(packets)
	if capture := packetjournal.Active(packetjournal.Hysteria2); capture != nil {
		for _, packet := range packets.AsSlice()[:n] {
			observeJournalPacket(capture, packet, false)
		}
	}
	return n, err
}

type journalDispatcher struct{ stack.NetworkDispatcher }

func (d journalDispatcher) DeliverNetworkPacket(protocol tcpip.NetworkProtocolNumber, packet *stack.PacketBuffer) {
	if capture := packetjournal.Active(packetjournal.Hysteria2); capture != nil {
		observeJournalPacket(capture, packet, true)
	}
	d.NetworkDispatcher.DeliverNetworkPacket(protocol, packet)
}

func observeJournalPacket(capture *packetjournal.Capture, packet *stack.PacketBuffer, fromApp bool) {
	views, skip := packet.AsViewList()
	for view := views.Front(); view != nil; view = view.Next() {
		data := view.AsSlice()
		if skip >= len(data) {
			skip -= len(data)
			continue
		}
		first := data[skip:]
		var rest [16][]byte
		needed := min(packet.Size(), 256)
		if !fromApp {
			needed = min(packet.Size(), 256+2048+2)
		}
		length, count := len(first), 0
		for next := view.Next(); length < needed && next != nil && count < len(rest); next = next.Next() {
			rest[count] = next.AsSlice()
			length += len(rest[count])
			count++
		}
		capture.Observe(packetjournal.Hysteria2, packetjournal.Packet{First: first, Size: packet.Size(), Rest: rest[:count]}, fromApp)
		return
	}
}
