package packetjournal

import (
	"container/list"
	"encoding/binary"
	"net/netip"
	"sync/atomic"
	"time"
)

const (
	QueueSize  = 512
	MaxFlows   = 4096
	MaxNames   = 2048
	maxStreams = 64
)

type event struct {
	at       time.Time
	tuple    Tuple
	engine   Engine
	sequence uint32
	dnsSize  uint16
	dns      [maxDNS + 2]byte
}

type Capture struct {
	engine Engine
	// Try once to claim a producer slot. Contending producers drop their
	// event. The consumer owns a slot until it publishes the new read index.
	producer           atomic.Bool
	read, write, drops atomic.Uint64
	ring               [QueueSize]event
	flows              cache[flowKey, struct{}]
	names              cache[netip.Addr, string]
	streams            cache[Tuple, *dnsStream]
}

var selected atomic.Pointer[Capture]

// Select is called by the VPN owner, outside the packet path. In-flight
// producers can only publish to the old, retired capture after a switch.
func Select(engine Engine) *Capture {
	var c *Capture
	switch engine {
	case WireGuard, AmneziaWG, Hysteria2, OpenVPN:
		c = &Capture{engine: engine}
	}
	selected.Store(c)
	return c
}

func Active(engine Engine) *Capture {
	c := selected.Load()
	if c != nil && (c.engine == engine || c.engine <= AmneziaWG && engine >= WireGuard && engine <= AmneziaWG) {
		return c
	}
	return nil
}

func (c *Capture) Dropped() uint64 { return c.drops.Load() }

func (c *Capture) Observe(engine Engine, packet Packet, fromApp bool) {
	parsed, ok := parsePacket(packet)
	if !ok {
		return
	}
	dnsSize := 0
	if fromApp {
		if parsed.tuple.Protocol == TCP && !parsed.syn {
			return
		}
	} else {
		dnsSize = parsed.end - parsed.start
		if parsed.tuple.Local.Port() != 53 || dnsSize == 0 {
			return
		}
		maximum := maxDNS
		if parsed.tuple.Protocol == TCP {
			maximum += 2
		}
		if dnsSize > maximum || parsed.start > maxHeaders {
			c.drops.Add(1)
			return
		}
	}
	if !c.producer.CompareAndSwap(false, true) {
		c.drops.Add(1)
		return
	}
	defer c.producer.Store(false)
	index := c.write.Load()
	if index-c.read.Load() >= QueueSize {
		c.drops.Add(1)
		return
	}
	slot := &c.ring[index%QueueSize]
	if dnsSize > 0 {
		var scratch [maxHeaders + maxDNS + 2]byte
		data := packet.through(parsed.end, scratch[:])
		if data == nil {
			c.drops.Add(1)
			return
		}
		copy(slot.dns[:dnsSize], data[parsed.start:parsed.end])
	}
	slot.dnsSize = uint16(dnsSize)
	slot.tuple, slot.engine, slot.sequence = parsed.tuple, engine, parsed.sequence
	slot.at = time.Now()
	c.write.Store(index + 1)
}

type Row struct {
	At                                  time.Time
	Tuple                               Tuple
	Engine                              Engine
	Destination, Domain, Rule, Outbound string
}

type flowKey struct {
	tuple  Tuple
	engine Engine
	seq    uint32
}

// Drain is single-consumer and bounded by input events, including duplicates.
func (c *Capture) Drain(limit int, emit func(Row)) {
	index := c.read.Load()
	end := min(c.write.Load(), index+uint64(limit))
	for ; index < end; index++ {
		slot := &c.ring[index%QueueSize]
		if slot.dnsSize != 0 {
			c.processDNS(slot)
			clear(slot.dns[:slot.dnsSize])
		} else {
			key := flowKey{slot.tuple, slot.engine, slot.sequence}
			idle := 15 * time.Second
			if slot.tuple.Protocol == UDP {
				idle = 60 * time.Second
			}
			_, seen := c.flows.get(key, slot.at)
			c.flows.put(key, struct{}{}, slot.at.Add(idle), MaxFlows)
			if !seen {
				domain, _ := c.names.get(slot.tuple.Remote.Addr(), slot.at)
				emit(Row{slot.at, slot.tuple, slot.engine, slot.tuple.Remote.String(), domain, "tunnel", "proxy"})
			}
		}
		slot.tuple, slot.at, slot.dnsSize = Tuple{}, time.Time{}, 0
		c.read.Store(index + 1)
	}
}

type dnsStream struct {
	data [maxDNS + 2]byte
	n    int
	next uint32
}

func (c *Capture) processDNS(slot *event) {
	store := func(ip netip.Addr, name string, ttl time.Duration) {
		if ttl == 0 {
			c.names.remove(ip)
			return
		}
		c.names.put(ip, name, slot.at.Add(ttl), MaxNames)
	}
	payload := slot.dns[:slot.dnsSize]
	if slot.tuple.Protocol == UDP {
		readDNS(payload, store)
		return
	}
	stream, found := c.streams.get(slot.tuple, slot.at)
	if !found {
		stream = &dnsStream{next: slot.sequence}
	}
	delta := int32(slot.sequence - stream.next)
	if delta > 0 {
		c.streams.remove(slot.tuple)
		return
	}
	overlap := int(-int64(delta))
	if overlap >= len(payload) {
		return
	}
	payload = payload[overlap:]
	stream.next += uint32(len(payload))
	for len(payload) > 0 {
		needed := 2
		if stream.n >= 2 {
			needed += int(binary.BigEndian.Uint16(stream.data[:2]))
			if needed < 14 || needed > len(stream.data) {
				c.streams.remove(slot.tuple)
				return
			}
		}
		n := min(needed-stream.n, len(payload))
		copy(stream.data[stream.n:], payload[:n])
		stream.n += n
		payload = payload[n:]
		if needed > 2 && stream.n == needed {
			readDNS(stream.data[2:needed], store)
			clear(stream.data[:needed])
			stream.n = 0
		}
	}
	if stream.n == 0 {
		c.streams.remove(slot.tuple)
	} else {
		c.streams.put(slot.tuple, stream, slot.at.Add(5*time.Second), maxStreams)
	}
}

// Prune runs on the same worker as Drain, including when packets stop.
func (c *Capture) Prune(now time.Time) {
	c.flows.prune(now)
	c.names.prune(now)
	c.streams.prune(now)
}

type cached[K comparable, V any] struct {
	key     K
	value   V
	expires time.Time
}
type cache[K comparable, V any] struct {
	order   list.List
	entries map[K]*list.Element
}

func (c *cache[K, V]) get(key K, now time.Time) (value V, found bool) {
	if entry := c.entries[key]; entry != nil {
		item := entry.Value.(*cached[K, V])
		if now.Before(item.expires) {
			c.order.MoveToFront(entry)
			return item.value, true
		}
		c.remove(key)
	}
	return value, false
}

func (c *cache[K, V]) put(key K, value V, expires time.Time, limit int) {
	if c.entries == nil {
		c.entries = make(map[K]*list.Element)
	}
	if entry := c.entries[key]; entry != nil {
		item := entry.Value.(*cached[K, V])
		item.value, item.expires = value, expires
		c.order.MoveToFront(entry)
		return
	}
	if c.order.Len() == limit {
		c.remove(c.order.Back().Value.(*cached[K, V]).key)
	}
	c.entries[key] = c.order.PushFront(&cached[K, V]{key, value, expires})
}

func (c *cache[K, V]) remove(key K) {
	if entry := c.entries[key]; entry != nil {
		c.order.Remove(entry)
		delete(c.entries, key)
	}
}

func (c *cache[K, V]) prune(now time.Time) {
	for entry := c.order.Back(); entry != nil; {
		item := entry.Value.(*cached[K, V])
		entry = entry.Prev()
		if !now.Before(item.expires) {
			c.remove(item.key)
		}
	}
}
