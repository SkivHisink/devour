package devourmobile

// RAM traffic journal (ROADMAP 18): which rule and outbound each new
// connection took. Off by default, never written to disk, cleared when it is
// switched or the engine stops; at most 5000 entries kept for 15 minutes.

import (
	"context"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sagernet/sing-box/adapter"
	N "github.com/sagernet/sing/common/network"
)

const (
	journalMaximumEntries  = 5000
	journalMaximumResponse = 1000
	journalRetention       = 15 * time.Minute
	journalFieldBytes      = 260
)

type JournalEntry struct {
	Sequence    uint64
	UnixMillis  int64
	Network     string
	Destination string
	Domain      string
	Rule        string
	Outbound    string
}

var trafficJournal struct {
	sync.Mutex
	enabled bool
	next    uint64
	entries []JournalEntry
}

var journalEnabled atomic.Bool

// SetJournalEnabled switches recording; any change drops what was kept.
func SetJournalEnabled(enabled bool) {
	trafficJournal.Lock()
	defer trafficJournal.Unlock()
	if trafficJournal.enabled == enabled {
		return
	}
	trafficJournal.enabled = enabled
	trafficJournal.entries = nil
	journalEnabled.Store(enabled)
}

// ClearJournal drops the destinations of an ended session.
func ClearJournal() {
	trafficJournal.Lock()
	trafficJournal.entries = nil
	trafficJournal.Unlock()
}

// JournalSnapshot returns entries after since (oldest first, bounded), the
// switch state and the next sequence.
func JournalSnapshot(since uint64) (bool, uint64, []JournalEntry) {
	trafficJournal.Lock()
	defer trafficJournal.Unlock()
	pruneJournalLocked(time.Now())
	var result []JournalEntry
	for _, entry := range trafficJournal.entries {
		if entry.Sequence <= since {
			continue
		}
		if len(result) == journalMaximumResponse {
			break
		}
		result = append(result, entry)
	}
	return trafficJournal.enabled, trafficJournal.next + 1, result
}

func pruneJournalLocked(now time.Time) {
	cutoff := now.Add(-journalRetention).UnixMilli()
	drop := 0
	for drop < len(trafficJournal.entries) &&
		(len(trafficJournal.entries)-drop > journalMaximumEntries ||
			trafficJournal.entries[drop].UnixMillis < cutoff) {
		drop++
	}
	if drop > 0 {
		// Re-slicing keeps routing O(1): append reallocates (copying only
		// live entries) once the shrunken capacity is used up.
		trafficJournal.entries = trafficJournal.entries[drop:]
	}
}

func journalField(value string) string {
	if len(value) > journalFieldBytes {
		return ""
	}
	for index := 0; index < len(value); index++ {
		if value[index] <= 0x20 || value[index] >= 0x7f {
			return ""
		}
	}
	return value
}

func recordJournal(network, destination, domain, rule, outbound string) {
	trafficJournal.Lock()
	defer trafficJournal.Unlock()
	if !trafficJournal.enabled {
		return
	}
	destination = journalField(destination)
	if destination == "" || rule == "" {
		return
	}
	trafficJournal.next++
	now := time.Now()
	trafficJournal.entries = append(trafficJournal.entries, JournalEntry{
		Sequence:    trafficJournal.next,
		UnixMillis:  now.UnixMilli(),
		Network:     network,
		Destination: destination,
		Domain:      journalField(strings.ToLower(domain)),
		Rule:        rule,
		Outbound:    outbound,
	})
	pruneJournalLocked(now)
}

func journalOutbound(tag string) string {
	switch tag {
	case directTag:
		return "direct"
	case blockTag:
		return "block"
	}
	return "proxy"
}

// routingTracker observes the router's decision for each new connection.
type routingTracker struct {
	router adapter.Router
	labels []string
}

func (t *routingTracker) label(rule adapter.Rule) string {
	if rule == nil {
		return "final"
	}
	for index, candidate := range t.router.Rules() {
		if candidate == rule && index < len(t.labels) {
			return t.labels[index]
		}
	}
	return "final"
}

func (t *routingTracker) observe(network string, metadata adapter.InboundContext,
	rule adapter.Rule, outbound adapter.Outbound) {
	if !journalEnabled.Load() || outbound == nil {
		return
	}
	recordJournal(network, metadata.Destination.String(), metadata.Domain,
		t.label(rule), journalOutbound(outbound.Tag()))
}

func (t *routingTracker) RoutedConnection(_ context.Context, conn net.Conn,
	metadata adapter.InboundContext, rule adapter.Rule, outbound adapter.Outbound) net.Conn {
	t.observe("tcp", metadata, rule, outbound)
	return conn
}

func (t *routingTracker) RoutedPacketConnection(_ context.Context, conn N.PacketConn,
	metadata adapter.InboundContext, rule adapter.Rule, outbound adapter.Outbound) N.PacketConn {
	t.observe("udp", metadata, rule, outbound)
	return conn
}

func cborHead(out []byte, major byte, value uint64) []byte {
	switch {
	case value < 24:
		return append(out, major<<5|byte(value))
	case value <= 0xff:
		return append(out, major<<5|24, byte(value))
	case value <= 0xffff:
		return append(out, major<<5|25, byte(value>>8), byte(value))
	case value <= 0xffffffff:
		return append(out, major<<5|26, byte(value>>24), byte(value>>16), byte(value>>8), byte(value))
	}
	out = append(out, major<<5|27)
	for shift := 56; shift >= 0; shift -= 8 {
		out = append(out, byte(value>>uint(shift)))
	}
	return out
}

func cborText(out []byte, value string) []byte {
	return append(cborHead(out, 3, uint64(len(value))), value...)
}

// EncodeJournalSnapshot is the snapshot the app decodes (decodeTrafficJournalCbor):
// ["traffic_journal_v1", enabled, next, [[seq, ms, network, destination, domain, rule, outbound]...]].
func EncodeJournalSnapshot(enabled bool, next uint64, entries []JournalEntry) []byte {
	out := cborHead(nil, 4, 4)
	out = cborText(out, "traffic_journal_v1")
	if enabled {
		out = append(out, 0xf5)
	} else {
		out = append(out, 0xf4)
	}
	out = cborHead(out, 0, next)
	out = cborHead(out, 4, uint64(len(entries)))
	for _, entry := range entries {
		out = cborHead(out, 4, 7)
		out = cborHead(out, 0, entry.Sequence)
		out = cborHead(out, 0, uint64(entry.UnixMillis))
		out = cborText(out, entry.Network)
		out = cborText(out, entry.Destination)
		out = cborText(out, entry.Domain)
		out = cborText(out, entry.Rule)
		out = cborText(out, entry.Outbound)
	}
	return out
}
