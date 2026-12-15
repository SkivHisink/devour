package devourmobile

import (
	"encoding/hex"
	"encoding/json"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/option"
)

func protoVarint(value uint64) []byte {
	var out []byte
	for value >= 0x80 {
		out = append(out, byte(value)|0x80)
		value >>= 7
	}
	return append(out, byte(value))
}

func protoBytes(field uint64, value []byte) []byte {
	out := protoVarint(field<<3 | 2)
	out = append(out, protoVarint(uint64(len(value)))...)
	return append(out, value...)
}

func protoUint(field, value uint64) []byte {
	return append(protoVarint(field<<3), protoVarint(value)...)
}

func geositeDomainMessage(kind uint64, value string, attributes ...string) []byte {
	message := append(protoUint(1, kind), protoBytes(2, []byte(value))...)
	for _, attribute := range attributes {
		message = append(message, protoBytes(3, append(protoBytes(1, []byte(attribute)), protoUint(2, 1)...))...)
	}
	return message
}

func writeGeodata(t *testing.T) string {
	t.Helper()
	directory := t.TempDir()
	var sites []byte
	other := append(protoBytes(1, []byte("CN")), protoBytes(2, geositeDomainMessage(2, "example.cn"))...)
	ru := protoBytes(1, []byte("CATEGORY-RU"))
	ru = append(ru, protoBytes(2, geositeDomainMessage(2, "Yandex.ru"))...)
	ru = append(ru, protoBytes(2, geositeDomainMessage(3, "full.example.ru", "ads"))...)
	ru = append(ru, protoBytes(2, geositeDomainMessage(0, "vk"))...)
	ru = append(ru, protoBytes(2, geositeDomainMessage(1, `^R\S+\.mail\.ru$`))...)
	sites = append(sites, protoBytes(1, other)...)
	sites = append(sites, protoBytes(1, ru)...)
	if err := os.WriteFile(filepath.Join(directory, "geosite.dat"), sites, 0o600); err != nil {
		t.Fatal(err)
	}
	cidr := func(address netip.Addr, bits uint64) []byte {
		return append(protoBytes(1, address.AsSlice()), protoUint(2, bits)...)
	}
	ruIP := protoBytes(1, []byte("RU"))
	ruIP = append(ruIP, protoBytes(2, cidr(netip.MustParseAddr("5.255.255.0"), 24))...)
	ruIP = append(ruIP, protoBytes(2, cidr(netip.MustParseAddr("2a02:6b8::"), 32))...)
	privateIP := append(protoBytes(1, []byte("PRIVATE")), protoBytes(2, cidr(netip.MustParseAddr("10.0.0.0"), 8))...)
	ips := append(protoBytes(1, ruIP), protoBytes(1, privateIP)...)
	if err := os.WriteFile(filepath.Join(directory, "geoip.dat"), ips, 0o600); err != nil {
		t.Fatal(err)
	}
	return directory
}

const russiaDirect = `{"routing":{"domainStrategy":"AsIs","rules":[
 {"type":"field","outboundTag":"direct","domain":["geosite:category-ru"],"ip":["geoip:ru","geoip:private"]},
 {"type":"field","outboundTag":"block","domain":["geosite:category-ru@ads","keyword:tracker"]},
 {"type":"field","outboundTag":"proxy","ip":["geoip:!ru","1.2.3.0/24"]}]},
 "devour":{"version":1,"final":"proxy"}}`

func TestRoutingDocumentRefusesAmbiguity(t *testing.T) {
	if _, err := parseRoutingDocument([]byte(russiaDirect)); err != nil {
		t.Fatalf("valid document refused: %v", err)
	}
	for _, document := range []string{
		`{"routing":{"rules":[]},"devour":{"version":2,"final":"proxy"}}`,
		`{"routing":{"rules":[]},"devour":{"version":1,"final":"block"}}`,
		`{"routing":{"rules":[{"type":"field","outboundTag":"direct"}]},"devour":{"version":1,"final":"proxy"}}`,
		`{"routing":{"rules":[{"type":"field","outboundTag":"x","ip":["1.1.1.1"]}]},"devour":{"version":1,"final":"proxy"}}`,
		`{"routing":{"rules":[{"type":"field","outboundTag":"direct","domain":["example.com"]}]},"devour":{"version":1,"final":"proxy"}}`,
		`{"routing":{"rules":[{"type":"field","outboundTag":"direct","ip":["10.0.0.1/8"]}]},"devour":{"version":1,"final":"proxy"}}`,
		`{"routing":{"rules":[{"type":"field","outboundTag":"direct","domain":["regexp:("]}]},"devour":{"version":1,"final":"proxy"}}`,
		`not json`,
	} {
		if _, err := parseRoutingDocument([]byte(document)); err == nil {
			t.Fatalf("ambiguous document accepted: %s", document)
		}
	}
	if SetRouting([]byte(russiaDirect), "relative/dir") == nil {
		t.Fatal("relative geodata directory accepted")
	}
	if policy, _ := currentRouting(); policy != nil {
		t.Fatal("refused routing left a policy bound")
	}
}

func TestRoutingDocumentCountAndByteLimits(t *testing.T) {
	type rule struct {
		Type        string   `json:"type"`
		Domain      []string `json:"domain"`
		OutboundTag string   `json:"outboundTag"`
	}
	parse := func(rules []rule) error {
		t.Helper()
		document := map[string]any{
			"routing": map[string]any{"rules": rules},
			"devour":  map[string]any{"version": 1, "final": "proxy"},
		}
		encoded, err := json.MarshalIndent(document, "", "  ")
		if err != nil {
			t.Fatal(err)
		}
		_, err = parseRoutingDocument(encoded)
		return err
	}
	rules := make([]rule, maximumRoutingRules)
	extra := maximumRoutingMatchersTotal - maximumRoutingRules
	for i := range rules {
		count := min(extra, maximumRoutingRuleMatchers-1) + 1
		extra -= count - 1
		rules[i] = rule{Type: "field", OutboundTag: "direct"}
		for j := 0; j < count; j++ {
			matcher := "regexp:" + strconv.Itoa(j)
			matcher += strings.Repeat(`"`, maximumRoutingMatcherBytes-len(matcher))
			rules[i].Domain = append(rules[i].Domain, matcher)
		}
	}
	if err := parse(rules); err != nil {
		t.Fatalf("document at all count limits rejected: %v", err)
	}
	rules[len(rules)-1].Domain = append(rules[len(rules)-1].Domain, "full:overflow.test")
	if err := parse(rules); err == nil {
		t.Fatal("total matcher overflow accepted")
	}
	rules[0].Domain = append(rules[0].Domain, "full:overflow.test")
	if err := parse(rules[:1]); err == nil {
		t.Fatal("per-rule matcher overflow accepted")
	}
	small := rule{Type: "field", OutboundTag: "direct", Domain: []string{"full:example.test"}}
	for i := range rules {
		rules[i] = small
	}
	if err := parse(append(rules, small)); err == nil {
		t.Fatal("rule count overflow accepted")
	}
	if _, err := parseRoutingDocument(make([]byte, MaximumRoutingDocumentBytes+1)); err == nil {
		t.Fatal("document byte overflow accepted")
	}
}

func TestApplyRoutingExpandsGeodataInOrder(t *testing.T) {
	directory := writeGeodata(t)
	policy, err := parseRoutingDocument([]byte(russiaDirect))
	if err != nil {
		t.Fatal(err)
	}
	options := option.Options{Route: &option.RouteOptions{Final: proxyTag}}
	labels, err := applyRouting(&options, policy, directory)
	if err != nil {
		t.Fatalf("apply failed: %v", err)
	}
	if len(labels) != 5 || labels[0] != "sniff" || labels[1] != "dns" || labels[2] != "u1" || labels[4] != "u3" {
		t.Fatalf("labels %v", labels)
	}
	rules := options.Route.Rules
	if len(rules) != 5 || rules[0].DefaultOptions.Action != C.RuleActionTypeSniff ||
		rules[1].DefaultOptions.RouteOptions.Outbound != proxyTag {
		t.Fatalf("prelude rules wrong: %+v", rules[:2])
	}
	direct := rules[2].DefaultOptions
	if direct.RouteOptions.Outbound != directTag || len(direct.DomainSuffix) != 1 || direct.DomainSuffix[0] != "yandex.ru" ||
		len(direct.Domain) != 1 || len(direct.DomainKeyword) != 1 || len(direct.DomainRegex) != 1 ||
		direct.DomainRegex[0] != `^R\S+\.mail\.ru$` ||
		len(direct.IPCIDR) != 3 || direct.IPCIDR[0] != "5.255.255.0/24" || direct.IPCIDR[1] != "2a02:6b8::/32" {
		t.Fatalf("geodata expansion wrong: %+v", direct.RawDefaultRule)
	}
	block := rules[3].DefaultOptions
	if block.RouteOptions.Outbound != blockTag || len(block.Domain) != 1 || block.Domain[0] != "full.example.ru" ||
		len(block.DomainKeyword) != 1 || block.DomainKeyword[0] != "tracker" || len(block.DomainSuffix) != 0 {
		t.Fatalf("attribute filter wrong: %+v", block.RawDefaultRule)
	}
	inverted := rules[4]
	if inverted.Type != C.RuleTypeLogical || inverted.LogicalOptions.Mode != C.LogicalTypeOr ||
		len(inverted.LogicalOptions.Rules) != 2 || !inverted.LogicalOptions.Rules[1].DefaultOptions.Invert ||
		inverted.LogicalOptions.RouteOptions.Outbound != proxyTag {
		t.Fatalf("inverted geoip not an OR group: %+v", inverted)
	}
	if options.Route.Final != proxyTag || len(options.Outbounds) != 2 {
		t.Fatal("final or outbounds wrong")
	}
	missing, _ := parseRoutingDocument([]byte(`{"routing":{"rules":[{"type":"field","outboundTag":"direct",
		"domain":["geosite:no-such-list"]}]},"devour":{"version":1,"final":"direct"}}`))
	if _, err = applyRouting(&option.Options{Route: &option.RouteOptions{}}, missing, directory); err == nil {
		t.Fatal("unknown list accepted")
	}
}

// The presets' lists must expand from the shipped, pinned data.
func TestShippedGeodataExpandsPresetLists(t *testing.T) {
	directory := os.Getenv("DEVOUR_GEODATA_DIR")
	if directory == "" {
		t.Skip("DEVOUR_GEODATA_DIR not set")
	}
	cache := newGeodataCache(directory)
	for _, matcher := range []string{"geosite:category-ru", "geosite:ru-blocked"} {
		var rule option.RawDefaultRule
		if err := cache.addDomain(&rule, matcher); err != nil ||
			len(rule.DomainSuffix)+len(rule.Domain)+len(rule.DomainKeyword)+len(rule.DomainRegex) == 0 {
			t.Fatalf("%s did not expand: %v", matcher, err)
		}
	}
	for _, matcher := range []string{"geoip:ru", "geoip:ru-blocked", "geoip:private"} {
		var rule option.RawDefaultRule
		if err := cache.addIP(&rule, matcher); err != nil || len(rule.IPCIDR) == 0 {
			t.Fatalf("%s did not expand: %v", matcher, err)
		}
		for _, cidr := range rule.IPCIDR {
			if prefix, err := netip.ParsePrefix(cidr); err != nil || prefix != prefix.Masked() {
				t.Fatalf("%s produced %q", matcher, cidr)
			}
		}
	}
	t.Logf("expanded %d items", cache.expanded)
}

func TestJournalIsBoundedAndSwitchClears(t *testing.T) {
	SetJournalEnabled(false)
	recordJournal("tcp", "1.2.3.4:443", "", "final", "proxy")
	if _, _, entries := JournalSnapshot(0); len(entries) != 0 {
		t.Fatal("recorded while off")
	}
	SetJournalEnabled(true)
	recordJournal("tcp", "5.255.255.5:443", "Yandex.RU", "u1", "direct")
	recordJournal("udp", "bad dest", "", "u1", "direct")
	enabled, next, entries := JournalSnapshot(0)
	if !enabled || len(entries) != 1 || entries[0].Domain != "yandex.ru" || next != entries[0].Sequence+1 {
		t.Fatalf("journal snapshot wrong: %v %d %+v", enabled, next, entries)
	}
	if _, _, after := JournalSnapshot(entries[0].Sequence); len(after) != 0 {
		t.Fatal("since cursor ignored")
	}
	for index := 0; index < journalMaximumEntries+10; index++ {
		recordJournal("tcp", "1.1.1.1:53", "", "dns", "proxy")
	}
	if _, _, all := JournalSnapshot(0); len(all) != journalMaximumResponse {
		t.Fatal("response not bounded")
	}
	trafficJournal.Lock()
	kept := len(trafficJournal.entries)
	trafficJournal.Unlock()
	if kept != journalMaximumEntries {
		t.Fatalf("ring not bounded: %d", kept)
	}
	SetJournalEnabled(false)
	if _, _, cleared := JournalSnapshot(0); len(cleared) != 0 {
		t.Fatal("switch did not clear")
	}
}

// The app decodes exactly these bytes (LocalAgentWireTests mirrors the hex).
const journalReferenceHex = "8472747261666669635f6a6f75726e616c5f7631f5038287011b000001932e6214fb637463706f352e3235352e3235352e353a3434336979616e6465782e72756275316664697265637487021b000001932e62164863756470715b323030313a6462383a3a315d3a343433606566696e616c6570726f7879"

func TestJournalSnapshotEncodingIsTheAppWireShape(t *testing.T) {
	encoded := EncodeJournalSnapshot(true, 3, []JournalEntry{
		{Sequence: 1, UnixMillis: 1731650000123, Network: "tcp", Destination: "5.255.255.5:443",
			Domain: "yandex.ru", Rule: "u1", Outbound: "direct"},
		{Sequence: 2, UnixMillis: 1731650000456, Network: "udp", Destination: "[2001:db8::1]:443",
			Rule: "final", Outbound: "proxy"},
	})
	if got := hex.EncodeToString(encoded); got != journalReferenceHex {
		t.Fatalf("journal CBOR changed: %s", got)
	}
}
