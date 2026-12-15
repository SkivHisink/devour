package devourmobile

// Device routing rules (ROADMAP 19) and the RAM traffic journal (ROADMAP 18)
// for the Android packet engine. The app publishes the same Xray-format
// document it exports on desktop; geosite/geoip categories are expanded from
// the shipped v2fly .dat files at engine start, so every platform uses one
// pinned list set and no rule-set download exists.

import (
	"bufio"
	"encoding/json"
	"errors"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"

	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/json/badoption"
)

const (
	proxyTag  = "devour-proxy"
	directTag = "devour-direct"
	blockTag  = "devour-block"

	// Routing document limits mirror agent/RoutingRulesCodec.h and LocalAgentContract.h.
	MaximumRoutingDocumentBytes = 10 * 1024 * 1024
	maximumRoutingRules         = 1024
	maximumRoutingRuleMatchers  = 4096
	maximumRoutingMatchersTotal = 16384
	maximumRoutingMatcherBytes  = 260
	// Expanded geodata bound: the largest shipped lists (geoip:ru,
	// geosite:category-ru) stay far below it.
	maximumExpandedItems = 400000
)

var errInvalidRouting = errors.New("invalid device routing rules")

type routingRule struct {
	action  string // proxy | direct | block
	domains []string
	ips     []string
}

type routingPolicy struct {
	final string // proxy | direct
	rules []routingRule
}

var routingState struct {
	sync.Mutex
	policy           *routingPolicy
	geodataDirectory string
}

// SetRouting binds the device routing rules for the next Start. An empty
// document turns rules off. A rejected document leaves rules off, so a later
// Start never silently reuses older rules.
func SetRouting(document []byte, geodataDirectory string) error {
	routingState.Lock()
	defer routingState.Unlock()
	routingState.policy = nil
	routingState.geodataDirectory = ""
	if len(document) == 0 {
		return nil
	}
	parsed, err := parseRoutingDocument(document)
	if err != nil {
		return err
	}
	if !filepath.IsAbs(geodataDirectory) {
		return errInvalidRouting
	}
	routingState.policy = parsed
	routingState.geodataDirectory = geodataDirectory
	return nil
}

func currentRouting() (*routingPolicy, string) {
	routingState.Lock()
	defer routingState.Unlock()
	return routingState.policy, routingState.geodataDirectory
}

func parseRoutingDocument(document []byte) (*routingPolicy, error) {
	if len(document) > MaximumRoutingDocumentBytes {
		return nil, errInvalidRouting
	}
	var raw struct {
		Routing struct {
			Rules []struct {
				Type        string   `json:"type"`
				Domain      []string `json:"domain"`
				IP          []string `json:"ip"`
				OutboundTag string   `json:"outboundTag"`
			} `json:"rules"`
		} `json:"routing"`
		Devour struct {
			Version int    `json:"version"`
			Final   string `json:"final"`
		} `json:"devour"`
	}
	if json.Unmarshal(document, &raw) != nil || raw.Devour.Version != 1 ||
		(raw.Devour.Final != "proxy" && raw.Devour.Final != "direct") ||
		len(raw.Routing.Rules) > maximumRoutingRules {
		return nil, errInvalidRouting
	}
	policy := &routingPolicy{final: raw.Devour.Final}
	total := 0
	for _, entry := range raw.Routing.Rules {
		if entry.Type != "field" ||
			(entry.OutboundTag != "proxy" && entry.OutboundTag != "direct" && entry.OutboundTag != "block") {
			return nil, errInvalidRouting
		}
		count := len(entry.Domain) + len(entry.IP)
		total += count
		if count == 0 || count > maximumRoutingRuleMatchers || total > maximumRoutingMatchersTotal {
			return nil, errInvalidRouting
		}
		for _, matcher := range entry.Domain {
			if !validDomainMatcher(matcher) {
				return nil, errInvalidRouting
			}
		}
		for _, matcher := range entry.IP {
			if !validIPMatcher(matcher) {
				return nil, errInvalidRouting
			}
		}
		policy.rules = append(policy.rules, routingRule{
			action: entry.OutboundTag, domains: entry.Domain, ips: entry.IP,
		})
	}
	return policy, nil
}

func validCategory(value string) bool {
	if value == "" || len(value) > 64 {
		return false
	}
	for _, character := range value {
		if !(character >= 'a' && character <= 'z') && !(character >= '0' && character <= '9') &&
			character != '-' && character != '_' && character != '!' && character != '.' {
			return false
		}
	}
	return true
}

func validDomainMatcher(matcher string) bool {
	if matcher == "" || len(matcher) > maximumRoutingMatcherBytes {
		return false
	}
	kind, value, found := strings.Cut(matcher, ":")
	if !found || value == "" {
		return false
	}
	switch kind {
	case "domain", "full":
		return canonicalHostname(value)
	case "keyword":
		return strings.Trim(value, "abcdefghijklmnopqrstuvwxyz0123456789.-") == ""
	case "regexp":
		_, err := regexp.Compile(value)
		return err == nil
	case "geosite":
		category, attribute, _ := strings.Cut(value, "@")
		return validCategory(category) && (attribute == "" || validCategory(strings.TrimPrefix(attribute, "!")))
	}
	return false
}

func validIPMatcher(matcher string) bool {
	if matcher == "" || len(matcher) > maximumRoutingMatcherBytes {
		return false
	}
	if code, found := strings.CutPrefix(matcher, "geoip:"); found {
		return validCategory(strings.TrimPrefix(code, "!"))
	}
	if prefix, err := netip.ParsePrefix(matcher); err == nil {
		return prefix == prefix.Masked()
	}
	_, err := netip.ParseAddr(matcher)
	return err == nil
}

func outboundFor(action string) string {
	switch action {
	case "direct":
		return directTag
	case "block":
		return blockTag
	}
	return proxyTag
}

func routeTo(outbound string) option.RuleAction {
	return option.RuleAction{
		Action:       C.RuleActionTypeRoute,
		RouteOptions: option.RouteActionOptions{Outbound: outbound},
	}
}

// applyRouting adds the rules to sing-box options and returns the label of
// every router rule in order (sniff, dns, u<N>), for the journal.
func applyRouting(options *option.Options, policy *routingPolicy, geodataDirectory string) ([]string, error) {
	geodata := newGeodataCache(geodataDirectory)
	options.Outbounds = append(options.Outbounds,
		option.Outbound{Type: C.TypeDirect, Tag: directTag, Options: &option.DirectOutboundOptions{}},
		option.Outbound{Type: C.TypeBlock, Tag: blockTag, Options: &option.StubOptions{}},
	)
	rules := []option.Rule{
		// Domain rules need the sniffed name; the destination stays the IP
		// the application dialed (Xray routeOnly).
		{Type: C.RuleTypeDefault, DefaultOptions: option.DefaultRule{
			RuleAction: option.RuleAction{Action: C.RuleActionTypeSniff},
		}},
		// DNS always uses the entry: no plaintext lookup leaves directly.
		{Type: C.RuleTypeDefault, DefaultOptions: option.DefaultRule{
			RawDefaultRule: option.RawDefaultRule{Port: badoption.Listable[uint16]{53}},
			RuleAction:     routeTo(proxyTag),
		}},
	}
	labels := []string{"sniff", "dns"}
	for index, rule := range policy.rules {
		var matched option.RawDefaultRule
		var inverted []option.Rule
		for _, matcher := range rule.domains {
			if err := geodata.addDomain(&matched, matcher); err != nil {
				return nil, err
			}
		}
		for _, matcher := range rule.ips {
			if code, found := strings.CutPrefix(matcher, "geoip:!"); found {
				var other option.RawDefaultRule
				if err := geodata.addIP(&other, "geoip:"+code); err != nil {
					return nil, err
				}
				other.Invert = true
				inverted = append(inverted, option.Rule{Type: C.RuleTypeDefault,
					DefaultOptions: option.DefaultRule{RawDefaultRule: other}})
				continue
			}
			if err := geodata.addIP(&matched, matcher); err != nil {
				return nil, err
			}
		}
		action := routeTo(outboundFor(rule.action))
		// One sing-box default rule ORs its domain and IP items, as our rule
		// ORs its matchers. An inverted list needs a logical OR around it.
		hasMatched := len(matched.Domain)+len(matched.DomainSuffix)+len(matched.DomainKeyword)+
			len(matched.DomainRegex)+len(matched.IPCIDR) > 0
		switch {
		case len(inverted) == 0 && hasMatched:
			rules = append(rules, option.Rule{Type: C.RuleTypeDefault,
				DefaultOptions: option.DefaultRule{RawDefaultRule: matched, RuleAction: action}})
		case len(inverted) > 0:
			members := inverted
			if hasMatched {
				members = append([]option.Rule{{Type: C.RuleTypeDefault,
					DefaultOptions: option.DefaultRule{RawDefaultRule: matched}}}, inverted...)
			}
			rules = append(rules, option.Rule{Type: C.RuleTypeLogical, LogicalOptions: option.LogicalRule{
				RawLogicalRule: option.RawLogicalRule{Mode: C.LogicalTypeOr, Rules: members},
				RuleAction:     action,
			}})
		default:
			// Every list of this rule is empty in the shipped data: it can
			// never match, exactly as in Xray. Keep the numbering stable.
			continue
		}
		labels = append(labels, "u"+itoa(index+1))
	}
	options.Route.Rules = rules
	options.Route.Final = outboundFor(policy.final)
	return labels, nil
}

func itoa(value int) string {
	if value == 0 {
		return "0"
	}
	var digits [20]byte
	position := len(digits)
	for value > 0 {
		position--
		digits[position] = byte('0' + value%10)
		value /= 10
	}
	return string(digits[position:])
}

// --- v2fly geosite.dat / geoip.dat (protobuf) ------------------------------

type geositeDomain struct {
	kind       uint64 // 0 plain, 1 regex, 2 root domain, 3 full
	value      string
	attributes []string
}

type geodataCache struct {
	directory string
	sites     map[string][]geositeDomain
	ips       map[string][]string
	expanded  int
}

func newGeodataCache(directory string) *geodataCache {
	return &geodataCache{directory: directory, sites: map[string][]geositeDomain{}, ips: map[string][]string{}}
}

func (g *geodataCache) grow(count int) error {
	g.expanded += count
	if g.expanded > maximumExpandedItems {
		return errInvalidRouting
	}
	return nil
}

func (g *geodataCache) addDomain(rule *option.RawDefaultRule, matcher string) error {
	kind, value, _ := strings.Cut(matcher, ":")
	switch kind {
	case "domain":
		rule.DomainSuffix = append(rule.DomainSuffix, value)
	case "full":
		rule.Domain = append(rule.Domain, value)
	case "keyword":
		rule.DomainKeyword = append(rule.DomainKeyword, value)
	case "regexp":
		rule.DomainRegex = append(rule.DomainRegex, value)
	case "geosite":
		category, attribute, _ := strings.Cut(value, "@")
		domains, err := g.site(category)
		if err != nil {
			return err
		}
		exclude := strings.HasPrefix(attribute, "!")
		attribute = strings.TrimPrefix(attribute, "!")
		for _, domain := range domains {
			if attribute != "" && hasAttribute(domain.attributes, attribute) == exclude {
				continue
			}
			switch domain.kind {
			case 0:
				rule.DomainKeyword = append(rule.DomainKeyword, domain.value)
			case 1:
				rule.DomainRegex = append(rule.DomainRegex, domain.value)
			case 2:
				rule.DomainSuffix = append(rule.DomainSuffix, domain.value)
			case 3:
				rule.Domain = append(rule.Domain, domain.value)
			}
		}
		return g.grow(len(domains))
	default:
		return errInvalidRouting
	}
	return g.grow(1)
}

func (g *geodataCache) addIP(rule *option.RawDefaultRule, matcher string) error {
	if code, found := strings.CutPrefix(matcher, "geoip:"); found {
		cidrs, err := g.ip(code)
		if err != nil {
			return err
		}
		rule.IPCIDR = append(rule.IPCIDR, cidrs...)
		return g.grow(len(cidrs))
	}
	rule.IPCIDR = append(rule.IPCIDR, matcher)
	return g.grow(1)
}

func hasAttribute(attributes []string, wanted string) bool {
	for _, attribute := range attributes {
		if attribute == wanted {
			return true
		}
	}
	return false
}

func (g *geodataCache) site(category string) ([]geositeDomain, error) {
	if domains, found := g.sites[category]; found {
		return domains, nil
	}
	var domains []geositeDomain
	found, err := scanGeodata(filepath.Join(g.directory, "geosite.dat"), category, func(entry []byte) error {
		var parseErr error
		domains, parseErr = parseGeoSite(entry)
		return parseErr
	})
	if err != nil || !found {
		// An unknown list would stop the desktop engine too; the app only
		// offers categories of the shipped index.
		return nil, errInvalidRouting
	}
	g.sites[category] = domains
	return domains, nil
}

func (g *geodataCache) ip(code string) ([]string, error) {
	if cidrs, found := g.ips[code]; found {
		return cidrs, nil
	}
	var cidrs []string
	found, err := scanGeodata(filepath.Join(g.directory, "geoip.dat"), code, func(entry []byte) error {
		var parseErr error
		cidrs, parseErr = parseGeoIP(entry)
		return parseErr
	})
	if err != nil || !found {
		return nil, errInvalidRouting
	}
	g.ips[code] = cidrs
	return cidrs, nil
}

// scanGeodata streams a GeoSiteList/GeoIPList (repeated entry = 1) and hands
// only the entry whose code (field 1, first in every v2fly entry) matches,
// case-insensitively as Xray does, to parse. Other entries are skipped
// without being held in memory.
func scanGeodata(path, code string, parse func(entry []byte) error) (bool, error) {
	file, err := os.Open(path)
	if err != nil {
		return false, err
	}
	defer file.Close()
	reader := bufio.NewReaderSize(file, 64*1024)
	wanted := strings.ToUpper(code)
	for {
		tag, err := readVarint(reader)
		if err == io.EOF {
			return false, nil
		}
		if err != nil || tag != (1<<3|2) {
			return false, errInvalidRouting
		}
		length, err := readVarint(reader)
		if err != nil || length > 64*1024*1024 {
			return false, errInvalidRouting
		}
		// Entry header: field 1 (code), length-delimited.
		innerTag, err := readVarint(reader)
		if err != nil || innerTag != (1<<3|2) {
			return false, errInvalidRouting
		}
		codeLength, err := readVarint(reader)
		if err != nil || codeLength > 256 {
			return false, errInvalidRouting
		}
		name := make([]byte, codeLength)
		if _, err = io.ReadFull(reader, name); err != nil {
			return false, errInvalidRouting
		}
		consumed := uint64(varintSize(innerTag) + varintSize(codeLength)) + codeLength
		if consumed > length {
			return false, errInvalidRouting
		}
		rest := length - consumed
		if strings.ToUpper(string(name)) != wanted {
			if _, err = reader.Discard(int(rest)); err != nil {
				return false, errInvalidRouting
			}
			continue
		}
		entry := make([]byte, rest)
		if _, err = io.ReadFull(reader, entry); err != nil {
			return false, errInvalidRouting
		}
		return true, parse(entry)
	}
}

func readVarint(reader *bufio.Reader) (uint64, error) {
	var value uint64
	for shift := uint(0); shift < 64; shift += 7 {
		next, err := reader.ReadByte()
		if err != nil {
			if shift == 0 {
				return 0, err
			}
			return 0, errInvalidRouting
		}
		value |= uint64(next&0x7f) << shift
		if next < 0x80 {
			return value, nil
		}
	}
	return 0, errInvalidRouting
}

func varintSize(value uint64) int {
	size := 1
	for value >= 0x80 {
		value >>= 7
		size++
	}
	return size
}

type protoField struct {
	number uint64
	wire   uint64
	value  uint64
	bytes  []byte
}

// protoFields walks one message; only varint and length-delimited fields
// occur in the v2fly schema, anything else is refused.
func protoFields(message []byte, visit func(protoField) error) error {
	for offset := 0; offset < len(message); {
		tag, size := decodeVarint(message[offset:])
		if size == 0 {
			return errInvalidRouting
		}
		offset += size
		field := protoField{number: tag >> 3, wire: tag & 7}
		switch field.wire {
		case 0:
			value, valueSize := decodeVarint(message[offset:])
			if valueSize == 0 {
				return errInvalidRouting
			}
			field.value = value
			offset += valueSize
		case 2:
			length, lengthSize := decodeVarint(message[offset:])
			if lengthSize == 0 || length > uint64(len(message)-offset-lengthSize) {
				return errInvalidRouting
			}
			offset += lengthSize
			field.bytes = message[offset : offset+int(length)]
			offset += int(length)
		default:
			return errInvalidRouting
		}
		if err := visit(field); err != nil {
			return err
		}
	}
	return nil
}

func decodeVarint(input []byte) (uint64, int) {
	var value uint64
	for index := 0; index < len(input) && index < 10; index++ {
		value |= uint64(input[index]&0x7f) << (7 * uint(index))
		if input[index] < 0x80 {
			return value, index + 1
		}
	}
	return 0, 0
}

// GeoSite { country_code = 1; repeated Domain domain = 2 }
// Domain { Type type = 1; string value = 2; repeated Attribute attribute = 3 }
// Attribute { string key = 1; oneof { bool = 2; int64 = 3 } }
func parseGeoSite(entry []byte) ([]geositeDomain, error) {
	var domains []geositeDomain
	err := protoFields(entry, func(field protoField) error {
		if field.number != 2 || field.wire != 2 {
			return nil
		}
		var domain geositeDomain
		err := protoFields(field.bytes, func(inner protoField) error {
			switch {
			case inner.number == 1 && inner.wire == 0:
				domain.kind = inner.value
			case inner.number == 2 && inner.wire == 2:
				domain.value = string(inner.bytes)
			case inner.number == 3 && inner.wire == 2:
				return protoFields(inner.bytes, func(attribute protoField) error {
					if attribute.number == 1 && attribute.wire == 2 {
						domain.attributes = append(domain.attributes, strings.ToLower(string(attribute.bytes)))
					}
					return nil
				})
			}
			return nil
		})
		if err != nil || domain.value == "" || domain.kind > 3 {
			return errInvalidRouting
		}
		// Names compare case-insensitively; a regex keeps its exact escapes.
		if domain.kind != 1 {
			domain.value = strings.ToLower(domain.value)
		}
		domains = append(domains, domain)
		return nil
	})
	return domains, err
}

// GeoIP { country_code = 1; repeated CIDR cidr = 2; bool reverse_match = 3 }
// CIDR { bytes ip = 1; uint32 prefix = 2 }
func parseGeoIP(entry []byte) ([]string, error) {
	var cidrs []string
	err := protoFields(entry, func(field protoField) error {
		if field.number == 3 && field.wire == 0 && field.value != 0 {
			// Reverse lists are not part of the shipped data.
			return errInvalidRouting
		}
		if field.number != 2 || field.wire != 2 {
			return nil
		}
		var address []byte
		var bits uint64
		err := protoFields(field.bytes, func(inner protoField) error {
			if inner.number == 1 && inner.wire == 2 {
				address = inner.bytes
			} else if inner.number == 2 && inner.wire == 0 {
				bits = inner.value
			}
			return nil
		})
		if err != nil {
			return err
		}
		ip, ok := netip.AddrFromSlice(address)
		if !ok || bits > uint64(ip.BitLen()) {
			return errInvalidRouting
		}
		prefix, prefixErr := ip.Unmap().Prefix(int(bits))
		if ip.Is4In6() {
			prefix, prefixErr = ip.Prefix(int(bits))
		}
		if prefixErr != nil {
			return errInvalidRouting
		}
		cidrs = append(cidrs, prefix.String())
		return nil
	})
	return cidrs, err
}
