package router

import (
	"context"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/strmatcher"
	"github.com/xtls/xray-core/features/routing"
)

type Condition interface {
	Apply(ctx routing.Context) bool
}

type ConditionChan []Condition

func NewConditionChan() *ConditionChan {
	var condChan ConditionChan = make([]Condition, 0, 8)
	return &condChan
}

func (v *ConditionChan) Add(cond Condition) *ConditionChan {
	*v = append(*v, cond)
	return v
}

// Apply applies all conditions registered in this chan.
func (v *ConditionChan) Apply(ctx routing.Context) bool {
	for _, cond := range *v {
		if !cond.Apply(ctx) {
			return false
		}
	}
	return true
}

func (v *ConditionChan) Len() int {
	return len(*v)
}

var matcherTypeMap = map[Domain_Type]strmatcher.Type{
	Domain_Plain:  strmatcher.Substr,
	Domain_Regex:  strmatcher.Regex,
	Domain_Domain: strmatcher.Domain,
	Domain_Full:   strmatcher.Full,
}

type DomainMatcher struct {
	Matchers strmatcher.IndexMatcher
}

func SerializeDomainMatcher(domains []*Domain, w io.Writer) error {

	g := strmatcher.NewMphMatcherGroup()
	for _, d := range domains {
		matcherType, f := matcherTypeMap[d.Type]
		if !f {
			continue
		}

		_, err := g.AddPattern(d.Value, matcherType)
		if err != nil {
			return err
		}
	}
	g.Build()
	// serialize
	return g.Serialize(w)
}

func NewDomainMatcherFromBuffer(data []byte) (*strmatcher.MphMatcherGroup, error) {
	matcher, err := strmatcher.NewMphMatcherGroupFromBuffer(data)
	if err != nil {
		return nil, err
	}
	return matcher, nil
}

func NewMphMatcherGroup(domains []*Domain) (*DomainMatcher, error) {
	g := strmatcher.NewMphMatcherGroup()
	for i, d := range domains {
		domains[i] = nil
		matcherType, f := matcherTypeMap[d.Type]
		if !f {
			errors.LogError(context.Background(), "ignore unsupported domain type ", d.Type, " of rule ", d.Value)
			continue
		}
		_, err := g.AddPattern(d.Value, matcherType)
		if err != nil {
			errors.LogErrorInner(context.Background(), err, "ignore domain rule ", d.Type, " ", d.Value)
			continue
		}
	}
	g.Build()
	return &DomainMatcher{
		Matchers: g,
	}, nil
}

func (m *DomainMatcher) ApplyDomain(domain string) bool {
	return len(m.Matchers.Match(strings.ToLower(domain))) > 0
}

// Apply implements Condition.
func (m *DomainMatcher) Apply(ctx routing.Context) bool {
	domain := ctx.GetTargetDomain()
	if len(domain) == 0 {
		return false
	}
	return m.ApplyDomain(domain)
}

type MatcherAsType byte

const (
	MatcherAsType_Local MatcherAsType = iota
	MatcherAsType_Source
	MatcherAsType_Target
	MatcherAsType_VlessRoute // for port
)

type IPMatcher struct {
	matcher GeoIPMatcher
	asType  MatcherAsType
}

func NewIPMatcher(geoips []*GeoIP, asType MatcherAsType) (*IPMatcher, error) {
	matcher, err := BuildOptimizedGeoIPMatcher(geoips...)
	if err != nil {
		return nil, err
	}
	return &IPMatcher{matcher: matcher, asType: asType}, nil
}

// Apply implements Condition.
func (m *IPMatcher) Apply(ctx routing.Context) bool {
	var ips []net.IP

	switch m.asType {
	case MatcherAsType_Local:
		ips = ctx.GetLocalIPs()
	case MatcherAsType_Source:
		ips = ctx.GetSourceIPs()
	case MatcherAsType_Target:
		ips = ctx.GetTargetIPs()
	default:
		panic("unk asType")
	}

	return m.matcher.AnyMatch(ips)
}

type PortMatcher struct {
	port   net.MemoryPortList
	asType MatcherAsType
}

// NewPortMatcher create a new port matcher that can match source or local or destination port
func NewPortMatcher(list *net.PortList, asType MatcherAsType) *PortMatcher {
	return &PortMatcher{
		port:   net.PortListFromProto(list),
		asType: asType,
	}
}

// Apply implements Condition.
func (v *PortMatcher) Apply(ctx routing.Context) bool {
	switch v.asType {
	case MatcherAsType_Local:
		return v.port.Contains(ctx.GetLocalPort())
	case MatcherAsType_Source:
		return v.port.Contains(ctx.GetSourcePort())
	case MatcherAsType_Target:
		return v.port.Contains(ctx.GetTargetPort())
	case MatcherAsType_VlessRoute:
		return v.port.Contains(ctx.GetVlessRoute())
	default:
		panic("unk asType")
	}
}

type NetworkMatcher struct {
	list [8]bool
}

func NewNetworkMatcher(network []net.Network) NetworkMatcher {
	var matcher NetworkMatcher
	for _, n := range network {
		matcher.list[int(n)] = true
	}
	return matcher
}

// Apply implements Condition.
func (v NetworkMatcher) Apply(ctx routing.Context) bool {
	return v.list[int(ctx.GetNetwork())]
}

type UserMatcher struct {
	user    []string
	pattern []*regexp.Regexp
}

func NewUserMatcher(users []string) *UserMatcher {
	usersCopy := make([]string, 0, len(users))
	patternsCopy := make([]*regexp.Regexp, 0, len(users))
	for _, user := range users {
		if len(user) > 0 {
			if len(user) > 7 && strings.HasPrefix(user, "regexp:") {
				if re, err := regexp.Compile(user[7:]); err == nil {
					patternsCopy = append(patternsCopy, re)
				}
				// Items of users slice with an invalid regexp syntax are ignored.
				continue
			}
			usersCopy = append(usersCopy, user)
		}
	}
	return &UserMatcher{
		user:    usersCopy,
		pattern: patternsCopy,
	}
}

// Apply implements Condition.
func (v *UserMatcher) Apply(ctx routing.Context) bool {
	user := ctx.GetUser()
	if len(user) == 0 {
		return false
	}
	for _, u := range v.user {
		if u == user {
			return true
		}
	}
	for _, re := range v.pattern {
		if re.MatchString(user) {
			return true
		}
	}
	return false
}

type InboundTagMatcher struct {
	tags []string
}

func NewInboundTagMatcher(tags []string) *InboundTagMatcher {
	tagsCopy := make([]string, 0, len(tags))
	for _, tag := range tags {
		if len(tag) > 0 {
			tagsCopy = append(tagsCopy, tag)
		}
	}
	return &InboundTagMatcher{
		tags: tagsCopy,
	}
}

// Apply implements Condition.
func (v *InboundTagMatcher) Apply(ctx routing.Context) bool {
	tag := ctx.GetInboundTag()
	if len(tag) == 0 {
		return false
	}
	for _, t := range v.tags {
		if t == tag {
			return true
		}
	}
	return false
}

type ProtocolMatcher struct {
	protocols []string
}

func NewProtocolMatcher(protocols []string) *ProtocolMatcher {
	pCopy := make([]string, 0, len(protocols))

	for _, p := range protocols {
		if len(p) > 0 {
			pCopy = append(pCopy, p)
		}
	}

	return &ProtocolMatcher{
		protocols: pCopy,
	}
}

// Apply implements Condition.
func (m *ProtocolMatcher) Apply(ctx routing.Context) bool {
	protocol := ctx.GetProtocol()
	if len(protocol) == 0 {
		return false
	}
	for _, p := range m.protocols {
		if strings.HasPrefix(protocol, p) {
			return true
		}
	}
	return false
}

type AttributeMatcher struct {
	configuredKeys map[string]*regexp.Regexp
}

// Match implements attributes matching.
func (m *AttributeMatcher) Match(attrs map[string]string) bool {
	// header keys are case insensitive most likely. So we do a convert
	httpHeaders := make(map[string]string)
	for key, value := range attrs {
		httpHeaders[strings.ToLower(key)] = value
	}
	for key, regex := range m.configuredKeys {
		if a, ok := httpHeaders[key]; !ok || !regex.MatchString(a) {
			return false
		}
	}
	return true
}

// Apply implements Condition.
func (m *AttributeMatcher) Apply(ctx routing.Context) bool {
	attributes := ctx.GetAttributes()
	if attributes == nil {
		return false
	}
	return m.Match(attributes)
}

type ProcessNameMatcher struct {
	ProcessNames  []string
	AbsPaths      []string
	Folders       []string
	MatchXraySelf bool
	// MatchUnresolved conservatively keeps unidentified local TUN traffic on
	// the proxy when an inverse application policy has a direct fallback.
	MatchUnresolved bool
	MatchUnlisted   bool
	RoutingSnapshot string
	findProcess     func(net.Destination) (int, string, string, error)
	resolvePath     func(string) (string, error)
}

func NewProcessNameMatcher(names []string) *ProcessNameMatcher {
	processNames := []string{}
	folders := []string{}
	absPaths := []string{}
	matchXraySelf := false
	matchUnresolved := false
	matchUnlisted := false
	routingSnapshot := ""
	for _, name := range names {
		if strings.HasPrefix(name, "devour-policy/") {
			routingSnapshot = strings.TrimPrefix(name, "devour-policy/")
			continue
		}
		if name == "unresolved/" {
			matchUnresolved = true
			continue
		}
		if name == "devour-unlisted/" {
			matchUnlisted = true
			continue
		}
		if name == "self/" {
			matchXraySelf = true
			continue
		}
		// replace xray/ with self executable path
		if name == "xray/" {
			xrayPath, err := os.Executable()
			if err != nil {
				errors.LogError(context.Background(), "Failed to get xray executable path: ", err)
				continue
			}
			name = xrayPath
		}
		name := filepath.ToSlash(name)
		// /usr/bin/
		if strings.HasSuffix(name, "/") {
			folders = append(folders, name)
			continue
		}
		// /usr/bin/curl
		if strings.Contains(name, "/") {
			absPaths = append(absPaths, name)
			continue
		}
		// curl.exe or curl
		processNames = append(processNames, strings.TrimSuffix(name, ".exe"))
	}
	matcher := &ProcessNameMatcher{
		ProcessNames:    processNames,
		AbsPaths:        absPaths,
		Folders:         folders,
		MatchXraySelf:   matchXraySelf,
		MatchUnresolved: matchUnresolved,
		MatchUnlisted:   matchUnlisted,
		RoutingSnapshot: routingSnapshot,
	}
	return matcher
}

func (m *ProcessNameMatcher) Apply(ctx routing.Context) bool {
	// The agent atomically publishes learned and service-only destinations
	// before acknowledging DNS answers. Read at each new flow so inverse site
	// selection remains independent from executable matching and visible SNI.
	if m.RoutingSnapshot != "" && matchDevourRoutingSnapshot(m.RoutingSnapshot, ctx.GetTargetIPs()) {
		return true
	}
	if captured, ok := ctx.(interface {
		GetSourceProcessIdentity() *net.SourceProcessIdentity
	}); ok {
		if identity := captured.GetSourceProcessIdentity(); identity != nil {
			if identity.Unresolved {
				return m.MatchUnresolved
			}
			return m.matchKnownIdentity(identity.PID, identity.Name, identity.AbsolutePath) != m.MatchUnlisted
		}
	}
	if len(ctx.GetSourceIPs()) == 0 {
		return m.MatchUnresolved
	}
	if ctx.GetNetwork() != net.Network_TCP && ctx.GetNetwork() != net.Network_UDP {
		return m.MatchUnresolved
	}
	// Construct the tuple directly: joining an unbracketed IPv6 address and
	// port produces an invalid SplitHostPort input.
	src := net.Destination{
		Network: ctx.GetNetwork(),
		Address: net.IPAddress(ctx.GetSourceIPs()[0]),
		Port:    ctx.GetSourcePort(),
	}
	finder := m.findProcess
	if finder == nil {
		finder = net.FindProcess
	}
	pid, name, absPath, err := finder(src)
	if err != nil {
		if err != net.ErrNotLocal {
			errors.LogError(context.Background(), "Unables to find local process name: ", err)
		}
		return m.MatchUnresolved
	}
	if absPath == "" {
		return m.MatchUnresolved
	}
	return m.matchIdentity(pid, name, absPath)
}

func (m *ProcessNameMatcher) matchIdentity(pid int, name, absPath string) bool {
	if m.MatchXraySelf {
		if pid == os.Getpid() {
			return !m.MatchUnlisted
		}
	}
	if slices.Contains(m.ProcessNames, name) {
		return !m.MatchUnlisted
	}
	if len(m.AbsPaths) > 0 || m.MatchUnlisted {
		resolve := m.resolvePath
		if resolve == nil {
			resolve = canonicalProcessPath
		}
		actual, err := resolve(absPath)
		if err != nil {
			return m.MatchUnresolved
		}
		if !equalProcessPath(actual, absPath) {
			// Reopening an image alias observes its current filesystem target,
			// not necessarily the section loaded by this process. Any changed
			// spelling is uncertain, even if the alias was never selected.
			return m.MatchUnresolved
		}
		absPath = actual
	}
	return m.matchKnownIdentity(pid, name, absPath) != m.MatchUnlisted
}

func (m *ProcessNameMatcher) matchKnownIdentity(pid int, name, absPath string) bool {
	if m.MatchXraySelf && pid == os.Getpid() {
		return true
	}
	if slices.Contains(m.ProcessNames, name) {
		return true
	}
	for _, path := range m.AbsPaths {
		// Admission already froze a canonical selector shared with WFP.
		// Never resolve it again: retargeting a user-owned junction later
		// must not replace the executable protected while the VPN is down.
		if equalProcessPath(path, absPath) {
			return true
		}
	}
	for _, f := range m.Folders {
		if strings.HasPrefix(absPath, f) {
			return true
		}
	}
	return false
}
