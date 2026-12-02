package devourmobile

import (
	"context"
	"errors"
	"net/netip"
	"os"
	"sync"

	box "github.com/sagernet/sing-box"
	"github.com/sagernet/sing-box/adapter"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/include"
	"github.com/sagernet/sing-box/option"
	tun "github.com/sagernet/sing-tun"
	"github.com/sagernet/sing/common/control"
	"github.com/sagernet/sing/common/json/badoption"
	"github.com/sagernet/sing/common/logger"
	"github.com/sagernet/sing/common/x/list"
	"github.com/sagernet/sing/service"
	"golang.org/x/sys/unix"
)

const (
	tunnelIPv4 = "172.19.0.1/30"
	tunnelIPv6 = "fdfe:dcba:9876::1/126"
	tunnelName = "devour-tun"
)

type SocketProtector func(fileDescriptor int) bool

type Engine struct {
	access sync.Mutex
	box    *box.Box
}

// Start consumes one typed-CBOR configuration from the authenticated RBPH
// boundary, duplicates the supplied TUN descriptor and starts a packet-level
// engine with no localhost proxy listener. The caller remains responsible for
// wiping its source configuration after this function returns.
func Start(
	engineKind int,
	configuration []byte,
	preparedEndpoint netip.AddrPort,
	tunFileDescriptor int,
	underNetworkExtension bool,
	protect SocketProtector,
) (*Engine, error) {
	if tunFileDescriptor < 0 || !preparedEndpoint.IsValid() ||
		!validEndpointAddress(preparedEndpoint.Addr()) {
		return nil, errInvalidConfiguration
	}
	platform := &mobilePlatform{
		hysteria2:             engineKind == EngineHysteria2,
		tunFileDescriptor:     tunFileDescriptor,
		underNetworkExtension: underNetworkExtension,
		protect:               protect,
	}
	options, err := buildOptions(engineKind, configuration, preparedEndpoint)
	if err != nil {
		return nil, err
	}
	// Device routing rules ride Xray sessions only, as on desktop; the app
	// never plans another engine while rules are on, and this refuses it.
	labels := []string(nil)
	if policy, directory := currentRouting(); policy != nil {
		if engineKind != EngineXrayReality {
			return nil, errInvalidRouting
		}
		if labels, err = applyRouting(&options, policy, directory); err != nil {
			return nil, err
		}
	}
	ctx := include.Context(context.Background())
	ctx = service.ContextWith[adapter.PlatformInterface](ctx, platform)
	instance, err := box.New(box.Options{Context: ctx, Options: options})
	if err != nil {
		return nil, err
	}
	if engineKind == EngineXrayReality || wrapHysteriaTun == nil {
		instance.Router().AppendTracker(&routingTracker{router: instance.Router(), labels: labels})
	}
	if err = instance.Start(); err != nil {
		_ = instance.Close()
		return nil, err
	}
	return &Engine{box: instance}, nil
}

func (e *Engine) Close() error {
	if e == nil {
		return nil
	}
	e.access.Lock()
	owned := e.box
	e.box = nil
	e.access.Unlock()
	if owned == nil {
		return nil
	}
	err := owned.Close()
	// After Close: no connection routed during shutdown outlives the session.
	ClearJournal()
	return err
}

func (e *Engine) Healthy() bool {
	if e == nil {
		return false
	}
	e.access.Lock()
	defer e.access.Unlock()
	return e.box != nil
}

func buildOptions(
	engineKind int,
	configuration []byte,
	preparedEndpoint netip.AddrPort,
) (option.Options, error) {
	base := option.Options{
		Log:         &option.LogOptions{Disabled: true},
		Certificate: &option.CertificateOptions{Store: C.CertificateStoreMozilla},
		Inbounds: []option.Inbound{{
			Type: C.TypeTun,
			Tag:  tunnelName,
			Options: &option.TunInboundOptions{
				InterfaceName: tunnelName,
				Address: badoption.Listable[netip.Prefix]{
					netip.MustParsePrefix(tunnelIPv4),
					netip.MustParsePrefix(tunnelIPv6),
				},
				AutoRoute:   false,
				StrictRoute: true,
				Stack:       "gvisor",
			},
		}},
		Route: &option.RouteOptions{
			Final: proxyTag,
		},
	}
	switch engineKind {
	case EngineXrayReality:
		parsed, err := parseXrayReality(configuration)
		if err != nil || !endpointMatchesPrepared(parsed.endpoint, preparedEndpoint) {
			return option.Options{}, errInvalidConfiguration
		}
		fingerprint := parsed.fingerprintName()
		flow := parsed.flowName()
		if fingerprint == "" || flow == "" {
			return option.Options{}, errInvalidConfiguration
		}
		base.Inbounds[0].Options.(*option.TunInboundOptions).MTU = uint32(parsed.mtu)
		base.Outbounds = []option.Outbound{{
			Type: C.TypeVLESS,
			Tag:  proxyTag,
			Options: &option.VLESSOutboundOptions{
				ServerOptions: option.ServerOptions{
					Server:     preparedEndpoint.Addr().String(),
					ServerPort: preparedEndpoint.Port(),
				},
				UUID:    parsed.uuid(),
				Flow:    flow,
				Network: option.NetworkList("tcp"),
				OutboundTLSOptionsContainer: option.OutboundTLSOptionsContainer{
					TLS: &option.OutboundTLSOptions{
						Enabled:    true,
						ServerName: parsed.serverName,
						Reality: &option.OutboundRealityOptions{
							Enabled:   true,
							PublicKey: parsed.realityPublicKey(),
							ShortID:   parsed.shortIDHex(),
						},
						UTLS: &option.OutboundUTLSOptions{
							Enabled:     true,
							Fingerprint: fingerprint,
						},
					},
				},
			},
		}}
	case EngineHysteria2:
		parsed, err := parseHysteria2(configuration)
		if err != nil {
			return option.Options{}, err
		}
		defer parsed.wipe()
		if !endpointMatchesPrepared(parsed.endpoint, preparedEndpoint) {
			return option.Options{}, errInvalidConfiguration
		}
		tlsOptions := &option.OutboundTLSOptions{
			Enabled:    true,
			ServerName: parsed.serverName,
		}
		if parsed.tlsMode == 2 {
			// This is a leaf-certificate DER hash, not an SPKI hash. The exact
			// sing-box source overlay adds this binary-only field and verifies it
			// before accepting a self-signed server.
			tlsOptions.DevourCertificateSHA256 =
				badoption.Listable[[]byte]{append([]byte(nil), parsed.certificateSHA256...)}
		}
		base.Inbounds[0].Options.(*option.TunInboundOptions).MTU = uint32(parsed.mtu)
		base.Outbounds = []option.Outbound{{
			Type: C.TypeHysteria2,
			Tag:  proxyTag,
			Options: &option.Hysteria2OutboundOptions{
				DevourDeferSNI: parsed.deferSNI(),
				ServerOptions: option.ServerOptions{
					Server:     preparedEndpoint.Addr().String(),
					ServerPort: preparedEndpoint.Port(),
				},
				Password: parsed.authentication(),
				Network:  option.NetworkList("tcp\nudp"),
				OutboundTLSOptionsContainer: option.OutboundTLSOptionsContainer{
					TLS: tlsOptions,
				},
			},
		}}
	default:
		return option.Options{}, errInvalidConfiguration
	}
	return base, nil
}

type mobilePlatform struct {
	hysteria2             bool
	tunFileDescriptor     int
	underNetworkExtension bool
	protect               SocketProtector
}

// The combined Android build supplies the gVisor packet observer. Other
// mobile builds keep the original native TUN.
var wrapHysteriaTun func(tun.Tun) tun.Tun

// staticDefaultInterfaceMonitor satisfies sing-box's mandatory platform
// monitor boundary. Android socket routing is owned by protectAndBind on the
// prepared Network, so no host interface discovery or callback is required.
// Returning nil from CreateDefaultInterfaceMonitor is not supported by
// sing-box: route.NewNetworkManager registers a callback unconditionally.
type staticDefaultInterfaceMonitor struct {
	access      sync.Mutex
	callbacks   list.List[tun.DefaultInterfaceUpdateCallback]
	myInterface string
}

func (m *staticDefaultInterfaceMonitor) Start() error { return nil }
func (m *staticDefaultInterfaceMonitor) Close() error { return nil }
func (m *staticDefaultInterfaceMonitor) DefaultInterface() *control.Interface {
	return nil
}
func (m *staticDefaultInterfaceMonitor) OverrideAndroidVPN() bool { return false }
func (m *staticDefaultInterfaceMonitor) AndroidVPNEnabled() bool  { return false }
func (m *staticDefaultInterfaceMonitor) RegisterCallback(
	callback tun.DefaultInterfaceUpdateCallback,
) *list.Element[tun.DefaultInterfaceUpdateCallback] {
	m.access.Lock()
	defer m.access.Unlock()
	return m.callbacks.PushBack(callback)
}
func (m *staticDefaultInterfaceMonitor) UnregisterCallback(
	element *list.Element[tun.DefaultInterfaceUpdateCallback],
) {
	if element == nil {
		return
	}
	m.access.Lock()
	m.callbacks.Remove(element)
	m.access.Unlock()
}
func (m *staticDefaultInterfaceMonitor) RegisterMyInterface(interfaceName string) {
	m.access.Lock()
	m.myInterface = interfaceName
	m.access.Unlock()
}
func (m *staticDefaultInterfaceMonitor) MyInterface() string {
	m.access.Lock()
	defer m.access.Unlock()
	return m.myInterface
}

func (p *mobilePlatform) Initialize(adapter.NetworkManager) error { return nil }
func (p *mobilePlatform) UsePlatformAutoDetectInterfaceControl() bool {
	return p.protect != nil
}
func (p *mobilePlatform) AutoDetectInterfaceControl(fd int) error {
	if p.protect == nil || !p.protect(fd) {
		return errors.New("platform socket protection failed")
	}
	return nil
}
func (p *mobilePlatform) UsePlatformInterface() bool { return true }
func (p *mobilePlatform) OpenInterface(
	options *tun.Options,
	_ option.TunPlatformOptions,
) (tun.Tun, error) {
	if options == nil || p.tunFileDescriptor < 0 {
		return nil, os.ErrInvalid
	}
	duplicate, err := unix.Dup(p.tunFileDescriptor)
	if err != nil {
		return nil, err
	}
	options.Name = tunnelName
	options.FileDescriptor = duplicate
	if options.InterfaceMonitor != nil {
		options.InterfaceMonitor.RegisterMyInterface(options.Name)
	}
	created, err := tun.New(*options)
	if err != nil {
		_ = unix.Close(duplicate)
		return nil, err
	}
	if p.hysteria2 && wrapHysteriaTun != nil {
		created = wrapHysteriaTun(created)
	}
	return created, nil
}
func (p *mobilePlatform) UsePlatformDefaultInterfaceMonitor() bool { return true }
func (p *mobilePlatform) CreateDefaultInterfaceMonitor(logger.Logger) tun.DefaultInterfaceMonitor {
	return &staticDefaultInterfaceMonitor{}
}
func (p *mobilePlatform) UsePlatformNetworkInterfaces() bool { return false }
func (p *mobilePlatform) NetworkInterfaces() ([]adapter.NetworkInterface, error) {
	return nil, os.ErrInvalid
}
func (p *mobilePlatform) UnderNetworkExtension() bool {
	return p.underNetworkExtension
}
func (p *mobilePlatform) NetworkExtensionIncludeAllNetworks() bool { return false }
func (p *mobilePlatform) ClearDNSCache()                           {}
func (p *mobilePlatform) RequestPermissionForWIFIState() error     { return nil }
func (p *mobilePlatform) ReadWIFIState() adapter.WIFIState         { return adapter.WIFIState{} }
func (p *mobilePlatform) SystemCertificates() []string             { return nil }
func (p *mobilePlatform) UsePlatformConnectionOwnerFinder() bool   { return false }
func (p *mobilePlatform) FindConnectionOwner(
	*adapter.FindConnectionOwnerRequest,
) (*adapter.ConnectionOwner, error) {
	return nil, os.ErrInvalid
}
func (p *mobilePlatform) UsePlatformWIFIMonitor() bool                 { return false }
func (p *mobilePlatform) UsePlatformNotification() bool                { return false }
func (p *mobilePlatform) SendNotification(*adapter.Notification) error { return nil }
func (p *mobilePlatform) MyInterfaceAddress() []netip.Addr {
	return []netip.Addr{
		netip.MustParsePrefix(tunnelIPv4).Addr(),
		netip.MustParsePrefix(tunnelIPv6).Addr(),
	}
}
