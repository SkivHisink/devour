package dispatcher

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/xtls/xray-core/app/router"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/features/routing"
	routing_session "github.com/xtls/xray-core/features/routing/session"
)

func TestUDPRouteRecheckPreservesFrozenSniffedDomainAndOwner(t *testing.T) {
	path := filepath.Join(t.TempDir(), "routing.json")
	store := func(prefixes string) {
		t.Helper()
		if err := os.WriteFile(path, []byte(`{"schema":1,"prefixes":`+prefixes+`}`), 0600); err != nil {
			t.Fatal(err)
		}
	}
	store(`[]`)
	r := new(router.Router)
	if err := r.Init(context.Background(), &router.Config{DomainStrategy: router.Config_AsIs, Rule: []*router.RoutingRule{
		{TargetTag: &router.RoutingRule_Tag{Tag: "proxy"}, InboundTag: []string{"devour-tun"}, Domain: []*router.Domain{{Type: router.Domain_Domain, Value: "selected.example"}}},
		{TargetTag: &router.RoutingRule_Tag{Tag: "proxy"}, InboundTag: []string{"devour-tun"}, Process: []string{"unresolved/", "devour-policy/" + path}},
		{TargetTag: &router.RoutingRule_Tag{Tag: "direct"}, InboundTag: []string{"devour-tun"}},
	}}, nil, nil, nil); err != nil {
		t.Fatal(err)
	}
	owner := net.SourceProcessIdentity{PID: 7, StartedAt: 11, AbsolutePath: "C:/Apps/known.exe"}
	ctx := &routing_session.Context{
		Inbound:  &session.Inbound{Tag: "devour-tun", SourceProcess: &owner, RecordRoutingDecision: func(string, func() (string, bool)) { t.Fatal("recheck published another callback") }},
		Outbound: &session.Outbound{Target: net.UDPDestination(net.ParseAddress("198.51.100.7"), 443), RouteTarget: net.UDPDestination(net.DomainAddress("selected.example"), 443)},
		Content:  &session.Content{Protocol: "quic", Attributes: map[string]string{"key": "original"}},
	}
	pick := func(frozen routing.Context) (string, bool) {
		captured := frozen.(*routing_session.Context)
		if captured.Inbound.RecordRoutingDecision != nil || captured.Inbound.SourceProcess.PID != 7 || captured.Content.Attributes["key"] != "original" {
			t.Fatal("routing recheck did not freeze session metadata")
		}
		route, err := r.PickRoute(frozen)
		if err != nil {
			t.Fatal(err)
		}
		return route.GetOutboundTag(), true
	}
	recheck := makeDevourRouteRecheck(ctx, pick)
	if tag, valid := recheck(); !valid || tag != "proxy" {
		t.Fatal("sniffed selected domain did not initially use the proxy")
	}
	ctx.Outbound.RouteTarget = net.UDPDestination(net.DomainAddress("unselected.example"), 443)
	owner.PID++
	ctx.Content.Attributes["key"] = "changed"
	store(`["198.51.100.7/32"]`)
	if tag, valid := recheck(); !valid || tag != "proxy" {
		t.Fatal("learning its own destination changed an already domain-selected proxy route")
	}
	store(`[]`)
	if tag, valid := recheck(); !valid || tag != "proxy" {
		t.Fatal("domain-selected flow lost its frozen domain after IP removal")
	}
}
