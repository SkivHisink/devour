package router

import (
	"context"
	"testing"
	"time"

	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/session"
	routingsession "github.com/xtls/xray-core/features/routing/session"
)

func TestManagedApplicationSwapClosesOnlyChangedFlows(t *testing.T) {
	const selected = "C:/Apps/Selected.exe"
	config := func(path string) *Config {
		rules := []*RoutingRule{{
			TargetTag: &RoutingRule_Tag{Tag: "devour-direct"}, InboundTag: []string{"devour-tun"},
		}}
		if path != "" {
			rules = append([]*RoutingRule{{
				TargetTag: &RoutingRule_Tag{Tag: "devour-reality"}, InboundTag: []string{"devour-tun"},
				Process: []string{path},
			}}, rules...)
		}
		return &Config{DomainStrategy: Config_AsIs, Rule: rules}
	}
	r := new(Router)
	if err := r.Init(context.Background(), config(""), nil, nil, nil); err != nil {
		t.Fatal(err)
	}
	r.application.enabled = true
	pick := func(path string) func() (string, bool) {
		ctx := &routingsession.Context{
			Inbound: &session.Inbound{Tag: "devour-tun", SourceProcess: &net.SourceProcessIdentity{
				PID: 5, StartedAt: 12, AbsolutePath: path,
			}},
		}
		return func() (string, bool) {
			route, err := r.PickRoute(ctx)
			if err != nil {
				return "", false
			}
			return route.GetOutboundTag(), true
		}
	}
	selectedRoute := pick(selected)
	otherRoute := pick("C:/Apps/Other.exe")
	changedClosed := 0
	_, accepted := r.RegisterManagedApplicationFlow("devour-direct", selectedRoute, func(time.Time) bool {
		changedClosed++
		return true
	})
	if !accepted {
		t.Fatal("initial Direct dispatch did not register")
	}
	unrelatedClosed := 0
	release, accepted := r.RegisterManagedApplicationFlow("devour-direct", otherRoute, func(time.Time) bool {
		unrelatedClosed++
		return true
	})
	if !accepted {
		t.Fatal("unaffected Direct dispatch did not register")
	}
	defer release()
	assert := func(want string) {
		t.Helper()
		if tag, ok := selectedRoute(); !ok || tag != want || changedClosed != 1 || unrelatedClosed != 0 {
			t.Fatalf("selected=%q changed closed=%d unaffected closed=%d, wanted %q/1/0",
				tag, changedClosed, unrelatedClosed, want)
		}
	}
	for _, step := range []struct {
		command string
		config  *Config
		want    string
	}{
		{"prepare", config(selected), "devour-block"},
		{"publish", nil, "devour-reality"},
		{"hold", nil, "devour-block"},
		{"rollback", nil, "devour-direct"},
	} {
		if err := r.ManagedApplicationPolicy(step.command, 1, step.config); err != nil {
			t.Fatalf("%s: %v", step.command, err)
		}
		assert(step.want)
		if step.command == "prepare" {
			if _, accepted := r.RegisterManagedApplicationFlow("devour-direct", selectedRoute,
				func(time.Time) bool { return true }); accepted {
				t.Fatal("a stale dispatch acquired Direct after the policy was held")
			}
		}
	}
}

func TestCombinedApplicationBypassPreservesRuleAttribution(t *testing.T) {
	const selected = "C:/Apps/Selected.exe"
	const other = "C:/Apps/Other.exe"
	for _, include := range []bool{false, true} {
		selectors := []string{selected}
		if include {
			selectors = append(selectors, "devour-unlisted/")
		}
		rule := func(tag, outbound string) *RoutingRule {
			return &RoutingRule{RuleTag: tag, TargetTag: &RoutingRule_Tag{Tag: outbound},
				InboundTag: []string{"devour-tun"}}
		}
		dns := rule("dns", "devour-reality")
		dns.PortList = &net.PortList{Range: []*net.PortRange{{From: 53, To: 53}}}
		apps := rule("split", "devour-direct")
		apps.Process = selectors
		user := rule("u1", "devour-block")
		user.Domain = []*Domain{{Type: Domain_Full, Value: "example.test"}}
		r := new(Router)
		if err := r.Init(context.Background(), &Config{DomainStrategy: Config_AsIs,
			Rule: []*RoutingRule{dns, apps, user, rule("final", "devour-reality")}}, nil, nil, nil); err != nil {
			t.Fatal(err)
		}
		bypass, kept := selected, other
		if include {
			bypass, kept = other, selected
		}
		for _, test := range []struct {
			path, host, outbound, tag string
			port                      net.Port
		}{
			{bypass, "example.test", "devour-direct", "split", 443},
			{kept, "example.test", "devour-block", "u1", 443},
			{kept, "unmatched.test", "devour-reality", "final", 443},
			{"", "example.test", "devour-block", "u1", 443},
			{bypass, "example.test", "devour-reality", "dns", 53},
		} {
			ctx := &routingsession.Context{
				Inbound: &session.Inbound{Tag: "devour-tun", SourceProcess: &net.SourceProcessIdentity{
					AbsolutePath: test.path, Unresolved: test.path == "",
				}},
				Outbound: &session.Outbound{Target: net.TCPDestination(net.DomainAddress(test.host), test.port)},
			}
			route, err := r.PickRoute(ctx)
			if err != nil || route.GetOutboundTag() != test.outbound || route.GetRuleTag() != test.tag {
				t.Fatalf("include=%t case=%+v: route=%v err=%v", include, test, route, err)
			}
		}
	}
}
