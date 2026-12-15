package router

import (
	"runtime"

	"github.com/xtls/xray-core/common/net"
)

func registerDevourProcessCapture(matcher *ProcessNameMatcher) {
	if runtime.GOOS != "windows" {
		return
	}
	net.RegisterProcessRoutingCapture(makeDevourProcessCapture(matcher, net.CaptureProcessIdentity, canonicalProcessPath))
}

// Condition construction does not affect a running TUN. Publish its capture
// matcher only after the router has accepted the complete rule image.
func registerManagedProcessCapture(rules []*Rule) {
	for _, rule := range rules {
		if conditions, ok := rule.Condition.(*ConditionChan); ok {
			for _, condition := range *conditions {
				if matcher, ok := condition.(*ProcessNameMatcher); ok &&
					(len(matcher.AbsPaths) != 0 || matcher.MatchUnresolved || matcher.MatchUnlisted || matcher.RoutingSnapshot != "") {
					registerDevourProcessCapture(matcher)
					return
				}
			}
		}
	}
}

func makeDevourProcessCapture(matcher *ProcessNameMatcher, capture func(net.Destination) net.SourceProcessIdentity,
	resolve func(string) (string, error)) func(net.Destination, net.Destination) net.ProcessRoutingWitness {
	return func(source, destination net.Destination) net.ProcessRoutingWitness {
		identity := capture(source)
		if !identity.Unresolved {
			canonical, err := resolve(identity.AbsolutePath)
			if err != nil || !equalProcessPath(canonical, identity.AbsolutePath) {
				identity = net.SourceProcessIdentity{Unresolved: true}
			}
		}
		matched := matcher.MatchUnresolved
		if !identity.Unresolved {
			matched = matcher.matchKnownIdentity(identity.PID, identity.Name, identity.AbsolutePath) != matcher.MatchUnlisted
		}
		if matcher.RoutingSnapshot != "" && matchDevourRoutingSnapshot(matcher.RoutingSnapshot, []net.IP{destination.Address.IP()}) {
			matched = true
		}
		// Only this flow's effective selector result may retire its association.
		// Learning an unrelated site, or changing site membership for an already
		// selected application, must preserve its existing UDP socket and port.
		witness := net.ProcessRoutingWitness{Process: identity, Epoch: "unmatched"}
		if matched {
			witness.Epoch = "matched"
		}
		return witness
	}
}
