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
			matched = matcher.matchKnownIdentity(identity.PID, identity.Name, identity.AbsolutePath)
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
