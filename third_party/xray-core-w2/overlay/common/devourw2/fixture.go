//go:build devour_w2_split && devour_w2_fixture

package devourw2

import "context"

// This constructor is excluded from the W2 executable. No fixture authority can
// be attached by JSON config, environment, listener or a production API.
func FixtureContext(ctx context.Context, h Host, c OwnedConnector, d TunnelDNS, clock Clock, owner, boot string, generation uint64) (context.Context, *Runtime) {
	r := &Runtime{host: h, connector: c, dns: d, clock: clock, owner: owner, boot: boot, generation: generation, flows: make(map[uint64]func())}
	return context.WithValue(ctx, contextKey{}, r), r
}
