package router

import (
	"errors"
	"runtime"
	"sync"
	"time"

	"github.com/xtls/xray-core/features/routing"
)

var ErrManagedApplicationFlowUnconfirmed = errors.New("managed application flow retirement unconfirmed")

type managedApplicationPolicy struct {
	mu       sync.Mutex
	enabled  bool
	revision uint64
	change   *managedApplicationChange
	flows    map[*managedApplicationFlow]struct{}
}

type managedApplicationChange struct {
	before, after, held []*Rule
	published           bool
}

type managedApplicationFlow struct {
	tag     string
	recheck func() (string, bool)
	retire  func(time.Time) bool
	revoked bool
}

func (r *Router) EnableManagedApplicationPolicy() {
	r.application.mu.Lock()
	defer r.application.mu.Unlock()
	r.application.enabled = runtime.GOOS == "windows" && r.domainStrategy == Config_AsIs
	if r.application.enabled {
		registerDevourProcessCapture(&ProcessNameMatcher{})
		registerManagedProcessCapture(r.rules)
	}
}

func (r *Router) ManagedApplicationPolicyEnabled() bool {
	r.application.mu.Lock()
	defer r.application.mu.Unlock()
	return r.application.enabled
}

// Recheck under the same lock as publication. A dispatch that picked its
// outbound before a replacement cannot register or open a stale flow.
func (r *Router) RegisterManagedApplicationFlow(tag string, recheck func() (string, bool), retire func(time.Time) bool) (func(), bool) {
	r.application.mu.Lock()
	defer r.application.mu.Unlock()
	actual, known := recheck()
	if !r.application.enabled || !known || actual != tag {
		return nil, false
	}
	flow := &managedApplicationFlow{tag: tag, recheck: recheck, retire: retire}
	if r.application.flows == nil {
		r.application.flows = make(map[*managedApplicationFlow]struct{})
	}
	r.application.flows[flow] = struct{}{}
	return func() {
		r.application.mu.Lock()
		delete(r.application.flows, flow)
		r.application.mu.Unlock()
	}, true
}

type changedApplicationRoute struct {
	before, after []*Rule
}

func (c changedApplicationRoute) Apply(ctx routing.Context) bool {
	return ctx.GetInboundTag() == "devour-tun" && applicationRoute(c.before, ctx) != applicationRoute(c.after, ctx)
}

func applicationRoute(rules []*Rule, ctx routing.Context) string {
	for _, rule := range rules {
		if rule.Apply(ctx) {
			return rule.Tag
		}
	}
	return ""
}

func (r *Router) setManagedRulesLocked(rules, capture []*Rule) error {
	r.managedRules.Store(&rules)
	if r.application.enabled {
		registerDevourProcessCapture(&ProcessNameMatcher{})
	}
	registerManagedProcessCapture(capture)
	ok := true
	deadline := time.Now().Add(100 * time.Millisecond)
	for flow := range r.application.flows {
		tag, proven := flow.recheck()
		if flow.revoked || !proven || tag != flow.tag {
			flow.revoked = true
			if flow.retire(deadline) {
				delete(r.application.flows, flow)
			} else {
				ok = false
			}
		}
	}
	if !ok {
		return ErrManagedApplicationFlowUnconfirmed
	}
	return nil
}

// Only called from the inherited, agent-owned control pipe. A revision
// persists until replaced, so a lost publication acknowledgement can still
// be held and rolled back. Requests for another revision cannot revert it.
func (r *Router) ManagedApplicationPolicy(command string, revision uint64, config *Config) error {
	r.application.mu.Lock()
	defer r.application.mu.Unlock()
	state := &r.application
	if !state.enabled || revision == 0 {
		return errors.New("managed application policy unavailable")
	}
	if command == "prepare" {
		if config == nil || revision <= state.revision || (state.change != nil && !state.change.published) {
			return errors.New("invalid application policy revision")
		}
		before := r.rules
		if current := r.managedRules.Load(); current != nil {
			before = *current
		}
		after, err := r.buildManagedRules(config)
		if err != nil {
			return err
		}
		held := make([]*Rule, 0, len(before)+1)
		held = append(held, &Rule{Tag: "devour-block", Condition: changedApplicationRoute{before, after}})
		held = append(held, before...)
		state.revision = revision
		state.change = &managedApplicationChange{before: before, after: after, held: held}
		return r.setManagedRulesLocked(held, before)
	}
	if command == "rollback" && revision >= state.revision && (revision != state.revision || state.change == nil) {
		return nil
	}
	if revision != state.revision || state.change == nil {
		return errors.New("unknown application policy revision")
	}
	change := state.change
	switch command {
	case "publish":
		change.published = true
		return r.setManagedRulesLocked(change.after, change.after)
	case "hold":
		change.published = false
		return r.setManagedRulesLocked(change.held, change.before)
	case "rollback":
		if err := r.setManagedRulesLocked(change.before, change.before); err != nil {
			return err
		}
		state.change = nil
		return nil
	default:
		return errors.New("unknown managed application policy operation")
	}
}
