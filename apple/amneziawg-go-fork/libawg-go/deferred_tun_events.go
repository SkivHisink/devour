/* SPDX-License-Identifier: MIT */

package main

import (
	"sync"

	"github.com/amnezia-vpn/amneziawg-go/v3/tun"
)

// devourleAmneziaDeferredTunEvents holds a pre-existing utun EventUp until
// listen port and the binary device configuration are ready.
type devourleAmneziaDeferredTunEvents struct {
	tun.Device
	events       chan tun.Event
	activate     chan struct{}
	activateOnce sync.Once
}

func newDevourleAmneziaDeferredTunEvents(
	device tun.Device,
) *devourleAmneziaDeferredTunEvents {
	deferred := &devourleAmneziaDeferredTunEvents{
		Device:   device,
		events:   make(chan tun.Event, 10),
		activate: make(chan struct{}),
	}
	go deferred.forward()
	return deferred
}

func (deferred *devourleAmneziaDeferredTunEvents) Events() <-chan tun.Event {
	return deferred.events
}

func (deferred *devourleAmneziaDeferredTunEvents) activateEvents() {
	deferred.activateOnce.Do(func() { close(deferred.activate) })
}

func (deferred *devourleAmneziaDeferredTunEvents) forward() {
	defer close(deferred.events)
	source := deferred.Device.Events()
	var pending tun.Event
	for {
		select {
		case event, open := <-source:
			if !open {
				return
			}
			pending = mergeDevourleAmneziaTunEvent(pending, event)
		case <-deferred.activate:
			if pending != 0 {
				deferred.events <- pending
			}
			for event := range source {
				deferred.events <- event
			}
			return
		}
	}
}

func mergeDevourleAmneziaTunEvent(current, next tun.Event) tun.Event {
	current |= next &^ (tun.EventUp | tun.EventDown)
	if next&tun.EventUp != 0 {
		current &^= tun.EventDown
		current |= tun.EventUp
	}
	if next&tun.EventDown != 0 {
		current &^= tun.EventUp
		current |= tun.EventDown
	}
	return current
}
