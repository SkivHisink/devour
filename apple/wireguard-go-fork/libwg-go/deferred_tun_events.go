/* SPDX-License-Identifier: MIT */

package main

import (
	"sync"

	"golang.zx2c4.com/wireguard/tun"
)

// devourleDeferredTunEvents prevents a pre-existing utun EventUp from
// racing device listen-port initialization. Read/write/close ownership remains
// with the embedded TUN. Up/down/MTU events are coalesced until activate.
type devourleDeferredTunEvents struct {
	tun.Device
	events       chan tun.Event
	activate     chan struct{}
	activateOnce sync.Once
}

func newDevourleDeferredTunEvents(
	device tun.Device,
) *devourleDeferredTunEvents {
	deferred := &devourleDeferredTunEvents{
		Device:   device,
		events:   make(chan tun.Event, 10),
		activate: make(chan struct{}),
	}
	go deferred.forward()
	return deferred
}

func (deferred *devourleDeferredTunEvents) Events() <-chan tun.Event {
	return deferred.events
}

func (deferred *devourleDeferredTunEvents) activateEvents() {
	deferred.activateOnce.Do(func() {
		close(deferred.activate)
	})
}

func (deferred *devourleDeferredTunEvents) forward() {
	defer close(deferred.events)
	source := deferred.Device.Events()
	var pending tun.Event
	for {
		select {
		case event, open := <-source:
			if !open {
				return
			}
			pending = mergeDevourleTunEvent(pending, event)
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

func mergeDevourleTunEvent(current, next tun.Event) tun.Event {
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
