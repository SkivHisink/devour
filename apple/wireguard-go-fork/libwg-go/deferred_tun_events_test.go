/* SPDX-License-Identifier: MIT */

package main

import (
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/tun"
	"golang.zx2c4.com/wireguard/tun/tuntest"
)

func TestDevourleTunEventsWaitForActivation(t *testing.T) {
	channelTun := tuntest.NewChannelTUN()
	deferred := newDevourleDeferredTunEvents(channelTun.TUN())
	t.Cleanup(func() { _ = deferred.Close() })

	select {
	case event := <-deferred.Events():
		t.Fatalf("TUN event escaped before activation: %v", event)
	case <-time.After(25 * time.Millisecond):
	}

	deferred.activateEvents()
	select {
	case event := <-deferred.Events():
		if event&tun.EventUp == 0 {
			t.Fatalf("coalesced activation event was not Up: %v", event)
		}
	case <-time.After(time.Second):
		t.Fatal("deferred TUN event was not released")
	}
}

func TestDevourleTunEventsCloseBeforeActivation(t *testing.T) {
	channelTun := tuntest.NewChannelTUN()
	deferred := newDevourleDeferredTunEvents(channelTun.TUN())
	if err := deferred.Close(); err != nil {
		t.Fatalf("close failed: %v", err)
	}
	select {
	case _, open := <-deferred.Events():
		if open {
			t.Fatal("deferred event channel remained open after TUN close")
		}
	case <-time.After(time.Second):
		t.Fatal("deferred event forwarder did not stop after TUN close")
	}
}
