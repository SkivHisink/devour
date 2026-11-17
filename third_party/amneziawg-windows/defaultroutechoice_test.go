/* SPDX-License-Identifier: MIT */

package main

import "testing"

func TestManagedHelperBindsAgentSelectedUnderlay(t *testing.T) {
	for _, path := range []string{"PPPoE", "LTE", "vSwitch", "physical LAN"} {
		t.Run(path, func(t *testing.T) {
			selected := managedUnderlay{luid: 30, index: 7, family: 4}
			var choice defaultRouteChoice
			// A different active VPN has a lower metric, but has no authority.
			choice.consider(10, 10, 0, 0, true, false, &selected)
			choice.consider(30, 7, 30, 50, true, false, &selected)
			if !choice.found || choice.luid != 30 || choice.index != 7 {
				t.Fatalf("helper ignored exact agent-selected identity: %+v", choice)
			}
		})
	}
}

func TestManagedHelperNeverFallsBackFromMissingOrReusedIdentity(t *testing.T) {
	selected := managedUnderlay{luid: 30, index: 7, family: 4}
	var choice defaultRouteChoice
	choice.consider(10, 10, 0, 0, true, false, &selected)
	choice.consider(30, 8, 0, 0, true, false, &selected)
	choice.consider(31, 7, 0, 0, true, false, &selected)
	choice.consider(30, 7, 0, 0, false, false, &selected)
	choice.consider(30, 7, 0, 0, true, true, &selected)
	if choice.found || choice.index != 0 || choice.luid != 0 {
		t.Fatalf("missing/down/reused/filtered underlay fell back to another path: %+v", choice)
	}
}

func TestManagedUnderlayBoundaryRejectsIncompleteIdentity(t *testing.T) {
	for _, selected := range []managedUnderlay{
		{}, {luid: 30, family: 4}, {index: 7, family: 4},
		{luid: 30, index: 7}, {luid: 30, index: 7, family: 5},
	} {
		if selected.valid() || selected.matches(30, 7) {
			t.Fatalf("invalid ABI identity was admitted: %+v", selected)
		}
	}
	for _, family := range []uint32{4, 6} {
		if !(managedUnderlay{luid: 30, index: 7, family: family}).matches(30, 7) {
			t.Fatalf("valid selected family %d was denied", family)
		}
	}
}

func TestLegacyRouteChoiceKeepsVirtualDefault(t *testing.T) {
	var choice defaultRouteChoice
	choice.consider(10, 10, 0, 0, true, false, nil)
	choice.consider(20, 20, 10, 25, true, false, nil)
	if !choice.found || choice.luid != 10 {
		t.Fatalf("legacy binding behavior changed: %+v", choice)
	}
}

func TestRouteMetricAdditionCannotWrap(t *testing.T) {
	var choice defaultRouteChoice
	choice.consider(10, 10, ^uint32(0), 10, true, false, nil)
	choice.consider(20, 20, 20, 20, true, false, nil)
	if choice.luid != 20 {
		t.Fatalf("overflow metric defeated physical route choice: %+v", choice)
	}
}
