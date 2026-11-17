/* SPDX-License-Identifier: MIT */

package main

// Private ABI projection, set only after the agent helper has authenticated its
// protected operation. An absent/reused identity never falls back to a VPN.
type managedUnderlay struct {
	luid   uint64
	index  uint32
	family uint32
}

func (underlay managedUnderlay) valid() bool {
	return underlay.luid != 0 && underlay.index != 0 && (underlay.family == 4 || underlay.family == 6)
}

func (underlay managedUnderlay) matches(luid uint64, index uint32) bool {
	return underlay.valid() && underlay.luid == luid && underlay.index == index
}
