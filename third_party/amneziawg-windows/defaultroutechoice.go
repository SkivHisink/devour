/* SPDX-License-Identifier: MIT */

package main

// A dependency-free projection of the observed default routes. Keeping this
// choice separate lets the neutral helper's underlay rule be tested without
// opening sockets, changing routes, or starting a tunnel service.
type defaultRouteChoice struct {
	luid   uint64
	index  uint32
	metric uint64
	found  bool
}

func (choice *defaultRouteChoice) consider(luid uint64, index, routeMetric, interfaceMetric uint32, usable, unsuitable bool, selected *managedUnderlay) {
	if !usable || (selected != nil && (unsuitable || !selected.matches(luid, index))) {
		return
	}
	metric := uint64(routeMetric) + uint64(interfaceMetric)
	if !choice.found || metric < choice.metric {
		*choice = defaultRouteChoice{luid: luid, index: index, metric: metric, found: true}
	}
}
