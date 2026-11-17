/* SPDX-License-Identifier: MIT
 *
 * Copyright (C) 2019-2021 WireGuard LLC. All Rights Reserved.
 */

// Devour: copied unchanged from tunnel/defaultroutemonitor.go. The root
// (embeddable) package never bound its UDP sockets to the default-route
// interface, so with 0.0.0.0/0 on the tunnel the encrypted packets to the
// endpoint were routed back into the tunnel itself.

package main

import (
	"log"
	"sync"
	"time"

	"golang.org/x/sys/windows"

	"github.com/amnezia-vpn/amneziawg-go/v3/conn"
	"github.com/amnezia-vpn/amneziawg-go/v3/tun"
	"github.com/amnezia-vpn/amneziawg-windows/v3/tunnel/winipcfg"
)

func bindSocketRoute(family winipcfg.AddressFamily, binder conn.BindSocketToInterface, ourLUID winipcfg.LUID, lastLUID *winipcfg.LUID, lastIndex *uint32, blackholeWhenLoop bool, selected *managedUnderlay) error {
	choice := defaultRouteChoice{}
	if selected != nil {
		version := uint32(4)
		if family == windows.AF_INET6 {
			version = 6
		}
		if selected.valid() && selected.family == version && selected.luid != uint64(ourLUID) {
			luid := winipcfg.LUID(selected.luid)
			ifrow, err := luid.Interface()
			if err == nil && ifrow.InterfaceLUID == luid && ifrow.OperStatus == winipcfg.IfOperStatusUp {
				unsuitable := ifrow.InterfaceAndOperStatusFlags&(winipcfg.IAOSFFilterInterface|winipcfg.IAOSFNotMediaConnected|winipcfg.IAOSFPaused) != 0
				if iface, err := luid.IPInterface(family); err == nil && iface.InterfaceLUID == luid && iface.InterfaceIndex == selected.index {
					choice.consider(uint64(luid), ifrow.InterfaceIndex, 0, iface.Metric, true, unsuitable, selected)
				}
			}
		}
	} else {
		r, err := winipcfg.GetIPForwardTable2(family)
		if err != nil {
			return err
		}
		for i := range r {
			if r[i].DestinationPrefix.PrefixLength != 0 || r[i].InterfaceLUID == ourLUID {
				continue
			}
			ifrow, err := r[i].InterfaceLUID.Interface()
			if err != nil || ifrow.OperStatus != winipcfg.IfOperStatusUp {
				continue
			}
			iface, err := r[i].InterfaceLUID.IPInterface(family)
			if err != nil {
				continue
			}

			choice.consider(uint64(r[i].InterfaceLUID), r[i].InterfaceIndex, r[i].Metric, iface.Metric, true, false, nil)
		}
	}
	index := choice.index
	luid := winipcfg.LUID(choice.luid)
	if luid == *lastLUID && index == *lastIndex {
		return nil
	}
	blackhole := (selected != nil || blackholeWhenLoop) && index == 0
	var err error
	if family == windows.AF_INET {
		log.Printf("Binding v4 socket to interface %d (blackhole=%v)", index, blackhole)
		err = binder.BindSocketToInterface4(index, blackhole)
	} else if family == windows.AF_INET6 {
		log.Printf("Binding v6 socket to interface %d (blackhole=%v)", index, blackhole)
		err = binder.BindSocketToInterface6(index, blackhole)
	}
	if err == nil {
		*lastLUID = luid
		*lastIndex = index
	}
	return err
}

func monitorDefaultRoutes(family winipcfg.AddressFamily, binder conn.BindSocketToInterface, autoMTU bool, blackholeWhenLoop bool, tun *tun.NativeTun, selected *managedUnderlay) ([]winipcfg.ChangeCallback, error) {
	var minMTU uint32
	if family == windows.AF_INET {
		minMTU = 576
	} else if family == windows.AF_INET6 {
		minMTU = 1280
	}
	ourLUID := winipcfg.LUID(tun.LUID())
	lastLUID := winipcfg.LUID(0)
	lastIndex := ^uint32(0)
	lastMTU := uint32(0)
	doIt := func() error {
		err := bindSocketRoute(family, binder, ourLUID, &lastLUID, &lastIndex, blackholeWhenLoop, selected)
		if err != nil {
			return err
		}
		if !autoMTU {
			return nil
		}
		mtu := uint32(0)
		if lastLUID != 0 {
			iface, err := lastLUID.Interface()
			if err != nil {
				return err
			}
			if iface.MTU > 0 {
				mtu = iface.MTU
			}
		}
		if mtu > 0 && lastMTU != mtu {
			iface, err := ourLUID.IPInterface(family)
			if err != nil {
				return err
			}
			iface.NLMTU = mtu - 80
			if iface.NLMTU < minMTU {
				iface.NLMTU = minMTU
			}
			err = iface.Set()
			if err != nil {
				return err
			}
			tun.ForceMTU(int(iface.NLMTU)) // TODO: having one MTU for both v4 and v6 kind of breaks the windows model, so right now this just gets the second one which is... bad.
			lastMTU = mtu
		}
		return nil
	}
	err := doIt()
	if err != nil {
		return nil, err
	}

	firstBurst := time.Time{}
	burstMutex := sync.Mutex{}
	burstTimer := time.AfterFunc(time.Hour*200, func() {
		burstMutex.Lock()
		firstBurst = time.Time{}
		doIt()
		burstMutex.Unlock()
	})
	burstTimer.Stop()
	bump := func() {
		burstMutex.Lock()
		burstTimer.Reset(time.Millisecond * 150)
		if firstBurst.IsZero() {
			firstBurst = time.Now()
		} else if time.Since(firstBurst) > time.Second*2 {
			firstBurst = time.Time{}
			burstTimer.Stop()
			doIt()
		}
		burstMutex.Unlock()
	}

	cbr, err := winipcfg.RegisterRouteChangeCallback(func(notificationType winipcfg.MibNotificationType, route *winipcfg.MibIPforwardRow2) {
		if route != nil && route.DestinationPrefix.PrefixLength == 0 {
			bump()
		}
	})
	if err != nil {
		return nil, err
	}
	cbi, err := winipcfg.RegisterInterfaceChangeCallback(func(notificationType winipcfg.MibNotificationType, iface *winipcfg.MibIPInterfaceRow) {
		if notificationType == winipcfg.MibParameterNotification ||
			(selected != nil && iface != nil && uint64(iface.InterfaceLUID) == selected.luid) {
			bump()
		}
	})
	if err != nil {
		cbr.Unregister()
		return nil, err
	}
	return []winipcfg.ChangeCallback{cbr, cbi}, nil
}
