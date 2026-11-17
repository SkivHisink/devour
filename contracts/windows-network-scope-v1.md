# Windows underlay network scope v1

Status: client-local contract for persistent failover state. This contract
does not assert that a production installer, live VPN adapter, or Windows
network transition has been accepted.

## Purpose

Persistent cooldown, last-good and automatic-switch-budget state must be
isolated by the physical/logical underlay network. It must not contain raw
network labels and it must not change merely because Devour creates its own
WireGuard connection.

## Build identity

An IPC-enabled desktop build must pin
`DEVOUR_WINDOWS_AGENT_ADAPTER_GUID` to the same canonical, non-braced adapter
GUID that the privileged agent reads from the installer-owned
`WireGuardAdapterGuid` HKLM value. The desktop build fails configuration when
the pin is missing or malformed.

This repository does not infer or discover the owned adapter by friendly
name. A mismatched installer/build pin is a deployment failure and remains a
production acceptance gate.

## Snapshot

The Windows source:

1. creates an `INetworkListManager` in the calling COM apartment;
2. enumerates `NLM_ENUM_NETWORK_CONNECTED`;
3. reads each `INetwork` connectivity and `GetNetworkId()` GUID;
4. enumerates the network's `INetworkConnection` values and reads every
   `GetAdapterId()` GUID;
5. rejects over-limit, zero, duplicate, unavailable, or malformed input
   fail closed.

Only networks with `NLM_CONNECTIVITY_IPV4_INTERNET` or
`NLM_CONNECTIVITY_IPV6_INTERNET` and at least one adapter other than the
build-pinned Devour adapter participate. A network that contains only the
Devour adapter is omitted. Adding the Devour adapter to an existing underlay
therefore does not change the scope.

The snapshot never reads or retains SSID, BSSID, gateway address, interface
name, network name, or description.

## Canonical scope

Network GUIDs use RFC 4122 byte order, are sorted lexicographically, and must
be unique. At most 16 networks and 32 connections per network are accepted.

The scope ID is lowercase hexadecimal SHA-256 over:

```text
UTF-8("Devour.UnderlayNetworkScope.v1") || 0x00
|| uint16_be(network_count)
|| sorted_network_guid_bytes
```

The exact two-network golden scope is:

```text
24ef5b60221a4cb5a70a262a97e9c15901a79a997fa831a0f479643346f844d4
```

No Internet-connected underlay maps to `Unavailable`; source, COM, bound, or
canonicalization faults map to `Failure`. Neither result may enable a VPN
connect.

## Change signal

The Windows monitor registers:

- `NotifyIpInterfaceChange`;
- `NotifyUnicastIpAddressChange`;
- `NotifyRouteChange2`;
- `INetworkListManagerEvents::ConnectivityChanged` through an
  `IConnectionPoint`;
- `PowerRegisterSuspendResumeNotification` with
  `DEVICE_NOTIFY_CALLBACK`.

The registration is all-or-nothing. Failure to register any IP Helper, NLM or
power source leaves the monitor unhealthy and keeps Connect disabled.

Callbacks only atomically OR one of three bounded event bits:

- IP Helper and NLM callbacks set `network_changed`;
- `PBT_APMSUSPEND` sets `suspended`;
- `PBT_APMRESUMEAUTOMATIC`, `PBT_APMRESUMESUSPEND` and
  `PBT_APMRESUMECRITICAL` set `resumed`.

The Qt owner exchanges and clears the complete bit set on its timer; callbacks
never enter Qt, DPAPI, the failover controller or the VPN agent. Repeated
events of one type coalesce, while a suspend/resume burst retains both bits.

IP Helper and NLM notifications deliberately over-trigger recomputation. The
canonical scope, rather than a notification payload, decides whether the
underlay changed. Suspend first makes an active persistent controller network
unavailable and therefore `OfflineProtected`. Resume always recomputes the
scope. Even when the canonical scope is unchanged, reconnect remains
`Connecting` until a fresh health sample proves `Online`.

Owner-thread destruction first makes callbacks inert, then unregisters power
notifications, calls `IConnectionPoint::Unadvise`, and cancels the three IP
Helper registrations with `CancelMibChangeNotify2`. Registration and
unregistration never run from a callback.

## Fail-closed runtime rules

- The configured GUI creates the network provider, change monitor, DPAPI
  failover store and wall clock before exposing Start.
- Initial `Unavailable` or `Failure` keeps Start disabled.
- Loss of an underlay disconnects an active tunnel, retains leak protection,
  and enters `OfflineProtected`.
- Recovery of the same scope reconnects only when the prior state represents
  a protected connection intent.
- A user disconnect disables leak protection and must not auto-reconnect when
  a scope later appears.
- A different scope loads only that scope's persisted state before reconnect.
- An unhealthy monitor, DPAPI error, compare-and-swap conflict, corrupt state,
  wall-clock rollback, or invalid scope stays fail closed.

## Acceptance boundary

Unit and local Windows composition tests prove canonicalization, exclusion,
failure mapping, all-source typed fan-in/coalescing, fail-closed registration,
native construction/cancellation, and injected suspend/resume runtime
behavior.
Production readiness still requires a signed installer/build with matching
adapter GUID, live NLM transition tests (Ethernet, Wi-Fi, captive portal,
multihoming, sleep/resume), live WireGuard recursion tests, DPAPI restart
evidence under the intended user, and installer-parent ACL plus
multi-user/multi-session acceptance for the separately implemented
single-active-controller lease.
