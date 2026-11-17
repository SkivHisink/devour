# Windows WFP leak-guard contract v1

Status: the normalized policy, persistent WFP system boundary and injectable
leak-guard adapter are implemented. The Windows service instantiates this
backend for configured native VPN engines. Incident regressions use an
injectable native boundary; they do not establish real BFE, service-crash,
reboot or installer lifecycle acceptance. Version 0.3.28 adds explicit owned
policy cleanup for uninstall and separates LAN policy from the global guard.

## Scope

The guard protects outbound IPv4 and IPv6 while the WireGuard network
transaction prepares, commits, observes and cleans up one adapter generation.
Its only inputs are:

- the WireGuard adapter interface LUID;
- the already validated peer endpoint address;
- the already validated peer endpoint UDP port.

No credential, private key, preshared key, profile document, executable path or
arbitrary filter description crosses this boundary.

`makeWindowsWfpGuardDesiredState` normalizes the complete tunnel pool, retained
LAN routes and explicit global-protection intent. The system boundary rejects
a state unless it equals the regenerated normalized state. A zero LUID, zero
port, unspecified address, non-canonical IPv4
storage or unsupported address family is rejected before opening WFP.

## Stable ownership

The v1 object identities are compile-time constants:

| Object | Stable key |
|---|---|
| Provider | `{EE01CA65-C18F-466E-8BD5-68554697A036}` |
| Sublayer | `{0CEF9644-2F6E-4384-837A-B650E5D6E79C}` |
| Tunnel permit IPv4 | `{6877C9A3-C865-49C2-A4B6-52BC1ED125D0}` |
| Tunnel permit IPv6 | `{33049C10-E639-4FB4-928D-86CF9602D447}` |
| Endpoint permit IPv4 | `{88459976-11D3-48CE-A1AB-C5B6A9885446}` |
| Endpoint permit IPv6 | `{19BAA91D-0A9D-48B9-A343-19045ECED069}` |
| Loopback permit IPv4 | `{DF69E44C-7132-4166-AF20-20742D805AA6}` |
| Loopback permit IPv6 | `{D39EB786-269B-4745-9B13-4A18F6EC0543}` |
| DHCP permit IPv4 | `{8F26665D-7EF5-474E-9BBC-8F971241348D}` |
| DHCP permit IPv6 | `{7FF052EB-43DE-4FE9-A01F-DFD079A5B7A3}` |
| Final block IPv4 | `{89A3F311-7940-4562-99D3-5106776AE51E}` |
| Final block IPv6 | `{16E3C1FE-B716-4530-89A3-1EF0D5C63A25}` |

The provider is `FWPM_PROVIDER_FLAG_PERSISTENT` and names
`DevourVpnAgent` as its service. The sublayer and global blocks are persistent;
tunnel permits are static nonpersistent objects. The engine session is not
dynamic, so nonpersistent permits do not automatically disappear on process
termination; recovery must remove stale permits explicitly.
The sublayer weight is `0x6000`. Provider, sublayer and filters are created with
the protected security descriptor
`O:SYG:SYD:P(A;;GA;;;SY)(A;;GA;;;BA)`, granting object control only to Local
System and built-in administrators.

Provider and sublayer data carry fixed type/version ownership markers. Every
filter carries a bounded binary v1 ownership tag containing its role, adapter
LUID and endpoint. Replacement and removal refuse to delete a stable filter key
whose provider, sublayer, role tag or expected removal LUID does not prove
ownership.

The effective ACL must still be read back and verified in LocalSystem
acceptance. A successful add call and the creation-time descriptor alone are
not production ACL evidence.

## Filter matrix and arbitration

All filters are in the Devour sublayer at
`FWPM_LAYER_ALE_AUTH_CONNECT_V4` or
`FWPM_LAYER_ALE_AUTH_CONNECT_V6`.

| Weight | Family | Action | Conditions |
|---:|---|---|---|
| 15 | IPv4 | soft permit | `IP_NEXTHOP_INTERFACE == adapter LUID` |
| 15 | IPv6 | soft permit | `IP_NEXTHOP_INTERFACE == adapter LUID` |
| 14 | endpoint family only | soft permit | exact remote `/32` or `/128`, `IP_PROTOCOL == UDP`, exact remote port |
| 13 | IPv4 | soft permit | remote `127.0.0.0/8` |
| 13 | IPv6 | soft permit | remote `::1/128` |
| 12 | IPv4 | soft permit | UDP local port 68, remote port 67 |
| 12 | IPv6 | soft permit | UDP local port 546, remote port 547 |
| 0 | IPv4 | terminating block | none |
| 0 | IPv6 | terminating block | none |

There is exactly one endpoint-family permit. Observation additionally requires
the unused endpoint-family filter key to be absent.

The permit filters deliberately omit
`FWPM_FILTER_FLAG_CLEAR_ACTION_RIGHT`; they must not override a block from
Windows Firewall, IPsec or another security provider. Within the Devour
sublayer, the first matching higher-weight permit prevents evaluation of its
lower-weight catch-all block. Traffic not matching an exact permit reaches the
terminating block. WFP still evaluates other sublayers, and any applicable
block wins over a permit.

The DHCP exceptions are limited to protocol and client/server port pairs, but
their remote address is intentionally unrestricted because renewal can be
unicast and initial acquisition can be broadcast or multicast. This is a
documented maintenance exception, not a general UDP permit.

No explicit NDP filter is installed at ALE authorization. LocalSystem packet
acceptance must prove IPv6 neighbor discovery and router behavior without
widening the outbound exemption.

## Atomic lifecycle

The engine session is non-dynamic. Initial install and every endpoint/LUID
replacement execute in one WFP read/write transaction:

1. verify that existing objects carry Devour ownership markers;
2. merge durably retained LAN policy and global guard intent;
3. preserve matching filters and idempotently establish the provider/sublayer;
4. add changed normalized filters and delete stale owned filters;
5. commit once.

Any failure before commit causes the transaction guard to call
`FwpmTransactionAbort0`. The previous committed generation therefore remains
the authoritative ruleset. There is no delete/add exposure between committed
generations.

Tunnel removal runs in one transaction and withdraws only that tunnel's
permits. Removing the final primary tunnel retains the persistent IPv4/IPv6 block,
including during failed connection, profile refresh, validity expiry and
restart recovery. A clean service start or idempotent cleanup after explicit
release does not create protection: the cleanup transaction may reconcile an
existing owned provider but may not create an absent one.

Global removal requires the authenticated `ReleaseProtection` operation after
the session is disconnected and all adapter and durable network obligations
are clean. The service checks every configured network policy and freshly
loads the fixed WireGuard, Xray and OpenVPN journal roots, including journals
of an engine now disabled in configuration. The leak guard refuses removal
while any tunnel remains in memory; the native transaction independently
refuses unknown or per-tunnel filter objects. Only global owned filters,
sublayer and provider are deleted. Missing owned global objects are accepted
for idempotent retry. Storage, native-delete or commit failure retains
protection and reports failure. Disabling an engine in configuration never
authorizes automatic removal of persistent protection.

LAN-only bootstrap and CIDR policy do not enable the global IPv4/IPv6 block.
If primary VPN protection was already installed, subsequent LAN operations,
failed connections and restart cleanup retain it until explicit release.

Uninstall uses a separate elevated `--remove-owned-wfp-policy` command. Both
the main agent and AWG helper service must be stopped or absent before it runs.
The cleanup transaction verifies provider and sublayer markers, enumerates
both provider-owned and sublayer filters including disabled/boot-time remnants,
and rejects foreign or malformed ownership. It deletes exactly owned tunnel,
LAN and global objects, commits, then verifies absence. Failure has a nonzero
exit status. The provisioner/MSI must propagate that failure and retain service
and registry metadata for retry. Service deletion alone is not WFP cleanup.

## Observation and reauthorization

Observation reads the provider, sublayer and every expected stable filter by
key. It compares persistence flags, service/provider ownership, markers,
sublayer weight, layer, action, filter weight, all normalized conditions and
the filter ownership tag. It also verifies that the unused endpoint-family key
is absent. Remembered runtime filter IDs and successful add return codes are
not evidence.

WFP policy change reauthorizes existing ALE flows. On a reauthorization where
the next-hop interface or another exemption field is unavailable, the
corresponding permit does not match and the final block fails closed. Live
acceptance must still exercise established TCP, UDP and dual-stack flows across
install, endpoint replacement, adapter recreation and policy removal.

## Remaining production gates

Production acceptance remains incomplete until all of the following are proven:

- effective provider, sublayer and filter ACL readback under LocalSystem;
- persistent-object behavior across BFE restart, service crash and machine
  reboot, including the interval before service start;
- exact interoperability with Windows Firewall, IPsec, EDR and other WFP
  providers;
- WireGuardNT IPv4, IPv6 and any IPv4-mapped endpoint classification behavior;
- DHCPv4, DHCPv6, NDP, network-change and sleep/resume behavior;
- black-box packet capture showing no IPv4, IPv6 or DNS leak for existing and
  new flows;
- durable expected-generation journal and reconciliation before any network
  mutation;
- guard removal only after adapter, route, DNS, address and MTU cleanup is
  durably complete.

The configured service uses `WindowsSystemWfpNativeApi` and
`WindowsWireGuardWfpLeakGuard`; enabling the backend is not evidence that these
production gates passed.

## Normative Windows references

- [Filtering conditions available at each filtering layer](https://learn.microsoft.com/en-us/windows-hardware/drivers/network/filtering-conditions-available-at-each-filtering-layer)
- [Filtering condition data types](https://learn.microsoft.com/en-us/windows-hardware/drivers/network/filtering-condition-data-types)
- [WFP filter arbitration](https://learn.microsoft.com/en-us/windows/win32/fwp/filter-arbitration)
- [ALE reauthorization](https://learn.microsoft.com/en-us/windows/win32/fwp/ale-re-authorization)
- [FwpmTransactionBegin0](https://learn.microsoft.com/en-us/windows/win32/api/fwpmu/nf-fwpmu-fwpmtransactionbegin0)
- [FwpmProviderAdd0](https://learn.microsoft.com/en-us/windows/win32/api/fwpmu/nf-fwpmu-fwpmprovideradd0)
- [FWPM_FILTER0](https://learn.microsoft.com/en-us/windows/win32/api/fwpmtypes/ns-fwpmtypes-fwpm_filter0)
- [FWPM_SUBLAYER0](https://learn.microsoft.com/en-us/windows/win32/api/fwpmtypes/ns-fwpmtypes-fwpm_sublayer0)
- [Filter enumeration, including disabled filters](https://learn.microsoft.com/en-us/windows/win32/api/fwpmtypes/ns-fwpmtypes-fwpm_filter_enum_template0)
