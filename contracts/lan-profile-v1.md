# Managed LAN profile policy v1

The operator issues two app-key kinds: adaptive and adaptive with LAN access.
The key's server-owned default-false `lan_bypass` is immutable for that key's
devices. New device keys honor the requested kind; replay and key-card replacement
preserve their original kind. Entry protocol and device exit choice are unchanged.

The Windows binary explicitly sends `X-RB-LAN-Capabilities: lan-profile-v1` on
enrollment challenge, enrollment completion and profile retrieval. The service
persists challenge capability and checks current request capability before any
cached response or provisioning. Unsupported requests receive HTTP 426 with
`client_upgrade_required`; no LAN profile is returned to version-only clients.
Version 0.4.3 alone proves nothing because it also names older shipped binaries.
Other platform builds do not advertise this capability in this item. GUI, agent
and API transport helper must be updated together.

The authenticated encrypted credentials carry the policy; no unsigned request
flag, new manifest field or protocol-name alias supplies routing authority.

For WG and AmneziaWG the allowed networks equal the canonical 40-prefix complement
of 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, fc00::/7 and fe80::/10, plus exact
/32 or /128 host routes for configured DNS servers inside those excluded ranges.
Thus internet IPv6 stays in the tunnel. Only configured tunnel DNS may have host
exceptions; arbitrary split routes, duplicates and other exceptions are rejected.
The existing WG/AWG CBOR shape is unchanged; its maximum allowed-network count
is 80. Both full dual-stack defaults and this exact bounded policy remain valid.
The separately negotiated [entry-local member route extension](local-network-routes-v1.md)
adds an optional fourth field and only authenticated member `/32` exceptions;
without members this LAN policy retains its existing three-field shape.

Hysteria2 uses its existing signed `exclude_lan` boolean with managed protocol
codes; explicit `_lan` aliases still require true. Xray v1 optionally appends a
tenth boolean; Xray v2 optionally appends a thirteenth boolean. Old lengths mean
false and keep byte-compatible encoding. Windows userspace runtimes construct
the same LAN route complement. Managed OpenVPN lacks this policy and is omitted
from LAN profiles rather than silently losing LAN when selected. It remains
available in ordinary adaptive profiles. Independent OpenVPN LAN source policy
continues using the selected primary profile's authoritative LAN choice.

With protection active, native LAN permits require a current assigned subnet and
an exact directly on-link route on the selected physical endpoint underlay. Only
private IPv4, IPv6 ULA and link-local subnets qualify. A second network adapter,
private route through a gateway, or public IPv6 on-link subnet supplies no bypass
authority. TCP/UDP DNS on the physical LAN is blocked above these permits so an
operator tunnel resolver cannot leak if its exact route disappears. Local device
IP access works; local DNS discovery through the router is not promised.

Prepare, promotion and resume restore this policy; switching to a default profile
clears it. Recovery reopens the signed credential and resolves a hostname endpoint
through the existing bounded resolver excluding owned tunnel identities. Native
health probes recognize the complete complement as carrying both internet address
families, while arbitrary partial routing still supplies no such proof.

This item validates pure parsers and injected native/DB/Telegram fixtures. It does
not execute a VPN service or change host networking. Real tunnel, LAN device,
outage and deployment acceptance requires a separately authorized test machine.
