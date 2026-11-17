# Entry-local member routes v1

This optional extension carries an authenticated local-network roster inside
the signed manifest's encrypted WireGuard or AmneziaWG candidate. The candidate's
`entry_code` scopes every address. It grants no route to another entry, an
operator exit, or an independently imported own/third-party key.

## Negotiation and compatibility

The current Windows client sends
`X-RB-Local-Network-Capabilities: local-network-v1` on profile and
enrollment/pairing requests to the Client API.
The server uses the capability of the **current profile request**. App version
0.4.3 alone is insufficient because older binaries have that same version.
An absent capability issues the original three-field WireGuard configuration;
an unknown capability is rejected. Existing clients keep their original shape
and policy, including LAN DNS exceptions. Other platforms do not advertise an
unimplemented runtime path.

The desktop and privileged service must come from the same updated build.
An older service rejects the extended configuration during staging; this
capability does not authorize a downgrade to unvalidated or direct routes.

The server checks the central registry's fresh device/owner entitlement and
entry peer identities before freezing member routes into the internal
`EnrollmentProvisioningRequest.local_network_member_routes` tuple. The signing
provider reads that immutable entry-to-address mapping only; it does not call
the database or re-enter the bot event loop while a PostgreSQL publication
fence is held. Request data and an invitation never supply route authority.

## Canonical CBOR

Without local members, the original encoding stays byte-for-byte unchanged:

```text
[ version, interface, peer ]
```

With local members, the top-level array has four fields:

```text
[ version, interface, peer, [ [4, bstr(4)], ... ] ]
```

`version`, `interface` and `peer` retain the existing configuration-v1 literal
endpoint or configuration-v2 hostname encoding. AmneziaWG nests these same
WireGuard bytes inside its existing envelope. No new endpoint or configuration
version is inferred from the optional array length.

The fourth field has 1 through 32 distinct IPv4 addresses. Each address is a
canonical four-byte unicast address in RFC1918 (`10/8`, `172.16/12`, or
`192.168/16`). No IPv6 address, subnet mask, hostname, public address, duplicate,
empty extended roster, indefinite CBOR item, or trailing item is accepted.
Sixteen devices can have one WireGuard and one AmneziaWG address each; the
registry normally excludes this device's own addresses.

Every listed address must occur exactly once as an IPv4 `/32` in
`peer.allowedNetworks`. In LAN mode the complete allowed set is precisely:

1. the existing 40-prefix dual-stack Internet complement;
2. the configured private tunnel DNS host routes;
3. these authenticated member `/32` routes.

DNS and member host routes are deduplicated. A member never authorizes a `/24`
or any other private subnet, and removing an address from the signed roster
while keeping its route is rejected. Full-tunnel profiles retain their normal
default routes and also carry exact member `/32` routes.

The WireGuard allowed-network limit is **80**, accommodating the 40-prefix
complement, at most four DNS exceptions, and 32 member routes (at most 76
total). The separate userspace payload limit remains 96; this extension does
not widen that existing ownership/policy boundary. Configuration bytes remain
bounded by the existing 16 KiB limit.

## Activation and removal

Schema 1 accepts an optional `supported_actions` array in the authenticated
local-network response. The operation tokens use their API action names;
`activation` and `rename` must each be explicitly offered before the client
shows or submits that operation. Missing or empty `supported_actions` keeps
both new actions unavailable and explains that a server update is needed.
Existing schema 1 operations remain available; the legacy `active=true`
default only preserves the roster state. Neither quota metadata nor
`tariff_exempt` confirms operation support. The bounded array accepts unknown
operation tokens for forward compatibility, without granting known actions.
An HTTP 404 from a new action is an unsupported-operation error and supplies
no replacement roster, local activation, name change, or route authority.

The authenticated roster is returned separately for display. Names and
provisioned addresses do not prove that a member is currently online. A member
using another entry is offline for this network; the screen identifies the
entry it must use.

The server tracks the roster/capability digest associated with each signed
profile. A changed membership, changed address, eligibility loss, or capability
downgrade requires a newly signed profile; an old cached manifest is not
relabeled with the new digest. The desktop requests its normal profile refresh
when the entry/address roster changes. It rebinds a healthy tunnel only after
accepting the replacement manifest, using the existing teardown/reconnect and
route ownership flow. A display name or online-status change alone does not
reconnect the tunnel. Per-entry candidates supply the appropriate exact set on
an entry switch, and a successful leave/close refresh removes the member routes.

Native network journals retain the exact validated route set and clean up only
their own route receipts. Recognizing the LAN choice from those stored routes
does not introduce a second source of membership authority. Server-side entry
ACL grants remain independently short-lived: stale client routes never grant
access after an ACL membership withdrawal. Offline tests verify issuance,
strict decoding, LAN route preservation, promotion/resume and owned cleanup;
real two-device traffic and fleet isolation activation belong to deployment
acceptance on an authorized stand.

The separate own-source path is specified in
[self-hosted local networks](self-hosted-local-networks-v1.md). It reuses the
bounded exact-address array with a mandatory fifth own-control/lease field.
Operator WG/AWG rejects that marker; own enrollment never supplies operator
membership or profile authority.
