# Own WireGuard local networks v1

This is a separate own-server source. It never enrolls against the operator
Client API, consumes operator subscription keys, shares operator exits, or
imports an unsigned operator manifest. The supported initial server already
has wg0 and a distinct peer for every device. AWG, peer provisioning, L2 and
broadcast discovery are not part of this native own source.

## Import and public authority

The installer returns exactly this public descriptor shape:

```json
{"version":1,"deploymentId":"11111111-1111-4111-8111-111111111111","entryCode":"own","controlIpv4":"10.80.0.1","controlPort":8462,"serverPublicKey":"AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=","endpointIpv4":"203.0.113.27","endpointPort":51820}
```

The address and key above are synthetic. The descriptor is bounded to 2048
bytes; unknown/duplicate fields, invalid types and inconsistent pins fail.
It is copied together with each device's separate limited WG configuration,
not with a shared private key. The source IPv4 and device peer public key are
derived from that configuration. Catalog identity is the deployment UUID.

The restricted parser accepts one Interface and one Peer, a single RFC1918
IPv4 /32 interface address, explicit DNS, a numeric public IPv4 endpoint, MTU
and keepalive within existing bounds, and optional PSK. It rejects hooks,
scripts, unknown/duplicate directives and multiple peers. AllowedIPs must be
the two default routes or the existing exact LAN complement plus derived DNS
exceptions. The descriptor's control /32 is then added through the tunnel.
Device configurations with only one default route are rejected rather than
quietly changing the full-tunnel policy.

Catalog schema4 adds optional public LAN metadata and preserves schemas1–3
for existing share-link sources. Metadata/configuration pins revalidate on
every decode and preparation. Public QML lists contain only names, identifiers
and protocol metadata. WG bytes, signing keys and credentials stay out of lists,
diagnostics and plaintext configuration files.

## Tunnel control and DPoP

The only control origin is `http://<pinned control IPv4>:8462`. Before each
request, the client requires the exact current agent selection, source IPv4,
adapter LUID and unconstrained native /32 route readback. Its socket binds
that source/interface, uses no proxy, and admits no DNS, redirect, URL supplied
by an invite, transfer-encoding or unbounded HTTP response. This cleartext HTTP
is carried inside the matching WG tunnel, whose server key and endpoint are
pinned by the import.

Enrollment is independent of operator credentials:

1. POST `/v1/self-hosted/challenge` with `signing_jwk_x` and `display_name`.
   The daemon verifies the socket's tunnel source and current unique WG key.
2. POST `/v1/self-hosted/enroll` with `challenge_id`, Ed25519 DPoP bound to the
   exact method/target and the single-use nonce. The challenge lasts60 seconds.
3. The returned device UUID and generation bind the signing key to that peer.
   The 300-second access token is sender constrained: seven LAN endpoints
   require the same proof key, exact method/target and token `ath`.

Nonce and jti consumption commit atomically. Renewal uses the same persisted
signing key; an enrolled peer cannot silently change it. Duplicate peers cannot
become two devices. Observed peer deletion, key/IP movement or replacement
permanently revokes binding and credentials; owner revocation closes its network.
Reenrollment/reset is an explicit administrator operation, not an HTTP option.
The dedicated SQLite store is role/deployment pinned and refuses a hosted DB.
No plan is needed for a verified peer of this own deployment.

LAN operation paths and roster shape match the existing seven operations.
Responses additionally pin deployment/entry/control/server key/device UUID
and bound `roster_expires_at` to60 seconds. Returned and pasted invitations must
match deployment and entry. Bounded clock skew is admitted, while the client
lease is clamped to60 seconds after receipt. The current working tier is L3
unicast by tunnel IPv4; availability is not a live-handshake assertion.

## Typed own routes and privileged lifetime

The optional fifth WG CBOR item is present only for native own profiles:

```text
[ 1, interface, peer, [ [4, bstr(4)], ... ],
  [ [4, control_address_bstr_4], roster_expiry_uint_or_null ] ]
```

The fourth array remains at most32 unique RFC1918 addresses. It includes the
one pinned control address and at most31 remote member addresses. Every address
requires exactly one matching /32 AllowedIP. No private subnet or route from
another server is admitted. Full/LAN policy remains exact; own marker is
rejected by operator WG and AWG. Native own profiles require the marker.

Control-only bootstrap has a null expiry and no dynamic members. Dynamic routes
require an absolute future expiry no more than60 seconds from the root clock.
The service anchors it to protected boot elapsed time, keeps the independent
watchdog running while Online, and terminates/cleans the own tunnel on expiry,
clock rollback, boot change or unavailable evidence. GUI timers are additional.
The existing configured blocking policy remains the authority for protection.

A dynamic stage authorizes one activation. Recovery/scope rebinding retires
persisted dynamic stages; Stop/pause/reconnect cannot re-anchor their ciphertext.
Home Retry sanitizes to control-only and reserves a higher durable revision
before obtaining fresh roster authority. The service process must run for its
watchdog to execute; recovery refuses the old stage. This is not a kernel TTL
for routes of a stopped process.

An unchanged authenticated roster renews the live lease using StageLocalKeys at
the same revision with a freshly sealed payload. Root compares the complete
stage context, source/profile/candidate and every decrypted field except expiry.
The bound owner and fresh user authorization still pass normal admission.
The handler repeats checks before updating the monotonic deadline. Equal expiry
acknowledges without extending it; older, expired or changed authority fails.
No journal/route replacement or reconnect occurs for this renewal.

Changed rosters save durably, then stage a higher revision through protected
teardown/rebind. Failed save/renewal, timeout or stale source completion cannot
activate old routes or trigger automatic retries. A narrowly opted-in refusal
predicate retains existing protection even for nested completions in Normal
mode; explicit user Stop/Release and operator/foreign-VPN semantics stay intact.

## Entry enforcement and acceptance

The dedicated daemon exports a separate atomic snapshot and reuses the owned
ipset/FORWARD reconciler and shared flock. Default peer isolation stays off
until explicitly enabled with prepared boot/restore integration. Disabled LAN
operations report isolation unavailable. The daemon's single exact INPUT rule
admits only wg0 to its control IPv4/32 TCP8462 and is owned/removed precisely.

Offline tests cover real registry/crypto composition with fake kernel runners,
client transport and route gates, two synthetic devices, full/LAN member routes,
protected restage/failures, runtime lease/replay/recovery and seven-language UI.
Real packet, Linux loader and Windows driver acceptance remains a supervisor
deployment step on an isolated stand; see the item DEPLOYMENT.md.

DPoP field semantics follow [RFC9449](https://www.rfc-editor.org/rfc/rfc9449.html).
The native interface binding uses the input network-order / output host-order
contract of [IP_UNICAST_IF](https://learn.microsoft.com/en-us/windows/win32/winsock/ipproto-ip-socket-options).
