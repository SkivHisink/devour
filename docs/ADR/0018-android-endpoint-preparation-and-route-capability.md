# ADR 0018: Android endpoint preparation and one-use route capability

- Status: Accepted for repository-side activation boundary; packet engine and
  Android target/device acceptance gated
- Date: 2026-08-10

## Context

ADR 0017 persists only authenticated HPKE ciphertext. A connect attempt must
recover that record, reopen exactly the selected candidate, validate the
WireGuard policy, resolve any signed hostname on the intended non-VPN underlay,
and hand the native engine a numeric endpoint. Passing an Android `Network`
handle through JNI would expose a process-local platform identity and would not
prove that the engine used the same network after a callback generation change.

The official Android `Network.getAllByName()` API provides network-specific DNS.
The default network and the callback-observed set can change while DNS is in
flight, so the result must be rebound to the exact monitor token and generation
before activation. A future packet engine must then bind/protect its transport
sockets and set the VPN's underlying network without creating a second
`VpnService` owner.

## Decision

1. `activateMobileStageProfile()` now reopens only the selected RFC 9180
   envelope immediately before activation, repeats protocol/WireGuard policy
   validation, and delegates endpoint preparation to
   `IMobileWireGuardEndpointPreparer`. Numeric signed endpoints cannot be
   substituted. A signed hostname must be replaced by one canonical numeric
   endpoint, then removed before the existing `RBMH0001` encoder runs.
2. Add `RBEP0001`/`RBEQ0001` as exact little-endian C++/Java messages. Requests
   are bounded to 285 bytes and distinguish a canonical numeric endpoint from a
   maximum-253-byte canonical hostname. Responses are exactly 44 bytes and
   contain only status, canonical numeric address, and a nonzero 16-byte opaque
   route capability. Reserved bytes, padding, unknown modes/statuses, malformed
   address families, ambiguous hostname/address combinations, truncation, and
   trailing bytes fail closed.
3. `AndroidNetworkRuntime` is both the failover scope/change owner and the
   endpoint preparer. Its existing callback observes at most 16 validated
   `INTERNET + NOT_VPN` networks. Java samples `getActiveNetwork()` outside the
   callback, requires that exact `Network` to be present in the callback-owned
   map at the requested generation, and resolves hostnames only through
   `Network.getAllByName()`. DNS is bounded to two worker threads, five seconds,
   and at most 16 unique valid endpoint addresses.
4. Recheck the same monitor, generation, and eligible `Network` after DNS.
   Instead of returning a raw handle, issue a cryptographically random 16-byte
   one-use capability. At most 32 capabilities may exist process-wide, each
   expires after 30 seconds of `elapsedRealtime()`, and monitor shutdown removes
   every capability it issued. Token comparisons use `MessageDigest.isEqual()`;
   mutable token copies are wiped when removed or returned across JNI.
5. `consumePreparedNetwork()` removes the capability before validation and
   returns the `Network` only if the monitor is still registered and healthy,
   the generation is unchanged, the capability is unexpired, and that exact
   network remains eligible. A replay, expiry, monitor stop, generation change,
   or network loss returns unavailable. The packet engine must consume this
   capability immediately before protecting/binding its transport sockets and
   assigning the VPN's underlying network.
6. Keep the pinned official Android tunnel AAR unlinked. The reviewed
   `GoBackend` starts its own nested `VpnService`, logs tunnel/DNS lifecycle,
   calls `setUnderlyingNetworks(null)`, and exposes its wireguard-go entry points
   only as private native methods. More importantly, its native function applies
   the full configuration and calls `device.Up()` before Java calls
   `VpnService.protect()` on the resulting UDP descriptors. That ordering does
   not prove that the route capability controls the first handshake. Reflection,
   two concurrent VPN services, or a byte-array-only JNI rewrite are therefore
   insufficient.
7. The fail-closed `RBWG0001` fork contract requires staged activation. The
   single Devour service must establish the TUN and exact underlying `Network`.
   Native code may set the listen port while the device is down, then bring up
   an empty device solely to open sockets. Java must successfully protect and
   bind every socket to the consumed `Network` before native code receives the
   private key or creates/starts a peer. The final mutable `RBMH0001` application
   must omit `listen_port`, because a later port update reopens sockets. Only
   native health after this ordering may publish an active tunnel.

## Consequences

- The portable activation path and Android underlay selection are now concrete,
  bounded, and fail closed without persisting or logging plaintext tunnel data,
  hostnames, route capabilities, or raw Android network identifiers.
- `RBMH0001` plus the route capability is sufficient input for a future
  single-owner engine adapter. Android now has a strict mutable-buffer-backed
  parser for Builder metadata that never creates a key-bearing String and wipes
  accepted/rejected payloads. `DevourPreparedWireGuardSession` consumes the
  capability once, retains only the eligible `Network` object beside the owned
  handoff, wipes the token on every path, and closes the handoff on rejection or
  lifecycle cleanup. The dormant `DevourNativePacketEngine` coordinator can now
  consume that object through the tracked `DevourWireGuardNativeBridge`. The
  corresponding Go fork opens an empty no-peer device, exposes both sockets,
  and applies the strict mutable RBMH configuration only after the coordinator
  routes both; its JNI layer wipes the bounded native copy. No service path
  invokes it and it does not establish a TUN.
  `DevourNativePacketEngine.isAvailable()` therefore remains false and the
  Android VPN factory remains empty until ABI/package/device acceptance and
  service ownership are completed.
- Windows host evidence can compile and exercise the C++ protocol, activation,
  and fail-closed JNI facade. It cannot prove Android callback ordering,
  network-specific DNS, socket protection, TUN ownership, device traffic, or
  leak behavior.
- Production remains `NO-GO` until the single-owner engine, native health and
  disconnect cleanup, pinned Android target build, emulator/physical-device
  matrices, signing, notices, and store review are complete.

## Repository verification

- `mobile-stage-profile` covers selected-candidate reopen, exact binding,
  numeric non-substitution, hostname replacement, route-token shape, and
  endpoint-preparation rejection.
- `android-endpoint-preparation-protocol` covers numeric/hostname and IPv4/IPv6
  round trips plus malformed magic, mode, family, lengths, port, reserved bytes,
  padding, canonical hostname, status, address, token, truncation, and trailing
  data.
- `android-platform-runtime-host-contract` proves the endpoint preparer remains
  unavailable off Android. The production static contract pins network-specific
  DNS, generation rebinding, one-use token/TTL/limit cleanup, JNI buffer wipe,
  and the continued absence of polling, logging, and raw network export.
- The Java runtime compiles warning-clean with Java 11 against minimal Android
  API-compatible verification stubs. This is syntax/type evidence only, not an
  Android SDK, APK, emulator, or device result.
- The prepared-session join compiles in the same warning-as-error contract and
  passes 3/3 executable JVM checks for exact one-use consumption, same-object
  handoff ownership, token wipe, rejection cleanup, and closed-state access
  denial. The injected `Network` is a verification stub; this is not Android
  route binding or socket-protection evidence.
- The tracked native-engine coordinator and JNI declaration compile with Java
  11 `-Xlint:all -Werror`; the generated JNI header matches all six C entry
  points, and 6/6 executable host contracts pass for successful ordering plus
  route, duplicate-descriptor, binary-configuration, health/exception cleanup,
  the narrow JNI surface, and fail-closed activation. The injected router and
  `Network` are stubs; no Android JNI library, `VpnService.protect()`,
  `Network.bindSocket()`, TUN, or packet path ran.
- The Java `RBMH0001` parser also compiles with `-Xlint:all -Werror` and its
  executable contract covers exact metadata, ownership-until-close, wipe on
  close/rejection, malformed magic, PSK flag conflict, duplicate routes, and an
  invalid link-local endpoint.
- Focused exact-source Go verification passes two device tests plus 11
  validation subcases and two RBMH tests plus 15 malformed-input subcases.
  These compile the complete affected wireguard-go packages but are not a full
  upstream suite or an Android `c-shared` build.
- `production-runtime-contract` additionally pins the exact upstream Android
  tag, commit, tree, five source-file hashes, Go toolchain, and wireguard-go
  revision. The source, ownership, mutable-input, socket-ordering, wipe, and
  logging gates are true only because the tracked fork and tests satisfy them.
  Native ABI acceptance and overall integration remain false, so configure
  cannot silently treat either the unsafe public backend or the unbuilt fork as
  integrated.

## Authoritative references

- Android network-specific DNS:
  https://developer.android.com/reference/android/net/Network
- Android default network and callback APIs:
  https://developer.android.com/reference/android/net/ConnectivityManager
- Android validated/non-VPN capabilities:
  https://developer.android.com/reference/android/net/NetworkCapabilities
- Android VPN socket protection and underlying networks:
  https://developer.android.com/reference/android/net/VpnService
- Official WireGuard Android embedding README:
  https://git.zx2c4.com/wireguard-android/tree/README.md
- Official `GoBackend` service/TUN/native implementation:
  https://git.zx2c4.com/wireguard-android/tree/tunnel/src/main/java/com/wireguard/android/backend/GoBackend.java
- Official Go activation implementation:
  https://git.zx2c4.com/wireguard-android/tree/tunnel/tools/libwg-go/api-android.go
