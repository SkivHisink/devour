# ADR 0016: Mobile WireGuard engine and decrypted-profile boundary

- Status: Accepted for portable handoff, repository-side mobile providers, and
  Apple binary-engine source bridge; native ABI, signing, and device acceptance
  gated
- Date: 2026-08-10

## Context

The signed profile manifest does not contain a plaintext tunnel profile. Every
candidate carries an RFC 9180 HPKE envelope bound to profile, device, manifest,
candidate, transport, failover grace, exit-region, and recipient-key metadata.
On Windows the privileged local agent durably stages only those encrypted
candidates, validates every envelope during staging/recovery, and decrypts the
selected candidate again immediately before adapter activation.

Mobile enrollment deliberately uses a client-owned X25519 encryption key in the
platform secure credential record. `LocalAgentVpnProfileBinding` contains only
profile ID, device ID, and manifest version; it is neither a WireGuard profile
nor authority to manufacture one. A mobile engine therefore cannot be wired by
passing that binding to a VPN service.

WireGuard's official embedding guidance recommends the
`com.wireguard.android:tunnel` library on Android and WireGuardKit from the
official Apple repository on macOS/iOS. The Android library's public
`GoBackend` owns its own `GoBackend.VpnService`, establishes the TUN, loads
`wg-go`, and logs tunnel lifecycle plus a failed DNS hostname. Its exact
`1.0.20260102` source first sends a key-bearing immutable Java `String` through
JNI, calls `device.IpcSet(settings)`, and calls `device.Up()`. Only after that
native call returns does Java obtain the UDP file descriptors and invoke
`VpnService.protect()`. A peer may therefore start before its sockets have been
excluded from the VPN and bound to the prepared underlay. The existing Devour
foreground `VpnService` is also a different TUN and notification owner. Starting
both would create an ambiguous service lifecycle; exposing the private native
bridge without reordering activation would preserve the routing race as well as
create a brittle ABI. WireGuardKit is designed for an Apple Network Extension
and its README requires an external `wireguard-go-bridge` build because Swift
Package Manager cannot build that bridge automatically.

## Decision

1. Preserve exactly one OS VPN owner per platform. Android integration must
   either prove a supported single-service adapter around the official tunnel
   library or replace the Devour service shell as one reviewed migration. It
   must not run a coordinator `VpnService` beside the service that owns the TUN.
   Apple integration must use one signed `NEPacketTunnelProvider` target with
   the repository-owned binary engine staged on the exact pinned wireguard-go
   source; the Qt process is its controller, not a second packet owner.
2. Record, but do not link into a shipping package, the audited upstream surfaces in
   `cmake/MobileTunnelBackendPins.cmake`. Android is pinned to tag
   `1.0.20260102`, commit
   `09b75c2bd37f749e2a8c85876394854113c74be7`, tree
   `24002bc82418334f204991b08904a6f7f9b90e0e`, the five SHA-256 values for
   `GoBackend.java`, `jni.c`, `api-android.go`, `Makefile`, and `go.mod`, Go
   `1.24.3`, and wireguard-go commit
   `f333402bd9cbe0f3eeb02507bd14e23d7d639280`. The corresponding Maven
   coordinate is `com.wireguard.android:tunnel:1.0.20260102`. Apple is pinned
   to `wireguard-apple` revision
   `2fec12a6e1f6e3460b6ee483aa00ad29cddadab1` (tag `1.0.16-27`, tree
   `ebaa103174a51e5738124bbf7dd064c33f3ad313`) with exact hashes for the package,
   adapter, settings generator, Go makefile/API/module, Go `1.25.13`, and the
   embedded wireguard-go commit `1e2c3e5a3c1463cb8c7ec92d74aa739587b6642f`
   (tree `96be843d6d801bb65454abcfd8143283b009ad20`). The integration flag remains
   false. Android's newer application tag is not substituted for a
   tunnel-library artifact that Maven Central does not publish. The
   repository-owned fork is maintained as a minimal overlay on that exact
   source identity. Source/license, SBOM, vulnerability, native-ABI,
   16-KiB-page, and store-policy review remain release gates.
   The mirrored upstream Android Makefile and its recorded SHA retain upstream's
   historical Go 1.24.3 identity, but the repository-owned `RBWG0001` release
   builder does not execute that Makefile: it now requires the exact reviewed
   Go 1.25.13 Windows executable SHA-256
   `3bb20857d8c61715618e4dc1463af5dac56874665dda15093258164a95c9bac6`
   and records that tool identity in every candidate manifest.
3. Add the portable `RBMH0001` decrypted-profile handoff. It is one exact
   little-endian binary envelope with a 138-byte header and a maximum total size
   of 926 bytes. Counts retain the existing bounds: at most eight interface
   addresses, four DNS servers, and 32 allowed networks. Unknown versions,
   flags, families, reserved bytes, count/length disagreement, truncation,
   trailing data, non-canonical IPv4 storage, duplicate values, invalid keys,
   invalid routes, or a policy-incomplete configuration fail closed.
4. The handoff accepts only the already validated one-peer `wg_adaptive`
   configuration: 32-byte nonzero private/public keys, optional 32-byte nonzero
   preshared key, MTU 1280-9000, numeric endpoint, and both IPv4 and IPv6 default
   routes. A remaining signed endpoint hostname returns
   `unresolved_endpoint`; hostname resolution and owned-underlay route
   selection must finish before the platform adapter receives the payload.
5. `RBMH0001` carries no profile/device/candidate IDs, hostname, entry code,
   fault domain, exit region, exception text, or logging field. Its encoded
   payload is `SecretBytes`, and the temporary encoder buffer is wiped on every
   exit. A Java/Swift adapter must parse the binary fields directly into its
   native configuration API, wipe mutable buffers after use, and must not create
   a `wg-quick`/userspace configuration string merely to cross the boundary.
6. ADR 0017 subsequently alters Android composition only for ciphertext stage
   and recovery. ADR 0018 adds activation-time selected-candidate HPKE open,
   numeric endpoint preparation, and a one-use underlay route capability.
   Until the single-owner engine adapter, native health, kill/leak observation,
   and disconnect cleanup exist,
   `DevourNativePacketEngine.isAvailable()` remains false and
   `makeLocalAgentVpnAgentFactory()` remains empty.
7. The Android source fork must satisfy the repository-owned `RBWG0001`
   contract before the integration flag can change. The reviewed sequence is:
   consume one prepared session; configure the exact eligible `Network` as the
   only underlying network; establish the only TUN; create a down wireguard-go
   device and set only the non-secret listen port; bring up that empty device to
   open UDP sockets without a private key or peer; protect and bind every socket
   to the prepared `Network`; and only then apply the mutable `RBMH0001` secret
   configuration and permit peer start. Applying `listen_port` after socket
   routing is forbidden because wireguard-go would close and reopen the sockets.
   Any missing socket, protect/bind failure, native configuration error, health
   failure, route-generation loss, revoke, or stop must close the engine and TUN
   before publishing failure. Java, JNI, C, and Go mutable secret buffers must
   be wiped, and production logging must not materialize configuration, endpoint,
   profile, or exception detail.
   `DevourNativePacketEngine` implements the dormant Java portion of this order
   behind injected `NativeBridge` and `SocketRouter` boundaries. The tracked
   fork adds a binary device API directly inside wireguard-go, a strict Go
   `RBMH0001` parser, an Android C-ABI implementation, a wiping JNI boundary,
   and `DevourWireGuardNativeBridge`. The Go API brings up an empty device,
   exposes both sockets, and cannot install/start the peer until the coordinator
   has routed both. Java owns and wipes the original payload; JNI copies it into
   a bounded mutable allocation and wipes before `free`; Go wipes both its
   copied payload and decoded temporary configuration. No UAPI, `IpcSet`,
   key-bearing string, Android logger, or second VPN service exists in the fork.
   Production availability remains hard false because the library has not been
   cross-compiled, linked, packaged, or exercised for either accepted Android
   ABI, and the service-to-engine start path is still deliberately gated.
8. The Apple `RBWA0001` source boundary uses one main-app
   `NETunnelProviderManager` controller and one `NEPacketTunnelProvider`. The
   main app writes one owned binary `RBMH0001` value to a random 32-character
   shared data-protection Keychain account; start options contain only that
   non-secret activation ID. The extension copies and deletes the exact item
   before parsing, constructs only non-secret `NEPacketTunnelNetworkSettings`,
   passes the original mutable handoff to a narrow C ABI, and wipes it. The
   isolated candidate stage removes upstream `api-apple.go`, does not compile
   WireGuardKit's `PacketTunnelSettingsGenerator`, and overlays a direct binary
   device API plus `rbwgAppleTurnOn`, `rbwgAppleTurnOff`, and
   `rbwgAppleBumpSockets`. The Go boundary wipes the caller buffer immediately,
   wipes its copy and decoded configuration on exit, sets the listen port on an
   empty device, applies the binary peer configuration, and only then releases
   the deferred TUN-up event. Legacy `wgTurnOn`, text configuration, getter, and
   logger exports are forbidden. The candidate-only Xcode graph requires exact
   wireguard-apple/wireguard-go source identities, Go archive manifest,
   `secretBridge=BINARY_RBMH0001`, architectures, shared Keychain entitlement,
   packet-tunnel entitlement, and embeds the extension only when all inputs are
   present. `DEVOUR_APPLE_WIREGUARD_NO_TEXT_SECRET_BRIDGE` is therefore true at
   repository-source level; native-archive acceptance, signed-extension
   acceptance, and overall integration remain false until Xcode, signing, and
   simulator/device evidence exist.

## Consequences

- Android and iOS now share a strict, testable secret-bearing data-plane input
  instead of inventing two platform-specific plaintext formats.
- The official engine decision and exact fork base are explicit. The minimal
  source overlay removes the conflicting service ownership, textual UAPI,
  activation order, and logging behavior without presenting an unbuilt native
  library as integrated.
- ADR 0017 closes the portable encrypted stage/recovery slice without enabling
  a connection, and ADR 0018 closes selected activation/underlay preparation.
  Android now has the repository-side one-service TUN/protect-bind/engine path
  and candidate builder; Apple now has the repository-side Network Extension,
  Keychain/controller lifecycle, binary Swift/Go engine bridge, and candidate
  build graph. The next Android slice is target ABI/device acceptance. The next
  Apple slice is native archive/Xcode compilation followed by signing and
  simulator/device acceptance. Neither native engine can be accepted on the
  Windows host.
- Production remains `NO-GO`: no accepted Android/iOS native engine is linked
  into an enabled product composition, no mobile packet exchange or leak test
  has run, and signing, entitlements, provisioning, notices, and store review
  remain external gates.

## Repository verification

- `mobile-wireguard-handoff` covers exact round trips with and without a
  preshared key; fixed magic/header/maximum size; default-route and MTU policy;
  unresolved endpoint rejection; duplicate rejection; and malformed magic,
  size, version, flag, reserved, count, family, padding, PSK, truncation, and
  trailing-data cases.
- `production-runtime-contract` pins the audited upstream coordinate, AAR,
  commit/tree, five source hashes, Go toolchain, and wireguard-go revision. It
  requires the six completed source gates to remain true, the native-ABI and
  overall integration gates to remain false, locks the Go/device/JNI/Java
  surfaces and secret-wipe rules into the build, and continues to require the
  hard-false Android packet-engine gate plus empty VPN factory.
- `scripts/verify-android-wireguard-upstream.ps1` performs a read-only check of
  a supplied checkout: exact tag/commit/tree, critical file sizes/hashes, and
  the audited `IpcSet` -> `device.Up` -> native return -> Java `protect` order.
- `scripts/verify-android-wireguard-device-overlay.ps1` stages the exact
  wireguard-go commit without modifying it and passes two top-level focused
  tests plus 11 malformed-configuration cases for apply-only-after-empty-Up,
  apply-once, listen-port immutability, peer/endpoint/route installation, and
  strict binary validation.
- `scripts/verify-android-wireguard-rbmh.ps1` stages the same exact commit and
  passes one valid/wipe test plus 15 malformed-input cases for the Go handoff
  parser. Both scripts pin Go caches and require gofmt-clean tracked sources.
- `scripts/verify-android-native-engine-java.ps1` compiles the tracked Java
  coordinator, real JNI bridge declaration, parser, prepared-session join, TUN
  builder, `VpnService`, host stubs, and executable tests with Java 11 warning-
  as-error settings. It also generates the JNI header and checks all six C
  symbols. Its 17/17 cases cover 7/7 engine order/cleanup, 4/4 data-plane TUN/
  protect-bind behavior, and 6/6 service lifecycle/fail-closed behavior. MSVC
  `/TC /std:c11 /W4 /WX /Zs` accepts the tracked JNI C source against the JDK
  headers. These are source/host proofs, not an Android ABI, real socket route,
  TUN, packet, or device result.
- `scripts/verify-apple-wireguard-upstream.ps1` checks the exact Apple tag,
  commit, tree, six critical source hashes, package/Go surfaces, network-
  settings-before-backend order, and the current upstream
  `uapiConfiguration()` text-secret path. Its success verdict is explicitly
  `TEXT-UAPI-REQUIRES-REPLACEMENT` plus `FAIL-CLOSED-RBWA0001`.
- `scripts/verify-apple-wireguard-binary-bridge.ps1` stages exact wireguard-go
  commit `1e2c3e5a3c1463cb8c7ec92d74aa739587b6642f`, requires gofmt-clean overlays,
  passes the binary-device tests plus 11 validation subcases, 2 deferred-TUN-
  event tests, and the valid/wipe parser test plus 15 malformed-input cases. Its
  static API audit requires only the three `rbwgApple*` exports and forbids
  `C.GoString`, `IpcSet`, and all legacy text configuration/logger exports.
- `cmake/AppleWireGuardExtension.cmake` validates the exact source checkout and
  candidate-only Go archive manifest before declaring the repository Swift
  binary engine and packet-tunnel app-extension target. The static production
  contract locks the Keychain consume-before-parse rule, provider/controller
  lifecycle, deferred TUN activation, narrow binary ABI, legacy-export absence,
  entitlements, and Xcode embedding. It requires the repository no-text gate to
  remain true and the native-archive, signed-extension, and overall integration
  gates to remain false. No Objective-C++/Swift/Go archive or signed extension
  was built on the Windows verification host.

## Authoritative references

- WireGuard embedding recommendations:
  https://www.wireguard.com/embedding/
- Official Android tunnel library source and embedding README:
  https://git.zx2c4.com/wireguard-android/tree/README.md
- Android `GoBackend` service/TUN/native lifecycle:
  https://git.zx2c4.com/wireguard-android/tree/tunnel/src/main/java/com/wireguard/android/backend/GoBackend.java
- Exact Android source tags:
  https://git.zx2c4.com/wireguard-android/refs/
- Android JNI bridge and Go activation order:
  https://git.zx2c4.com/wireguard-android/tree/tunnel/tools/libwg-go/jni.c
  and https://git.zx2c4.com/wireguard-android/tree/tunnel/tools/libwg-go/api-android.go
- Android wireguard-go build/toolchain pin:
  https://git.zx2c4.com/wireguard-android/tree/tunnel/tools/libwg-go/Makefile
- Maven Central Android tunnel artifact:
  https://central.sonatype.com/artifact/com.wireguard.android/tunnel/1.0.20260102
- Official WireGuardKit package and integration constraints:
  https://git.zx2c4.com/wireguard-apple/tree/Package.swift
  and https://git.zx2c4.com/wireguard-apple/tree/README.md
- Apple packet tunnel provider API:
  https://developer.apple.com/documentation/networkextension/nepackettunnelprovider
