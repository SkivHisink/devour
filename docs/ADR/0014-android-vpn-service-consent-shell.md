# ADR 0014: Fail-closed Android VPN consent and foreground-service shell

- Status: Accepted for repository substrate; packet data plane and native
  acceptance gated
- Date: 2026-08-10

## Context

Android requires a VPN application to obtain system-mediated user consent,
declare a service protected by `BIND_VPN_SERVICE`, promote a running VPN service
to the foreground, own and close the TUN file descriptor, and exchange every
packet between that descriptor and an encrypted tunnel. The application
previously packaged Android Keystore persistence but had no VPN service,
consent callback, or native-facing service status contract.

Creating a `VpnService` entry is not sufficient for production readiness. At
the time of this decision the repository did not contain an Android packet
engine, a local-agent client that stages and decrypts signed profile candidates,
or the lease/network-scope/change-monitor/session-time primitives required by
`ApplicationController`. ADR 0015 subsequently adds those failover primitives;
ADR 0016 adds a portable decrypted-profile handoff and audited engine pins.
Neither adds the missing mobile agent/engine or changes the data-plane verdict.
Establishing a catch-all TUN before those pieces exist would black-hole traffic
while allowing higher layers to infer a connection.

## Decision

1. Keep the Qt 6.11 Android manifest template structure, but use
   `DevourActivity` as the Qt Activity so the application can receive exactly
   one private VPN-consent request code. Every query/start request calls
   `VpnService.prepare()` again; a previous grant is never treated as durable.
   A pending Activity request expires after two minutes in process-local
   monotonic time instead of remaining pending forever.
2. Declare `DevourVpnService` with `BIND_VPN_SERVICE`, the
   `android.net.VpnService` intent action, foreground-service permissions, and
   the Android 14+ `systemExempted` type. The service is exported only through
   the system permission. It is non-sticky and `SUPPORTS_ALWAYS_ON=false` until
   process-death/boot recovery and a real engine pass device acceptance.
3. The service creates a low-importance localized notification with explicit
   open/disconnect actions. Any owned `ParcelFileDescriptor` is closed on stop,
   failure, revoke, and unexpected service destruction before a terminal state
   is published. Exception text, identities, network parameters, and status are
   never logged.
4. C++ and Java exchange only an exact 20-byte `RBVS0001` response: stable
   operation status, observed state, four invariant flags, one reserved zero
   byte, and a little-endian process-local generation. Unknown values, flags,
   reserved data, truncation, trailing data, or impossible flag/state
   combinations fail closed.
5. `Active` is valid only when consent is prepared and foreground-service, TUN
   ownership, and packet-engine-running flags are all true. Operation failure
   is independent of observed state, so a failed Stop delivery cannot erase an
   actually active invariant.
6. `DevourNativePacketEngine.isAvailable()` remains hard-coded false. ADR 0016's
   bounded `RBMH0001` configuration handoff and ADR 0017's ciphertext-only
   stage/recovery client do not change that capability.
   Start is rejected before `startForegroundService()` and before any TUN
   establishment.
   The service contains cleanup and notification ownership but deliberately no
   `Builder.establish()` call. The Android VPN factory remains empty, and the UI
   therefore continues to report runtime unavailable. ADR 0015 composes the
   independent failover-persistence factory, but it cannot activate without a
   real profile and VPN factory.
7. Disable application backup and cleartext traffic in the Android manifest.
   Declare notification permission for API 33+, while keeping its runtime UX
   and denial matrix as an explicit device-acceptance gate.

## Consequences

- The repository now has a concrete consent callback, foreground-service
  declaration, notification lifecycle, descriptor cleanup owner, JNI facade,
  and versioned fail-closed status protocol that a future packet engine can
  extend without changing the UI/core trust boundary.
- The service cannot currently carry traffic and cannot be selected by
  `ApplicationController`. This remains true after ADR 0015 adds the independent
  failover-persistence runtime, and must stay visible in README and the
  cross-platform readiness ledger.
- Always-on/lockdown, underlying protected sockets, TUN addresses/routes/DNS/
  MTU, native encryption and packet exchange, metered/doze, restart, IPv4/IPv6,
  DNS/leak, captive-portal, and physical-device matrices remain open.
- `systemExempted` eligibility, notification behavior, consent revocation, and
  background-start restrictions require API 28/34/36 emulator and physical-
  device execution; Windows compilation/static checks cannot prove them.

## Repository verification

- `android-vpn-service-protocol` covers exact round trips, generation, observed
  active state during an operation failure, complete active invariants, invalid
  state/flag combinations, unknown values, reserved data, and malformed sizes.
- `android-vpn-service-bridge-host-contract` proves query, consent, start, and
  stop all return `ServiceUnavailable/Unavailable` without JNI on a non-Android
  host.
- `production-runtime-contract` locks the manifest permission/service/activity
  declarations, consent timeout/callback, notification/foreground cleanup,
  packet-engine false gate, absence of TUN establishment, RBVS0001 boundary,
  Android target linkage, and the empty production VPN factory. ADR 0015 owns
  the separate failover-persistence composition and its verification.
