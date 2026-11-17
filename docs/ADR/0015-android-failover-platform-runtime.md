# ADR 0015: Fail-closed Android failover platform runtime

- Status: Accepted for repository substrate; Android target and device
  acceptance gated
- Date: 2026-08-10

## Context

`ApplicationController` will not activate persistent failover unless one
runtime owns all five dependencies: an exclusive controller lease, an
underlay-network scope provider, a healthy network-change monitor, a durable
revision-CAS state store, and a session-bound monotonic time source. Android
already had the Keystore-wrapped failover store, but returning that store alone
would permit concurrent controllers, mix cooldown state across networks, or
measure elapsed time with a mutable wall clock.

The Android VPN service is also the application's default network once active.
Using the default network, SSID, BSSID, interface name, gateway, DNS server, or
IP address as the failover identity would either follow Devour's own tunnel or
persist sensitive/raw network metadata. Polling `getAllNetworks()` is deprecated
and races with connectivity changes.

## Decision

1. Add the exact 68-byte `RBRT0001` JNI response. It echoes one of eight fixed
   operations and carries a typed status, bounded event flags, opaque ownership
   token, callback generation, monotonic milliseconds, and SHA-256 digest.
   Every integer is little-endian. Unknown operations/statuses, reserved flags,
   wrong-operation responses, truncation, trailing bytes, zero ownership
   tokens, missing digests, or operation-incompatible fields fail closed.
2. Hold the failover-controller lease with an exclusive Java
   `FileChannel.tryLock()` on a zero-data file under `getNoBackupFilesDir()`.
   The filename contains only a SHA-256 of the bounded ASCII namespace. A
   process registry rejects overlapping same-process owners; the OS file lock
   rejects another process; the live native object retains an unguessable token
   and releases it on destruction. Android process death releases the kernel
   lock without trusting a persisted owner record.
3. Register one `ConnectivityManager.NetworkCallback` for networks with
   `NET_CAPABILITY_INTERNET`, `NET_CAPABILITY_VALIDATED`, and
   `NET_CAPABILITY_NOT_VPN`. Recheck those capabilities and reject
   `TRANSPORT_VPN` in every callback. Keep at most 16 eligible opaque
   `Network.getNetworkHandle()` values, sort them with unsigned ordering, and
   expose only a versioned SHA-256 scope. Raw handles and link properties never
   cross JNI and are never stored or logged.
4. Share that callback registration between `AndroidNetworkScopeProvider` and
   `AndroidNetworkChangeMonitor`. A monotonic generation coalesces any number
   of membership changes into one `networkChanged` event. Token mismatch,
   generation rollback, an event flag without a newer generation, callback
   exhaustion, JNI failure, or an oversized network set makes the monitor
   unhealthy. Android suspend/resume is not inferred from connectivity events;
   those flags remain false until a separately testable platform signal exists.
5. Build the session anchor from the application package plus
   `Settings.Global.BOOT_COUNT`, hash it with a versioned domain, and pair it
   with `SystemClock.elapsedRealtime()`. Missing boot count fails closed. No
   wall-time fallback is allowed; an anchor change or monotonic rollback is
   rejected by the existing portable failover controller.
6. Compose these four adapters with
   `AndroidKeystoreFailoverStateStore` in
   `makeFailoverPersistenceRuntimeFactory()`. The Android VPN factory remains
   empty: ADR 0016 adds the portable `RBMH0001` decrypted-profile handoff and
   audited engine pins, while ADR 0017 adds ciphertext-only stage/recovery. The
   activation-time selected-candidate path, TUN owner, protected underlay
   socket, and native packet engine still do not exist.
   Consequently the new failover runtime cannot make Connect available or
   represent a working tunnel.

## Consequences

- The repository now has a complete typed Android persistence-runtime
  composition without manufacturing a VPN data plane. It can be activated only
  after the independent profile and VPN factories become real.
- A reconnect that produces a different Android network handle intentionally
  creates a different scope. This is a conservative session-network identity,
  not a claim that the application can identify a physical Wi-Fi or carrier
  network across reboots.
- Cooldown history from a previous boot cannot be trusted because the boot
  anchor changes. Existing state therefore fails closed rather than converting
  wall-clock time into an elapsed duration.
- Callback and file-lock behavior, initial callback ordering, concurrent
  Android processes, process death, boot-count availability, network handover,
  captive portal, VPN underlay visibility, doze, and OEM behavior still require
  emulator and physical-device acceptance. Windows host compilation and static
  inspection are not substitutes.

## Repository verification

- `android-platform-runtime-protocol` covers operation-bound round trips,
  success/contended/unavailable/failure shapes, event flags, session/scope
  digests, malformed sizes, wrong operations, unknown values, reserved flags,
  and impossible field combinations.
- `android-platform-runtime-host-contract` compiles every typed adapter and
  proves that lease, scope, monitor, and session time all fail closed without
  Android/JNI. It also rejects invalid namespaces and missing shared callback
  ownership.
- `production-runtime-contract` requires OS file locking, callback registration
  and unregistration, validated non-VPN capabilities, bounded opaque-handle
  hashing, boot-scoped monotonic time, JNI linkage, Android composition, and
  `ACCESS_NETWORK_STATE`. It forbids deprecated `getAllNetworks()`, raw network
  identity access, and logging.
