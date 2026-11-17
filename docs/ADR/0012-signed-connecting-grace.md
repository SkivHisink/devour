# ADR 0012: Signed Connecting grace

Status: accepted for local/deterministic evidence scope on 2026-07-28

## Context

Adapter activation leaves a candidate in `Connecting` until the complete
native plus DNS/HTTPS health vector is observed. The tunnel probe starts as
unready and performs bounded asynchronous DNS/TLS work. Applying the ordinary
failure threshold to each one-second GUI health poll could therefore cool down
a working candidate before its first probe result existed.

The grace value must not be supplied by QML, GUI state or a local preference.
The same signed manifest already supplies failure threshold, dwell, cooldown
and switch-budget policy. GUI-only timing is insufficient because a stalled
or terminated GUI must not leave a privileged half-connected adapter and
network guard active indefinitely.

## Decision

1. The exact signed manifest failover object requires
   `connect_grace_sec`. The client accepts only integer values from 5 through
   120 seconds. The current golden/default value is 30 seconds.
2. `ManifestTrustService` verifies the complete canonical manifest and
   signature before the typed value can reach desktop composition.
   `connectionPolicyFromManifest` copies the accepted typed policy into the
   failover runtime; prototype/UI defaults are not consulted on the configured
   path.
3. Local-agent protocol v5 copies that same accepted value into the exact
   six-field stage payload as `connect_grace_seconds`, persists it in the
   stage journal and includes its unsigned big-endian value in HPKE AAD after
   `manifest_version`. Substitution, v4 relabelling and values outside 5–120
   fail closed.
4. A candidate GUI grace deadline is `activeSince + connectGrace`, where
   `activeSince` is captured from the injected monotonic clock only after
   `agent.connect` reports success. Wall-clock changes cannot shorten or extend
   it.
5. After the privileged adapter and exact health binding are durable, the
   agent independently arms a `steady_clock` watchdog for the authenticated
   grace. Complete health retires only that watchdog. Hard failure cleans
   immediately. Soft incomplete health before the deadline continues; at or
   after the exact deadline it cleans and durably records
   `connect_deadline_exceeded`. A failed cleanup records
   `cleanup_failure + cleanup-required`.
6. A complete non-hard health sample enters `Online` immediately, including
   during grace.
7. A hard failure bypasses grace and the ordinary failure threshold. Kill
   switch, candidate cooldown and switch-budget rules remain in force.
8. A soft/incomplete GUI sample in `Connecting` before the deadline does not
   increment `consecutiveFailures` and does not consume switch budget. At the
   exact deadline and afterwards, soft samples use the signed ordinary failure
   threshold, while the privileged watchdog concurrently enforces the
   fail-closed maximum startup deadline and exposes a typed terminal outcome.
9. An exact active connect replay does not re-arm or extend the privileged
   deadline. Valid disconnect, recovery and destruction synchronously
   invalidate the watchdog generation; an invalid disconnect request cannot
   disable it. Process restart performs conservative cleanup/reconciliation
   instead of resuming a stale timer.
10. Every successfully connected candidate receives an independent grace
   window. Disconnect/reconnect or construction of a new controller followed
   by a new connect starts a new monotonic window; elapsed state is not
   inherited from a previous controller.

## Consequences

- Initial unready DNS/TLS samples no longer cause false failover before the
  bounded grace deadline.
- A missing/stalled GUI no longer owns the only startup deadline. The
  privileged network session is cleaned independently.
- Grace does not hide adapter, interface, route or other hard binding loss.
- A replacement candidate cannot inherit the failed candidate's elapsed grace
  or failure count.
- The pre-production manifest v1 exact shape advances by one required signed
  field. Earlier manifests and fixtures without `connect_grace_sec` fail closed
  and must be reissued; they are not silently assigned a local default.
- Protocol v5 is an intentional wire/AAD/stage-payload break from v4. Existing
  v4 envelopes and stage journals require disconnected reissue/restage; mixed
  rollback is not supported.
- Thirty seconds is a bounded initial value, not production tuning evidence.
  Staging telemetry and chaos tests must still prove the chosen value against
  real resolver, TLS, endpoint and network behavior.
- This decision does not persist network-scoped cooldown, switch budget or
  last-good candidate and does not add restart/sleep/network-change event
  reconciliation.

## Verification boundary

Deterministic failover tests cover soft samples immediately before and exactly
at the deadline, complete-health and hard-failure bypass, per-candidate reset,
new-controller/reconnect reset and negative-duration rejection. Manifest tests
cover signed decoding, exact independent canonical payload/signature and the
5-120 second bounds. A Qt composition test uses a non-default 73-second value
to prove exact typed propagation. Protocol/session tests additionally cover
v5 CBOR/AAD binding, a non-default 73-second privileged arm, no replay
extension, complete/hard/deadline paths, cleanup-required and journal-failure
outcomes, cancellation, restart reconciliation, exact monotonic wakeup and
synchronous stop.

These tests do not run the service under LocalSystem, wait on real DNS/TLS,
exercise a real WireGuard interface or prove that 30 seconds is suitable for
production. Those remain live acceptance gates.
