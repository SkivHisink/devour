# ADR 0010: Agent-native health and the Online gate

Status: accepted for local/native evidence scope on 2026-07-28

DNS/HTTPS continuation is superseded by
`docs/ADR/0011-tunnel-bound-dns-https-health-probe.md`; the native
WireGuardNT and `Online`-gate decisions below remain in force.
Initial `Connecting` grace is completed by
`docs/ADR/0012-signed-connecting-grace.md`.

## Context

The failover state machine already required engine, native authentication, RX,
DNS and egress evidence, but the runtime exposed only durable session status.
Successful adapter activation therefore moved a candidate directly to
`Online`, even though `Connected` proved neither WireGuard handshake nor
packet flow. The privileged agent also had no read-only IPC command for
health, so a GUI process could not bind evidence to the exact active
profile/candidate.

WireGuardNT exposes `WireGuardGetConfiguration`, including peer TX/RX counters
and the last handshake timestamp. Its returned configuration buffer also
contains private key material and must not cross the IPC boundary or survive
the observation.

DNS resolution and HTTPS egress are different signals. Route/DNS policy
observation, native authentication or nonzero RX cannot safely stand in for
them.

## Decision

1. Local-agent protocol v3 adds an explicit health capability and read-only
   command. Health carries a fixed exact
   profile/device/manifest/candidate selection and bounded boolean/counter
   evidence.
2. WireGuardNT is loaded only when all required v3 functions, including
   `WireGuardGetConfiguration`, resolve. Configuration reads use the official
   `ERROR_MORE_DATA` retry contract, a 1 MiB bound and four attempts.
3. The x64 ABI parser requires exactly one peer, checked allowed-IP sizing and
   no trailing bytes. The sensitive read buffer is OpenSSL-cleansed on every
   exit.
4. Engine health requires both native adapter state `UP` and repeated
   observation of the already committed public network plan. Loss of either is
   a hard failure.
5. Native authentication requires a nonzero handshake timestamp not in the
   future and no older than 180 seconds. RX evidence is exactly a nonzero
   current-adapter receive counter. Missing statistics is unhealthy but not an
   immediate hard engine failure.
6. DNS and HTTPS-egress remain false until independent tunnel-bound probes are
   implemented. The agent does not derive them from route state, handshake or
   traffic counters.
7. Adapter activation now leaves failover in `Connecting`. Only a complete
   online health sample enters `Online`. Ongoing health is polled by the Qt
   application controller; failover of a candidate also returns to
   `Connecting` until the replacement is observed.
8. The GUI bridge treats transport failure, malformed result, inactive state
   or any selection mismatch as a hard fail-closed sample.

## Consequences

- A configured native session cannot be displayed as `Online` merely because
  interface and route setup returned success.
- In protocol-v3 scope the service kept DNS and egress unhealthy. Protocol v4
  composed the independent probe from ADR 0011. Protocol v5 retains that
  evidence and adds the authenticated privileged startup deadline from
  ADR 0012; live endpoint/network acceptance still keeps the production gate
  closed.
- Protocol v3 is wire-incompatible with v2. Because protocol version is part
  of the credential-envelope context, v2 staged material must be reissued and
  restaged; it is not migrated by relabelling.
- Native unit, fake-OS and named-pipe tests prove parsing, binding and
  fail-closed orchestration only. They do not prove live LocalSystem behavior,
  packet flow, DNS/egress correctness or leak freedom.

## Remaining gates

- provision and operate two controlled HTTPS probe endpoints in independent
  fault domains;
- live probe routing/interface binding plus IPv4/IPv6/DNS leak tests;
- network-change, endpoint re-resolution, BFE restart and sleep/resume;
- persisted network-scoped cooldown, switch budget and last-good candidate;
- live LocalSystem/WireGuardNT acceptance on the supported Windows matrix.
