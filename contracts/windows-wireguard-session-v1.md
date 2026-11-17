# Windows WireGuard staged-profile session v1

Status: the in-process session core, durable session-operation journal,
connect/disconnect/status/health IPC, GUI failover bridge and explicit service
composition, signed-grace propagation and independent privileged connect
watchdog, plus underlay-scoped privileged network/power invalidation, are
implemented and accepted with real encrypted journals plus fake adapter/native
boundaries. The default service gate stays disabled and live-network
acceptance remains pending.

## Purpose and transaction separation

Profile staging and VPN connection are different user operations:

- `stage-profile` durably stores and validates a new encrypted candidate set;
- `connect` chooses one candidate from that already applied profile and starts
  a network session;
- `disconnect` cleans the active or partially cleaned network session;
- `health` obtains read-only native and tunnel-probe evidence for the exact
  active selection;
- startup recovery reconciles a pending network generation before the service
  accepts any session mutation.

Staging must not implicitly connect. A profile may be refreshed while the
application is disconnected, and a staged profile contains multiple failover
candidates. Therefore the stage journal and network journal are separate
durable records with an exact reference between them; they are not one
prepared-to-applied mutation.

## Selection binding

A session selection contains exactly:

```text
profile_id + device_id + manifest_version + candidate_id
```

Before adapter activation, the session:

1. requires successful startup network recovery;
2. loads the durable stage journal;
3. requires phase `applied` or `acknowledged` with result `none`;
4. compares profile, device and manifest version exactly;
5. resolves the exact candidate ID from that record;
6. accepts only an adapter-supported protocol;
7. reconstructs the credential-envelope AAD from the durable request;
8. authenticates and decrypts only the selected candidate;
9. when the explicit Windows service supplies an underlay provider, requires
   one available structurally valid network-scope ID computed with the fixed
   owned-adapter GUID excluded;
10. validates the authenticated 5–120-second connect grace;
11. passes the selected metadata and move-only plaintext to the adapter.

The caller cannot substitute metadata or plaintext. Missing, prepared, failed,
corrupt, mismatched, unsupported or unauthentic state fails before adapter
activation.

## Lifecycle and retry rules

- `recover()` must complete before `connect()` or `disconnect()`.
- Recovery delegates to the adapter-specific durable network reconciliation
  and fails closed on any cleanup error.
- The exact active selection is idempotent only while the adapter reports the
  same active candidate.
- A different selection cannot replace an active adapter. The caller must
  disconnect first.
- Failed activation does not create an active selection.
- Failed disconnect preserves the active selection so cleanup can be retried.
- Successful disconnect clears the active selection.
- After process restart, recovery cleans an ambiguous network generation. It
  does not silently reconnect or claim an online session.
- Every mutation requires an exact `connect-session:<uuid_v4>` or
  `disconnect-session:<uuid_v4>` key. Intent is durable before adapter
  mutation, outcome is durable before response and acknowledgement is durable
  before the server emits its final receipt.
- A lost connect response recovers as disconnected/recovery-failure; a lost
  disconnect response recovers as successful disconnection.
- `status()` returns disconnected without a selection, or the exact selection
  for connected/cleanup-required. Unreadable/prepared journal state returns a
  typed journal failure.
- `health()` requires the exact in-memory active selection and matching active
  adapter candidate. It never reconstructs an online claim from durable
  `connected` state after restart.
- After adapter activation, the session obtains the active adapter's exact
  nonzero interface LUID and arms the probe with the same selection, the
  signed expected exit region and the candidate's signed probe policy.
- A missing LUID or failed probe arm triggers adapter cleanup and persists
  `health_unavailable + disconnected`; a newly activated adapter is never
  retained without its exact health binding.
- After `none + connected` is durable, the session arms an independent
  `steady_clock` watchdog with the authenticated stage
  `connect_grace_seconds`. An exact active-session replay does not re-arm it.
- Complete non-hard native plus probe health retires the watchdog without
  stopping ordinary health. Hard failure triggers immediate cleanup. Soft
  incomplete health continues before grace and triggers
  `connect_deadline_exceeded` cleanup at the exact monotonic deadline.
- Watchdog cleanup atomically replaces the connect journal outcome even after
  acknowledgement. Cleanup failure is `cleanup_failure + cleanup-required`;
  terminal journal failure makes recovery mandatory.
- A valid disconnect or recovery invalidates the watchdog generation and waits
  for an in-flight callback. An invalid disconnect key leaves protection
  armed.
- Native adapter evidence carries engine, fresh-handshake and RX/TX state.
- DNS/egress evidence comes only from the composed tunnel probe; route state,
  handshake and RX cannot synthesize either value.
- Disconnect and recovery stop/reset probe state before adapter/network
  cleanup. Re-arm increments a generation, so late work from an old selection
  cannot become current evidence.

The journal format and transition table are normative in
`contracts/windows-wireguard-session-journal-v1.md`.

## Privileged environment invalidation

The explicit WireGuard service composition creates the same all-or-nothing
typed IP Helper interface/address/route, NLM connectivity and power
suspend/resume monitor used by the local controller boundary. It also creates a
separate NLM scope provider with the configured WireGuard adapter GUID
canonicalized from native Windows byte order and excluded.

The service refuses to advertise WireGuard/session/health capabilities when
the monitor cannot register. A new session additionally fails with
`health_unavailable` before journal or adapter mutation when the underlay scope
is unavailable, failed, malformed or throws.

The active session retains only the 64-character scope digest sampled before
adapter mutation:

- an IP Helper/NLM event recomputes the excluded-adapter scope;
- exact equality is treated as an owned-adapter or otherwise irrelevant event
  only when the adapter also re-observes its exact committed network plan,
  remains engine-healthy and reports no hard failure; only then does it leave
  the probe/connect watchdog running;
- a changed, unavailable, failed or malformed scope invalidates the session;
- suspend or resume invalidates the session even when the recomputed scope
  would be equal;
- a coalesced burst performs at most one cleanup;
- there is no automatic reconnect or candidate replacement in the privileged
  service.

Invalidation synchronously retires the watchdog generation, waits for an
in-flight callback, stops the exact probe and disconnects the adapter/network
transaction. Clean teardown atomically changes the existing connect outcome to
`health_unavailable + disconnected` while preserving its phase and exact
selection. Failed cleanup becomes `cleanup_failure + cleanup-required`.
Terminal journal failure makes recovery mandatory. The service exits fail
closed on cleanup/journal failure so SCM recovery cannot continue serving an
ambiguous session.

This is not endpoint re-resolution. A later explicit client connect may use a
new underlay scope, but the currently authenticated WireGuard configuration
still contains a literal endpoint and must be reprovisioned or extended by a
separate authenticated endpoint-resolution contract.

## Service composition gate

The default service advertises no protocol capabilities and does not construct
WireGuardNT, IP Helper/DNS or WFP objects. Before reporting `SERVICE_RUNNING`,
it nevertheless opens the network journal:

- absence is the only accepted state for the disabled composition;
- a valid pending generation, corruption or storage failure stops startup;
- the service never ignores or deletes durable cleanup evidence.

An explicit `EnableWireGuard=1` HKLM configuration additionally requires an
absolute pinned DLL path/hash, fixed adapter name/tunnel type, nonzero 16-byte
adapter GUID and two canonical probe host/path/fault-domain records:

```text
ProbePrimaryHost
ProbePrimaryPath
ProbePrimaryFaultDomain
ProbeSecondaryHost
ProbeSecondaryPath
ProbeSecondaryFaultDomain
```

Hosts and fault domains must differ; host values cannot be IP literals and
paths cannot contain query or fragment text. Only that branch constructs the
system WFP, IP Helper/DNS, network journal/policy, pinned WireGuardNT, session
journal/core, excluded-adapter NLM scope provider, typed IP Helper/NLM/power
monitor, background tunnel-health probe and independent connect watchdog. It
calls `session.recover()` and requires healthy event registration before
named-pipe serving, then advertises `wg_adaptive` plus session and health
commands. Missing, invalid or failed configuration stops the service.

No installer currently creates/protects these values, and the enabled branch
has not been invoked against the live OS.

## Verification boundary

The local suite proves:

- recovery is mandatory before mutation;
- exact applied-profile binding and idempotent same-selection retry;
- profile/device/version/candidate mismatch rejection;
- missing and prepared-stage rejection;
- envelope authentication and protocol revalidation;
- typed adapter activation/cleanup failures and retry;
- failed startup recovery blocks both connect and disconnect;
- durable status, lost connect/disconnect response recovery and failed outcome
  checkpoint cleanup;
- failed probe arm cleanup plus exact selection/LUID/expected-region/policy
  binding and disconnect stop;
- exact signed-grace delivery, no deadline extension on idempotent replay,
  complete-health retirement, hard-failure bypass, exact soft deadline,
  watchdog-arm cleanup, cleanup-required persistence, terminal journal failure
  recovery, invalid-disconnect protection, and synchronous cancel;
- the concrete monotonic scheduler evaluates before deadline, wakes at the
  deadline and does not return from `stop()` while its callback is in flight;
- empty event batches are inert; network-change, suspend and resume invalidate
  both applied and acknowledged connections; coalesced bursts clean once;
  exact unchanged underlay ignores owned-adapter events; unavailable or
  malformed initial scope blocks adapter activation; cleanup and terminal
  journal failures remain durable/recoverable;
- native Windows GUID memory order is converted to the canonical NLM byte order
  before the owned adapter is excluded;
- two independent endpoint aggregation, strict endpoint/configuration bounds,
  initial-unready and soft/hard semantics, request mismatch, generation-safe
  re-arm and late-result rejection;
- strict CBOR connect/disconnect/status/health exchange, final durable
  acknowledgement receipt and a real cross-process named-pipe session flow;
- GUI failover bridge exact selection/health binding, operation-ID reuse after
  ambiguity, `Connecting -> Online` gating and fail-closed protection state.

It uses the real Windows stage/session journals and credential-envelope crypto,
but fake WireGuard/OS-probe boundaries for mutation and egress. The system
implementation compiles and uses interface-scoped `DnsQueryEx`, direct
WinHTTP/Schannel, connection/source inspection and `GetBestRoute2`, but the
explicit production composition was not enabled or executed. Controlled
endpoints were not contacted and no live network state was read or changed.
These tests do not prove LocalSystem callback delivery/timing, behavior across
real suspend/resume, endpoint re-resolution, packet flow or absence of
IPv4/IPv6/DNS leaks.
