# Network-scoped failover state v1

Status: superseded by `failover-state-v2.md`; retained as the historical
record-format and wall-clock contract. Version 1 records are not automatically
migrated because doing so would require trusting their wall-clock timestamp.

## Purpose

The record prevents process restart, duplicate network notifications or a
second stale client process from silently resetting:

- per-candidate cooldown;
- the bounded automatic-switch window;
- the last healthy candidate for the same network.

It is an availability and anti-flap record. It contains no VPN credential,
endpoint address, raw network identity or tunnel configuration.

## Binding

Every record is bound to the exact tuple:

1. canonical `profile_id`;
2. canonical `device_id`;
3. non-zero `manifest_version`;
4. `network_scope_id`.

`network_scope_id` is exactly 64 lowercase hexadecimal characters: the SHA-256
of a versioned, platform-owned network identity. A provider must never pass a
raw SSID, BSSID, gateway address, DNS suffix, interface name or other
user-identifying network material to the store.

A different profile, device, manifest version or network scope is a different
record. Returning to a previously seen network restores only that network's
record. A duplicate notification carrying the same scope ID is idempotent and
must not reset safety state.

The platform fingerprint algorithm and its privacy/stability acceptance are a
separate production gate. Until that provider exists, production composition
must not invent a constant scope or enable this store.

## Logical record

The v1 plaintext protected by the platform store contains:

- format magic/version;
- monotonically increasing CAS revision;
- the complete binding tuple;
- `written_at_unix_seconds`;
- zero to 16 unique `(candidate_id, cooldown_remaining_seconds)` entries;
- zero to 64 automatic-switch ages in seconds;
- optional `last_good_candidate_id`.

Durations are bounded to 24 hours structurally and are validated again against
the signed manifest policy by `FailoverController`. Candidate references must
exist in the currently accepted manifest. Unknown, duplicate, malformed or
out-of-policy data fails closed.

The implementation serializes a deterministic length-prefixed binary record.
Windows protects it with current-user DPAPI, context-bound optional entropy,
an opaque SHA-256 filename, atomic replacement and a cross-process file lock.
The record intentionally contains no secret, but DPAPI provides
confidentiality and integrity for the network/profile metadata.

## Compare-and-save

Load returns either:

- `NotFound` with revision zero and no state;
- `Loaded` with a non-zero revision and one state;
- `Failure`.

Save atomically compares the caller's expected revision with the current
record. Only an exact match can publish `revision + 1`. A stale writer receives
`Conflict`; corrupt/unreadable storage receives `Failure`. Neither case may
overwrite the existing file or continue automatic failover.

The controller must persist a failed candidate's cooldown and a consumed
automatic-switch unit before connecting the replacement candidate. A healthy
candidate becomes `last_good` before the controller publishes `Online`.
Any required load/save/conflict failure transitions to `OfflineProtected`,
disconnects an active candidate and retains the kill switch.

User disconnect disables the active kill switch according to explicit user
intent, but does not erase cooldown, switch-budget or last-good history.
Authorized state reset is intentionally absent from ordinary record/controller
v1 behavior. The separate `failover-state-maintenance-v1.md` contract defines
an explicit exact-revision reset and bounded prune seam; it is never invoked
implicitly by startup, disconnect, network change, or record age.

## Time semantics

Live failover deadlines use `steady_clock` only. A persisted record stores
remaining cooldown durations and switch-event ages relative to
`written_at_unix_seconds`.

On process restart:

1. read wall-clock seconds once;
2. reject wall time earlier than `written_at_unix_seconds`;
3. add elapsed wall time to switch ages;
4. subtract elapsed wall time from cooldown remaining time;
5. discard only entries expired under the current signed policy;
6. reconstruct new process-local monotonic deadlines.

Sub-second truncation is conservative: cooldown can last slightly longer and a
switch can remain in budget slightly longer. A backward wall-clock step while
the process is running also fails closed before the next save.

Wall-clock manipulation, reboot/suspend timing and platform clock
trustworthiness are not proven by deterministic v1 tests. Production
acceptance still requires a platform boot/session anchor or an equivalent
trusted-time policy, plus controlled rollback/forward-jump tests.

## Selection

For the same exact network scope, a valid non-cooling `last_good_candidate` is
tried before ordinary priority ordering. A missing candidate in a newer
manifest cannot be restored because `manifest_version` changes the record key.
Current server health/decommissioning policy remains authoritative through the
accepted manifest candidate set.

## Explicit non-goals

This contract does not provide:

- the platform network fingerprint provider inside the state record;
- OS network-change, endpoint re-resolution or sleep/resume callbacks inside
  the state record;
- a single-active-controller lease inside this state record contract;
- persistence of an active tunnel or in-progress connecting grace;
- synchronization with the privileged agent's network/session journals;
- protection against an administrator changing the system clock;
- multi-device or cloud synchronization;
- telemetry upload or a user-visible reset flow.

The Windows configured runtime now supplies the controller-ownership gate
through
the separate `failover-controller-lease-v1.md` process-lifetime contract. It is
deliberately not serialized into, inferred from, or recovered from this DPAPI
record. The separate `windows-network-scope-v1.md` runtime contract supplies
the NLM fingerprint and IP Helper/NLM/suspend/resume event fan-in. Live
transition delivery and endpoint re-resolution stay separate readiness gates.
The separate maintenance contract supplies local exact reset/prune storage
semantics, but production recovery authority, audit/replay protection and UI
remain separate readiness gates.
