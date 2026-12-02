# Network-scoped failover state v2

Status: normative local persistence contract for the desktop failover
controller. This contract supersedes `failover-state-v1.md`.

## Purpose

The record prevents a process restart, duplicate network notification or a
second stale client process from silently resetting:

- per-candidate cooldown;
- the remaining cooldown for a failed entry and its fault domain;
- the bounded automatic-switch window;
- the last healthy candidate for the same network.

It is an availability and anti-flap record. It contains no VPN credential,
endpoint address, raw network identity or tunnel configuration.

Version 2 also prevents an administrator or ordinary clock synchronization
from expiring cooldown or switch-budget state by moving the Windows wall clock
forward. Wall time is not an elapsed-time input.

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

The platform fingerprint algorithm and its privacy/stability acceptance remain
a separate production gate.

## Logical record

The v2 plaintext protected by the platform store contains:

- format magic `RBFS0002`;
- monotonically increasing CAS revision;
- the complete binding tuple;
- `written_at.session_anchor_id`;
- `written_at.monotonic_milliseconds`;
- zero to 40 unique `(candidate_id, cooldown_remaining_seconds)` entries;
- zero to 64 automatic-switch ages in seconds;
- optional `last_good_candidate_id`;
- an optional trailer with up to 40
  `(entry_code, fault_domain, cooldown_remaining_seconds)` entries.

`session_anchor_id` is exactly 64 lowercase hexadecimal characters. Durations
are bounded to 24 hours structurally and are validated again against the signed
manifest policy by `FailoverController`. Candidate references must exist in the
currently accepted manifest. Unknown, duplicate, malformed or out-of-policy
data fails closed.

The trailer is omitted when there are no failed entries, preserving the bytes
of an older record in that case. Older records carry no entry-wide failure
evidence. An entry-wide cooldown applies on a match by entry code or nonempty
fault domain. Its deadline uses the longer of the signed candidate cooldown
and 30 minutes. Reconnecting by user request clears the candidate-level hints
and preserves the entry-wide deadline.

The implementation serializes a deterministic length-prefixed binary record.
Windows protects it with current-user DPAPI, v2 context-bound optional entropy,
an opaque SHA-256 filename, atomic replacement and a cross-process file lock.
The record intentionally contains no secret, but DPAPI provides
confidentiality and integrity for the network/profile/session metadata.

## Windows session-time source

The configured Windows GUI samples one exact time point:

```text
session_anchor_id =
  sha256(
    "Devour.WindowsLogonSessionAnchor.v1:" ||
    TOKEN_STATISTICS.AuthenticationId ||
    SECURITY_LOGON_SESSION_DATA.LogonTime ||
    SECURITY_LOGON_SESSION_DATA.Session
  )

monotonic_milliseconds = GetTickCount64()
```

The source:

1. opens the current process token with `TOKEN_QUERY`;
2. reads `TOKEN_STATISTICS` with `GetTokenInformation`;
3. requires `LsaGetLogonSessionData` for the same `AuthenticationId`;
4. verifies the returned logon ID and a positive logon time;
5. hashes only the fixed domain, logon-session identifiers and logon time;
6. reads `GetTickCount64` after the anchor is available.

User name, SID, domain and authentication-package strings are not hashed,
persisted, logged or exposed to QML.

Windows documents `AuthenticationId` as the LUID assigned to the represented
logon session and `LogonTime` as the time its owner logged on. It also documents
`GetTickCount64` as elapsed milliseconds since system start; the count includes
sleep and hibernation and is not affected by wall-clock adjustment.

## Restore and save

Live failover deadlines continue to use the injected process-local monotonic
clock only.

Before load or save, the controller samples the session-time source. A source
failure or malformed sample fails closed. On a valid `NotFound`, the sample
becomes the controller's first observed time point.

For a loaded record, restore requires:

1. exact equality between the current and stored `session_anchor_id`;
2. current `monotonic_milliseconds` greater than or equal to the stored value;
3. a structurally valid record and current signed-policy bounds.

Elapsed seconds are:

```text
floor(
  (current_monotonic_milliseconds -
   written_at.monotonic_milliseconds) / 1000
)
```

The controller adds elapsed seconds to switch ages, subtracts them from
cooldown remaining time, discards only entries expired under the current
policy, and reconstructs new process-local monotonic deadlines. Dividing only
after the millisecond subtraction makes sub-second truncation conservative:
cooldown or switch-budget retention may last less than one extra second but
cannot expire early because of rounding.

Every later save requires the same anchor as the last accepted sample and a
non-decreasing monotonic value. Source failure, anchor change or monotonic
rollback disconnects an active candidate, enters `OfflineProtected`, retains
the kill switch and performs no state overwrite.

There is deliberately no wall-clock fallback.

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

User disconnect disables the active kill switch according to explicit user
intent, but does not erase cooldown, switch-budget or last-good history.
Authorized cleanup remains isolated in
`failover-state-maintenance-v1.md`.

## Version-1 transition

Version 1 used `written_at_unix_seconds`. Automatic conversion would require
trusting exactly the wall-clock input that v2 removes, so it is forbidden.

The v2 store uses new record magic and new DPAPI optional-entropy domain. An
existing v1 file at the same opaque context path therefore returns `Failure`.
Load, save and maintenance preflight preserve it; ordinary startup must not
replace or delete it. Recovery requires a separately authorized, audited
exact-record reset or an independently specified migration with stronger time
evidence.

This is an intentional fail-closed format transition, not corruption recovery
and not age-based garbage collection.

## Selection

For the same exact network scope, a valid non-cooling `last_good_candidate` is
tried before ordinary priority ordering. A missing candidate in a newer
manifest cannot be restored because `manifest_version` changes the record key.
Current server health/decommissioning policy remains authoritative through the
accepted manifest candidate set.

## Explicit non-goals and production gates

This contract does not provide:

- hardware-backed or remote trusted time, TPM attestation or administrator-
  resistant process integrity;
- cross-logon or cross-boot state aging;
- automatic acceptance of a v1 record;
- the platform network fingerprint provider inside the state record;
- endpoint re-resolution or privileged service reconciliation;
- persistence of an active tunnel or in-progress connecting grace;
- synchronization with privileged agent network/session journals;
- multi-device or cloud synchronization;
- telemetry upload or a user-visible recovery flow.

A logoff, changed logon session, reboot-shaped monotonic rollback or unavailable
LSA/token source intentionally blocks automatic restoration. The deterministic
tests prove those decisions with an injected source. A real source construction
test proves stable same-logon anchors and non-decreasing samples under the
current interactive user.

Production acceptance still requires controlled interactive-user
logoff/logon, restart, reboot, sleep/hibernate, fast-startup and administrator
clock-forward/backward tests on the supported Windows matrix. It also requires
installer parent ACL, multi-user/multi-session policy, controller-lease
integration, operational recovery authority/audit and crash/power-loss
evidence. Local same-logon tests are not those gates.
