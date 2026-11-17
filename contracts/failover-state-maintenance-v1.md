# Failover state maintenance v1

Status: local Windows storage contract and explicit recovery seam. It does not
claim that a production recovery authority, operator workflow, audit service,
or user-visible reset has been implemented.

## Purpose

Network-scoped cooldown, switch-budget, and last-good records are intentionally
not deleted during ordinary startup, profile refresh, network change, user
disconnect, parse failure, or age-based scanning. A separately authorized
lifecycle may nevertheless need to reset one exact record or prune a bounded
set of obsolete profile/version/network bindings.

Maintenance must not enumerate opaque filenames and guess which records are
safe to delete. The caller supplies every exact binding and revision.

## Authority boundary

An authorized request carries a canonical lifecycle operation UUID. The local
store validates only its shape. The UUID is an authorization and audit seam,
not proof that the caller is authorized.

Before invoking maintenance, a production caller must:

1. authenticate and authorize the lifecycle/recovery operation;
2. prevent replay and durably audit the operation UUID;
3. acquire the process-lifetime controller lease for the same configured root;
4. stop or exclude any persistent failover controller using a target record;
5. obtain every exact target context and last observed revision from trusted
   lifecycle state.

This v1 store does not perform those external steps and is not wired to QML or
ordinary desktop startup.

## Exact target

Each target contains:

- canonical `profile_id`;
- canonical `device_id`;
- positive `manifest_version`;
- 64-character lowercase network-scope SHA-256;
- positive `expected_revision`.

The full context is hashed through the existing opaque filename derivation and
is also required as DPAPI optional entropy. Targets cannot provide a path.

An exact reset is the one-target form of bounded prune.

## Bounded prune

A request contains between 1 and 64 unique exact targets plus one lifecycle
operation UUID. Empty, over-limit, duplicate, malformed, or zero-revision
requests return `invalid_request` before storage mutation.

The store takes the same cross-process lock used by load/save and performs a
complete preflight:

1. derive every internal path;
2. load each existing protected record;
3. decrypt it with the supplied exact context;
4. verify its embedded context and structural bounds;
5. compare its committed revision with `expected_revision`.

A corrupt, unreadable, oversized, context-mismatched, or undecryptable record
returns `failure` and preserves every target. Any revision mismatch returns
`revision_conflict` and preserves every target. A missing record is an
idempotent `not_found` target.

Only after the whole preflight succeeds may matching records be removed.

## Deletion boundary

Deletion opens the internally derived path with `DELETE`,
`FILE_READ_ATTRIBUTES`, no sharing, and `FILE_FLAG_OPEN_REPARSE_POINT`. The
same handle must identify a regular disk file that is neither a directory nor
a reparse point. `SetFileInformationByHandle(FileDispositionInfo)` marks that
exact handle for deletion.

The store does not:

- call `DeleteFileW` on a caller-provided path;
- follow a reparse point for maintenance;
- remove corrupt or unverified records;
- delete by filename suffix, creation time, modification time, or directory
  count;
- clear the shared lock or controller-lease record.

## Result and crash semantics

Fixed result statuses are:

- `completed`;
- `revision_conflict`;
- `invalid_request`;
- `failure`.

`completed` reports bounded `reset_count` and `not_found_count`. Repeating the
same successful request returns the removed targets as `not_found`.

Multi-record filesystem deletion is not a transaction. If deletion fails after
one or more exact handles were removed, the result is `failure` with the number
already reset. The authorized caller must retry the same request; already
removed targets are then idempotent `not_found`. No automatic startup retry or
silent cleanup is allowed.

The shared lock serializes cooperating save/load/prune instances. If save wins,
a stale prune observes `revision_conflict`. If prune wins, a stale save using
the removed revision observes CAS conflict against revision zero. A new
expected-revision-zero writer could intentionally create a new record, which is
why controller-lease ownership and external lifecycle exclusion are mandatory.

## Acceptance boundary

Local Windows tests cover:

- exact reset and idempotent retry;
- bounded two-target prune with an unrelated retained scope;
- malformed, zero-revision, duplicate, and over-limit rejection;
- batch-wide preservation on revision conflict;
- batch-wide preservation on corrupt DPAPI preflight;
- concurrent save/prune serialization with exactly one winner;
- opaque context-derived paths and existing DPAPI/CAS behavior.

Production readiness still requires an authenticated recovery authority,
replay-resistant audit, controller-lease ownership enforcement at the caller,
operator/UI flow, installer-parent ACL acceptance, actual crash/power-loss
fault injection during multi-file deletion, and retention-policy approval.
