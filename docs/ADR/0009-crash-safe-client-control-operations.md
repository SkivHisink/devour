# ADR 0009: Crash-safe client control-operation recovery

Status: accepted for the Windows-local client-core boundary  
Date: 2026-07-28

## Context

The client/server contract requires every logical mutation to retain one
`Idempotency-Key` while each retry uses a fresh request ID and DPoP proof.
Enrollment completion already persisted that identity before the first request,
but session refresh, profile reconcile, and device revoke previously retained
their retry identity only in process memory.

That left an ambiguous crash boundary. The server could commit a mutation and
the client could lose the response before rotating its local refresh credential,
recording reconcile completion, or clearing revoked local state. Issuing a new
idempotency key after restart could repeat the logical mutation or attempt to
reuse an invalidated refresh credential. Treating the operation as absent could
also expose an offline profile whose server-side state had changed.

## Decision

### One durable operation

The client maintains at most one pending control operation:

- `refresh_session`;
- `reconcile_profile`;
- `revoke_device`.

The record is bound to the exact UUIDv4 idempotency key, device ID, profile ID,
refresh-family ID, signing public key, encryption-key ID, operation parameters,
and bounded retry deadline. A different operation or binding conflicts until
the record is completed or a separately authorized recovery flow resets it.

The normative record and ordering are defined by
`contracts/client-control-operation-journal-v1.md`.

### Prepared and applied phases

Before the first HTTP mutation, the client writes and reads back a `prepared`
record. It retains the exact request credential needed to replay that logical
operation: the pre-rotation refresh credential for refresh, or the current
access token and expiry for reconcile/revoke.

Every retry uses:

- the same logical idempotency key and request parameters;
- a fresh request ID;
- a fresh DPoP `jti`, `iat`, and signature.

After a validated server response, the client writes and reads back an
`applied` checkpoint before changing durable local state:

- refresh stores the returned access token/expiry and rotated refresh
  credential;
- reconcile/revoke store the server lifecycle operation UUID.

Recovery from `applied` does not repeat the server mutation. It re-applies the
rotated credential, completes the exact authorized local cleanup, or clears the
completed reconcile record.

### Secret-storage boundary

The normal device credential store still never persists an access token.
The control-operation journal may transiently retain an access token only while
one ambiguous reconcile/revoke operation is pending, or while an applied
refresh outcome still needs a local commit.

On Windows the entire bounded record is protected with current-user DPAPI and
operation-specific entropy. It is never returned to Qt/QML or diagnostics and
is deleted only after the local transaction is durable. Known plaintext
application buffers use `SecretBytes` and are wiped at their ownership
boundary. This is a recovery journal, not a reusable access-token cache.

### Startup and operation barriers

Desktop startup recovers the control-operation journal before pending
enrollment and ordinary offline-profile loading.

A pending, corrupt, unreadable, expired, or conflicting control record prevents
fresh enrollment, offline bootstrap, profile update, and an unrelated control
mutation. Failure enters `recovery_required`; the client does not silently
discard evidence or expose a normal online/offline state.

### Authorized reset seam

Expired or otherwise unrecoverable records are preserved. The storage
interfaces expose a reset seam that requires:

- the exact pending idempotency key;
- the exact device or challenge binding;
- a caller-supplied lifecycle operation UUID.

The local store validates the request and exact binding, but the UUID is not
authorization by itself. A production caller must obtain it from an
authenticated recovery workflow, authorize the destructive reset, write an
audit event, and prevent replay. No such server/UI/operations integration is
claimed by this ADR. A successful control-operation reset leaves the lifecycle
in `recovery_required`; a subsequent explicit bootstrap must derive the real
credential/profile state instead of the reset call claiming `enrolled_offline`.

## Windows durability

The Windows journal uses:

- current-user DPAPI with `CRYPTPROTECT_UI_FORBIDDEN`;
- a bounded, versioned binary record;
- a cross-process exclusive lock;
- same-directory atomic write, file flush, replacement, and protected
  readback comparison;
- distinct `not_found`, corruption/unprotect, conflict, transition, and storage
  failures.

Deletion or rollback by the same Windows user and power-loss behavior beyond
the verified file/replace boundary remain platform threats. DPAPI is not a
hardware-backed monotonic rollback anchor.

## Acceptance

The Windows-local acceptance includes:

- prepared and applied round trips for all three operations;
- ciphertext opacity for request and response credentials;
- exact prepare idempotency and conflict rejection;
- UUIDv4, invalid transition, wrong-operation, corruption, unavailable-storage,
  readback, and concurrent-writer fail-closed behavior;
- lost refresh/reconcile/revoke response replay after a new lifecycle instance,
  preserving the idempotency key while changing the request ID and proof;
- local-only recovery from applied refresh/reconcile/revoke outcomes;
- refresh credential-commit and journal-clear retry without repeating the
  server mutation;
- identity/binding checks before restoring transient access;
- expiry preservation, operation barriers, startup ordering, and exact
  authorized-reset decisions.

The evidence is recorded in
`docs/plans/06-application-readiness-audit.md`.

## Consequences and boundaries

- The Windows-local client-core can recover the three ambiguous mutations
  without inventing a new logical request.
- Normal credential storage still contains only device identity and the
  rotating refresh credential; transient access-token persistence is confined
  to the protected pending-operation record.
- The journal is single-operation by design. Parallel client mutations are
  rejected instead of merged.
- A retained record can intentionally cause recoverable unavailability until
  replay or authorized reset succeeds.
- The implementation does not prove interoperability with a deployed server,
  production TLS/ingress/idempotency storage, or an external reset authority.
- It does not install or run the Windows Service, change the live network,
  create a tunnel, or satisfy the Production Definition of Done.
