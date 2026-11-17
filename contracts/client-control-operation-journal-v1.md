# Client control-operation journal v1

Status: normative local persistence contract for client-side
`refresh-session`, `reconcile-profile` and `revoke-device` retries.

## Purpose

Every control-plane mutation uses an idempotency key. Generating a new key
after a transport failure can repeat a committed server mutation or reuse a
rotated credential. The client therefore writes the exact logical request
before sending it and retains the minimum protected outcome until the local
commit or cleanup is durable.

This journal is not an access-token cache. Request credentials and outcomes are
retained only while one ambiguous operation is pending, are DPAPI protected,
are never exposed to Qt/QML or logs, and are deleted after the local
transaction completes.

## Single-operation rule

At most one record exists:

- `refresh_session`;
- `reconcile_profile`;
- `revoke_device`.

A different operation or idempotency key conflicts until the existing record
is resumed or explicitly reset by a separately authorized recovery flow.
Repeating the exact prepared record is idempotent.

## Durable phases

### `prepared`

The record is atomically written and read back before the HTTP request. It
contains:

- operation and exact UUIDv4 idempotency key;
- device, profile, refresh-family, signing-public-key and encryption-key
  bindings;
- retry deadline;
- reconcile reason/version where applicable;
- the original refresh credential for `refresh_session`, or the access token
  and its expiry for reconcile/revoke.

Every retry uses a fresh request ID and fresh DPoP proof but the same logical
idempotency key and request body.

### `applied`

The server outcome is atomically protected before local mutation:

- refresh stores the returned access-token/expiry and rotated refresh
  credential;
- reconcile/revoke store the server lifecycle operation UUID.

After this checkpoint, recovery does not need to repeat the HTTP mutation.
Refresh re-applies the rotated credential to the credential store. Revoke
repeats authorized profile and credential cleanup. Reconcile only finalizes the
journal.

## Ordering

1. Load and validate the device credential binding.
2. Reject a corrupt, unreadable, expired or conflicting journal.
3. Write and read back `prepared`.
4. Send the exact HTTP mutation with a fresh proof.
5. Validate the response.
6. Write and read back `applied`.
7. Commit the rotated credential or authorized local cleanup.
8. Delete the exact journal record.
9. Only then expose the access token or final lifecycle state.

If any step fails, the record is retained and the lifecycle enters
`recovery_required`.

## Restart recovery

Startup loads the journal before ordinary offline-profile bootstrap:

- `prepared` repeats the exact logical request;
- applied refresh replays only the local credential commit;
- applied reconcile completes journal deletion;
- applied revoke repeats authorized local cleanup.

An expired record is preserved fail closed. Clearing it requires a distinct
authorized reset seam; ordinary bootstrap, enrollment or profile loading must
not silently discard it.

The reset request must match the exact operation idempotency key and device
binding and carry a lifecycle operation UUID. That UUID is a caller-provided
authorization/audit seam, not local proof of authority. A production caller
must obtain it from an authenticated recovery workflow, authorize and audit the
destructive reset, and prevent replay. This contract does not claim that
external authority integration. Reset success does not establish an online,
offline, or revoked state; lifecycle recovery remains required.

## Windows storage

The Windows implementation uses current-user DPAPI with
`CRYPTPROTECT_UI_FORBIDDEN`, operation-specific entropy, a bounded binary
record, a cross-process lock and same-directory write/flush/replace.
Corruption and unprotect failures are distinct from `not_found` and preserve
the original file for investigation and recovery.

## Acceptance

The required test scope is:

- prepared/applied round trips for all three operations;
- encrypted-record opacity;
- exact prepare idempotency and conflicting-operation rejection;
- invalid transition and operation-ID rejection;
- corruption, unavailable storage and concurrent writer fail-closed behavior;
- lost refresh/reconcile/revoke response replay with the same idempotency key
  and fresh proof;
- restart from every phase;
- refresh outcome commit, revoke cleanup retry and journal-clear retry;
- expiry preservation and explicit authorized reset.
