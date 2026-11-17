# ADR 0007: Durable stage-profile transaction journal and recovery

Status: accepted and implemented for the Windows network-inert stage boundary;
adapter-specific network mutation recovery remains pending  
Date: 2026-07-27

## Context

The named-pipe server originally kept idempotency digests and the staged
profile only in process memory. A service crash after accepting a request, a
lost response, or a crash after a future privileged mutation could make the
client and agent disagree. Retrying after restart could then duplicate a side
effect or silently forget a successfully accepted encrypted profile.

Credential envelopes must remain encrypted at rest. Corrupt recovery state must
not be deleted or replaced automatically, because doing so would erase the
evidence needed to distinguish "never applied" from "applied but response
lost".

## Decision

`contracts/stage-profile-journal-v1.md` defines a bounded single-record
`prepared -> applied -> acknowledged` journal.

The Windows store uses:

- the service identity directory already configured through 64-bit HKLM;
- a current-service/Administrators-only protected DACL;
- reparse rejection;
- an exclusive cross-process lock;
- a canonical CBOR encrypted stage payload and its SHA-256 digest;
- a whole-record corruption checksum;
- flushed atomic replacement.

The record never contains decrypted configuration. A checksum detects
corruption; authorization against non-administrative local tampering comes from
the protected DACL. Administrators remain inside the Windows trust boundary.

The named-pipe server now requires a journal whenever it advertises a protocol.
It persists `prepared` after every envelope authenticates but before applying
the staged state, persists `applied` before returning success, and persists
`acknowledged` only after the request-ID-bound CBOR acknowledgement.

At construction, the server loads the journal before serving a request. It
fails closed on corruption, missing capability, identity mismatch or envelope
failure. It restores `applied`/`acknowledged` state and completes the current
network-inert apply for `prepared`. The exact retry obtains the durable result;
same-key/different-payload use remains a conflict.

Only an acknowledged record can be replaced. A successor for the same
profile/device must have a strictly greater manifest version. Prepared or
applied ambiguity must be resolved before unrelated stage work can replace it.

## Current meaning of applied

The current service has no protocol adapter. `applied` therefore means only
that authenticated envelope opening succeeded and the encrypted profile became
the server's current staged state.

This ADR does not claim crash-safe WireGuard, route, DNS, firewall or kill-switch
mutation. When a real adapter is added, its prepare/apply/observe/rollback logic
must be placed inside this transaction boundary. Startup recovery must reconcile
observed OS state rather than blindly repeat a potentially non-idempotent
operation.

## Rejected alternatives

### Process-memory-only idempotency

Rejected because it cannot distinguish a first request from a retry after
service restart or response loss.

### Delete any incomplete record on startup

Rejected because `applied` without `acknowledged` is a normal lost-response
state, not proof that rollback is safe.

### Journal decrypted WireGuard configuration

Rejected because it would turn a crash-recovery mechanism into a plaintext
credential store. The exact HPKE envelopes are sufficient for revalidation and
recovery.

### Append unbounded transaction history

Rejected for v1 because it retains unnecessary credential-bearing payloads and
creates compaction/retention complexity. The service needs one current
transaction; an acknowledged record is atomically replaced by its monotonic
successor.

### Mark acknowledged when the response write succeeds

Rejected because a successful pipe write does not prove that the authenticated
client decoded and accepted the response. Protocol v3 provides an exact
request-ID-bound acknowledgement.

## Consequences

- Prepared and applied crash windows now recover across real agent process
  restarts under the same persisted service identity.
- Corruption, same-key payload conflicts, unacknowledged replacement and
  rollback versions fail closed.
- The service must keep the identity directory across update/restart; deleting
  it is an explicit destructive recovery operation, not routine cleanup.
- The journal is not a rollback-resistant hardware monotonic anchor. An
  Administrator can restore a prior protected record; the signed manifest and
  client monotonic version boundary remain required, and the production threat
  model must decide whether a stronger anchor is needed.
- Production remains NO-GO until the actual adapter uses this transaction
  boundary and passes crash/kill/power-loss plus route/DNS/firewall cleanup
  acceptance.
